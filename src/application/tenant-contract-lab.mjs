import { DEFENDER_ACTION_DEFINITION_PACK } from "../domain/defender-action-definition-pack.mjs";
import { registerTenantSnapshotDrift } from "../domain/tenant-snapshot-drift.mjs";
import { TENANT_SNAPSHOT_DATA_COLLECTIONS } from "../domain/tenant-snapshot-semantics.mjs";
import { validateTenantSnapshotDocument } from "../infrastructure/importers/tenant-snapshot-validation.mjs";

export const TENANT_CONTRACT_LAB_API_VERSION = "1.0.0";

const KNOWN_PAYLOAD_FIELDS = Object.freeze({
  defenderRoleDefinitions: new Set(["id", "tenantId", "displayName", "description", "isBuiltIn", "rolePermissions"]),
  defenderRoleAssignments: new Set(["id", "tenantId", "displayName", "description", "roleDefinitionId", "principalIds", "appScopeIds"]),
  defenderCustomAppScopes: new Set(["id", "tenantId", "type", "displayName", "description", "customAttributes"])
});

const asArray = value => Array.isArray(value) ? value : [];
const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const stable = value => JSON.stringify(value);

export class TenantContractLabError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "TenantContractLabError";
    this.code = code;
  }
}

function inferredContract(document, result) {
  if (!result.schema.valid) {
    const providerBreaking = result.schema.errors.some(error =>
      /^\/data\/defender(?:RoleDefinitions|RoleAssignments|CustomAppScopes)\/[0-9]+\/payload(?:\/|$)/u.test(error.path)
      && ["required", "type", "const", "enum"].includes(error.keyword));
    return providerBreaking ? "breaking" : "not-run";
  }

  for (const [collection, knownFields] of Object.entries(KNOWN_PAYLOAD_FIELDS)) {
    for (const entity of asArray(result.document?.data?.[collection])) {
      if (Object.keys(entity.payload || {}).some(key => !knownFields.has(key))) return "additive";
      if (collection === "defenderRoleDefinitions") {
        for (const permission of asArray(entity.payload?.rolePermissions)) {
          if (Object.keys(permission || {}).some(key => key !== "allowedResourceActions")) return "additive";
        }
      }
    }
  }
  return "compatible";
}

function actualAuthority(result) {
  if (result.authoritative) return "authoritative";
  if (result.schema.valid && result.semantics?.valid) return "non-authoritative";
  return "none";
}

function actualSemantic(result) {
  if (!result.semantics) return "not-run";
  return result.semantics.valid ? "valid" : "invalid";
}

function compare(mismatches, field, expected, actual) {
  if (stable(expected) !== stable(actual)) mismatches.push({ field, expected, actual });
}

function assessCase(fixture, document) {
  const result = validateTenantSnapshotDocument(document);
  const actual = {
    schema: result.schema.valid ? "valid" : "invalid",
    semantic: actualSemantic(result),
    authority: actualAuthority(result),
    authoritativeCollections: result.authoritativeCollections,
    contract: inferredContract(document, result),
    migrated: result.migrated,
    migrations: result.migrations,
    diagnosticCodes: [...new Set(result.diagnostics.map(item => item.code))].sort()
  };
  const expected = fixture.expected || {};
  const mismatches = [];
  compare(mismatches, "schema", expected.schema, actual.schema);
  compare(mismatches, "semantic", expected.semantic === "not-run" ? "not-run" : expected.semantic?.startsWith("valid") ? "valid" : "invalid", actual.semantic);
  compare(mismatches, "authority", expected.authority, actual.authority);
  compare(mismatches, "authoritativeCollections", expected.authoritativeCollections || [], actual.authoritativeCollections);
  compare(mismatches, "contract", expected.contract, actual.contract);
  if (expected.migration) {
    compare(mismatches, "migration.required", expected.migration.required, actual.migrated);
    compare(mismatches, "migration.fromSchemaVersion", expected.migration.fromSchemaVersion, actual.migrations[0]?.from);
    compare(mismatches, "migration.targetSchemaVersion", expected.migration.targetSchemaVersion, actual.migrations[0]?.to);
    compare(mismatches, "migration.mode", expected.migration.mode, actual.migrations[0]?.mode);
  } else {
    compare(mismatches, "migration.unexpected", false, actual.migrated);
  }
  for (const code of expected.diagnosticCodes || []) {
    if (!actual.diagnosticCodes.includes(code)) mismatches.push({ field: "diagnosticCodes", expected: code, actual: actual.diagnosticCodes });
  }
  return {
    report: {
      case: fixture.case,
      path: fixture.path,
      status: mismatches.length ? "fail" : "pass",
      expected: {
        schema: expected.schema,
        semantic: expected.semantic,
        authority: expected.authority,
        contract: expected.contract
      },
      actual,
      mismatches
    },
    validation: result
  };
}

function requiredScenarioCoverage(fixtures) {
  const checks = {
    "valid-compatible": fixtures.some(item => item.expected?.schema === "valid" && item.expected?.contract === "compatible"),
    "additive-provider-drift": fixtures.some(item => item.expected?.contract === "additive"),
    "breaking-provider-drift": fixtures.some(item => item.expected?.contract === "breaking"),
    "schema-rejection": fixtures.some(item => item.expected?.schema === "invalid"),
    "semantic-rejection": fixtures.some(item => item.expected?.semantic === "invalid"),
    "partial-non-authoritative": fixtures.some(item => item.expected?.authority === "non-authoritative"),
    "source-attestation-rejection": fixtures.some(item => asArray(item.expected?.diagnosticCodes).some(code => code.startsWith("source-"))),
    "legacy-review-only-migration": fixtures.some(item => item.expected?.migration?.mode === "review-only"),
    "semantic-equivalence": fixtures.some(item => item.semanticEquivalenceGroup)
  };
  return Object.entries(checks).map(([scenario, covered]) => ({ scenario, covered }));
}

function equivalenceReports(fixtures, assessed) {
  const groups = new Map();
  for (const fixture of fixtures) {
    if (!fixture.semanticEquivalenceGroup) continue;
    const entries = groups.get(fixture.semanticEquivalenceGroup) || [];
    entries.push(fixture);
    groups.set(fixture.semanticEquivalenceGroup, entries);
  }

  return [...groups.entries()].sort(([left], [right]) => left.localeCompare(right, "en")).map(([group, entries]) => {
    const baseline = assessed.get(entries[0].path)?.validation;
    const comparisons = [];
    for (const fixture of entries.slice(1)) {
      const current = assessed.get(fixture.path)?.validation;
      if (!baseline?.valid || !current?.valid) {
        comparisons.push({ path: fixture.path, status: "fail", reason: "invalid-fixture", summary: null });
        continue;
      }
      const drift = registerTenantSnapshotDrift({
        previousSnapshot: baseline.document,
        currentSnapshot: current.document,
        authoritativeCollections: TENANT_SNAPSHOT_DATA_COLLECTIONS,
        observedAt: current.document.capturedAt
      });
      comparisons.push({
        path: fixture.path,
        status: drift.hasTenantDrift || drift.hasContractDrift ? "fail" : "pass",
        reason: drift.hasTenantDrift ? "tenant-drift" : drift.hasContractDrift ? "contract-drift" : "equivalent",
        summary: drift.summary
      });
    }
    return {
      group,
      baselinePath: entries[0].path,
      status: comparisons.every(item => item.status === "pass") ? "pass" : "fail",
      comparisons
    };
  });
}

function definitionPackReport() {
  const reviewed = DEFENDER_ACTION_DEFINITION_PACK.actions.filter(item => item.status === "reviewed");
  return {
    id: DEFENDER_ACTION_DEFINITION_PACK.id,
    version: DEFENDER_ACTION_DEFINITION_PACK.version,
    reviewedAt: DEFENDER_ACTION_DEFINITION_PACK.reviewedAt,
    maturity: DEFENDER_ACTION_DEFINITION_PACK.support.maturity,
    evidenceSources: DEFENDER_ACTION_DEFINITION_PACK.sources.length,
    reviewedActions: reviewed.length,
    actionsWithoutEvidence: reviewed.filter(item => item.sourceRefs.length === 0).length,
    status: reviewed.length > 0 && reviewed.every(item => item.sourceRefs.length > 0) ? "pass" : "fail"
  };
}

/** Runs the checked-in tenant contract corpus without requiring network or tenant access. */
export async function runTenantContractLab({ manifest, loadFixture } = {}) {
  if (!asRecord(manifest) || !Array.isArray(manifest.fixtures) || typeof manifest.corpusVersion !== "string") {
    throw new TenantContractLabError("contract-lab.manifest-invalid", "A versioned fixture manifest is required.");
  }
  if (typeof loadFixture !== "function") {
    throw new TenantContractLabError("contract-lab.loader-required", "A read-only fixture loader is required.");
  }

  const assessed = new Map();
  const reports = [];
  const seenPaths = new Set();
  const seenCases = new Set();
  for (const fixture of manifest.fixtures) {
    if (!asRecord(fixture) || typeof fixture.path !== "string" || typeof fixture.case !== "string") {
      throw new TenantContractLabError("contract-lab.fixture-invalid", "Every fixture entry requires path, case, and expected.");
    }
    if (seenPaths.has(fixture.path) || seenCases.has(fixture.case)) {
      throw new TenantContractLabError("contract-lab.fixture-duplicate", "Fixture paths and case IDs must be unique.");
    }
    seenPaths.add(fixture.path);
    seenCases.add(fixture.case);
    const document = await loadFixture(fixture.path);
    const assessment = assessCase(fixture, document);
    assessed.set(fixture.path, assessment);
    reports.push(assessment.report);
  }

  const scenarioCoverage = requiredScenarioCoverage(manifest.fixtures);
  const equivalence = equivalenceReports(manifest.fixtures, assessed);
  const definitionPack = definitionPackReport();
  const failedCases = reports.filter(item => item.status === "fail").length;
  const uncoveredScenarios = scenarioCoverage.filter(item => !item.covered).length;
  const failedEquivalenceGroups = equivalence.filter(item => item.status === "fail").length;
  const status = failedCases || uncoveredScenarios || failedEquivalenceGroups || definitionPack.status === "fail" ? "fail" : "pass";

  return {
    kind: "defender-rbac-tenant-contract-lab-report",
    apiVersion: TENANT_CONTRACT_LAB_API_VERSION,
    corpusVersion: manifest.corpusVersion,
    status,
    summary: {
      cases: reports.length,
      passedCases: reports.length - failedCases,
      failedCases,
      scenarios: scenarioCoverage.length,
      uncoveredScenarios,
      equivalenceGroups: equivalence.length,
      failedEquivalenceGroups
    },
    definitionPack,
    scenarioCoverage,
    equivalence,
    cases: reports
  };
}

export default runTenantContractLab;

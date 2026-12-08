import { canonicalizeJson } from "../infrastructure/integrity/canonical-json.mjs";
import {
  TENANT_SNAPSHOT_DATA_COLLECTIONS,
  TENANT_SNAPSHOT_SOURCE_CONTRACT
} from "./tenant-snapshot-semantics.mjs";

export const TENANT_SUPPORT_BUNDLE_SCHEMA_VERSION = "1.1.0";
export const TENANT_SUPPORT_BUNDLE_API_VERSION = "1.1.0";

const GENERATOR_NAME = "Defender XDR Access Assurance Workbench";
const MAX_SHAPE_DEPTH = 8;
const MAX_SHAPE_NODES = 100_000;
const MAX_SHAPE_PATHS_PER_COLLECTION = 512;
const UUID_PATTERN = /\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/iu;
const EMAIL_PATTERN = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/iu;
const IPV4_PATTERN = /\b(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})){3}\b/u;
const SAFE_ACTION_PATTERN = /^microsoft\.xdr\/(?:\*|[a-z0-9._-]+)(?:\/(?:\*|[a-z0-9._-]+))+$/u;
const SAFE_TOKEN_PATTERN = /^[a-z][a-z0-9._-]{0,127}$/u;
const SAFE_VERSION_PATTERN = /^(?:beta|v?[0-9]+(?:\.[0-9]+){0,3})(?:[-+][a-z0-9.-]+)?$/iu;
const REDACTED_FIELD = "{redacted-field}";

// Contract paths are support metadata and therefore a privacy boundary of
// their own: property names can contain user names, employee numbers or
// customer-specific labels even when property values are never copied. Keep
// only fields that are part of a known collection contract at their expected
// structural position. All additive/provider/customer keys collapse into the
// same deterministic category so their types and observation counts remain
// useful without disclosing the original names.
const CONTRACT_SHAPE_FIELD_ALLOWLIST = Object.freeze({
  defenderRoleDefinitions: Object.freeze({
    "": Object.freeze(["id", "displayName", "description", "isBuiltIn", "templateId", "rolePermissions"]),
    "/rolePermissions/*": Object.freeze(["allowedResourceActions", "excludedResourceActions", "condition"])
  }),
  defenderRoleAssignments: Object.freeze({
    "": Object.freeze(["id", "displayName", "description", "roleDefinitionId", "principalId", "principalIds", "appScopeId", "appScopeIds", "directoryScopeId"])
  }),
  defenderCustomAppScopes: Object.freeze({
    "": Object.freeze(["id", "type", "displayName", "description", "customAttributes"])
  }),
  entraRoleDefinitions: Object.freeze({
    "": Object.freeze(["id", "displayName", "description", "isBuiltIn", "isEnabled", "templateId", "version", "rolePermissions"]),
    "/rolePermissions/*": Object.freeze(["allowedResourceActions", "excludedResourceActions", "condition"])
  }),
  entraRoleAssignments: Object.freeze({
    "": Object.freeze(["id", "roleDefinitionId", "principalId", "principalIds", "directoryScopeId", "appScopeId", "createdDateTime"])
  }),
  pimActiveInstances: Object.freeze({
    "": Object.freeze(["id", "roleDefinitionId", "principalId", "principalIds", "directoryScopeId", "appScopeId", "assignmentType", "memberType", "startDateTime", "endDateTime", "roleAssignmentScheduleId"])
  }),
  pimEligibleInstances: Object.freeze({
    "": Object.freeze(["id", "roleDefinitionId", "principalId", "principalIds", "directoryScopeId", "appScopeId", "memberType", "startDateTime", "endDateTime", "roleEligibilityScheduleId"])
  }),
  principals: Object.freeze({
    "": Object.freeze(["id", "@odata.type", "displayName", "userPrincipalName", "mail", "appId", "servicePrincipalType", "accountEnabled", "securityEnabled", "type", "unresolved"])
  }),
  groupMemberships: Object.freeze({
    "": Object.freeze(["id", "groupId", "memberId", "memberIds", "members", "principalId", "objectId", "relationship"]),
    "/group": Object.freeze(["id"]),
    "/member": Object.freeze(["id"]),
    "/members/*": Object.freeze(["id", "@odata.type", "displayName", "userPrincipalName", "mail", "appId", "servicePrincipalType", "accountEnabled", "securityEnabled", "type"])
  }),
  devices: Object.freeze({
    "": Object.freeze(["id", "computerDnsName", "firstSeen", "lastSeen", "osPlatform", "osBuild", "version", "healthStatus", "riskScore", "exposureLevel", "rbacGroupId", "rbacGroupName", "machineGroupId", "deviceGroupId", "onboardingStatus", "machineTags"])
  }),
  deviceGroupObservations: Object.freeze({
    "": Object.freeze(["id", "groupId", "rbacGroupId", "machineGroupId", "deviceGroupId", "displayName", "name", "type", "description", "deviceCount", "rank", "rules", "remediationLevel", "accessGroupIds"])
  })
});
const SAFE_DIAGNOSTIC_FIELD_NAMES = new Set([
  "kind", "schemaVersion", "snapshotId", "parentSnapshotId", "capturedAt", "publishedAt",
  "status", "contentHash", "producer", "name", "release", "normalizerVersion", "tenant",
  "verifiedDomains", "requiredCollections", "sources", "data", "payload", "raw", "rawRef",
  "sourceId", "sourceKind", "apiVersion", "endpoint", "readOnly", "startedAt", "completedAt",
  "pages", "retries", "requestIds", "errors", "code", "message", "collection",
  ...TENANT_SNAPSHOT_DATA_COLLECTIONS,
  ...Object.values(CONTRACT_SHAPE_FIELD_ALLOWLIST)
    .flatMap(rules => Object.values(rules))
    .flat()
]);

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const asArray = value => Array.isArray(value) ? value : [];
const trimmed = value => typeof value === "string" ? value.trim() : "";
const safeInteger = value => Number.isSafeInteger(value) && value >= 0 ? value : 0;
const pointerToken = value => String(value).replaceAll("~", "~0").replaceAll("/", "~1");

export class TenantSupportBundleError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "TenantSupportBundleError";
    this.code = code;
  }
}

function sensitiveFragments(snapshot) {
  const result = new Set();
  const add = value => {
    const normalized = trimmed(value).toLowerCase();
    if (normalized.length >= 3) result.add(normalized);
  };
  add(snapshot?.tenant?.id);
  add(snapshot?.tenant?.displayName);
  for (const domain of asArray(snapshot?.tenant?.verifiedDomains)) add(domain);
  return result;
}

function containsSensitiveFragment(value, fragments) {
  const normalized = trimmed(value).toLowerCase();
  return normalized && [...fragments].some(fragment => normalized.includes(fragment));
}

function safeTechnicalToken(value, fragments, fallback) {
  const normalized = trimmed(value).toLowerCase();
  if (!SAFE_TOKEN_PATTERN.test(normalized) || containsSensitiveFragment(normalized, fragments)) return fallback;
  return normalized;
}

function safeVersion(value) {
  const normalized = trimmed(value);
  return SAFE_VERSION_PATTERN.test(normalized) ? normalized : null;
}

function endpointPath(endpoint) {
  const raw = trimmed(endpoint);
  if (!raw) return null;
  try {
    const parsed = new URL(raw, "https://support-bundle.invalid");
    return parsed.pathname.replace(/\/+$/u, "").toLowerCase() || "/";
  } catch {
    return null;
  }
}

function endpointTemplate(source) {
  const sourceKind = trimmed(source?.kind);
  const sourceContract = TENANT_SNAPSHOT_SOURCE_CONTRACT.sources[sourceKind];
  let path = endpointPath(source?.endpoint);
  if (!sourceContract || !path) return path ? "/{redacted}" : null;

  if (sourceContract.versionInAbsolutePath) {
    path = path.replace(/^\/(?:beta|v[0-9]+(?:\.[0-9]+)*)\//u, "/");
  }
  const contracts = asArray(source?.collections)
    .map(collection => sourceContract.collections?.[collection])
    .filter(Boolean);
  if (contracts.some(contract => asArray(contract.exactPaths).includes(path))) return path;

  for (const contract of contracts) {
    for (const pattern of asArray(contract.pathPatterns)) {
      let matches = false;
      try { matches = new RegExp(pattern, "u").test(path); } catch { /* invalid contracts are rejected elsewhere */ }
      if (!matches) continue;
      if (/^\/groups\/[^/]+\/(?:members|transitivemembers)$/u.test(path)) {
        const relationship = path.endsWith("/transitivemembers") ? "transitivemembers" : "members";
        return `/groups/{id}/${relationship}`;
      }
      return "/{parameterized-endpoint}";
    }
  }
  return "/{redacted}";
}

function jsonType(value) {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "number") return "number";
  if (typeof value === "boolean") return "boolean";
  if (typeof value === "string") return "string";
  if (value && typeof value === "object") return "object";
  return "unsupported";
}

function safeFieldName(value, fragments) {
  const field = trimmed(value);
  if (!/^(?:@odata\.type|[A-Za-z_][A-Za-z0-9_.-]{0,63})$/u.test(field)) return REDACTED_FIELD;
  if (UUID_PATTERN.test(field) || EMAIL_PATTERN.test(field) || containsSensitiveFragment(field, fragments)) return REDACTED_FIELD;
  return field;
}

function safeContractShapeFieldName(collection, path, value, fragments) {
  const collectionRules = CONTRACT_SHAPE_FIELD_ALLOWLIST[collection];
  const fields = collectionRules && Object.hasOwn(collectionRules, path) ? collectionRules[path] : [];
  if (!fields.includes(value)) return REDACTED_FIELD;
  return safeFieldName(value, fragments);
}

function collectionContractShape(collection, entities, fragments) {
  const paths = new Map();
  let visitedNodes = 0;
  let redactedFieldNames = 0;
  let truncated = false;

  const observe = (value, path, depth) => {
    visitedNodes += 1;
    if (visitedNodes > MAX_SHAPE_NODES || depth > MAX_SHAPE_DEPTH) {
      truncated = true;
      return;
    }
    if (path) {
      if (!paths.has(path) && paths.size >= MAX_SHAPE_PATHS_PER_COLLECTION) {
        truncated = true;
        return;
      }
      const type = jsonType(value);
      const entry = paths.get(path) || { path, types: new Set(), observations: 0 };
      entry.types.add(type);
      entry.observations += 1;
      paths.set(path, entry);
    }
    if (Array.isArray(value)) {
      for (const item of value) observe(item, `${path}/*`, depth + 1);
      return;
    }
    const record = asRecord(value);
    if (!record) return;
    for (const key of Object.keys(record).sort((left, right) => left.localeCompare(right, "en"))) {
      const safeKey = safeContractShapeFieldName(collection, path, key, fragments);
      if (safeKey === REDACTED_FIELD) redactedFieldNames += 1;
      observe(record[key], `${path}/${pointerToken(safeKey)}`, depth + 1);
    }
  };

  for (const entity of entities) {
    const payload = asRecord(entity)?.payload || asRecord(entity)?.raw || asRecord(entity);
    if (payload) observe(payload, "", 0);
  }
  return {
    entityCount: entities.length,
    paths: [...paths.values()]
      .map(entry => ({
        path: entry.path,
        types: [...entry.types].sort(),
        observations: entry.observations
      }))
      .sort((left, right) => left.path.localeCompare(right.path, "en")),
    redactedFieldNames,
    truncated
  };
}

function safeDiagnosticPath(value, fragments) {
  const raw = trimmed(value);
  if (!raw.startsWith("/")) return "/";
  const parts = raw.split("/").slice(1, 33).map(part => {
    if (/^(?:0|[1-9][0-9]*)$/u.test(part)) return "*";
    const decoded = part.replaceAll("~1", "/").replaceAll("~0", "~");
    const safe = SAFE_DIAGNOSTIC_FIELD_NAMES.has(decoded)
      ? safeFieldName(decoded, fragments)
      : REDACTED_FIELD;
    return pointerToken(safe);
  });
  return `/${parts.join("/")}`.slice(0, 512);
}

function trustSummary(assessment) {
  const trust = asRecord(assessment?.trust) || {};
  const dimensions = {};
  for (const name of ["schema", "semantics", "integrity", "completeness", "freshness", "authority"]) {
    const dimension = asRecord(trust[name]);
    dimensions[name] = {
      status: ["pass", "fail", "warning", "not-applicable", "unknown"].includes(dimension?.status)
        ? dimension.status
        : "unknown"
    };
  }
  return {
    valid: assessment?.valid === true,
    authoritative: assessment?.authoritative === true,
    dimensions
  };
}

function capabilitySummary(preflight) {
  return {
    overall: ["ready", "limited", "blocked"].includes(preflight?.overall) ? preflight.overall : "blocked",
    safeToAnalyze: preflight?.safeToAnalyze === true,
    safeForAuthoritativeBaseline: preflight?.safeForAuthoritativeBaseline === true,
    checks: asArray(preflight?.capabilities).map(item => ({
      id: safeTechnicalToken(item?.id, new Set(), "unknown"),
      status: ["ready", "limited", "blocked"].includes(item?.status) ? item.status : "blocked"
    })),
    recommendations: asArray(preflight?.recommendations).map(item => ({
      code: safeTechnicalToken(item?.code, new Set(), "redacted"),
      severity: ["info", "warning", "error"].includes(item?.severity) ? item.severity : "warning"
    }))
  };
}

function safeUnknownActions(preflight, fragments, includeUnassessedActionText) {
  const observed = asArray(preflight?.unknownActions);
  const reviewable = [...new Set(observed
    .map(value => trimmed(value).toLowerCase())
    .filter(value => SAFE_ACTION_PATTERN.test(value)
      && !UUID_PATTERN.test(value)
      && !EMAIL_PATTERN.test(value)
      && !containsSensitiveFragment(value, fragments)))]
    .sort((left, right) => left.localeCompare(right, "en"));
  const exposed = includeUnassessedActionText ? reviewable : [];
  return { count: observed.length, exposed, redactedCount: observed.length - exposed.length };
}

function assertNoDirectIdentifiers(bundle, snapshot) {
  const serialized = JSON.stringify(bundle).toLowerCase();
  const tenantId = trimmed(snapshot?.tenant?.id).toLowerCase();
  const domains = asArray(snapshot?.tenant?.verifiedDomains).map(value => trimmed(value).toLowerCase()).filter(Boolean);
  if ((tenantId && serialized.includes(tenantId))
      || domains.some(domain => serialized.includes(domain))
      || UUID_PATTERN.test(serialized)
      || EMAIL_PATTERN.test(serialized)
      || IPV4_PATTERN.test(serialized)) {
    throw new TenantSupportBundleError(
      "support-bundle.privacy-guard",
      "The support bundle was discarded because the privacy check detected a direct identifier."
    );
  }
}

function assertInputs(snapshot, assessment, preflight, sha256) {
  if (!asRecord(snapshot) || snapshot.kind !== "defender-rbac-tenant-snapshot") {
    throw new TenantSupportBundleError("support-bundle.snapshot-required", "A tenant snapshot is required.");
  }
  if (!asRecord(assessment) || assessment.contract !== "tenant-snapshot") {
    throw new TenantSupportBundleError("support-bundle.assessment-required", "The shared tenant snapshot import assessment is required.");
  }
  for (const dimension of ["schema", "semantics", "integrity"]) {
    if (assessment.trust?.[dimension]?.status !== "pass") {
      throw new TenantSupportBundleError("support-bundle.untrusted-input", `The trust dimension ${dimension} is not demonstrated.`);
    }
  }
  if (!asRecord(assessment.document)
      || canonicalizeJson(assessment.document, { maxDepth: 256, maxNodes: 1_000_000 })
        !== canonicalizeJson(snapshot, { maxDepth: 256, maxNodes: 1_000_000 })) {
    throw new TenantSupportBundleError("support-bundle.assessment-mismatch", "The import assessment and the snapshot do not match.");
  }
  if (!asRecord(preflight) || preflight.apiVersion === undefined) {
    throw new TenantSupportBundleError("support-bundle.preflight-required", "A capability preflight is required.");
  }
  if (!safeVersion(preflight?.profile?.supportMatrixVersion)) {
    throw new TenantSupportBundleError(
      "support-bundle.support-matrix-version-required",
      "The capability preflight must bind the support matrix version that was used."
    );
  }
  if (typeof sha256 !== "function") {
    throw new TenantSupportBundleError("support-bundle.sha256-required", "A SHA-256 function is required.");
  }
}

/**
 * Builds deterministic diagnostics without copying tenant identity, entity
 * values, request IDs, raw provider payloads or error messages. Exact unknown
 * action text is redacted by default. The explicit review-only opt-in can carry
 * canonical action strings, but then marks privacy and identifiers as
 * unassessed because action segments can contain customer-specific slugs. The
 * digest is calculated only over the resulting support document.
 */
export async function createTenantSupportBundle({
  snapshot,
  assessment,
  preflight,
  applicationRelease,
  includeUnassessedActionText = false,
  sha256
} = {}) {
  assertInputs(snapshot, assessment, preflight, sha256);
  if (typeof includeUnassessedActionText !== "boolean") {
    throw new TypeError("includeUnassessedActionText must be a Boolean.");
  }
  const fragments = sensitiveFragments(snapshot);
  const data = asRecord(snapshot.data) || {};
  const collectionCounts = Object.fromEntries(TENANT_SNAPSHOT_DATA_COLLECTIONS.map(collection => [
    collection,
    asArray(data[collection]).length
  ]));
  const coverage = Object.fromEntries(TENANT_SNAPSHOT_DATA_COLLECTIONS.map(collection => [
    collection,
    ["complete", "partial", "missing", "forbidden", "unavailable", "failed"].includes(preflight?.coverage?.[collection]?.status)
      ? preflight.coverage[collection].status
      : "missing"
  ]));

  const base = {
    kind: "defender-rbac-tenant-support-bundle",
    schemaVersion: TENANT_SUPPORT_BUNDLE_SCHEMA_VERSION,
    createdAt: snapshot.capturedAt,
    generator: {
      name: GENERATOR_NAME,
      release: safeVersion(applicationRelease) || "unknown"
    },
    profile: {
      cloud: safeTechnicalToken(preflight?.profile?.cloud, fragments, "unknown"),
      connector: safeTechnicalToken(preflight?.profile?.connector, fragments, "unknown"),
      maturity: ["supported", "limited", "preview", "experimental", "unsupported"].includes(preflight?.profile?.maturity)
        ? preflight.profile.maturity
        : "unsupported",
      supportMatrixVersion: safeVersion(preflight?.profile?.supportMatrixVersion),
      definitionPackVersion: safeVersion(preflight?.profile?.definitionPackVersion)
    },
    snapshot: {
      schemaVersion: safeVersion(snapshot.schemaVersion),
      status: ["complete", "partial", "stale", "failed"].includes(snapshot.status) ? snapshot.status : "failed",
      capturedAt: snapshot.capturedAt,
      publishedAt: snapshot.publishedAt || null,
      producerRelease: safeVersion(snapshot.producer?.release),
      normalizerVersion: safeVersion(snapshot.producer?.normalizerVersion)
    },
    trust: trustSummary(assessment),
    capability: capabilitySummary(preflight),
    collections: { counts: collectionCounts, coverage },
    sources: asArray(snapshot.sources).map(source => ({
      kind: safeTechnicalToken(source?.kind, fragments, "redacted"),
      collections: asArray(source?.collections).filter(collection => TENANT_SNAPSHOT_DATA_COLLECTIONS.includes(collection)),
      apiVersion: safeVersion(source?.apiVersion),
      endpointTemplate: endpointTemplate(source),
      status: ["complete", "partial", "forbidden", "unavailable", "failed"].includes(source?.status) ? source.status : "failed",
      pages: safeInteger(source?.pages),
      retries: safeInteger(source?.retries),
      errorCodes: asArray(source?.errors).map(error => safeTechnicalToken(error?.code, fragments, "redacted-error"))
    })),
    contractShapes: Object.fromEntries(TENANT_SNAPSHOT_DATA_COLLECTIONS.map(collection => [
      collection,
      collectionContractShape(collection, asArray(data[collection]), fragments)
    ])),
    unknownActions: safeUnknownActions(preflight, fragments, includeUnassessedActionText),
    diagnostics: asArray(assessment.diagnostics).map(diagnostic => ({
      code: safeTechnicalToken(diagnostic?.code, fragments, "redacted"),
      severity: ["info", "warning", "error"].includes(diagnostic?.severity) ? diagnostic.severity : "warning",
      path: safeDiagnosticPath(diagnostic?.path || "/", fragments)
    })),
    privacy: {
      classification: includeUnassessedActionText
        ? "untrusted-self-attested-action-metadata"
        : "sanitized-support-metadata",
      directTenantIdentifiersIncluded: includeUnassessedActionText ? "not-assessed" : false,
      entityValuesIncluded: includeUnassessedActionText,
      requestIdsIncluded: false,
      rawErrorsIncluded: false,
      rawActionTextIncluded: includeUnassessedActionText
    }
  };

  assertNoDirectIdentifiers(base, snapshot);
  const digest = await sha256(canonicalizeJson(base, { maxDepth: 64, maxNodes: 250_000 }));
  const normalizedDigest = trimmed(digest).toLowerCase().replace(/^sha256:/u, "");
  if (!/^[a-f0-9]{64}$/u.test(normalizedDigest)) {
    throw new TenantSupportBundleError("support-bundle.sha256-invalid", "The SHA-256 function did not return a valid hex digest.");
  }
  const bundle = {
    ...base,
    bundleId: `support:${normalizedDigest.slice(0, 24)}`,
    integrity: {
      algorithm: "SHA-256",
      canonicalization: "RFC8785",
      digest: `sha256:${normalizedDigest}`
    }
  };
  assertNoDirectIdentifiers(bundle, snapshot);
  return bundle;
}

export default createTenantSupportBundle;

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  TENANT_SNAPSHOT_VALIDATION_API_VERSION,
  validateTenantSnapshotDocument
} from "../src/infrastructure/importers/tenant-snapshot-validation.mjs";

const fixtureRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "fixtures", "tenant-snapshots");
const manifest = JSON.parse(readFileSync(join(fixtureRoot, "manifest.json"), "utf8"));
assert.equal(manifest.corpusVersion, "1.3.0");
assert.equal(TENANT_SNAPSHOT_VALIDATION_API_VERSION, "1.1.0");

const knownPayloadFields = {
  defenderRoleDefinitions: new Set(["id", "tenantId", "displayName", "description", "isBuiltIn", "rolePermissions"]),
  defenderRoleAssignments: new Set(["id", "tenantId", "displayName", "description", "roleDefinitionId", "principalIds", "appScopeIds"]),
  defenderCustomAppScopes: new Set(["id", "tenantId", "type", "displayName", "description", "customAttributes"])
};

function inferredContract(document, result) {
  if (!result.schema.valid) {
    const providerBreaking = result.schema.errors.some(error =>
      /^\/data\/defender(?:RoleDefinitions|RoleAssignments|CustomAppScopes)\/\d+\/payload(?:\/|$)/.test(error.path)
      && ["required", "type", "const", "enum"].includes(error.keyword));
    return providerBreaking ? "breaking" : "not-run";
  }

  for (const [collection, knownFields] of Object.entries(knownPayloadFields)) {
    for (const entity of document.data[collection]) {
      if (Object.keys(entity.payload).some(key => !knownFields.has(key))) return "additive";
      if (collection === "defenderRoleDefinitions") {
        for (const permission of entity.payload.rolePermissions) {
          if (Object.keys(permission).some(key => key !== "allowedResourceActions")) return "additive";
        }
      }
    }
  }
  return "compatible";
}

for (const fixture of manifest.fixtures) {
  const document = JSON.parse(readFileSync(join(fixtureRoot, fixture.path), "utf8"));
  const result = validateTenantSnapshotDocument(document);
  const label = `${fixture.case} (${fixture.path})`;

  if (fixture.expected.migration) {
    const expectedMigration = fixture.expected.migration;
    assert.equal(Object.hasOwn(document, "producer"), false, `${label}: raw legacy producer must remain absent`);
    assert.equal(result.migrated, expectedMigration.required, `${label}: migration requirement`);
    assert.deepEqual(result.migrations, [{
      from: expectedMigration.fromSchemaVersion,
      to: expectedMigration.targetSchemaVersion,
      mode: expectedMigration.mode
    }], `${label}: migration record`);
    assert.equal(result.document.schemaVersion, expectedMigration.targetSchemaVersion, `${label}: migrated schema version`);
    assert.equal(result.document.status, "partial", `${label}: migrated document must remain review-only`);
    assert.equal(result.document.producer.normalizerVersion, "legacy-snapshot-1.1@1", `${label}: migrated producer provenance`);
    assert.ok(result.diagnostics.some(diagnostic => diagnostic.code === "legacy-snapshot-review-only"), `${label}: migration warning`);
  } else {
    assert.match(document.producer?.name || "", /\S/, `${label}: producer name`);
    assert.match(document.producer?.release || "", /\S/, `${label}: producer release`);
    assert.match(document.producer?.normalizerVersion || "", /\S/, `${label}: normalizer version`);
    assert.equal(result.migrated, false, `${label}: unexpected migration`);
    assert.deepEqual(result.migrations, [], `${label}: unexpected migration record`);
  }

  assert.equal(result.schema.valid, fixture.expected.schema === "valid", `${label}: schema outcome`);

  if (fixture.expected.semantic === "not-run") {
    assert.equal(result.semantics, null, `${label}: semantic validation must be gated by schema validation`);
  } else {
    assert.ok(result.semantics, `${label}: semantic validation result missing`);
    assert.equal(result.semantics.valid, fixture.expected.semantic.startsWith("valid"), `${label}: semantic outcome`);
  }

  if (fixture.expected.authority === "authoritative") {
    assert.equal(result.authoritative, true, `${label}: authority outcome`);
  } else {
    assert.equal(result.authoritative, false, `${label}: authority outcome`);
  }
  assert.deepEqual(result.authoritativeCollections, fixture.expected.authoritativeCollections, `${label}: authoritative collections`);

  for (const diagnosticCode of fixture.expected.diagnosticCodes || []) {
    assert.ok(
      result.diagnostics.some(diagnostic => diagnostic.code === diagnosticCode),
      `${label}: expected diagnostic ${diagnosticCode}`
    );
  }

  assert.equal(inferredContract(document, result), fixture.expected.contract, `${label}: contract classification`);
}

console.log(`tenant snapshot fixture corpus ok: ${manifest.fixtures.length} cases`);

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import { assessImportDocument } from "../src/app/node-import-trust.mjs";
import { assessTenantCapabilityPreflight } from "../src/domain/tenant-capability-preflight.mjs";
import { createTenantSupportBundle } from "../src/domain/tenant-support-bundle.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const repoRoot = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const schema = JSON.parse(readFileSync(join(repoRoot, "schemas/tenant-support-bundle.schema.json"), "utf8"));
const original = JSON.parse(readFileSync(join(repoRoot, "fixtures/tenant-snapshots/valid/complete-canonical.json"), "utf8"));
const snapshot = withRecomputedTenantSnapshotContentHash(original);
const assessment = await assessImportDocument(snapshot, {
  maxAgeMs: 365 * 24 * 60 * 60 * 1000,
  externallyTrusted: false,
  allowDeletionAuthority: false
});
const preflight = assessTenantCapabilityPreflight({ snapshot, assessment, cloud: "global", connector: "file-snapshot" });
const sha256 = value => createHash("sha256").update(value, "utf8").digest("hex");

const first = await createTenantSupportBundle({ snapshot, assessment, preflight, applicationRelease: "0.3.0", sha256 });
const second = await createTenantSupportBundle({ snapshot, assessment, preflight, applicationRelease: "0.3.0", sha256 });
assert.deepEqual(second, first, "support metadata must be deterministic for the same assessed snapshot");

const ajv = new Ajv2020({ allErrors: true, strict: true });
addFormats(ajv, { mode: "full" });
assert.equal(ajv.validate(schema, first), true, JSON.stringify(ajv.errors, null, 2));
assert.equal(first.profile.supportMatrixVersion, preflight.profile.supportMatrixVersion);
assert.equal(first.privacy.directTenantIdentifiersIncluded, false);
assert.equal(first.privacy.rawActionTextIncluded, false);
assert.deepEqual(first.unknownActions.exposed, [], "share-safe bundles must redact exact unknown action text by default");
assert.equal(first.sources[0].endpointTemplate, "/rolemanagement/defender");
assert.equal(first.sources[1].endpointTemplate, "/directoryobjects/getbyids");
assert.ok(first.contractShapes.defenderRoleDefinitions.paths.some(entry => entry.path === "/rolePermissions/*/allowedResourceActions/*"));

const serialized = JSON.stringify(first);
for (const forbidden of [
  snapshot.tenant.id,
  snapshot.tenant.displayName,
  ...snapshot.tenant.verifiedDomains,
  ...snapshot.sources.flatMap(source => source.requestIds),
  ...snapshot.data.principals.flatMap(entity => [entity.sourceId, entity.payload.displayName, entity.payload.userPrincipalName].filter(Boolean))
]) {
  assert.equal(serialized.includes(forbidden), false, `support bundle leaked ${forbidden}`);
}

const hostile = structuredClone(snapshot);
hostile.data.principals[0].payload[hostile.tenant.displayName] = "must never be copied";
hostile.data.defenderCustomAppScopes[0].payload.customAttributes = {
  jane_doe: "must never be copied",
  customerSpecificProjectFalcon: true,
  "employee-4711": 4711,
  "88888888-8888-4888-8888-888888888888": "must never be copied",
  "mara.hoffmann@nordlicht.example": "must never be copied"
};
hostile.data.defenderRoleDefinitions[0].payload.rolePermissions[0].allowedResourceActions.push("administrator@contoso.example");
hostile.data.defenderRoleDefinitions[0].payload.rolePermissions[0].allowedResourceActions.push("microsoft.xdr/customerprojectfalcon/private/read");
const assessedHostile = withRecomputedTenantSnapshotContentHash(hostile);
const hostileAssessment = await assessImportDocument(assessedHostile, {
  maxAgeMs: 365 * 24 * 60 * 60 * 1000,
  externallyTrusted: false,
  allowDeletionAuthority: false
});
assert.equal(hostileAssessment.valid, true);
const hostilePreflight = assessTenantCapabilityPreflight({ snapshot: assessedHostile, assessment: hostileAssessment, cloud: "global", connector: "file-snapshot" });
const hostileBundle = await createTenantSupportBundle({ snapshot: assessedHostile, assessment: hostileAssessment, preflight: hostilePreflight, applicationRelease: "0.3.0", sha256 });
assert.equal(JSON.stringify(hostileBundle).includes(hostile.tenant.displayName), false);
assert.ok(hostileBundle.contractShapes.principals.redactedFieldNames > 0);
assert.ok(hostileBundle.unknownActions.redactedCount > 0);
assert.equal(JSON.stringify(hostileBundle).includes("customerprojectfalcon"), false);
const hostileSerialized = JSON.stringify(hostileBundle);
for (const forbiddenFieldName of [
  "jane_doe",
  "customerSpecificProjectFalcon",
  "employee-4711",
  "88888888-8888-4888-8888-888888888888",
  "mara.hoffmann@nordlicht.example"
]) {
  assert.equal(hostileSerialized.includes(forbiddenFieldName), false, `support bundle leaked field name ${forbiddenFieldName}`);
}
const redactedCustomAttributes = hostileBundle.contractShapes.defenderCustomAppScopes.paths
  .find(entry => entry.path === "/customAttributes/{redacted-field}");
assert.deepEqual(redactedCustomAttributes, {
  path: "/customAttributes/{redacted-field}",
  types: ["boolean", "number", "string"],
  observations: 5
});
assert.ok(hostileBundle.contractShapes.defenderCustomAppScopes.redactedFieldNames >= 5);

const unassessedActionBundle = await createTenantSupportBundle({
  snapshot: assessedHostile,
  assessment: hostileAssessment,
  preflight: hostilePreflight,
  applicationRelease: "0.3.0",
  includeUnassessedActionText: true,
  sha256
});
assert.equal(ajv.validate(schema, unassessedActionBundle), true, JSON.stringify(ajv.errors, null, 2));
assert.equal(unassessedActionBundle.privacy.classification, "untrusted-self-attested-action-metadata");
assert.equal(unassessedActionBundle.privacy.directTenantIdentifiersIncluded, "not-assessed");
assert.equal(unassessedActionBundle.privacy.entityValuesIncluded, true);
assert.equal(unassessedActionBundle.privacy.rawActionTextIncluded, true);
assert.ok(unassessedActionBundle.unknownActions.exposed.includes("microsoft.xdr/customerprojectfalcon/private/read"));

const hostileDiagnosticBundle = await createTenantSupportBundle({
  snapshot: assessedHostile,
  assessment: {
    ...hostileAssessment,
    diagnostics: [{
      code: "schema.additional-property",
      severity: "warning",
      path: "/data/defenderCustomAppScopes/0/payload/customAttributes/jane_doe"
    }]
  },
  preflight: hostilePreflight,
  applicationRelease: "0.3.0",
  sha256
});
assert.equal(JSON.stringify(hostileDiagnosticBundle).includes("jane_doe"), false);
assert.equal(
  hostileDiagnosticBundle.diagnostics[0].path,
  "/data/defenderCustomAppScopes/*/payload/customAttributes/{redacted-field}"
);

await assert.rejects(
  () => createTenantSupportBundle({
    snapshot,
    assessment: { ...assessment, trust: { ...assessment.trust, integrity: { status: "fail" } } },
    preflight,
    applicationRelease: "0.3.0",
    sha256
  }),
  error => error.code === "support-bundle.untrusted-input"
);

await assert.rejects(
  () => createTenantSupportBundle({
    snapshot,
    assessment,
    preflight: { ...preflight, profile: { ...preflight.profile, supportMatrixVersion: null } },
    applicationRelease: "0.3.0",
    sha256
  }),
  error => error.code === "support-bundle.support-matrix-version-required"
);

const workDirectory = mkdtempSync(join(tmpdir(), "tenant-support-bundle-"));
const inputPath = join(workDirectory, "snapshot.json");
const outputPath = join(workDirectory, "support.json");
writeFileSync(inputPath, `${JSON.stringify(snapshot, null, 2)}\n`);
const cli = join(repoRoot, "scripts/create-tenant-support-bundle.mjs");
const result = spawnSync(process.execPath, [cli, "--input", inputPath, "--output", outputPath], { encoding: "utf8" });
assert.equal(result.status, 0, result.stderr);
const cliBundle = JSON.parse(readFileSync(outputPath, "utf8"));
assert.equal(ajv.validate(schema, cliBundle), true, JSON.stringify(ajv.errors, null, 2));
assert.equal(statSync(outputPath).mode & 0o777, 0o600, "support output must be owner-only");
assert.equal(cliBundle.privacy.rawActionTextIncluded, false);

const rawOutputPath = join(workDirectory, "support-with-action-text.json");
const rawResult = spawnSync(process.execPath, [
  cli,
  "--input", inputPath,
  "--output", rawOutputPath,
  "--include-unassessed-action-text"
], { encoding: "utf8" });
assert.equal(rawResult.status, 0, rawResult.stderr);
const rawCliBundle = JSON.parse(readFileSync(rawOutputPath, "utf8"));
assert.equal(ajv.validate(schema, rawCliBundle), true, JSON.stringify(ajv.errors, null, 2));
assert.equal(rawCliBundle.privacy.classification, "untrusted-self-attested-action-metadata");
assert.equal(rawCliBundle.privacy.rawActionTextIncluded, true);

const corruptPath = join(workDirectory, "corrupt.json");
const corrupt = structuredClone(snapshot);
corrupt.contentHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
writeFileSync(corruptPath, `${JSON.stringify(corrupt)}\n`);
const rejected = spawnSync(process.execPath, [cli, "--input", corruptPath, "--output", join(workDirectory, "rejected.json")], { encoding: "utf8" });
assert.equal(rejected.status, 1);
assert.match(rejected.stderr, /integrity/u);

const badProfile = spawnSync(process.execPath, [cli, "--input", inputPath, "--output", join(workDirectory, "bad.json"), "--cloud", "private"], { encoding: "utf8" });
assert.equal(badProfile.status, 2);

console.log("tenant support bundle tests ok");

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import {
  TENANT_CLOUD_PROFILES,
  TENANT_CONNECTOR_PROFILES,
  TENANT_SUPPORT_MATRIX,
  TENANT_SUPPORT_MATRIX_API_VERSION,
  validateTenantSupportMatrix
} from "../src/domain/tenant-support-matrix.mjs";
import {
  TENANT_CLOUD_PROFILES as PREFLIGHT_CLOUD_PROFILES,
  TENANT_CONNECTOR_PROFILES as PREFLIGHT_CONNECTOR_PROFILES,
  TENANT_SUPPORT_MATRIX as PREFLIGHT_SUPPORT_MATRIX
} from "../src/domain/tenant-capability-preflight.mjs";
import { parseJsonRejectingDuplicateKeys } from "../src/infrastructure/importers/strict-json.mjs";

const definitionText = readFileSync(new URL("../definitions/tenant-support-matrix.v1.json", import.meta.url), "utf8");
const schema = JSON.parse(readFileSync(new URL("../schemas/tenant-support-matrix.schema.json", import.meta.url), "utf8"));
const definition = parseJsonRejectingDuplicateKeys(definitionText);

const ajv = new Ajv2020({ allErrors: true, strict: true });
addFormats(ajv, { mode: "full" });
assert.equal(ajv.validate(schema, definition), true, JSON.stringify(ajv.errors, null, 2));

assert.equal(TENANT_SUPPORT_MATRIX_API_VERSION, "1.0.0");
assert.deepEqual(validateTenantSupportMatrix(definition), { valid: true, diagnostics: [] });
assert.equal(Object.isFrozen(TENANT_SUPPORT_MATRIX), true);
assert.equal(Object.isFrozen(TENANT_SUPPORT_MATRIX.clouds), true);
assert.equal(Object.isFrozen(TENANT_SUPPORT_MATRIX.clouds[0]), true);
assert.equal(Object.isFrozen(TENANT_CLOUD_PROFILES), true);
assert.equal(Object.isFrozen(TENANT_CONNECTOR_PROFILES), true);
assert.equal(Object.getPrototypeOf(TENANT_CLOUD_PROFILES), null, "unknown profile keys must not resolve through Object.prototype");
assert.equal(Object.getPrototypeOf(TENANT_CONNECTOR_PROFILES), null, "unknown profile keys must not resolve through Object.prototype");

assert.deepEqual(
  Object.fromEntries(TENANT_SUPPORT_MATRIX.clouds.map(profile => [profile.id, profile.maturity])),
  { global: "supported", usgov: "experimental", dod: "experimental", china: "experimental" },
  "sovereign clouds must remain explicitly experimental until separately qualified"
);
assert.deepEqual(
  Object.fromEntries(TENANT_SUPPORT_MATRIX.connectors.map(profile => [profile.id, profile.maturity])),
  {
    "file-snapshot": "supported",
    "portal-csv": "limited",
    "powershell-collector": "preview",
    "connected-node": "preview"
  },
  "connector maturity must reflect the published runtime contract"
);
assert.deepEqual(
  Object.fromEntries(TENANT_SUPPORT_MATRIX.clouds.map(profile => [profile.id, profile.graphOrigin])),
  {
    global: "https://graph.microsoft.com",
    usgov: "https://graph.microsoft.us",
    dod: "https://dod-graph.microsoft.us",
    china: "https://microsoftgraph.chinacloudapi.cn"
  }
);
assert.deepEqual(TENANT_SUPPORT_MATRIX.defaults, { cloud: "global", connector: "file-snapshot" });

assert.equal(PREFLIGHT_SUPPORT_MATRIX, TENANT_SUPPORT_MATRIX, "preflight must consume the validated embedded matrix");
assert.equal(PREFLIGHT_CLOUD_PROFILES, TENANT_CLOUD_PROFILES);
assert.equal(PREFLIGHT_CONNECTOR_PROFILES, TENANT_CONNECTOR_PROFILES);
for (const profile of TENANT_SUPPORT_MATRIX.clouds) assert.equal(TENANT_CLOUD_PROFILES[profile.id], profile);
for (const profile of TENANT_SUPPORT_MATRIX.connectors) assert.equal(TENANT_CONNECTOR_PROFILES[profile.id], profile);

const duplicateCloud = structuredClone(definition);
duplicateCloud.clouds.push(structuredClone(duplicateCloud.clouds[0]));
assert.ok(validateTenantSupportMatrix(duplicateCloud).diagnostics.some(item => item.code === "support-matrix.profile-id-duplicate"));

const unresolvedDefault = structuredClone(definition);
unresolvedDefault.defaults.connector = "missing-connector";
assert.ok(validateTenantSupportMatrix(unresolvedDefault).diagnostics.some(item => item.code === "support-matrix.default-connector-unresolved"));

const unsafeOrigin = structuredClone(definition);
unsafeOrigin.clouds[0].graphOrigin = "https://graph.microsoft.com/v1.0?tenant=secret";
assert.ok(validateTenantSupportMatrix(unsafeOrigin).diagnostics.some(item => item.code === "support-matrix.graph-origin-invalid"));

const unsupportedMaturity = structuredClone(definition);
unsupportedMaturity.connectors[0].maturity = "generally-available";
assert.ok(validateTenantSupportMatrix(unsupportedMaturity).diagnostics.some(item => item.code === "support-matrix.maturity-invalid"));

const impossibleReviewDate = structuredClone(definition);
impossibleReviewDate.reviewedAt = "2026-02-30";
assert.ok(validateTenantSupportMatrix(impossibleReviewDate).diagnostics.some(item => item.code === "support-matrix.review-date-invalid"));

const unexpectedField = structuredClone(definition);
unexpectedField.clouds[0].tokenAudience = "https://graph.microsoft.com";
assert.ok(validateTenantSupportMatrix(unexpectedField).diagnostics.some(item => item.code === "support-matrix.unexpected-field"));

console.log(`tenant support matrix tests ok: ${TENANT_SUPPORT_MATRIX.clouds.length} clouds · ${TENANT_SUPPORT_MATRIX.connectors.length} connectors`);

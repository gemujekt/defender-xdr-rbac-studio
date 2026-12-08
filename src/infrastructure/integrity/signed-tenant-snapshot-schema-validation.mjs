import { readFileSync } from "node:fs";

import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

export const SIGNED_TENANT_SNAPSHOT_SCHEMA_VALIDATION_API_VERSION = "1.0.0";

const tenantSnapshotSchema = JSON.parse(readFileSync(
  new URL("../../../schemas/tenant-snapshot.schema.json", import.meta.url),
  "utf8"
));
const signedEnvelopeSchema = JSON.parse(readFileSync(
  new URL("../../../schemas/signed-tenant-snapshot-envelope.schema.json", import.meta.url),
  "utf8"
));

export const SIGNED_TENANT_SNAPSHOT_SCHEMA_ID = signedEnvelopeSchema.$id;

const ajv = new Ajv2020({ allErrors: true, strict: true, validateFormats: true });
addFormats(ajv, { mode: "full" });
ajv.addSchema(tenantSnapshotSchema);
const validateEnvelope = ajv.compile(signedEnvelopeSchema);

const pointerToken = value => String(value).replaceAll("~", "~0").replaceAll("/", "~1");

function errorPath(error) {
  if (error.keyword === "required") {
    return `${error.instancePath}/${pointerToken(error.params.missingProperty)}`;
  }
  if (error.keyword === "additionalProperties") {
    return `${error.instancePath}/${pointerToken(error.params.additionalProperty)}`;
  }
  return error.instancePath;
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
  }
  return value;
}

function normalizeErrors(errors = []) {
  return errors.map(error => ({
    severity: "error",
    phase: "schema",
    code: `schema.${error.keyword}`,
    keyword: error.keyword,
    instancePath: error.instancePath,
    path: errorPath(error),
    schemaPath: error.schemaPath,
    params: canonical(error.params),
    message: error.message || "Signed snapshot envelope JSON Schema validation failed"
  })).sort((left, right) => {
    const leftKey = JSON.stringify([left.path, left.keyword, left.schemaPath, left.params, left.message]);
    const rightKey = JSON.stringify([right.path, right.keyword, right.schemaPath, right.params, right.message]);
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
  });
}

export function validateSignedTenantSnapshotEnvelopeSchema(envelope) {
  const valid = validateEnvelope(envelope);
  return {
    apiVersion: SIGNED_TENANT_SNAPSHOT_SCHEMA_VALIDATION_API_VERSION,
    contract: "signed-tenant-snapshot-envelope",
    schemaId: SIGNED_TENANT_SNAPSHOT_SCHEMA_ID,
    valid,
    errors: valid ? [] : normalizeErrors(validateEnvelope.errors)
  };
}

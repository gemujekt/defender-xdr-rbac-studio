import { readFileSync } from "node:fs";

import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

export const EVIDENCE_BUNDLE_SCHEMA_VALIDATION_API_VERSION = "1.0.0";

const findingReviewSchema = JSON.parse(readFileSync(
  new URL("../../../schemas/finding-review.schema.json", import.meta.url),
  "utf8"
));
const evidenceBundleSchema = JSON.parse(readFileSync(
  new URL("../../../schemas/evidence-bundle.schema.json", import.meta.url),
  "utf8"
));
const signedEnvelopeSchema = JSON.parse(readFileSync(
  new URL("../../../schemas/signed-evidence-bundle-envelope.schema.json", import.meta.url),
  "utf8"
));

export const EVIDENCE_BUNDLE_SCHEMA_ID = evidenceBundleSchema.$id;
export const SIGNED_EVIDENCE_BUNDLE_ENVELOPE_SCHEMA_ID = signedEnvelopeSchema.$id;

const ajv = new Ajv2020({ allErrors: true, strict: true, validateFormats: true });
addFormats(ajv, { mode: "full" });
ajv.addSchema(findingReviewSchema);
ajv.addSchema(evidenceBundleSchema);
const validateBundle = ajv.getSchema(EVIDENCE_BUNDLE_SCHEMA_ID);
const validateSignedEnvelope = ajv.compile(signedEnvelopeSchema);

const pointerToken = value => String(value).replaceAll("~", "~0").replaceAll("/", "~1");

function errorPath(error) {
  if (error.keyword === "required") return `${error.instancePath}/${pointerToken(error.params.missingProperty)}`;
  if (error.keyword === "additionalProperties") return `${error.instancePath}/${pointerToken(error.params.additionalProperty)}`;
  return error.instancePath;
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
  }
  return value;
}

function normalizeErrors(errors = [], contract) {
  return errors.map(error => ({
    severity: "error",
    phase: "schema",
    code: `schema.${error.keyword}`,
    contract,
    keyword: error.keyword,
    instancePath: error.instancePath,
    path: errorPath(error),
    schemaPath: error.schemaPath,
    params: canonical(error.params),
    message: error.message || `${contract} JSON Schema validation failed`
  })).sort((left, right) => {
    const leftKey = JSON.stringify([left.path, left.keyword, left.schemaPath, left.params, left.message]);
    const rightKey = JSON.stringify([right.path, right.keyword, right.schemaPath, right.params, right.message]);
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
  });
}

function result(validator, document, contract, schemaId) {
  const valid = validator(document);
  return {
    apiVersion: EVIDENCE_BUNDLE_SCHEMA_VALIDATION_API_VERSION,
    contract,
    schemaId,
    valid,
    errors: valid ? [] : normalizeErrors(validator.errors, contract)
  };
}

export function validateEvidenceBundleSchema(bundle) {
  return result(validateBundle, bundle, "evidence-bundle", EVIDENCE_BUNDLE_SCHEMA_ID);
}

export function validateSignedEvidenceBundleEnvelopeSchema(envelope) {
  return result(
    validateSignedEnvelope,
    envelope,
    "signed-evidence-bundle-envelope",
    SIGNED_EVIDENCE_BUNDLE_ENVELOPE_SCHEMA_ID
  );
}

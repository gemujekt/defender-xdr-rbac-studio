import {
  evidenceBundleSchemaId,
  signedEvidenceBundleEnvelopeSchemaId,
  validateEvidenceBundleSchema as validateEvidenceBundleSchemaCompiled,
  validateSignedEvidenceBundleEnvelopeSchema as validateSignedEvidenceBundleEnvelopeSchemaCompiled
} from "virtual:defender-rbac-import-schema-validators";

export const EVIDENCE_BUNDLE_BROWSER_SCHEMA_VALIDATION_API_VERSION = "1.0.0";

const pointerToken = value => String(value).replaceAll("~", "~0").replaceAll("/", "~1");

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
  }
  return value;
}

function errorPath(error) {
  if (error.keyword === "required") return `${error.instancePath}/${pointerToken(error.params.missingProperty)}`;
  if (error.keyword === "additionalProperties") return `${error.instancePath}/${pointerToken(error.params.additionalProperty)}`;
  return error.instancePath;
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
  })).sort((left, right) => JSON.stringify([
    left.path, left.keyword, left.schemaPath, left.params, left.message
  ]).localeCompare(JSON.stringify([
    right.path, right.keyword, right.schemaPath, right.params, right.message
  ])));
}

function result(validator, document, contract, schemaId) {
  const valid = validator(document);
  return {
    apiVersion: EVIDENCE_BUNDLE_BROWSER_SCHEMA_VALIDATION_API_VERSION,
    contract,
    schemaId,
    valid,
    errors: valid ? [] : normalizeErrors(validator.errors, contract)
  };
}

export function validateEvidenceBundleSchemaBrowser(bundle) {
  return result(validateEvidenceBundleSchemaCompiled, bundle, "evidence-bundle", evidenceBundleSchemaId);
}

export function validateSignedEvidenceBundleEnvelopeSchemaBrowser(envelope) {
  return result(
    validateSignedEvidenceBundleEnvelopeSchemaCompiled,
    envelope,
    "signed-evidence-bundle-envelope",
    signedEvidenceBundleEnvelopeSchemaId
  );
}

export default Object.freeze({
  apiVersion: EVIDENCE_BUNDLE_BROWSER_SCHEMA_VALIDATION_API_VERSION,
  validateBundle: validateEvidenceBundleSchemaBrowser,
  validateSignedEnvelope: validateSignedEvidenceBundleEnvelopeSchemaBrowser
});

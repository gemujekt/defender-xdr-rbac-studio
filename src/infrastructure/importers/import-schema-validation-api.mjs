import { PROJECT_ENVELOPE_KIND } from "./project-envelope.mjs";

export const IMPORT_SCHEMA_VALIDATION_API_VERSION = "1.1.0";

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
  }
  return value;
}

function pointerToken(value) {
  return String(value).replace(/~/g, "~0").replace(/\//g, "~1");
}

function errorPath(error) {
  if (error.keyword === "required") {
    return `${error.instancePath}/${pointerToken(error.params.missingProperty)}`;
  }
  if (error.keyword === "additionalProperties") {
    return `${error.instancePath}/${pointerToken(error.params.additionalProperty)}`;
  }
  return error.instancePath;
}

function normalizeErrors(errors = []) {
  return errors
    .map(error => ({
      code: `schema.${error.keyword}`,
      keyword: error.keyword,
      instancePath: error.instancePath,
      path: errorPath(error),
      schemaPath: error.schemaPath,
      params: canonical(error.params),
      message: error.message || "JSON Schema validation failed"
    }))
    .sort((left, right) => {
      const leftKey = JSON.stringify([left.path, left.keyword, left.schemaPath, left.params, left.message]);
      const rightKey = JSON.stringify([right.path, right.keyword, right.schemaPath, right.params, right.message]);
      return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
    });
}

function validate(validator, value, { contract, schemaId }) {
  const valid = validator(value);
  return {
    apiVersion: IMPORT_SCHEMA_VALIDATION_API_VERSION,
    contract,
    schemaId,
    valid,
    errors: valid ? [] : normalizeErrors(validator.errors)
  };
}

export function createImportSchemaValidationApi({ validators, projectSchemaId, tenantSnapshotSchemaId }) {
  if (![validators?.project, validators?.projectEnvelope, validators?.tenantSnapshot].every(item => typeof item === "function")) {
    throw new TypeError("Precompiled project, project-envelope and tenant-snapshot validators are required.");
  }
  if (!projectSchemaId || !tenantSnapshotSchemaId) {
    throw new TypeError("Stable project-envelope and tenant-snapshot schema IDs are required.");
  }

  const validateProject = project => validate(validators.project, project, {
    contract: "project",
    schemaId: projectSchemaId
  });
  const validateProjectEnvelope = envelope => validate(validators.projectEnvelope, envelope, {
    contract: "project-envelope",
    schemaId: projectSchemaId
  });
  const validateProjectDocument = document => document?.kind === PROJECT_ENVELOPE_KIND
    ? validateProjectEnvelope(document)
    : validateProject(document);
  const validateTenantSnapshot = snapshot => validate(validators.tenantSnapshot, snapshot, {
    contract: "tenant-snapshot",
    schemaId: tenantSnapshotSchemaId
  });

  return Object.freeze({
    validateProject,
    validateProjectDocument,
    validateProjectEnvelope,
    validateTenantSnapshot
  });
}

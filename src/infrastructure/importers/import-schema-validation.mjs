import { readFileSync } from "node:fs";

import {
  createImportSchemaValidation,
  IMPORT_SCHEMA_VALIDATION_API_VERSION
} from "./import-schema-validation-core.mjs";

export { IMPORT_SCHEMA_VALIDATION_API_VERSION };

function readSchema(relativePath) {
  return JSON.parse(readFileSync(new URL(relativePath, import.meta.url), "utf8"));
}

const validation = createImportSchemaValidation({
  projectEnvelopeSchema: readSchema("../../../schemas/project-envelope.schema.json"),
  tenantSnapshotSchema: readSchema("../../../schemas/tenant-snapshot.schema.json")
});

export const validateProject = validation.validateProject;
export const validateProjectDocument = validation.validateProjectDocument;
export const validateProjectEnvelope = validation.validateProjectEnvelope;
export const validateTenantSnapshot = validation.validateTenantSnapshot;

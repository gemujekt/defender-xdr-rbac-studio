import {
  projectSchemaId,
  tenantSnapshotSchemaId,
  validateProjectEnvelopeSchema,
  validateProjectSchema,
  validateTenantSnapshotSchema
} from "virtual:defender-rbac-import-schema-validators";

import {
  createImportSchemaValidationApi,
  IMPORT_SCHEMA_VALIDATION_API_VERSION
} from "./import-schema-validation-api.mjs";

export { IMPORT_SCHEMA_VALIDATION_API_VERSION };

const validation = createImportSchemaValidationApi({
  projectSchemaId,
  tenantSnapshotSchemaId,
  validators: {
    project: validateProjectSchema,
    projectEnvelope: validateProjectEnvelopeSchema,
    tenantSnapshot: validateTenantSnapshotSchema
  }
});

export const validateProject = validation.validateProject;
export const validateProjectDocument = validation.validateProjectDocument;
export const validateProjectEnvelope = validation.validateProjectEnvelope;
export const validateTenantSnapshot = validation.validateTenantSnapshot;

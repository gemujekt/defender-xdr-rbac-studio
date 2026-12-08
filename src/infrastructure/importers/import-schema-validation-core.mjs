import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import {
  createImportSchemaValidationApi,
  IMPORT_SCHEMA_VALIDATION_API_VERSION
} from "./import-schema-validation-api.mjs";

export { IMPORT_SCHEMA_VALIDATION_API_VERSION };

export function createImportSchemaValidation({ projectEnvelopeSchema, tenantSnapshotSchema }) {
  if (!projectEnvelopeSchema?.$id || !tenantSnapshotSchema?.$id) {
    throw new TypeError("Project-envelope and tenant-snapshot schemas with stable $id values are required.");
  }

  const ajv = new Ajv2020({
    allErrors: true,
    strict: true,
    validateFormats: true
  });
  addFormats(ajv, { mode: "full" });
  ajv.addSchema(projectEnvelopeSchema);
  ajv.addSchema(tenantSnapshotSchema);

  return createImportSchemaValidationApi({
    projectSchemaId: projectEnvelopeSchema.$id,
    tenantSnapshotSchemaId: tenantSnapshotSchema.$id,
    validators: {
    project: ajv.compile({ $ref: `${projectEnvelopeSchema.$id}#/$defs/project` }),
    projectEnvelope: ajv.getSchema(projectEnvelopeSchema.$id),
    tenantSnapshot: ajv.getSchema(tenantSnapshotSchema.$id)
    }
  });
}

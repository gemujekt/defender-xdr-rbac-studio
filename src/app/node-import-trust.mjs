import { createImportTextAssessment, IMPORT_TEXT_ASSESSMENT_API_VERSION } from "../application/import-text-assessment.mjs";
import * as schemaValidation from "../infrastructure/importers/import-schema-validation.mjs";
import { migrateTenantSnapshotDocument } from "../infrastructure/importers/tenant-snapshot-migration.mjs";
import { verifyTenantSnapshotContentHash } from "../infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const assessment = createImportTextAssessment({
  schemaValidation,
  migrateTenantSnapshotDocument,
  verifyTenantSnapshotContentHash
});

export const assessImportText = assessment.assessImportText;
export const assessImportDocument = assessment.assessImportDocument;

export const nodeImportTrust = Object.freeze({
  apiVersion: IMPORT_TEXT_ASSESSMENT_API_VERSION,
  assessImportText,
  assessImportDocument
});

export default nodeImportTrust;

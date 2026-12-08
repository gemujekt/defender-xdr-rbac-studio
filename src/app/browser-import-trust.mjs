import {
  createImportTextAssessment,
  IMPORT_TEXT_ASSESSMENT_API_VERSION
} from "../application/import-text-assessment.mjs";
import * as schemaValidation from "../infrastructure/importers/import-schema-validation-browser.mjs";
import {
  completeTenantSnapshotMigration,
  createLegacyTenantSnapshotMigrationHashBytes,
  prepareTenantSnapshotMigration
} from "../infrastructure/importers/tenant-snapshot-migration-core.mjs";
import { createTenantSnapshotContentHashWebCrypto } from "../infrastructure/integrity/tenant-snapshot-content-hash-webcrypto.mjs";

// `crypto.subtle` is not guaranteed for a directly opened file:// document.
// Resolve the capability only when an import actually needs hashing so the
// read-only SPA and the rest of the bundled runtime can still start safely.
const digestSha256Hex = async bytes => (
  createTenantSnapshotContentHashWebCrypto().digestSha256Hex(bytes)
);

const verifyTenantSnapshotContentHash = async snapshot => (
  createTenantSnapshotContentHashWebCrypto().verifyTenantSnapshotContentHash(snapshot)
);

async function migrateTenantSnapshotDocument(document) {
  const prepared = prepareTenantSnapshotMigration(document);
  if (!prepared.migrated) return prepared;
  const digest = await digestSha256Hex(
    createLegacyTenantSnapshotMigrationHashBytes(prepared.document)
  );
  return completeTenantSnapshotMigration(prepared, `sha256:${digest}`);
}

const assessment = createImportTextAssessment({
  schemaValidation,
  migrateTenantSnapshotDocument,
  verifyTenantSnapshotContentHash
});

export const assessImportText = assessment.assessImportText;
export const assessImportDocument = assessment.assessImportDocument;

export const browserImportTrust = Object.freeze({
  apiVersion: IMPORT_TEXT_ASSESSMENT_API_VERSION,
  assessImportText,
  assessImportDocument
});

if (typeof globalThis === "object" && !globalThis.DefenderRbacImportTrust) {
  Object.defineProperty(globalThis, "DefenderRbacImportTrust", {
    value: browserImportTrust,
    configurable: true,
    enumerable: false,
    writable: false
  });
}

export default browserImportTrust;

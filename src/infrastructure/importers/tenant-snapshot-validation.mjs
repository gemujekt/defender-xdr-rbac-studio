import { validateTenantSnapshotSemantics } from "../../domain/tenant-snapshot-semantics.mjs";
import { validateTenantSnapshot } from "./import-schema-validation.mjs";
import { migrateTenantSnapshotDocument } from "./tenant-snapshot-migration.mjs";

export const TENANT_SNAPSHOT_VALIDATION_API_VERSION = "1.1.0";

const countDiagnostics = diagnostics => diagnostics.reduce((counts, diagnostic) => {
  counts[diagnostic.severity] = (counts[diagnostic.severity] || 0) + 1;
  return counts;
}, { error: 0, warning: 0, info: 0 });

/**
 * Runs the stable snapshot envelope/schema contract before cross-record
 * semantics. Invalid JSON Schema input is fail-closed and is never presented to
 * the semantic validator as if it were a trustworthy document.
 */
export function validateTenantSnapshotDocument(snapshot, options = {}) {
  const migration = options.migrateLegacy === false
    ? { migrated: false, document: snapshot, migrations: [], diagnostics: [] }
    : migrateTenantSnapshotDocument(snapshot);
  const candidate = migration.document;
  const schema = validateTenantSnapshot(candidate);
  if (!schema.valid) {
    const diagnostics = [...migration.diagnostics, ...schema.errors.map(error => ({
      severity: "error",
      phase: "schema",
      code: error.code,
      path: error.path,
      message: error.message,
      details: {
        keyword: error.keyword,
        schemaPath: error.schemaPath,
        params: error.params
      }
    }))];
    return {
      apiVersion: TENANT_SNAPSHOT_VALIDATION_API_VERSION,
      valid: false,
      authoritative: false,
      authoritativeCollections: [],
      counts: countDiagnostics(diagnostics),
      diagnostics,
      migrated: migration.migrated,
      migrations: migration.migrations,
      document: candidate,
      schema,
      semantics: null
    };
  }

  const semantics = validateTenantSnapshotSemantics(candidate, options);
  const diagnostics = [...migration.diagnostics, ...semantics.diagnostics.map(diagnostic => ({
    ...diagnostic,
    phase: "semantic"
  }))];
  return {
    apiVersion: TENANT_SNAPSHOT_VALIDATION_API_VERSION,
    valid: semantics.valid,
    authoritative: semantics.authoritative,
    authoritativeCollections: semantics.authoritativeCollections,
    counts: countDiagnostics(diagnostics),
    diagnostics,
    migrated: migration.migrated,
    migrations: migration.migrations,
    document: candidate,
    schema,
    semantics
  };
}

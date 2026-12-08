import { createHash } from "node:crypto";

import {
  completeTenantSnapshotMigration,
  createLegacyTenantSnapshotMigrationHashBytes,
  isLegacyTenantSnapshot,
  LEGACY_TENANT_SNAPSHOT_SCHEMA_VERSION,
  prepareTenantSnapshotMigration,
  TENANT_SNAPSHOT_KIND,
  TENANT_SNAPSHOT_SCHEMA_VERSION
} from "./tenant-snapshot-migration-core.mjs";

export {
  isLegacyTenantSnapshot,
  LEGACY_TENANT_SNAPSHOT_SCHEMA_VERSION,
  TENANT_SNAPSHOT_KIND,
  TENANT_SNAPSHOT_SCHEMA_VERSION
};

/**
 * Converts the previously emitted 1.1 project-coupled snapshot envelope into a
 * review-only 1.0 snapshot. The migrated document is deliberately partial and
 * therefore can never authorize deletions or advance a complete baseline.
 */
export function migrateTenantSnapshotDocument(document) {
  const prepared = prepareTenantSnapshotMigration(document);
  if (!prepared.migrated) return prepared;
  const digest = createHash("sha256")
    .update(createLegacyTenantSnapshotMigrationHashBytes(prepared.document))
    .digest("hex");
  return completeTenantSnapshotMigration(prepared, `sha256:${digest}`);
}

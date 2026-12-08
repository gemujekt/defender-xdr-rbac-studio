import { createHash } from "node:crypto";

import {
  compareTenantSnapshotContentHashes,
  copySnapshotWithoutContentHash,
  createTenantSnapshotContentHashBytes,
  createTenantSnapshotContentHashPayload,
  failedTenantSnapshotContentHashResult,
  hasValidTenantSnapshotContentHashFormat,
  invalidTenantSnapshotContentHashFormatResult,
  readDeclaredTenantSnapshotContentHash,
  TENANT_SNAPSHOT_CONTENT_HASH_ALGORITHM,
  TENANT_SNAPSHOT_CONTENT_HASH_API_VERSION,
  TENANT_SNAPSHOT_CONTENT_HASH_PROFILE
} from "./tenant-snapshot-content-hash-core.mjs";

export {
  createTenantSnapshotContentHashPayload,
  TENANT_SNAPSHOT_CONTENT_HASH_ALGORITHM,
  TENANT_SNAPSHOT_CONTENT_HASH_API_VERSION,
  TENANT_SNAPSHOT_CONTENT_HASH_PROFILE
};

/** Hashes the RFC-8785 canonical snapshot, excluding its self-referential contentHash field. */
export function computeTenantSnapshotContentHash(snapshot) {
  return `sha256:${createHash("sha256").update(createTenantSnapshotContentHashBytes(snapshot)).digest("hex")}`;
}

export function withRecomputedTenantSnapshotContentHash(snapshot) {
  const contentHash = computeTenantSnapshotContentHash(snapshot);
  return { ...copySnapshotWithoutContentHash(snapshot), contentHash };
}

export function verifyTenantSnapshotContentHash(snapshot) {
  let actualHash;
  try {
    actualHash = readDeclaredTenantSnapshotContentHash(snapshot);
    if (!hasValidTenantSnapshotContentHashFormat(actualHash)) return invalidTenantSnapshotContentHashFormatResult(actualHash);

    const expectedHash = computeTenantSnapshotContentHash(snapshot);
    return compareTenantSnapshotContentHashes(actualHash, expectedHash);
  } catch (error) {
    return failedTenantSnapshotContentHashResult(error, actualHash);
  }
}

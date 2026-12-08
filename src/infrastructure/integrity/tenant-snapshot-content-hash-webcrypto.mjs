import {
  compareTenantSnapshotContentHashes,
  copySnapshotWithoutContentHash,
  createTenantSnapshotContentHashBytes,
  failedTenantSnapshotContentHashResult,
  formatTenantSnapshotSha256Digest,
  hasValidTenantSnapshotContentHashFormat,
  invalidTenantSnapshotContentHashFormatResult,
  readDeclaredTenantSnapshotContentHash,
  TENANT_SNAPSHOT_CONTENT_HASH_ALGORITHM
} from "./tenant-snapshot-content-hash-core.mjs";

function resolveSubtleCrypto(subtle) {
  const value = subtle ?? globalThis.crypto?.subtle;
  if (!value || typeof value.digest !== "function") {
    throw new TypeError("Web Crypto SubtleCrypto.digest is required for tenant snapshot hashing");
  }
  return value;
}

export function createTenantSnapshotContentHashWebCrypto(options = {}) {
  const subtle = resolveSubtleCrypto(options.subtle);

  const digestSha256Hex = async bytes => {
    if (!(bytes instanceof ArrayBuffer) && !ArrayBuffer.isView(bytes)) {
      throw new TypeError("SHA-256 input must be an ArrayBuffer or a typed-array view");
    }
    const digest = await subtle.digest(TENANT_SNAPSHOT_CONTENT_HASH_ALGORITHM, bytes);
    return formatTenantSnapshotSha256Digest(digest).slice("sha256:".length);
  };

  const computeTenantSnapshotContentHash = async snapshot => {
    const digest = await subtle.digest(
      TENANT_SNAPSHOT_CONTENT_HASH_ALGORITHM,
      createTenantSnapshotContentHashBytes(snapshot)
    );
    return formatTenantSnapshotSha256Digest(digest);
  };

  const withRecomputedTenantSnapshotContentHash = async snapshot => ({
    ...copySnapshotWithoutContentHash(snapshot),
    contentHash: await computeTenantSnapshotContentHash(snapshot)
  });

  const verifyTenantSnapshotContentHash = async snapshot => {
    let actualHash;
    try {
      actualHash = readDeclaredTenantSnapshotContentHash(snapshot);
      if (!hasValidTenantSnapshotContentHashFormat(actualHash)) {
        return invalidTenantSnapshotContentHashFormatResult(actualHash);
      }
      const expectedHash = await computeTenantSnapshotContentHash(snapshot);
      return compareTenantSnapshotContentHashes(actualHash, expectedHash);
    } catch (error) {
      return failedTenantSnapshotContentHashResult(error, actualHash);
    }
  };

  return Object.freeze({
    digestSha256Hex,
    computeTenantSnapshotContentHash,
    withRecomputedTenantSnapshotContentHash,
    verifyTenantSnapshotContentHash
  });
}

export async function computeTenantSnapshotContentHash(snapshot, options = {}) {
  return createTenantSnapshotContentHashWebCrypto(options).computeTenantSnapshotContentHash(snapshot);
}

export async function withRecomputedTenantSnapshotContentHash(snapshot, options = {}) {
  return createTenantSnapshotContentHashWebCrypto(options).withRecomputedTenantSnapshotContentHash(snapshot);
}

export async function verifyTenantSnapshotContentHash(snapshot, options = {}) {
  return createTenantSnapshotContentHashWebCrypto(options).verifyTenantSnapshotContentHash(snapshot);
}

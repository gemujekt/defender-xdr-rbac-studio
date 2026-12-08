import { canonicalizeJson } from "./canonical-json.mjs";

export const TENANT_SNAPSHOT_CONTENT_HASH_API_VERSION = "1.0.0";
export const TENANT_SNAPSHOT_CONTENT_HASH_ALGORITHM = "SHA-256";
export const TENANT_SNAPSHOT_CONTENT_HASH_PROFILE = "defender-rbac-tenant-snapshot-content-v1";
export const TENANT_SNAPSHOT_CONTENT_HASH_PATTERN = /^sha256:[a-f0-9]{64}$/u;

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;

export function copySnapshotWithoutContentHash(snapshot) {
  if (!asRecord(snapshot)) {
    throw new TypeError("Tenant snapshot content hashing expects a JSON object");
  }

  const copy = Object.create(null);
  for (const key of Reflect.ownKeys(snapshot)) {
    if (key === "contentHash") continue;
    if (typeof key === "symbol") {
      throw new TypeError("Tenant snapshot content hashing rejects symbol properties");
    }
    const descriptor = Object.getOwnPropertyDescriptor(snapshot, key);
    if (!descriptor || !("value" in descriptor) || descriptor.enumerable !== true) {
      throw new TypeError(`Tenant snapshot property ${key} must be an enumerable data property`);
    }
    copy[key] = descriptor.value;
  }
  return copy;
}

export function createTenantSnapshotContentHashPayload(snapshot) {
  return {
    context: TENANT_SNAPSHOT_CONTENT_HASH_PROFILE,
    snapshot: copySnapshotWithoutContentHash(snapshot)
  };
}

export function createTenantSnapshotContentHashBytes(snapshot) {
  return new TextEncoder().encode(canonicalizeJson(createTenantSnapshotContentHashPayload(snapshot)));
}

export function formatTenantSnapshotSha256Digest(digest) {
  let bytes;
  if (typeof digest === "string") {
    if (!/^[a-f0-9]{64}$/u.test(digest)) throw new TypeError("SHA-256 digest must contain 64 lowercase hexadecimal characters");
    return `sha256:${digest}`;
  }
  if (digest instanceof ArrayBuffer) {
    bytes = new Uint8Array(digest);
  } else if (ArrayBuffer.isView(digest)) {
    bytes = new Uint8Array(digest.buffer, digest.byteOffset, digest.byteLength);
  } else {
    throw new TypeError("SHA-256 digest must be hexadecimal text, an ArrayBuffer, or a typed-array view");
  }
  if (bytes.byteLength !== 32) throw new TypeError("SHA-256 digest must contain exactly 32 bytes");
  return `sha256:${[...bytes].map(byte => byte.toString(16).padStart(2, "0")).join("")}`;
}

export function readDeclaredTenantSnapshotContentHash(snapshot) {
  const descriptor = asRecord(snapshot)
    ? Object.getOwnPropertyDescriptor(snapshot, "contentHash")
    : undefined;
  return descriptor && "value" in descriptor && descriptor.enumerable === true
    ? descriptor.value
    : undefined;
}

export function invalidTenantSnapshotContentHashFormatResult(actualHash) {
  return {
    valid: false,
    actualHash: typeof actualHash === "string" ? actualHash : null,
    expectedHash: null,
    diagnostics: [{
      severity: "error",
      code: "content-hash.invalid-format",
      path: "/contentHash",
      message: "contentHash must use the lowercase sha256:<64 hex characters> format"
    }]
  };
}

export function compareTenantSnapshotContentHashes(actualHash, expectedHash) {
  if (actualHash !== expectedHash) {
    return {
      valid: false,
      actualHash,
      expectedHash,
      diagnostics: [{
        severity: "error",
        code: "content-hash.mismatch",
        path: "/contentHash",
        message: "contentHash does not match the canonical tenant snapshot content",
        details: { actualHash, expectedHash }
      }]
    };
  }
  return { valid: true, actualHash, expectedHash, diagnostics: [] };
}

export function failedTenantSnapshotContentHashResult(error, actualHash) {
  return {
    valid: false,
    actualHash: typeof actualHash === "string" ? actualHash : null,
    expectedHash: null,
    diagnostics: [{
      severity: "error",
      code: error?.code || "content-hash.canonicalization-failed",
      path: error?.path || "",
      message: error?.message || "Tenant snapshot canonicalization failed"
    }]
  };
}

export function hasValidTenantSnapshotContentHashFormat(value) {
  return typeof value === "string" && TENANT_SNAPSHOT_CONTENT_HASH_PATTERN.test(value);
}

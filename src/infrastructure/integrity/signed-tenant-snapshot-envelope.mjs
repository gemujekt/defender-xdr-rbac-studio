import { sign as cryptoSign, verify as cryptoVerify } from "node:crypto";

import { validateTenantSnapshot } from "../importers/import-schema-validation.mjs";
import { validateTenantSnapshotDocument } from "../importers/tenant-snapshot-validation.mjs";
import { CANONICAL_JSON_ALGORITHM, canonicalizeJsonBytes } from "./canonical-json.mjs";
import {
  deriveEd25519KeyId,
  ED25519_SIGNATURE_ALGORITHM,
  importEd25519PrivateKey,
  importEd25519PublicKey
} from "./ed25519-key-material.mjs";
import {
  computeTenantSnapshotContentHash,
  verifyTenantSnapshotContentHash,
  withRecomputedTenantSnapshotContentHash
} from "./tenant-snapshot-content-hash.mjs";
import { validateSignedTenantSnapshotEnvelopeSchema } from "./signed-tenant-snapshot-schema-validation.mjs";

export const SIGNED_TENANT_SNAPSHOT_ENVELOPE_API_VERSION = "1.0.0";
export const SIGNED_TENANT_SNAPSHOT_KIND = "defender-rbac-signed-tenant-snapshot";
export const SIGNED_TENANT_SNAPSHOT_SCHEMA_VERSION = "1.0.0";
export const SIGNED_TENANT_SNAPSHOT_SIGNATURE_CONTEXT = "defender-rbac-signed-tenant-snapshot/v1";

const DEFAULT_MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;

export class SignedTenantSnapshotError extends Error {
  constructor(code, message, diagnostics = []) {
    super(message);
    this.name = "SignedTenantSnapshotError";
    this.code = code;
    this.diagnostics = diagnostics;
  }
}

function normalizeUuid(value) {
  return typeof value === "string" ? value.toLowerCase() : value;
}

function normalizeSignedAt(value) {
  const date = value === undefined ? new Date() : value instanceof Date ? value : new Date(value);
  if (!Number.isFinite(date.getTime())) {
    throw new SignedTenantSnapshotError("signature.invalid-signed-at", "signedAt must be a valid date-time");
  }
  return date.toISOString();
}

function invalidSnapshotTimestampDiagnostics(snapshot) {
  const diagnostics = [];
  const inspect = (field, required) => {
    const value = snapshot?.[field];
    if (value === null && !required) return;
    if (typeof value !== "string" || !Number.isFinite(Date.parse(value))) {
      diagnostics.push({
        severity: "error",
        phase: "temporal",
        code: `timestamp.invalid-${field === "capturedAt" ? "captured-at" : "published-at"}`,
        path: `/${field}`,
        message: `${field} must be representable by the runtime verification clock`
      });
    }
  };
  inspect("capturedAt", true);
  inspect("publishedAt", false);
  return diagnostics;
}

function assertKeyId(keyId) {
  if (typeof keyId !== "string" || !/^ed25519:[A-Za-z0-9_-]{43}$/u.test(keyId)) {
    throw new SignedTenantSnapshotError(
      "signature.invalid-key-id",
      "keyId must be the ed25519:<base64url SHA-256 SPKI fingerprint>"
    );
  }
}

function countDiagnostics(diagnostics) {
  return diagnostics.reduce((counts, diagnostic) => {
    counts[diagnostic.severity] = (counts[diagnostic.severity] || 0) + 1;
    return counts;
  }, { error: 0, warning: 0, info: 0 });
}

function compareDiagnostics(left, right) {
  const severityOrder = { error: 0, warning: 1, info: 2 };
  const leftKey = JSON.stringify([
    severityOrder[left.severity] ?? 9,
    left.path || "",
    left.phase || "",
    left.code || "",
    left.message || ""
  ]);
  const rightKey = JSON.stringify([
    severityOrder[right.severity] ?? 9,
    right.path || "",
    right.phase || "",
    right.code || "",
    right.message || ""
  ]);
  return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
}

function prefixSnapshotPath(path = "") {
  return `/snapshot${path}`;
}

function resolveTrustedKey(keyId, options) {
  if (typeof options.resolveTrustedKey === "function") {
    return options.resolveTrustedKey(keyId);
  }
  const keys = options.trustedKeys;
  if (keys instanceof Map) return keys.get(keyId);
  if (keys && typeof keys === "object" && Object.hasOwn(keys, keyId)) return keys[keyId];
  return undefined;
}

/**
 * Produces the domain-separated bytes signed by Ed25519. The public key is
 * intentionally absent: keyId is resolved exclusively through external trust.
 */
export function createSignedTenantSnapshotSignaturePayload(envelope) {
  return {
    context: SIGNED_TENANT_SNAPSHOT_SIGNATURE_CONTEXT,
    envelope: {
      kind: envelope.kind,
      schemaVersion: envelope.schemaVersion,
      tenantId: envelope.tenantId,
      snapshotId: envelope.snapshotId,
      contentHash: envelope.contentHash,
      signedAt: envelope.signedAt,
      snapshot: envelope.snapshot,
      signature: {
        algorithm: envelope.signature.algorithm,
        canonicalization: envelope.signature.canonicalization,
        keyId: envelope.signature.keyId
      }
    }
  };
}

export function createSignedTenantSnapshotSignatureBytes(envelope) {
  return canonicalizeJsonBytes(createSignedTenantSnapshotSignaturePayload(envelope));
}

/**
 * Validates and signs a current tenant snapshot. Existing hashes are verified
 * by default; callers must explicitly opt into recomputation.
 */
export function createSignedTenantSnapshotEnvelope(snapshot, options = {}) {
  const privateKey = importEd25519PrivateKey(options.privateKey);
  const derivedKeyId = deriveEd25519KeyId(privateKey);
  const keyId = options.keyId ?? derivedKeyId;
  assertKeyId(keyId);
  if (keyId !== derivedKeyId) {
    throw new SignedTenantSnapshotError(
      "signature.key-id-mismatch",
      "keyId does not match the Ed25519 private key SPKI fingerprint"
    );
  }

  const candidate = options.recomputeContentHash === true
    ? withRecomputedTenantSnapshotContentHash(snapshot)
    : snapshot;
  const hashValidation = verifyTenantSnapshotContentHash(candidate);
  if (!hashValidation.valid) {
    throw new SignedTenantSnapshotError(
      "content-hash.invalid",
      "Tenant snapshot contentHash verification failed",
      hashValidation.diagnostics
    );
  }

  const snapshotSchema = validateTenantSnapshot(candidate);
  if (!snapshotSchema.valid) {
    const snapshotValidation = validateTenantSnapshotDocument(candidate, { migrateLegacy: false });
    throw new SignedTenantSnapshotError(
      "snapshot.invalid",
      "Tenant snapshot schema validation failed",
      snapshotValidation.diagnostics
    );
  }
  const invalidSnapshotTimestamps = invalidSnapshotTimestampDiagnostics(candidate);
  if (invalidSnapshotTimestamps.length) {
    throw new SignedTenantSnapshotError(
      "snapshot.invalid-timestamp",
      "Tenant snapshot timestamps cannot be represented by the runtime verification clock",
      invalidSnapshotTimestamps
    );
  }

  const snapshotValidation = validateTenantSnapshotDocument(candidate, { migrateLegacy: false });
  if (!snapshotValidation.valid) {
    throw new SignedTenantSnapshotError(
      "snapshot.invalid",
      "Tenant snapshot schema or semantic validation failed",
      snapshotValidation.diagnostics
    );
  }
  if (options.requireAuthoritative !== false && !snapshotValidation.authoritative) {
    throw new SignedTenantSnapshotError(
      "snapshot.non-authoritative",
      "Signing requires an authoritative complete snapshot unless explicitly overridden",
      snapshotValidation.diagnostics
    );
  }

  const signedAt = normalizeSignedAt(options.signedAt);
  const publishedAt = Date.parse(candidate.publishedAt ?? candidate.capturedAt);
  if (Number.isFinite(publishedAt) && Date.parse(signedAt) < publishedAt) {
    throw new SignedTenantSnapshotError(
      "signature.signed-before-publication",
      "signedAt cannot precede snapshot publication"
    );
  }

  const envelope = {
    kind: SIGNED_TENANT_SNAPSHOT_KIND,
    schemaVersion: SIGNED_TENANT_SNAPSHOT_SCHEMA_VERSION,
    tenantId: candidate.tenant.id,
    snapshotId: candidate.snapshotId,
    contentHash: candidate.contentHash,
    signedAt,
    snapshot: candidate,
    signature: {
      algorithm: ED25519_SIGNATURE_ALGORITHM,
      canonicalization: CANONICAL_JSON_ALGORITHM,
      keyId,
      value: ""
    }
  };

  const value = cryptoSign(null, createSignedTenantSnapshotSignatureBytes(envelope), privateKey).toString("base64url");
  const signedEnvelope = { ...envelope, signature: { ...envelope.signature, value } };
  const schema = validateSignedTenantSnapshotEnvelopeSchema(signedEnvelope);
  if (!schema.valid) {
    throw new SignedTenantSnapshotError(
      "envelope.invalid-after-signing",
      "Generated signed tenant snapshot envelope violates its schema",
      schema.errors
    );
  }
  return signedEnvelope;
}

/**
 * Verifies schema, semantic authority, hash, tenant/snapshot binding, external
 * trust, and Ed25519 authenticity. No key carried by the envelope is trusted.
 */
export function verifySignedTenantSnapshotEnvelope(envelope, options = {}) {
  const schema = validateSignedTenantSnapshotEnvelopeSchema(envelope);
  if (!schema.valid) {
    const diagnostics = [...schema.errors].sort(compareDiagnostics);
    return {
      apiVersion: SIGNED_TENANT_SNAPSHOT_ENVELOPE_API_VERSION,
      valid: false,
      authentic: false,
      trusted: false,
      contentHashValid: false,
      snapshotValid: false,
      authoritative: false,
      authoritativeCollections: [],
      counts: countDiagnostics(diagnostics),
      diagnostics,
      schema,
      snapshotValidation: null
    };
  }

  const diagnostics = [];
  const add = (severity, phase, code, path, message, details) => {
    const diagnostic = { severity, phase, code, path, message };
    if (details && Object.keys(details).length) diagnostic.details = details;
    diagnostics.push(diagnostic);
  };

  if (envelope.tenantId !== envelope.snapshot.tenant.id) {
    add("error", "binding", "binding.tenant-mismatch", "/tenantId", "Envelope tenantId does not exactly match snapshot.tenant.id", {
      envelopeTenantId: envelope.tenantId,
      snapshotTenantId: envelope.snapshot.tenant.id
    });
  }
  if (envelope.snapshotId !== envelope.snapshot.snapshotId) {
    add("error", "binding", "binding.snapshot-mismatch", "/snapshotId", "Envelope snapshotId does not exactly match snapshot.snapshotId", {
      envelopeSnapshotId: envelope.snapshotId,
      snapshotSnapshotId: envelope.snapshot.snapshotId
    });
  }
  if (envelope.contentHash !== envelope.snapshot.contentHash) {
    add("error", "binding", "binding.content-hash-mismatch", "/contentHash", "Envelope contentHash does not exactly match snapshot.contentHash");
  }

  if (options.expectedTenantId !== undefined
      && normalizeUuid(options.expectedTenantId) !== normalizeUuid(envelope.tenantId)) {
    add("error", "binding", "binding.unexpected-tenant", "/tenantId", "Signed snapshot belongs to a different tenant than expected", {
      expectedTenantId: options.expectedTenantId,
      actualTenantId: envelope.tenantId
    });
  }
  if (options.expectedSnapshotId !== undefined
      && normalizeUuid(options.expectedSnapshotId) !== normalizeUuid(envelope.snapshotId)) {
    add("error", "binding", "binding.unexpected-snapshot", "/snapshotId", "Signed snapshot ID differs from the expected snapshot", {
      expectedSnapshotId: options.expectedSnapshotId,
      actualSnapshotId: envelope.snapshotId
    });
  }

  const signedAt = Date.parse(envelope.signedAt);
  const capturedAt = Date.parse(envelope.snapshot.capturedAt);
  const publishedAt = envelope.snapshot.publishedAt === null
    ? capturedAt
    : Date.parse(envelope.snapshot.publishedAt);
  if (!Number.isFinite(signedAt)) {
    add("error", "temporal", "timestamp.invalid-signed-at", "/signedAt", "signedAt cannot be represented by the runtime verification clock");
  }
  if (!Number.isFinite(capturedAt)) {
    add("error", "temporal", "timestamp.invalid-captured-at", "/snapshot/capturedAt", "snapshot.capturedAt cannot be represented by the runtime verification clock");
  }
  if (envelope.snapshot.publishedAt !== null && !Number.isFinite(publishedAt)) {
    add("error", "temporal", "timestamp.invalid-published-at", "/snapshot/publishedAt", "snapshot.publishedAt cannot be represented by the runtime verification clock");
  }
  if (Number.isFinite(signedAt) && Number.isFinite(publishedAt) && signedAt < publishedAt) {
    add("error", "temporal", "signature.signed-before-publication", "/signedAt", "signedAt precedes snapshot publication");
  }
  const now = options.now instanceof Date
    ? options.now.getTime()
    : options.now === undefined ? Date.now() : Number(options.now);
  const maxFutureSkewMs = options.maxFutureSkewMs ?? DEFAULT_MAX_FUTURE_SKEW_MS;
  if (!Number.isFinite(now) || !Number.isSafeInteger(maxFutureSkewMs) || maxFutureSkewMs < 0) {
    add("error", "configuration", "verification.invalid-clock-options", "", "now and maxFutureSkewMs must define a valid verification clock");
  } else if (signedAt > now + maxFutureSkewMs) {
    add("error", "temporal", "signature.signed-in-future", "/signedAt", "signedAt is beyond the allowed verification clock skew");
  }
  const maxAgeMs = options.maxAgeMs;
  if (maxAgeMs !== undefined) {
    if (!Number.isSafeInteger(maxAgeMs) || maxAgeMs < 0) {
      add("error", "configuration", "verification.invalid-max-age", "", "maxAgeMs must be a non-negative safe integer");
    } else if (Number.isFinite(now) && now - signedAt > maxAgeMs) {
      add("error", "temporal", "signature.too-old", "/signedAt", "Signed snapshot exceeds the configured maximum signature age", {
        ageMs: now - signedAt,
        maxAgeMs
      });
    }
  }

  const hashValidation = verifyTenantSnapshotContentHash(envelope.snapshot);
  for (const diagnostic of hashValidation.diagnostics) {
    add(
      diagnostic.severity,
      "content-hash",
      diagnostic.code,
      prefixSnapshotPath(diagnostic.path),
      diagnostic.message,
      diagnostic.details
    );
  }

  const snapshotValidation = validateTenantSnapshotDocument(envelope.snapshot, { migrateLegacy: false });
  for (const diagnostic of snapshotValidation.diagnostics) {
    add(
      diagnostic.severity,
      `snapshot-${diagnostic.phase || "validation"}`,
      `snapshot.${diagnostic.code}`,
      prefixSnapshotPath(diagnostic.path),
      diagnostic.message,
      diagnostic.details
    );
  }
  if (options.requireAuthoritative !== false && !snapshotValidation.authoritative) {
    add("error", "authority", "snapshot.non-authoritative", "/snapshot/status", "Signed snapshot is not authoritative for restore use");
  }

  let trusted = false;
  let authentic = false;
  let trustedKey;
  let trustResolutionFailed = false;
  try {
    trustedKey = resolveTrustedKey(envelope.signature.keyId, options);
  } catch (error) {
    trustResolutionFailed = true;
    add("error", "trust", "trust.key-resolution-failed", "/signature/keyId", "External trust key resolution failed", {
      reason: error.message
    });
  }

  if (trustResolutionFailed) {
    // The resolver diagnostic above is sufficient and must not be obscured by
    // a second attempt to import an undefined key.
  } else if (trustedKey === undefined || trustedKey === null) {
    add("error", "trust", "trust.key-not-found", "/signature/keyId", "No externally trusted public key exists for signature.keyId", {
      keyId: envelope.signature.keyId
    });
  } else {
    try {
      const publicKey = importEd25519PublicKey(trustedKey);
      const derivedKeyId = deriveEd25519KeyId(publicKey);
      trusted = derivedKeyId === envelope.signature.keyId;
      if (!trusted) {
        add("error", "trust", "trust.key-id-mismatch", "/signature/keyId", "External Ed25519 key fingerprint does not match signature.keyId", {
          actualKeyId: derivedKeyId,
          expectedKeyId: envelope.signature.keyId
        });
      }
      const signature = Buffer.from(envelope.signature.value, "base64url");
      const canonicalSignatureEncoding = signature.length === 64
        && signature.toString("base64url") === envelope.signature.value;
      if (!canonicalSignatureEncoding) {
        add("error", "signature", "signature.non-canonical-encoding", "/signature/value", "Ed25519 signature must use canonical unpadded base64url encoding");
      } else {
        authentic = cryptoVerify(null, createSignedTenantSnapshotSignatureBytes(envelope), publicKey, signature);
      }
      if (canonicalSignatureEncoding && !authentic) {
        add("error", "signature", "signature.invalid", "/signature/value", "Ed25519 signature verification failed");
      }
    } catch (error) {
      add("error", "trust", error.code || "trust.invalid-key", "/signature/keyId", "The externally trusted key is not a valid Ed25519 public key", {
        reason: error.message
      });
    }
  }

  diagnostics.sort(compareDiagnostics);
  const valid = diagnostics.every(diagnostic => diagnostic.severity !== "error");
  return {
    apiVersion: SIGNED_TENANT_SNAPSHOT_ENVELOPE_API_VERSION,
    valid,
    authentic,
    trusted,
    contentHashValid: hashValidation.valid,
    snapshotValid: snapshotValidation.valid,
    authoritative: snapshotValidation.authoritative,
    authoritativeCollections: snapshotValidation.authoritativeCollections,
    counts: countDiagnostics(diagnostics),
    diagnostics,
    schema,
    snapshotValidation
  };
}

export { computeTenantSnapshotContentHash };

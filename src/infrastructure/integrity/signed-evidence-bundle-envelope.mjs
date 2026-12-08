import { sign as cryptoSign, verify as cryptoVerify } from "node:crypto";

import { CANONICAL_JSON_ALGORITHM } from "./canonical-json.mjs";
import {
  createSignedEvidenceBundleSignatureBytes,
  createSignedEvidenceBundleSignaturePayload,
  SIGNED_EVIDENCE_BUNDLE_ENVELOPE_API_VERSION,
  SIGNED_EVIDENCE_BUNDLE_KIND,
  SIGNED_EVIDENCE_BUNDLE_SCHEMA_VERSION,
  SIGNED_EVIDENCE_BUNDLE_SIGNATURE_CONTEXT
} from "../../domain/signed-evidence-bundle.mjs";
import {
  deriveEd25519KeyId,
  ED25519_SIGNATURE_ALGORITHM,
  importEd25519PrivateKey,
  importEd25519PublicKey
} from "./ed25519-key-material.mjs";
import {
  computeEvidenceBundleHash,
  validateEvidenceBundleDocument,
  verifyEvidenceBundleBindings
} from "./evidence-bundle.mjs";
import { validateSignedEvidenceBundleEnvelopeSchema } from "./evidence-bundle-schema-validation.mjs";

export {
  createSignedEvidenceBundleSignatureBytes,
  createSignedEvidenceBundleSignaturePayload,
  SIGNED_EVIDENCE_BUNDLE_ENVELOPE_API_VERSION,
  SIGNED_EVIDENCE_BUNDLE_KIND,
  SIGNED_EVIDENCE_BUNDLE_SCHEMA_VERSION,
  SIGNED_EVIDENCE_BUNDLE_SIGNATURE_CONTEXT
};

const DEFAULT_MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;
const TIMESTAMP_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/u;

export class SignedEvidenceBundleError extends Error {
  constructor(code, message, diagnostics = []) {
    super(message);
    this.name = "SignedEvidenceBundleError";
    this.code = code;
    this.diagnostics = diagnostics;
  }
}

function normalizeSignedAt(value) {
  if (value === undefined) {
    throw new SignedEvidenceBundleError("signature.signed-at-required", "signedAt is required so signing remains deterministic and caller-clocked.");
  }
  const date = value instanceof Date ? value : new Date(value);
  if (!Number.isFinite(date.getTime())) {
    throw new SignedEvidenceBundleError("signature.invalid-signed-at", "signedAt must be a valid date-time.");
  }
  const normalized = date.toISOString();
  if (!TIMESTAMP_PATTERN.test(normalized)) {
    throw new SignedEvidenceBundleError("signature.invalid-signed-at", "signedAt must normalize to a canonical UTC timestamp.");
  }
  return normalized;
}

function assertKeyId(keyId) {
  if (typeof keyId !== "string" || !/^ed25519:[A-Za-z0-9_-]{43}$/u.test(keyId)) {
    throw new SignedEvidenceBundleError("signature.invalid-key-id", "keyId must be the Ed25519 SPKI SHA-256 fingerprint.");
  }
}

function resolveTrustedKey(keyId, options) {
  if (typeof options.resolveTrustedKey === "function") return options.resolveTrustedKey(keyId);
  if (options.trustedKeys instanceof Map) return options.trustedKeys.get(keyId);
  if (options.trustedKeys && typeof options.trustedKeys === "object" && Object.hasOwn(options.trustedKeys, keyId)) {
    return options.trustedKeys[keyId];
  }
  return undefined;
}

function compareDiagnostics(left, right) {
  const severity = { error: 0, warning: 1, info: 2 };
  return (severity[left.severity] ?? 9) - (severity[right.severity] ?? 9)
    || JSON.stringify([left.path || "", left.phase || "", left.code || "", left.message || ""])
      .localeCompare(JSON.stringify([right.path || "", right.phase || "", right.code || "", right.message || ""]));
}

function countDiagnostics(diagnostics) {
  return diagnostics.reduce((result, item) => {
    result[item.severity] = (result[item.severity] || 0) + 1;
    return result;
  }, { error: 0, warning: 0, info: 0 });
}

/** Signs a valid evidence report. It never accepts or embeds a self-asserted public key. */
export function createSignedEvidenceBundleEnvelope(bundle, options = {}) {
  const validation = validateEvidenceBundleDocument(bundle);
  if (!validation.valid) {
    throw new SignedEvidenceBundleError("bundle.invalid", "Cannot sign an invalid evidence bundle.", validation.diagnostics);
  }
  const privateKey = importEd25519PrivateKey(options.privateKey);
  const derivedKeyId = deriveEd25519KeyId(privateKey);
  const keyId = options.keyId ?? derivedKeyId;
  assertKeyId(keyId);
  if (keyId !== derivedKeyId) {
    throw new SignedEvidenceBundleError("signature.key-id-mismatch", "keyId does not match the Ed25519 private key SPKI fingerprint.");
  }
  const signedAt = normalizeSignedAt(options.signedAt);
  if (signedAt < bundle.generatedAt) {
    throw new SignedEvidenceBundleError("signature.signed-before-generation", "signedAt cannot precede bundle.generatedAt.");
  }
  const envelope = {
    kind: SIGNED_EVIDENCE_BUNDLE_KIND,
    schemaVersion: SIGNED_EVIDENCE_BUNDLE_SCHEMA_VERSION,
    tenantId: bundle.tenant.id,
    projectId: bundle.project.id,
    bundleHash: computeEvidenceBundleHash(bundle),
    signedAt,
    bundle,
    signature: {
      algorithm: ED25519_SIGNATURE_ALGORITHM,
      canonicalization: CANONICAL_JSON_ALGORITHM,
      keyId,
      value: ""
    }
  };
  const value = cryptoSign(null, createSignedEvidenceBundleSignatureBytes(envelope), privateKey).toString("base64url");
  const signedEnvelope = { ...envelope, signature: { ...envelope.signature, value } };
  const schema = validateSignedEvidenceBundleEnvelopeSchema(signedEnvelope);
  if (!schema.valid) {
    throw new SignedEvidenceBundleError("envelope.invalid-after-signing", "Generated signed evidence envelope violates its schema.", schema.errors);
  }
  return signedEnvelope;
}

/**
 * Verifies envelope schema, bundle semantics, bindings, content hash, time,
 * externally anchored key trust, and Ed25519 authenticity.
 */
export function verifySignedEvidenceBundleEnvelope(envelope, options = {}) {
  const schema = validateSignedEvidenceBundleEnvelopeSchema(envelope);
  if (!schema.valid) {
    const diagnostics = [...schema.errors].sort(compareDiagnostics);
    return {
      apiVersion: SIGNED_EVIDENCE_BUNDLE_ENVELOPE_API_VERSION,
      valid: false,
      authentic: false,
      trusted: false,
      bundleHashValid: false,
      bundleValid: false,
      projectHashValid: null,
      trustHashValid: null,
      sourceBindingsVerified: false,
      counts: countDiagnostics(diagnostics),
      diagnostics,
      schema,
      bundleValidation: null
    };
  }

  const diagnostics = [];
  const add = (severity, phase, code, path, message, details) => diagnostics.push({
    severity,
    phase,
    code,
    path,
    message,
    ...(details === undefined ? {} : { details })
  });
  const bindingOptions = {};
  for (const field of ["project", "trust", "expectedTenantId", "expectedProjectId"]) {
    if (Object.hasOwn(options, field)) bindingOptions[field] = options[field];
  }
  const bundleValidation = verifyEvidenceBundleBindings(envelope.bundle, bindingOptions);
  for (const item of bundleValidation.diagnostics) {
    add(item.severity, item.phase || "bundle", `bundle.${item.code}`, `/bundle${item.path || ""}`, item.message, item.details);
  }

  if (envelope.tenantId !== envelope.bundle.tenant.id) {
    add("error", "binding", "binding.tenant-mismatch", "/tenantId", "Envelope tenantId does not exactly match bundle.tenant.id.");
  }
  if (envelope.projectId !== envelope.bundle.project.id) {
    add("error", "binding", "binding.project-mismatch", "/projectId", "Envelope projectId does not exactly match bundle.project.id.");
  }
  const expectedBundleHash = computeEvidenceBundleHash(envelope.bundle);
  const bundleHashValid = expectedBundleHash === envelope.bundleHash;
  if (!bundleHashValid) {
    add("error", "content-hash", "content-hash.mismatch", "/bundleHash", "bundleHash does not match the canonical evidence bundle.", {
      actual: envelope.bundleHash,
      expected: expectedBundleHash
    });
  }

  const signedAt = Date.parse(envelope.signedAt);
  const generatedAt = Date.parse(envelope.bundle.generatedAt);
  if (!Number.isFinite(signedAt)) add("error", "temporal", "timestamp.invalid-signed-at", "/signedAt", "signedAt cannot be represented by the verification clock.");
  if (!Number.isFinite(generatedAt)) add("error", "temporal", "timestamp.invalid-generated-at", "/bundle/generatedAt", "generatedAt cannot be represented by the verification clock.");
  if (Number.isFinite(signedAt) && Number.isFinite(generatedAt) && signedAt < generatedAt) {
    add("error", "temporal", "signature.signed-before-generation", "/signedAt", "signedAt precedes bundle generation.");
  }
  const now = options.now instanceof Date ? options.now.getTime() : options.now === undefined ? Date.now() : Number(options.now);
  const maxFutureSkewMs = options.maxFutureSkewMs ?? DEFAULT_MAX_FUTURE_SKEW_MS;
  if (!Number.isFinite(now) || !Number.isSafeInteger(maxFutureSkewMs) || maxFutureSkewMs < 0) {
    add("error", "configuration", "verification.invalid-clock-options", "", "now and maxFutureSkewMs must define a valid verification clock.");
  } else if (Number.isFinite(signedAt) && signedAt > now + maxFutureSkewMs) {
    add("error", "temporal", "signature.signed-in-future", "/signedAt", "signedAt is beyond the allowed verification clock skew.");
  }
  if (options.maxAgeMs !== undefined) {
    if (!Number.isSafeInteger(options.maxAgeMs) || options.maxAgeMs < 0) {
      add("error", "configuration", "verification.invalid-max-age", "", "maxAgeMs must be a non-negative safe integer.");
    } else if (Number.isFinite(now) && Number.isFinite(signedAt) && now - signedAt > options.maxAgeMs) {
      add("error", "temporal", "signature.too-old", "/signedAt", "Signed evidence exceeds the configured maximum signature age.");
    }
  }

  let trusted = false;
  let authentic = false;
  let trustedKey;
  try {
    trustedKey = resolveTrustedKey(envelope.signature.keyId, options);
  } catch (error) {
    add("error", "trust", "trust.key-resolution-failed", "/signature/keyId", "External trust key resolution failed.", { reason: error.message });
  }
  if (trustedKey === undefined || trustedKey === null) {
    if (!diagnostics.some(item => item.code === "trust.key-resolution-failed")) {
      add("error", "trust", "trust.key-not-found", "/signature/keyId", "No externally trusted public key exists for signature.keyId.", { keyId: envelope.signature.keyId });
    }
  } else {
    try {
      const publicKey = importEd25519PublicKey(trustedKey);
      const derivedKeyId = deriveEd25519KeyId(publicKey);
      trusted = derivedKeyId === envelope.signature.keyId;
      if (!trusted) {
        add("error", "trust", "trust.key-id-mismatch", "/signature/keyId", "External Ed25519 key fingerprint does not match signature.keyId.", {
          actual: derivedKeyId,
          expected: envelope.signature.keyId
        });
      }
      const signature = Buffer.from(envelope.signature.value, "base64url");
      const canonicalEncoding = signature.length === 64 && signature.toString("base64url") === envelope.signature.value;
      if (!canonicalEncoding) {
        add("error", "signature", "signature.non-canonical-encoding", "/signature/value", "Signature must use canonical unpadded base64url encoding.");
      } else {
        authentic = cryptoVerify(null, createSignedEvidenceBundleSignatureBytes(envelope), publicKey, signature);
        if (!authentic) add("error", "signature", "signature.invalid", "/signature/value", "Ed25519 signature verification failed.");
      }
    } catch (error) {
      add("error", "trust", error.code || "trust.invalid-key", "/signature/keyId", "The externally trusted key is not a valid Ed25519 public key.", { reason: error.message });
    }
  }

  diagnostics.sort(compareDiagnostics);
  return {
    apiVersion: SIGNED_EVIDENCE_BUNDLE_ENVELOPE_API_VERSION,
    valid: diagnostics.every(item => item.severity !== "error"),
    authentic,
    trusted,
    bundleHashValid,
    bundleValid: bundleValidation.validation.valid,
    projectHashValid: bundleValidation.projectHashValid,
    trustHashValid: bundleValidation.trustHashValid,
    sourceBindingsVerified: bundleValidation.sourceBindingsVerified,
    counts: countDiagnostics(diagnostics),
    diagnostics,
    schema,
    bundleValidation
  };
}

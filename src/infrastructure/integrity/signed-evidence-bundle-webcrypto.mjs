import {
  createSignedEvidenceBundleSignatureBytes,
  SIGNED_EVIDENCE_BUNDLE_ENVELOPE_API_VERSION
} from "../../domain/signed-evidence-bundle.mjs";
import { validateEvidenceBundleSemantics } from "../../domain/evidence-bundle.mjs";
import {
  computeEvidenceBindingHashWebCrypto,
  computeEvidenceProjectHashWebCrypto,
  computeEvidenceTrustHashWebCrypto
} from "./evidence-bundle-webcrypto.mjs";

export const SIGNED_EVIDENCE_BUNDLE_WEBCRYPTO_API_VERSION = "1.0.0";
export const EVIDENCE_BUNDLE_CONTENT_HASH_PROFILE = "defender-rbac-evidence-bundle-content/v1";
export const EVIDENCE_REVIEW_STATE_HASH_PROFILE = "defender-rbac-evidence-review-state/v1";

const DEFAULT_MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;
const PUBLIC_KEY_PEM_PATTERN = /^-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END PUBLIC KEY-----$/u;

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

/**
 * Stable, domain-relevant review subject. Local receipts, audit chronology,
 * navigation/settings, appearance, and volatile timestamps are deliberately
 * excluded so recording a receipt cannot invalidate the subject it proves.
 * Every other current or future top-level field is retained fail-closed.
 */
export function evidenceReviewStateProjection(project) {
  const source = project && typeof project === "object" && !Array.isArray(project) ? project : {};
  const projection = Object.fromEntries(Object.entries(source).filter(([key]) => !new Set([
    "evidenceVerifications", "audit", "settings", "appearance"
  ]).has(key)));
  if (projection.meta && typeof projection.meta === "object" && !Array.isArray(projection.meta)) {
    projection.meta = Object.fromEntries(Object.entries(projection.meta).filter(([key]) => !new Set([
      "createdAt", "updatedAt"
    ]).has(key)));
  }
  return projection;
}

export function computeEvidenceReviewStateHashWebCrypto(project, options = {}) {
  return computeEvidenceBindingHashWebCrypto(
    evidenceReviewStateProjection(project),
    EVIDENCE_REVIEW_STATE_HASH_PROFILE,
    options
  );
}

function resolveSubtle(cryptoProvider) {
  const subtle = cryptoProvider?.subtle;
  if (!subtle
      || typeof subtle.digest !== "function"
      || typeof subtle.importKey !== "function"
      || typeof subtle.verify !== "function") {
    throw Object.assign(new Error("Web Crypto with SHA-256 and Ed25519 verification is required."), {
      code: "evidence-signature.webcrypto-unavailable"
    });
  }
  return subtle;
}

function decodeBase64(value) {
  const decoder = globalThis.atob;
  if (typeof decoder !== "function") throw Object.assign(new Error("Base64 decoding is unavailable."), { code: "evidence-signature.base64-unavailable" });
  const decoded = decoder(value);
  return Uint8Array.from(decoded, character => character.charCodeAt(0));
}

function decodeBase64Url(value) {
  const base64 = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  return decodeBase64(base64);
}

function encodeBase64Url(value) {
  const encoder = globalThis.btoa;
  if (typeof encoder !== "function") throw Object.assign(new Error("Base64 encoding is unavailable."), { code: "evidence-signature.base64-unavailable" });
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return encoder(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

function parsePublicKeySpki(publicKey) {
  if (typeof publicKey !== "string") {
    throw Object.assign(new TypeError("The external Ed25519 public key must be supplied as SPKI PEM text."), {
      code: "trust.invalid-key"
    });
  }
  const match = PUBLIC_KEY_PEM_PATTERN.exec(publicKey.trim());
  if (!match) {
    throw Object.assign(new TypeError("The external key is not a single PUBLIC KEY PEM block."), {
      code: "trust.invalid-key"
    });
  }
  const compact = match[1].replace(/[\r\n]/gu, "");
  if (!compact || compact.length > 4096 || compact.length % 4 !== 0) {
    throw Object.assign(new TypeError("The external PUBLIC KEY PEM payload is malformed."), {
      code: "trust.invalid-key"
    });
  }
  try {
    const bytes = decodeBase64(compact);
    if (encodeBase64Url(bytes).replaceAll("-", "+").replaceAll("_", "/") !== compact.replace(/=+$/u, "")) {
      throw new Error("non-canonical base64");
    }
    return bytes;
  } catch (error) {
    throw Object.assign(new TypeError(`The external PUBLIC KEY PEM payload is invalid: ${error.message}`), {
      code: "trust.invalid-key"
    });
  }
}

async function deriveKeyId(spki, subtle) {
  const digest = await subtle.digest("SHA-256", spki);
  return `ed25519:${encodeBase64Url(digest)}`;
}

/**
 * Creates a browser-safe verifier while keeping the exact JSON Schema compiler
 * at the app composition boundary. The verifier never accepts private keys or
 * a key embedded in the signed envelope.
 */
export function createSignedEvidenceBundleWebCryptoVerifier({ validateEnvelopeSchema } = {}) {
  if (typeof validateEnvelopeSchema !== "function") {
    throw new TypeError("validateEnvelopeSchema must be an exact signed Evidence Bundle schema validator.");
  }

  return async function verifySignedEvidenceBundleEnvelopeWebCrypto(envelope, options = {}) {
    const schema = validateEnvelopeSchema(envelope);
    if (!schema || schema.valid !== true) {
      const diagnostics = [...(schema?.errors || [])].sort(compareDiagnostics);
      return {
        apiVersion: SIGNED_EVIDENCE_BUNDLE_WEBCRYPTO_API_VERSION,
        contractApiVersion: SIGNED_EVIDENCE_BUNDLE_ENVELOPE_API_VERSION,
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
    const subtle = resolveSubtle(options.cryptoProvider ?? globalThis.crypto);

    const semantics = validateEvidenceBundleSemantics(envelope.bundle);
    for (const item of semantics.diagnostics) {
      add(item.severity, item.phase || "semantics", `bundle.${item.code}`, `/bundle${item.path || ""}`, item.message, item.details);
    }
    const bundleValid = semantics.valid === true;

    if (envelope.tenantId !== envelope.bundle.tenant.id) {
      add("error", "binding", "binding.tenant-mismatch", "/tenantId", "Envelope tenantId does not exactly match bundle.tenant.id.");
    }
    if (envelope.projectId !== envelope.bundle.project.id) {
      add("error", "binding", "binding.project-mismatch", "/projectId", "Envelope projectId does not exactly match bundle.project.id.");
    }
    if (options.expectedTenantId !== undefined && envelope.bundle.tenant.id !== options.expectedTenantId) {
      add("error", "binding", "binding.expected-tenant-mismatch", "/bundle/tenant/id", "Evidence bundle belongs to a different tenant than the active verification context.", {
        actual: envelope.bundle.tenant.id,
        expected: options.expectedTenantId
      });
    }
    if (options.expectedProjectId !== undefined && envelope.bundle.project.id !== options.expectedProjectId) {
      add("error", "binding", "binding.expected-project-mismatch", "/bundle/project/id", "Evidence bundle belongs to a different project than the active verification context.", {
        actual: envelope.bundle.project.id,
        expected: options.expectedProjectId
      });
    }

    let bundleHashValid = false;
    try {
      const expectedBundleHash = await computeEvidenceBindingHashWebCrypto(
        envelope.bundle,
        EVIDENCE_BUNDLE_CONTENT_HASH_PROFILE,
        { cryptoProvider: options.cryptoProvider ?? globalThis.crypto }
      );
      bundleHashValid = expectedBundleHash === envelope.bundleHash;
      if (!bundleHashValid) {
        add("error", "content-hash", "content-hash.mismatch", "/bundleHash", "bundleHash does not match the canonical evidence bundle.", {
          actual: envelope.bundleHash,
          expected: expectedBundleHash
        });
      }
    } catch (error) {
      add("error", "content-hash", error.code || "content-hash.unavailable", "/bundleHash", "The canonical evidence bundle hash could not be computed.", { reason: error.message });
    }

    let projectHashValid = null;
    if (Object.hasOwn(options, "project")) {
      try {
        const actual = await computeEvidenceProjectHashWebCrypto(options.project, { cryptoProvider: options.cryptoProvider ?? globalThis.crypto });
        const expected = envelope.bundle.integrity.projectHash.value;
        projectHashValid = actual === expected;
        if (!projectHashValid) add("error", "binding", "binding.project-hash-mismatch", "/bundle/integrity/projectHash/value", "External project evidence does not match projectHash.", { actual, expected });
      } catch (error) {
        projectHashValid = false;
        add("error", "binding", "binding.project-unhashable", "/bundle/integrity/projectHash/value", "External project evidence is not valid canonical JSON.", { reason: error.message });
      }
    }

    let trustHashValid = null;
    if (Object.hasOwn(options, "trust")) {
      try {
        const actual = await computeEvidenceTrustHashWebCrypto(options.trust, { cryptoProvider: options.cryptoProvider ?? globalThis.crypto });
        const expected = envelope.bundle.integrity.trustHash.value;
        trustHashValid = actual === expected;
        if (!trustHashValid) add("error", "binding", "binding.trust-hash-mismatch", "/bundle/integrity/trustHash/value", "External trust evidence does not match trustHash.", { actual, expected });
      } catch (error) {
        trustHashValid = false;
        add("error", "binding", "binding.trust-unhashable", "/bundle/integrity/trustHash/value", "External trust evidence is not valid canonical JSON.", { reason: error.message });
      }
    }
    const sourceBindingsVerified = projectHashValid === true && trustHashValid === true;
    if (!Object.hasOwn(options, "project")) add("error", "binding", "binding.project-source-required", "/bundle/integrity/projectHash/value", "External project evidence is required for browser verification.");
    if (!Object.hasOwn(options, "trust")) add("error", "binding", "binding.trust-source-required", "/bundle/integrity/trustHash/value", "External trust evidence is required for browser verification.");
    if (!Object.hasOwn(options, "currentProject")) add("error", "binding", "binding.current-project-required", "/bundle/integrity/projectHash/value", "The current saved project is required for browser review completion.");

    let reviewStateHash = null;
    let currentReviewStateHash = null;
    let currentProjectMatch = null;
    if (Object.hasOwn(options, "project")) {
      try {
        reviewStateHash = await computeEvidenceReviewStateHashWebCrypto(options.project, { cryptoProvider: options.cryptoProvider ?? globalThis.crypto });
      } catch (error) {
        add("error", "binding", "binding.review-state-unhashable", "/bundle/integrity/projectHash/value", "The signed source project cannot form a stable review subject.", { reason: error.message });
      }
    }
    if (Object.hasOwn(options, "currentProject")) {
      try {
        currentReviewStateHash = await computeEvidenceReviewStateHashWebCrypto(options.currentProject, { cryptoProvider: options.cryptoProvider ?? globalThis.crypto });
        currentProjectMatch = reviewStateHash !== null && currentReviewStateHash === reviewStateHash;
        if (!currentProjectMatch) {
          add("error", "binding", "binding.current-review-state-mismatch", "/bundle/integrity/projectHash/value", "The signed source project does not match the current saved review subject.", {
            actual: currentReviewStateHash,
            expected: reviewStateHash
          });
        }
      } catch (error) {
        currentProjectMatch = false;
        add("error", "binding", "binding.current-review-state-unhashable", "/bundle/integrity/projectHash/value", "The current saved project cannot form a stable review subject.", { reason: error.message });
      }
    }

    const signedAt = Date.parse(envelope.signedAt);
    const generatedAt = Date.parse(envelope.bundle.generatedAt);
    if (signedAt < generatedAt) add("error", "temporal", "signature.signed-before-generation", "/signedAt", "signedAt precedes bundle generation.");
    const now = options.now instanceof Date ? options.now.getTime() : options.now === undefined ? Date.now() : Number(options.now);
    const maxFutureSkewMs = options.maxFutureSkewMs ?? DEFAULT_MAX_FUTURE_SKEW_MS;
    if (!Number.isFinite(now) || !Number.isSafeInteger(maxFutureSkewMs) || maxFutureSkewMs < 0) {
      add("error", "configuration", "verification.invalid-clock-options", "", "now and maxFutureSkewMs must define a valid verification clock.");
    } else if (signedAt > now + maxFutureSkewMs) {
      add("error", "temporal", "signature.signed-in-future", "/signedAt", "signedAt is beyond the allowed verification clock skew.");
    }
    if (options.maxAgeMs !== undefined) {
      if (!Number.isSafeInteger(options.maxAgeMs) || options.maxAgeMs < 0) {
        add("error", "configuration", "verification.invalid-max-age", "", "maxAgeMs must be a non-negative safe integer.");
      } else if (now - signedAt > options.maxAgeMs) {
        add("error", "temporal", "signature.too-old", "/signedAt", "Signed evidence exceeds the configured maximum signature age.");
      }
    }

    let trusted = false;
    let authentic = false;
    if (!Object.hasOwn(options, "publicKey") || options.publicKey == null) {
      add("error", "trust", "trust.key-required", "/signature/keyId", "An externally supplied Ed25519 public key is required.");
    } else {
      try {
        const spki = parsePublicKeySpki(options.publicKey);
        const keyId = await deriveKeyId(spki, subtle);
        trusted = keyId === envelope.signature.keyId;
        if (!trusted) {
          add("error", "trust", "trust.key-id-mismatch", "/signature/keyId", "External Ed25519 key fingerprint does not match signature.keyId.", {
            actual: keyId,
            expected: envelope.signature.keyId
          });
        }
        const signature = decodeBase64Url(envelope.signature.value);
        const canonicalEncoding = signature.length === 64 && encodeBase64Url(signature) === envelope.signature.value;
        if (!canonicalEncoding) {
          add("error", "signature", "signature.non-canonical-encoding", "/signature/value", "Signature must use canonical unpadded base64url encoding.");
        } else {
          const key = await subtle.importKey("spki", spki, { name: "Ed25519" }, false, ["verify"]);
          authentic = await subtle.verify(
            { name: "Ed25519" },
            key,
            signature,
            createSignedEvidenceBundleSignatureBytes(envelope)
          );
          if (!authentic) add("error", "signature", "signature.invalid", "/signature/value", "Ed25519 signature verification failed.");
        }
      } catch (error) {
        add("error", "trust", error.code || "trust.invalid-key", "/signature/keyId", "The externally supplied key is not a valid Ed25519 public key.", { reason: error.message });
      }
    }

    diagnostics.sort(compareDiagnostics);
    return {
      apiVersion: SIGNED_EVIDENCE_BUNDLE_WEBCRYPTO_API_VERSION,
      contractApiVersion: SIGNED_EVIDENCE_BUNDLE_ENVELOPE_API_VERSION,
      valid: diagnostics.every(item => item.severity !== "error"),
      authentic,
      trusted,
      bundleHashValid,
      bundleValid,
      projectHashValid,
      trustHashValid,
      sourceBindingsVerified,
      reviewStateHash,
      currentReviewStateHash,
      currentProjectMatch,
      counts: countDiagnostics(diagnostics),
      diagnostics,
      schema,
      bundleValidation: { semantics }
    };
  };
}

export default Object.freeze({
  apiVersion: SIGNED_EVIDENCE_BUNDLE_WEBCRYPTO_API_VERSION,
  createVerifier: createSignedEvidenceBundleWebCryptoVerifier,
  evidenceReviewStateProjection,
  computeEvidenceReviewStateHash: computeEvidenceReviewStateHashWebCrypto
});

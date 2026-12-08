import { canonicalizeJson, canonicalizeJsonBytes } from "../infrastructure/integrity/canonical-json.mjs";

export const SIGNED_EVIDENCE_BUNDLE_ENVELOPE_API_VERSION = "1.0.0";
export const SIGNED_EVIDENCE_BUNDLE_KIND = "defender-rbac-signed-evidence-bundle";
export const SIGNED_EVIDENCE_BUNDLE_SCHEMA_VERSION = "1.0.0";
export const SIGNED_EVIDENCE_BUNDLE_SIGNATURE_CONTEXT = "defender-rbac-signed-evidence-bundle/v1";

/**
 * Builds the presentation- and runtime-neutral payload covered by Ed25519.
 * Both the Node CLI and the browser verifier consume this exact contract.
 */
export function createSignedEvidenceBundleSignaturePayload(envelope) {
  return {
    context: SIGNED_EVIDENCE_BUNDLE_SIGNATURE_CONTEXT,
    envelope: {
      kind: envelope.kind,
      schemaVersion: envelope.schemaVersion,
      tenantId: envelope.tenantId,
      projectId: envelope.projectId,
      bundleHash: envelope.bundleHash,
      signedAt: envelope.signedAt,
      bundle: envelope.bundle,
      signature: {
        algorithm: envelope.signature.algorithm,
        canonicalization: envelope.signature.canonicalization,
        keyId: envelope.signature.keyId
      }
    }
  };
}

export function createSignedEvidenceBundleSignatureBytes(envelope) {
  return canonicalizeJsonBytes(createSignedEvidenceBundleSignaturePayload(envelope));
}

export function createSignedEvidenceVerificationReceiptId(bundleHash, keyId) {
  return `${bundleHash}:${keyId}`;
}

/** Session-only equality token; it is not a signature and is never persisted. */
export function signedEvidenceVerificationReceiptFingerprint(receipt) {
  return canonicalizeJson(receipt);
}

export default Object.freeze({
  apiVersion: SIGNED_EVIDENCE_BUNDLE_ENVELOPE_API_VERSION,
  kind: SIGNED_EVIDENCE_BUNDLE_KIND,
  schemaVersion: SIGNED_EVIDENCE_BUNDLE_SCHEMA_VERSION,
  signatureContext: SIGNED_EVIDENCE_BUNDLE_SIGNATURE_CONTEXT,
  createSignaturePayload: createSignedEvidenceBundleSignaturePayload,
  createSignatureBytes: createSignedEvidenceBundleSignatureBytes,
  createVerificationReceiptId: createSignedEvidenceVerificationReceiptId,
  verificationReceiptFingerprint: signedEvidenceVerificationReceiptFingerprint
});

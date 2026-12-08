import {
  buildEvidenceBundle,
  EVIDENCE_BUNDLE_PROJECT_HASH_PROFILE,
  EVIDENCE_BUNDLE_TRUST_HASH_PROFILE,
  EvidenceBundleError,
  validateEvidenceBundleSemantics
} from "../../domain/evidence-bundle.mjs";
import { canonicalizeJsonBytes } from "./canonical-json.mjs";

export const EVIDENCE_BUNDLE_WEBCRYPTO_API_VERSION = "1.0.0";

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const toHex = bytes => [...new Uint8Array(bytes)].map(value => value.toString(16).padStart(2, "0")).join("");

function resolveSubtle(cryptoProvider) {
  const subtle = cryptoProvider?.subtle;
  if (!subtle || typeof subtle.digest !== "function") {
    throw new EvidenceBundleError(
      "evidence-bundle.webcrypto-unavailable",
      "Web Crypto SHA-256 is required to bind an Evidence Bundle to its project and trust evidence."
    );
  }
  return subtle;
}

/** Computes a domain-separated RFC-8785/SHA-256 binding in browser runtimes. */
export async function computeEvidenceBindingHashWebCrypto(value, profile, options = {}) {
  if (typeof profile !== "string" || !profile.trim()) throw new TypeError("Evidence hash profile must be non-blank.");
  const subtle = resolveSubtle(options.cryptoProvider ?? globalThis.crypto);
  const digest = await subtle.digest("SHA-256", canonicalizeJsonBytes({ context: profile, value }));
  return `sha256:${toHex(digest)}`;
}

export function computeEvidenceProjectHashWebCrypto(project, options = {}) {
  return computeEvidenceBindingHashWebCrypto(project, EVIDENCE_BUNDLE_PROJECT_HASH_PROFILE, options);
}

export function computeEvidenceTrustHashWebCrypto(trust, options = {}) {
  return computeEvidenceBindingHashWebCrypto(trust, EVIDENCE_BUNDLE_TRUST_HASH_PROFILE, options);
}

/** Browser-safe deterministic builder; source project/trust data is hash-bound, never embedded. */
export async function createEvidenceBundleWebCrypto(input, options = {}) {
  const source = asRecord(input);
  if (!source) throw new EvidenceBundleError("evidence-bundle.input-invalid", "Evidence bundle input must be a JSON object.");
  if (!asRecord(source.project)) throw new EvidenceBundleError("evidence-bundle.project-source-invalid", "project must be a JSON object whose canonical hash can be bound.");
  if (!Object.hasOwn(source, "trust") || source.trust === undefined) {
    throw new EvidenceBundleError("evidence-bundle.trust-source-invalid", "trust must contain JSON evidence or an explicit null.");
  }
  const [projectHash, trustHash] = await Promise.all([
    computeEvidenceProjectHashWebCrypto(source.project, options),
    computeEvidenceTrustHashWebCrypto(source.trust, options)
  ]);
  const bundle = buildEvidenceBundle({ ...source, projectHash, trustHash });
  const validation = validateEvidenceBundleSemantics(bundle);
  if (!validation.valid) {
    throw new EvidenceBundleError("evidence-bundle.invalid", "Generated evidence bundle is semantically invalid.", validation.diagnostics);
  }
  return bundle;
}

export default Object.freeze({
  apiVersion: EVIDENCE_BUNDLE_WEBCRYPTO_API_VERSION,
  computeEvidenceBindingHash: computeEvidenceBindingHashWebCrypto,
  computeProjectHash: computeEvidenceProjectHashWebCrypto,
  computeTrustHash: computeEvidenceTrustHashWebCrypto,
  create: createEvidenceBundleWebCrypto
});

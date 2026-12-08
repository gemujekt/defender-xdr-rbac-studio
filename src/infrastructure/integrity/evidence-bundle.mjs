import { createHash } from "node:crypto";

import {
  buildEvidenceBundle,
  EVIDENCE_BUNDLE_API_VERSION,
  EVIDENCE_BUNDLE_PROJECT_HASH_PROFILE,
  EVIDENCE_BUNDLE_TRUST_HASH_PROFILE,
  EvidenceBundleError,
  validateEvidenceBundleSemantics
} from "../../domain/evidence-bundle.mjs";
import { canonicalizeJsonBytes } from "./canonical-json.mjs";
import { validateEvidenceBundleSchema } from "./evidence-bundle-schema-validation.mjs";

export const EVIDENCE_BUNDLE_INTEGRITY_API_VERSION = "1.0.0";
export const EVIDENCE_BUNDLE_CONTENT_HASH_PROFILE = "defender-rbac-evidence-bundle-content/v1";

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;

function sha256CanonicalPayload(payload) {
  return `sha256:${createHash("sha256").update(canonicalizeJsonBytes(payload)).digest("hex")}`;
}

/** Hashes JSON evidence with an explicit domain-separation profile. */
export function computeEvidenceBindingHash(value, profile) {
  if (typeof profile !== "string" || !profile.trim()) throw new TypeError("Evidence hash profile must be non-blank.");
  return sha256CanonicalPayload({ context: profile, value });
}

export function computeEvidenceProjectHash(project) {
  return computeEvidenceBindingHash(project, EVIDENCE_BUNDLE_PROJECT_HASH_PROFILE);
}

export function computeEvidenceTrustHash(trust) {
  return computeEvidenceBindingHash(trust, EVIDENCE_BUNDLE_TRUST_HASH_PROFILE);
}

export function computeEvidenceBundleHash(bundle) {
  return computeEvidenceBindingHash(bundle, EVIDENCE_BUNDLE_CONTENT_HASH_PROFILE);
}

export function validateEvidenceBundleDocument(bundle) {
  const schema = validateEvidenceBundleSchema(bundle);
  const semantics = validateEvidenceBundleSemantics(bundle);
  const diagnostics = [...schema.errors, ...semantics.diagnostics].sort((left, right) => {
    const leftKey = JSON.stringify([left.path || "", left.phase || "", left.code || "", left.message || ""]);
    const rightKey = JSON.stringify([right.path || "", right.phase || "", right.code || "", right.message || ""]);
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
  });
  const counts = diagnostics.reduce((result, item) => {
    result[item.severity] = (result[item.severity] || 0) + 1;
    return result;
  }, { error: 0, warning: 0, info: 0 });
  return {
    apiVersion: EVIDENCE_BUNDLE_INTEGRITY_API_VERSION,
    valid: schema.valid && semantics.valid,
    counts,
    diagnostics,
    schema,
    semantics
  };
}

/**
 * High-level deterministic builder. `project` and `trust` are source evidence
 * used only for their canonical bindings; they are deliberately not embedded.
 */
export function createEvidenceBundle(input) {
  const source = asRecord(input);
  if (!source) throw new EvidenceBundleError("evidence-bundle.input-invalid", "Evidence bundle input must be a JSON object.");
  if (!asRecord(source.project)) {
    throw new EvidenceBundleError("evidence-bundle.project-source-invalid", "project must be a JSON object whose canonical hash can be bound.");
  }
  if (!Object.hasOwn(source, "trust")) {
    throw new EvidenceBundleError("evidence-bundle.trust-source-missing", "trust source evidence is required, including an explicit null when unavailable.");
  }
  if (source.trust === undefined) {
    throw new EvidenceBundleError("evidence-bundle.trust-source-invalid", "trust must contain JSON evidence or an explicit null, never undefined.");
  }
  const bundle = buildEvidenceBundle({
    ...source,
    projectHash: computeEvidenceProjectHash(source.project),
    trustHash: computeEvidenceTrustHash(source.trust)
  });
  const validation = validateEvidenceBundleDocument(bundle);
  if (!validation.valid) {
    throw new EvidenceBundleError("evidence-bundle.invalid", "Generated evidence bundle violates its schema or semantics.", validation.diagnostics);
  }
  return bundle;
}

/**
 * Revalidates the report and, when supplied, recomputes its external source
 * bindings. A missing external source yields `null`, never a false assurance.
 */
export function verifyEvidenceBundleBindings(bundle, options = {}) {
  const validation = validateEvidenceBundleDocument(bundle);
  const diagnostics = [...validation.diagnostics];
  const add = (code, path, message, details) => diagnostics.push({
    severity: "error",
    phase: "binding",
    code,
    path,
    message,
    ...(details === undefined ? {} : { details })
  });

  let projectHashValid = null;
  if (Object.hasOwn(options, "project")) {
    try {
      const actual = computeEvidenceProjectHash(options.project);
      const expected = bundle?.integrity?.projectHash?.value;
      projectHashValid = actual === expected;
      if (!projectHashValid) add("binding.project-hash-mismatch", "/integrity/projectHash/value", "External project evidence does not match projectHash.", { actual, expected });
    } catch (error) {
      projectHashValid = false;
      add("binding.project-unhashable", "/integrity/projectHash/value", "External project evidence is not valid canonical JSON.", { reason: error.message });
    }
  }

  let trustHashValid = null;
  if (Object.hasOwn(options, "trust")) {
    try {
      const actual = computeEvidenceTrustHash(options.trust);
      const expected = bundle?.integrity?.trustHash?.value;
      trustHashValid = actual === expected;
      if (!trustHashValid) add("binding.trust-hash-mismatch", "/integrity/trustHash/value", "External trust evidence does not match trustHash.", { actual, expected });
    } catch (error) {
      trustHashValid = false;
      add("binding.trust-unhashable", "/integrity/trustHash/value", "External trust evidence is not valid canonical JSON.", { reason: error.message });
    }
  }

  if (options.expectedTenantId !== undefined && bundle?.tenant?.id !== options.expectedTenantId) {
    add("binding.tenant-mismatch", "/tenant/id", "Evidence bundle belongs to a different tenant than expected.", {
      actual: bundle?.tenant?.id,
      expected: options.expectedTenantId
    });
  }
  if (options.expectedProjectId !== undefined && bundle?.project?.id !== options.expectedProjectId) {
    add("binding.project-mismatch", "/project/id", "Evidence bundle belongs to a different project than expected.", {
      actual: bundle?.project?.id,
      expected: options.expectedProjectId
    });
  }

  diagnostics.sort((left, right) => {
    const leftKey = JSON.stringify([left.path || "", left.phase || "", left.code || "", left.message || ""]);
    const rightKey = JSON.stringify([right.path || "", right.phase || "", right.code || "", right.message || ""]);
    return leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0;
  });
  return {
    apiVersion: EVIDENCE_BUNDLE_API_VERSION,
    valid: validation.valid && diagnostics.every(item => item.severity !== "error"),
    projectHashValid,
    trustHashValid,
    sourceBindingsVerified: projectHashValid === true && trustHashValid === true,
    diagnostics,
    validation
  };
}

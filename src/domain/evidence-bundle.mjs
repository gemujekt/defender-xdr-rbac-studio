import { EVIDENCE_HEALTH_DIMENSIONS } from "./evidence-health.mjs";
import { validateFindingReview } from "./finding-review.mjs";

export const EVIDENCE_BUNDLE_API_VERSION = "1.0.0";
export const EVIDENCE_BUNDLE_SCHEMA_VERSION = "1.0.0";
export const EVIDENCE_BUNDLE_KIND = "defender-rbac-evidence-bundle";
export const EVIDENCE_BUNDLE_PROJECT_HASH_PROFILE = "defender-rbac-evidence-project/v1";
export const EVIDENCE_BUNDLE_TRUST_HASH_PROFILE = "defender-rbac-evidence-trust/v1";

const HASH_PATTERN = /^sha256:[a-f0-9]{64}$/u;
const TIMESTAMP_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/u;
const MAX_FINDINGS = 5000;
const MAX_JSON_DEPTH = 256;
const SEVERITY_ORDER = Object.freeze({
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  error: 4,
  warning: 5,
  info: 6
});
const STATUS_SET = new Set(["healthy", "degraded", "unhealthy", "unknown"]);
const DIMENSION_STATUS_SET = new Set(["pass", "warning", "fail", "unknown"]);

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const compareText = (left, right) => left < right ? -1 : left > right ? 1 : 0;
const pointerToken = value => String(value).replaceAll("~", "~0").replaceAll("/", "~1");

export class EvidenceBundleError extends Error {
  constructor(code, message, diagnostics = []) {
    super(message);
    this.name = "EvidenceBundleError";
    this.code = code;
    this.diagnostics = diagnostics;
  }
}

function copyJson(value, path = "", depth = 0, ancestors = new WeakSet()) {
  if (depth > MAX_JSON_DEPTH) {
    throw new EvidenceBundleError("evidence-bundle.depth-limit", `JSON data exceeds ${MAX_JSON_DEPTH} levels at ${path || "/"}.`);
  }
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new EvidenceBundleError("evidence-bundle.non-finite-number", `JSON numbers must be finite at ${path || "/"}.`);
    }
    return value;
  }
  if (!value || typeof value !== "object") {
    throw new EvidenceBundleError("evidence-bundle.non-json-value", `Unsupported JSON value at ${path || "/"}.`);
  }
  if (ancestors.has(value)) {
    throw new EvidenceBundleError("evidence-bundle.cyclic-value", `Cyclic JSON value at ${path || "/"}.`);
  }
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      const keys = Reflect.ownKeys(value);
      if (keys.some(key => {
        if (key === "length") return false;
        if (typeof key !== "string" || !/^(?:0|[1-9][0-9]*)$/u.test(key)) return true;
        return Number(key) >= value.length;
      })) {
        throw new EvidenceBundleError("evidence-bundle.non-json-array-property", `Arrays may only contain JSON indices at ${path || "/"}.`);
      }
      const result = [];
      for (let index = 0; index < value.length; index += 1) {
        if (!Object.hasOwn(value, index)) {
          throw new EvidenceBundleError("evidence-bundle.sparse-array", `Sparse arrays are unsupported at ${path}/${index}.`);
        }
        const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
        if (!descriptor || !("value" in descriptor) || descriptor.enumerable !== true) {
          throw new EvidenceBundleError("evidence-bundle.non-data-property", `Array entries must be enumerable data properties at ${path}/${index}.`);
        }
        result.push(copyJson(descriptor.value, `${path}/${index}`, depth + 1, ancestors));
      }
      return result;
    }
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new EvidenceBundleError("evidence-bundle.non-plain-object", `Only plain JSON objects are supported at ${path || "/"}.`);
    }
    const keys = Reflect.ownKeys(value);
    if (keys.some(key => typeof key !== "string")) {
      throw new EvidenceBundleError("evidence-bundle.symbol-key", `JSON object keys must be strings at ${path || "/"}.`);
    }
    return Object.fromEntries(keys.map(String).sort(compareText).map(key => {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !("value" in descriptor) || descriptor.enumerable !== true) {
        throw new EvidenceBundleError("evidence-bundle.non-data-property", `Object members must be enumerable data properties at ${path}/${pointerToken(key)}.`);
      }
      return [key, copyJson(descriptor.value, `${path}/${pointerToken(key)}`, depth + 1, ancestors)];
    }));
  } finally {
    ancestors.delete(value);
  }
}

function stableString(value) {
  if (value === undefined) return "undefined";
  return JSON.stringify(copyJson(value));
}

function strictTimestamp(value) {
  if (typeof value !== "string" || !TIMESTAMP_PATTERN.test(value)) return false;
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString() === value;
}

function nonBlank(value, maxLength = 4000) {
  return typeof value === "string" && value.length <= maxLength && value.trim().length > 0;
}

function diagnostic(severity, code, path, message, details) {
  return {
    severity,
    phase: "semantics",
    code,
    path,
    message,
    ...(details === undefined ? {} : { details: copyJson(details) })
  };
}

function compareDiagnostics(left, right) {
  const severity = { error: 0, warning: 1, info: 2 };
  return (severity[left.severity] ?? 9) - (severity[right.severity] ?? 9)
    || compareText(left.path, right.path)
    || compareText(left.code, right.code)
    || compareText(left.message, right.message)
    || compareText(stableString(left), stableString(right));
}

function normalizeIdentity(value, label) {
  const identity = asRecord(value);
  if (!identity) {
    throw new EvidenceBundleError("evidence-bundle.identity-invalid", `${label} identity must be a JSON object.`);
  }
  return copyJson(identity);
}

function normalizeOrigin(finding) {
  const explicit = asRecord(finding.origin);
  if (explicit) return copyJson(explicit);
  const source = asRecord(finding.source);
  if (source) return copyJson(source);
  if (nonBlank(finding.source)) {
    return {
      kind: finding.source.trim(),
      ...(nonBlank(finding.policyPackId) ? { artifactId: finding.policyPackId.trim() } : {}),
      ...(nonBlank(finding.policyPackVersion) ? { artifactVersion: finding.policyPackVersion.trim() } : {}),
      ...(nonBlank(finding.ruleId) ? { ruleId: finding.ruleId.trim() } : {})
    };
  }
  return {};
}

function normalizeEvidenceHealth(value) {
  const report = copyJson(value);
  if (!asRecord(report)) return report;
  if (Array.isArray(report.dimensions)) {
    const dimensionIndex = new Map(EVIDENCE_HEALTH_DIMENSIONS.map((id, index) => [id, index]));
    report.dimensions.sort((left, right) => (
      (dimensionIndex.get(left?.id) ?? 99) - (dimensionIndex.get(right?.id) ?? 99)
        || compareText(String(left?.id || ""), String(right?.id || ""))
    ));
    for (const dimension of report.dimensions) {
      if (Array.isArray(dimension?.findings)) dimension.findings.sort((left, right) => compareText(stableString(left), stableString(right)));
    }
  }
  if (Array.isArray(report.findings)) report.findings.sort((left, right) => compareText(stableString(left), stableString(right)));
  return report;
}

function normalizeScenarioDiff(value) {
  const report = copyJson(value);
  if (!asRecord(report)) return report;
  const sortRecords = items => {
    if (!Array.isArray(items)) return;
    items.sort((left, right) => (
      compareText(String(left?.resourceGroup || ""), String(right?.resourceGroup || ""))
        || compareText(String(left?.qualifiedId || left?.id || left?.code || ""), String(right?.qualifiedId || right?.id || right?.code || ""))
        || compareText(String(left?.action || ""), String(right?.action || ""))
        || compareText(stableString(left), stableString(right))
    ));
  };
  sortRecords(report.changes);
  sortRecords(report.findings);
  if (asRecord(report.affected)) {
    Object.values(report.affected).forEach(sortRecords);
  }
  if (Array.isArray(report.risk?.factors)) {
    for (const factor of report.risk.factors) {
      if (Array.isArray(factor?.resources)) factor.resources.sort(compareText);
    }
    sortRecords(report.risk.factors);
  }
  return report;
}

function normalizeReviewMap(reviews) {
  if (!Array.isArray(reviews)) {
    throw new EvidenceBundleError("evidence-bundle.reviews-invalid", "reviews must be an array when supplied.");
  }
  const reviewValues = copyJson(reviews);
  const result = new Map();
  reviewValues.forEach((review, index) => {
    const findingId = review?.findingId;
    if (!nonBlank(findingId)) {
      throw new EvidenceBundleError("evidence-bundle.review-finding-id-missing", `reviews[${index}] requires a findingId.`);
    }
    if (result.has(findingId)) {
      throw new EvidenceBundleError("evidence-bundle.review-duplicate", `Review for finding ${JSON.stringify(findingId)} is duplicated.`);
    }
    result.set(findingId, copyJson(review));
  });
  return result;
}

function normalizeFindings(findings, reviews) {
  if (!Array.isArray(findings)) {
    throw new EvidenceBundleError("evidence-bundle.findings-invalid", "findings must be an array.");
  }
  if (findings.length > MAX_FINDINGS) {
    throw new EvidenceBundleError("evidence-bundle.findings-limit", `findings must contain at most ${MAX_FINDINGS} entries.`);
  }
  const findingValues = copyJson(findings);
  const reviewMap = normalizeReviewMap(reviews);
  const seen = new Set();
  const normalized = findingValues.map((value, index) => {
    const finding = asRecord(value);
    if (!finding) {
      throw new EvidenceBundleError("evidence-bundle.finding-invalid", `findings[${index}] must be a JSON object.`);
    }
    if (!nonBlank(finding.id)) {
      throw new EvidenceBundleError("evidence-bundle.finding-id-missing", `findings[${index}] requires a stable id.`);
    }
    const id = finding.id.trim();
    if (seen.has(id)) {
      throw new EvidenceBundleError("evidence-bundle.finding-duplicate", `Finding id ${JSON.stringify(id)} is duplicated.`);
    }
    seen.add(id);
    if (Object.hasOwn(finding, "review") && finding.review !== null && !asRecord(finding.review)) {
      throw new EvidenceBundleError("evidence-bundle.review-invalid", `Finding ${JSON.stringify(id)} review must be a Finding Review object or null.`);
    }
    const separateReview = reviewMap.get(id);
    const embeddedReview = finding.review === null || asRecord(finding.review) ? finding.review : undefined;
    if (separateReview && embeddedReview && stableString(separateReview) !== stableString(embeddedReview)) {
      throw new EvidenceBundleError("evidence-bundle.review-ambiguous", `Finding ${JSON.stringify(id)} contains a review that differs from reviews[].`);
    }
    reviewMap.delete(id);
    const review = copyJson(separateReview ?? embeddedReview ?? null);
    const normalizedFinding = {
      ...copyJson(finding),
      id,
      origin: normalizeOrigin(finding),
      review
    };
    if (Array.isArray(normalizedFinding.tags)) {
      normalizedFinding.tags = [...new Set(normalizedFinding.tags.map(String))].sort(compareText);
    }
    if (Array.isArray(normalizedFinding.evidence?.observations)) {
      normalizedFinding.evidence.observations.sort((left, right) => (
        compareText(String(left?.path || ""), String(right?.path || ""))
          || compareText(stableString(left), stableString(right))
      ));
    }
    return normalizedFinding;
  });
  if (reviewMap.size) {
    throw new EvidenceBundleError(
      "evidence-bundle.review-orphaned",
      `Reviews without matching findings are not allowed: ${[...reviewMap.keys()].sort(compareText).join(", ")}.`
    );
  }
  return normalized.sort((left, right) => (
    (SEVERITY_ORDER[left.severity] ?? 99) - (SEVERITY_ORDER[right.severity] ?? 99)
      || compareText(left.id, right.id)
  ));
}

function expectedSummary(bundle) {
  return {
    evidenceStatus: bundle.evidenceHealth?.status ?? "unknown",
    findingCount: bundle.findings.length,
    reviewedFindingCount: bundle.findings.filter(finding => finding.review !== null && finding.review?.status !== "open").length,
    scenarioIncluded: bundle.scenarioDiff !== null
  };
}

function expectedEvidenceHealthStatus(dimensions) {
  if (dimensions.some(dimension => dimension?.status === "fail")) return "unhealthy";
  if (dimensions.every(dimension => dimension?.status === "unknown")) return "unknown";
  if (dimensions.some(dimension => ["warning", "unknown"].includes(dimension?.status))) return "degraded";
  return "healthy";
}

/**
 * Builds the presentation-neutral unsigned report. Hashes are supplied by the
 * integrity adapter so the domain layer stays independent from Node crypto.
 * `generatedAt` is mandatory: this function never reads the system clock.
 */
export function buildEvidenceBundle(input) {
  const source = asRecord(input);
  if (!source) throw new EvidenceBundleError("evidence-bundle.input-invalid", "Evidence bundle input must be a JSON object.");
  const findings = normalizeFindings(source.findings ?? [], source.reviews ?? []);
  const bundle = {
    kind: EVIDENCE_BUNDLE_KIND,
    schemaVersion: EVIDENCE_BUNDLE_SCHEMA_VERSION,
    generatedAt: source.generatedAt,
    tenant: normalizeIdentity(source.tenant, "Tenant"),
    project: normalizeIdentity(source.projectIdentity, "Project"),
    integrity: {
      canonicalization: "RFC8785",
      hashAlgorithm: "SHA-256",
      projectHash: {
        profile: EVIDENCE_BUNDLE_PROJECT_HASH_PROFILE,
        value: source.projectHash
      },
      trustHash: {
        profile: EVIDENCE_BUNDLE_TRUST_HASH_PROFILE,
        value: source.trustHash
      }
    },
    evidenceHealth: normalizeEvidenceHealth(source.evidenceHealth),
    findings,
    scenarioDiff: source.scenarioDiff === undefined || source.scenarioDiff === null
      ? null
      : normalizeScenarioDiff(source.scenarioDiff),
    summary: null
  };
  bundle.summary = expectedSummary(bundle);
  const validation = validateEvidenceBundleSemantics(bundle);
  if (!validation.valid) {
    throw new EvidenceBundleError("evidence-bundle.invalid", "Generated evidence bundle is semantically invalid.", validation.diagnostics);
  }
  return bundle;
}

/** Validates cross-field and nested domain invariants of an unsigned bundle. */
export function validateEvidenceBundleSemantics(value) {
  const diagnostics = [];
  const add = (severity, code, path, message, details) => diagnostics.push(diagnostic(severity, code, path, message, details));
  const bundle = asRecord(value);
  if (!bundle) {
    add("error", "evidence-bundle-not-object", "", "Evidence bundle must be a JSON object.");
  } else {
    if (bundle.kind !== EVIDENCE_BUNDLE_KIND) add("error", "evidence-bundle-kind-invalid", "/kind", `kind must be ${JSON.stringify(EVIDENCE_BUNDLE_KIND)}.`);
    if (bundle.schemaVersion !== EVIDENCE_BUNDLE_SCHEMA_VERSION) add("error", "evidence-bundle-schema-version-invalid", "/schemaVersion", `schemaVersion must be ${EVIDENCE_BUNDLE_SCHEMA_VERSION}.`);
    if (!strictTimestamp(bundle.generatedAt)) add("error", "evidence-bundle-generated-at-invalid", "/generatedAt", "generatedAt must be a canonical UTC timestamp with millisecond precision.");
    if (!nonBlank(bundle.tenant?.id, 240)) add("error", "evidence-bundle-tenant-id-missing", "/tenant/id", "Tenant identity requires a non-blank id of at most 240 characters.");
    if (!nonBlank(bundle.project?.id, 240)) add("error", "evidence-bundle-project-id-missing", "/project/id", "Project identity requires a non-blank id of at most 240 characters.");
    if (!nonBlank(bundle.project?.schemaVersion, 100)) add("error", "evidence-bundle-project-schema-missing", "/project/schemaVersion", "Project identity requires its source schemaVersion.");
    if (bundle.integrity?.canonicalization !== "RFC8785") add("error", "evidence-bundle-canonicalization-invalid", "/integrity/canonicalization", "Evidence bindings require RFC8785 canonicalization.");
    if (bundle.integrity?.hashAlgorithm !== "SHA-256") add("error", "evidence-bundle-hash-algorithm-invalid", "/integrity/hashAlgorithm", "Evidence bindings require SHA-256.");
    for (const [name, profile] of [
      ["projectHash", EVIDENCE_BUNDLE_PROJECT_HASH_PROFILE],
      ["trustHash", EVIDENCE_BUNDLE_TRUST_HASH_PROFILE]
    ]) {
      if (bundle.integrity?.[name]?.profile !== profile) add("error", `evidence-bundle-${name}-profile-invalid`, `/integrity/${name}/profile`, `${name} uses an unsupported profile.`);
      if (!HASH_PATTERN.test(bundle.integrity?.[name]?.value ?? "")) add("error", `evidence-bundle-${name}-invalid`, `/integrity/${name}/value`, `${name} must be a lowercase sha256 digest.`);
    }

    const health = asRecord(bundle.evidenceHealth);
    if (!health) {
      add("error", "evidence-bundle-health-invalid", "/evidenceHealth", "evidenceHealth must be a deterministic Evidence Health report.");
    } else {
      if (health.apiVersion !== "1.0.0") add("error", "evidence-bundle-health-version-invalid", "/evidenceHealth/apiVersion", "Unsupported Evidence Health API version.");
      if (!STATUS_SET.has(health.status)) add("error", "evidence-bundle-health-status-invalid", "/evidenceHealth/status", "Unsupported Evidence Health status.");
      const dimensionIds = Array.isArray(health.dimensions) ? health.dimensions.map(item => item?.id) : [];
      if (stableString(dimensionIds) !== stableString(EVIDENCE_HEALTH_DIMENSIONS)) {
        add("error", "evidence-bundle-health-dimensions-invalid", "/evidenceHealth/dimensions", "Evidence Health must contain the six canonical dimensions exactly once and in canonical order.");
      }
      if (Array.isArray(health.dimensions) && health.dimensions.length === EVIDENCE_HEALTH_DIMENSIONS.length) {
        const counts = health.dimensions.reduce((result, dimension, index) => {
          if (!DIMENSION_STATUS_SET.has(dimension?.status)) {
            add("error", "evidence-bundle-health-dimension-status-invalid", `/evidenceHealth/dimensions/${index}/status`, "Evidence Health dimension status is unsupported.");
          } else {
            result[dimension.status] += 1;
          }
          return result;
        }, { pass: 0, warning: 0, fail: 0, unknown: 0 });
        if (stableString(health.counts) !== stableString(counts)) {
          add("error", "evidence-bundle-health-counts-mismatch", "/evidenceHealth/counts", "Evidence Health counts do not match dimension statuses.", { expected: counts });
        }
        const status = expectedEvidenceHealthStatus(health.dimensions);
        if (health.status !== status) {
          add("error", "evidence-bundle-health-overall-status-mismatch", "/evidenceHealth/status", "Evidence Health status does not match its dimensions.", { expected: status });
        }
        const ready = health.dimensions.every(dimension => dimension?.status === "pass");
        if (health.readyForAuthoritativeUse !== ready) {
          add("error", "evidence-bundle-health-readiness-mismatch", "/evidenceHealth/readyForAuthoritativeUse", "Evidence Health readiness does not match its dimensions.", { expected: ready });
        }
        const findings = health.dimensions.flatMap(dimension => Array.isArray(dimension?.findings) ? dimension.findings : [])
          .sort((left, right) => compareText(stableString(left), stableString(right)));
        if (stableString(health.findings) !== stableString(findings)) {
          add("error", "evidence-bundle-health-findings-mismatch", "/evidenceHealth/findings", "Evidence Health findings must equal the canonical union of dimension findings.");
        }
      }
    }

    if (!Array.isArray(bundle.findings) || bundle.findings.length > MAX_FINDINGS) {
      add("error", "evidence-bundle-findings-invalid", "/findings", `findings must be an array with at most ${MAX_FINDINGS} entries.`);
    } else {
      const ids = new Set();
      bundle.findings.forEach((finding, index) => {
        const path = `/findings/${index}`;
        if (!asRecord(finding)) {
          add("error", "evidence-bundle-finding-invalid", path, "Finding must be a JSON object.");
          return;
        }
        if (!nonBlank(finding.id)) add("error", "evidence-bundle-finding-id-missing", `${path}/id`, "Finding requires a stable id.");
        else if (ids.has(finding.id)) add("error", "evidence-bundle-finding-id-duplicate", `${path}/id`, `Finding id ${JSON.stringify(finding.id)} is duplicated.`);
        else ids.add(finding.id);
        if (!nonBlank(finding.origin?.kind, 240)) add("error", "evidence-bundle-finding-origin-missing", `${path}/origin/kind`, "Finding requires an explicit origin kind.");
        if (Array.isArray(finding.tags)) {
          const canonicalTags = [...new Set(finding.tags.map(String))].sort(compareText);
          if (stableString(finding.tags) !== stableString(canonicalTags)) {
            add("error", "evidence-bundle-finding-tags-order-invalid", `${path}/tags`, "Finding tags must be unique and lexically sorted.");
          }
        }
        if (Array.isArray(finding.evidence?.observations)) {
          const observations = [...finding.evidence.observations].sort((left, right) => (
            compareText(String(left?.path || ""), String(right?.path || ""))
              || compareText(stableString(left), stableString(right))
          ));
          if (stableString(finding.evidence.observations) !== stableString(observations)) {
            add("error", "evidence-bundle-observations-order-invalid", `${path}/evidence/observations`, "Finding observations must be sorted by path and content.");
          }
        }
        if (finding.review !== null) {
          const review = validateFindingReview(finding.review);
          review.diagnostics.forEach(item => add(item.severity, `review.${item.code}`, `${path}/review${item.path}`, item.message));
          if (finding.review?.findingId !== finding.id) add("error", "evidence-bundle-review-binding-invalid", `${path}/review/findingId`, "Finding review findingId must exactly match the finding id.");
        }
      });
      const expectedOrder = [...bundle.findings].sort((left, right) => (
        (SEVERITY_ORDER[left?.severity] ?? 99) - (SEVERITY_ORDER[right?.severity] ?? 99)
          || compareText(String(left?.id || ""), String(right?.id || ""))
      ));
      if (stableString(bundle.findings.map(item => item?.id)) !== stableString(expectedOrder.map(item => item?.id))) {
        add("error", "evidence-bundle-findings-order-invalid", "/findings", "Findings must be sorted by severity and stable id.");
      }
    }

    if (bundle.scenarioDiff !== null) {
      const scenario = asRecord(bundle.scenarioDiff);
      if (!scenario || scenario.apiVersion !== "1.0.0" || typeof scenario.valid !== "boolean" || typeof scenario.hasChanges !== "boolean") {
        add("error", "evidence-bundle-scenario-diff-invalid", "/scenarioDiff", "scenarioDiff must be a Project Scenario Diff 1.0.0 report.");
      } else if (stableString(bundle.scenarioDiff) !== stableString(normalizeScenarioDiff(bundle.scenarioDiff))) {
        add("error", "evidence-bundle-scenario-diff-order-invalid", "/scenarioDiff", "Scenario Diff report collections must use canonical order.");
      }
    }

    if (Array.isArray(bundle.findings)) {
      const expected = expectedSummary(bundle);
      if (stableString(bundle.summary) !== stableString(expected)) {
        add("error", "evidence-bundle-summary-mismatch", "/summary", "Bundle summary does not match Evidence Health, findings, reviews, or scenario presence.", { expected });
      }
    }
  }

  diagnostics.sort(compareDiagnostics);
  const counts = diagnostics.reduce((result, item) => {
    result[item.severity] += 1;
    return result;
  }, { error: 0, warning: 0, info: 0 });
  return {
    apiVersion: EVIDENCE_BUNDLE_API_VERSION,
    valid: counts.error === 0,
    counts,
    diagnostics
  };
}

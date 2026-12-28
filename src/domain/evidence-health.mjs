export const EVIDENCE_HEALTH_API_VERSION = "1.0.0";

export const EVIDENCE_HEALTH_DIMENSIONS = Object.freeze([
  "schema",
  "semantics",
  "authenticity",
  "completeness",
  "authority",
  "freshness"
]);

export const DEFAULT_EVIDENCE_HEALTH_POLICY = Object.freeze({
  maxAgeMs: 15 * 60 * 1000,
  warnAfterMs: 12 * 60 * 1000,
  maxFutureSkewMs: 5 * 60 * 1000
});

const DIMENSION_LABELS = Object.freeze({
  schema: "Schema",
  semantics: "Semantics",
  authenticity: "Authenticity and integrity",
  completeness: "Completeness",
  authority: "Deletion authority",
  freshness: "Freshness"
});

// One statement for every place that shows an unsigned file with a matching checksum.
export const CHECKSUM_ONLY_LABEL = "Checksum matches, not signed";
export const CHECKSUM_ONLY_SUMMARY = "The imported data are unchanged since their checksum was calculated. The origin is not verified because they are not signed.";

const DIMENSION_INDEX = new Map(EVIDENCE_HEALTH_DIMENSIONS.map((dimension, index) => [dimension, index]));
const SEVERITY_ORDER = Object.freeze({ error: 0, warning: 1, info: 2 });
const STATUS_ORDER = Object.freeze({ pass: 0, warning: 1, unknown: 2, fail: 3 });

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const asSignal = value => typeof value === "boolean" ? { valid: value } : asRecord(value);

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function cloneValue(value) {
  if (Array.isArray(value)) return value.map(cloneValue);
  if (asRecord(value)) {
    return Object.fromEntries(Object.keys(value).sort().map(key => [key, cloneValue(value[key])]));
  }
  return value;
}

function stableString(value) {
  if (value === undefined) return "undefined";
  return JSON.stringify(cloneValue(value));
}

function normalizedSeverity(value) {
  const severity = String(value ?? "").trim().toLowerCase();
  if (["error", "fatal", "critical"].includes(severity)) return "error";
  if (["warning", "warn"].includes(severity)) return "warning";
  return "info";
}

function compareFindings(left, right) {
  return (DIMENSION_INDEX.get(left.dimension) ?? 99) - (DIMENSION_INDEX.get(right.dimension) ?? 99)
    || (SEVERITY_ORDER[left.severity] ?? 9) - (SEVERITY_ORDER[right.severity] ?? 9)
    || compareText(String(left.code || ""), String(right.code || ""))
    || compareText(String(left.path || ""), String(right.path || ""))
    || compareText(String(left.message || ""), String(right.message || ""))
    || compareText(stableString(left), stableString(right));
}

function diagnosticInputs(signal) {
  if (!signal) return [];
  for (const key of ["findings", "diagnostics", "errors", "issues"]) {
    if (Array.isArray(signal[key])) return signal[key];
  }
  return [];
}

function normalizeFindings(dimension, signal) {
  return diagnosticInputs(signal).map((diagnostic, index) => {
    const source = asRecord(diagnostic)
      ? cloneValue(diagnostic)
      : { message: String(diagnostic ?? "") };
    return {
      ...source,
      dimension,
      severity: normalizedSeverity(source.severity),
      code: String(source.code || `${dimension}-diagnostic-${index + 1}`),
      path: typeof source.path === "string" ? source.path : "",
      message: String(source.message || `A diagnostic without a description exists for the “${DIMENSION_LABELS[dimension]}” dimension.`)
    };
  }).sort(compareFindings);
}

function generatedFinding(dimension, severity, code, message, details = undefined) {
  return {
    dimension,
    severity,
    code,
    path: "",
    message,
    ...(details === undefined ? {} : { details: cloneValue(details) })
  };
}

function worstStatus(...statuses) {
  return statuses.reduce((worst, status) => (
    (STATUS_ORDER[status] ?? STATUS_ORDER.unknown) > (STATUS_ORDER[worst] ?? STATUS_ORDER.unknown)
      ? status
      : worst
  ), "pass");
}

function statusFromFindings(findings) {
  if (findings.some(finding => finding.severity === "error")) return "fail";
  if (findings.some(finding => finding.severity === "warning")) return "warning";
  return "pass";
}

function explicitBoolean(signal, fields) {
  if (!signal) return null;
  for (const field of fields) {
    if (typeof signal[field] === "boolean") return signal[field];
  }
  return null;
}

function finishDimension(id, status, summary, findings, metrics = {}) {
  const sortedFindings = findings.sort(compareFindings);
  return {
    id,
    label: DIMENSION_LABELS[id],
    status: worstStatus(status, statusFromFindings(sortedFindings)),
    summary,
    metrics: cloneValue(metrics),
    findings: sortedFindings
  };
}

function assessValidationDimension(id, value) {
  const signal = asSignal(value);
  const findings = normalizeFindings(id, signal);
  const valid = explicitBoolean(signal, ["valid", "passed", "ok"]);
  let status = valid === true ? "pass" : valid === false ? "fail" : "unknown";

  if (valid === false && !findings.some(finding => finding.severity === "error")) {
    findings.push(generatedFinding(
      id,
      "error",
      `${id}-validation-failed`,
      `${DIMENSION_LABELS[id]} check failed.`
    ));
  } else if (valid === null && !findings.length) {
    findings.push(generatedFinding(
      id,
      "warning",
      `${id}-evidence-missing`,
      `No reliable result is available for the ${DIMENSION_LABELS[id]} check.`
    ));
  }

  if (valid === null) status = "unknown";
  return finishDimension(
    id,
    status,
    status === "pass" ? `${DIMENSION_LABELS[id]} check passed.`
      : status === "fail" ? `${DIMENSION_LABELS[id]} check failed.`
        : `${DIMENSION_LABELS[id]} check not documented.`,
    findings,
    { valid }
  );
}

function assessAuthenticity(value) {
  const signal = asSignal(value);
  const findings = normalizeFindings("authenticity", signal);
  const stated = explicitBoolean(signal, ["verified", "authenticated", "authentic"]);
  // `valid` alone can mean no more than a matching checksum. Whoever changes an
  // unsigned file can calculate the checksum again, so it proves no origin.
  const checksumOnly = stated === null && signal?.valid === true && signal.trusted === false;
  const verified = stated ?? (checksumOnly ? null : explicitBoolean(signal, ["valid"]));
  let status = verified === true ? "pass" : verified === false ? "fail" : checksumOnly ? "warning" : "unknown";

  if (verified === false && !findings.some(finding => finding.severity === "error")) {
    findings.push(generatedFinding(
      "authenticity",
      "error",
      "authenticity-verification-failed",
      "The origin or integrity of the evidence could not be confirmed."
    ));
  } else if (checksumOnly) {
    findings.push(generatedFinding("authenticity", "warning", "origin-not-verified", CHECKSUM_ONLY_SUMMARY));
  } else if (verified === null && !findings.length) {
    findings.push(generatedFinding(
      "authenticity",
      "warning",
      "authenticity-evidence-missing",
      "Signature, checksum, or provenance evidence is missing."
    ));
  }

  return finishDimension(
    "authenticity",
    status,
    checksumOnly ? CHECKSUM_ONLY_SUMMARY : verified === true ? "Authenticity and integrity of the evidence are confirmed."
      : verified === false ? "Authenticity or integrity of the evidence is not confirmed."
        : "Authenticity and integrity of the evidence are not documented.",
    findings,
    {
      verified,
      ...(checksumOnly ? { checksumMatches: true } : {}),
      signer: signal?.signer ?? signal?.keyId ?? null,
      algorithm: signal?.algorithm ?? null
    }
  );
}

function normalizedCollectionSet(value) {
  if (!Array.isArray(value)) return [];
  return [...new Set(value
    .filter(item => ["string", "number"].includes(typeof item))
    .map(item => String(item).trim())
    .filter(Boolean))].sort(compareText);
}

function collectionsFromData(value) {
  const data = asRecord(value);
  if (!data) return [];
  return Object.keys(data).filter(key => Array.isArray(data[key])).sort(compareText);
}

function declaredCollectionStatus(signal) {
  const status = String(signal?.status ?? "").trim().toLowerCase();
  if (["complete", "healthy", "pass", "passed"].includes(status)) return "pass";
  if (["partial", "degraded", "warning"].includes(status)) return "warning";
  if (["failed", "error", "unavailable"].includes(status)) return "fail";
  return null;
}

function assessCompleteness(value) {
  const signal = asSignal(value);
  const findings = normalizeFindings("completeness", signal);
  const required = normalizedCollectionSet(signal?.requiredCollections);
  const available = normalizedCollectionSet(
    signal?.completeCollections
      ?? signal?.availableCollections
      ?? signal?.collectedCollections
      ?? collectionsFromData(signal?.data)
  );
  const explicitMissing = normalizedCollectionSet(signal?.missingCollections);
  const missing = [...new Set([
    ...required.filter(collection => !available.includes(collection)),
    ...explicitMissing
  ])].sort(compareText);
  const explicitComplete = explicitBoolean(signal, ["complete", "valid"]);
  const declaredStatus = declaredCollectionStatus(signal);

  let status = declaredStatus
    ?? (explicitComplete === true ? "pass" : explicitComplete === false ? "warning" : "unknown");
  if (required.length) {
    status = missing.length === 0 ? "pass" : missing.length === required.length ? "fail" : "warning";
  }
  if (explicitComplete === false) status = worstStatus(status, "warning");

  for (const collection of missing) {
    findings.push(generatedFinding(
      "completeness",
      missing.length === required.length && required.length > 0 ? "error" : "warning",
      "required-collection-missing",
      `The required data collection with the technical identifier ${JSON.stringify(collection)} is not completely available.`,
      { collection }
    ));
  }
  if (["warning", "fail"].includes(status) && !findings.length) {
    findings.push(generatedFinding(
      "completeness",
      status === "fail" ? "error" : "warning",
      status === "fail" ? "completeness-declared-failed" : "completeness-declared-partial",
      status === "fail"
        ? "The data source marks the data state as incomplete or failed."
        : "The data source marks the data state as only partially complete."
    ));
  } else if (status === "unknown" && !findings.length) {
    findings.push(generatedFinding(
      "completeness",
      "warning",
      "completeness-evidence-missing",
      "The source names neither the required nor the completely available data collections."
    ));
  }

  const coverage = required.length ? (required.length - missing.length) / required.length : null;
  return finishDimension(
    "completeness",
    status,
    status === "pass" ? "All required data collections are completely available."
      : status === "warning" ? (missing.length
          ? `${missing.length} required data collection${missing.length === 1 ? "" : "s"} ${missing.length === 1 ? "is" : "are"} not completely available.`
          : "At least one required data collection is not completely available.")
        : status === "fail" ? "No required data collection is completely available."
          : "Completeness is not documented.",
    findings,
    { requiredCollections: required, availableCollections: available, missingCollections: missing, coverage }
  );
}

function assessAuthority(value, fallbackRequiredCollections) {
  const signal = asSignal(value);
  const findings = normalizeFindings("authority", signal);
  const required = normalizedCollectionSet(signal?.requiredCollections ?? fallbackRequiredCollections);
  const authoritative = normalizedCollectionSet(signal?.authoritativeCollections);
  const missing = required.filter(collection => !authoritative.includes(collection));
  const explicitAuthority = explicitBoolean(signal, ["authoritative", "valid"]);

  let status = explicitAuthority === true ? "pass" : explicitAuthority === false ? "fail" : "unknown";
  if (required.length) {
    status = missing.length === 0 ? "pass" : missing.length === required.length ? "fail" : "warning";
  }
  if (explicitAuthority === false) status = "fail";

  for (const collection of missing) {
    findings.push(generatedFinding(
      "authority",
      missing.length === required.length ? "error" : "warning",
      "collection-authority-missing",
      `For the data collection with the technical identifier ${JSON.stringify(collection)}, neither deletion authority nor reliable evidence of the absence of data is documented.`,
      { collection }
    ));
  }
  if (explicitAuthority === false && !missing.length && !findings.some(finding => finding.severity === "error")) {
    findings.push(generatedFinding(
      "authority",
      "error",
      "authority-not-established",
      "The source explicitly does not confirm deletion authority."
    ));
  } else if (status === "unknown" && !findings.length) {
    findings.push(generatedFinding(
      "authority",
      "warning",
      "authority-evidence-missing",
      "No deletion authority is documented for the individual data collections."
    ));
  }

  const coverage = required.length ? (required.length - missing.length) / required.length : null;
  return finishDimension(
    "authority",
    status,
    status === "pass" ? "Deletion authority is documented for all required data collections."
      : status === "warning" ? `${missing.length} required data collection${missing.length === 1 ? "" : "s"} ${missing.length === 1 ? "has" : "have"} no deletion authority.`
        : status === "fail" ? "Deletion authority is not sufficiently documented."
          : "Deletion authority is not documented.",
    findings,
    { authoritative: explicitAuthority, requiredCollections: required, authoritativeCollections: authoritative, missingCollections: missing, coverage }
  );
}

function finiteDuration(value, fallback) {
  return Number.isFinite(value) && value >= 0 ? Number(value) : fallback;
}

function timestampMs(value) {
  if (value instanceof Date) return Number.isFinite(value.getTime()) ? value.getTime() : Number.NaN;
  if (typeof value === "number") return Number.isFinite(value) && Math.abs(value) <= 8.64e15 ? value : Number.NaN;
  if (typeof value === "string" && value.trim()) return Date.parse(value);
  return Number.NaN;
}

function declaredFreshnessStatus(signal) {
  const status = String(signal?.status ?? signal?.freshness ?? "").trim().toLowerCase();
  if (["fresh", "current", "healthy", "pass"].includes(status)) return "pass";
  if (["aging", "warning", "degraded"].includes(status)) return "warning";
  if (["stale", "expired", "future", "failed", "error"].includes(status)) return "fail";
  return null;
}

function assessFreshness(value, policy) {
  const signal = asSignal(value);
  const findings = normalizeFindings("freshness", signal);
  const maxAgeMs = finiteDuration(signal?.maxAgeMs, policy.maxAgeMs);
  const warnAfterMs = Math.min(finiteDuration(signal?.warnAfterMs, policy.warnAfterMs), maxAgeMs);
  const maxFutureSkewMs = finiteDuration(signal?.maxFutureSkewMs, policy.maxFutureSkewMs);
  const observedValue = signal?.observedAt ?? signal?.capturedAt ?? signal?.publishedAt ?? signal?.evidenceAt;
  const observedAtMs = timestampMs(observedValue);
  const nowMs = timestampMs(policy.now);
  const declaredStatus = declaredFreshnessStatus(signal);
  let ageMs = Number.isFinite(signal?.ageMs) ? Number(signal.ageMs) : Number.NaN;
  // Stored import-time age is a cache, not an enduring freshness assertion.
  // Recompute whenever both timestamps are available. Invalid supplied times
  // must not be hidden behind an old or self-attested age.
  if (!Number.isNaN(observedAtMs) && !Number.isNaN(nowMs)) ageMs = nowMs - observedAtMs;
  if (observedValue !== undefined && observedValue !== null && Number.isNaN(observedAtMs)) ageMs = Number.NaN;

  let status = declaredStatus ?? "unknown";
  if (!Number.isNaN(ageMs)) {
    if (ageMs < -maxFutureSkewMs) {
      status = "fail";
      findings.push(generatedFinding(
        "freshness",
        "error",
        "evidence-in-future",
        "The evidence time is further in the future than the permitted time skew allows.",
        { ageMs, maxFutureSkewMs }
      ));
    } else if (ageMs > maxAgeMs) {
      status = "fail";
      findings.push(generatedFinding(
        "freshness",
        "error",
        "evidence-stale",
        "The evidence is older than the permitted freshness period.",
        { ageMs, maxAgeMs }
      ));
    } else if (ageMs > warnAfterMs) {
      status = "warning";
      findings.push(generatedFinding(
        "freshness",
        "warning",
        "evidence-nearing-stale",
        "The evidence is approaching the end of the permitted freshness period.",
        { ageMs, warnAfterMs, maxAgeMs }
      ));
    } else {
      status = worstStatus(status === "unknown" ? "pass" : status, "pass");
    }
  } else if (observedValue !== undefined && observedValue !== null && Number.isNaN(observedAtMs)) {
    status = "fail";
    findings.push(generatedFinding(
      "freshness",
      "error",
      "evidence-timestamp-invalid",
      "The evidence time is invalid."
    ));
  } else if (!Number.isNaN(observedAtMs) && Number.isNaN(nowMs) && declaredStatus === null) {
    status = "unknown";
    findings.push(generatedFinding(
      "freshness",
      "warning",
      "freshness-evaluation-time-missing",
      "An explicitly defined evaluation time is missing for the valid evidence time."
    ));
  } else if (["warning", "fail"].includes(status) && !findings.length) {
    findings.push(generatedFinding(
      "freshness",
      status === "fail" ? "error" : "warning",
      status === "fail" ? "freshness-declared-stale" : "freshness-declared-aging",
      status === "fail"
        ? "The data source marks the data state as stale."
        : "The data source marks the data state as soon to be out of date."
    ));
  } else if (status === "unknown" && !findings.length) {
    findings.push(generatedFinding(
      "freshness",
      "warning",
      "freshness-evidence-missing",
      "An evidence time or an unambiguously computed age is missing."
    ));
  }

  return finishDimension(
    "freshness",
    status,
    status === "pass" ? "The evidence is within the permitted freshness period."
      : status === "warning" ? "The evidence is approaching the defined freshness limit."
        : status === "fail" ? "The evidence is stale or its time is not plausible."
          : "The freshness of the evidence is not documented.",
    findings,
    {
      observedAt: Number.isNaN(observedAtMs) ? null : new Date(observedAtMs).toISOString(),
      evaluatedAt: Number.isNaN(nowMs) ? null : new Date(nowMs).toISOString(),
      ageMs: Number.isNaN(ageMs) ? null : ageMs,
      maxAgeMs,
      warnAfterMs,
      maxFutureSkewMs
    }
  );
}

function overallStatus(dimensions) {
  if (dimensions.some(dimension => dimension.status === "fail")) return "unhealthy";
  if (dimensions.every(dimension => dimension.status === "unknown")) return "unknown";
  if (dimensions.some(dimension => ["warning", "unknown"].includes(dimension.status))) return "degraded";
  return "healthy";
}

/**
 * Aggregates independently produced evidence signals into a deterministic,
 * presentation-neutral health report. The caller supplies `policy.now` (or a
 * precomputed freshness `ageMs`); this function never reads the system clock.
 * Diagnostic extension fields are copied through to the resulting findings.
 */
export function evaluateEvidenceHealth(evidence = {}, policy = {}) {
  const source = asRecord(evidence) || {};
  const effectivePolicy = {
    maxAgeMs: finiteDuration(policy.maxAgeMs, DEFAULT_EVIDENCE_HEALTH_POLICY.maxAgeMs),
    warnAfterMs: finiteDuration(policy.warnAfterMs, DEFAULT_EVIDENCE_HEALTH_POLICY.warnAfterMs),
    maxFutureSkewMs: finiteDuration(policy.maxFutureSkewMs, DEFAULT_EVIDENCE_HEALTH_POLICY.maxFutureSkewMs),
    now: policy.now
  };

  const schema = assessValidationDimension("schema", source.schema);
  const semantics = assessValidationDimension("semantics", source.semantics);
  const authenticity = assessAuthenticity(source.authenticity);
  const completeness = assessCompleteness(source.completeness);
  const authority = assessAuthority(source.authority, completeness.metrics.requiredCollections);
  const freshness = assessFreshness(source.freshness, effectivePolicy);
  const dimensions = [schema, semantics, authenticity, completeness, authority, freshness];
  const findings = dimensions.flatMap(dimension => dimension.findings).sort(compareFindings);
  const counts = dimensions.reduce((result, dimension) => {
    result[dimension.status] += 1;
    return result;
  }, { pass: 0, warning: 0, fail: 0, unknown: 0 });

  return {
    apiVersion: EVIDENCE_HEALTH_API_VERSION,
    status: overallStatus(dimensions),
    readyForAuthoritativeUse: dimensions.every(dimension => dimension.status === "pass"),
    counts,
    dimensions,
    findings
  };
}

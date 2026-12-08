export const DESIGN_PARTNER_VALIDATION_CONTRACT_VERSION = "1.0.0";

const PARTICIPANT_IDS = Object.freeze(["DP-01", "DP-02", "DP-03", "DP-04", "DP-05"]);
const TASK_IDS = Object.freeze(["C1", "C2", "C3", "C4", "C5", "C6"]);
const ACCESSIBILITY_IDS = Object.freeze(Array.from({ length: 12 }, (_, index) => `A${String(index + 1).padStart(2, "0")}`));
const SIGNOFF_ROLES = Object.freeze(["validation-owner", "accessibility-lead", "triage-1", "triage-2", "privacy-review"]);
const SHA256_PATTERN = /^sha256:[a-f0-9]{64}$/u;
const GENERIC_VERSION_PATTERN = /(?:^|\b)(?:latest|current|aktuell|tbd|unknown)(?:\b|$)/iu;
const PLACEHOLDER_PATTERN = /^(?:tbd|todo|unknown|unbekannt|n\/?a|none|<[^>]+>)$/iu;
const EVIDENCE_REFERENCE_PATTERN = /^(?:evidence|private):\/\/(DP-\d{4}-\d{2}-\d{2}-\d{2})\/[A-Za-z0-9][A-Za-z0-9._~-]*(?:\/[A-Za-z0-9][A-Za-z0-9._~-]*)*$/u;
const SEMVER_PATTERN = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/u;
const GIT_OID_PATTERN = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u;
const STRICT_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/u;
const STRICT_DATE_TIME_PATTERN = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,3})?(Z|[+-](\d{2}):(\d{2}))$/u;
const ACCESSIBILITY_MATRIX = Object.freeze({
  A01: { os: /^macOS(?:\s|$)/iu, browser: /^Safari(?:\s|$)/iu, input: /^VoiceOver(?:\s|$)/iu, viewport: "1440x900", scale: "100%", profiles: ["B0"], scopes: ["C1", "C2", "C6"] },
  A02: { os: /^macOS(?:\s|$)/iu, browser: /^Safari(?:\s|$)/iu, input: /^VoiceOver(?:\s|$)/iu, viewport: "320x800", scale: "100%", profiles: ["B1"], scopes: ["C3", "C4", "reflow", "overlay-focus"] },
  A03: { os: /^(?:iOS|iPadOS)(?:\s|$)/iu, browser: /^Safari(?:\s|$)/iu, input: /^VoiceOver(?:\s|$).*\bTouch\b/iu, viewport: "390x844", scale: "dynamic-type-200%", profiles: ["B2"], scopes: ["C1", "C5", "mobile-navigation", "semantic-matrix", "semantic-graph", "semantic-scopes"] },
  A04: { os: /^Windows(?:\s|$)/iu, browser: /^Firefox(?:\s|$)/iu, input: /^NVDA(?:\s|$)/iu, viewport: "1366x768", scale: "100%", profiles: ["B0"], scopes: ["C1", "C2", "C3"] },
  A05: { os: /^Windows(?:\s|$)/iu, browser: /^Chrom(?:e|ium)(?:\s|$)/iu, input: /^NVDA(?:\s|$)/iu, viewport: "320x800", scale: "100%", profiles: ["B1"], scopes: ["C4", "C5", "C6", "scale-summary", "scale-overflow", "scale-detail-handoff", "scale-scope-picker"] },
  A06: { os: /^Windows(?:\s|$)/iu, browser: /^Edge(?:\s|$)/iu, input: /^NVDA(?:\s|$)/iu, viewport: "1440x900", scale: "zoom-200%", profiles: ["B2", "B3"], scopes: ["drawer", "dirty-guard", "inline-errors", "branding-save", "branding-block"] },
  A07: { os: /^Windows(?:\s|$)/iu, browser: /^Edge(?:\s|$)/iu, input: /^JAWS(?:\s|$)/iu, viewport: "1366x768", scale: "100%", profiles: ["B0"], scopes: ["C1", "C2", "C3"] },
  A08: { os: /^Windows(?:\s|$)/iu, browser: /^Chrom(?:e|ium)(?:\s|$)/iu, input: /^JAWS(?:\s|$)/iu, viewport: "320x800", scale: "100%", profiles: ["B1", "B2"], scopes: ["C4", "C5", "C6"] },
  A09: { os: /^Windows(?:\s|$)/iu, browser: /^Edge(?:\s|$)/iu, input: /^JAWS(?:\s|$)/iu, viewport: "1440x900", scale: "zoom-200%", profiles: ["B2", "B3"], scopes: ["recovery-confirmation", "error-status", "drawer", "branding"] },
  A10: { os: /^macOS(?:\s|$)/iu, browser: /^Safari(?:\s|$)/iu, input: /^(?:none|keine).*?(?:keyboard|Tastatur)/iu, viewport: "1440x900", scale: "100%", profiles: ["B0", "B1"], scopes: ["C1", "C2", "C3", "C4", "C5", "C6"] },
  A11: { os: /^Windows(?:\s|$)/iu, browser: /^Firefox(?:\s|$)/iu, input: /^(?:none|keine).*?(?:keyboard|Tastatur)/iu, viewport: "320x800", scale: "100%", profiles: ["B1", "B2"], scopes: ["mobile-core-actions", "overlays"] },
  A12: { os: /^Windows(?:\s|$)/iu, browser: /^Chrom(?:e|ium)(?:\s|$)/iu, input: /^(?:none|keine).*?(?:visual|visuell).*?(?:keyboard|Tastatur).*?(?:pointer|Zeigegerät)/iu, viewport: "1440x900+320x800", scale: "zoom-200%", profiles: ["B0", "B1", "B2", "B3"], scopes: ["contrast", "text-spacing", "focus-not-obscured", "reduced-motion", "target-size", "drag-alternative"] }
});

const isRecord = value => value !== null && typeof value === "object" && !Array.isArray(value);
const isDuration = value => Number.isFinite(value) && value >= 0;
const diagnostic = (code, path, message) => ({ code, path, message });

function requireRecord(value, path, diagnostics) {
  if (isRecord(value)) return value;
  diagnostics.push(diagnostic("contract.record", path, "must be an object"));
  return null;
}

function requireString(value, path, diagnostics, options = {}) {
  if (typeof value !== "string" || !value.trim()) {
    diagnostics.push(diagnostic("contract.string", path, "must be a non-empty string"));
    return null;
  }
  const normalized = value.trim();
  if (!options.allowNotApplicable && PLACEHOLDER_PATTERN.test(normalized)) {
    diagnostics.push(diagnostic("contract.placeholder", path, "must not be a placeholder value"));
  }
  if (options.sha256 && !SHA256_PATTERN.test(normalized)) {
    diagnostics.push(diagnostic("contract.sha256", path, "must be sha256 followed by 64 lowercase hexadecimal characters"));
  } else if (options.sha256 && /^(.)\1{63}$/u.test(normalized.slice("sha256:".length))) {
    diagnostics.push(diagnostic("contract.sha256-placeholder", path, "must not use an all-identical placeholder digest"));
  }
  if (options.exactVersion
      && (GENERIC_VERSION_PATTERN.test(normalized)
        || (!/\d/u.test(normalized) && !(options.allowNotApplicable && /^(?:none|keine)(?:\s|$)/iu.test(normalized))))) {
    diagnostics.push(diagnostic("contract.exact-version", path, "must name an exact numeric version, not a product name or latest/current/TBD"));
  }
  return normalized;
}

function requireEvidence(value, path, diagnostics, options = {}) {
  if (!Array.isArray(value) || value.length === 0) {
    diagnostics.push(diagnostic("contract.evidence", path, "must contain at least one evidence reference"));
    return false;
  }
  let valid = true;
  for (const [index, item] of value.entries()) {
    const itemPath = `${path}/${index}`;
    const referenceMatch = typeof item === "string" ? EVIDENCE_REFERENCE_PATTERN.exec(item) : null;
    if (!referenceMatch
        || item.split(/[/:?#]/u).some(segment => PLACEHOLDER_PATTERN.test(segment))) {
      diagnostics.push(diagnostic("contract.evidence-reference", itemPath, "must be a non-placeholder evidence:// or private:// reference with the run ID as authority and no query or fragment"));
      valid = false;
      continue;
    }
    if (options.runId && referenceMatch[1] !== options.runId) {
      diagnostics.push(diagnostic("contract.evidence-run", itemPath, "must bind to the validated run ID as its authority"));
      valid = false;
    }
    const previousPath = options.registry?.get(item);
    if (previousPath && previousPath !== itemPath) {
      diagnostics.push(diagnostic("contract.evidence-reuse", itemPath, `must use a precise reference distinct from ${previousPath}`));
      valid = false;
    } else {
      options.registry?.set(item, itemPath);
    }
  }
  return valid;
}

function validCalendarDate(year, month, day) {
  const value = new Date(Date.UTC(year, month - 1, day));
  return value.getUTCFullYear() === year && value.getUTCMonth() === month - 1 && value.getUTCDate() === day;
}

function isStrictDateTime(value) {
  const match = STRICT_DATE_TIME_PATTERN.exec(value);
  if (!match) return false;
  const [, year, month, day, hour, minute, second, zone, offsetHour = "0", offsetMinute = "0"] = match;
  if (!validCalendarDate(Number(year), Number(month), Number(day))) return false;
  if (Number(hour) > 23 || Number(minute) > 59 || Number(second) > 59) return false;
  if (zone !== "Z" && (Number(offsetHour) > 14 || Number(offsetMinute) > 59 || (Number(offsetHour) === 14 && Number(offsetMinute) !== 0))) return false;
  return !Number.isNaN(Date.parse(value));
}

function isStrictDate(value) {
  const match = STRICT_DATE_PATTERN.exec(value);
  return Boolean(match && validCalendarDate(Number(match[1]), Number(match[2]), Number(match[3])));
}

function exactStringSet(value, expected, path, diagnostics) {
  if (!Array.isArray(value)
      || value.length !== expected.length
      || new Set(value).size !== expected.length
      || value.some(item => typeof item !== "string")
      || expected.some(item => !value.includes(item))) {
    diagnostics.push(diagnostic("contract.exact-set", path, `must contain exactly ${expected.join(", ")}`));
    return false;
  }
  return true;
}

function deviationFieldSet(value, id, path, diagnostics) {
  const allowed = id === "A03"
    ? new Set(["browser", "assistiveTechnology"])
    : new Set(["os", "browser", "assistiveTechnology"]);
  if (!Array.isArray(value) || value.length === 0) {
    diagnostics.push(diagnostic("contract.deviation-fields", path, "must name at least one explicitly replaced environment field"));
    return new Set();
  }
  const fields = new Set();
  for (const field of value) {
    if (typeof field !== "string" || !allowed.has(field)) {
      diagnostics.push(diagnostic(
        "contract.deviation-field",
        path,
        id === "A03"
          ? "may replace only browser or assistiveTechnology; the real iOS/iPadOS platform is mandatory"
          : "may replace only os, browser, or assistiveTechnology"
      ));
      continue;
    }
    if (fields.has(field)) {
      diagnostics.push(diagnostic("contract.deviation-field", path, "must not contain duplicate environment fields"));
      continue;
    }
    fields.add(field);
  }
  return fields;
}

function exactIdMap(value, expectedIds, path, diagnostics) {
  if (!Array.isArray(value)) {
    diagnostics.push(diagnostic("contract.array", path, `must be an array containing exactly ${expectedIds.join(", ")}`));
    return new Map();
  }
  const records = new Map();
  for (const [index, item] of value.entries()) {
    if (!isRecord(item)) {
      diagnostics.push(diagnostic("contract.record", `${path}/${index}`, "must be an object"));
      continue;
    }
    const id = typeof item.id === "string" ? item.id : "";
    if (!expectedIds.includes(id)) {
      diagnostics.push(diagnostic("contract.id", `${path}/${index}/id`, `must be one of ${expectedIds.join(", ")}`));
      continue;
    }
    if (records.has(id)) {
      diagnostics.push(diagnostic("contract.duplicate-id", `${path}/${index}/id`, `${id} occurs more than once`));
      continue;
    }
    records.set(id, item);
  }
  for (const id of expectedIds) {
    if (!records.has(id)) diagnostics.push(diagnostic("contract.missing-id", path, `${id} is missing`));
  }
  if (value.length !== expectedIds.length) {
    diagnostics.push(diagnostic("contract.cardinality", path, `must contain exactly ${expectedIds.length} records`));
  }
  return records;
}

function taskResult(value, path, diagnostics, checkEvidence) {
  const diagnosticStart = diagnostics.length;
  const record = requireRecord(value, path, diagnostics);
  if (!record) return { record: null, valid: false };
  if (![0, 1, 2].includes(record.score)) {
    diagnostics.push(diagnostic("contract.task-score", `${path}/score`, "must be 0, 1, or 2; environment runs must be repeated"));
  }
  if (!isDuration(record.durationSeconds)) {
    diagnostics.push(diagnostic("contract.duration", `${path}/durationSeconds`, "must be a finite non-negative number"));
  }
  if (typeof record.censored !== "boolean") {
    diagnostics.push(diagnostic("contract.boolean", `${path}/censored`, "must be boolean"));
  } else if (record.score === 2 && record.censored) {
    diagnostics.push(diagnostic("contract.task-censoring", `${path}/censored`, "an independently successful task cannot be censored"));
  }
  checkEvidence(record.evidence, `${path}/evidence`);
  return { record, valid: diagnostics.length === diagnosticStart };
}

function median(values) {
  if (!values.length) return null;
  const sorted = [...values].sort((left, right) => left - right);
  return sorted[Math.floor(sorted.length / 2)];
}

export function evaluateDesignPartnerValidationRun(document) {
  const diagnostics = [];
  const root = requireRecord(document, "", diagnostics);
  if (!root) return { passed: false, diagnostics, metrics: null };

  if (root.contractVersion !== DESIGN_PARTNER_VALIDATION_CONTRACT_VERSION) {
    diagnostics.push(diagnostic(
      "contract.version",
      "/contractVersion",
      `must equal ${DESIGN_PARTNER_VALIDATION_CONTRACT_VERSION}`
    ));
  }
  const runId = requireString(root.runId, "/runId", diagnostics);
  const runIdMatch = typeof runId === "string" ? /^DP-(\d{4})-(\d{2})-(\d{2})-(\d{2})$/u.exec(runId) : null;
  const validRunId = runIdMatch
      && validCalendarDate(Number(runIdMatch[1]), Number(runIdMatch[2]), Number(runIdMatch[3]))
    ? runId
    : null;
  if (!validRunId) {
    diagnostics.push(diagnostic("contract.run-id", "/runId", "must use DP-YYYY-MM-DD-NN with a valid calendar date"));
  }
  const runStartedAt = requireString(root.runStartedAt, "/runStartedAt", diagnostics);
  const runStartedAtValid = typeof runStartedAt === "string" && isStrictDateTime(runStartedAt);
  if (runStartedAt && !runStartedAtValid) {
    diagnostics.push(diagnostic("contract.date-time", "/runStartedAt", "must be a strict ISO-8601 date-time with timezone"));
  }
  const runStartedAtEpoch = runStartedAtValid ? Date.parse(runStartedAt) : null;
  const evidenceRegistry = new Map();
  const checkEvidence = (value, path) => requireEvidence(value, path, diagnostics, { runId: validRunId, registry: evidenceRegistry });

  const candidate = requireRecord(root.candidate, "/candidate", diagnostics);
  const candidateSha256 = candidate
    ? requireString(candidate.artifactSha256, "/candidate/artifactSha256", diagnostics, { sha256: true })
    : null;
  if (candidate) {
    const packageVersion = requireString(candidate.packageVersion, "/candidate/packageVersion", diagnostics);
    if (packageVersion && !SEMVER_PATTERN.test(packageVersion)) {
      diagnostics.push(diagnostic("contract.semver", "/candidate/packageVersion", "must be an exact semantic version"));
    }
    const commit = requireString(candidate.commit, "/candidate/commit", diagnostics);
    if (commit && !GIT_OID_PATTERN.test(commit)) {
      diagnostics.push(diagnostic("contract.git-oid", "/candidate/commit", "must be a full 40- or 64-character lowercase Git object ID"));
    } else if (commit && /^(.)\1+$/u.test(commit)) {
      diagnostics.push(diagnostic("contract.git-oid-placeholder", "/candidate/commit", "must not use an all-identical placeholder Git object ID"));
    }
  }

  const fixtures = requireRecord(root.fixtures, "/fixtures", diagnostics);
  const fixtureSetSha256 = fixtures
    ? requireString(fixtures.setSha256, "/fixtures/setSha256", diagnostics, { sha256: true })
    : null;
  if (fixtures) {
    for (const fixtureId of ["S1", "S2", "S3", "S4", "S5", "S6", "S7"]) {
      requireString(fixtures[fixtureId], `/fixtures/${fixtureId}`, diagnostics, { sha256: true });
    }
  }
  const runContextValid = diagnostics.length === 0;

  const participantMap = exactIdMap(root.participants, PARTICIPANT_IDS, "/participants", diagnostics);
  const taskSuccessCounts = Object.fromEntries(TASK_IDS.map(id => [id, 0]));
  const ttfiValues = [];
  let ttfiUnderTenCount = 0;
  let northStarPassCount = 0;

  for (const id of PARTICIPANT_IDS) {
    const participant = participantMap.get(id);
    if (!participant) continue;
    const basePath = `/participants/${id}`;
    const participantContextDiagnosticStart = diagnostics.length;
    if (participant.independent !== true) {
      diagnostics.push(diagnostic("gate.independence", `${basePath}/independent`, `${id} must be independently confirmed`));
    }
    checkEvidence(participant.independenceEvidence, `${basePath}/independenceEvidence`);
    const participantSha256 = requireString(
      participant.candidateSha256,
      `${basePath}/candidateSha256`,
      diagnostics,
      { sha256: true }
    );
    if (candidateSha256 && participantSha256 && participantSha256 !== candidateSha256) {
      diagnostics.push(diagnostic("gate.candidate-hash", `${basePath}/candidateSha256`, `${id} did not use the frozen candidate hash`));
    }
    const participantFixtureSetSha256 = requireString(
      participant.fixtureSetSha256,
      `${basePath}/fixtureSetSha256`,
      diagnostics,
      { sha256: true }
    );
    if (fixtureSetSha256 && participantFixtureSetSha256 && participantFixtureSetSha256 !== fixtureSetSha256) {
      diagnostics.push(diagnostic("gate.fixture-set-hash", `${basePath}/fixtureSetSha256`, `${id} did not use the frozen fixture set`));
    }
    const participantContextValid = runContextValid && diagnostics.length === participantContextDiagnosticStart;

    const tasks = requireRecord(participant.tasks, `${basePath}/tasks`, diagnostics);
    const taskRecords = new Map();
    for (const taskId of TASK_IDS) {
      const result = taskResult(tasks?.[taskId], `${basePath}/tasks/${taskId}`, diagnostics, checkEvidence);
      taskRecords.set(taskId, result);
      if (participantContextValid && result.valid && result.record?.score === 2) taskSuccessCounts[taskId] += 1;
    }

    const c1Result = taskRecords.get("C1");
    const c1 = c1Result?.record;
    if (participantContextValid && c1Result?.valid && c1 && isDuration(c1.durationSeconds)) {
      const conservativeValue = c1.censored || c1.durationSeconds >= 600 ? 600 : c1.durationSeconds;
      ttfiValues.push(conservativeValue);
      if (c1.score === 2 && !c1.censored && c1.durationSeconds < 600) ttfiUnderTenCount += 1;
    }

    const northStarDiagnosticStart = diagnostics.length;
    const northStar = requireRecord(participant.northStar, `${basePath}/northStar`, diagnostics);
    if (northStar) {
      if (!isDuration(northStar.durationSeconds)) {
        diagnostics.push(diagnostic("contract.duration", `${basePath}/northStar/durationSeconds`, "must be a finite non-negative number"));
      }
      for (const field of ["censored", "noSolutionHint", "noPreparedIntermediate", "sameProfile", "zipDownloaded"]) {
        if (typeof northStar[field] !== "boolean") {
          diagnostics.push(diagnostic("contract.boolean", `${basePath}/northStar/${field}`, "must be boolean"));
        }
      }
      checkEvidence(northStar.evidence, `${basePath}/northStar/evidence`);
      if (participantContextValid
          && diagnostics.length === northStarDiagnosticStart
          && taskRecords.get("C5")?.valid
          && taskRecords.get("C5")?.record?.score === 2
          && taskRecords.get("C6")?.valid
          && taskRecords.get("C6")?.record?.score === 2
          && northStar.noSolutionHint === true
          && northStar.noPreparedIntermediate === true
          && northStar.sameProfile === true
          && northStar.zipDownloaded === true
          && northStar.censored === false
          && isDuration(northStar.durationSeconds)
          && northStar.durationSeconds < 900) {
        northStarPassCount += 1;
      }
    }
  }

  for (const taskId of TASK_IDS) {
    if (taskSuccessCounts[taskId] < 4) {
      diagnostics.push(diagnostic("gate.task-success", `/metrics/tasks/${taskId}`, `${taskId} requires at least 4/5 independent successes`));
    }
  }
  const ttfiMedian = ttfiValues.length === PARTICIPANT_IDS.length ? median(ttfiValues) : null;
  if (ttfiMedian === null || ttfiMedian > 300) {
    diagnostics.push(diagnostic("gate.ttfi.median", "/metrics/ttfi", "C1 median must be at most 300 seconds across five runs"));
  }
  if (ttfiUnderTenCount !== PARTICIPANT_IDS.length) {
    diagnostics.push(diagnostic("gate.ttfi.all-under-10", "/metrics/ttfi", "all five C1 runs must be independent and under 600 seconds"));
  }
  if (northStarPassCount !== PARTICIPANT_IDS.length) {
      diagnostics.push(diagnostic("gate.north-star.all-under-15", "/metrics/northStar", "all five C5-to-C6 journeys must be independent, unprepared, same-profile, and under 900 seconds with a downloaded ZIP"));
  }

  const preflight = requireRecord(root.preflight, "/preflight", diagnostics);
  if (preflight) {
    for (const field of ["verify", "reproducible", "e2e", "a11y"]) {
      if (preflight[field] !== true) diagnostics.push(diagnostic("gate.preflight", `/preflight/${field}`, `${field} must pass`));
    }
    const preflightSha256 = requireString(preflight.candidateSha256, "/preflight/candidateSha256", diagnostics, { sha256: true });
    if (candidateSha256 && preflightSha256 && preflightSha256 !== candidateSha256) {
      diagnostics.push(diagnostic("gate.candidate-hash", "/preflight/candidateSha256", "preflight did not use the frozen candidate hash"));
    }
    checkEvidence(preflight.evidence, "/preflight/evidence");
  }

  const scale = requireRecord(root.scale, "/scale", diagnostics);
  if (scale) {
    if (scale.passed !== true) diagnostics.push(diagnostic("gate.scale", "/scale/passed", "the S7 scale probe must pass"));
    const scaleCandidateSha256 = requireString(scale.candidateSha256, "/scale/candidateSha256", diagnostics, { sha256: true });
    const scaleFixtureSha256 = requireString(scale.fixtureSha256, "/scale/fixtureSha256", diagnostics, { sha256: true });
    if (candidateSha256 && scaleCandidateSha256 && scaleCandidateSha256 !== candidateSha256) {
      diagnostics.push(diagnostic("gate.candidate-hash", "/scale/candidateSha256", "scale probe did not use the frozen candidate hash"));
    }
    if (fixtures?.S7 && scaleFixtureSha256 && scaleFixtureSha256 !== fixtures.S7) {
      diagnostics.push(diagnostic("gate.fixture-hash", "/scale/fixtureSha256", "scale probe did not use the frozen S7 fixture hash"));
    }
    checkEvidence(scale.evidence, "/scale/evidence");
  }

  const accessibilityMap = exactIdMap(root.accessibility, ACCESSIBILITY_IDS, "/accessibility", diagnostics);
  let accessibilityCompleteCount = 0;
  for (const id of ACCESSIBILITY_IDS) {
    const row = accessibilityMap.get(id);
    if (!row) continue;
    const basePath = `/accessibility/${id}`;
    const rowDiagnosticStart = diagnostics.length;
    const expectedMatrix = ACCESSIBILITY_MATRIX[id];
    let approvedDeviationFields = new Set();
    if (row.deviation !== undefined && row.deviation !== null) {
      const deviationDiagnosticStart = diagnostics.length;
      const deviation = requireRecord(row.deviation, `${basePath}/deviation`, diagnostics);
      let requestedDeviationFields = new Set();
      if (deviation) {
        requestedDeviationFields = deviationFieldSet(
          deviation.replaces,
          id,
          `${basePath}/deviation/replaces`,
          diagnostics
        );
        if (deviation.approvedBeforeRun !== true) {
          diagnostics.push(diagnostic("contract.deviation-approval", `${basePath}/deviation/approvedBeforeRun`, "must be true"));
        }
        requireString(deviation.reason, `${basePath}/deviation/reason`, diagnostics);
        requireString(deviation.approvedBy, `${basePath}/deviation/approvedBy`, diagnostics);
        const approvedAt = requireString(deviation.approvedAt, `${basePath}/deviation/approvedAt`, diagnostics);
        if (approvedAt && !isStrictDateTime(approvedAt)) {
          diagnostics.push(diagnostic("contract.date-time", `${basePath}/deviation/approvedAt`, "must be a strict ISO-8601 date-time with timezone"));
        } else if (approvedAt && runStartedAtEpoch !== null && Date.parse(approvedAt) >= runStartedAtEpoch) {
          diagnostics.push(diagnostic("contract.deviation-time", `${basePath}/deviation/approvedAt`, "must be strictly before runStartedAt"));
        } else if (approvedAt && runStartedAtEpoch === null) {
          diagnostics.push(diagnostic("contract.deviation-time", `${basePath}/deviation/approvedAt`, "cannot be accepted without a valid runStartedAt"));
        }
        checkEvidence(deviation.evidence, `${basePath}/deviation/evidence`);
      }
      if (diagnostics.length === deviationDiagnosticStart) approvedDeviationFields = requestedDeviationFields;
    }
    const rowCandidateSha256 = requireString(row.candidateSha256, `${basePath}/candidateSha256`, diagnostics, { sha256: true });
    if (candidateSha256 && rowCandidateSha256 && rowCandidateSha256 !== candidateSha256) {
      diagnostics.push(diagnostic("gate.candidate-hash", `${basePath}/candidateSha256`, `${id} did not use the frozen candidate hash`));
    }
    if (row.complete !== true) {
      diagnostics.push(diagnostic("gate.accessibility.complete", `${basePath}/complete`, `${id} must be complete`));
    }
    if (!Number.isInteger(row.openP0P1) || row.openP0P1 !== 0) {
      diagnostics.push(diagnostic("gate.accessibility.p0p1", `${basePath}/openP0P1`, `${id} must have zero open P0/P1 findings`));
    }
    const environment = requireRecord(row.environment, `${basePath}/environment`, diagnostics);
    if (environment) {
      const os = requireString(environment.os, `${basePath}/environment/os`, diagnostics, { exactVersion: true });
      const browser = requireString(environment.browser, `${basePath}/environment/browser`, diagnostics, { exactVersion: true });
      const assistiveTechnology = requireString(environment.assistiveTechnology, `${basePath}/environment/assistiveTechnology`, diagnostics, {
        exactVersion: true,
        allowNotApplicable: ["A10", "A11", "A12"].includes(id)
      });
      if (!approvedDeviationFields.has("os") && os && !expectedMatrix.os.test(os)) {
        diagnostics.push(diagnostic("gate.accessibility.matrix", `${basePath}/environment/os`, `${id} does not match its required platform`));
      }
      if (!approvedDeviationFields.has("browser") && browser && !expectedMatrix.browser.test(browser)) {
        diagnostics.push(diagnostic("gate.accessibility.matrix", `${basePath}/environment/browser`, `${id} does not match its required browser`));
      }
      if (!approvedDeviationFields.has("assistiveTechnology") && assistiveTechnology && !expectedMatrix.input.test(assistiveTechnology)) {
        diagnostics.push(diagnostic("gate.accessibility.matrix", `${basePath}/environment/assistiveTechnology`, `${id} does not match its required input or assistive technology`));
      }
    }
    const configuration = requireRecord(row.configuration, `${basePath}/configuration`, diagnostics);
    if (configuration) {
      const viewport = requireString(configuration.viewport, `${basePath}/configuration/viewport`, diagnostics);
      const scale = requireString(configuration.scale, `${basePath}/configuration/scale`, diagnostics);
      if (viewport && viewport !== expectedMatrix.viewport) {
        diagnostics.push(diagnostic("gate.accessibility.matrix", `${basePath}/configuration/viewport`, `${id} must use ${expectedMatrix.viewport}`));
      }
      if (scale && scale !== expectedMatrix.scale) {
        diagnostics.push(diagnostic("gate.accessibility.matrix", `${basePath}/configuration/scale`, `${id} must use ${expectedMatrix.scale}`));
      }
      exactStringSet(configuration.profiles, expectedMatrix.profiles, `${basePath}/configuration/profiles`, diagnostics);
    }
    exactStringSet(row.coverage, expectedMatrix.scopes, `${basePath}/coverage`, diagnostics);
    const scopeEvidence = requireRecord(row.scopeEvidence, `${basePath}/scopeEvidence`, diagnostics);
    if (scopeEvidence) {
      for (const scope of expectedMatrix.scopes) {
        checkEvidence(scopeEvidence[scope], `${basePath}/scopeEvidence/${scope}`);
      }
    }
    if (id === "A03" && row.realDevice !== true) {
      diagnostics.push(diagnostic("gate.accessibility.real-touch", `${basePath}/realDevice`, "A03 requires a real iOS/iPadOS touch device"));
    }
    checkEvidence(row.evidence, `${basePath}/evidence`);
    if (diagnostics.length === rowDiagnosticStart) accessibilityCompleteCount += 1;
  }

  let deferredFindingCount = 0;
  const triage = requireRecord(root.triage, "/triage", diagnostics);
  if (triage) {
    for (const priority of ["openP0", "openP1"]) {
      if (!Number.isInteger(triage[priority]) || triage[priority] !== 0) {
        diagnostics.push(diagnostic("gate.triage", `/triage/${priority}`, `${priority} must equal zero`));
      }
    }
    if (!Array.isArray(triage.deferredFindings)) {
      diagnostics.push(diagnostic("contract.array", "/triage/deferredFindings", "must be an explicit array, including [] when no P2/P3 findings are deferred"));
    } else {
      const deferredIds = new Set();
      for (const [index, finding] of triage.deferredFindings.entries()) {
        const basePath = `/triage/deferredFindings/${index}`;
        const findingDiagnosticStart = diagnostics.length;
        const record = requireRecord(finding, basePath, diagnostics);
        if (!record) continue;
        const findingId = requireString(record.id, `${basePath}/id`, diagnostics);
        if (findingId && deferredIds.has(findingId)) {
          diagnostics.push(diagnostic("contract.duplicate-id", `${basePath}/id`, "deferred finding IDs must be unique"));
        } else if (findingId) {
          deferredIds.add(findingId);
        }
        if (!["P2", "P3"].includes(record.priority)) {
          diagnostics.push(diagnostic("contract.priority", `${basePath}/priority`, "must equal P2 or P3"));
        }
        requireString(record.publicScope, `${basePath}/publicScope`, diagnostics);
        requireString(record.ownerRole, `${basePath}/ownerRole`, diagnostics);
        const targetDate = requireString(record.targetDate, `${basePath}/targetDate`, diagnostics);
        if (targetDate && !isStrictDate(targetDate)) {
          diagnostics.push(diagnostic("contract.date", `${basePath}/targetDate`, "must be a valid YYYY-MM-DD calendar date"));
        } else if (targetDate && runStartedAtValid && targetDate < runStartedAt.slice(0, 10)) {
          diagnostics.push(diagnostic("gate.triage.target-date", `${basePath}/targetDate`, "must not precede the validation run date"));
        }
        checkEvidence(record.evidence, `${basePath}/evidence`);
        if (diagnostics.length === findingDiagnosticStart) deferredFindingCount += 1;
      }
    }
    checkEvidence(triage.evidence, "/triage/evidence");
  }

  const normalizedSignoffs = Array.isArray(root.signoffs)
    ? root.signoffs.map(item => (isRecord(item) ? { ...item, id: item.role } : item))
    : root.signoffs;
  const signoffMap = exactIdMap(normalizedSignoffs, SIGNOFF_ROLES, "/signoffs", diagnostics);
  for (const role of SIGNOFF_ROLES) {
    const signoff = signoffMap.get(role);
    if (!signoff) continue;
    const basePath = `/signoffs/${role}`;
    if (signoff.approved !== true) diagnostics.push(diagnostic("gate.signoff", `${basePath}/approved`, `${role} must approve`));
    requireString(signoff.owner, `${basePath}/owner`, diagnostics);
    const signedAt = requireString(signoff.signedAt, `${basePath}/signedAt`, diagnostics);
    if (signedAt && !isStrictDateTime(signedAt)) {
      diagnostics.push(diagnostic("contract.date-time", `${basePath}/signedAt`, "must be a strict ISO-8601 date-time with timezone"));
    } else if (signedAt && runStartedAtEpoch !== null && Date.parse(signedAt) < runStartedAtEpoch) {
      diagnostics.push(diagnostic("gate.signoff.time", `${basePath}/signedAt`, "must be at or after runStartedAt"));
    }
    checkEvidence(signoff.evidence, `${basePath}/evidence`);
  }
  const triageOwnerOneValue = signoffMap.get("triage-1")?.owner;
  const triageOwnerTwoValue = signoffMap.get("triage-2")?.owner;
  const triageOwnerOne = typeof triageOwnerOneValue === "string" ? triageOwnerOneValue.trim() : "";
  const triageOwnerTwo = typeof triageOwnerTwoValue === "string" ? triageOwnerTwoValue.trim() : "";
  if (triageOwnerOne && triageOwnerTwo && triageOwnerOne === triageOwnerTwo) {
    diagnostics.push(diagnostic("gate.signoff.distinct-triage", "/signoffs", "triage-1 and triage-2 must be different people"));
  }

  return {
    passed: diagnostics.length === 0,
    diagnostics,
    metrics: {
      taskSuccessCounts,
      ttfi: { values: [...ttfiValues].sort((left, right) => left - right), medianSeconds: ttfiMedian, underTenMinutes: ttfiUnderTenCount },
      northStar: { passedUnderFifteenMinutes: northStarPassCount },
      accessibility: { completedRows: accessibilityCompleteCount },
      triage: { deferredFindings: deferredFindingCount }
    }
  };
}

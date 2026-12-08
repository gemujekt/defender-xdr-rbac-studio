export const POLLING_SYNC_STATE_API_VERSION = "1.2.0";

export const DEFAULT_POLLING_SYNC_POLICY = Object.freeze({
  pollIntervalMs: 15 * 60 * 1000,
  partialRetryMs: 60 * 1000,
  backoffBaseMs: 30 * 1000,
  backoffMaxMs: 60 * 60 * 1000,
  jitterRatio: 0.2,
  freshnessTtlMs: 15 * 60 * 1000,
  maxSnapshotFutureSkewMs: 5 * 60 * 1000,
  maxRunDurationMs: 90 * 1000,
  lockTtlMs: 2 * 60 * 1000
});

function instant(value, field) {
  const milliseconds = value instanceof Date ? value.getTime() : typeof value === "number" ? value : Date.parse(value);
  if (!Number.isFinite(milliseconds)) throw new TypeError(`${field} must be a valid point in time.`);
  return milliseconds;
}

const iso = milliseconds => new Date(milliseconds).toISOString();

function positiveInteger(value, fallback, field) {
  const candidate = value ?? fallback;
  if (!Number.isSafeInteger(candidate) || candidate <= 0) throw new RangeError(`${field} must be a positive integer.`);
  return candidate;
}

function nonNegativeInteger(value, fallback, field) {
  const candidate = value ?? fallback;
  if (!Number.isSafeInteger(candidate) || candidate < 0) throw new RangeError(`${field} must be a non-negative integer.`);
  return candidate;
}

export function normalizePollingSyncPolicy(policy = {}) {
  const result = {
    pollIntervalMs: positiveInteger(policy.pollIntervalMs, DEFAULT_POLLING_SYNC_POLICY.pollIntervalMs, "pollIntervalMs"),
    partialRetryMs: positiveInteger(policy.partialRetryMs, DEFAULT_POLLING_SYNC_POLICY.partialRetryMs, "partialRetryMs"),
    backoffBaseMs: positiveInteger(policy.backoffBaseMs, DEFAULT_POLLING_SYNC_POLICY.backoffBaseMs, "backoffBaseMs"),
    backoffMaxMs: positiveInteger(policy.backoffMaxMs, DEFAULT_POLLING_SYNC_POLICY.backoffMaxMs, "backoffMaxMs"),
    freshnessTtlMs: positiveInteger(policy.freshnessTtlMs, DEFAULT_POLLING_SYNC_POLICY.freshnessTtlMs, "freshnessTtlMs"),
    maxSnapshotFutureSkewMs: nonNegativeInteger(
      policy.maxSnapshotFutureSkewMs,
      DEFAULT_POLLING_SYNC_POLICY.maxSnapshotFutureSkewMs,
      "maxSnapshotFutureSkewMs"
    ),
    maxRunDurationMs: positiveInteger(policy.maxRunDurationMs, DEFAULT_POLLING_SYNC_POLICY.maxRunDurationMs, "maxRunDurationMs"),
    lockTtlMs: positiveInteger(policy.lockTtlMs, DEFAULT_POLLING_SYNC_POLICY.lockTtlMs, "lockTtlMs"),
    jitterRatio: policy.jitterRatio ?? DEFAULT_POLLING_SYNC_POLICY.jitterRatio
  };
  if (typeof result.jitterRatio !== "number" || result.jitterRatio < 0 || result.jitterRatio > 1) {
    throw new RangeError("jitterRatio must be between 0 and 1.");
  }
  if (result.backoffMaxMs < result.backoffBaseMs) {
    throw new RangeError("backoffMaxMs must not be less than backoffBaseMs.");
  }
  if (result.lockTtlMs <= result.maxRunDurationMs) {
    throw new RangeError("lockTtlMs must be greater than maxRunDurationMs.");
  }
  return Object.freeze(result);
}

export function createInitialPollingSyncState() {
  return {
    apiVersion: POLLING_SYNC_STATE_API_VERSION,
    lastOutcome: "idle",
    freshness: "unknown",
    consecutiveFailures: 0,
    consecutivePartialRuns: 0,
    partialSignature: null,
    lastAttemptAt: null,
    lastSuccessfulCollectionAt: null,
    lastCompleteAt: null,
    freshUntil: null,
    nextAttemptAt: null,
    lastError: null
  };
}

export function evaluatePollingFreshness(state, now) {
  const result = { ...createInitialPollingSyncState(), ...(state || {}) };
  const nowMs = instant(now, "now");
  if (!result.lastCompleteAt || !result.freshUntil) result.freshness = "unknown";
  else result.freshness = nowMs <= instant(result.freshUntil, "freshUntil") ? "fresh" : "stale";
  return result;
}

/**
 * Rebinds freshness to the capture evidence of the durable complete snapshot.
 *
 * This is deliberately separate from lastAttemptAt/nextAttemptAt: those fields
 * describe scheduler runtime, whereas lastCompleteAt/freshUntil describe how
 * old the tenant evidence really is. It also safely upgrades persisted v1.0
 * state whose freshness used to be based on the time the poll finished.
 */
export function bindPollingFreshnessToEvidence(state, {
  evidenceAt,
  now,
  policy
}) {
  const normalized = normalizePollingSyncPolicy(policy);
  const evidenceMs = instant(evidenceAt, "evidenceAt");
  const next = {
    ...createInitialPollingSyncState(),
    ...(state || {}),
    apiVersion: POLLING_SYNC_STATE_API_VERSION,
    lastCompleteAt: iso(evidenceMs),
    freshUntil: iso(evidenceMs + normalized.freshnessTtlMs)
  };
  return evaluatePollingFreshness(next, now ?? evidenceMs);
}

export function isPollingDue(state, now) {
  if (!state?.nextAttemptAt) return true;
  return instant(now, "now") >= instant(state.nextAttemptAt, "nextAttemptAt");
}

export function calculateBackoffDelay(policy, consecutiveFailures, randomValue) {
  const normalized = normalizePollingSyncPolicy(policy);
  if (!Number.isSafeInteger(consecutiveFailures) || consecutiveFailures < 1) {
    throw new RangeError("consecutiveFailures must be at least 1.");
  }
  if (typeof randomValue !== "number" || randomValue < 0 || randomValue >= 1) {
    throw new RangeError("randomValue must be in the interval [0, 1).");
  }
  const exponent = Math.min(consecutiveFailures - 1, 52);
  const unjittered = Math.min(normalized.backoffMaxMs, normalized.backoffBaseMs * (2 ** exponent));
  const factor = 1 + normalized.jitterRatio * ((2 * randomValue) - 1);
  return Math.max(1, Math.round(unjittered * factor));
}

/**
 * Delay after a partial run. The first partial run retries after
 * partialRetryMs; every further partial run with the same failure signature
 * doubles the delay up to pollIntervalMs, so a permanently missing permission
 * or licence does not trigger a full collection every minute.
 */
export function calculatePartialRetryDelay(policy, consecutivePartialRuns) {
  const normalized = normalizePollingSyncPolicy(policy);
  const runs = Number.isSafeInteger(consecutivePartialRuns) && consecutivePartialRuns > 0 ? consecutivePartialRuns : 1;
  const exponent = Math.min(runs - 1, 52);
  const ceiling = Math.max(normalized.partialRetryMs, normalized.pollIntervalMs);
  return Math.min(ceiling, normalized.partialRetryMs * (2 ** exponent));
}

function normalizedSignature(value) {
  if (typeof value !== "string") return null;
  const signature = value.trim();
  return signature ? signature.slice(0, 4096) : null;
}

/** Pure state transition; it neither schedules timers nor performs I/O. */
export function transitionPollingSyncState(previousState, {
  outcome,
  at,
  evidenceAt = at,
  retryAsPartial = false,
  partialSignature = null,
  policy,
  randomValue = 0.5,
  error = null
}) {
  const normalized = normalizePollingSyncPolicy(policy);
  const previous = evaluatePollingFreshness(previousState || createInitialPollingSyncState(), at);
  const atMs = instant(at, "at");
  const previousPartialRuns = Number.isSafeInteger(previous.consecutivePartialRuns) && previous.consecutivePartialRuns > 0
    ? previous.consecutivePartialRuns
    : 0;
  const next = {
    ...previous,
    apiVersion: POLLING_SYNC_STATE_API_VERSION,
    lastOutcome: outcome,
    consecutivePartialRuns: previousPartialRuns,
    partialSignature: normalizedSignature(previous.partialSignature),
    lastAttemptAt: iso(atMs)
  };

  if (outcome === "complete") {
    const evidenceMs = instant(evidenceAt, "evidenceAt");
    next.consecutiveFailures = 0;
    next.consecutivePartialRuns = 0;
    next.partialSignature = null;
    next.lastSuccessfulCollectionAt = iso(atMs);
    next.lastCompleteAt = iso(evidenceMs);
    next.freshUntil = iso(evidenceMs + normalized.freshnessTtlMs);
    next.nextAttemptAt = iso(atMs + normalized.pollIntervalMs);
    next.lastError = null;
  } else if (outcome === "partial") {
    const signature = normalizedSignature(partialSignature);
    // Complete and failure outcomes reset the counter, so a positive count
    // means the previous runs were partial (possibly with idempotent replays
    // in between, which keep the escalation level).
    const sameCause = previousPartialRuns > 0
      && signature !== null
      && signature === normalizedSignature(previous.partialSignature);
    next.consecutiveFailures = 0;
    next.consecutivePartialRuns = sameCause ? previousPartialRuns + 1 : 1;
    next.partialSignature = signature;
    next.lastSuccessfulCollectionAt = iso(atMs);
    next.nextAttemptAt = iso(atMs + calculatePartialRetryDelay(normalized, next.consecutivePartialRuns));
    next.lastError = error ? { code: error.code || "partial-snapshot", message: String(error.message || error.code || "The run returned only a partial data state.") } : null;
  } else if (outcome === "unchanged") {
    // An idempotent replay neither proves nor disproves the partial cause, so
    // the escalation level is kept as is.
    next.consecutiveFailures = 0;
    next.lastSuccessfulCollectionAt = iso(atMs);
    next.nextAttemptAt = iso(atMs + (retryAsPartial
      ? calculatePartialRetryDelay(normalized, previousPartialRuns)
      : normalized.pollIntervalMs));
    next.lastError = null;
  } else if (outcome === "failure") {
    next.consecutivePartialRuns = 0;
    next.partialSignature = null;
    next.consecutiveFailures = previous.consecutiveFailures + 1;
    const delay = calculateBackoffDelay(normalized, next.consecutiveFailures, randomValue);
    next.nextAttemptAt = iso(atMs + delay);
    next.lastError = {
      code: error?.code || "collection-failed",
      message: String(error?.message || "Capturing the data state failed.")
    };
  } else {
    throw new RangeError(`Unknown polling outcome: ${String(outcome)}`);
  }

  return evaluatePollingFreshness(next, atMs);
}

import {
  bindPollingFreshnessToEvidence,
  createInitialPollingSyncState,
  evaluatePollingFreshness,
  isPollingDue,
  normalizePollingSyncPolicy,
  transitionPollingSyncState
} from "../domain/polling-sync-state.mjs";
import {
  materializeObservedSnapshot,
  registerQuarantinedContractDrift,
  registerTenantSnapshotDrift
} from "../domain/tenant-snapshot-drift.mjs";
import { TENANT_SNAPSHOT_DATA_COLLECTIONS } from "../domain/tenant-snapshot-semantics.mjs";
import { verifySignedTenantSnapshotEnvelope } from "../infrastructure/integrity/signed-tenant-snapshot-envelope.mjs";
import { verifyTenantSnapshotContentHash } from "../infrastructure/integrity/tenant-snapshot-content-hash.mjs";

export const TENANT_SNAPSHOT_SYNC_API_VERSION = "1.3.0";
export const TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT = Object.freeze({
  kind: "defender-rbac-tenant-snapshot-sync-record",
  version: "1.0.0",
  artifactVerification: "signed-envelope-external-trust-v1"
});

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const normalizedTenantId = value => String(value ?? "").trim().toLowerCase();

function errorInfo(error, fallbackCode) {
  return {
    code: typeof error?.code === "string" && error.code ? error.code : fallbackCode,
    message: String(error?.message || fallbackCode)
  };
}

function nowFrom(clock) {
  const value = typeof clock === "function" ? clock() : clock.now();
  const milliseconds = value instanceof Date ? value.getTime() : typeof value === "number" ? value : Date.parse(value);
  if (!Number.isFinite(milliseconds)) throw new TypeError("The injected clock did not return a valid time.");
  return new Date(milliseconds).toISOString();
}

function assertDependencies({
  collector,
  validator,
  store,
  lock,
  clock,
  random,
  runIdFactory,
  preparePublication,
  resolveTrustedPublicationKey
}) {
  if (typeof collector?.collect !== "function") throw new TypeError("collector.collect fehlt.");
  if (typeof validator !== "function") throw new TypeError("validator must be a function.");
  if (typeof store?.read !== "function" || typeof store?.publishAtomic !== "function") {
    throw new TypeError("store requires read and publishAtomic.");
  }
  if (typeof lock?.acquire !== "function") throw new TypeError("lock.acquire fehlt.");
  if (typeof clock !== "function" && typeof clock?.now !== "function") throw new TypeError("clock.now fehlt.");
  if (typeof random !== "function") throw new TypeError("random must be a function.");
  if (typeof runIdFactory !== "function") throw new TypeError("runIdFactory must be a function.");
  if (typeof preparePublication !== "function") throw new TypeError("preparePublication must be a function.");
  if (resolveTrustedPublicationKey !== undefined && typeof resolveTrustedPublicationKey !== "function") {
    throw new TypeError("resolveTrustedPublicationKey must be a synchronous function.");
  }
}

function hasVerifiedSyncRecordContract(record) {
  return record?.recordContract?.kind === TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT.kind
    && record.recordContract.version === TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT.version
    && record.recordContract.artifactVerification === TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT.artifactVerification;
}

function artifactMatchesSnapshot(artifact, snapshot) {
  if (artifact == null) return true;
  return asRecord(artifact)
    && asRecord(snapshot)
    && artifact.tenantId === snapshot.tenant?.id
    && artifact.snapshotId === snapshot.snapshotId
    && artifact.contentHash === snapshot.contentHash;
}

function normalizeRecord(record, policy, now) {
  if (!record) {
    return {
      requiresSanitization: false,
      recordContract: TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT,
      revision: 0,
      latestSnapshot: null,
      lastCompleteSnapshot: null,
      lastCompleteArtifact: null,
      observedSnapshot: null,
      artifact: null,
      quarantine: null,
      syncState: createInitialPollingSyncState()
    };
  }
  const lastCompleteSnapshot = record.lastCompleteSnapshot ?? null;
  const latestSnapshot = record.latestSnapshot ?? null;
  const verifiedRecordContract = hasVerifiedSyncRecordContract(record);
  const artifact = verifiedRecordContract && artifactMatchesSnapshot(record.artifact, latestSnapshot)
    ? record.artifact ?? null
    : null;
  const latestMatchesComplete = latestSnapshot?.snapshotId === lastCompleteSnapshot?.snapshotId
    && latestSnapshot?.contentHash === lastCompleteSnapshot?.contentHash;
  const explicitLastCompleteArtifact = Object.hasOwn(record, "lastCompleteArtifact")
    ? record.lastCompleteArtifact ?? null
    : latestMatchesComplete ? artifact : null;
  const lastCompleteArtifact = verifiedRecordContract
    && artifactMatchesSnapshot(explicitLastCompleteArtifact, lastCompleteSnapshot)
    ? explicitLastCompleteArtifact
    : null;
  const requiresSanitization = !verifiedRecordContract
    || (record.artifact ?? null) !== artifact
    || (record.lastCompleteArtifact ?? null) !== lastCompleteArtifact;
  let syncState = { ...createInitialPollingSyncState(), ...(record.syncState || {}) };
  if (lastCompleteSnapshot?.capturedAt) {
    try {
      syncState = bindPollingFreshnessToEvidence(syncState, {
        evidenceAt: lastCompleteSnapshot.capturedAt,
        now,
        policy
      });
    } catch {
      syncState = { ...syncState, freshness: "unknown", lastCompleteAt: null, freshUntil: null };
    }
  } else if (syncState.lastCompleteAt || syncState.freshUntil) {
    // Persisted freshness without its evidence snapshot cannot be trusted.
    syncState = { ...syncState, freshness: "unknown", lastCompleteAt: null, freshUntil: null };
  }
  return {
    requiresSanitization,
    recordContract: TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT,
    revision: Number.isSafeInteger(record.revision) && record.revision >= 0 ? record.revision : 0,
    latestSnapshot,
    lastCompleteSnapshot,
    lastCompleteArtifact,
    observedSnapshot: record.observedSnapshot ?? record.lastCompleteSnapshot ?? record.latestSnapshot ?? null,
    artifact,
    quarantine: record.quarantine ?? null,
    syncState
  };
}

function snapshotEvidence(snapshot, source) {
  const capturedAt = Date.parse(snapshot?.capturedAt);
  const publishedAt = snapshot?.publishedAt == null ? capturedAt : Date.parse(snapshot.publishedAt);
  if (!Number.isFinite(capturedAt) || !Number.isFinite(publishedAt)) return null;
  return {
    source,
    snapshotId: snapshot.snapshotId ?? null,
    contentHash: snapshot.contentHash ?? null,
    capturedAt,
    publishedAt
  };
}

function acceptedSnapshotEvidence(record) {
  const candidates = [
    ["latestSnapshot", record.latestSnapshot],
    ["observedSnapshot", record.observedSnapshot],
    ["lastCompleteSnapshot", record.lastCompleteSnapshot]
  ];
  const result = [];
  const seen = new Set();
  for (const [source, snapshot] of candidates) {
    if (!asRecord(snapshot)) continue;
    const key = JSON.stringify([
      snapshot.snapshotId ?? null,
      snapshot.contentHash ?? null,
      snapshot.capturedAt ?? null,
      snapshot.publishedAt ?? null
    ]);
    if (seen.has(key)) continue;
    seen.add(key);
    result.push({ source, snapshot, evidence: snapshotEvidence(snapshot, source) });
  }
  return result;
}

function snapshotEvidenceGate(record, snapshot, { now, maxFutureSkewMs }) {
  const diagnostic = (code, path, message, details) => ({
    severity: "error",
    phase: "replay-protection",
    code,
    path,
    message,
    details
  });
  const candidate = snapshotEvidence(snapshot, "candidate");
  if (!candidate) {
    return {
      code: "snapshot-evidence-invalid",
      message: "The capture time of the snapshot cannot be evaluated.",
      diagnostics: [diagnostic(
        "snapshot-evidence-invalid",
        "",
        "capturedAt and publishedAt must be valid timestamps for replay protection.",
        { capturedAt: snapshot?.capturedAt ?? null, publishedAt: snapshot?.publishedAt ?? null }
      )]
    };
  }
  const nowMs = Date.parse(now);
  const futureLimit = nowMs + maxFutureSkewMs;
  const futureDiagnostics = [];
  if (candidate.capturedAt > futureLimit) {
    futureDiagnostics.push(diagnostic(
      "snapshot-captured-at-in-future",
      "/capturedAt",
      "capturedAt is in the future beyond the permitted clock skew.",
      {
        candidate: new Date(candidate.capturedAt).toISOString(),
        verificationTime: new Date(nowMs).toISOString(),
        maxFutureSkewMs
      }
    ));
  }
  if (candidate.publishedAt > futureLimit) {
    futureDiagnostics.push(diagnostic(
      "snapshot-published-at-in-future",
      "/publishedAt",
      "publishedAt (or capturedAt when null) is in the future beyond the permitted clock skew.",
      {
        candidate: new Date(candidate.publishedAt).toISOString(),
        verificationTime: new Date(nowMs).toISOString(),
        maxFutureSkewMs
      }
    ));
  }
  const inspectNestedTimestamp = ({ value, path, code, label }) => {
    if (value == null) return;
    const milliseconds = Date.parse(value);
    if (!Number.isFinite(milliseconds)) {
      futureDiagnostics.push(diagnostic(
        "snapshot-nested-evidence-invalid",
        path,
        `${label} is not a timestamp the runtime can compare.`,
        { value }
      ));
    } else if (milliseconds > futureLimit) {
      futureDiagnostics.push(diagnostic(
        code,
        path,
        `${label} is in the future beyond the permitted clock skew.`,
        {
          candidate: new Date(milliseconds).toISOString(),
          verificationTime: new Date(nowMs).toISOString(),
          maxFutureSkewMs
        }
      ));
    }
  };
  const sources = Array.isArray(snapshot.sources) ? snapshot.sources : [];
  sources.forEach((source, index) => {
    inspectNestedTimestamp({
      value: source?.startedAt,
      path: `/sources/${index}/startedAt`,
      code: "snapshot-source-started-at-in-future",
      label: "sources[].startedAt"
    });
    inspectNestedTimestamp({
      value: source?.completedAt,
      path: `/sources/${index}/completedAt`,
      code: "snapshot-source-completed-at-in-future",
      label: "sources[].completedAt"
    });
  });
  for (const collection of TENANT_SNAPSHOT_DATA_COLLECTIONS) {
    const entities = Array.isArray(snapshot.data?.[collection]) ? snapshot.data[collection] : [];
    entities.forEach((entity, index) => inspectNestedTimestamp({
      value: entity?.capturedAt,
      path: `/data/${collection}/${index}/capturedAt`,
      code: "snapshot-entity-captured-at-in-future",
      label: `${collection}[].capturedAt`
    }));
  }
  if (futureDiagnostics.length) {
    const hasFutureEvidence = futureDiagnostics.some(item => item.code.endsWith("-in-future"));
    return {
      code: hasFutureEvidence ? "snapshot-evidence-in-future" : "snapshot-evidence-invalid",
      message: hasFutureEvidence
        ? "The timestamps of the snapshot are too far in the future. Check the system clock of the collection service."
        : "A timestamp within the snapshot cannot be evaluated.",
      diagnostics: futureDiagnostics
    };
  }

  const accepted = acceptedSnapshotEvidence(record);
  const corruptHighWater = accepted.find(item => !item.evidence);
  if (corruptHighWater) {
    return {
      code: "snapshot-high-water-invalid",
      message: "The stored high-water mark of the capture times cannot be evaluated.",
      diagnostics: [diagnostic(
        "snapshot-high-water-invalid",
        "",
        "A stored, already accepted snapshot has no evaluable capture time; a replacement is rejected for safety.",
        { source: corruptHighWater.source, snapshotId: corruptHighWater.snapshot?.snapshotId ?? null }
      )]
    };
  }
  const highWater = accepted.map(item => item.evidence);
  if (!highWater.length) return null;

  const maxCapturedAt = Math.max(...highWater.map(item => item.capturedAt));
  const maxPublishedAt = Math.max(...highWater.map(item => item.publishedAt));
  const regressions = [];
  if (candidate.capturedAt < maxCapturedAt) {
    regressions.push(diagnostic(
      "snapshot-captured-at-regression",
      "/capturedAt",
      "capturedAt is before the most recently accepted high-water mark.",
      {
        candidate: new Date(candidate.capturedAt).toISOString(),
        highWater: new Date(maxCapturedAt).toISOString()
      }
    ));
  }
  if (candidate.publishedAt < maxPublishedAt) {
    regressions.push(diagnostic(
      "snapshot-published-at-regression",
      "/publishedAt",
      "publishedAt (or capturedAt when null) is before the most recently accepted high-water mark.",
      {
        candidate: new Date(candidate.publishedAt).toISOString(),
        highWater: new Date(maxPublishedAt).toISOString()
      }
    ));
  }
  if (regressions.length) {
    return {
      action: "quarantine",
      code: "snapshot-evidence-regression",
      message: "An older snapshot must not roll back the most recently accepted state.",
      diagnostics: regressions
    };
  }

  const sameEvidence = highWater.find(item => (
    item.capturedAt === candidate.capturedAt && item.publishedAt === candidate.publishedAt
  ));
  if (sameEvidence) {
    const sameContent = sameEvidence.contentHash === candidate.contentHash;
    if (sameContent) {
      return {
        action: "unchanged",
        code: "snapshot-replay-unchanged",
        message: "The already accepted snapshot was delivered again unchanged.",
        diagnostics: []
      };
    }
    return {
      action: "quarantine",
      code: "snapshot-evidence-conflict",
      message: "Different content was delivered for an already accepted capture time.",
      diagnostics: [diagnostic(
        "snapshot-evidence-conflict",
        "/contentHash",
        "Identical capturedAt/publishedAt timestamps must not be overwritten with a different contentHash.",
        {
          highWaterSource: sameEvidence.source,
          highWaterSnapshotId: sameEvidence.snapshotId,
          highWaterContentHash: sameEvidence.contentHash,
          candidateSnapshotId: candidate.snapshotId,
          candidateContentHash: candidate.contentHash
        }
      )]
    };
  }

  const reusedIdentity = highWater.find(item => (
    item.snapshotId === candidate.snapshotId || item.contentHash === candidate.contentHash
  ));
  if (reusedIdentity) {
    return {
      action: "quarantine",
      code: "snapshot-identity-conflict",
      message: "Snapshot ID or contentHash was reused with a different capture time.",
      diagnostics: [diagnostic(
        "snapshot-identity-conflict",
        "/snapshotId",
        "Accepted snapshot identities must not be bound to new capture times.",
        {
          highWaterSource: reusedIdentity.source,
          highWaterSnapshotId: reusedIdentity.snapshotId,
          highWaterContentHash: reusedIdentity.contentHash,
          candidateSnapshotId: candidate.snapshotId,
          candidateContentHash: candidate.contentHash
        }
      )]
    };
  }
  return null;
}

function verifyPreparedPublicationArtifact(artifact, snapshot, {
  tenantId,
  now,
  trustedPublicationKeys,
  resolveTrustedPublicationKey,
  publicationVerificationPolicy,
  requireAuthoritative
}) {
  const verification = verifySignedTenantSnapshotEnvelope(artifact, {
    ...(asRecord(publicationVerificationPolicy) || {}),
    trustedKeys: trustedPublicationKeys,
    resolveTrustedKey: resolveTrustedPublicationKey,
    expectedTenantId: tenantId,
    expectedSnapshotId: snapshot.snapshotId,
    requireAuthoritative,
    now: Date.parse(now)
  });
  const diagnostics = [...verification.diagnostics];
  const addBindingError = (code, path, message, expected, actual) => {
    diagnostics.push({
      severity: "error",
      phase: "publication-binding",
      code,
      path,
      message,
      details: { expected, actual }
    });
  };
  if (artifact?.tenantId !== snapshot.tenant?.id) {
    addBindingError(
      "publication-artifact-tenant-mismatch",
      "/tenantId",
      "The publication artifact is not unambiguously bound to the tenant of the snapshot.",
      snapshot.tenant?.id ?? null,
      artifact?.tenantId ?? null
    );
  }
  if (artifact?.snapshotId !== snapshot.snapshotId) {
    addBindingError(
      "publication-artifact-snapshot-mismatch",
      "/snapshotId",
      "The publication artifact is not exactly bound to the candidate snapshot ID.",
      snapshot.snapshotId,
      artifact?.snapshotId ?? null
    );
  }
  if (artifact?.contentHash !== snapshot.contentHash) {
    addBindingError(
      "publication-artifact-content-hash-mismatch",
      "/contentHash",
      "The publication artifact is not exactly bound to the verified candidate hash.",
      snapshot.contentHash,
      artifact?.contentHash ?? null
    );
  }
  return {
    valid: verification.valid && diagnostics.every(item => item.severity !== "error"),
    diagnostics
  };
}

/** Compact, secret-free per-source status for operator output. */
function sourceOverview(snapshot) {
  const sources = Array.isArray(snapshot?.sources) ? snapshot.sources : [];
  return sources.map(source => ({
    id: String(source?.id ?? ""),
    status: String(source?.status ?? ""),
    pages: Number.isSafeInteger(source?.pages) ? source.pages : 0,
    retries: Number.isSafeInteger(source?.retries) ? source.retries : 0,
    errors: (Array.isArray(source?.errors) ? source.errors : []).slice(0, 20).map(entry => ({
      code: String(entry?.code ?? ""),
      message: String(entry?.message ?? "")
    }))
  }));
}

/**
 * Summarizes why a published run is not complete. The message names every
 * incomplete source with its error codes so operators can act on it; the
 * signature is stable across runs with the same cause and drives the
 * escalating partial-retry backoff.
 */
const SOURCE_STATUS_LABELS = Object.freeze({
  complete: "complete",
  partial: "incomplete",
  forbidden: "access denied",
  unavailable: "not read",
  failed: "failed"
});

function partialRunSummary(snapshot) {
  const sources = Array.isArray(snapshot?.sources) ? snapshot.sources : [];
  const incomplete = [];
  for (const source of sources) {
    const errors = Array.isArray(source?.errors) ? source.errors : [];
    if (source?.status === "complete" && !errors.length) continue;
    const codes = [...new Set(errors.map(entry => String(entry?.code ?? "").trim()).filter(Boolean))].sort();
    incomplete.push({
      id: String(source?.id ?? "unnamed"),
      status: String(source?.status ?? "unknown"),
      codes
    });
  }
  incomplete.sort((left, right) => left.id.localeCompare(right.id, "en"));
  if (!incomplete.length) {
    return {
      message: "The data state is not confirmed as complete and therefore carries no deletion authority.",
      signature: `non-authoritative:${String(snapshot?.status ?? "unknown")}`
    };
  }
  const described = incomplete.map(({ id, status, codes }) => {
    const shown = codes.slice(0, 5).join(", ");
    const label = SOURCE_STATUS_LABELS[status] ?? status;
    return `${id}: ${label}${codes.length ? ` (${shown}${codes.length > 5 ? ", …" : ""})` : ""}`;
  });
  return {
    message: `Partial state without deletion authority. Incomplete sources: ${described.join("; ")}.`,
    signature: incomplete.map(({ id, status, codes }) => `${id}=${status}:${codes.join("+")}`).join("|")
  };
}

function quarantineMetadata(snapshot, observedAt, reason, diagnostics) {
  return {
    observedAt,
    reason,
    snapshotId: snapshot?.snapshotId ?? null,
    kind: snapshot?.kind ?? null,
    schemaVersion: snapshot?.schemaVersion ?? null,
    contentHash: snapshot?.contentHash ?? null,
    producer: asRecord(snapshot?.producer) ? {
      name: snapshot.producer.name ?? null,
      release: snapshot.producer.release ?? null,
      normalizerVersion: snapshot.producer.normalizerVersion ?? null,
      contractFingerprint: snapshot.producer.contractFingerprint ?? null
    } : null,
    diagnostics: structuredClone(diagnostics)
  };
}

async function runWithinDeadline({ operation, wallDeadlineMs, externalSignal, timeoutCode, timeoutMessage, abortable = false }) {
  if (externalSignal?.aborted) {
    const error = new Error("The run was aborted before the next step.");
    error.code = "collection-aborted";
    throw error;
  }

  const remainingMs = wallDeadlineMs - Date.now();
  if (remainingMs <= 0) {
    const error = new Error(timeoutMessage);
    error.code = timeoutCode;
    throw error;
  }
  const controller = abortable ? new AbortController() : null;
  let timeout;
  let onExternalAbort;
  const deadline = new Promise((_, reject) => {
    timeout = setTimeout(() => {
      const error = new Error(timeoutMessage);
      error.code = timeoutCode;
      controller?.abort(error);
      reject(error);
    }, remainingMs);
    if (externalSignal) {
      onExternalAbort = () => {
        const error = new Error("The run was aborted.");
        error.code = "collection-aborted";
        controller?.abort(externalSignal.reason ?? error);
        reject(error);
      };
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  });

  try {
    return await Promise.race([
      Promise.resolve().then(() => operation(controller?.signal)),
      deadline
    ]);
  } finally {
    clearTimeout(timeout);
    if (externalSignal && onExternalAbort) externalSignal.removeEventListener("abort", onExternalAbort);
  }
}

/**
 * Creates a single-step polling orchestrator. It owns no timer and no network
 * adapter. Durable implementations supply:
 *
 * - lock.acquire(key, { ownerId, ttlMs, at }) -> null | fenced lease
 * - store.read(tenantId) -> persisted record | null
 * - store.publishAtomic({ tenantId, expectedRevision, publication, fence }) -> record
 * - collector.collect(context) -> a full snapshot document
 * - validator(snapshot) -> { valid, authoritative, authoritativeCollections }
 * - preparePublication(context) -> a signed envelope or null
 *
 * API v1.1 verifies content hashes and monotonically increasing capture /
 * publication evidence internally; maxSnapshotFutureSkewMs bounds future
 * evidence even when no signed artifact is requested. A non-null
 * preparePublication result is committed only after the standard
 * signed-envelope verifier authenticates it
 * with trustedPublicationKeys or resolveTrustedPublicationKey and confirms an
 * exact tenant/snapshot/hash binding. Key handling and signing stay outside
 * this core; null remains the explicit unsigned-publication mode. The store
 * persists artifact for latestSnapshot and lastCompleteArtifact separately
 * with lastCompleteSnapshot, so a partial run cannot obscure the last complete
 * backup pair. recordContract marks records produced by this verifier-aware
 * format; normalization drops all artifacts from unmarked legacy records.
 * Even a not-due legacy read is CAS-sanitized before returning; that migration
 * copies the persisted syncState unchanged and never invokes the collector.
 * An exact High-Water replay is an idempotent `unchanged` run: it
 * updates scheduler runtime only and never refreshes evidence freshness.
 *
 * API v1.3 persists every outcome, failures included, before the lease is
 * released, so backoff and lastError survive the run. A partial publication
 * names the incomplete sources in lastError and passes a stable cause
 * signature to the scheduler, which escalates the retry delay while the cause
 * persists; published results carry a per-source overview.
 *
 * maxRunDurationMs bounds collection, validation and artifact preparation.
 * Lock acquisition and the CAS store calls remain adapter-level operations;
 * production adapters must impose their own transport deadlines while keeping
 * publishAtomic indivisible (a timed-out write must never commit later).
 */
export function createTenantSnapshotPollingSync({
  collector,
  validator,
  store,
  lock,
  clock = { now: () => new Date() },
  random = Math.random,
  runIdFactory = () => globalThis.crypto.randomUUID(),
  preparePublication = async () => null,
  trustedPublicationKeys,
  resolveTrustedPublicationKey,
  publicationVerificationPolicy = {},
  policy = {}
}) {
  assertDependencies({
    collector,
    validator,
    store,
    lock,
    clock,
    random,
    runIdFactory,
    preparePublication,
    resolveTrustedPublicationKey
  });
  const normalizedPolicy = normalizePollingSyncPolicy(policy);

  async function publish(tenantId, record, publication, fence) {
    return store.publishAtomic({
      tenantId,
      expectedRevision: record.revision,
      publication,
      fence
    });
  }

  async function publishFailure({
    tenantId,
    record,
    at,
    error,
    diagnostics = [],
    quarantineSnapshot = null,
    fence
  }) {
    const failure = errorInfo(error, "collection-failed");
    const quarantine = quarantineSnapshot
      ? quarantineMetadata(quarantineSnapshot, at, failure.code, diagnostics)
      : record.quarantine;
    const drift = quarantineSnapshot
      ? registerQuarantinedContractDrift({
        previousSnapshot: record.observedSnapshot,
        candidateSnapshot: quarantineSnapshot,
        observedAt: at,
        reason: failure.code,
        diagnostics
      })
      : null;
    const syncState = transitionPollingSyncState(record.syncState, {
      outcome: "failure",
      at,
      policy: normalizedPolicy,
      randomValue: random(),
      error: failure
    });
    const publication = {
      recordContract: TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT,
      latestSnapshot: record.latestSnapshot,
      lastCompleteSnapshot: record.lastCompleteSnapshot,
      lastCompleteArtifact: record.lastCompleteArtifact,
      observedSnapshot: record.observedSnapshot,
      artifact: record.artifact,
      quarantine,
      drift,
      syncState
    };
    try {
      const persisted = await publish(tenantId, record, publication, fence);
      return {
        apiVersion: TENANT_SNAPSHOT_SYNC_API_VERSION,
        status: "failed",
        outcome: "failure",
        tenantId,
        error: failure,
        diagnostics,
        drift,
        quarantine,
        revision: persisted?.revision ?? record.revision + 1,
        syncState
      };
    } catch (publishError) {
      return {
        apiVersion: TENANT_SNAPSHOT_SYNC_API_VERSION,
        status: "failed",
        outcome: "failure",
        tenantId,
        error: errorInfo(publishError, "atomic-publish-failed"),
        cause: failure,
        diagnostics,
        drift,
        quarantine,
        revision: record.revision,
        syncState: evaluatePollingFreshness(record.syncState, at)
      };
    }
  }

  async function publishUnchanged({ tenantId, record, at, complete, snapshotId, authoritativeCollections, fence }) {
    const syncState = transitionPollingSyncState(record.syncState, {
      outcome: "unchanged",
      at,
      retryAsPartial: !complete,
      policy: normalizedPolicy
    });
    const publication = {
      recordContract: TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT,
      latestSnapshot: record.latestSnapshot,
      lastCompleteSnapshot: record.lastCompleteSnapshot,
      lastCompleteArtifact: record.lastCompleteArtifact,
      observedSnapshot: record.observedSnapshot,
      artifact: record.artifact,
      quarantine: null,
      drift: null,
      syncState
    };
    try {
      const persisted = await publish(tenantId, record, publication, fence);
      return {
        apiVersion: TENANT_SNAPSHOT_SYNC_API_VERSION,
        status: "unchanged",
        outcome: "unchanged",
        tenantId,
        snapshotId,
        revision: persisted?.revision ?? record.revision + 1,
        authoritativeCollections,
        drift: null,
        syncState
      };
    } catch (error) {
      return {
        apiVersion: TENANT_SNAPSHOT_SYNC_API_VERSION,
        status: "failed",
        outcome: "failure",
        tenantId,
        snapshotId,
        revision: record.revision,
        error: errorInfo(error, "atomic-publish-failed"),
        syncState: evaluatePollingFreshness(record.syncState, at)
      };
    }
  }

  async function sanitizePersistedRecord({ tenantId, record, persistedRecord, at, fence }) {
    const persistedSyncState = asRecord(persistedRecord?.syncState)
      ? structuredClone(persistedRecord.syncState)
      : structuredClone(record.syncState);
    const publication = {
      recordContract: TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT,
      latestSnapshot: record.latestSnapshot,
      lastCompleteSnapshot: record.lastCompleteSnapshot,
      lastCompleteArtifact: record.lastCompleteArtifact,
      observedSnapshot: record.observedSnapshot,
      artifact: record.artifact,
      quarantine: record.quarantine,
      drift: persistedRecord?.drift ?? null,
      // Sanitizing is a storage-contract migration, never a scheduler event.
      syncState: persistedSyncState
    };
    try {
      const persisted = await publish(tenantId, record, publication, fence);
      return {
        valid: true,
        revision: persisted?.revision ?? record.revision + 1
      };
    } catch (error) {
      return {
        valid: false,
        response: {
          apiVersion: TENANT_SNAPSHOT_SYNC_API_VERSION,
          status: "failed",
          outcome: "failure",
          tenantId,
          revision: record.revision,
          error: {
            code: "record-sanitization-failed",
            message: "The older synchronization record could not be cleaned up completely and safely before returning “not yet due”."
          },
          cause: errorInfo(error, "atomic-publish-failed"),
          syncState: evaluatePollingFreshness(record.syncState, at)
        }
      };
    }
  }

  async function runOnce({ tenantId, force = false, signal } = {}) {
    const id = normalizedTenantId(tenantId);
    if (!id) throw new TypeError("tenantId must not be empty.");
    const startedAt = nowFrom(clock);
    const ownerId = String(runIdFactory());
    const lockKey = `tenant-snapshot-sync:${id}`;
    const deadlineAt = new Date(Date.parse(startedAt) + normalizedPolicy.maxRunDurationMs).toISOString();
    const lease = await lock.acquire(lockKey, {
      ownerId,
      ttlMs: normalizedPolicy.lockTtlMs,
      at: startedAt
    });
    if (!lease) {
      return {
        apiVersion: TENANT_SNAPSHOT_SYNC_API_VERSION,
        status: "busy",
        outcome: "skipped",
        tenantId: id,
        reason: "lock-unavailable"
      };
    }
    if (
      typeof lease.release !== "function"
      || typeof lease.assertCurrent !== "function"
      || lease.key !== lockKey
      || typeof lease.leaseId !== "string"
      || !Number.isSafeInteger(lease.fencingToken)
      || lease.fencingToken <= 0
    ) {
      throw new TypeError("The lease of the collection run requires key, leaseId, fencingToken, assertCurrent(), and release().");
    }
    const wallDeadlineMs = Date.now() + normalizedPolicy.maxRunDurationMs;

    // Every path that persists state runs inside runLeased. Awaiting its
    // settled result here guarantees that the lease is released only after
    // the store has committed (or rejected) the publication; a bare
    // `return promise` would otherwise let finally release the fence first.
    try {
      return await runLeased();
    } finally {
      try {
        await lease.release();
      } catch {
        // Publication is revision-guarded and already durable at this point.
        // A release error must not turn a committed read-only result into a false failure.
      }
    }

    async function runLeased() {
      const persistedRecord = await store.read(id);
      const record = normalizeRecord(persistedRecord, normalizedPolicy, startedAt);
      const currentState = evaluatePollingFreshness(record.syncState, startedAt);
      if (!force && !isPollingDue(currentState, startedAt)) {
        let revision = record.revision;
        let recordSanitized = false;
        if (record.requiresSanitization) {
          const sanitization = await sanitizePersistedRecord({
            tenantId: id,
            record,
            persistedRecord,
            at: startedAt,
            fence: lease
          });
          if (!sanitization.valid) return sanitization.response;
          revision = sanitization.revision;
          recordSanitized = true;
        }
        return {
          apiVersion: TENANT_SNAPSHOT_SYNC_API_VERSION,
          status: "not-due",
          outcome: "skipped",
          tenantId: id,
          revision,
          recordSanitized,
          nextAttemptAt: currentState.nextAttemptAt,
          syncState: currentState
        };
      }

      let snapshot;
      try {
        snapshot = await runWithinDeadline({
          wallDeadlineMs,
          externalSignal: signal,
          timeoutCode: "collector-timeout",
          timeoutMessage: "The collection run exceeded its maximum runtime.",
          abortable: true,
          operation: internalSignal => collector.collect({
            tenantId: id,
            collectedAt: startedAt,
            deadlineAt,
            previousSnapshot: record.latestSnapshot,
            lastCompleteSnapshot: record.lastCompleteSnapshot,
            lastCompleteArtifact: record.lastCompleteArtifact,
            signal: internalSignal
          })
        });
      } catch (error) {
        return await publishFailure({ tenantId: id, record, at: nowFrom(clock), error, fence: lease });
      }

      const collectedAt = nowFrom(clock);
      if (Date.parse(collectedAt) > Date.parse(deadlineAt)) {
        return await publishFailure({
          tenantId: id,
          record,
          at: collectedAt,
          error: { code: "run-deadline-exceeded", message: "The collection run exceeded its maximum runtime." },
          quarantineSnapshot: snapshot,
          fence: lease
        });
      }

      let validation;
      try {
        validation = await runWithinDeadline({
          wallDeadlineMs,
          externalSignal: signal,
          timeoutCode: "validator-timeout",
          timeoutMessage: "The validation of the captured data state exceeded the maximum runtime.",
          abortable: true,
          operation: internalSignal => validator(snapshot, { signal: internalSignal })
        });
      } catch (error) {
        return await publishFailure({
          tenantId: id,
          record,
          at: nowFrom(clock),
          error: errorInfo(error, "validation-threw"),
          quarantineSnapshot: snapshot,
          fence: lease
        });
      }
      if (!asRecord(validation) || validation.valid !== true) {
        return await publishFailure({
          tenantId: id,
          record,
          at: nowFrom(clock),
          error: { code: "snapshot-validation-failed", message: "The captured data state failed validation; the diagnostics give details." },
          diagnostics: Array.isArray(validation?.diagnostics) ? validation.diagnostics : [],
          quarantineSnapshot: snapshot,
          fence: lease
        });
      }
      if (asRecord(validation.document)) snapshot = validation.document;
      const hashValidation = verifyTenantSnapshotContentHash(snapshot);
      if (!hashValidation.valid) {
        return await publishFailure({
          tenantId: id,
          record,
          at: nowFrom(clock),
          error: { code: "snapshot-content-hash-invalid", message: "The declared snapshot hash does not match the canonical content." },
          diagnostics: hashValidation.diagnostics,
          quarantineSnapshot: snapshot,
          fence: lease
        });
      }
      if (!asRecord(snapshot) || normalizedTenantId(snapshot.tenant?.id) !== id) {
        return await publishFailure({
          tenantId: id,
          record,
          at: nowFrom(clock),
          error: { code: "snapshot-tenant-mismatch", message: "The snapshot does not belong to the requested tenant." },
          quarantineSnapshot: snapshot,
          fence: lease
        });
      }

      const completedAt = nowFrom(clock);
      if (Date.parse(completedAt) > Date.parse(deadlineAt)) {
        return await publishFailure({
          tenantId: id,
          record,
          at: completedAt,
          error: { code: "run-deadline-exceeded", message: "Capture and validation of the data state exceeded the maximum runtime." },
          diagnostics: Array.isArray(validation.diagnostics) ? validation.diagnostics : [],
          quarantineSnapshot: snapshot,
          fence: lease
        });
      }
      const authoritativeCollections = validation.authoritative === true && Array.isArray(validation.authoritativeCollections)
        ? [...new Set(validation.authoritativeCollections.map(String))]
          .filter(collection => TENANT_SNAPSHOT_DATA_COLLECTIONS.includes(collection))
        : [];
      const requiredCollections = Array.isArray(snapshot.requiredCollections) ? snapshot.requiredCollections : [];
      const complete = validation.authoritative === true
        && snapshot.status === "complete"
        && requiredCollections.length > 0
        && requiredCollections.every(collection => authoritativeCollections.includes(collection));
      const evidenceResult = snapshotEvidenceGate(record, snapshot, {
        now: completedAt,
        maxFutureSkewMs: normalizedPolicy.maxSnapshotFutureSkewMs
      });
      if (evidenceResult?.action === "unchanged") {
        return await publishUnchanged({
          tenantId: id,
          record,
          at: completedAt,
          complete,
          snapshotId: snapshot.snapshotId,
          authoritativeCollections,
          fence: lease
        });
      }
      if (evidenceResult) {
        return await publishFailure({
          tenantId: id,
          record,
          at: completedAt,
          error: { code: evidenceResult.code, message: evidenceResult.message },
          diagnostics: evidenceResult.diagnostics,
          quarantineSnapshot: snapshot,
          fence: lease
        });
      }
      const drift = registerTenantSnapshotDrift({
        previousSnapshot: record.observedSnapshot,
        currentSnapshot: snapshot,
        authoritativeCollections,
        observedAt: completedAt
      });
      const observedSnapshot = materializeObservedSnapshot(
        record.observedSnapshot,
        snapshot,
        authoritativeCollections
      );
      const partialSummary = complete ? null : partialRunSummary(snapshot);
      const syncState = transitionPollingSyncState(record.syncState, {
        outcome: complete ? "complete" : "partial",
        at: completedAt,
        evidenceAt: snapshot.capturedAt,
        partialSignature: partialSummary?.signature ?? null,
        policy: normalizedPolicy,
        error: complete ? null : { code: "snapshot-non-authoritative", message: partialSummary.message }
      });
      let artifact;
      try {
        artifact = await runWithinDeadline({
          wallDeadlineMs,
          externalSignal: signal,
          timeoutCode: "publication-preparation-timeout",
          timeoutMessage: "Preparation of the signable artifact exceeded the maximum runtime.",
          abortable: true,
          operation: internalSignal => preparePublication({
            tenantId: id,
            snapshot,
            validation,
            drift,
            observedAt: completedAt,
            previousArtifact: record.artifact,
            previousLastCompleteArtifact: record.lastCompleteArtifact,
            signal: internalSignal
          })
        });
      } catch (error) {
        return await publishFailure({
          tenantId: id,
          record,
          at: completedAt,
          error: errorInfo(error, "publication-preparation-failed"),
          fence: lease
        });
      }
      if (artifact != null) {
        let artifactVerification;
        try {
          artifactVerification = verifyPreparedPublicationArtifact(artifact, snapshot, {
            tenantId: id,
            now: completedAt,
            trustedPublicationKeys,
            resolveTrustedPublicationKey,
            publicationVerificationPolicy,
            requireAuthoritative: complete
          });
        } catch (error) {
          artifactVerification = {
            valid: false,
            diagnostics: [{
              severity: "error",
              phase: "publication-verification",
              code: error?.code || "publication-artifact-verifier-threw",
              path: "",
              message: String(error?.message || "The artifact verification failed.")
            }]
          };
        }
        if (!artifactVerification.valid) {
          return await publishFailure({
            tenantId: id,
            record,
            at: completedAt,
            error: {
              code: "publication-artifact-verification-failed",
              message: "The prepared publication artifact is not authentic, not trustworthy, or not unambiguously bound to the captured snapshot."
            },
            diagnostics: artifactVerification.diagnostics,
            quarantineSnapshot: snapshot,
            fence: lease
          });
        }
      }
      const publication = {
        recordContract: TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT,
        latestSnapshot: snapshot,
        lastCompleteSnapshot: complete ? snapshot : record.lastCompleteSnapshot,
        lastCompleteArtifact: complete ? artifact ?? null : record.lastCompleteArtifact,
        observedSnapshot,
        artifact: artifact ?? null,
        quarantine: null,
        drift,
        syncState
      };

      try {
        const persisted = await publish(id, record, publication, lease);
        return {
          apiVersion: TENANT_SNAPSHOT_SYNC_API_VERSION,
          status: "published",
          outcome: complete ? "complete" : "partial",
          tenantId: id,
          revision: persisted?.revision ?? record.revision + 1,
          authoritativeCollections,
          sources: sourceOverview(snapshot),
          drift,
          syncState
        };
      } catch (error) {
        return {
          apiVersion: TENANT_SNAPSHOT_SYNC_API_VERSION,
          status: "failed",
          outcome: "failure",
          tenantId: id,
          revision: record.revision,
          error: errorInfo(error, "atomic-publish-failed"),
          syncState: evaluatePollingFreshness(record.syncState, completedAt)
        };
      }
    }
  }

  return Object.freeze({ runOnce, policy: normalizedPolicy });
}

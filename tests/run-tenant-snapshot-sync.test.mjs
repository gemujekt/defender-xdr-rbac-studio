import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  createTenantSnapshotPollingSync,
  TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT
} from "../src/application/run-tenant-snapshot-sync.mjs";
import {
  bindPollingFreshnessToEvidence,
  calculateBackoffDelay,
  calculatePartialRetryDelay,
  createInitialPollingSyncState,
  DEFAULT_POLLING_SYNC_POLICY,
  evaluatePollingFreshness,
  normalizePollingSyncPolicy,
  transitionPollingSyncState
} from "../src/domain/polling-sync-state.mjs";
import { TENANT_SNAPSHOT_DATA_COLLECTIONS } from "../src/domain/tenant-snapshot-semantics.mjs";
import { generateEd25519SigningKeyPair } from "../src/infrastructure/integrity/ed25519-key-material.mjs";
import { createSignedTenantSnapshotEnvelope } from "../src/infrastructure/integrity/signed-tenant-snapshot-envelope.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const tenantId = "00000000-0000-4000-8000-000000000001";
const start = Date.parse("2026-07-18T08:00:00.000Z");
const policy = {
  pollIntervalMs: 300_000,
  partialRetryMs: 60_000,
  backoffBaseMs: 30_000,
  backoffMaxMs: 120_000,
  jitterRatio: 0.2,
  freshnessTtlMs: 600_000,
  maxRunDurationMs: 90_000,
  lockTtlMs: 120_000
};

const wrap = (sourceId, sourceKind, at, payload) => ({ sourceId, sourceKind, capturedAt: at, rawRef: null, payload });

function shiftIsoTimestamps(value, deltaMs) {
  if (Array.isArray(value)) return value.map(item => shiftIsoTimestamps(item, deltaMs));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, shiftIsoTimestamps(item, deltaMs)]));
  }
  if (typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(value)) {
    return new Date(Date.parse(value) + deltaMs).toISOString();
  }
  return value;
}

function makeSnapshot(id, at, {
  status = "complete",
  roleName = "Analyst",
  includePrincipal = true,
  publishedAt = at
} = {}) {
  const data = Object.fromEntries(TENANT_SNAPSHOT_DATA_COLLECTIONS.map(collection => [collection, []]));
  data.defenderRoleDefinitions = [wrap("role-1", "graph-defender", at, { id: "role-1", displayName: roleName })];
  if (includePrincipal) {
    data.principals = [wrap("principal-1", "graph-entra", at, { id: "principal-1", displayName: "SOC" })];
  }
  return withRecomputedTenantSnapshotContentHash({
    kind: "defender-rbac-tenant-snapshot",
    schemaVersion: "1.0.0",
    snapshotId: id,
    capturedAt: at,
    publishedAt,
    status,
    contentHash: `sha256:${"0".repeat(64)}`,
    producer: { name: "collector", release: "1", normalizerVersion: "normalizer@1" },
    tenant: { id: tenantId, displayName: "Example" },
    requiredCollections: ["defenderRoleDefinitions", "principals"],
    sources: [],
    data
  });
}

function fakeClock(initial) {
  let milliseconds = initial;
  return {
    now: () => new Date(milliseconds),
    set: value => { milliseconds = typeof value === "number" ? value : Date.parse(value); }
  };
}

// Like the durable store, the fake confirms the fence before and after its
// asynchronous write; a lease released too early therefore loses the commit.
function fakeStore(initialRecord = null) {
  let record = initialRecord == null ? null : structuredClone(initialRecord);
  const publications = [];
  return {
    publications,
    read: async () => record == null ? null : structuredClone(record),
    publishAtomic: async ({ expectedRevision, publication, fence }) => {
      const assertFence = async () => {
        if (!fence || await fence.assertCurrent() === false) {
          const error = new Error("lease fenced");
          error.code = "lease-fenced";
          throw error;
        }
      };
      await assertFence();
      await new Promise(resolve => setImmediate(resolve));
      await assertFence();
      const currentRevision = record?.revision ?? 0;
      if (expectedRevision !== currentRevision) {
        const error = new Error("revision conflict");
        error.code = "revision-conflict";
        throw error;
      }
      record = structuredClone({ revision: currentRevision + 1, ...publication });
      publications.push(structuredClone(record));
      return structuredClone(record);
    },
    current: () => structuredClone(record)
  };
}

// Like the file lease lock, a released lease is no longer current.
function fakeLock() {
  const acquisitions = [];
  let releases = 0;
  let fencingToken = 0;
  return {
    acquisitions,
    get releases() { return releases; },
    acquire: async (key, options) => {
      acquisitions.push({ key, options });
      fencingToken += 1;
      let released = false;
      return {
        key,
        leaseId: `00000000-0000-4000-8000-${String(fencingToken).padStart(12, "0")}`,
        fencingToken,
        assertCurrent: async () => !released,
        release: async () => {
          released = true;
          releases += 1;
        }
      };
    }
  };
}

assert.equal(calculateBackoffDelay(policy, 1, 0.75), 33_000, "jitter must be deterministic with an injected random value");
assert.equal(DEFAULT_POLLING_SYNC_POLICY.pollIntervalMs, 15 * 60 * 1000, "the safe RBAC polling default is fifteen minutes");
assert.throws(
  () => normalizePollingSyncPolicy({ ...policy, maxRunDurationMs: 120_001 }),
  /lockTtlMs must be greater than maxRunDurationMs/,
  "the lock lease must cover the declared maximum collector run"
);
const completeState = transitionPollingSyncState(createInitialPollingSyncState(), {
  outcome: "complete",
  at: start,
  policy
});
assert.equal(completeState.freshness, "fresh");
assert.equal(evaluatePollingFreshness(completeState, start + 600_001).freshness, "stale");
const evidenceBoundState = transitionPollingSyncState(createInitialPollingSyncState(), {
  outcome: "complete",
  at: start + 600_000,
  evidenceAt: start,
  policy
});
assert.equal(evidenceBoundState.lastAttemptAt, "2026-07-18T08:10:00.000Z");
assert.equal(evidenceBoundState.nextAttemptAt, "2026-07-18T08:15:00.000Z");
assert.equal(evidenceBoundState.lastCompleteAt, "2026-07-18T08:00:00.000Z");
assert.equal(evidenceBoundState.freshUntil, "2026-07-18T08:10:00.000Z");
assert.equal(evaluatePollingFreshness(evidenceBoundState, start + 600_001).freshness, "stale");
assert.equal(bindPollingFreshnessToEvidence({
  ...completeState,
  lastCompleteAt: "2026-07-18T08:09:00.000Z",
  freshUntil: "2026-07-18T08:19:00.000Z"
}, {
  evidenceAt: start,
  now: start + 600_001,
  policy
}).freshness, "stale", "persisted runtime-based freshness must be rebound to durable snapshot evidence");

const clock = fakeClock(start);
const store = fakeStore();
const lock = fakeLock();
let collectionCalls = 0;
let preparationCalls = 0;
const responses = [
  makeSnapshot("snapshot-1", "2026-07-18T08:00:00.000Z"),
  makeSnapshot("snapshot-2", "2026-07-18T08:05:00.000Z", { status: "partial", roleName: "Senior Analyst", includePrincipal: false }),
  new Error("Graph throttled"),
  makeSnapshot("snapshot-3", "2026-07-18T08:06:33.000Z", { roleName: "Senior Analyst", includePrincipal: false })
];
const collector = {
  collect: async context => {
    collectionCalls += 1;
    assert.equal(context.tenantId, tenantId);
    assert.equal(context.deadlineAt, new Date(Date.parse(context.collectedAt) + policy.maxRunDurationMs).toISOString());
    const response = responses.shift();
    if (response instanceof Error) throw response;
    return structuredClone(response);
  }
};
const validator = async snapshot => ({
  valid: true,
  authoritative: snapshot.status === "complete",
  authoritativeCollections: snapshot.status === "complete" ? snapshot.requiredCollections : [],
  diagnostics: []
});
const sync = createTenantSnapshotPollingSync({
  collector,
  validator,
  store,
  lock,
  clock,
  random: () => 0.75,
  runIdFactory: () => `run-${lock.acquisitions.length + 1}`,
  preparePublication: async ({ snapshot, validation, drift }) => {
    preparationCalls += 1;
    assert.equal(validation.valid, true);
    assert.equal(drift.snapshotId, snapshot.snapshotId);
    return null;
  },
  policy
});

const initial = await sync.runOnce({ tenantId });
assert.equal(initial.status, "published");
assert.equal(initial.outcome, "complete");
assert.equal(initial.drift.baseline, true);
assert.equal(initial.syncState.nextAttemptAt, "2026-07-18T08:05:00.000Z");
assert.equal(store.current().lastCompleteSnapshot.snapshotId, "snapshot-1");
assert.equal(store.current().artifact, null);
assert.equal(store.current().lastCompleteArtifact, null);

const early = await sync.runOnce({ tenantId });
assert.equal(early.status, "not-due");
assert.equal(early.recordSanitized, false);
assert.equal(collectionCalls, 1, "a not-due run must not invoke the collector");

clock.set("2026-07-18T08:05:00.000Z");
const partial = await sync.runOnce({ tenantId });
assert.equal(partial.status, "published");
assert.equal(partial.outcome, "partial");
assert.deepEqual(partial.authoritativeCollections, []);
assert.equal(partial.drift.summary.tenant.updated, 1);
assert.equal(partial.drift.summary.suppressedRemovals, 1);
assert.equal(partial.syncState.nextAttemptAt, "2026-07-18T08:06:00.000Z");
assert.equal(store.current().lastCompleteSnapshot.snapshotId, "snapshot-1", "partial collection must retain the last complete snapshot");
assert.equal(store.current().lastCompleteArtifact, null, "partial collection must retain the artifact paired with the last complete snapshot");
assert.deepEqual(store.current().observedSnapshot.data.principals.map(item => item.sourceId), ["principal-1"]);

clock.set("2026-07-18T08:06:00.000Z");
const failed = await sync.runOnce({ tenantId });
assert.equal(failed.status, "failed");
assert.equal(failed.error.code, "collection-failed");
assert.equal(failed.syncState.consecutiveFailures, 1);
assert.equal(failed.syncState.nextAttemptAt, "2026-07-18T08:06:33.000Z");
assert.equal(failed.syncState.freshness, "fresh", "a transient error does not erase a still-fresh complete baseline");
assert.equal(store.current().latestSnapshot.snapshotId, "snapshot-2", "collector failures publish state atomically without replacing snapshot data");
assert.equal(store.current().lastCompleteSnapshot.snapshotId, "snapshot-1");
assert.equal(store.current().artifact, null);

clock.set("2026-07-18T08:06:20.000Z");
const backedOff = await sync.runOnce({ tenantId });
assert.equal(backedOff.status, "not-due");
assert.equal(collectionCalls, 3);

clock.set("2026-07-18T08:06:33.000Z");
const recovered = await sync.runOnce({ tenantId });
assert.equal(recovered.status, "published");
assert.equal(recovered.outcome, "complete");
assert.deepEqual(recovered.drift.summary.tenant, { added: 0, updated: 0, removed: 1 });
assert.equal(recovered.drift.categories.tenant[0].entityId, "principal-1");
assert.equal(store.current().lastCompleteSnapshot.snapshotId, "snapshot-3");
assert.equal(store.current().artifact, null);
assert.equal(store.current().lastCompleteArtifact, null);
assert.equal(preparationCalls, 3);
assert.equal(store.current().revision, 4, "complete, partial, failure and recovery are each one atomic publication");
assert.equal(store.publications.length, 4);
assert.ok(store.publications.every(item => (
  JSON.stringify(item.recordContract) === JSON.stringify(TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT)
)), "every persisted publication must carry the verifier-aware record contract");
assert.equal(lock.releases, 6, "every acquired lease must be released, including skipped and failed runs");

let busyCollectorCalled = false;
const busySync = createTenantSnapshotPollingSync({
  collector: { collect: async () => { busyCollectorCalled = true; } },
  validator,
  store: fakeStore(),
  lock: { acquire: async () => null },
  clock,
  random: () => 0.5,
  runIdFactory: () => "busy-run",
  policy
});
const busy = await busySync.runOnce({ tenantId });
assert.equal(busy.status, "busy");
assert.equal(busyCollectorCalled, false, "lock contention must stop before collection");

const invalidStore = fakeStore();
const invalidLock = fakeLock();
const invalidSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => makeSnapshot("invalid", "2026-07-18T08:06:33.000Z") },
  validator: async () => ({ valid: false, authoritative: false, authoritativeCollections: [], diagnostics: [{ code: "schema.required" }] }),
  store: invalidStore,
  lock: invalidLock,
  clock,
  random: () => 0.5,
  runIdFactory: () => "invalid-run",
  policy
});
const invalid = await invalidSync.runOnce({ tenantId });
assert.equal(invalid.status, "failed");
assert.equal(invalid.error.code, "snapshot-validation-failed");
assert.equal(invalid.diagnostics[0].code, "schema.required");
assert.equal(invalid.drift.quarantined, true);
assert.equal(invalid.drift.categories.schema[0].classification, "snapshot-contract");
assert.equal(invalid.quarantine.diagnostics[0].code, "schema.required");
assert.equal(invalidStore.current().latestSnapshot, null, "invalid candidates must fail closed and never become the latest snapshot");
assert.equal(invalidStore.current().quarantine.snapshotId, "invalid");
assert.equal(invalidStore.current().revision, 1);

const normalizedStore = fakeStore();
const normalizedSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => makeSnapshot("collector-document", "2026-07-18T08:06:33.000Z") },
  validator: async snapshot => ({
    valid: true,
    authoritative: true,
    authoritativeCollections: snapshot.requiredCollections,
    diagnostics: [],
    document: withRecomputedTenantSnapshotContentHash({ ...structuredClone(snapshot), snapshotId: "validated-document" })
  }),
  store: normalizedStore,
  lock: fakeLock(),
  clock,
  random: () => 0.5,
  runIdFactory: () => "normalized-run",
  policy
});
const normalized = await normalizedSync.runOnce({ tenantId });
assert.equal(normalized.status, "published");
assert.equal(normalizedStore.current().latestSnapshot.snapshotId, "validated-document", "only the validator-returned document may become observable state");

const slowClock = fakeClock(start);
const slowStore = fakeStore();
const slowSync = createTenantSnapshotPollingSync({
  collector: {
    collect: async () => {
      slowClock.set(start + policy.maxRunDurationMs + 1);
      return makeSnapshot("too-slow", "2026-07-18T08:00:00.000Z");
    }
  },
  validator,
  store: slowStore,
  lock: fakeLock(),
  clock: slowClock,
  random: () => 0.5,
  runIdFactory: () => "slow-run",
  policy
});
const tooSlow = await slowSync.runOnce({ tenantId });
assert.equal(tooSlow.error.code, "run-deadline-exceeded");
assert.equal(slowStore.current().latestSnapshot, null);
assert.equal(slowStore.current().quarantine.snapshotId, "too-slow");

const timeoutStore = fakeStore();
const timeoutLock = fakeLock();
const timeoutStarted = Date.now();
const timeoutSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => new Promise(() => {}) },
  validator,
  store: timeoutStore,
  lock: timeoutLock,
  clock: fakeClock(start),
  random: () => 0.5,
  runIdFactory: () => "timeout-run",
  policy: { ...policy, maxRunDurationMs: 15, lockTtlMs: 30 }
});
const timedOut = await timeoutSync.runOnce({ tenantId });
assert.equal(timedOut.error.code, "collector-timeout");
assert.ok(Date.now() - timeoutStarted < 1_000, "a signal-ignoring collector must still be bounded by the orchestrator");
assert.equal(timeoutStore.current().latestSnapshot, null);
assert.equal(timeoutLock.releases, 1);

const validatorTimeoutStore = fakeStore();
const validatorTimeoutSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => makeSnapshot("validator-timeout", "2026-07-18T08:00:00.000Z") },
  validator: async () => new Promise(() => {}),
  store: validatorTimeoutStore,
  lock: fakeLock(),
  clock: fakeClock(start),
  random: () => 0.5,
  runIdFactory: () => "validator-timeout-run",
  policy: { ...policy, maxRunDurationMs: 15, lockTtlMs: 30 }
});
const validatorTimedOut = await validatorTimeoutSync.runOnce({ tenantId });
assert.equal(validatorTimedOut.error.code, "validator-timeout");
assert.equal(validatorTimeoutStore.current().latestSnapshot, null);
assert.equal(validatorTimeoutStore.current().quarantine.snapshotId, "validator-timeout");

const preparationTimeoutStore = fakeStore();
const preparationTimeoutSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => makeSnapshot("preparation-timeout", "2026-07-18T08:00:00.000Z") },
  validator,
  preparePublication: async () => new Promise(() => {}),
  store: preparationTimeoutStore,
  lock: fakeLock(),
  clock: fakeClock(start),
  random: () => 0.5,
  runIdFactory: () => "preparation-timeout-run",
  policy: { ...policy, maxRunDurationMs: 15, lockTtlMs: 30 }
});
const preparationTimedOut = await preparationTimeoutSync.runOnce({ tenantId });
assert.equal(preparationTimedOut.error.code, "publication-preparation-timeout");
assert.equal(preparationTimeoutStore.current().latestSnapshot, null);

const releaseStore = fakeStore();
const releaseSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => makeSnapshot("release-safe", "2026-07-18T08:00:00.000Z") },
  validator,
  store: releaseStore,
  lock: {
    acquire: async key => ({
      key,
      leaseId: "00000000-0000-4000-8000-000000000001",
      fencingToken: 1,
      assertCurrent: async () => true,
      release: async () => { throw new Error("lease backend unavailable"); }
    })
  },
  clock: fakeClock(start),
  random: () => 0.5,
  runIdFactory: () => "release-run",
  policy
});
const releaseSafe = await releaseSync.runOnce({ tenantId });
assert.equal(releaseSafe.status, "published", "a release error must not overwrite an atomically committed result");
assert.equal(releaseStore.current().revision, 1);

const invalidHashStore = fakeStore();
const invalidHashSnapshot = makeSnapshot("hash-tamper", "2026-07-18T08:00:00.000Z");
invalidHashSnapshot.tenant.displayName = "Changed after hashing";
const invalidHashSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => structuredClone(invalidHashSnapshot) },
  validator,
  store: invalidHashStore,
  lock: fakeLock(),
  clock: fakeClock(start),
  random: () => 0.5,
  runIdFactory: () => "invalid-hash-run",
  policy
});
const invalidHash = await invalidHashSync.runOnce({ tenantId });
assert.equal(invalidHash.status, "failed");
assert.equal(invalidHash.error.code, "snapshot-content-hash-invalid");
assert.ok(invalidHash.diagnostics.some(item => item.code === "content-hash.mismatch"));
assert.equal(invalidHashStore.current().latestSnapshot, null, "a validator cannot bless a false content hash");
assert.equal(invalidHashStore.current().quarantine.snapshotId, "hash-tamper");

const futureStore = fakeStore();
const futureSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => makeSnapshot("future", "2026-07-18T08:00:00.001Z") },
  validator,
  store: futureStore,
  lock: fakeLock(),
  clock: fakeClock(start),
  random: () => 0.5,
  runIdFactory: () => "future-run",
  policy: { ...policy, maxSnapshotFutureSkewMs: 0 }
});
const future = await futureSync.runOnce({ tenantId });
assert.equal(future.status, "failed");
assert.equal(future.error.code, "snapshot-evidence-in-future");
assert.ok(future.diagnostics.some(item => item.code === "snapshot-captured-at-in-future"));
assert.equal(futureStore.current().latestSnapshot, null, "future evidence must fail closed even without an artifact");
assert.throws(
  () => normalizePollingSyncPolicy({ ...policy, maxSnapshotFutureSkewMs: -1 }),
  /maxSnapshotFutureSkewMs must be a non-negative integer/
);

const nestedFutureAt = "2030-01-01T00:00:00.000Z";
const nestedFutureCandidate = makeSnapshot("nested-future", "2026-07-18T08:00:00.000Z", {
  status: "partial",
  publishedAt: null
});
nestedFutureCandidate.sources = [{ startedAt: nestedFutureAt, completedAt: nestedFutureAt }];
for (const collection of TENANT_SNAPSHOT_DATA_COLLECTIONS) {
  nestedFutureCandidate.data[collection] = [{ capturedAt: nestedFutureAt }];
}
const nestedFutureSnapshot = withRecomputedTenantSnapshotContentHash(nestedFutureCandidate);
const nestedFutureStore = fakeStore();
const nestedFutureSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => structuredClone(nestedFutureSnapshot) },
  validator,
  store: nestedFutureStore,
  lock: fakeLock(),
  clock: fakeClock(start),
  random: () => 0.5,
  runIdFactory: () => "nested-future-run",
  policy: { ...policy, maxSnapshotFutureSkewMs: 0 }
});
const nestedFuture = await nestedFutureSync.runOnce({ tenantId });
assert.equal(nestedFuture.status, "failed");
assert.equal(nestedFuture.error.code, "snapshot-evidence-in-future");
assert.deepEqual(
  nestedFuture.diagnostics.map(item => item.path),
  [
    "/sources/0/startedAt",
    "/sources/0/completedAt",
    ...TENANT_SNAPSHOT_DATA_COLLECTIONS.map(collection => `/data/${collection}/0/capturedAt`)
  ],
  "nested future diagnostics must be deterministic and pointer-exact across every data collection"
);
assert.deepEqual(
  nestedFuture.diagnostics.map(item => item.code),
  [
    "snapshot-source-started-at-in-future",
    "snapshot-source-completed-at-in-future",
    ...TENANT_SNAPSHOT_DATA_COLLECTIONS.map(() => "snapshot-entity-captured-at-in-future")
  ]
);
assert.equal(nestedFutureStore.current().latestSnapshot, null);
assert.equal(nestedFutureStore.current().quarantine.snapshotId, "nested-future");

for (const staleStatus of ["complete", "partial"]) {
  const highWaterStore = fakeStore();
  const highWaterClock = fakeClock(Date.parse("2026-07-18T08:09:00.000Z"));
  const candidates = [
    makeSnapshot(`high-water-${staleStatus}`, "2026-07-18T08:00:00.000Z"),
    makeSnapshot(`older-${staleStatus}`, "2026-07-18T07:59:00.000Z", { status: staleStatus })
  ];
  const highWaterSync = createTenantSnapshotPollingSync({
    collector: { collect: async () => structuredClone(candidates.shift()) },
    validator: async snapshot => ({
      valid: true,
      authoritative: snapshot.status === "complete",
      authoritativeCollections: snapshot.status === "complete" ? snapshot.requiredCollections : [],
      diagnostics: []
    }),
    store: highWaterStore,
    lock: fakeLock(),
    clock: highWaterClock,
    random: () => 0.5,
    runIdFactory: () => `high-water-${staleStatus}-run`,
    policy
  });
  const accepted = await highWaterSync.runOnce({ tenantId, force: true });
  assert.equal(accepted.status, "published");
  const beforeRegression = highWaterStore.current();
  highWaterClock.set("2026-07-18T08:10:00.001Z");
  const rejected = await highWaterSync.runOnce({ tenantId, force: true });
  assert.equal(rejected.status, "failed");
  assert.equal(rejected.error.code, "snapshot-evidence-regression", `${staleStatus} rollback must be quarantined`);
  assert.equal(rejected.syncState.freshness, "stale", "runtime retry must not refresh the complete evidence age");
  assert.equal(rejected.syncState.lastCompleteAt, "2026-07-18T08:00:00.000Z");
  assert.equal(rejected.syncState.lastAttemptAt, "2026-07-18T08:10:00.001Z");
  const afterRegression = highWaterStore.current();
  assert.deepEqual(afterRegression.latestSnapshot, beforeRegression.latestSnapshot);
  assert.deepEqual(afterRegression.observedSnapshot, beforeRegression.observedSnapshot);
  assert.deepEqual(afterRegression.lastCompleteSnapshot, beforeRegression.lastCompleteSnapshot);
  assert.deepEqual(afterRegression.lastCompleteArtifact, beforeRegression.lastCompleteArtifact);
  assert.deepEqual(afterRegression.artifact, beforeRegression.artifact);
  assert.equal(afterRegression.quarantine.snapshotId, `older-${staleStatus}`);
}

const conflictStore = fakeStore();
const conflictClock = fakeClock(start);
const conflictCandidates = [
  makeSnapshot("conflict-base", "2026-07-18T08:00:00.000Z"),
  makeSnapshot("conflict-revision", "2026-07-18T08:00:00.000Z", { roleName: "Changed at same evidence time" })
];
const conflictSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => structuredClone(conflictCandidates.shift()) },
  validator,
  store: conflictStore,
  lock: fakeLock(),
  clock: conflictClock,
  random: () => 0.5,
  runIdFactory: () => "conflict-run",
  policy
});
assert.equal((await conflictSync.runOnce({ tenantId, force: true })).status, "published");
conflictClock.set("2026-07-18T08:01:00.000Z");
const conflict = await conflictSync.runOnce({ tenantId, force: true });
assert.equal(conflict.error.code, "snapshot-evidence-conflict");
assert.ok(conflict.diagnostics.some(item => item.code === "snapshot-evidence-conflict"));
assert.equal(conflictStore.current().latestSnapshot.snapshotId, "conflict-base");

const legacySnapshot = makeSnapshot("legacy-high-water", "2026-07-18T08:00:00.000Z");
const legacyStore = fakeStore({
  revision: 7,
  latestSnapshot: legacySnapshot,
  lastCompleteSnapshot: legacySnapshot,
  observedSnapshot: legacySnapshot,
  artifact: { dummy: true },
  quarantine: null,
  syncState: transitionPollingSyncState(createInitialPollingSyncState(), {
    outcome: "complete",
    at: start,
    evidenceAt: legacySnapshot.capturedAt,
    policy
  })
});
const legacySync = createTenantSnapshotPollingSync({
  collector: { collect: async () => structuredClone(legacySnapshot) },
  validator,
  store: legacyStore,
  lock: fakeLock(),
  clock: fakeClock(start),
  random: () => 0.5,
  runIdFactory: () => "legacy-replay-run",
  policy
});
const legacyReplay = await legacySync.runOnce({ tenantId, force: true });
assert.equal(legacyReplay.status, "unchanged");
assert.equal(legacyStore.current().artifact, null, "unmarked legacy artifacts must never survive normalization");
assert.equal(legacyStore.current().lastCompleteArtifact, null, "unmarked legacy artifacts must never be promoted to the complete pair");
assert.deepEqual(legacyStore.current().recordContract, TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT);

const legacyNotDueState = transitionPollingSyncState(createInitialPollingSyncState(), {
  outcome: "complete",
  at: start,
  evidenceAt: legacySnapshot.capturedAt,
  policy
});
const legacyNotDueStore = fakeStore({
  revision: 11,
  latestSnapshot: legacySnapshot,
  lastCompleteSnapshot: legacySnapshot,
  observedSnapshot: legacySnapshot,
  artifact: { dummy: "latest" },
  lastCompleteArtifact: { dummy: "complete" },
  quarantine: { reason: "preserve-me" },
  drift: { summary: "preserve-me" },
  syncState: legacyNotDueState
});
const legacyNotDueLock = fakeLock();
let legacyNotDueCollected = false;
const legacyNotDueSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => { legacyNotDueCollected = true; } },
  validator,
  store: legacyNotDueStore,
  lock: legacyNotDueLock,
  clock: fakeClock(start),
  random: () => 0.5,
  runIdFactory: () => "legacy-not-due-run",
  policy
});
const legacyNotDue = await legacyNotDueSync.runOnce({ tenantId });
assert.equal(legacyNotDue.status, "not-due");
assert.equal(legacyNotDue.recordSanitized, true);
assert.equal(legacyNotDue.revision, 12);
assert.equal(legacyNotDueCollected, false, "sanitizing a not-due record must not collect");
assert.equal(legacyNotDueStore.publications.length, 1);
assert.equal(legacyNotDueStore.current().artifact, null);
assert.equal(legacyNotDueStore.current().lastCompleteArtifact, null);
assert.deepEqual(legacyNotDueStore.current().recordContract, TENANT_SNAPSHOT_SYNC_RECORD_CONTRACT);
assert.deepEqual(legacyNotDueStore.current().syncState, legacyNotDueState, "sanitizing must not mutate scheduler or freshness state");
assert.deepEqual(legacyNotDueStore.current().quarantine, { reason: "preserve-me" });
assert.deepEqual(legacyNotDueStore.current().drift, { summary: "preserve-me" });
assert.equal(legacyNotDueLock.releases, 1);

let sanitizationRaceCollected = false;
const sanitizationRaceLock = fakeLock();
const sanitizationRaceSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => { sanitizationRaceCollected = true; } },
  validator,
  store: {
    read: async () => structuredClone({
      revision: 21,
      latestSnapshot: legacySnapshot,
      lastCompleteSnapshot: legacySnapshot,
      observedSnapshot: legacySnapshot,
      artifact: { dummy: true },
      syncState: legacyNotDueState
    }),
    publishAtomic: async () => {
      const error = new Error("concurrent writer won");
      error.code = "revision-conflict";
      throw error;
    }
  },
  lock: sanitizationRaceLock,
  clock: fakeClock(start),
  random: () => 0.5,
  runIdFactory: () => "sanitization-race-run",
  policy
});
const sanitizationRace = await sanitizationRaceSync.runOnce({ tenantId });
assert.equal(sanitizationRace.status, "failed");
assert.equal(sanitizationRace.error.code, "record-sanitization-failed");
assert.equal(sanitizationRace.cause.code, "revision-conflict");
assert.equal(sanitizationRace.revision, 21);
assert.equal(sanitizationRaceCollected, false);
assert.equal(sanitizationRaceLock.releases, 1);

const fixtureSnapshot = withRecomputedTenantSnapshotContentHash(JSON.parse(readFileSync(
  new URL("../fixtures/tenant-snapshots/valid/complete-canonical.json", import.meta.url),
  "utf8"
)));
const fixtureTenantId = fixtureSnapshot.tenant.id;
const signingKey = generateEd25519SigningKeyPair();
const wrongSigningKey = generateEd25519SigningKeyPair();
const trustedPublicationKeys = new Map([[signingKey.keyId, signingKey.publicKey]]);
const exactEnvelope = createSignedTenantSnapshotEnvelope(fixtureSnapshot, {
  privateKey: signingKey.privateKey,
  signedAt: "2026-07-17T10:01:00.000Z"
});
const artifactClock = fakeClock(Date.parse("2026-07-17T10:02:00.000Z"));
const artifactStore = fakeStore();
let artifactPreparationCalls = 0;
const artifactSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => structuredClone(fixtureSnapshot) },
  validator: async snapshot => ({
    valid: true,
    authoritative: true,
    authoritativeCollections: snapshot.requiredCollections,
    diagnostics: []
  }),
  preparePublication: async () => {
    artifactPreparationCalls += 1;
    return structuredClone(exactEnvelope);
  },
  trustedPublicationKeys,
  store: artifactStore,
  lock: fakeLock(),
  clock: artifactClock,
  random: () => 0.5,
  runIdFactory: () => "artifact-run",
  policy
});
const artifactAccepted = await artifactSync.runOnce({ tenantId: fixtureTenantId, force: true });
assert.equal(artifactAccepted.status, "published");
assert.deepEqual(artifactStore.current().artifact, exactEnvelope);
assert.deepEqual(artifactStore.current().lastCompleteArtifact, exactEnvelope);
artifactClock.set("2026-07-17T10:10:05.001Z");
const replay = await artifactSync.runOnce({ tenantId: fixtureTenantId, force: true });
assert.equal(replay.status, "unchanged");
assert.equal(replay.outcome, "unchanged");
assert.equal(replay.syncState.freshness, "stale", "replaying signed old material must not refresh freshness from runtime");
assert.equal(replay.syncState.lastCompleteAt, fixtureSnapshot.capturedAt);
assert.equal(replay.syncState.nextAttemptAt, "2026-07-17T10:15:05.001Z");
assert.deepEqual(artifactStore.current().artifact, exactEnvelope, "idempotent replay must preserve the accepted artifact");
assert.deepEqual(artifactStore.current().lastCompleteArtifact, exactEnvelope);
assert.equal(artifactStore.current().latestSnapshot.snapshotId, fixtureSnapshot.snapshotId);
assert.equal(artifactStore.current().quarantine, null);
assert.equal(artifactPreparationCalls, 1, "replay must be rejected before artifact preparation");

const newerPartialFixture = withRecomputedTenantSnapshotContentHash({
  ...shiftIsoTimestamps(fixtureSnapshot, 15 * 60 * 1000),
  snapshotId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3",
  status: "partial"
});
const newerPartialEnvelope = createSignedTenantSnapshotEnvelope(newerPartialFixture, {
  privateKey: signingKey.privateKey,
  signedAt: "2026-07-17T10:16:00.000Z",
  requireAuthoritative: false
});
const pairingClock = fakeClock(Date.parse("2026-07-17T10:17:00.000Z"));
const pairingSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => structuredClone(newerPartialFixture) },
  validator: async () => ({ valid: true, authoritative: false, authoritativeCollections: [], diagnostics: [] }),
  preparePublication: async () => structuredClone(newerPartialEnvelope),
  trustedPublicationKeys,
  store: artifactStore,
  lock: fakeLock(),
  clock: pairingClock,
  random: () => 0.5,
  runIdFactory: () => "artifact-pairing-run",
  policy
});
const pairedPartial = await pairingSync.runOnce({ tenantId: fixtureTenantId, force: true });
assert.equal(pairedPartial.status, "published");
assert.equal(pairedPartial.outcome, "partial");
assert.deepEqual(artifactStore.current().artifact, newerPartialEnvelope, "latest artifact follows the partial snapshot");
assert.equal(artifactStore.current().latestSnapshot.snapshotId, newerPartialFixture.snapshotId);
assert.equal(artifactStore.current().lastCompleteSnapshot.snapshotId, fixtureSnapshot.snapshotId);
assert.deepEqual(
  artifactStore.current().lastCompleteArtifact,
  exactEnvelope,
  "partial evidence must not obscure the artifact paired with the last complete snapshot"
);

const partialFixture = withRecomputedTenantSnapshotContentHash({
  ...structuredClone(fixtureSnapshot),
  snapshotId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
  status: "partial"
});
const partialEnvelope = createSignedTenantSnapshotEnvelope(partialFixture, {
  privateKey: signingKey.privateKey,
  signedAt: "2026-07-17T10:01:00.000Z",
  requireAuthoritative: false
});
const partialArtifactStore = fakeStore();
const partialArtifactClock = fakeClock(Date.parse("2026-07-17T10:02:00.000Z"));
const partialArtifactSync = createTenantSnapshotPollingSync({
  collector: { collect: async () => structuredClone(partialFixture) },
  validator: async () => ({ valid: true, authoritative: false, authoritativeCollections: [], diagnostics: [] }),
  preparePublication: async () => structuredClone(partialEnvelope),
  trustedPublicationKeys,
  store: partialArtifactStore,
  lock: fakeLock(),
  clock: partialArtifactClock,
  random: () => 0.5,
  runIdFactory: () => "partial-artifact-run",
  policy
});
const partialArtifact = await partialArtifactSync.runOnce({ tenantId: fixtureTenantId, force: true });
assert.equal(partialArtifact.status, "published", "a valid trusted partial envelope remains publishable without restore authority");
assert.equal(partialArtifact.outcome, "partial");
assert.deepEqual(partialArtifactStore.current().artifact, partialEnvelope);
assert.equal(partialArtifactStore.current().lastCompleteArtifact, null);
partialArtifactClock.set("2026-07-17T10:03:00.000Z");
const partialReplay = await partialArtifactSync.runOnce({ tenantId: fixtureTenantId, force: true });
assert.equal(partialReplay.status, "unchanged");
assert.equal(partialReplay.syncState.freshness, "unknown");
assert.equal(partialReplay.syncState.nextAttemptAt, "2026-07-17T10:04:00.000Z", "unchanged partial evidence keeps the partial retry cadence");

async function expectArtifactFailure({ label, artifact, trustedKeys, expectedDiagnostic }) {
  const artifactFailureStore = fakeStore();
  const artifactFailureSync = createTenantSnapshotPollingSync({
    collector: { collect: async () => structuredClone(fixtureSnapshot) },
    validator: async snapshot => ({
      valid: true,
      authoritative: true,
      authoritativeCollections: snapshot.requiredCollections,
      diagnostics: []
    }),
    preparePublication: async () => structuredClone(artifact),
    trustedPublicationKeys: trustedKeys,
    store: artifactFailureStore,
    lock: fakeLock(),
    clock: fakeClock(Date.parse("2026-07-17T10:02:00.000Z")),
    random: () => 0.5,
    runIdFactory: () => `${label}-run`,
    policy
  });
  const result = await artifactFailureSync.runOnce({ tenantId: fixtureTenantId, force: true });
  assert.equal(result.status, "failed", label);
  assert.equal(result.error.code, "publication-artifact-verification-failed", label);
  assert.ok(result.diagnostics.some(item => item.code === expectedDiagnostic), `${label}: ${expectedDiagnostic}`);
  assert.equal(artifactFailureStore.current().latestSnapshot, null, `${label} must not publish candidate state`);
  assert.equal(artifactFailureStore.current().artifact, null, `${label} must not publish the artifact`);
  assert.equal(artifactFailureStore.current().quarantine.snapshotId, fixtureSnapshot.snapshotId);
}

await expectArtifactFailure({
  label: "missing publication trust",
  artifact: exactEnvelope,
  trustedKeys: undefined,
  expectedDiagnostic: "trust.key-not-found"
});
await expectArtifactFailure({
  label: "wrong trusted publication key",
  artifact: exactEnvelope,
  trustedKeys: new Map([[signingKey.keyId, wrongSigningKey.publicKey]]),
  expectedDiagnostic: "trust.key-id-mismatch"
});

const wrongSnapshotDocument = withRecomputedTenantSnapshotContentHash({
  ...structuredClone(fixtureSnapshot),
  snapshotId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa9"
});
const wrongSnapshotEnvelope = createSignedTenantSnapshotEnvelope(wrongSnapshotDocument, {
  privateKey: signingKey.privateKey,
  signedAt: "2026-07-17T10:01:00.000Z"
});
await expectArtifactFailure({
  label: "stale or mismatched snapshot envelope",
  artifact: wrongSnapshotEnvelope,
  trustedKeys: trustedPublicationKeys,
  expectedDiagnostic: "publication-artifact-snapshot-mismatch"
});

const wrongHashDocument = structuredClone(fixtureSnapshot);
wrongHashDocument.data.defenderRoleDefinitions[0].payload.displayName = "Different signed content";
const wrongHashEnvelope = createSignedTenantSnapshotEnvelope(wrongHashDocument, {
  privateKey: signingKey.privateKey,
  recomputeContentHash: true,
  signedAt: "2026-07-17T10:01:00.000Z"
});
await expectArtifactFailure({
  label: "wrong artifact content hash binding",
  artifact: wrongHashEnvelope,
  trustedKeys: trustedPublicationKeys,
  expectedDiagnostic: "publication-artifact-content-hash-mismatch"
});

// --- Partial runs with an unchanged cause back off instead of repeating a
// full collection every minute (api-node-11). ---
{
  assert.equal(calculatePartialRetryDelay(policy, 1), 60_000);
  assert.equal(calculatePartialRetryDelay(policy, 2), 120_000);
  assert.equal(calculatePartialRetryDelay(policy, 3), 240_000);
  assert.equal(calculatePartialRetryDelay(policy, 4), 300_000, "the escalation is capped at the poll interval");
  assert.equal(calculatePartialRetryDelay(policy, 50), 300_000);
  assert.equal(calculatePartialRetryDelay(policy, 0), 60_000);

  const initial = createInitialPollingSyncState();
  assert.equal(initial.consecutivePartialRuns, 0);
  assert.equal(initial.partialSignature, null);
  const first = transitionPollingSyncState(initial, { outcome: "partial", at: start, partialSignature: "mde=forbidden:mde.http-403", policy });
  assert.equal(first.consecutivePartialRuns, 1);
  assert.equal(first.nextAttemptAt, new Date(start + 60_000).toISOString());
  const second = transitionPollingSyncState(first, { outcome: "partial", at: start + 60_000, partialSignature: "mde=forbidden:mde.http-403", policy });
  assert.equal(second.consecutivePartialRuns, 2);
  assert.equal(second.nextAttemptAt, new Date(start + 180_000).toISOString());
  const replay = transitionPollingSyncState(second, { outcome: "unchanged", at: start + 180_000, retryAsPartial: true, policy });
  assert.equal(replay.consecutivePartialRuns, 2, "an idempotent replay keeps the escalation level");
  assert.equal(replay.nextAttemptAt, new Date(start + 300_000).toISOString());
  const afterReplay = transitionPollingSyncState(replay, { outcome: "partial", at: start + 300_000, partialSignature: "mde=forbidden:mde.http-403", policy });
  assert.equal(afterReplay.consecutivePartialRuns, 3, "a replay between two partial runs does not reset the escalation");
  const otherCause = transitionPollingSyncState(second, { outcome: "partial", at: start + 180_000, partialSignature: "pim=failed:graph.http-400", policy });
  assert.equal(otherCause.consecutivePartialRuns, 1, "a different cause restarts the escalation");
  assert.equal(otherCause.nextAttemptAt, new Date(start + 240_000).toISOString());
  const unsigned = transitionPollingSyncState(first, { outcome: "partial", at: start + 60_000, policy });
  assert.equal(unsigned.consecutivePartialRuns, 1, "without a signature no escalation is assumed");
  const failure = transitionPollingSyncState(second, { outcome: "failure", at: start + 180_000, policy, randomValue: 0.5 });
  assert.equal(failure.consecutivePartialRuns, 0);
  assert.equal(failure.partialSignature, null);
  const complete = transitionPollingSyncState(second, { outcome: "complete", at: start + 180_000, policy });
  assert.equal(complete.consecutivePartialRuns, 0);
  assert.equal(complete.partialSignature, null);
}

// The orchestrator derives the cause signature from the incomplete sources
// and names them in lastError; published results list every source.
{
  const partialStore = fakeStore();
  const partialClock = fakeClock(start);
  let capture = 0;
  const partialSnapshot = () => {
    const at = new Date(start + capture * 1_000).toISOString();
    capture += 1;
    const snapshot = makeSnapshot(`partial-${capture}`, at, { status: "partial" });
    snapshot.sources = [
      { id: "defender-rbac", status: "complete", pages: 3, retries: 1, errors: [] },
      {
        id: "mde-machines",
        status: "forbidden",
        pages: 0,
        retries: 0,
        errors: [{ code: "mde.http-403", message: "Read access to /api/machines was denied (HTTP 403)." }]
      }
    ];
    return withRecomputedTenantSnapshotContentHash(snapshot);
  };
  const partialSync = createTenantSnapshotPollingSync({
    collector: { collect: async () => partialSnapshot() },
    validator: async () => ({ valid: true, authoritative: false, authoritativeCollections: [], diagnostics: [] }),
    store: partialStore,
    lock: fakeLock(),
    clock: partialClock,
    random: () => 0.5,
    runIdFactory: () => "partial-escalation-run",
    policy
  });
  const first = await partialSync.runOnce({ tenantId });
  assert.equal(first.status, "published");
  assert.equal(first.outcome, "partial");
  assert.deepEqual(first.sources.map(item => [item.id, item.status, item.pages, item.retries]), [
    ["defender-rbac", "complete", 3, 1],
    ["mde-machines", "forbidden", 0, 0]
  ]);
  assert.equal(first.sources[1].errors[0].code, "mde.http-403");
  assert.equal(first.syncState.lastError.code, "snapshot-non-authoritative");
  assert.equal(
    first.syncState.lastError.message,
    "Partial state without deletion authority. Incomplete sources: mde-machines: access denied (mde.http-403).",
    "source states are named in English and the app term deletion authority is used"
  );
  assert.equal(first.syncState.nextAttemptAt, new Date(start + 60_000).toISOString());
  partialClock.set(start + 60_000);
  const second = await partialSync.runOnce({ tenantId });
  assert.equal(second.syncState.consecutivePartialRuns, 2);
  assert.equal(second.syncState.nextAttemptAt, new Date(start + 60_000 + 120_000).toISOString());
  assert.equal(partialStore.current().syncState.consecutivePartialRuns, 2, "the escalation level is persisted");
}

// A failure after a successful run is persisted with backoff instead of
// being lost behind a released lease (api-node-01 regression).
{
  const recoveryStore = fakeStore();
  const recoveryLock = fakeLock();
  const recoveryClock = fakeClock(start);
  const steps = [
    makeSnapshot("first-ok", "2026-07-18T08:00:00.000Z"),
    new Error("Graph unavailable"),
    new Error("Graph still unavailable")
  ];
  const recoverySync = createTenantSnapshotPollingSync({
    collector: { collect: async () => {
      const step = steps.shift();
      if (step instanceof Error) throw Object.assign(step, { code: "graph.http-503" });
      return structuredClone(step);
    } },
    validator,
    store: recoveryStore,
    lock: recoveryLock,
    clock: recoveryClock,
    random: () => 0.5,
    runIdFactory: () => "recovery-run",
    policy
  });
  assert.equal((await recoverySync.runOnce({ tenantId })).status, "published");
  recoveryClock.set("2026-07-18T08:05:00.000Z");
  const failedOnce = await recoverySync.runOnce({ tenantId });
  assert.equal(failedOnce.error.code, "graph.http-503");
  assert.equal(failedOnce.revision, 2);
  assert.equal(recoveryStore.current().syncState.consecutiveFailures, 1);
  assert.equal(recoveryStore.current().syncState.lastError.code, "graph.http-503");
  recoveryClock.set(recoveryStore.current().syncState.nextAttemptAt);
  const failedTwice = await recoverySync.runOnce({ tenantId });
  assert.equal(failedTwice.error.code, "graph.http-503");
  assert.equal(recoveryStore.current().syncState.consecutiveFailures, 2, "consecutive failures accumulate durably");
  assert.equal(recoveryStore.current().latestSnapshot.snapshotId, "first-ok");
  assert.equal(recoveryLock.releases, 3);
}

console.log("tenant snapshot polling sync tests ok");

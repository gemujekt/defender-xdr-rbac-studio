import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, readdir, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  createFileTenantSnapshotStore,
  fileTenantSnapshotStoreDurabilityProfile
} from "../src/infrastructure/persistence/file-tenant-snapshot-store.mjs";

const TENANT_ID = "10000000-0000-4000-8000-00000000bb01";

function snapshotFixture(snapshotId) {
  return {
    kind: "defender-rbac-tenant-snapshot",
    snapshotId,
    capturedAt: "2026-07-29T10:00:00.000Z",
    publishedAt: "2026-07-29T10:00:30.000Z",
    status: "complete",
    contentHash: `sha256:${snapshotId.replaceAll("-", "").padEnd(64, "0")}`,
    tenant: { id: TENANT_ID, displayName: "Testwerk" }
  };
}

function publicationFixture(snapshot) {
  return {
    recordContract: {
      kind: "defender-rbac-tenant-snapshot-sync-record",
      version: "1.0.0",
      artifactVerification: "signed-envelope-external-trust-v1"
    },
    latestSnapshot: snapshot,
    lastCompleteSnapshot: snapshot,
    lastCompleteArtifact: null,
    observedSnapshot: snapshot,
    artifact: null,
    quarantine: null,
    drift: null,
    syncState: {
      apiVersion: "1.1.0",
      lastOutcome: "complete",
      freshness: "fresh",
      consecutiveFailures: 0,
      lastAttemptAt: "2026-07-29T10:00:30.000Z",
      lastSuccessfulCollectionAt: "2026-07-29T10:00:30.000Z",
      lastCompleteAt: "2026-07-29T10:00:00.000Z",
      freshUntil: "2026-07-29T10:15:00.000Z",
      nextAttemptAt: "2026-07-29T10:15:30.000Z",
      lastError: null
    }
  };
}

function fenceFixture(fencingToken, assertCurrent = async () => true) {
  return {
    key: `tenant-snapshot-sync:${TENANT_ID}`,
    leaseId: `00000000-0000-4000-8000-${String(fencingToken).padStart(12, "0")}`,
    fencingToken,
    assertCurrent
  };
}

const rootDir = await mkdtemp(join(tmpdir(), "defender-rbac-store-"));
try {
  if (process.platform !== "win32") await chmod(rootDir, 0o777);
  const store = createFileTenantSnapshotStore({ rootDir });

  // An empty store reads as null and lists no tenants.
  assert.equal(await store.read(TENANT_ID), null);
  assert.deepEqual(await store.listTenantIds(), []);

  // First publication against revision 0 persists revision 1.
  const snapshot = snapshotFixture("aa000000-0000-4000-8000-000000000001");
  const published = await store.publishAtomic({
    tenantId: TENANT_ID,
    expectedRevision: 0,
    publication: publicationFixture(snapshot),
    fence: fenceFixture(1)
  });
  assert.equal(published.revision, 1);
  assert.equal(published.tenantId, TENANT_ID);

  const readBack = await store.read(TENANT_ID);
  assert.equal(readBack.revision, 1);
  assert.deepEqual(readBack.storeFence, {
    leaseId: "00000000-0000-4000-8000-000000000001",
    fencingToken: 1
  });
  assert.equal(readBack.latestSnapshot.snapshotId, snapshot.snapshotId);
  assert.equal(readBack.recordContract.kind, "defender-rbac-tenant-snapshot-sync-record");
  assert.ok(
    readBack.lastCompleteSnapshot === readBack.latestSnapshot,
    "read() must restore the latest/lastComplete aliasing so the BFF assesses only once"
  );
  assert.deepEqual(await store.listTenantIds(), [TENANT_ID]);

  if (process.platform !== "win32") {
    const tenantDir = join(rootDir, TENANT_ID);
    const persistedRecord = join(tenantDir, "record.json");
    const revisionDir = join(tenantDir, "revisions");
    const revisionFile = join(revisionDir, (await readdir(revisionDir))[0]);
    assert.equal((await stat(rootDir)).mode & 0o777, 0o700, "the store root must be private");
    assert.equal((await stat(tenantDir)).mode & 0o777, 0o700, "tenant partitions must be private");
    assert.equal((await stat(revisionDir)).mode & 0o777, 0o700, "immutable revision directories must be private");
    assert.equal((await stat(persistedRecord)).mode & 0o777, 0o600, "snapshot records must be private");
    assert.equal((await stat(revisionFile)).mode & 0o777, 0o600, "immutable revision commits must be private");

    // Existing records are repaired on read instead of remaining exposed after
    // an operator copied them with permissive modes.
    await chmod(rootDir, 0o755);
    await chmod(tenantDir, 0o755);
    await chmod(persistedRecord, 0o644);
    await store.read(TENANT_ID);
    assert.equal((await stat(rootDir)).mode & 0o777, 0o700);
    assert.equal((await stat(tenantDir)).mode & 0o777, 0o700);
    assert.equal((await stat(persistedRecord)).mode & 0o777, 0o600);
  }

  // Compare-and-set: a stale expected revision must throw, not overwrite.
  await assert.rejects(
    store.publishAtomic({
      tenantId: TENANT_ID,
      expectedRevision: 0,
      publication: publicationFixture(snapshot),
      fence: fenceFixture(1)
    }),
    error => error.code === "revision-conflict"
  );
  assert.equal((await store.read(TENANT_ID)).revision, 1, "a rejected publication must not change the record");

  // The matching revision advances the record.
  const second = snapshotFixture("aa000000-0000-4000-8000-000000000002");
  const advanced = await store.publishAtomic({
    tenantId: TENANT_ID,
    expectedRevision: 1,
    publication: publicationFixture(second),
    fence: fenceFixture(3)
  });
  assert.equal(advanced.revision, 2);
  assert.equal((await store.read(TENANT_ID)).latestSnapshot.snapshotId, second.snapshotId);

  // Distinct snapshots in latest/lastComplete stay distinct objects.
  const third = snapshotFixture("aa000000-0000-4000-8000-000000000003");
  const mixed = publicationFixture(third);
  mixed.lastCompleteSnapshot = snapshotFixture("aa000000-0000-4000-8000-000000000002");
  await store.publishAtomic({ tenantId: TENANT_ID, expectedRevision: 2, publication: mixed, fence: fenceFixture(4) });
  const mixedRecord = await store.read(TENANT_ID);
  assert.notEqual(mixedRecord.lastCompleteSnapshot, mixedRecord.latestSnapshot);
  assert.equal(mixedRecord.lastCompleteSnapshot.snapshotId, "aa000000-0000-4000-8000-000000000002");
  assert.equal(
    (await readdir(join(rootDir, TENANT_ID, "revisions"))).length,
    1,
    "successful sequential publications must not retain an unbounded full-snapshot history"
  );

  // Tenant ids are validated before touching the file system.
  await assert.rejects(store.read("../escape"), TypeError);
  await assert.rejects(
    store.publishAtomic({ tenantId: "not-a-uuid", expectedRevision: 0, publication: {} }),
    TypeError
  );

  await assert.rejects(
    store.publishAtomic({
      tenantId: TENANT_ID,
      expectedRevision: 3,
      publication: publicationFixture(third),
      fence: fenceFixture(4)
    }),
    error => error.code === "lease-fenced",
    "a fencing token already accepted by the partition must never publish again"
  );

  // Cross-instance CAS/fencing race: writer A has read revision N and pauses
  // at its final lease check. Its lease then expires, writer B takes over with
  // a higher fencing token and publishes N+1. Even if A's compromised/delayed
  // assertCurrent subsequently returns true, its lower-token immutable commit
  // cannot replace B's record.
  const competingStore = createFileTenantSnapshotStore({ rootDir });
  let releaseWriterA;
  const writerACanCommit = new Promise(resolve => { releaseWriterA = resolve; });
  let announceWriterAReady;
  const writerAReady = new Promise(resolve => { announceWriterAReady = resolve; });
  let writerAChecks = 0;
  const writerAFence = fenceFixture(10, async () => {
    writerAChecks += 1;
    if (writerAChecks === 2) {
      announceWriterAReady();
      await writerACanCommit;
    }
    return true;
  });
  const staleSnapshot = snapshotFixture("aa000000-0000-4000-8000-000000000010");
  const takeoverSnapshot = snapshotFixture("aa000000-0000-4000-8000-000000000011");
  const stalePublication = store.publishAtomic({
    tenantId: TENANT_ID,
    expectedRevision: 3,
    publication: publicationFixture(staleSnapshot),
    fence: writerAFence
  });
  await writerAReady;
  const takeoverPublication = await competingStore.publishAtomic({
    tenantId: TENANT_ID,
    expectedRevision: 3,
    publication: publicationFixture(takeoverSnapshot),
    fence: fenceFixture(11)
  });
  assert.equal(takeoverPublication.revision, 4);
  releaseWriterA();
  await assert.rejects(
    stalePublication,
    error => error.code === "lease-fenced",
    "writer A must be fenced after writer B published the same next revision"
  );
  const takeoverWinner = await store.read(TENANT_ID);
  assert.equal(takeoverWinner.revision, 4);
  assert.equal(takeoverWinner.storeFence.fencingToken, 11);
  assert.equal(takeoverWinner.latestSnapshot.snapshotId, takeoverSnapshot.snapshotId);

  // Inverse ordering: A manages to atomically commit N+1 immediately before
  // its lease is taken over. B had already observed N and must still be able to
  // supersede that same revision with its higher fence; otherwise A could make
  // the current owner fail forever with a revision-conflict.
  const justExpiredSnapshot = snapshotFixture("aa000000-0000-4000-8000-000000000020");
  const currentOwnerSnapshot = snapshotFixture("aa000000-0000-4000-8000-000000000021");
  const justExpiredCommit = await store.publishAtomic({
    tenantId: TENANT_ID,
    expectedRevision: 4,
    publication: publicationFixture(justExpiredSnapshot),
    fence: fenceFixture(20)
  });
  assert.equal(justExpiredCommit.revision, 5);
  const currentOwnerCommit = await competingStore.publishAtomic({
    tenantId: TENANT_ID,
    expectedRevision: 4,
    publication: publicationFixture(currentOwnerSnapshot),
    fence: fenceFixture(21)
  });
  assert.equal(currentOwnerCommit.revision, 5, "takeover keeps the one-step revision while replacing only the stale fence");
  const sameRevisionWinner = await store.read(TENANT_ID);
  assert.equal(sameRevisionWinner.revision, 5);
  assert.equal(sameRevisionWinner.storeFence.fencingToken, 21);
  assert.equal(sameRevisionWinner.latestSnapshot.snapshotId, currentOwnerSnapshot.snapshotId);
  const revisionDir = join(rootDir, TENANT_ID, "revisions");
  assert.equal((await readdir(revisionDir)).length, 1, "same-revision takeover must prune the superseded full snapshot");

  // A process delayed beyond the winner's cleanup can still materialize its
  // immutable lower-fence file afterwards. It remains invisible immediately,
  // and the next successful write removes it so disk use stays bounded.
  const delayedStaleName = "0000000000000005-0000000000000020-00000000-0000-4000-8000-000000000020.json";
  await writeFile(join(revisionDir, delayedStaleName), `${JSON.stringify(justExpiredCommit, null, 2)}\n`, { mode: 0o600 });
  assert.equal((await store.read(TENANT_ID)).storeFence.fencingToken, 21, "a delayed lower fence must remain structurally invisible");
  assert.equal((await readdir(revisionDir)).length, 2);
  const cleanupSnapshot = snapshotFixture("aa000000-0000-4000-8000-000000000030");
  const cleanupCommit = await store.publishAtomic({
    tenantId: TENANT_ID,
    expectedRevision: 5,
    publication: publicationFixture(cleanupSnapshot),
    fence: fenceFixture(30)
  });
  assert.equal(cleanupCommit.revision, 6);
  assert.equal((await readdir(revisionDir)).length, 1, "the next winner must clean every observed superseded commit");

  const readerRaceSnapshot = snapshotFixture("aa000000-0000-4000-8000-000000000031");
  const readerRace = Array.from({ length: 64 }, () => store.read(TENANT_ID));
  const readerRaceCommit = store.publishAtomic({
    tenantId: TENANT_ID,
    expectedRevision: 6,
    publication: publicationFixture(readerRaceSnapshot),
    fence: fenceFixture(31)
  });
  const [readerRaceWinner, ...readerRaceResults] = await Promise.all([readerRaceCommit, ...readerRace]);
  assert.equal(readerRaceWinner.revision, 7);
  assert.ok(readerRaceResults.every(record => [6, 7].includes(record.revision)), "concurrent readers must observe a complete old or new winner");
  assert.equal((await readdir(revisionDir)).length, 1);

  if (process.platform !== "win32") {
    const symlinkTenantId = "10000000-0000-4000-8000-00000000bb02";
    const symlinkTenantDir = join(rootDir, symlinkTenantId);
    const outsideRecord = join(rootDir, "outside-record.json");
    await mkdir(symlinkTenantDir, { mode: 0o700 });
    await writeFile(outsideRecord, JSON.stringify({ revision: 999, secret: "must-not-be-read" }), { mode: 0o600 });
    await symlink(outsideRecord, join(symlinkTenantDir, "record.json"));
    await assert.rejects(
      store.read(symlinkTenantId),
      error => error.code === "record-read-failed" || error.code === "store-path-unsafe",
      "record symlinks must fail closed"
    );
  }

  assert.equal(fileTenantSnapshotStoreDurabilityProfile("linux").directoryEntrySync, "required-fail-closed");
  assert.equal(fileTenantSnapshotStoreDurabilityProfile("win32").directoryEntrySync, "unavailable-best-effort");

  const orderedRoot = await mkdtemp(join(tmpdir(), "defender-rbac-store-durability-order-"));
  try {
    const durabilityEvents = [];
    const orderedStore = createFileTenantSnapshotStore({
      rootDir: orderedRoot,
      durabilityObserver: event => { durabilityEvents.push(event); }
    });
    const firstOrderedSnapshot = snapshotFixture("aa000000-0000-4000-8000-000000000041");
    await orderedStore.publishAtomic({
      tenantId: TENANT_ID,
      expectedRevision: 0,
      publication: publicationFixture(firstOrderedSnapshot),
      fence: fenceFixture(1)
    });
    const eventIndex = event => durabilityEvents.indexOf(event);
    assert.ok(
      eventIndex("after:store-staged-file-fsync")
      < eventIndex("after:store-commit-directory-fsync"),
      "snapshot bytes must be durable before the immutable commit link"
    );
    assert.ok(
      eventIndex("after:store-commit-directory-fsync")
      < eventIndex("after:store-cache-rename-directory-fsync"),
      "the authoritative immutable commit must be durable before cache publication completes"
    );

    durabilityEvents.length = 0;
    const secondOrderedSnapshot = snapshotFixture("aa000000-0000-4000-8000-000000000042");
    await orderedStore.publishAtomic({
      tenantId: TENANT_ID,
      expectedRevision: 1,
      publication: publicationFixture(secondOrderedSnapshot),
      fence: fenceFixture(2)
    });
    assert.ok(
      eventIndex("after:store-commit-directory-fsync")
      < eventIndex("before:store-prune-directory-fsync"),
      "a predecessor commit must only be pruned after the new winner is durable"
    );
  } finally {
    await rm(orderedRoot, { recursive: true, force: true });
  }

  const failureRoot = await mkdtemp(join(tmpdir(), "defender-rbac-store-durability-failure-"));
  try {
    let failNextCommitDirectorySync = false;
    const failureEvents = [];
    const injectableStore = createFileTenantSnapshotStore({
      rootDir: failureRoot,
      durabilityObserver: event => {
        failureEvents.push(event);
        if (failNextCommitDirectorySync && event === "before:store-commit-directory-fsync") {
          failNextCommitDirectorySync = false;
          throw new Error("injected snapshot commit directory fsync failure");
        }
      }
    });
    await injectableStore.publishAtomic({
      tenantId: TENANT_ID,
      expectedRevision: 0,
      publication: publicationFixture(snapshotFixture("aa000000-0000-4000-8000-000000000051")),
      fence: fenceFixture(1)
    });
    const failureRevisionDir = join(failureRoot, TENANT_ID, "revisions");
    const predecessorFiles = await readdir(failureRevisionDir);
    failNextCommitDirectorySync = true;
    await assert.rejects(
      injectableStore.publishAtomic({
        tenantId: TENANT_ID,
        expectedRevision: 1,
        publication: publicationFixture(snapshotFixture("aa000000-0000-4000-8000-000000000052")),
        fence: fenceFixture(2)
      }),
      error => error.code === "record-durability-failed"
    );
    const filesAfterFailure = await readdir(failureRevisionDir);
    assert.ok(
      predecessorFiles.every(name => filesAfterFailure.includes(name)),
      "a failed authoritative commit fsync must not prune the predecessor snapshot"
    );
    assert.ok(failureEvents.includes("before:store-commit-directory-fsync"));
  } finally {
    await rm(failureRoot, { recursive: true, force: true });
  }

  const losingCleanupRoot = await mkdtemp(join(tmpdir(), "defender-rbac-store-losing-cleanup-failure-"));
  try {
    let failLosingRemovalSync = false;
    const delayedStore = createFileTenantSnapshotStore({
      rootDir: losingCleanupRoot,
      durabilityObserver: event => {
        if (failLosingRemovalSync && event === "before:store-losing-commit-removal-directory-fsync") {
          failLosingRemovalSync = false;
          throw new Error("injected losing commit removal fsync failure");
        }
      }
    });
    const winningStore = createFileTenantSnapshotStore({ rootDir: losingCleanupRoot });
    let resumeDelayedWriter;
    const delayedWriterMayContinue = new Promise(resolve => { resumeDelayedWriter = resolve; });
    let announceDelayedWriter;
    const delayedWriterReady = new Promise(resolve => { announceDelayedWriter = resolve; });
    let delayedChecks = 0;
    const delayedFence = fenceFixture(1, async () => {
      delayedChecks += 1;
      if (delayedChecks === 2) {
        announceDelayedWriter();
        await delayedWriterMayContinue;
      }
      return true;
    });
    const delayedPublication = delayedStore.publishAtomic({
      tenantId: TENANT_ID,
      expectedRevision: 0,
      publication: publicationFixture(snapshotFixture("aa000000-0000-4000-8000-000000000053")),
      fence: delayedFence
    });
    await delayedWriterReady;
    await winningStore.publishAtomic({
      tenantId: TENANT_ID,
      expectedRevision: 0,
      publication: publicationFixture(snapshotFixture("aa000000-0000-4000-8000-000000000054")),
      fence: fenceFixture(2)
    });
    failLosingRemovalSync = true;
    resumeDelayedWriter();
    await assert.rejects(
      delayedPublication,
      error => error.code === "record-durability-failed",
      "a durable but losing commit must never be reported as a successful authoritative publication"
    );
    assert.equal((await winningStore.read(TENANT_ID)).storeFence.fencingToken, 2);
  } finally {
    await rm(losingCleanupRoot, { recursive: true, force: true });
  }

  const windowsBoundaryRoot = await mkdtemp(join(tmpdir(), "defender-rbac-store-windows-boundary-"));
  try {
    const windowsBoundaryEvents = [];
    const windowsBoundaryStore = createFileTenantSnapshotStore({
      rootDir: windowsBoundaryRoot,
      durabilityPlatform: "win32",
      durabilityObserver: event => { windowsBoundaryEvents.push(event); }
    });
    const windowsPublication = await windowsBoundaryStore.publishAtomic({
      tenantId: TENANT_ID,
      expectedRevision: 0,
      publication: publicationFixture(snapshotFixture("aa000000-0000-4000-8000-000000000061")),
      fence: fenceFixture(1)
    });
    assert.equal(windowsPublication.revision, 1);
    assert.ok(windowsBoundaryEvents.includes("after:store-staged-file-fsync"));
    assert.ok(windowsBoundaryEvents.includes("unavailable:store-commit-directory-fsync"));
  } finally {
    await rm(windowsBoundaryRoot, { recursive: true, force: true });
  }
} finally {
  await rm(rootDir, { recursive: true, force: true });
}

// Review: on-disk encoding snapshot-refs-v1. Identical snapshots are stored
// once, distinct ones in full; legacy records without the marker stay
// readable; unknown encodings and malformed references fail closed.
{
  const encodingRoot = await mkdtemp(join(tmpdir(), "defender-rbac-store-encoding-"));
  try {
    const encodingStore = createFileTenantSnapshotStore({ rootDir: encodingRoot });
    const complete = snapshotFixture("aa000000-0000-4000-8000-000000000071");
    const partial = { ...snapshotFixture("aa000000-0000-4000-8000-000000000072"), status: "partial" };
    const publication = publicationFixture(partial);
    publication.lastCompleteSnapshot = complete;
    // A structurally equal copy (not the same object) must also be shared.
    publication.observedSnapshot = structuredClone(complete);
    await encodingStore.publishAtomic({ tenantId: TENANT_ID, expectedRevision: 0, publication, fence: fenceFixture(1) });
    const revisionDir = join(encodingRoot, TENANT_ID, "revisions");
    const { readFile } = await import("node:fs/promises");
    const raw = await readFile(join(revisionDir, (await readdir(revisionDir))[0]), "utf8");
    const onDisk = JSON.parse(raw);
    assert.equal(onDisk.storeEncoding, "snapshot-refs-v1");
    assert.equal(onDisk.latestSnapshot.snapshotId, partial.snapshotId, "a distinct latest snapshot is stored in full");
    assert.equal(onDisk.lastCompleteSnapshot.snapshotId, complete.snapshotId, "a distinct complete snapshot is stored in full");
    assert.deepEqual(onDisk.observedSnapshot, { $snapshotRef: "lastCompleteSnapshot" });
    const decoded = await encodingStore.read(TENANT_ID);
    assert.equal(decoded.storeEncoding, undefined, "the encoding marker never leaves the store");
    assert.deepEqual(decoded.observedSnapshot, complete);
    assert.deepEqual(decoded.latestSnapshot, partial);
    assert.notEqual(decoded.latestSnapshot, decoded.lastCompleteSnapshot);

    // Legacy record without the marker: read unchanged.
    const legacyTenant = "10000000-0000-4000-8000-00000000bb09";
    const legacyDir = join(encodingRoot, legacyTenant);
    await mkdir(legacyDir, { mode: 0o700 });
    const legacyRecord = { revision: 3, ...publicationFixture(snapshotFixture("aa000000-0000-4000-8000-000000000073")) };
    await writeFile(join(legacyDir, "record.json"), `${JSON.stringify(legacyRecord, null, 2)}\n`, { mode: 0o600 });
    const legacy = await encodingStore.read(legacyTenant);
    assert.equal(legacy.latestSnapshot.snapshotId, "aa000000-0000-4000-8000-000000000073");
    assert.equal(legacy.observedSnapshot.snapshotId, "aa000000-0000-4000-8000-000000000073");

    // Unknown encodings and malformed references are corrupt, never guessed.
    const corruptVariants = [
      { ...legacyRecord, storeEncoding: "snapshot-refs-v2" },
      { ...legacyRecord, storeEncoding: "snapshot-refs-v1", latestSnapshot: { $snapshotRef: "observedSnapshot" } },
      { ...legacyRecord, storeEncoding: "snapshot-refs-v1", lastCompleteSnapshot: { $snapshotRef: "lastCompleteSnapshot" } },
      {
        ...legacyRecord,
        storeEncoding: "snapshot-refs-v1",
        lastCompleteSnapshot: { $snapshotRef: "latestSnapshot" },
        latestSnapshot: null
      },
      {
        ...legacyRecord,
        storeEncoding: "snapshot-refs-v1",
        lastCompleteSnapshot: { $snapshotRef: "latestSnapshot" },
        observedSnapshot: { $snapshotRef: "lastCompleteSnapshot" }
      }
    ];
    for (const variant of corruptVariants) {
      await writeFile(join(legacyDir, "record.json"), JSON.stringify(variant), { mode: 0o600 });
      await assert.rejects(encodingStore.read(legacyTenant), error => error.code === "record-corrupt", JSON.stringify(variant.storeEncoding));
    }
  } finally {
    await rm(encodingRoot, { recursive: true, force: true });
  }
}

console.log("file tenant snapshot store tests ok");

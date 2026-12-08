import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  createFileLeaseLock,
  fileLeaseLockDurabilityProfile
} from "../src/infrastructure/locks/file-lease-lock.mjs";

const lockDir = await mkdtemp(join(tmpdir(), "defender-rbac-lock-"));
const KEY = "tenant-snapshot-sync:10000000-0000-4000-8000-00000000cc01";
const statePath = key => join(lockDir, `${encodeURIComponent(key)}.lease-state`);
const childNames = ["fences", "leases", "releases", "successors"];
const upgradeMarkerName = "upgrade-v2-stop-the-world.json";
const entries = (key, child) => readdir(join(statePath(key), child));

async function assertBoundedState(key, { releases = 0 } = {}) {
  assert.deepEqual(
    (await readdir(statePath(key))).sort(),
    [...childNames, upgradeMarkerName].sort(),
    "only bounded lock state and the permanent upgrade marker may remain after an operation"
  );
  assert.equal((await entries(key, "fences")).length, 1, "only the fence high-water marker may remain");
  assert.equal((await entries(key, "leases")).length, 1, "only the authoritative lease commit may remain");
  assert.equal((await entries(key, "successors")).length, 1, "only the current lease's incoming successor slot may remain");
  assert.equal((await entries(key, "releases")).length, releases, "only the current lease release marker may remain");
}

try {
  if (process.platform !== "win32") await chmod(lockDir, 0o777);
  const lock = createFileLeaseLock({ lockDir });
  const at = Date.now();

  const lease = await lock.acquire(KEY, { ownerId: "owner-a", ttlMs: 60_000, at });
  assert.ok(lease && typeof lease.release === "function");
  assert.equal(lease.key, KEY);
  assert.match(lease.leaseId, /^[0-9a-f-]{36}$/u);
  assert.ok(Number.isSafeInteger(lease.fencingToken) && lease.fencingToken > 0);
  assert.equal(await lease.assertCurrent(at + 1), true);
  await assertBoundedState(KEY);
  assert.deepEqual(JSON.parse(await readFile(join(statePath(KEY), upgradeMarkerName), "utf8")), {
    kind: "defender-rbac-file-lease-layout",
    version: 2,
    mixedVersionPolicy: "stop-the-world"
  });

  if (process.platform !== "win32") {
    assert.equal((await stat(lockDir)).mode & 0o777, 0o700, "the lock root must be private");
    assert.equal((await stat(statePath(KEY))).mode & 0o777, 0o700, "the per-key state must be private");
    for (const child of childNames) {
      const directory = join(statePath(KEY), child);
      assert.equal((await stat(directory)).mode & 0o777, 0o700, `${child} must be private`);
      for (const name of await readdir(directory)) {
        assert.equal((await stat(join(directory, name))).mode & 0o777, 0o600, `${child}/${name} must be private`);
      }
    }
    assert.equal(
      (await stat(join(statePath(KEY), upgradeMarkerName))).mode & 0o777,
      0o600,
      "the permanent upgrade marker must be private"
    );
  }

  // Busy probes consume fence numbers but compact the durable high-water to a
  // single marker and never add lease/successor history.
  const busySettled = await Promise.allSettled(Array.from({ length: 128 }, (_, index) => lock.acquire(KEY, {
    ownerId: `busy-${index}`,
    ttlMs: 60_000,
    at: at + 1000
  })));
  const busyRejected = busySettled.filter(item => item.status === "rejected");
  assert.deepEqual(busyRejected, [], `busy probes must not reject: ${busyRejected[0]?.reason?.message || ""}`);
  const busy = busySettled.map(item => item.value);
  assert.equal(busy.filter(Boolean).length, 0);
  await assertBoundedState(KEY);

  const orphanedStaging = join(statePath(KEY), ".lease-99999-33333333-3333-4333-8333-333333333333.tmp");
  await writeFile(orphanedStaging, "crashed-before-successor\n", { mode: 0o600 });
  const staleAt = new Date(Date.now() - 61_000);
  await utimes(orphanedStaging, staleAt, staleAt);
  assert.equal(await lock.acquire(KEY, { ownerId: "staging-cleaner", ttlMs: 60_000, at: at + 1001 }), null);
  await assertBoundedState(KEY);

  // Release is an immutable marker for exactly this lease and makes the key
  // immediately acquirable without mutating or deleting a newer lease.
  await lease.release();
  await assert.rejects(lease.assertCurrent(at + 1001), error => error.code === "lease-fenced");
  await assertBoundedState(KEY, { releases: 1 });
  const nextLease = await lock.acquire(KEY, { ownerId: "owner-b", ttlMs: 60_000, at: at + 2000 });
  assert.ok(nextLease);
  assert.ok(nextLease.fencingToken > lease.fencingToken);
  await assertBoundedState(KEY);

  // Concurrent contenders for one expired predecessor share one deterministic
  // successor slot. Exactly one becomes current; all fence/lease state remains
  // bounded after convergence.
  const takeoverAt = at + 2000 + 61_000;
  const contenderSettled = await Promise.allSettled(Array.from({ length: 48 }, (_, index) => lock.acquire(KEY, {
    ownerId: `contender-${index}`,
    ttlMs: 60_000,
    at: takeoverAt
  })));
  const contenderRejected = contenderSettled.filter(item => item.status === "rejected");
  assert.deepEqual(contenderRejected, [], `takeover contenders must not reject: ${contenderRejected[0]?.reason?.message || ""}`);
  const contenders = contenderSettled.map(item => item.value);
  const winners = contenders.filter(Boolean);
  assert.equal(winners.length, 1, "concurrent stale takeovers must have exactly one owner");
  assert.ok(winners[0].fencingToken > nextLease.fencingToken);
  await assert.rejects(nextLease.assertCurrent(takeoverAt), error => error.code === "lease-fenced");
  await nextLease.release();
  assert.equal(
    await lock.acquire(KEY, { ownerId: "stale-release-probe", ttlMs: 60_000, at: takeoverAt + 1 }),
    null,
    "a stale release handle must not affect the current winner"
  );
  await assertBoundedState(KEY);

  // Crash recovery: the successor slot is the atomic transition record. If a
  // process dies before linking its lease commit, the next process promotes the
  // slot, treats it as current, and compacts obsolete state without stealing it.
  const winner = winners[0];
  const crashLeaseId = "11111111-1111-4111-8111-111111111111";
  const crashToken = winner.fencingToken + 100;
  const crashLease = {
    key: KEY,
    ownerId: "crashed-after-successor",
    leaseId: crashLeaseId,
    fencingToken: crashToken,
    acquiredAt: new Date(takeoverAt + 2).toISOString(),
    expiresAt: new Date(takeoverAt + 62_000).toISOString()
  };
  const successorPath = join(statePath(KEY), "successors", `${winner.leaseId}.successor.json`);
  const fencePath = join(statePath(KEY), "fences", `${String(crashToken).padStart(16, "0")}-${crashLeaseId}.fence`);
  await writeFile(successorPath, `${JSON.stringify(crashLease, null, 2)}\n`, { flag: "wx", mode: 0o600 });
  await writeFile(fencePath, "", { flag: "wx", mode: 0o600 });
  assert.equal(
    await lock.acquire(KEY, { ownerId: "recovery-probe", ttlMs: 60_000, at: takeoverAt + 3 }),
    null,
    "a crash-committed successor must be recovered as the active lease"
  );
  assert.ok((await entries(KEY, "leases")).some(name => name.includes(crashLeaseId)));
  await assertBoundedState(KEY);

  // Once the recovered lease expires, its successor transition replaces it and
  // the crash slot is removed. Repeated takeovers therefore remain O(1) files.
  const recoveredTakeover = await lock.acquire(KEY, {
    ownerId: "post-recovery-owner",
    ttlMs: 60_000,
    at: takeoverAt + 62_001
  });
  assert.ok(recoveredTakeover);
  assert.ok(recoveredTakeover.fencingToken > crashToken);
  await assertBoundedState(KEY);

  // Independent keys have independent bounded state.
  const otherKey = "tenant-snapshot-sync:other";
  assert.ok(await lock.acquire(otherKey, { ownerId: "owner-a", ttlMs: 60_000, at }));
  await assertBoundedState(otherKey);

  // One-time migration compacts the previous append journal and recovered
  // takeover tombstones without resetting its fence high-water or stealing an
  // unexpired legacy lease.
  const legacyKey = "tenant-snapshot-sync:legacy";
  const legacyLockPath = join(lockDir, `${encodeURIComponent(legacyKey)}.lock.json`);
  const legacyLeaseId = "22222222-2222-4222-8222-222222222222";
  const legacyIds = [
    "20000000-0000-4000-8000-000000000001",
    "20000000-0000-4000-8000-000000000002",
    legacyLeaseId
  ];
  await writeFile(legacyLockPath, `${JSON.stringify({
    key: legacyKey,
    ownerId: "legacy-owner",
    leaseId: legacyLeaseId,
    fencingToken: 3,
    acquiredAt: new Date(at).toISOString(),
    expiresAt: new Date(at + 30_000).toISOString()
  }, null, 2)}\n`, { mode: 0o600 });
  await writeFile(`${legacyLockPath}.fence.log`, `${legacyIds.join("\n")}\n`, { mode: 0o600 });
  const legacyTombstone = `${legacyLockPath}.takeover-deadbeef.recovered-deadbeef`;
  await mkdir(legacyTombstone, { mode: 0o700 });
  await writeFile(join(legacyTombstone, "guard.json"), "{}\n", { mode: 0o600 });
  assert.equal(await lock.acquire(legacyKey, { ownerId: "migration-probe", ttlMs: 60_000, at: at + 1 }), null);
  assert.equal((await readdir(lockDir)).includes(`${encodeURIComponent(legacyKey)}.lock.json`), false);
  assert.equal((await readdir(lockDir)).some(name => name.startsWith(`${encodeURIComponent(legacyKey)}.lock.json.takeover-`)), false);
  await assertBoundedState(legacyKey);
  const migratedTakeover = await lock.acquire(legacyKey, {
    ownerId: "migrated-owner",
    ttlMs: 60_000,
    at: at + 30_001
  });
  assert.ok(migratedTakeover);
  assert.ok(migratedTakeover.fencingToken > 3, "migration must preserve the append journal's high-water");
  await assertBoundedState(legacyKey);

  // The actually released API-1.0 format had no leaseId, fencingToken or
  // fence journal. Parallel upgraders must deterministically converge on one
  // migrated lease without extending its lifetime; at the exact expiry
  // boundary exactly one successor may take over.
  const v1Key = "tenant-snapshot-sync:legacy-v1";
  const v1LockPath = join(lockDir, `${encodeURIComponent(v1Key)}.lock.json`);
  const v1ExpiresAt = at + 45_000;
  await writeFile(v1LockPath, `${JSON.stringify({
    key: v1Key,
    ownerId: "legacy-v1-owner",
    acquiredAt: new Date(at).toISOString(),
    expiresAt: new Date(v1ExpiresAt).toISOString()
  }, null, 2)}\n`, { mode: 0o600 });
  const activeUpgradeResults = await Promise.all(Array.from({ length: 32 }, (_, index) => lock.acquire(v1Key, {
    ownerId: `active-upgrader-${index}`,
    ttlMs: 60_000,
    at: v1ExpiresAt - 1
  })));
  assert.equal(activeUpgradeResults.filter(Boolean).length, 0, "an active 1.0 lease must remain held until its original deadline");
  assert.equal((await readdir(lockDir)).includes(`${encodeURIComponent(v1Key)}.lock.json`), false);
  await assertBoundedState(v1Key);
  const migratedV1LeaseName = (await entries(v1Key, "leases"))[0];
  assert.match(migratedV1LeaseName, /^0000000000000001-[0-9a-f-]{36}\.lease\.json$/u);

  const boundarySettled = await Promise.allSettled(Array.from({ length: 32 }, (_, index) => lock.acquire(v1Key, {
    ownerId: `boundary-upgrader-${index}`,
    ttlMs: 60_000,
    at: v1ExpiresAt
  })));
  assert.deepEqual(boundarySettled.filter(item => item.status === "rejected"), []);
  const boundaryWinners = boundarySettled.filter(item => item.status === "fulfilled" && item.value).map(item => item.value);
  assert.equal(boundaryWinners.length, 1, "the original expiresAt is exclusive: at equality exactly one upgrader may take over");
  assert.ok(boundaryWinners[0].fencingToken > 1);
  await assertBoundedState(v1Key);

  const v1MixedKey = "tenant-snapshot-sync:legacy-v1-mixed-boundary";
  const v1MixedPath = join(lockDir, `${encodeURIComponent(v1MixedKey)}.lock.json`);
  const mixedExpiry = at + 50_000;
  await writeFile(v1MixedPath, `${JSON.stringify({
    key: v1MixedKey,
    ownerId: "legacy-v1-mixed-owner",
    acquiredAt: new Date(at).toISOString(),
    expiresAt: new Date(mixedExpiry).toISOString()
  })}\n`, { mode: 0o600 });
  const mixedUpgrade = await Promise.allSettled(Array.from({ length: 32 }, (_, index) => lock.acquire(v1MixedKey, {
    ownerId: `mixed-upgrader-${index}`,
    ttlMs: 60_000,
    at: index % 2 === 0 ? mixedExpiry - 1 : mixedExpiry
  })));
  assert.deepEqual(mixedUpgrade.filter(item => item.status === "rejected"), [], "parallel migration and exact-boundary takeover must converge without migration conflicts");
  assert.equal(
    mixedUpgrade.filter(item => item.status === "fulfilled" && item.value).length,
    1,
    "only one exact-boundary upgrader may own the migrated successor"
  );
  await assertBoundedState(v1MixedKey);

  // The permanent marker makes the stop-the-world upgrade boundary visible.
  // Any legacy writer that reappears after it is established fails closed.
  const mixedVersionKey = "tenant-snapshot-sync:mixed-version-reappearance";
  const mixedVersionAt = Date.now();
  const mixedVersionLease = await lock.acquire(mixedVersionKey, {
    ownerId: "new-layout-owner",
    ttlMs: 60_000,
    at: mixedVersionAt
  });
  assert.ok(mixedVersionLease);
  const reappearedLegacyPath = join(lockDir, `${encodeURIComponent(mixedVersionKey)}.lock.json`);
  await writeFile(reappearedLegacyPath, `${JSON.stringify({
    key: mixedVersionKey,
    ownerId: "legacy-writer",
    acquiredAt: new Date(mixedVersionAt).toISOString(),
    expiresAt: new Date(mixedVersionAt + 60_000).toISOString()
  })}\n`, { mode: 0o600 });
  await assert.rejects(
    mixedVersionLease.assertCurrent(mixedVersionAt + 1),
    error => error.code === "legacy-lock-writer-detected"
  );
  await assert.rejects(
    lock.acquire(mixedVersionKey, { ownerId: "must-fail-closed", ttlMs: 60_000, at: mixedVersionAt + 1 }),
    error => error.code === "legacy-lock-writer-detected"
  );
  await rm(reappearedLegacyPath, { force: true });
  assert.equal(await mixedVersionLease.assertCurrent(mixedVersionAt + 2), true);
  await assertBoundedState(mixedVersionKey);

  assert.equal(fileLeaseLockDurabilityProfile("linux").directoryEntrySync, "required-fail-closed");
  assert.equal(fileLeaseLockDurabilityProfile("win32").directoryEntrySync, "unavailable-best-effort");
  assert.equal(fileLeaseLockDurabilityProfile("win32").mixedVersionPolicy, "stop-the-world-marker-fail-closed");

  const orderedDir = await mkdtemp(join(tmpdir(), "defender-rbac-lock-durability-order-"));
  try {
    const durabilityEvents = [];
    const orderedLock = createFileLeaseLock({
      lockDir: orderedDir,
      durabilityObserver: event => { durabilityEvents.push(event); }
    });
    const orderedKey = "tenant-snapshot-sync:durability-order";
    const orderedAt = Date.now();
    const orderedLease = await orderedLock.acquire(orderedKey, {
      ownerId: "ordered-owner-a",
      ttlMs: 60_000,
      at: orderedAt
    });
    assert.ok(orderedLease);
    const eventIndex = event => durabilityEvents.indexOf(event);
    assert.ok(eventIndex("after:lock-fence-marker-file-fsync") >= 0);
    assert.ok(
      eventIndex("after:lock-fence-marker-file-fsync")
      < eventIndex("after:lock-fence-marker-directory-fsync"),
      "a fence inode must be durable before its linked namespace entry"
    );
    assert.ok(
      eventIndex("after:lock-staged-lease-file-fsync")
      < eventIndex("after:lock-successor-slot-directory-fsync"),
      "the staged lease must be durable before the successor claim"
    );
    assert.ok(
      eventIndex("after:lock-successor-slot-directory-fsync")
      < eventIndex("after:lock-lease-commit-directory-fsync"),
      "the recoverable successor claim must be durable before the authoritative commit"
    );

    await orderedLease.release();
    durabilityEvents.length = 0;
    const orderedSuccessor = await orderedLock.acquire(orderedKey, {
      ownerId: "ordered-owner-b",
      ttlMs: 60_000,
      at: orderedAt + 1
    });
    assert.ok(orderedSuccessor);
    assert.ok(
      eventIndex("after:lock-lease-commit-directory-fsync")
      < eventIndex("before:lock-lease-prune-directory-fsync"),
      "the predecessor must only be pruned after the new authoritative commit is durable"
    );
  } finally {
    await rm(orderedDir, { recursive: true, force: true });
  }

  const failureDir = await mkdtemp(join(tmpdir(), "defender-rbac-lock-durability-failure-"));
  try {
    let failNextCommitDirectorySync = false;
    const failureEvents = [];
    const injectableLock = createFileLeaseLock({
      lockDir: failureDir,
      durabilityObserver: event => {
        failureEvents.push(event);
        if (failNextCommitDirectorySync && event === "before:lock-lease-commit-directory-fsync") {
          failNextCommitDirectorySync = false;
          throw new Error("injected lease commit directory fsync failure");
        }
      }
    });
    const failureKey = "tenant-snapshot-sync:durability-failure";
    const failureState = join(failureDir, `${encodeURIComponent(failureKey)}.lease-state`);
    const failureAt = Date.now();
    const predecessor = await injectableLock.acquire(failureKey, {
      ownerId: "durable-predecessor",
      ttlMs: 60_000,
      at: failureAt
    });
    assert.ok(predecessor);
    await predecessor.release();
    const predecessorFiles = await readdir(join(failureState, "leases"));
    failNextCommitDirectorySync = true;
    await assert.rejects(
      injectableLock.acquire(failureKey, {
        ownerId: "ambiguous-successor",
        ttlMs: 60_000,
        at: failureAt + 1
      }),
      error => error.code === "lease-durability-failed"
    );
    const filesAfterFailure = await readdir(join(failureState, "leases"));
    assert.ok(
      predecessorFiles.every(name => filesAfterFailure.includes(name)),
      "a failed authoritative commit fsync must not prune its predecessor"
    );
    assert.ok(failureEvents.includes("before:lock-lease-commit-directory-fsync"));
    const recoveringLock = createFileLeaseLock({ lockDir: failureDir });
    assert.equal(
      await recoveringLock.acquire(failureKey, {
        ownerId: "recovery-probe",
        ttlMs: 60_000,
        at: failureAt + 2
      }),
      null,
      "the durable successor slot must let a later process finish the ambiguous commit safely"
    );
    assert.equal((await readdir(join(failureState, "leases"))).length, 1);
  } finally {
    await rm(failureDir, { recursive: true, force: true });
  }

  const windowsBoundaryDir = await mkdtemp(join(tmpdir(), "defender-rbac-lock-windows-boundary-"));
  try {
    const windowsBoundaryEvents = [];
    const windowsBoundaryLock = createFileLeaseLock({
      lockDir: windowsBoundaryDir,
      durabilityPlatform: "win32",
      durabilityObserver: event => { windowsBoundaryEvents.push(event); }
    });
    assert.ok(await windowsBoundaryLock.acquire("tenant-snapshot-sync:windows-boundary", {
      ownerId: "windows-owner",
      ttlMs: 60_000,
      at: Date.now()
    }));
    assert.ok(windowsBoundaryEvents.includes("after:lock-staged-lease-file-fsync"));
    assert.ok(windowsBoundaryEvents.includes("unavailable:lock-lease-commit-directory-fsync"));
  } finally {
    await rm(windowsBoundaryDir, { recursive: true, force: true });
  }

  // Invalid 1.0 input stays in place and blocks migration instead of being
  // silently replaced with an apparently fresh lease.
  const corruptV1Key = "tenant-snapshot-sync:legacy-v1-corrupt";
  const corruptV1Path = join(lockDir, `${encodeURIComponent(corruptV1Key)}.lock.json`);
  await writeFile(corruptV1Path, `${JSON.stringify({
    key: "tenant-snapshot-sync:wrong-key",
    ownerId: "legacy-v1-owner",
    acquiredAt: new Date(at).toISOString(),
    expiresAt: new Date(at + 45_000).toISOString()
  })}\n`, { mode: 0o600 });
  await assert.rejects(
    lock.acquire(corruptV1Key, { ownerId: "must-not-steal", ttlMs: 60_000, at }),
    error => error.code === "lease-corrupt"
  );
  assert.ok((await readdir(lockDir)).includes(`${encodeURIComponent(corruptV1Key)}.lock.json`));

  // Unsafe state directories and invalid public inputs fail closed.
  const unsafeKey = "tenant-snapshot-sync:unsafe";
  await mkdir(statePath(unsafeKey), { mode: 0o700 });
  await writeFile(join(statePath(unsafeKey), "fences"), "not-a-directory", { mode: 0o600 });
  await assert.rejects(
    lock.acquire(unsafeKey, { ownerId: "owner", ttlMs: 1000, at }),
    error => error.code === "lease-path-unsafe"
  );
  await assert.rejects(lock.acquire("", { ownerId: "x", ttlMs: 1000, at }), TypeError);
  await assert.rejects(lock.acquire(KEY, { ownerId: "", ttlMs: 1000, at }), TypeError);
  await assert.rejects(lock.acquire(KEY, { ownerId: "x", ttlMs: 0, at }), TypeError);
} finally {
  await rm(lockDir, { recursive: true, force: true });
}

console.log("file lease lock tests ok");

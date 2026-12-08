import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { canonicalizeJson } from "../src/infrastructure/integrity/canonical-json.mjs";
import {
  BROWSER_PROJECT_HEAD_KIND,
  BROWSER_PROJECT_REPOSITORY_VERSION,
  BrowserProjectRepository,
  BrowserProjectRepositoryError,
  browserProjectRepositoryKeys
} from "../src/infrastructure/persistence/browser-project-repository.mjs";
import {
  BROWSER_STORAGE_AUTHORITY_KIND,
  INDEXEDDB_PROJECT_DATABASE,
  INDEXEDDB_PROJECT_STORE,
  IndexedDbStringStorage,
  openBrowserProjectRepository
} from "../src/infrastructure/persistence/indexeddb-project-storage.mjs";

const testHash = value => `sha256:${createHash("sha256").update(value, "utf8").digest("hex")}`;

class AsyncMemoryStorage {
  constructor(entries = []) {
    this.values = new Map(entries);
  }

  async getItem(key) {
    await Promise.resolve();
    return this.values.has(String(key)) ? this.values.get(String(key)) : null;
  }

  async setItem(key, value) {
    await Promise.resolve();
    this.values.set(String(key), String(value));
  }

  async compareAndSetItems({ guardKey, expectedValue, entries }) {
    await Promise.resolve();
    const normalizedGuard = String(guardKey);
    const current = this.values.has(normalizedGuard) ? this.values.get(normalizedGuard) : null;
    if (current !== expectedValue) return false;
    for (const [key, value] of entries) this.values.set(String(key), String(value));
    return true;
  }

  async compareAndRemoveItems({ guardKey, expectedValue, keys }) {
    await Promise.resolve();
    const normalizedGuard = String(guardKey);
    const current = this.values.has(normalizedGuard) ? this.values.get(normalizedGuard) : null;
    if (current !== expectedValue) return false;
    for (const key of keys) this.values.delete(String(key));
    return true;
  }

  async removeItem(key) {
    await Promise.resolve();
    this.values.delete(String(key));
  }
}

class FaultAsyncMemoryStorage extends AsyncMemoryStorage {
  constructor(entries = []) {
    super(entries);
    this.setFailures = new Map();
    this.getTransforms = new Map();
    this.compareFailure = null;
  }

  async getItem(key) {
    const normalizedKey = String(key);
    const value = await super.getItem(normalizedKey);
    const transform = this.getTransforms.get(normalizedKey);
    if (!transform) return value;
    this.getTransforms.delete(normalizedKey);
    return transform(value);
  }

  async setItem(key, value) {
    const normalizedKey = String(key);
    const failure = this.setFailures.get(normalizedKey);
    if (failure) {
      this.setFailures.delete(normalizedKey);
      throw failure;
    }
    await super.setItem(normalizedKey, value);
  }

  async compareAndSetItems({ guardKey, expectedValue, entries }) {
    if (this.compareFailure) {
      const failure = this.compareFailure;
      this.compareFailure = null;
      throw failure;
    }
    return super.compareAndSetItems({ guardKey, expectedValue, entries });
  }

  failNextSet(key, error) {
    this.setFailures.set(String(key), error);
  }

  transformNextGet(key, transform) {
    this.getTransforms.set(String(key), transform);
  }

  failNextCompare(error) {
    this.compareFailure = error;
  }
}

// Two app instances editing the same IndexedDB revision cannot both publish a
// stale successor. The storage CAS serializes slot and head publication so the
// losing writer leaves a valid, loadable winner instead of overwriting it.
{
  const namespace = "test:atomic-concurrent-save";
  const storage = new AsyncMemoryStorage();
  const first = new BrowserProjectRepository({ storage, namespace, hash: testHash });
  await first.save(project("Revision one"), { expectedRevision: 0, expectedChecksum: null });
  const second = new BrowserProjectRepository({ storage, namespace, hash: testHash });
  const [firstBasis, secondBasis] = await Promise.all([first.load(), second.load()]);
  assert.equal(firstBasis.revision, 1);
  assert.equal(secondBasis.revision, 1);

  const outcomes = await Promise.allSettled([
    first.save(project("Writer A"), { expectedRevision: firstBasis.revision, expectedChecksum: firstBasis.checksum }),
    second.save(project("Writer B"), { expectedRevision: secondBasis.revision, expectedChecksum: secondBasis.checksum })
  ]);
  assert.equal(outcomes.filter(item => item.status === "fulfilled").length, 1);
  const rejected = outcomes.find(item => item.status === "rejected");
  assert.equal(rejected.reason.code, "revision-conflict");

  const verifier = new BrowserProjectRepository({ storage, namespace, hash: testHash });
  const loaded = await verifier.load();
  assert.equal(loaded.status, "ok");
  assert.equal(loaded.revision, 2);
  assert.ok(["Writer A", "Writer B"].includes(loaded.project.meta.tenantName));
}

class SyncMemoryStorage {
  constructor(entries = []) {
    this.values = new Map(entries);
  }

  getItem(key) {
    return this.values.has(String(key)) ? this.values.get(String(key)) : null;
  }

  setItem(key, value) {
    this.values.set(String(key), String(value));
  }

  removeItem(key) {
    this.values.delete(String(key));
  }
}

class RemoveFaultSyncStorage extends SyncMemoryStorage {
  constructor(entries = []) {
    super(entries);
    this.removeFailureKey = null;
  }

  removeItem(key) {
    const normalizedKey = String(key);
    if (this.removeFailureKey === normalizedKey) {
      this.removeFailureKey = null;
      throw new Error("simulated LocalStorage removal failure");
    }
    super.removeItem(normalizedKey);
  }

  failNextRemove(key) {
    this.removeFailureKey = String(key);
  }
}

function project(label, principalCount = 0) {
  return {
    schemaVersion: "1.1.0",
    meta: { tenantName: label },
    principals: Array.from({ length: principalCount }, (_, index) => ({
      id: `principal-${index}`,
      type: "group",
      displayName: `Principal ${index}`,
      raw: { evidence: "x".repeat(300) }
    })),
    roles: [],
    deviceGroups: [],
    importedEntraRoles: []
  };
}

function quotaError() {
  const error = new Error("Storage quota exhausted");
  error.name = "QuotaExceededError";
  return error;
}

function schedulingFaultDatabase(operation) {
  const fault = quotaError();
  let aborted = false;
  const database = {
    close() {},
    transaction() {
      const transaction = {
        error: null,
        abort() {
          aborted = true;
          transaction.error = new Error("transaction aborted after scheduling failure");
          queueMicrotask(() => transaction.onabort?.());
        },
        objectStore() {
          return {
            get() {
              const request = { result: "guard-value" };
              queueMicrotask(() => request.onsuccess?.());
              return request;
            },
            put() {
              if (operation === "put") throw fault;
            },
            delete() {
              if (operation === "delete") throw fault;
            }
          };
        }
      };
      return transaction;
    }
  };
  return { database, fault, wasAborted: () => aborted };
}

async function raw(storage, namespace) {
  const keys = browserProjectRepositoryKeys(namespace);
  return {
    head: await storage.getItem(keys.head),
    slots: {
      A: await storage.getItem(keys.slots.A),
      B: await storage.getItem(keys.slots.B)
    }
  };
}

// Synchronous request-scheduling faults are rare but must not leave a partially
// scheduled IndexedDB transaction running or a rejected transaction promise
// undrained. Both CAS primitives abort and preserve the precise quota cause.
{
  const putFault = schedulingFaultDatabase("put");
  const putStorage = new IndexedDbStringStorage(putFault.database, "records");
  await assert.rejects(
    putStorage.compareAndSetItems({
      guardKey: "head",
      expectedValue: "guard-value",
      entries: [["slot", "prepared"]]
    }),
    error => error === putFault.fault && error.name === "QuotaExceededError"
  );
  assert.equal(putFault.wasAborted(), true);

  const deleteFault = schedulingFaultDatabase("delete");
  const deleteStorage = new IndexedDbStringStorage(deleteFault.database, "records");
  await assert.rejects(
    deleteStorage.compareAndRemoveItems({
      guardKey: "head",
      expectedValue: "guard-value",
      keys: ["head", "slot"]
    }),
    error => error === deleteFault.fault && error.name === "QuotaExceededError"
  );
  assert.equal(deleteFault.wasAborted(), true);
}

// The existing repository now honors a genuinely asynchronous string-storage
// contract while retaining A/B alternation, checksum verification and recovery.
{
  const namespace = "test:async-contract";
  const storage = new AsyncMemoryStorage();
  const repository = new BrowserProjectRepository({ storage, namespace, hash: testHash });
  assert.equal((await repository.save(project("One"))).slot, "A");
  assert.equal((await repository.save(project("Two"))).slot, "B");
  assert.equal((await repository.load()).project.meta.tenantName, "Two");

  const keys = browserProjectRepositoryKeys(namespace);
  const head = JSON.parse(await storage.getItem(keys.head));
  await storage.setItem(keys.head, canonicalizeJson({ ...head, revision: head.revision + 10 }));
  const recovery = await repository.load();
  assert.equal(recovery.status, "recovery-required");
  assert.equal(recovery.project.meta.tenantName, "Two");
}

// A new origin prefers IndexedDB and records that authority in a small,
// canonical LocalStorage marker. The project itself is not mirrored there.
{
  const namespace = "test:new-indexeddb";
  const local = new SyncMemoryStorage();
  const indexed = new AsyncMemoryStorage();
  const repository = await openBrowserProjectRepository({
    namespace,
    localStorage: local,
    indexedDbStorage: indexed,
    hash: testHash
  });
  assert.equal(repository.storageBackend, "indexeddb");
  const markerRaw = local.getItem(`${namespace}:storage-authority`);
  assert.equal(markerRaw, canonicalizeJson(JSON.parse(markerRaw)));
  assert.deepEqual(JSON.parse(markerRaw), {
    backend: "indexeddb",
    database: INDEXEDDB_PROJECT_DATABASE,
    kind: BROWSER_STORAGE_AUTHORITY_KIND,
    namespace,
    store: INDEXEDDB_PROJECT_STORE,
    version: 1
  });
  const saved = await repository.save(project("Large", 20_000));
  assert.equal(saved.revision, 1);
  assert.ok((await indexed.getItem(browserProjectRepositoryKeys(namespace).slots.A)).length > 5_000_000);
  assert.equal(local.getItem(browserProjectRepositoryKeys(namespace).head), null);
}

// Environments without IndexedDB retain the verified LocalStorage repository;
// fallback occurs only before an IndexedDB authority marker exists.
{
  const namespace = "test:unavailable-fallback";
  const local = new SyncMemoryStorage();
  const repository = await openBrowserProjectRepository({
    namespace,
    localStorage: local,
    indexedDB: null,
    hash: testHash
  });
  assert.equal(repository.storageBackend, "localstorage");
  await repository.save(project("Fallback"));
  assert.equal((await repository.load()).project.meta.tenantName, "Fallback");
}

// A transient or ambiguous IndexedDB open failure is not evidence that no
// authoritative IndexedDB repository exists. It therefore fails closed instead
// of silently choosing LocalStorage.
{
  const namespace = "test:ambiguous-open-failure";
  const local = new SyncMemoryStorage();
  const previous = new BrowserProjectRepository({ storage: local, namespace, hash: testHash });
  await previous.save(project("Potentially stale fallback"));
  const headBefore = local.getItem(browserProjectRepositoryKeys(namespace).head);
  await assert.rejects(
    openBrowserProjectRepository({
      namespace,
      localStorage: local,
      indexedDB: {
        open() {
          const error = new Error("temporary IndexedDB failure");
          error.name = "UnknownError";
          throw error;
        }
      },
      hash: testHash
    }),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "indexeddb-probe-failed"
  );
  assert.equal(local.getItem(browserProjectRepositoryKeys(namespace).head), headBefore);
}

// A valid LocalStorage A/B repository is migrated as raw canonical bytes,
// verified at the destination, and retained untouched as a recovery copy.
{
  const namespace = "test:verified-migration";
  const local = new SyncMemoryStorage();
  const indexed = new AsyncMemoryStorage();
  const previous = new BrowserProjectRepository({ storage: local, namespace, hash: testHash });
  await previous.save(project("Revision one"));
  await previous.save(project("Revision two"));
  const before = await raw(local, namespace);

  const migrated = await openBrowserProjectRepository({
    namespace,
    localStorage: local,
    indexedDbStorage: indexed,
    hash: testHash
  });
  assert.equal(migrated.storageBackend, "indexeddb");
  assert.equal(migrated.storageSelection.authority, "verified-migration");
  assert.deepEqual(await raw(indexed, namespace), before);
  assert.deepEqual(await raw(local, namespace), before);
  assert.equal((await migrated.load()).revision, 2);

  await migrated.save(project("Revision three"));
  assert.equal((await migrated.load()).revision, 3);
  assert.equal(JSON.parse(local.getItem(browserProjectRepositoryKeys(namespace).head)).revision, 2);

  const reopened = await openBrowserProjectRepository({
    namespace,
    localStorage: local,
    indexedDbStorage: indexed,
    hash: testHash
  });
  assert.equal((await reopened.load()).project.meta.tenantName, "Revision three");
  const resetBasis = await reopened.load();
  const reset = await reopened.reset({
    expectedRevision: resetBasis.revision,
    expectedChecksum: resetBasis.checksum
  });
  assert.equal(reset.status, "reset");
  assert.deepEqual(await raw(indexed, namespace), { head: null, slots: { A: null, B: null } });
  assert.deepEqual(await raw(local, namespace), { head: null, slots: { A: null, B: null } });
  assert.ok(local.getItem(`${namespace}:storage-authority`), "authority marker remains to prevent a stale fallback window");
}

// Migration staging is non-authoritative: a quota failure cannot publish head
// or alter either source/destination A/B generation.
{
  const namespace = "test:migration-staging-quota";
  const local = new SyncMemoryStorage();
  const indexed = new FaultAsyncMemoryStorage();
  const previous = new BrowserProjectRepository({ storage: local, namespace, hash: testHash });
  await previous.save(project("Source survives staging quota"));
  const sourceBefore = await raw(local, namespace);
  const keys = browserProjectRepositoryKeys(namespace);
  indexed.failNextSet(keys.staging, quotaError());

  await assert.rejects(
    openBrowserProjectRepository({
      namespace,
      localStorage: local,
      indexedDbStorage: indexed,
      hash: testHash
    }),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "storage-migration-write-failed"
      && error.details?.phase === "migration-staging-write"
      && error.cause?.name === "QuotaExceededError"
  );
  assert.deepEqual(await raw(local, namespace), sourceBefore);
  assert.deepEqual(await raw(indexed, namespace), { head: null, slots: { A: null, B: null } });
  assert.equal(local.getItem(`${namespace}:storage-authority`), null);

  const retried = await openBrowserProjectRepository({
    namespace,
    localStorage: local,
    indexedDbStorage: indexed,
    hash: testHash
  });
  assert.equal((await retried.load()).project.meta.tenantName, "Source survives staging quota");
}

// Quota during the atomic migration publication can retain only the
// non-authoritative staging value. Source LocalStorage and destination A/B/head
// remain unchanged, and a deterministic retry completes the same migration.
{
  const namespace = "test:migration-atomic-quota";
  const local = new SyncMemoryStorage();
  const indexed = new FaultAsyncMemoryStorage();
  const previous = new BrowserProjectRepository({ storage: local, namespace, hash: testHash });
  await previous.save(project("Source survives CAS quota"));
  const sourceBefore = await raw(local, namespace);
  const keys = browserProjectRepositoryKeys(namespace);
  indexed.failNextCompare(quotaError());

  await assert.rejects(
    openBrowserProjectRepository({
      namespace,
      localStorage: local,
      indexedDbStorage: indexed,
      hash: testHash
    }),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "storage-migration-write-failed"
      && error.details?.phase === "migration-atomic-publish"
      && error.cause?.name === "QuotaExceededError"
  );
  assert.deepEqual(await raw(local, namespace), sourceBefore);
  assert.deepEqual(await raw(indexed, namespace), { head: null, slots: { A: null, B: null } });
  assert.notEqual(await indexed.getItem(keys.staging), null);
  assert.equal(local.getItem(`${namespace}:storage-authority`), null);

  const retried = await openBrowserProjectRepository({
    namespace,
    localStorage: local,
    indexedDbStorage: indexed,
    hash: testHash
  });
  assert.equal((await retried.load()).project.meta.tenantName, "Source survives CAS quota");
}

// A migration staging write that does not read back exactly never publishes a
// destination head. The original LocalStorage A/B generation remains complete.
{
  const namespace = "test:migration-staging-readback";
  const local = new SyncMemoryStorage();
  const indexed = new FaultAsyncMemoryStorage();
  const previous = new BrowserProjectRepository({ storage: local, namespace, hash: testHash });
  await previous.save(project("Source survives corrupt readback"));
  const sourceBefore = await raw(local, namespace);
  const keys = browserProjectRepositoryKeys(namespace);
  indexed.transformNextGet(keys.staging, value => `${value}corrupt`);

  await assert.rejects(
    openBrowserProjectRepository({
      namespace,
      localStorage: local,
      indexedDbStorage: indexed,
      hash: testHash
    }),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "storage-migration-readback-mismatch"
      && error.details?.phase === "migration-staging-readback"
  );
  assert.deepEqual(await raw(local, namespace), sourceBefore);
  assert.deepEqual(await raw(indexed, namespace), { head: null, slots: { A: null, B: null } });
}

// Cleanup of the retained LocalStorage migration copy happens only after the
// authoritative reset. If that cross-backend cleanup is incomplete, the error
// carries the exact pre-cleanup bytes so the old revision is still exportable.
{
  const namespace = "test:reset-retained-copy-fault";
  const local = new RemoveFaultSyncStorage();
  const indexed = new AsyncMemoryStorage();
  const previous = new BrowserProjectRepository({ storage: local, namespace, hash: testHash });
  await previous.save(project("Retained recovery generation"));
  const localBefore = await raw(local, namespace);
  const migrated = await openBrowserProjectRepository({
    namespace,
    localStorage: local,
    indexedDbStorage: indexed,
    hash: testHash
  });
  const basis = await migrated.load();
  const keys = browserProjectRepositoryKeys(namespace);
  local.failNextRemove(keys.head);
  await assert.rejects(
    migrated.reset({
      expectedRevision: basis.revision,
      expectedChecksum: basis.checksum
    }),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "storage-reset-incomplete"
      && error.details?.authoritativeReset?.status === "reset"
      && JSON.stringify(error.details?.retainedLocalStorageRecovery) === JSON.stringify(localBefore)
  );
  assert.deepEqual(await raw(indexed, namespace), { head: null, slots: { A: null, B: null } });
}

// Corrupt LocalStorage bytes are never copied or replaced automatically. The
// original repository and its recovery latch remain the active backend.
{
  const namespace = "test:deferred-corrupt-migration";
  const local = new SyncMemoryStorage();
  const indexed = new AsyncMemoryStorage();
  const keys = browserProjectRepositoryKeys(namespace);
  local.setItem(keys.head, "{broken");
  local.setItem(keys.slots.A, "also-broken");
  const repository = await openBrowserProjectRepository({
    namespace,
    localStorage: local,
    indexedDbStorage: indexed,
    hash: testHash
  });
  assert.equal(repository.storageBackend, "localstorage");
  assert.equal(repository.storageSelection.migrationDeferred, true);
  assert.equal((await repository.load()).status, "recovery-required");
  assert.deepEqual(await raw(indexed, namespace), { head: null, slots: { A: null, B: null } });
  assert.equal(local.getItem(keys.head), "{broken");
}

// Once IndexedDB is authoritative, its temporary absence fails closed instead
// of loading the deliberately retained, now-stale LocalStorage migration copy.
{
  const namespace = "test:authoritative-unavailable";
  const local = new SyncMemoryStorage();
  const marker = canonicalizeJson({
    backend: "indexeddb",
    database: INDEXEDDB_PROJECT_DATABASE,
    kind: BROWSER_STORAGE_AUTHORITY_KIND,
    namespace,
    store: INDEXEDDB_PROJECT_STORE,
    version: 1
  });
  local.setItem(`${namespace}:storage-authority`, marker);
  const keys = browserProjectRepositoryKeys(namespace);
  local.setItem(keys.head, canonicalizeJson({
    checksum: `sha256:${"0".repeat(64)}`,
    kind: BROWSER_PROJECT_HEAD_KIND,
    revision: 1,
    slot: "A",
    version: BROWSER_PROJECT_REPOSITORY_VERSION
  }));
  await assert.rejects(
    openBrowserProjectRepository({ namespace, localStorage: local, indexedDB: null, hash: testHash }),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "authoritative-storage-unavailable"
  );
}

// Two different unmarked repositories are ambiguous. Neither is selected or
// overwritten; a recovery workflow must decide which one is authoritative.
{
  const namespace = "test:authority-conflict";
  const keys = browserProjectRepositoryKeys(namespace);
  const local = new SyncMemoryStorage([[keys.head, "local-head"]]);
  const indexed = new AsyncMemoryStorage([[keys.head, "indexed-head"]]);
  await assert.rejects(
    openBrowserProjectRepository({
      namespace,
      localStorage: local,
      indexedDbStorage: indexed,
      hash: testHash
    }),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "storage-authority-conflict"
  );
  assert.equal(local.getItem(keys.head), "local-head");
  assert.equal(await indexed.getItem(keys.head), "indexed-head");
}

// ---------------------------------------------------------------------------
// Read faults (STAB-01): a failing IndexedDB request rejects its request and
// then aborts the transaction. Neither rejection may escape unhandled, because
// the browser startup guard treats any unhandled rejection as a fatal boot.
// ---------------------------------------------------------------------------

const unhandledRejections = [];
const recordUnhandled = reason => unhandledRejections.push(reason);
process.on("unhandledRejection", recordUnhandled);
const settleEventLoop = () => new Promise(resolve => setTimeout(resolve, 25));

function unknownReadError() {
  const error = new Error("simulated UnknownError: disk read failed");
  error.name = "UnknownError";
  return error;
}

/**
 * Minimal asynchronous IndexedDB double with the event order of real browsers:
 * a failing request fires request.onerror, then transaction.onerror and
 * transaction.onabort; successful transactions complete after their requests.
 */
class FakeIndexedDatabase {
  constructor(entries = []) {
    this.values = new Map(entries);
    this.failReads = 0;
    this.abortAfterRead = 0;
    this.throwOnSchedule = null;
    this.reads = 0;
  }

  close() {}

  transaction() {
    const database = this;
    let pending = 0;
    let finished = false;
    const transaction = {
      error: null,
      oncomplete: null,
      onerror: null,
      onabort: null,
      abort() {
        if (finished) throw Object.assign(new Error("transaction finished"), { name: "InvalidStateError" });
        finished = true;
        transaction.error = transaction.error ?? Object.assign(new Error("aborted"), { name: "AbortError" });
        setTimeout(() => transaction.onabort?.(), 0);
      },
      objectStore() {
        return {
          get(key) {
            if (database.throwOnSchedule === "get") throw Object.assign(new Error("scheduling failed"), { name: "TransactionInactiveError" });
            database.reads += 1;
            pending += 1;
            const request = { result: undefined, error: null, onsuccess: null, onerror: null };
            setTimeout(() => {
              pending -= 1;
              if (finished) {
                // Requests of an aborted transaction fail with AbortError.
                request.error = Object.assign(new Error("transaction aborted"), { name: "AbortError" });
                request.onerror?.();
                return;
              }
              if (database.failReads > 0) {
                database.failReads -= 1;
                finished = true;
                request.error = unknownReadError();
                request.onerror?.();
                transaction.error = request.error;
                transaction.onerror?.();
                transaction.onabort?.();
                return;
              }
              request.result = database.values.has(String(key)) ? database.values.get(String(key)) : undefined;
              request.onsuccess?.();
              if (pending === 0) settle();
            }, 0);
            return request;
          },
          put(value, key) {
            if (database.throwOnSchedule === "put") throw Object.assign(new Error("DataCloneError"), { name: "DataCloneError" });
            database.values.set(String(key), value);
            pending += 1;
            setTimeout(() => {
              pending -= 1;
              if (pending === 0) settle();
            }, 0);
          },
          delete(key) {
            database.values.delete(String(key));
            pending += 1;
            setTimeout(() => {
              pending -= 1;
              if (pending === 0) settle();
            }, 0);
          }
        };
      }
    };
    function settle() {
      if (finished) return;
      finished = true;
      if (database.abortAfterRead > 0) {
        database.abortAfterRead -= 1;
        transaction.error = Object.assign(new Error("commit aborted"), { name: "AbortError" });
        transaction.onerror?.();
        transaction.onabort?.();
        return;
      }
      transaction.oncomplete?.();
    }
    return transaction;
  }
}

{
  const database = new FakeIndexedDatabase([["k", "v"]]);
  const storage = new IndexedDbStringStorage(database, "records");
  assert.equal(await storage.getItem("k"), "v");
  assert.deepEqual(await storage.getItems(["k", "missing"]), ["v", null]);

  database.failReads = 1;
  await assert.rejects(storage.getItem("k"), error => error.name === "UnknownError");
  database.failReads = 1;
  await assert.rejects(storage.getItems(["k", "missing"]), error => error.name === "UnknownError");
  // Sibling requests of the aborted transaction reject as well; only the
  // first failure is reported and the others are drained.
  database.failReads = 1;
  await assert.rejects(storage.getItems(["k", "missing", "other"]), error => error.name === "UnknownError");
  assert.equal(database.failReads, 0);

  // A request can succeed while the transaction still aborts afterwards.
  database.abortAfterRead = 1;
  await assert.rejects(storage.getItem("k"), error => error.name === "AbortError");
  database.abortAfterRead = 1;
  await assert.rejects(storage.getItems(["k"]), error => error.name === "AbortError");

  // Synchronous scheduling faults abort the transaction and drain its promise.
  database.throwOnSchedule = "get";
  await assert.rejects(storage.getItem("k"), error => error.name === "TransactionInactiveError");
  await assert.rejects(storage.getItems(["k"]), error => error.name === "TransactionInactiveError");
  database.throwOnSchedule = "put";
  await assert.rejects(storage.setItem("k", "w"), error => error.name === "DataCloneError");
  database.throwOnSchedule = null;
  assert.equal(await storage.getItem("k"), "v");

  await settleEventLoop();
  assert.deepEqual(unhandledRejections.map(reason => String(reason?.message ?? reason)), [], "IndexedDB read faults must not produce unhandled rejections");
}

// A transient read fault during load is retried once; the committed revision
// loads normally instead of being misreported as a missing head pointer.
{
  const namespace = "test:transient-read-fault";
  const database = new FakeIndexedDatabase();
  const storage = new IndexedDbStringStorage(database, "records");
  const writer = new BrowserProjectRepository({ storage, namespace, hash: testHash });
  await writer.save(project("Persisted before the read fault"), { expectedRevision: 0, expectedChecksum: null });

  const reader = new BrowserProjectRepository({ storage, namespace, hash: testHash });
  database.failReads = 1;
  const loaded = await reader.load();
  assert.equal(loaded.status, "ok");
  assert.equal(loaded.project.meta.tenantName, "Persisted before the read fault");
  await settleEventLoop();
  assert.equal(unhandledRejections.length, 0);
}

// A persistent read fault surfaces as one typed, retryable error. It neither
// latches recovery nor touches stored bytes, so a later load succeeds.
{
  const namespace = "test:persistent-read-fault";
  const database = new FakeIndexedDatabase();
  const storage = new IndexedDbStringStorage(database, "records");
  const repository = new BrowserProjectRepository({ storage, namespace, hash: testHash });
  await repository.save(project("Survives unreadable storage"), { expectedRevision: 0, expectedChecksum: null });
  const bytesBefore = JSON.stringify([...database.values.entries()]);

  const reader = new BrowserProjectRepository({ storage, namespace, hash: testHash });
  database.failReads = Number.POSITIVE_INFINITY;
  await assert.rejects(
    reader.load(),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "storage-read-failed"
      && error.details?.retryable === true
      && error.details.diagnostics.every(item => item.code === "storage.read-failed" && item.error?.name === "UnknownError")
  );
  assert.equal(reader.exportRecovery().status, "not-required", "a read fault must not latch the recovery workflow");
  database.failReads = 0;
  const writeBasis = await repository.load();
  database.failReads = Number.POSITIVE_INFINITY;
  await assert.rejects(
    reader.save(project("Must not be written"), { expectedRevision: writeBasis.revision, expectedChecksum: writeBasis.checksum }),
    error => error.code === "storage-read-failed"
  );
  database.failReads = 0;
  assert.equal(JSON.stringify([...database.values.entries()]), bytesBefore, "a read fault must never lead to a write");
  const recovered = await reader.load();
  assert.equal(recovered.status, "ok");
  assert.equal(recovered.project.meta.tenantName, "Survives unreadable storage");
  await settleEventLoop();
  assert.equal(unhandledRejections.length, 0);
}

// Storage selection treats an unreadable backend as unknown, never as empty.
{
  const namespace = "test:selection-read-fault";
  const indexed = new AsyncMemoryStorage();
  indexed.getItems = async () => { throw unknownReadError(); };
  await assert.rejects(
    openBrowserProjectRepository({ namespace, localStorage: new SyncMemoryStorage(), indexedDbStorage: indexed, hash: testHash }),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "storage-read-failed"
      && error.details?.backend === "indexeddb"
      && error.details?.phase === "storage-selection"
      && error.cause?.name === "UnknownError"
  );
}

// ---------------------------------------------------------------------------
// Full LocalStorage (STAB-05): the small authority marker lives in
// LocalStorage. A quota fault there must not disable a healthy IndexedDB.
// ---------------------------------------------------------------------------

class QuotaLocalStorage extends SyncMemoryStorage {
  constructor(entries = [], maxBytes = Number.POSITIVE_INFINITY) {
    super(entries);
    this.maxBytes = maxBytes;
    this.alwaysFull = false;
  }

  usedBytes() {
    let total = 0;
    for (const [key, value] of this.values) total += (key.length + value.length) * 2;
    return total;
  }

  setItem(key, value) {
    const normalizedKey = String(key);
    const previous = this.values.get(normalizedKey);
    const next = this.usedBytes() - (previous === undefined ? 0 : (normalizedKey.length + previous.length) * 2)
      + (normalizedKey.length + String(value).length) * 2;
    if (this.alwaysFull || next > this.maxBytes) throw quotaError();
    super.setItem(normalizedKey, value);
  }
}

// A new origin with a full LocalStorage still persists verified data in
// IndexedDB; the missing marker is reported instead of blocking persistence.
{
  const namespace = "test:quota-new-origin";
  const local = new QuotaLocalStorage();
  local.alwaysFull = true;
  const indexed = new AsyncMemoryStorage();
  const repository = await openBrowserProjectRepository({ namespace, localStorage: local, indexedDbStorage: indexed, hash: testHash });
  assert.equal(repository.storageBackend, "indexeddb");
  assert.equal(repository.storageSelection.authority, "new");
  assert.equal(repository.storageSelection.authorityMarker, "write-failed");
  assert.deepEqual({ ...repository.storageSelection.authorityMarkerError }, {
    code: "storage-authority-write-failed",
    causeName: "QuotaExceededError",
    quotaExceeded: true
  });
  const saved = await repository.save(project("Quota-safe project"), { expectedRevision: 0, expectedChecksum: null });
  assert.equal(saved.revision, 1);
  assert.equal(local.getItem(browserProjectRepositoryKeys(namespace).head), null, "LocalStorage must not receive project bytes");

  // The next start is not locked out permanently: it reopens the same data.
  const reopened = await openBrowserProjectRepository({ namespace, localStorage: local, indexedDbStorage: indexed, hash: testHash });
  assert.equal(reopened.storageSelection.authority, "existing-data");
  assert.equal(reopened.storageSelection.authorityMarker, "write-failed");
  assert.equal((await reopened.load()).project.meta.tenantName, "Quota-safe project");

  // Once space is available again, the marker is written on the next start.
  local.alwaysFull = false;
  const healed = await openBrowserProjectRepository({ namespace, localStorage: local, indexedDbStorage: indexed, hash: testHash });
  assert.equal(healed.storageSelection.authorityMarker, "written");
  assert.ok(local.getItem(`${namespace}:storage-authority`));
}

// A verified migration into IndexedDB frees LocalStorage by removing only its
// own byte-identical copy, then writes the marker into the reclaimed space.
{
  const namespace = "test:quota-migration";
  const seed = new SyncMemoryStorage();
  await new BrowserProjectRepository({ storage: seed, namespace, hash: testHash }).save(project("Migrated under quota", 3));
  const local = new QuotaLocalStorage([...seed.values.entries()]);
  local.maxBytes = local.usedBytes() + 16;
  const localBefore = await raw(local, namespace);
  const indexed = new AsyncMemoryStorage();
  const migrated = await openBrowserProjectRepository({ namespace, localStorage: local, indexedDbStorage: indexed, hash: testHash });
  assert.equal(migrated.storageSelection.authority, "verified-migration");
  assert.equal(migrated.storageSelection.authorityMarker, "written");
  assert.equal(migrated.storageSelection.localStorageCopyRemoved, true);
  assert.deepEqual(await raw(indexed, namespace), localBefore, "IndexedDB keeps the exact verified bytes");
  assert.deepEqual(await raw(local, namespace), { head: null, slots: { A: null, B: null } });
  assert.ok(local.getItem(`${namespace}:storage-authority`));
  assert.equal((await migrated.load()).project.meta.tenantName, "Migrated under quota");
}

// When the quota stays exhausted even after the verified copy was removed,
// persistence continues on IndexedDB and reports the missing marker.
{
  const namespace = "test:quota-persistent";
  const seed = new SyncMemoryStorage();
  await new BrowserProjectRepository({ storage: seed, namespace, hash: testHash }).save(project("Still persisted"));
  const local = new QuotaLocalStorage([...seed.values.entries()]);
  local.alwaysFull = true;
  const indexed = new AsyncMemoryStorage();
  const repository = await openBrowserProjectRepository({ namespace, localStorage: local, indexedDbStorage: indexed, hash: testHash });
  assert.equal(repository.storageSelection.authorityMarker, "write-failed");
  assert.equal(repository.storageSelection.localStorageCopyRemoved, true);
  assert.deepEqual(await raw(local, namespace), { head: null, slots: { A: null, B: null } });
  const basis = await repository.load();
  assert.equal(basis.project.meta.tenantName, "Still persisted");
  const saved = await repository.save(project("Next revision"), { expectedRevision: basis.revision, expectedChecksum: basis.checksum });
  assert.equal(saved.revision, basis.revision + 1);
}

// A LocalStorage copy that cannot be removed keeps the fail-closed behavior:
// without a marker, a retained copy could later be mistaken for current data.
{
  const namespace = "test:quota-copy-not-removable";
  const seed = new SyncMemoryStorage();
  await new BrowserProjectRepository({ storage: seed, namespace, hash: testHash }).save(project("Retained copy"));
  const local = new QuotaLocalStorage([...seed.values.entries()]);
  local.alwaysFull = true;
  local.removeItem = () => { throw new Error("simulated removal failure"); };
  await assert.rejects(
    openBrowserProjectRepository({ namespace, localStorage: local, indexedDbStorage: new AsyncMemoryStorage(), hash: testHash }),
    error => error instanceof BrowserProjectRepositoryError && error.code === "storage-authority-write-failed"
  );
  assert.notEqual(local.getItem(browserProjectRepositoryKeys(namespace).head), null);
}

await settleEventLoop();
assert.equal(unhandledRejections.length, 0, "no persistence path may leave an unhandled rejection");
process.off("unhandledRejection", recordUnhandled);

console.log("indexeddb project storage tests ok");

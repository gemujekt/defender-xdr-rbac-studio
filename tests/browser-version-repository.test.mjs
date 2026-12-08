import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { canonicalizeJson } from "../src/infrastructure/integrity/canonical-json.mjs";
import {
  BrowserProjectRepository,
  browserProjectRepositoryKeys
} from "../src/infrastructure/persistence/browser-project-repository.mjs";
import {
  BROWSER_VERSION_STORE_KIND,
  BROWSER_VERSION_STORE_SCHEMA_VERSION,
  BrowserVersionRepository,
  BrowserVersionRepositoryError,
  DEFAULT_BROWSER_VERSION_LIMIT,
  DEFAULT_BROWSER_VERSION_MAX_BYTES,
  DEFAULT_BROWSER_VERSION_MAX_NODES,
  DEFAULT_BROWSER_VERSION_NAMESPACE,
  openBrowserVersionRepository,
  validateBrowserVersionStoreDocument
} from "../src/infrastructure/persistence/browser-version-repository.mjs";

const testHash = value => `sha256:${createHash("sha256").update(value, "utf8").digest("hex")}`;

class AtomicMemoryStorage {
  constructor(entries = []) {
    this.values = new Map(entries);
    this.compareFailure = null;
    this.getTransforms = new Map();
    this.beforeCompare = null;
    this.afterCompareRemove = null;
    this.compareRemoveFailure = null;
  }

  async getItem(key) {
    await Promise.resolve();
    const normalizedKey = String(key);
    const value = this.values.has(normalizedKey) ? this.values.get(normalizedKey) : null;
    const queue = this.getTransforms.get(normalizedKey) ?? [];
    const transform = queue.shift();
    if (queue.length === 0) this.getTransforms.delete(normalizedKey);
    else this.getTransforms.set(normalizedKey, queue);
    if (!transform) return value;
    return transform(value);
  }

  async getItems(keys) {
    await Promise.resolve();
    return keys.map(key => this.values.has(String(key)) ? this.values.get(String(key)) : null);
  }

  async setItem(key, value) {
    await Promise.resolve();
    this.values.set(String(key), String(value));
  }

  async compareAndSetItems({ guardKey, expectedValue, entries }) {
    await Promise.resolve();
    const beforeCompare = this.beforeCompare;
    this.beforeCompare = null;
    if (beforeCompare) await beforeCompare();
    if (this.compareFailure?.beforeWrite) {
      const { error } = this.compareFailure;
      this.compareFailure = null;
      throw error;
    }
    const normalizedGuard = String(guardKey);
    const current = this.values.has(normalizedGuard) ? this.values.get(normalizedGuard) : null;
    if (current !== expectedValue) return false;
    for (const [key, value] of entries) this.values.set(String(key), String(value));
    if (this.compareFailure?.afterWrite) {
      const { error } = this.compareFailure;
      this.compareFailure = null;
      throw error;
    }
    return true;
  }

  async removeItem(key) {
    await Promise.resolve();
    this.values.delete(String(key));
  }

  async compareAndRemoveItems({ guardKey, expectedValue, keys }) {
    await Promise.resolve();
    if (this.compareRemoveFailure?.beforeWrite) {
      const { error } = this.compareRemoveFailure;
      this.compareRemoveFailure = null;
      throw error;
    }
    const normalizedGuard = String(guardKey);
    const current = this.values.has(normalizedGuard) ? this.values.get(normalizedGuard) : null;
    if (current !== expectedValue) return false;
    for (const key of keys) this.values.delete(String(key));
    const afterCompareRemove = this.afterCompareRemove;
    this.afterCompareRemove = null;
    if (afterCompareRemove) await afterCompareRemove();
    if (this.compareRemoveFailure?.afterWrite) {
      const { error } = this.compareRemoveFailure;
      this.compareRemoveFailure = null;
      throw error;
    }
    return true;
  }

  failNextCompare(error, { afterWrite = false } = {}) {
    this.compareFailure = {
      error,
      beforeWrite: !afterWrite,
      afterWrite
    };
  }

  transformNextGet(key, transform) {
    const normalizedKey = String(key);
    const queue = this.getTransforms.get(normalizedKey) ?? [];
    queue.push(transform);
    this.getTransforms.set(normalizedKey, queue);
  }

  runBeforeNextCompare(callback) {
    this.beforeCompare = callback;
  }

  runAfterNextCompareRemove(callback) {
    this.afterCompareRemove = callback;
  }

  failNextCompareRemove(error, { afterWrite = false } = {}) {
    this.compareRemoveFailure = {
      error,
      beforeWrite: !afterWrite,
      afterWrite
    };
  }
}

class NonAtomicFaultStorage {
  constructor() {
    this.values = new Map();
    this.transforms = new Map();
  }

  async getItem(key) {
    await Promise.resolve();
    return this.values.has(String(key)) ? this.values.get(String(key)) : null;
  }

  async setItem(key, value) {
    await Promise.resolve();
    const normalizedKey = String(key);
    const transform = this.transforms.get(normalizedKey);
    if (transform) this.transforms.delete(normalizedKey);
    this.values.set(normalizedKey, transform ? String(transform(String(value))) : String(value));
  }

  async removeItem(key) {
    await Promise.resolve();
    this.values.delete(String(key));
  }

  transformNextSet(key, transform) {
    this.transforms.set(String(key), transform);
  }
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

function project(label = "Version project") {
  return {
    schemaVersion: "1.1.0",
    meta: { tenantName: label },
    principals: [],
    roles: [],
    deviceGroups: [],
    importedEntraRoles: []
  };
}

function validateSnapshotData(value) {
  const valid = value
    && typeof value === "object"
    && !Array.isArray(value)
    && typeof value.schemaVersion === "string"
    && value.meta
    && typeof value.meta.tenantName === "string"
    && Array.isArray(value.principals)
    && Array.isArray(value.roles)
    && Array.isArray(value.deviceGroups)
    && Array.isArray(value.importedEntraRoles);
  return valid
    ? { valid: true, diagnostics: [] }
    : {
        valid: false,
        diagnostics: [{ severity: "error", code: "project.invalid", path: "", message: "Project contract failed." }]
      };
}

function snapshot(id, name = id, data = project(name)) {
  return {
    id,
    name,
    at: "2026-07-19T20:00:00.000Z",
    data
  };
}

function document(snapshots = []) {
  return {
    kind: BROWSER_VERSION_STORE_KIND,
    schemaVersion: BROWSER_VERSION_STORE_SCHEMA_VERSION,
    snapshots
  };
}

function createRepository(storage, namespace = "test:versions") {
  const repository = new BrowserProjectRepository({ storage, namespace, hash: testHash });
  return new BrowserVersionRepository({ repository, validateSnapshotData });
}

function quotaError() {
  const error = new Error("Storage quota exhausted");
  error.name = "QuotaExceededError";
  return error;
}

async function rawRepository(storage, namespace) {
  const keys = browserProjectRepositoryKeys(namespace);
  return {
    head: await storage.getItem(keys.head),
    slotA: await storage.getItem(keys.slots.A),
    slotB: await storage.getItem(keys.slots.B)
  };
}

// The internal store and every saved-version envelope are closed and project
// data must pass the injected canonical project validator.
{
  const valid = validateBrowserVersionStoreDocument(document([snapshot("baseline", "Baseline")]), {
    validateSnapshotData
  });
  assert.equal(valid.valid, true);
  assert.ok(valid.bytes > 0);
  assert.notEqual(valid.document, null);

  const unknownStoreField = validateBrowserVersionStoreDocument({
    ...document(),
    providerExtension: true
  }, { validateSnapshotData });
  assert.equal(unknownStoreField.valid, false);
  assert.ok(unknownStoreField.diagnostics.some(item => item.code === "document-fields-invalid"));

  const duplicates = validateBrowserVersionStoreDocument(document([
    snapshot("same", "First"),
    snapshot("same", "Second")
  ]), { validateSnapshotData });
  assert.equal(duplicates.valid, false);
  assert.ok(duplicates.diagnostics.some(item => item.code === "snapshot-id-duplicate"));

  const invalidProject = validateBrowserVersionStoreDocument(document([
    snapshot("invalid", "Invalid", {})
  ]), { validateSnapshotData });
  assert.equal(invalidProject.valid, false);
  assert.ok(invalidProject.diagnostics.some(item => item.code === "snapshot-data.project.invalid"));

  const warningOnlyInvalid = validateBrowserVersionStoreDocument(document([
    snapshot("invalid-warning", "Invalid warning")
  ]), {
    validateSnapshotData: () => ({
      valid: false,
      diagnostics: [{ severity: "warning", code: "project.warning", path: "", message: "Still invalid." }]
    })
  });
  assert.equal(warningOnlyInvalid.valid, false);
  assert.ok(warningOnlyInvalid.diagnostics.some(item => item.code === "snapshot-data-invalid"));
}

// The public save contract never permits an unguarded update.
{
  const repository = createRepository(new AtomicMemoryStorage(), "test:expectation");
  await assert.rejects(
    repository.save(document()),
    error => error instanceof BrowserVersionRepositoryError && error.code === "save-expectation-required"
  );
  const basis = await repository.load();
  await assert.rejects(
    repository.applyMutation({ type: "add" }, {
      expectedRevision: basis.revision,
      expectedChecksum: basis.checksum
    }),
    error => error instanceof BrowserVersionRepositoryError && error.code === "mutation-invalid"
  );
}

// Stable-id mutations use the revision/checksum returned by load. A stale tab
// cannot erase an independently created version, and a fresh rename preserves
// every unrelated record.
{
  const namespace = "test:version-cas";
  const storage = new AtomicMemoryStorage();
  const first = createRepository(storage, namespace);
  await first.save(document([snapshot("baseline", "Audit Baseline")]), {
    expectedRevision: 0,
    expectedChecksum: null
  });
  const second = createRepository(storage, namespace);
  const [firstBasis, secondBasis] = await Promise.all([first.load(), second.load()]);

  const added = await first.applyMutation({
    type: "add",
    snapshot: snapshot("concurrent-b", "Concurrent B")
  }, {
    expectedRevision: firstBasis.revision,
    expectedChecksum: firstBasis.checksum
  });
  assert.equal(added.revision, 2);

  await assert.rejects(
    second.applyMutation({ type: "rename", id: "baseline", expectedName: "Audit Baseline", name: "Renamed A" }, {
      expectedRevision: secondBasis.revision,
      expectedChecksum: secondBasis.checksum
    }),
    error => error instanceof BrowserVersionRepositoryError
      && error.code === "revision-conflict"
      && error.details?.phase === "version-preflight"
  );

  const verifier = createRepository(storage, namespace);
  const current = await verifier.load();
  assert.deepEqual(current.snapshots.map(item => item.name), ["Concurrent B", "Audit Baseline"]);
  const renamed = await verifier.applyMutation({ type: "rename", id: "baseline", expectedName: "Audit Baseline", name: "Renamed A" }, {
    expectedRevision: current.revision,
    expectedChecksum: current.checksum
  });
  assert.deepEqual(renamed.snapshots.map(item => item.name), ["Concurrent B", "Renamed A"]);
  const rebaseBasis = await verifier.load();
  for (const operation of [
    { type: "rename", id: "baseline", expectedName: "Audit Baseline", name: "Stale rename" },
    { type: "remove", id: "baseline", expectedName: "Audit Baseline" },
    { type: "clear", expectedSnapshotIds: ["baseline"] }
  ]) {
    await assert.rejects(
      verifier.applyMutation(operation, {
        expectedRevision: rebaseBasis.revision,
        expectedChecksum: rebaseBasis.checksum
      }),
      error => error instanceof BrowserVersionRepositoryError && error.code === "snapshot-precondition-failed"
    );
  }
  await assert.rejects(
    verifier.applyMutation({ type: "rename", id: "baseline", name: "Missing precondition" }, {
      expectedRevision: rebaseBasis.revision,
      expectedChecksum: rebaseBasis.checksum
    }),
    error => error instanceof BrowserVersionRepositoryError && error.code === "mutation-precondition-required"
  );
  assert.deepEqual((await verifier.load()).snapshots.map(item => item.name), ["Concurrent B", "Renamed A"]);
}

// Normal reset is a basis-bound mutation. Its exact-head CAS lock closes the
// window between preflight inspection and deletion, while an explicit force
// path remains reserved for an already latched recovery.
{
  const namespace = "test:version-reset-cas";
  const storage = new AtomicMemoryStorage();
  const owner = createRepository(storage, namespace);
  await owner.save(document([snapshot("baseline")]), {
    expectedRevision: 0,
    expectedChecksum: null
  });
  const ownerBasis = await owner.load();
  const racer = createRepository(storage, namespace);
  const racerBasis = await racer.load();
  storage.runBeforeNextCompare(async () => {
    await racer.applyMutation({ type: "add", snapshot: snapshot("concurrent-reset-winner") }, {
      expectedRevision: racerBasis.revision,
      expectedChecksum: racerBasis.checksum
    });
  });

  await assert.rejects(
    owner.reset({
      expectedRevision: ownerBasis.revision,
      expectedChecksum: ownerBasis.checksum
    }),
    error => error instanceof BrowserVersionRepositoryError
      && error.code === "revision-conflict"
      && error.details?.phase === "reset-lock"
  );
  const afterConflict = await createRepository(storage, namespace).load();
  assert.deepEqual(afterConflict.snapshots.map(item => item.id), ["concurrent-reset-winner", "baseline"]);

  await assert.rejects(
    owner.reset(),
    error => error instanceof BrowserVersionRepositoryError && error.code === "reset-expectation-required"
  );
  storage.runAfterNextCompareRemove(async () => {
    const newcomer = createRepository(storage, namespace);
    await newcomer.save(document([snapshot("post-reset-racer")]), {
      expectedRevision: 0,
      expectedChecksum: null
    });
  });
  await assert.rejects(
    owner.reset({
      expectedRevision: afterConflict.revision,
      expectedChecksum: afterConflict.checksum
    }),
    error => error instanceof BrowserVersionRepositoryError && error.code === "reset-raced"
  );
  const afterResetRace = await owner.load();
  assert.deepEqual(afterResetRace.snapshots.map(item => item.id), ["post-reset-racer"]);
  const reset = await owner.reset({
    expectedRevision: afterResetRace.revision,
    expectedChecksum: afterResetRace.checksum
  });
  assert.equal(reset.status, "reset");
  assert.equal(reset.resetMode, "cas");
  assert.equal((await owner.load()).status, "empty");
}

// An atomic quota failure occurs before slot/head publication and leaves every
// previously committed byte untouched.
{
  const namespace = "test:version-quota";
  const storage = new AtomicMemoryStorage();
  const repository = createRepository(storage, namespace);
  const initial = await repository.save(document([snapshot("baseline")]), {
    expectedRevision: 0,
    expectedChecksum: null
  });
  const before = await rawRepository(storage, namespace);
  storage.failNextCompare(quotaError());
  await assert.rejects(
    repository.applyMutation({ type: "add", snapshot: snapshot("too-large") }, {
      expectedRevision: initial.revision,
      expectedChecksum: initial.checksum
    }),
    error => error instanceof BrowserVersionRepositoryError
      && error.code === "storage-write-failed"
      && error.cause?.cause?.name === "QuotaExceededError"
  );
  assert.deepEqual(await rawRepository(storage, namespace), before);
}

// IndexedDB commits slot and head in one CAS transaction. If only the
// subsequent defensive readback is transiently wrong, the wrapper proves the
// published document with a fresh strict load and reports a reconciled success
// instead of returning a false failure after the head already advanced.
{
  const namespace = "test:version-atomic-readback";
  const storage = new AtomicMemoryStorage();
  const repository = createRepository(storage, namespace);
  const initial = await repository.save(document([snapshot("baseline")]), {
    expectedRevision: 0,
    expectedChecksum: null
  });
  const keys = browserProjectRepositoryKeys(namespace);
  storage.transformNextGet(keys.slots.B, raw => `${raw.slice(0, -1)}x`);
  const reconciled = await repository.applyMutation({
    type: "add",
    snapshot: snapshot("readback-reconciled")
  }, {
    expectedRevision: initial.revision,
    expectedChecksum: initial.checksum
  });
  assert.equal(reconciled.status, "saved");
  assert.equal(reconciled.revision, 2);
  assert.equal(reconciled.commitOutcome, "reconciled-after-readback");
  assert.equal(reconciled.readbackErrorCode, "atomic-readback-mismatch");
  assert.deepEqual(reconciled.snapshots.map(item => item.id), ["readback-reconciled", "baseline"]);
  assert.equal(JSON.parse(await storage.getItem(keys.head)).revision, 2);
}

// A non-atomic compatibility adapter still verifies the inactive slot before
// publishing head. Corrupt readback is quarantined without moving head.
{
  const namespace = "test:version-readback";
  const storage = new NonAtomicFaultStorage();
  const repository = createRepository(storage, namespace);
  const initial = await repository.save(document([snapshot("baseline")]), {
    expectedRevision: 0,
    expectedChecksum: null
  });
  const keys = browserProjectRepositoryKeys(namespace);
  const headBefore = await storage.getItem(keys.head);
  storage.transformNextSet(keys.slots.B, raw => `${raw.slice(0, -1)}x`);
  await assert.rejects(
    repository.applyMutation({ type: "add", snapshot: snapshot("damaged") }, {
      expectedRevision: initial.revision,
      expectedChecksum: initial.checksum
    }),
    error => error instanceof BrowserVersionRepositoryError && error.code === "slot-readback-mismatch"
  );
  assert.equal(await storage.getItem(keys.head), headBefore);
}

// A transient failure in the final head readback happens after an otherwise
// complete atomic commit. A fresh strict load must prove that exact document
// before the wrapper reports success; it may never guess from the thrown I/O.
{
  const namespace = "test:version-head-readback-reconcile";
  const storage = new AtomicMemoryStorage();
  const repository = createRepository(storage, namespace);
  const initial = await repository.save(document([snapshot("baseline")]), {
    expectedRevision: 0,
    expectedChecksum: null
  });
  const keys = browserProjectRepositoryKeys(namespace);
  storage.transformNextGet(keys.head, raw => raw);
  storage.transformNextGet(keys.head, () => {
    throw new Error("transient final head readback failure");
  });
  const reconciled = await repository.applyMutation({
    type: "add",
    snapshot: snapshot("head-readback-reconciled")
  }, {
    expectedRevision: initial.revision,
    expectedChecksum: initial.checksum
  });
  assert.equal(reconciled.commitOutcome, "reconciled-after-readback");
  assert.equal(reconciled.readbackErrorCode, "head-readback-failed");
  assert.deepEqual(reconciled.snapshots.map(item => item.id), ["head-readback-reconciled", "baseline"]);
}

// An adapter may surface an exception after its CAS transaction has actually
// committed (for example, a lost completion acknowledgement). Only exact
// revision+document reconciliation converts that ambiguous outcome to success.
{
  const namespace = "test:version-cas-ack-reconcile";
  const storage = new AtomicMemoryStorage();
  const repository = createRepository(storage, namespace);
  const initial = await repository.save(document([snapshot("baseline")]), {
    expectedRevision: 0,
    expectedChecksum: null
  });
  storage.failNextCompare(new Error("commit acknowledgement lost"), { afterWrite: true });
  const reconciled = await repository.applyMutation({
    type: "add",
    snapshot: snapshot("cas-ack-reconciled")
  }, {
    expectedRevision: initial.revision,
    expectedChecksum: initial.checksum
  });
  assert.equal(reconciled.commitOutcome, "reconciled-after-readback");
  assert.equal(reconciled.readbackErrorCode, "storage-write-failed");
  assert.deepEqual(reconciled.snapshots.map(item => item.id), ["cas-ack-reconciled", "baseline"]);
}

// A crash-like failure before guarded reset deletion leaves the reset lock and
// both A/B records intact. Reopening is fail-closed recovery with the last
// committed version as an exportable candidate, never an empty version list.
{
  const namespace = "test:version-reset-delete-fault";
  const storage = new AtomicMemoryStorage();
  const repository = createRepository(storage, namespace);
  await repository.save(document([snapshot("must-survive")]), {
    expectedRevision: 0,
    expectedChecksum: null
  });
  const basis = await repository.load();
  storage.failNextCompareRemove(new Error("reset transaction aborted"));
  await assert.rejects(
    repository.reset({
      expectedRevision: basis.revision,
      expectedChecksum: basis.checksum
    }),
    error => error instanceof BrowserVersionRepositoryError
      && error.code === "storage-reset-failed"
      && error.details?.phase === "atomic-reset"
      && error.details?.recoveryRaw?.head !== null
  );
  const recovered = await createRepository(storage, namespace).load();
  assert.equal(recovered.status, "recovery-required");
  assert.deepEqual(recovered.snapshots.map(item => item.id), ["must-survive"]);
  assert.notEqual(recovered.raw, null);
}

// If guarded removal committed but only its acknowledgement was lost, exact
// empty readback reconciles reset to success and still returns the pre-reset
// raw recovery generation to the caller.
{
  const namespace = "test:version-reset-ack-reconcile";
  const storage = new AtomicMemoryStorage();
  const repository = createRepository(storage, namespace);
  await repository.save(document([snapshot("explicitly-cleared")]), {
    expectedRevision: 0,
    expectedChecksum: null
  });
  const basis = await repository.load();
  storage.failNextCompareRemove(new Error("reset acknowledgement lost"), { afterWrite: true });
  const reset = await repository.reset({
    expectedRevision: basis.revision,
    expectedChecksum: basis.checksum
  });
  assert.equal(reset.status, "reset");
  assert.notEqual(reset.recovery.raw.head, null);
  assert.equal((await repository.load()).status, "empty");
}

// Legacy arrays are duplicate-key parsed, fully validated, committed only into
// an empty repository, and verified without asking the caller to delete the
// original bytes.
{
  const namespace = "test:version-legacy";
  const storage = new AtomicMemoryStorage();
  const repository = createRepository(storage, namespace);
  const legacyRaw = JSON.stringify([snapshot("legacy", "Legacy version")]);
  const migrated = await repository.migrateLegacyRaw(legacyRaw);
  assert.equal(migrated.status, "migrated");
  assert.equal(migrated.legacyRaw, legacyRaw);
  assert.deepEqual(migrated.snapshots.map(item => item.id), ["legacy"]);
  assert.equal((await repository.load()).status, "ok");

  await assert.rejects(
    repository.migrateLegacyRaw(legacyRaw),
    error => error instanceof BrowserVersionRepositoryError && error.code === "migration-target-not-empty"
  );

  const empty = createRepository(new AtomicMemoryStorage(), "test:version-legacy-invalid");
  const duplicateKeyRaw = `[{"id":"first","id":"shadow","name":"Duplicate","at":"2026-07-19T20:00:00.000Z","data":${JSON.stringify(project())}}]`;
  await assert.rejects(
    empty.migrateLegacyRaw(duplicateKeyRaw),
    error => error instanceof BrowserVersionRepositoryError
      && error.code === "legacy-invalid"
      && error.details?.code === "json.duplicate-key"
  );
  assert.equal((await empty.load()).status, "empty");
}

// A checksum-valid but structurally invalid internal document is fail-closed
// behind the version recovery boundary.
{
  const namespace = "test:invalid-version-document";
  const storage = new AtomicMemoryStorage();
  const underlying = new BrowserProjectRepository({ storage, namespace, hash: testHash });
  const invalidSaved = await underlying.save({ kind: "unexpected", snapshots: [] }, {
    expectedRevision: 0,
    expectedChecksum: null
  });
  const repository = new BrowserVersionRepository({ repository: underlying, validateSnapshotData });
  await assert.rejects(
    repository.save(document(), {
      expectedRevision: invalidSaved.revision,
      expectedChecksum: invalidSaved.checksum
    }),
    error => error instanceof BrowserVersionRepositoryError && error.code === "recovery-required"
  );
  const loaded = await repository.load();
  assert.equal(loaded.status, "recovery-required");
  assert.ok(loaded.diagnostics.some(item => item.code === "document-fields-invalid"));
  assert.notEqual(repository.exportRecovery().raw, null);
  await assert.rejects(
    repository.save(document(), { expectedRevision: 1, expectedChecksum: loaded.checksum }),
    error => error instanceof BrowserVersionRepositoryError && error.code === "recovery-required"
  );
  const reset = await repository.reset({ force: true });
  assert.equal(reset.status, "reset");
  assert.equal(reset.resetMode, "force-cas");
  assert.equal((await repository.load()).status, "empty");
}

// The browser factory owns an isolated namespace and rejects silent fallback
// to a storage adapter without atomic compare-and-set.
{
  const indexed = new AtomicMemoryStorage();
  const local = new SyncMemoryStorage();
  const repository = await openBrowserVersionRepository({
    indexedDbStorage: indexed,
    localStorage: local,
    validateSnapshotData,
    hash: testHash
  });
  assert.equal(repository.namespace, DEFAULT_BROWSER_VERSION_NAMESPACE);
  assert.equal(repository.storageBackend, "indexeddb");
  assert.match(local.getItem(`${DEFAULT_BROWSER_VERSION_NAMESPACE}:storage-authority`), /"backend":"indexeddb"/u);

  await assert.rejects(
    openBrowserVersionRepository({
      namespace: "test:non-atomic-version-store",
      indexedDB: null,
      localStorage: new SyncMemoryStorage(),
      validateSnapshotData,
      hash: testHash
    }),
    error => error instanceof BrowserVersionRepositoryError && error.code === "atomic-storage-required"
  );
}

// Corrupt LocalStorage A/B bytes deliberately defer migration in the shared
// storage selector. The version factory preserves that backend as a read-only
// recovery surface, but never permits non-atomic normal writes. After an
// explicit force reset, reopening selects atomic IndexedDB normally.
{
  const namespace = "test:deferred-local-recovery";
  const indexed = new AtomicMemoryStorage();
  const local = new SyncMemoryStorage();
  const keys = browserProjectRepositoryKeys(namespace);
  local.setItem(keys.head, "{corrupt-head");
  const recoveryRepository = await openBrowserVersionRepository({
    namespace,
    indexedDbStorage: indexed,
    localStorage: local,
    validateSnapshotData,
    hash: testHash
  });
  assert.equal(recoveryRepository.storageBackend, "localstorage");
  assert.equal(recoveryRepository.isRecoveryOnly, true);
  const recovery = await recoveryRepository.load();
  assert.equal(recovery.status, "recovery-required");
  assert.equal(recoveryRepository.exportRecovery().raw.head, "{corrupt-head");
  await assert.rejects(
    recoveryRepository.save(document(), { expectedRevision: 0, expectedChecksum: null }),
    error => error instanceof BrowserVersionRepositoryError
      && error.code === "atomic-storage-required"
      && error.details?.recoveryOnly === true
  );
  const reset = await recoveryRepository.reset({ force: true });
  assert.equal(reset.resetMode, "force");

  const reopened = await openBrowserVersionRepository({
    namespace,
    indexedDbStorage: indexed,
    localStorage: local,
    validateSnapshotData,
    hash: testHash
  });
  assert.equal(reopened.storageBackend, "indexeddb");
  assert.equal(reopened.isRecoveryOnly, false);
  assert.equal((await reopened.load()).status, "empty");
}

// ---------------------------------------------------------------------------
// Storage budget (STAB-03): large projects must remain versionable. Older
// versions are evicted by size, a single oversized version fails with its own
// code, and every load reports count, byte and JSON value capacity.
// ---------------------------------------------------------------------------

const utf8Bytes = value => new TextEncoder().encode(value).byteLength;
function countValues(value) {
  if (Array.isArray(value)) return 1 + value.reduce((sum, item) => sum + countValues(item), 0);
  if (value && typeof value === "object") return 1 + Object.values(value).reduce((sum, item) => sum + countValues(item), 0);
  return 1;
}
function paddedProject(label, principalCount, padding = 0) {
  return {
    ...project(label),
    principals: Array.from({ length: principalCount }, (_, index) => ({
      id: `${label}-principal-${index}`,
      type: "group",
      displayName: `${label} ${index}${"x".repeat(padding)}`
    }))
  };
}
function budgetRepository(storage, namespace, limits) {
  const repository = new BrowserProjectRepository({ storage, namespace, hash: testHash });
  return new BrowserVersionRepository({ repository, validateSnapshotData, ...limits });
}
async function addVersion(repository, value) {
  const basis = await repository.load();
  return repository.applyMutation({ type: "add", snapshot: value }, {
    expectedRevision: basis.revision,
    expectedChecksum: basis.checksum
  });
}
function assertCapacityMatches(loaded, limits) {
  const serialized = canonicalizeJson(loaded.document);
  assert.equal(loaded.capacity.snapshots.used, loaded.snapshots.length);
  assert.equal(loaded.capacity.snapshots.max, limits.maxSnapshots);
  assert.equal(loaded.capacity.snapshots.remaining, limits.maxSnapshots - loaded.snapshots.length);
  assert.equal(loaded.capacity.bytes.used, utf8Bytes(serialized), "byte usage must equal the canonical document size");
  assert.equal(loaded.capacity.bytes.max, limits.maxBytes);
  assert.equal(loaded.capacity.bytes.remaining, Math.max(0, limits.maxBytes - utf8Bytes(serialized)));
  assert.equal(loaded.capacity.nodes.used, countValues(loaded.document), "value usage must equal the canonicalizer count");
  assert.equal(loaded.capacity.nodes.max, limits.maxNodes);
  const expectedUtilization = Math.min(1, Math.max(loaded.capacity.bytes.used / limits.maxBytes, loaded.capacity.nodes.used / limits.maxNodes));
  assert.equal(loaded.capacity.utilization, expectedUtilization);
  assert.equal(loaded.capacity.percentUsed, Math.round(expectedUtilization * 100));
}

// The defaults belong to IndexedDB, not to the former LocalStorage quota.
{
  assert.equal(DEFAULT_BROWSER_VERSION_LIMIT, 10);
  assert.ok(DEFAULT_BROWSER_VERSION_MAX_BYTES >= 32 * 1024 * 1024, "the version budget must hold several large projects");
  assert.ok(DEFAULT_BROWSER_VERSION_MAX_NODES < 1_000_000, "the value budget must stay below the canonicalizer default");
  const repository = createRepository(new AtomicMemoryStorage(), "test:capacity-defaults");
  assert.deepEqual({ ...repository.limits }, {
    maxSnapshots: DEFAULT_BROWSER_VERSION_LIMIT,
    maxBytes: DEFAULT_BROWSER_VERSION_MAX_BYTES,
    maxNodes: DEFAULT_BROWSER_VERSION_MAX_NODES
  });
  const empty = await repository.load();
  assert.equal(empty.status, "empty");
  assertCapacityMatches(empty, repository.limits);
  assert.equal(empty.capacity.snapshots.remaining, 10);
}

const EMPTY_STORE_BYTES = utf8Bytes(canonicalizeJson(document()));
const snapshotBytes = value => utf8Bytes(canonicalizeJson(value));
const storeBytes = values => EMPTY_STORE_BYTES + values.reduce((sum, value) => sum + snapshotBytes(value), 0) + Math.max(0, values.length - 1);

// Size-based eviction keeps the new version and removes the oldest versions
// until the canonical document fits; the mutation names the reason.
{
  const versions = [1, 2, 3, 4].map(index => snapshot(`v${index}`, `Version ${index}`, paddedProject(`p${index}`, 40, 150)));
  const limits = { maxSnapshots: 10, maxBytes: storeBytes(versions.slice(0, 2)) + Math.floor(snapshotBytes(versions[0]) / 2), maxNodes: 100_000 };
  const repository = budgetRepository(new AtomicMemoryStorage(), "test:byte-eviction", limits);
  for (const value of versions.slice(0, 2)) {
    const saved = await addVersion(repository, value);
    assert.deepEqual(saved.mutation.removedSnapshotIds, []);
    assert.deepEqual(saved.mutation.eviction, { snapshotLimit: [], storageBudget: [] });
  }
  const third = await addVersion(repository, versions[2]);
  assert.deepEqual(third.snapshots.map(item => item.id), ["v3", "v2"]);
  assert.deepEqual(third.mutation.removedSnapshotIds, ["v1"]);
  assert.deepEqual(third.mutation.eviction, { snapshotLimit: [], storageBudget: ["v1"] });
  const fourth = await addVersion(repository, versions[3]);
  assert.deepEqual(fourth.mutation.eviction, { snapshotLimit: [], storageBudget: ["v2"] });
  const loaded = await repository.load();
  assert.equal(loaded.status, "ok");
  assert.deepEqual(loaded.snapshots.map(item => item.id), ["v4", "v3"]);
  assert.equal(loaded.capacity.bytes.used, storeBytes(versions.slice(2)), "the byte arithmetic must match the canonical store");
  assert.ok(loaded.capacity.bytes.used <= limits.maxBytes);
  assert.equal(loaded.capacity.limitingFactor, "bytes");
  assertCapacityMatches(loaded, repository.limits);
  assert.deepEqual(fourth.capacity, loaded.capacity, "mutation results report the persisted capacity");
}

// Count and budget eviction combine in document order: budget-evicted newer
// versions first, then the versions beyond the snapshot limit.
{
  const small = ["a", "b", "c"].map(id => snapshot(id, id, paddedProject(id, 2, 10)));
  const big = snapshot("big", "Big", paddedProject("big", 20, 250));
  const limits = { maxSnapshots: 3, maxBytes: storeBytes([big]) + Math.floor(snapshotBytes(small[0]) / 2), maxNodes: 100_000 };
  const repository = budgetRepository(new AtomicMemoryStorage(), "test:combined-eviction", limits);
  for (const value of small) await addVersion(repository, value);
  const saved = await addVersion(repository, big);
  assert.deepEqual(saved.snapshots.map(item => item.id), ["big"]);
  assert.deepEqual(saved.mutation.eviction, { snapshotLimit: ["a"], storageBudget: ["c", "b"] });
  assert.deepEqual(saved.mutation.removedSnapshotIds, ["c", "b", "a"]);
}

// The JSON value budget evicts as well, so the underlying RFC 8785
// canonicalizer never reaches its own node limit.
{
  const versions = ["n1", "n2", "n3"].map(id => snapshot(id, id, paddedProject(id, 70)));
  const perVersion = countValues(versions[0]);
  const limits = { maxSnapshots: 10, maxBytes: 10_000_000, maxNodes: 4 + perVersion * 2 + Math.floor(perVersion / 2) };
  const repository = budgetRepository(new AtomicMemoryStorage(), "test:node-eviction", limits);
  for (const value of versions) await addVersion(repository, value);
  const loaded = await repository.load();
  assert.deepEqual(loaded.snapshots.map(item => item.id), ["n3", "n2"]);
  assert.equal(loaded.capacity.limitingFactor, "nodes");
  assert.equal(loaded.capacity.nodes.used, 4 + perVersion * 2);
  assertCapacityMatches(loaded, repository.limits);
}

// A version that alone exceeds the budget gets its own code with the numbers
// the UI needs; the stored version list stays unchanged.
{
  const limits = { maxSnapshots: 10, maxBytes: 5_000, maxNodes: 100_000 };
  const repository = budgetRepository(new AtomicMemoryStorage(), "test:too-large", limits);
  await addVersion(repository, snapshot("small", "Small"));
  const before = await repository.load();
  await assert.rejects(
    addVersion(repository, snapshot("huge", "Huge", paddedProject("huge", 60, 100))),
    error => error instanceof BrowserVersionRepositoryError
      && error.code === "snapshot-too-large"
      && error.details.id === "huge"
      && error.details.maxBytes === 5_000
      && error.details.bytes > 5_000
      && error.details.maxNodes === 100_000
      && Number.isSafeInteger(error.details.snapshotBytes)
  );
  const after = await repository.load();
  assert.equal(after.revision, before.revision);
  assert.deepEqual(after.snapshots.map(item => item.id), ["small"]);

  const plan = await repository.planAdd(snapshot("huge", "Huge", paddedProject("huge", 60, 100)));
  assert.equal(plan.fits, false);
  assert.equal(plan.reason, "snapshot-too-large");
  assert.ok(plan.required.bytes > limits.maxBytes);
  assert.equal(plan.capacityAfter, null);
}

// A version beyond the canonicalizer's own 1,000,000-value limit is still
// "too large" with its real size: planAdd must not report it as fitting, and
// the save must not claim a store size of 0 bytes and 0 values.
{
  const repository = createRepository(new AtomicMemoryStorage(), "test:beyond-canonical-limit");
  const oversized = snapshot("oversized", "Oversized", {
    ...project("Oversized"),
    principals: Array.from({ length: 1_000_500 }, (_, index) => index)
  });
  const plan = await repository.planAdd(oversized);
  assert.equal(plan.fits, false);
  assert.equal(plan.reason, "snapshot-too-large");
  assert.ok(plan.snapshot.nodes > 1_000_500 && plan.required.nodes > DEFAULT_BROWSER_VERSION_MAX_NODES);
  assert.ok(plan.required.bytes > 1_000_500);
  await assert.rejects(
    repository.applyMutation({ type: "add", snapshot: oversized }, { expectedRevision: 0, expectedChecksum: null }),
    error => error instanceof BrowserVersionRepositoryError
      && error.code === "snapshot-too-large"
      && error.details.nodes === plan.required.nodes
      && error.details.bytes === plan.required.bytes
      && error.details.maxNodes === DEFAULT_BROWSER_VERSION_MAX_NODES
  );
  assert.equal((await repository.load()).status, "empty");
}

// planAdd predicts exactly what the real save evicts and writes nothing.
{
  const existing = ["p1", "p2", "p3", "p4"].map(id => snapshot(id, id, paddedProject(id, 10, 80)));
  const candidate = snapshot("p5", "p5", paddedProject("p5", 40, 150));
  const limits = { maxSnapshots: 4, maxBytes: storeBytes([candidate, existing[3]]) + 1, maxNodes: 100_000 };
  const repository = budgetRepository(new AtomicMemoryStorage(), "test:plan-add", limits);
  for (const value of existing) await addVersion(repository, value);
  const basis = await repository.load();
  assert.deepEqual(basis.snapshots.map(item => item.id), ["p4", "p3", "p2", "p1"]);
  const plan = await repository.planAdd(candidate);
  assert.equal(plan.fits, true);
  assert.equal(plan.reason, null);
  assert.equal(plan.revision, basis.revision);
  assert.equal((await repository.load()).revision, basis.revision, "planning must not write");
  assert.equal(plan.snapshot.bytes, snapshotBytes(candidate));
  assert.equal(plan.snapshot.nodes, countValues(candidate));
  const saved = await addVersion(repository, candidate);
  assert.deepEqual(saved.snapshots.map(item => item.id), ["p5", "p4"]);
  assert.deepEqual(plan.removedSnapshotIds, saved.mutation.removedSnapshotIds);
  assert.deepEqual(plan.eviction, saved.mutation.eviction);
  assert.deepEqual(plan.capacityAfter, saved.capacity);

  const duplicatePlan = await repository.planAdd(snapshot("p5", "again"));
  assert.equal(duplicatePlan.fits, false);
  assert.equal(duplicatePlan.reason, "snapshot-id-conflict");
}

// A rename that would push a full store over its budget fails with the
// budget code instead of a generic invalid-document error.
{
  const value = snapshot("r", "r", paddedProject("r", 2, 0));
  const limits = { maxSnapshots: 10, maxBytes: storeBytes([value]) + 10, maxNodes: 100_000 };
  const repository = budgetRepository(new AtomicMemoryStorage(), "test:rename-budget", limits);
  await addVersion(repository, value);
  const basis = await repository.load();
  await assert.rejects(
    repository.applyMutation({ type: "rename", id: "r", expectedName: "r", name: "n".repeat(20) }, {
      expectedRevision: basis.revision,
      expectedChecksum: basis.checksum
    }),
    error => error instanceof BrowserVersionRepositoryError
      && error.code === "version-budget-exceeded"
      && error.details.maxBytes === limits.maxBytes
      && error.details.bytes === limits.maxBytes + 9
  );
}

// Realistic scale through the real A/B repository and canonicalizer: several
// versions of a project with ~190,000 JSON values each fit, and the next one
// evicts the oldest before the canonicalizer limit could be reached.
{
  const namespace = "test:realistic-version-scale";
  const storage = new AtomicMemoryStorage();
  const repository = await openBrowserVersionRepository({
    namespace,
    indexedDbStorage: storage,
    localStorage: null,
    validateSnapshotData,
    hash: testHash
  });
  const heavy = label => ({
    ...project(label),
    principals: Array.from({ length: 47_500 }, (_, index) => ({ id: `${label}-${index}`, type: "user", displayName: `U${index}` }))
  });
  const ids = [];
  for (let index = 1; index <= 6; index += 1) {
    const id = `scale-${index}`;
    ids.push(id);
    const saved = await addVersion(repository, snapshot(id, `Scale ${index}`, heavy(id)));
    assert.equal(saved.status, "saved");
    assert.ok(saved.capacity.nodes.used <= DEFAULT_BROWSER_VERSION_MAX_NODES);
    if (index === 6) {
      assert.deepEqual(saved.mutation.eviction, { snapshotLimit: [], storageBudget: ["scale-1"] });
      assert.equal(saved.capacity.limitingFactor, "nodes");
    }
  }
  const loaded = await repository.load();
  assert.deepEqual(loaded.snapshots.map(item => item.id), ids.slice(1).reverse());
  assert.ok(loaded.capacity.nodes.used > 900_000, "the realistic case must exercise the upper value budget");
}

// Objects with array-index keys ("9", "10") are enumerated numerically by
// JavaScript but sorted by code units in RFC 8785. Re-measuring stored
// versions must still produce canonical bytes, so later saves keep working
// and a fresh repository instance loads the same store.
{
  const storage = new AtomicMemoryStorage();
  const namespace = "test:array-index-keys";
  const repository = createRepository(storage, namespace);
  const withIndexKeys = label => ({
    ...project(label),
    deviceGroupsById: { "9": "nine", "10": "ten", "$first": "dollar", "a": "letter" }
  });
  for (const id of ["k1", "k2", "k3"]) {
    const saved = await addVersion(repository, snapshot(id, id, withIndexKeys(id)));
    assert.equal(saved.status, "saved", `version ${id} must be saved`);
  }
  const reopened = await createRepository(storage, namespace).load();
  assert.equal(reopened.status, "ok");
  assert.deepEqual(reopened.snapshots.map(item => item.id), ["k3", "k2", "k1"]);
  assert.equal(reopened.capacity.bytes.used, utf8Bytes(canonicalizeJson(reopened.document)));
  assert.deepEqual(reopened.snapshots[2].data.deviceGroupsById, { "9": "nine", "10": "ten", "$first": "dollar", "a": "letter" });
}

console.log("browser version repository tests ok");

import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { canonicalizeJson } from "../src/infrastructure/integrity/canonical-json.mjs";
import {
  BROWSER_PROJECT_HEAD_KIND,
  BROWSER_PROJECT_RECORD_KIND,
  BROWSER_PROJECT_REPOSITORY_VERSION,
  BrowserProjectRecoveryRequiredError,
  BrowserProjectRepository,
  BrowserProjectRepositoryError,
  browserProjectRepositoryKeys,
  sha256Text
} from "../src/infrastructure/persistence/browser-project-repository.mjs";

const testHash = value => `sha256:${createHash("sha256").update(value, "utf8").digest("hex")}`;

class MemoryStorage {
  constructor() {
    this.values = new Map();
    this.setPlans = new Map();
  }

  get length() {
    return this.values.size;
  }

  key(index) {
    return [...this.values.keys()][index] ?? null;
  }

  getItem(key) {
    return this.values.has(String(key)) ? this.values.get(String(key)) : null;
  }

  setItem(key, value) {
    const normalizedKey = String(key);
    const normalizedValue = String(value);
    const queue = this.setPlans.get(normalizedKey) ?? [];
    const plan = queue.shift();
    if (queue.length === 0) this.setPlans.delete(normalizedKey);
    else this.setPlans.set(normalizedKey, queue);

    if (!plan) {
      this.values.set(normalizedKey, normalizedValue);
      return;
    }
    if (plan.beforeWrite) throw plan.error;
    const storedValue = plan.transform ? String(plan.transform(normalizedValue)) : normalizedValue;
    this.values.set(normalizedKey, storedValue);
    if (plan.afterWrite) throw plan.error;
  }

  removeItem(key) {
    this.values.delete(String(key));
  }

  failNextSet(key, error, { afterWrite = false } = {}) {
    this.queueSetPlan(key, {
      error,
      beforeWrite: !afterWrite,
      afterWrite
    });
  }

  transformNextSet(key, transform) {
    this.queueSetPlan(key, { transform });
  }

  queueSetPlan(key, plan) {
    const normalizedKey = String(key);
    const queue = this.setPlans.get(normalizedKey) ?? [];
    queue.push(plan);
    this.setPlans.set(normalizedKey, queue);
  }
}

class AtomicResetMemoryStorage extends MemoryStorage {
  constructor() {
    super();
    this.afterCompareRemove = null;
    this.comparePlans = [];
  }

  async compareAndSetItems({ guardKey, expectedValue, entries }) {
    const plan = this.comparePlans.shift() ?? null;
    if (plan?.beforeWrite) throw plan.error;
    const normalizedGuard = String(guardKey);
    const current = this.values.has(normalizedGuard) ? this.values.get(normalizedGuard) : null;
    if (current !== expectedValue) return false;
    for (const [key, value] of entries) this.values.set(String(key), String(value));
    if (plan?.afterWrite) throw plan.error;
    return true;
  }

  async compareAndRemoveItems({ guardKey, expectedValue, keys }) {
    const normalizedGuard = String(guardKey);
    const current = this.values.has(normalizedGuard) ? this.values.get(normalizedGuard) : null;
    if (current !== expectedValue) return false;
    for (const key of keys) this.values.delete(String(key));
    const afterCompareRemove = this.afterCompareRemove;
    this.afterCompareRemove = null;
    if (afterCompareRemove) await afterCompareRemove();
    return true;
  }

  runAfterNextCompareRemove(callback) {
    this.afterCompareRemove = callback;
  }

  failNextCompare(error, { afterWrite = false } = {}) {
    this.comparePlans.push({
      error,
      beforeWrite: !afterWrite,
      afterWrite
    });
  }
}

function project(label, extra = {}) {
  return {
    schemaVersion: "1.1.0",
    meta: { tenantName: label },
    principals: [],
    roles: [],
    deviceGroups: [],
    importedEntraRoles: [],
    ...extra
  };
}

function repository(storage = new MemoryStorage(), namespace = "test:project") {
  return {
    storage,
    repository: new BrowserProjectRepository({ storage, namespace, hash: testHash }),
    keys: browserProjectRepositoryKeys(namespace)
  };
}

function quotaError() {
  const error = new Error("Storage quota exhausted");
  error.name = "QuotaExceededError";
  return error;
}

// First save creates revision 1 in slot A and only then publishes a compact head.
{
  const { storage, repository: repo, keys } = repository();
  assert.deepEqual(await repo.load(), {
    status: "empty",
    project: null,
    revision: 0,
    slot: null,
    checksum: null,
    source: null,
    diagnostics: []
  });

  const saved = await repo.save(project("First"));
  assert.equal(saved.status, "saved");
  assert.equal(saved.revision, 1);
  assert.equal(saved.slot, "A");
  assert.equal(storage.getItem(keys.slots.B), null);

  const recordRaw = storage.getItem(keys.slots.A);
  const headRaw = storage.getItem(keys.head);
  const record = JSON.parse(recordRaw);
  const head = JSON.parse(headRaw);
  assert.equal(record.kind, BROWSER_PROJECT_RECORD_KIND);
  assert.equal(record.version, BROWSER_PROJECT_REPOSITORY_VERSION);
  assert.equal(record.revision, 1);
  assert.equal(recordRaw, canonicalizeJson(record), "record must be stored canonically");
  assert.deepEqual(head, {
    checksum: record.checksum,
    kind: BROWSER_PROJECT_HEAD_KIND,
    revision: 1,
    slot: "A",
    version: BROWSER_PROJECT_REPOSITORY_VERSION
  });
  assert.equal(headRaw, canonicalizeJson(head), "head must be stored canonically");

  const loaded = await repo.load();
  assert.equal(loaded.status, "ok");
  assert.equal(loaded.revision, 1);
  assert.equal(loaded.slot, "A");
  assert.equal(loaded.project.meta.tenantName, "First");
}

// Sequential saves alternate A/B and strictly increase the committed revision.
{
  const { storage, repository: repo, keys } = repository(new MemoryStorage(), "test:two-revisions");
  const first = await repo.save(project("Revision 1"));
  const second = await repo.save(project("Revision 2", { z: 1, a: 2 }));
  assert.deepEqual([first.revision, first.slot], [1, "A"]);
  assert.deepEqual([second.revision, second.slot], [2, "B"]);
  assert.equal(JSON.parse(storage.getItem(keys.slots.A)).revision, 1);
  assert.equal(JSON.parse(storage.getItem(keys.slots.B)).revision, 2);
  assert.deepEqual([JSON.parse(storage.getItem(keys.head)).revision, JSON.parse(storage.getItem(keys.head)).slot], [2, "B"]);
  const loaded = await repo.load();
  assert.equal(loaded.status, "ok");
  assert.equal(loaded.project.meta.tenantName, "Revision 2");
}

// An editing basis is an explicit optimistic-lock contract. A second repository
// may not publish a stale project after another instance advanced the head.
{
  const storage = new MemoryStorage();
  const first = repository(storage, "test:optimistic-conflict").repository;
  const second = repository(storage, "test:optimistic-conflict").repository;
  const initial = await first.save(project("Revision 1"), { expectedRevision: 0, expectedChecksum: null });
  const firstBasis = await first.load();
  const secondBasis = await second.load();
  assert.equal(firstBasis.checksum, initial.checksum);
  await first.save(project("Revision 2 by first"), {
    expectedRevision: firstBasis.revision,
    expectedChecksum: firstBasis.checksum
  });
  await assert.rejects(
    second.save(project("Stale revision 2 by second"), {
      expectedRevision: secondBasis.revision,
      expectedChecksum: secondBasis.checksum
    }),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "revision-conflict"
      && error.details?.expectedRevision === 1
      && error.details?.actualRevision === 2
      && error.details?.phase === "preflight"
  );
  const persisted = await first.load();
  assert.equal(persisted.revision, 2);
  assert.equal(persisted.project.meta.tenantName, "Revision 2 by first");
}

await assert.rejects(
  repository().repository.save(project("Invalid expectation"), { expectedRevision: -1 }),
  /expectedRevision must be a non-negative safe integer/
);

// Equivalent JSON data produces byte-identical envelopes regardless of object key order.
{
  const left = repository(new MemoryStorage(), "test:deterministic-left");
  const right = repository(new MemoryStorage(), "test:deterministic-right");
  const leftProject = { z: [3, 2, 1], nested: { z: true, a: false }, a: "same" };
  const rightProject = { a: "same", nested: { a: false, z: true }, z: [3, 2, 1] };
  await left.repository.save(leftProject);
  await right.repository.save(rightProject);
  assert.equal(
    left.storage.getItem(left.keys.slots.A),
    right.storage.getItem(right.keys.slots.A),
    "canonical record bytes must be deterministic"
  );
  assert.equal(
    left.storage.getItem(left.keys.head),
    right.storage.getItem(right.keys.head),
    "head bytes must be deterministic"
  );
}

// A corrupt head falls back to the highest valid slot, preserves all raw bytes,
// latches writes, and can be explicitly accepted and repaired.
{
  const { storage, repository: repo, keys } = repository(new MemoryStorage(), "test:corrupt-head");
  await repo.save(project("One"));
  await repo.save(project("Two"));
  const corruptHead = "{not-json";
  const slotABefore = storage.getItem(keys.slots.A);
  const slotBBefore = storage.getItem(keys.slots.B);
  storage.setItem(keys.head, corruptHead);

  const recovered = await repo.load();
  assert.equal(recovered.status, "recovery-required");
  assert.equal(recovered.source, "slot-fallback");
  assert.equal(recovered.revision, 2);
  assert.equal(recovered.project.meta.tenantName, "Two");
  assert.deepEqual(recovered.raw, {
    head: corruptHead,
    slots: { A: slotABefore, B: slotBBefore }
  });
  assert.ok(recovered.diagnostics.some(item => item.code === "head.invalid-json"));
  assert.equal(storage.getItem(keys.head), corruptHead, "load must not mutate corrupt raw data");

  const exported = repo.exportRecovery();
  assert.equal(exported.status, "recovery-required");
  assert.deepEqual(exported.raw, recovered.raw);
  storage.setItem(keys.head, canonicalizeJson({
    checksum: JSON.parse(slotBBefore).checksum,
    kind: BROWSER_PROJECT_HEAD_KIND,
    revision: 2,
    slot: "B",
    version: BROWSER_PROJECT_REPOSITORY_VERSION
  }));
  const stillLatched = await repo.load();
  assert.equal(stillLatched.status, "recovery-required", "external mutation must not silently clear the recovery decision latch");
  assert.equal(stillLatched.raw.head, corruptHead, "latched recovery must retain the original corrupt bytes");
  storage.setItem(keys.head, corruptHead);
  await assert.rejects(
    repo.save(project("Blocked")),
    error => error instanceof BrowserProjectRecoveryRequiredError && error.code === "recovery-required"
  );

  const accepted = repo.acceptRecovery();
  assert.equal(accepted.status, "recovery-accepted");
  const repaired = await repo.save(accepted.project);
  assert.equal(repaired.revision, 3);
  assert.equal(repaired.slot, "A");
  assert.equal((await repo.load()).status, "ok");
}

// If both persisted slots are corrupt, the in-memory last-known-good candidate is
// returned without changing either corrupt value.
{
  const { storage, repository: repo, keys } = repository(new MemoryStorage(), "test:last-known-good");
  await repo.save(project("Known good"));
  await repo.load();
  const corruptA = "corrupt-A";
  const corruptB = "corrupt-B";
  storage.setItem(keys.slots.A, corruptA);
  storage.setItem(keys.slots.B, corruptB);

  const recovered = await repo.load();
  assert.equal(recovered.status, "recovery-required");
  assert.equal(recovered.source, "last-known-good");
  assert.equal(recovered.project.meta.tenantName, "Known good");
  assert.equal(recovered.raw.slots.A, corruptA);
  assert.equal(recovered.raw.slots.B, corruptB);
  assert.equal(storage.getItem(keys.slots.A), corruptA);
  assert.equal(storage.getItem(keys.slots.B), corruptB);
  assert.ok(recovered.diagnostics.some(item => item.code === "slot.invalid-json"));
}

// A wrong checksum in the active slot is rejected and the previous valid slot is
// exposed only through the explicit recovery path.
{
  const { storage, repository: repo, keys } = repository(new MemoryStorage(), "test:wrong-hash");
  await repo.save(project("Previous"));
  await repo.save(project("Active"));
  const active = JSON.parse(storage.getItem(keys.slots.B));
  active.checksum = `sha256:${"0".repeat(64)}`;
  const tamperedRaw = canonicalizeJson(active);
  storage.setItem(keys.slots.B, tamperedRaw);

  const recovered = await repo.load();
  assert.equal(recovered.status, "recovery-required");
  assert.equal(recovered.slot, "A");
  assert.equal(recovered.revision, 1);
  assert.equal(recovered.project.meta.tenantName, "Previous");
  assert.equal(recovered.raw.slots.B, tamperedRaw);
  assert.ok(recovered.diagnostics.some(item => item.code === "slot.checksum-mismatch"));
}

// Quota failure while writing the inactive slot leaves the committed head and
// active record byte-for-byte unchanged.
{
  const { storage, repository: repo, keys } = repository(new MemoryStorage(), "test:quota");
  await repo.save(project("Committed"));
  const headBefore = storage.getItem(keys.head);
  const activeBefore = storage.getItem(keys.slots.A);
  storage.failNextSet(keys.slots.B, quotaError());

  await assert.rejects(
    repo.save(project("Cannot persist")),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "storage-write-failed"
      && error.cause?.name === "QuotaExceededError"
  );
  assert.equal(storage.getItem(keys.head), headBefore);
  assert.equal(storage.getItem(keys.slots.A), activeBefore);
  assert.equal(storage.getItem(keys.slots.B), null);
  const loaded = await repo.load();
  assert.equal(loaded.status, "ok");
  assert.equal(loaded.project.meta.tenantName, "Committed");
}

// A write that does not round-trip exactly is never promoted to head.
{
  const { storage, repository: repo, keys } = repository(new MemoryStorage(), "test:readback");
  await repo.save(project("Committed"));
  const headBefore = storage.getItem(keys.head);
  storage.transformNextSet(keys.slots.B, raw => `${raw.slice(0, -1)}x`);
  await assert.rejects(
    repo.save(project("Damaged")),
    error => error instanceof BrowserProjectRepositoryError && error.code === "slot-readback-mismatch"
  );
  assert.equal(storage.getItem(keys.head), headBefore);
  const recovered = await repo.load();
  assert.equal(recovered.status, "recovery-required");
  assert.equal(recovered.project.meta.tenantName, "Committed");
  assert.ok(recovered.diagnostics.some(item => item.code === "inactive.corrupt"));
  assert.equal(recovered.raw.slots.B, storage.getItem(keys.slots.B));
}

// Atomic backends first write and strictly validate a non-authoritative staging
// record. Quota and corrupt readback failures therefore leave both committed
// A/B generations and their head byte-for-byte untouched.
{
  const { storage, repository: repo, keys } = repository(
    new AtomicResetMemoryStorage(),
    "test:atomic-staging-faults"
  );
  await repo.save(project("Revision 1"));
  await repo.save(project("Revision 2"));
  const committed = {
    head: storage.getItem(keys.head),
    slotA: storage.getItem(keys.slots.A),
    slotB: storage.getItem(keys.slots.B)
  };

  storage.failNextSet(keys.staging, quotaError());
  await assert.rejects(
    repo.save(project("Quota must not publish")),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "storage-write-failed"
      && error.details?.phase === "staging-write"
      && error.cause?.name === "QuotaExceededError"
  );
  assert.deepEqual({
    head: storage.getItem(keys.head),
    slotA: storage.getItem(keys.slots.A),
    slotB: storage.getItem(keys.slots.B)
  }, committed);

  storage.transformNextSet(keys.staging, raw => `${raw.slice(0, -1)}x`);
  await assert.rejects(
    repo.save(project("Corrupt staging must not publish")),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "slot-readback-mismatch"
      && error.details?.phase === "staging-readback"
  );
  assert.deepEqual({
    head: storage.getItem(keys.head),
    slotA: storage.getItem(keys.slots.A),
    slotB: storage.getItem(keys.slots.B)
  }, committed);
  const loaded = await repo.load();
  assert.equal(loaded.status, "ok");
  assert.equal(loaded.project.meta.tenantName, "Revision 2");
}

// A quota failure inside atomic publication may retain the already verified
// staging bytes, but it cannot replace either committed slot or advance head.
// Reset treats staging as local project data and removes it as well.
{
  const { storage, repository: repo, keys } = repository(
    new AtomicResetMemoryStorage(),
    "test:atomic-publication-quota"
  );
  await repo.save(project("Committed"));
  const basis = await repo.load();
  const committed = {
    head: storage.getItem(keys.head),
    slotA: storage.getItem(keys.slots.A),
    slotB: storage.getItem(keys.slots.B)
  };
  storage.failNextCompare(quotaError());
  await assert.rejects(
    repo.save(project("Prepared but not published"), {
      expectedRevision: basis.revision,
      expectedChecksum: basis.checksum
    }),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "storage-write-failed"
      && error.details?.phase === "atomic-publish"
      && error.cause?.name === "QuotaExceededError"
  );
  assert.deepEqual({
    head: storage.getItem(keys.head),
    slotA: storage.getItem(keys.slots.A),
    slotB: storage.getItem(keys.slots.B)
  }, committed);
  assert.notEqual(storage.getItem(keys.staging), null, "verified staging may remain after an aborted publication");
  const reset = await repo.reset({
    expectedRevision: basis.revision,
    expectedChecksum: basis.checksum
  });
  assert.equal(reset.status, "reset");
  assert.equal(storage.getItem(keys.staging), null);
}

// Exact staging readback is still insufficient without checksum validation.
// A verifier failure blocks head/A/B publication and is exposed as a distinct
// fail-closed phase.
{
  const namespace = "test:atomic-staging-validation";
  const storage = new AtomicResetMemoryStorage();
  const keys = browserProjectRepositoryKeys(namespace);
  let hashCalls = 0;
  const repo = new BrowserProjectRepository({
    storage,
    namespace,
    hash(value) {
      hashCalls += 1;
      if (hashCalls === 2) throw new Error("simulated checksum verifier failure");
      return testHash(value);
    }
  });
  await assert.rejects(
    repo.save(project("Must be validated before publication")),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "slot-verification-failed"
      && error.details?.phase === "staging-validation"
      && error.details?.diagnostics?.some(item => item.code === "slot.hash-failed")
  );
  assert.equal(storage.getItem(keys.head), null);
  assert.equal(storage.getItem(keys.slots.A), null);
  assert.equal(storage.getItem(keys.slots.B), null);
  assert.notEqual(storage.getItem(keys.staging), null);
}

// An interrupted head switch keeps the previous revision authoritative. The
// uncommitted slot is retained, and the next successful save advances beyond it.
{
  const { storage, repository: repo, keys } = repository(new MemoryStorage(), "test:head-interruption");
  await repo.save(project("Revision 1"));
  const headBefore = storage.getItem(keys.head);
  storage.failNextSet(keys.head, new Error("simulated interruption"));

  await assert.rejects(
    repo.save(project("Uncommitted revision 2")),
    error => error instanceof BrowserProjectRepositoryError && error.code === "head-write-failed"
  );
  assert.equal(storage.getItem(keys.head), headBefore);
  assert.equal(JSON.parse(storage.getItem(keys.slots.B)).revision, 2, "verified inactive write must be retained");

  const loaded = await repo.load();
  assert.equal(loaded.status, "ok");
  assert.equal(loaded.revision, 1);
  assert.equal(loaded.project.meta.tenantName, "Revision 1");
  assert.ok(loaded.diagnostics.some(item => item.code === "inactive.uncommitted-newer-revision"));

  const third = await repo.save(project("Revision 3"));
  assert.equal(third.revision, 3, "revision must remain monotone across an interrupted head switch");
  assert.equal(third.slot, "B");
}

// Explicit reset is the only destructive operation and returns the untouched
// pre-reset raw values to the caller instead of deleting them silently.
{
  const { storage, repository: repo, keys } = repository(new AtomicResetMemoryStorage(), "test:reset");
  await repo.save(project("Before reset"));
  const staleBasis = await repo.load();
  const racer = new BrowserProjectRepository({ storage, namespace: "test:reset", hash: testHash });
  await racer.save(project("Concurrent reset winner"), {
    expectedRevision: staleBasis.revision,
    expectedChecksum: staleBasis.checksum
  });
  await assert.rejects(
    repo.reset({
      expectedRevision: staleBasis.revision,
      expectedChecksum: staleBasis.checksum
    }),
    error => error instanceof BrowserProjectRepositoryError && error.code === "revision-conflict"
  );
  assert.equal((await repo.load()).project.meta.tenantName, "Concurrent reset winner");
  await assert.rejects(
    repo.reset(),
    error => error instanceof BrowserProjectRepositoryError && error.code === "reset-expectation-required"
  );
  const resetRaceBasis = await repo.load();
  storage.runAfterNextCompareRemove(async () => {
    const newcomer = new BrowserProjectRepository({ storage, namespace: "test:reset", hash: testHash });
    await newcomer.save(project("Post-reset newcomer"), {
      expectedRevision: 0,
      expectedChecksum: null
    });
  });
  await assert.rejects(
    repo.reset({
      expectedRevision: resetRaceBasis.revision,
      expectedChecksum: resetRaceBasis.checksum
    }),
    error => error instanceof BrowserProjectRepositoryError && error.code === "reset-raced"
  );
  assert.equal((await repo.load()).project.meta.tenantName, "Post-reset newcomer");
  const basis = await repo.load();
  const rawBefore = {
    head: storage.getItem(keys.head),
    slots: { A: storage.getItem(keys.slots.A), B: storage.getItem(keys.slots.B) }
  };
  const result = await repo.reset({
    expectedRevision: basis.revision,
    expectedChecksum: basis.checksum
  });
  assert.equal(result.status, "reset");
  assert.equal(result.resetMode, "cas");
  assert.deepEqual(result.recovery.raw, rawBefore);
  assert.equal(storage.getItem(keys.head), null);
  assert.equal(storage.getItem(keys.slots.A), null);
  assert.equal(storage.getItem(keys.slots.B), null);
  assert.equal((await repo.load()).status, "empty");
  assert.equal(repo.exportRecovery().status, "reset");
}

// A force-reset decision is bound to the exact raw recovery bytes that were
// shown. If another tab repairs the head first, the stale dialog cannot delete
// that repaired repository.
{
  const { storage, repository: repo, keys } = repository(new MemoryStorage(), "test:stale-force-reset");
  await repo.save(project("Repair survives"));
  const validHead = storage.getItem(keys.head);
  storage.setItem(keys.head, "{broken-head");
  assert.equal((await repo.load()).status, "recovery-required");
  storage.setItem(keys.head, validHead);
  await assert.rejects(
    repo.reset({ force: true }),
    error => error instanceof BrowserProjectRepositoryError
      && error.code === "revision-conflict"
      && error.details?.phase === "force-reset-preflight"
  );
  const verifier = new BrowserProjectRepository({ storage, namespace: "test:stale-force-reset", hash: testHash });
  assert.equal((await verifier.load()).project.meta.tenantName, "Repair survives");
}

// Web Crypto remains the browser-capable default; tests otherwise inject the
// deterministic Node hash above without introducing node:* into production code.
if (globalThis.crypto?.subtle) {
  assert.equal(await sha256Text("abc"), testHash("abc"));
  const storage = new MemoryStorage();
  const repo = new BrowserProjectRepository({ storage, namespace: "test:web-crypto-default" });
  const saved = await repo.save(project("Web Crypto"));
  assert.match(saved.checksum, /^sha256:[0-9a-f]{64}$/u);
  assert.equal((await repo.load()).project.meta.tenantName, "Web Crypto");
}

{
  const { repository: repo } = repository(new MemoryStorage(), "test:no-recovery");
  assert.equal(repo.exportRecovery().namespace, "test:no-recovery");
  assert.equal(repo.exportRecovery().status, "not-required");
}

// Reset is verified by readback; a backend that claims deletion without
// removing a value leaves the repository in an explicit recovery latch.
{
  class StickyRemoveStorage extends MemoryStorage {
    removeItem(key) {
      if (String(key).endsWith(":slot:A")) return;
      super.removeItem(key);
    }
  }
  const storage = new StickyRemoveStorage();
  const { repository: repo, keys } = repository(storage, "test:reset-readback");
  await repo.save(project("Must remain recoverable"));
  const slotBefore = storage.getItem(keys.slots.A);
  storage.setItem(keys.head, "{broken-head");
  assert.equal((await repo.load()).status, "recovery-required");
  await assert.rejects(
    repo.reset({ force: true }),
    error => error instanceof BrowserProjectRepositoryError && error.code === "reset-failed"
  );
  assert.equal(storage.getItem(keys.slots.A), slotBefore);
  assert.equal(repo.exportRecovery().status, "reset-failed");
  assert.ok(repo.exportRecovery().diagnostics.some(item => item.code === "storage.reset-failed"));
}

console.log("browser project repository tests ok");

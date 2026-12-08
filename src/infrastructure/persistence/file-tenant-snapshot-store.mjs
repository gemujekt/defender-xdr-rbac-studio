import { chmod, link, lstat, mkdir, open, readdir, rename, rm } from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import path from "node:path";

export const FILE_TENANT_SNAPSHOT_STORE_API_VERSION = "1.3.0";

export function fileTenantSnapshotStoreDurabilityProfile(platform = process.platform) {
  return Object.freeze({
    fileDataSync: "required",
    atomicNamespaceOperations: "required",
    directoryEntrySync: platform === "win32" ? "unavailable-best-effort" : "required-fail-closed"
  });
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const PRIVATE_DIRECTORY_MODE = 0o700;
const PRIVATE_FILE_MODE = 0o600;
const SUPPORTS_POSIX_MODES = process.platform !== "win32";
const REVISION_FILE = /^(\d{16})-(\d{16})-([0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.json$/iu;

function normalizeTenantId(value) {
  const id = String(value ?? "").trim().toLowerCase();
  if (!UUID.test(id)) throw new TypeError("tenantId must be a UUID.");
  return id;
}

function storeError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function normalizeFence(value, tenantId) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("fence must be the active lease of the collection run.");
  }
  const expectedKey = `tenant-snapshot-sync:${tenantId}`;
  if (value.key !== expectedKey) throw new TypeError("The lock does not belong to this tenant's data state.");
  if (!UUID.test(String(value.leaseId ?? ""))) throw new TypeError("fence.leaseId must be a UUID.");
  if (!Number.isSafeInteger(value.fencingToken) || value.fencingToken <= 0) {
    throw new TypeError("fence.fencingToken must be a positive integer.");
  }
  if (typeof value.assertCurrent !== "function") throw new TypeError("fence.assertCurrent fehlt.");
  return value;
}

async function assertFenceCurrent(fence) {
  try {
    const current = await fence.assertCurrent();
    if (current === false) throw storeError("lease-fenced", "The lock of this collection run is no longer valid; another run has taken it over.");
  } catch (error) {
    if (error?.code === "lease-fenced") throw error;
    throw storeError("lease-fence-check-failed", "The lock of this collection run could not be confirmed safely.");
  }
}

async function privateDirectory(directoryPath, { create = false } = {}) {
  if (create) await mkdir(directoryPath, { recursive: true, mode: PRIVATE_DIRECTORY_MODE });
  let metadata;
  try {
    metadata = await lstat(directoryPath);
  } catch (error) {
    if (error?.code === "ENOENT" && !create) return false;
    throw error;
  }
  if (metadata.isSymbolicLink() || !metadata.isDirectory()) {
    throw storeError("store-path-unsafe", "The snapshot store contains an unsafe directory path.");
  }
  // Windows applies inherited ACLs; chmod there only toggles a limited write
  // attribute and would create a false sense of enforcing POSIX permissions.
  if (SUPPORTS_POSIX_MODES) await chmod(directoryPath, PRIVATE_DIRECTORY_MODE);
  return true;
}

async function readPrivateRegularFile(filePath) {
  if (SUPPORTS_POSIX_MODES) {
    // O_NOFOLLOW closes the final-component symlink race between validation and
    // opening. The opened descriptor is then used for both stat and content.
    const file = await open(filePath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
    try {
      const metadata = await file.stat();
      if (!metadata.isFile()) throw storeError("store-path-unsafe", "The snapshot record is not a regular file.");
      await file.chmod(PRIVATE_FILE_MODE);
      return await file.readFile("utf8");
    } finally {
      await file.close();
    }
  }

  const metadata = await lstat(filePath);
  if (metadata.isSymbolicLink() || !metadata.isFile()) {
    throw storeError("store-path-unsafe", "The snapshot record is not a regular file.");
  }
  const file = await open(filePath, fsConstants.O_RDONLY);
  try {
    return await file.readFile("utf8");
  } finally {
    await file.close();
  }
}

/**
 * Restores the aliasing the orchestrator produced in memory: after a complete
 * run latestSnapshot and lastCompleteSnapshot are the same object, and the
 * BFF query service uses that reference identity to assess the snapshot only
 * once. A JSON round trip loses it, so read() re-establishes the alias when
 * identity and content hash prove both fields carry the same snapshot.
 */
function restoreSnapshotAliasing(record) {
  const latest = record?.latestSnapshot;
  const lastComplete = record?.lastCompleteSnapshot;
  if (
    latest && lastComplete
    && latest.snapshotId === lastComplete.snapshotId
    && latest.contentHash === lastComplete.contentHash
  ) {
    record.lastCompleteSnapshot = latest;
  }
  return record;
}

/**
 * On-disk encoding v1 stores each distinct snapshot of a record once:
 * lastCompleteSnapshot and observedSnapshot that are byte-identical to an
 * earlier field are written as { "$snapshotRef": "<field>" }. For a complete
 * run this removes two of three full snapshot copies. Records without the
 * marker (older versions) are read unchanged.
 */
export const FILE_TENANT_SNAPSHOT_STORE_ENCODING = "snapshot-refs-v1";
const SNAPSHOT_REFERENCE_FIELDS = Object.freeze(["latestSnapshot", "lastCompleteSnapshot", "observedSnapshot"]);

function snapshotReference(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const keys = Object.keys(value);
  return keys.length === 1 && keys[0] === "$snapshotRef" && typeof value.$snapshotRef === "string"
    ? value.$snapshotRef
    : null;
}

function resolveSnapshotReferences(record) {
  const encoding = record.storeEncoding;
  delete record.storeEncoding;
  if (encoding === undefined) return record;
  if (encoding !== FILE_TENANT_SNAPSHOT_STORE_ENCODING) {
    throw storeError("record-corrupt", "The stored sync record uses an unknown storage encoding.");
  }
  // Validate every reference against the stored form first: a reference may
  // only point backwards to a field that holds a full snapshot, never to
  // another reference (the encoder never writes chains).
  const references = SNAPSHOT_REFERENCE_FIELDS.map(field => snapshotReference(record[field]));
  for (const [index, field] of SNAPSHOT_REFERENCE_FIELDS.entries()) {
    const target = references[index];
    if (target === null) continue;
    const targetIndex = SNAPSHOT_REFERENCE_FIELDS.indexOf(target);
    if (
      targetIndex < 0
      || targetIndex >= index
      || references[targetIndex] !== null
      || !record[target]
      || typeof record[target] !== "object"
    ) {
      throw storeError("record-corrupt", "A snapshot reference in the stored sync record is invalid.");
    }
    record[field] = record[target];
  }
  return record;
}

function encodeRecord(record) {
  const encoded = { ...record, storeEncoding: FILE_TENANT_SNAPSHOT_STORE_ENCODING };
  const serialized = new Map();
  const serializedSnapshot = field => {
    if (!serialized.has(field)) serialized.set(field, JSON.stringify(record[field]));
    return serialized.get(field);
  };
  for (const [index, field] of SNAPSHOT_REFERENCE_FIELDS.entries()) {
    const value = record[field];
    if (!value || typeof value !== "object") continue;
    for (const target of SNAPSHOT_REFERENCE_FIELDS.slice(0, index)) {
      const candidate = record[target];
      if (!candidate || typeof candidate !== "object" || snapshotReference(encoded[target]) !== null) continue;
      if (
        candidate === value
        || (
          candidate.snapshotId === value.snapshotId
          && candidate.contentHash === value.contentHash
          && serializedSnapshot(target) === serializedSnapshot(field)
        )
      ) {
        encoded[field] = { $snapshotRef: target };
        break;
      }
    }
  }
  return `${JSON.stringify(encoded)}\n`;
}

function parseRecord(text) {
  let record;
  try {
    record = JSON.parse(text);
  } catch {
    throw storeError("record-corrupt", "The stored sync record is not valid JSON.");
  }
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    throw storeError("record-corrupt", "The stored sync record is not an object.");
  }
  return restoreSnapshotAliasing(resolveSnapshotReferences(record));
}

const revisionFileName = ({ revision, fencingToken, leaseId }) => (
  `${String(revision).padStart(16, "0")}-${String(fencingToken).padStart(16, "0")}-${leaseId}.json`
);

/**
 * Durable, tenant-partitioned snapshot record store. One implementation serves
 * both ports:
 *
 * - polling sync:  store.read(tenantId), store.publishAtomic({ tenantId,
 *   expectedRevision, publication, fence }) with fenced compare-and-set
 *   semantics
 * - read-only BFF: repository.read(tenantId)
 *
 * Layout: <rootDir>/<tenantId>/record.json plus immutable commits below
 * revisions/. A commit filename binds revision, monotonically increasing lease
 * fencing token and lease id. Atomic hard-link creation publishes the staged
 * bytes without replacement; competing processes can therefore never overwrite
 * another commit. read() selects the highest revision and, for same-revision
 * takeover races, the highest fencing token. record.json remains an atomic
 * compatibility/read cache and is never the authority once commits exist.
 *
 * Revision assignment is the store's responsibility. publishAtomic re-reads
 * the authoritative commit and rejects a stale expectedRevision or fence. The
 * in-process queue removes same-instance races; immutable revision commits make
 * the same CAS guarantee across independent processes.
 */
export function createFileTenantSnapshotStore({
  rootDir,
  durabilityObserver,
  durabilityPlatform = process.platform
} = {}) {
  if (typeof rootDir !== "string" || !rootDir.trim()) {
    throw new TypeError("rootDir is required.");
  }
  const baseDir = path.resolve(rootDir);
  const writeQueues = new Map();
  if (durabilityObserver !== undefined && typeof durabilityObserver !== "function") {
    throw new TypeError("durabilityObserver must be a function.");
  }

  async function observedDurability(step, operation) {
    try {
      await durabilityObserver?.(`before:${step}`);
      const result = await operation();
      await durabilityObserver?.(`after:${step}`);
      return result;
    } catch (error) {
      if (error?.code === "record-durability-failed") throw error;
      const failure = storeError("record-durability-failed", `Durability-Schritt fehlgeschlagen: ${step}.`);
      failure.cause = error;
      throw failure;
    }
  }

  async function syncFileHandle(file, step) {
    await observedDurability(step, () => file.sync());
  }

  async function syncDirectory(directoryPath, step) {
    if (durabilityPlatform === "win32") {
      await durabilityObserver?.(`unavailable:${step}`);
      return false;
    }
    return observedDurability(step, async () => {
      const directory = await open(directoryPath, fsConstants.O_RDONLY);
      try {
        await directory.sync();
      } finally {
        await directory.close();
      }
      return true;
    });
  }

  const recordPath = tenantId => path.join(baseDir, tenantId, "record.json");
  const revisionsPath = tenantId => path.join(baseDir, tenantId, "revisions");

  async function readOptionalRecord(filePath) {
    try {
      return parseRecord(await readPrivateRegularFile(filePath));
    } catch (error) {
      if (error?.code === "ENOENT") return null;
      if (["store-path-unsafe", "record-corrupt"].includes(error?.code)) throw error;
      throw storeError("record-read-failed", "The stored sync record cannot be read.");
    }
  }

  async function listCommitCandidates(tenantId) {
    const directoryPath = revisionsPath(tenantId);
    if (!await privateDirectory(directoryPath)) return [];
    let entries;
    try {
      entries = await readdir(directoryPath, { withFileTypes: true });
    } catch (error) {
      if (error?.code === "ENOENT") return [];
      throw storeError("record-read-failed", "The stored sync revisions cannot be read.");
    }
    const candidates = [];
    for (const entry of entries) {
      const match = REVISION_FILE.exec(entry.name);
      if (!match) continue;
      if (!entry.isFile()) {
        throw storeError("store-path-unsafe", "A sync revision is not a regular file.");
      }
      const revision = Number(match[1]);
      const fencingToken = Number(match[2]);
      if (!Number.isSafeInteger(revision) || revision <= 0 || !Number.isSafeInteger(fencingToken) || fencingToken <= 0) {
        throw storeError("record-corrupt", "The name of a sync revision is invalid.");
      }
      candidates.push({ name: entry.name, revision, fencingToken, leaseId: match[3].toLowerCase() });
    }
    candidates.sort((left, right) => (
      right.revision - left.revision
      || right.fencingToken - left.fencingToken
      || right.leaseId.localeCompare(left.leaseId)
    ));
    return candidates;
  }

  async function readLatestCommit(tenantId) {
    const directoryPath = revisionsPath(tenantId);
    // Cleanup can remove a superseded candidate after this reader listed it but
    // before it opens the inode. Retry the authoritative selection instead of
    // turning that benign inter-process race into a transient corrupt-record
    // response for the BFF.
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const candidates = await listCommitCandidates(tenantId);
      const selected = candidates[0];
      if (!selected) return null;
      const record = await readOptionalRecord(path.join(directoryPath, selected.name));
      if (!record) continue;
      if (
        record.revision !== selected.revision
        || record.storeFence?.fencingToken !== selected.fencingToken
        || record.storeFence?.leaseId !== selected.leaseId
      ) {
        throw storeError("record-corrupt", "The sync revision and fencing metadata do not match.");
      }
      return record;
    }
    throw storeError("record-read-failed", "A concurrent cleanup prevented a stable selection of the sync revision.");
  }

  async function pruneSupersededCommits(tenantId) {
    const directoryPath = revisionsPath(tenantId);
    let removed = false;
    // A bounded second pass covers a higher-fence commit that raced with the
    // first listing. Each pass retains the highest name it observed and only
    // removes strictly lower revision/fence candidates, so it can never delete
    // the authoritative winner. A writer delayed beyond both passes may leave
    // one lower candidate temporarily; the next successful publication removes
    // it without affecting reads.
    for (let pass = 0; pass < 2; pass += 1) {
      const candidates = await listCommitCandidates(tenantId);
      const winner = candidates[0];
      if (!winner || candidates.length === 1) break;
      for (const candidate of candidates.slice(1)) {
        const strictlyLower = candidate.revision < winner.revision
          || (candidate.revision === winner.revision && candidate.fencingToken < winner.fencingToken)
          || (
            candidate.revision === winner.revision
            && candidate.fencingToken === winner.fencingToken
            && candidate.leaseId < winner.leaseId
          );
        if (strictlyLower) {
          await rm(path.join(directoryPath, candidate.name), { force: true });
          removed = true;
        }
      }
    }
    if (removed) await syncDirectory(directoryPath, "store-prune-directory-fsync");
  }

  async function readRecordFile(tenantId) {
    try {
      if (!await privateDirectory(baseDir)) return null;
      if (!await privateDirectory(path.join(baseDir, tenantId))) return null;
      const committed = await readLatestCommit(tenantId);
      if (committed) return committed;
      return await readOptionalRecord(recordPath(tenantId));
    } catch (error) {
      if (error?.code === "ENOENT") return null;
      if (["store-path-unsafe", "record-corrupt", "record-read-failed"].includes(error?.code)) throw error;
      throw storeError("record-read-failed", "The stored sync record cannot be read.");
    }
  }

  async function read(tenantId) {
    return readRecordFile(normalizeTenantId(tenantId));
  }

  async function listTenantIds() {
    const { readdir } = await import("node:fs/promises");
    let entries;
    try {
      if (!await privateDirectory(baseDir)) return [];
      entries = await readdir(baseDir, { withFileTypes: true });
    } catch (error) {
      if (error?.code === "ENOENT") return [];
      throw error;
    }
    return entries
      .filter(entry => entry.isDirectory() && UUID.test(entry.name))
      .map(entry => entry.name.toLowerCase())
      .sort();
  }

  async function publishAtomic({ tenantId, expectedRevision, publication, fence } = {}) {
    const id = normalizeTenantId(tenantId);
    if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 0) {
      throw new TypeError("expectedRevision must be a non-negative integer.");
    }
    if (!publication || typeof publication !== "object" || Array.isArray(publication)) {
      throw new TypeError("publication must be an object.");
    }
    const activeFence = normalizeFence(fence, id);
    const previous = writeQueues.get(id) ?? Promise.resolve();
    const operation = previous.catch(() => {}).then(async () => {
      await assertFenceCurrent(activeFence);
      const current = await readRecordFile(id);
      const currentRevision = Number.isSafeInteger(current?.revision) && current.revision >= 0
        ? current.revision
        : 0;
      const currentFencingToken = Number.isSafeInteger(current?.storeFence?.fencingToken)
        ? current.storeFence.fencingToken
        : 0;
      const normalAdvance = expectedRevision === currentRevision;
      const sameRevisionTakeover = currentRevision === expectedRevision + 1
        && Number.isSafeInteger(expectedRevision + 1)
        && activeFence.fencingToken > currentFencingToken;
      if (!normalAdvance && !sameRevisionTakeover) {
        throw storeError(
          "revision-conflict",
          "The sync record was modified in the meantime by another run."
        );
      }
      if (activeFence.fencingToken <= currentFencingToken) {
        throw storeError("lease-fenced", "A newer collection run has already stored a data state for this tenant.");
      }
      const targetRevision = normalAdvance ? currentRevision + 1 : currentRevision;
      if (!Number.isSafeInteger(targetRevision)) {
        throw storeError("revision-exhausted", "The sync revision can no longer be incremented safely.");
      }
      const record = {
        ...structuredClone(publication),
        tenantId: id,
        revision: targetRevision,
        updatedAt: new Date().toISOString(),
        storeFence: {
          leaseId: activeFence.leaseId.toLowerCase(),
          fencingToken: activeFence.fencingToken
        }
      };
      const targetPath = recordPath(id);
      await privateDirectory(baseDir, { create: true });
      await syncDirectory(path.dirname(baseDir), "store-root-parent-directory-fsync");
      await privateDirectory(path.dirname(targetPath), { create: true });
      await syncDirectory(baseDir, "store-tenant-parent-directory-fsync");
      const commitDirectory = revisionsPath(id);
      await privateDirectory(commitDirectory, { create: true });
      await syncDirectory(path.dirname(targetPath), "store-revisions-parent-directory-fsync");
      const commitPath = path.join(commitDirectory, revisionFileName({
        revision: record.revision,
        fencingToken: activeFence.fencingToken,
        leaseId: activeFence.leaseId.toLowerCase()
      }));
      const temporaryPath = `${targetPath}.tmp-${process.pid}-${Math.random().toString(36).slice(2, 10)}`;
      let commitCreated = false;
      let commitDurable = false;
      let commitAuthoritative = false;
      try {
        const stagedFile = await open(
          temporaryPath,
          fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL,
          PRIVATE_FILE_MODE
        );
        try {
          await stagedFile.writeFile(encodeRecord(record), "utf8");
          if (SUPPORTS_POSIX_MODES) await stagedFile.chmod(PRIVATE_FILE_MODE);
          await syncFileHandle(stagedFile, "store-staged-file-fsync");
        } finally {
          await stagedFile.close();
        }
        await assertFenceCurrent(activeFence);
        try {
          await link(temporaryPath, commitPath);
          commitCreated = true;
        } catch (error) {
          if (error?.code === "EEXIST") {
            throw storeError("revision-conflict", "A concurrent publication has already claimed this sync revision.");
          }
          throw error;
        }
        if (SUPPORTS_POSIX_MODES) await chmod(commitPath, PRIVATE_FILE_MODE);
        await syncDirectory(commitDirectory, "store-commit-directory-fsync");
        commitDurable = true;

        const winner = await readLatestCommit(id);
        if (
          winner?.revision !== record.revision
          || winner?.storeFence?.fencingToken !== activeFence.fencingToken
          || winner?.storeFence?.leaseId !== activeFence.leaseId.toLowerCase()
        ) {
          await rm(commitPath, { force: true });
          await syncDirectory(commitDirectory, "store-losing-commit-removal-directory-fsync");
          commitCreated = false;
          commitDurable = false;
          throw storeError("lease-fenced", "A newer collection run stored first for this tenant; this run was discarded.");
        }
        commitAuthoritative = true;
        await rename(temporaryPath, targetPath);
        await syncDirectory(path.dirname(targetPath), "store-cache-rename-directory-fsync");
        try {
          await pruneSupersededCommits(id);
        } catch {
          // The authoritative immutable winner is already committed. Cleanup is
          // best-effort and a later successful publication retries it.
        }
      } catch (error) {
        let stagingCleanupError = null;
        try {
          await rm(temporaryPath, { force: true });
          await syncDirectory(path.dirname(targetPath), "store-staging-removal-directory-fsync");
        } catch (cleanupError) {
          stagingCleanupError = cleanupError;
        }
        if (["revision-conflict", "lease-fenced", "lease-fence-check-failed"].includes(error?.code)) throw error;
        if (commitCreated && commitDurable && commitAuthoritative) {
          // The immutable commit is already authoritative. A cache-rename error
          // must not be reported as an uncommitted write that might be retried
          // with the same expected revision.
          return restoreSnapshotAliasing(structuredClone(record));
        }
        if (error?.code === "record-durability-failed") throw error;
        if (stagingCleanupError?.code === "record-durability-failed") throw stagingCleanupError;
        throw storeError("record-write-failed", "The sync record could not be stored durably.");
      }
      return restoreSnapshotAliasing(structuredClone(record));
    });
    writeQueues.set(id, operation.catch(() => {}));
    return operation;
  }

  return Object.freeze({
    apiVersion: FILE_TENANT_SNAPSHOT_STORE_API_VERSION,
    read,
    publishAtomic,
    listTenantIds
  });
}

export default createFileTenantSnapshotStore;

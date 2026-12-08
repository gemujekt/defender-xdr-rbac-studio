import { createHash, randomUUID } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { chmod, link, lstat, mkdir, open, readdir, rm } from "node:fs/promises";
import path from "node:path";

export const FILE_LEASE_LOCK_API_VERSION = "1.3.0";

export function fileLeaseLockDurabilityProfile(platform = process.platform) {
  return Object.freeze({
    fileDataSync: "required",
    atomicNamespaceOperations: "required",
    directoryEntrySync: platform === "win32" ? "unavailable-best-effort" : "required-fail-closed",
    mixedVersionPolicy: "stop-the-world-marker-fail-closed"
  });
}

const PRIVATE_DIRECTORY_MODE = 0o700;
const PRIVATE_FILE_MODE = 0o600;
const SUPPORTS_POSIX_MODES = process.platform !== "win32";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const FENCE_MARKER = /^(\d{16})-([0-9a-f-]{36})\.fence$/iu;
const LEASE_COMMIT = /^(\d{16})-([0-9a-f-]{36})\.lease\.json$/iu;
const RELEASE_MARKER = /^(\d{16})-([0-9a-f-]{36})\.released$/iu;
const SUCCESSOR_SLOT = /^(genesis|[0-9a-f-]{36})\.successor\.json$/iu;
const STAGING_FILE = /^\.lease-\d+-[0-9a-f-]{36}\.tmp$/iu;
const DURABLE_STAGING_FILE = /^\.durable-\d+-[0-9a-f-]{36}\.tmp$/iu;
const MAX_ALLOCATION_ATTEMPTS = 1024;
const STALE_STAGING_MS = 60_000;
const UPGRADE_MARKER_NAME = "upgrade-v2-stop-the-world.json";
const UPGRADE_MARKER = Object.freeze({
  kind: "defender-rbac-file-lease-layout",
  version: 2,
  mixedVersionPolicy: "stop-the-world"
});

const instantMs = (value, field) => {
  const milliseconds = value instanceof Date ? value.getTime() : typeof value === "number" ? value : Date.parse(value);
  if (!Number.isFinite(milliseconds)) throw new TypeError(`${field} must be a valid point in time.`);
  return milliseconds;
};

const padToken = token => String(token).padStart(16, "0");
const leaseCommitName = lease => `${padToken(lease.fencingToken)}-${lease.leaseId}.lease.json`;
const releaseMarkerName = lease => `${padToken(lease.fencingToken)}-${lease.leaseId}.released`;
const compareGeneration = (left, right) => (
  left.fencingToken - right.fencingToken || left.leaseId.localeCompare(right.leaseId)
);

function leaseError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function deterministicLegacyLeaseId(lease) {
  const digest = createHash("sha256").update(JSON.stringify({
    key: lease.key,
    ownerId: lease.ownerId,
    acquiredAt: new Date(Date.parse(lease.acquiredAt)).toISOString(),
    expiresAt: new Date(Date.parse(lease.expiresAt)).toISOString()
  })).digest();
  const bytes = Buffer.from(digest.subarray(0, 16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function validateLegacyLease(key, lease) {
  if (!lease || typeof lease !== "object" || Array.isArray(lease)) {
    throw leaseError("lease-corrupt", "The existing lease does not have a valid object shape.");
  }
  const acquiredAt = Date.parse(lease.acquiredAt || "");
  const expiresAt = Date.parse(lease.expiresAt || "");
  if (
    lease.key !== key
    || typeof lease.ownerId !== "string"
    || !lease.ownerId.trim()
    || !Number.isFinite(acquiredAt)
    || !Number.isFinite(expiresAt)
    || expiresAt <= acquiredAt
  ) {
    throw leaseError("lease-corrupt", "The existing lease is incomplete or belongs to a different key.");
  }
  const hasLeaseId = Object.hasOwn(lease, "leaseId");
  const hasFencingToken = Object.hasOwn(lease, "fencingToken");
  if (hasLeaseId !== hasFencingToken) {
    throw leaseError("lease-corrupt", "The existing lease contains incomplete fencing metadata.");
  }
  if (hasLeaseId && (!UUID.test(String(lease.leaseId)) || !Number.isSafeInteger(lease.fencingToken) || lease.fencingToken <= 0)) {
    throw leaseError("lease-corrupt", "The existing lease contains invalid fencing metadata.");
  }
  return {
    key,
    ownerId: lease.ownerId,
    leaseId: hasLeaseId ? String(lease.leaseId).toLowerCase() : null,
    fencingToken: hasFencingToken ? lease.fencingToken : null,
    acquiredAt: new Date(acquiredAt).toISOString(),
    expiresAt: new Date(expiresAt).toISOString()
  };
}

async function privateDirectory(directoryPath, { create = false } = {}) {
  if (create) {
    try {
      await mkdir(directoryPath, { recursive: true, mode: PRIVATE_DIRECTORY_MODE });
    } catch (error) {
      if (error?.code !== "EEXIST") throw error;
    }
  }
  let metadata;
  try {
    metadata = await lstat(directoryPath);
  } catch (error) {
    if (error?.code === "ENOENT" && !create) return false;
    throw error;
  }
  if (metadata.isSymbolicLink() || !metadata.isDirectory()) {
    throw leaseError("lease-path-unsafe", "The lease store contains an unsafe directory path.");
  }
  if (SUPPORTS_POSIX_MODES) await chmod(directoryPath, PRIVATE_DIRECTORY_MODE);
  return true;
}

async function readPrivateJson(filePath) {
  const flags = fsConstants.O_RDONLY | (SUPPORTS_POSIX_MODES ? fsConstants.O_NOFOLLOW : 0);
  const file = await open(filePath, flags);
  try {
    const metadata = await file.stat();
    if (!metadata.isFile()) throw leaseError("lease-path-unsafe", "The lease record is not a regular file.");
    if (SUPPORTS_POSIX_MODES) await file.chmod(PRIVATE_FILE_MODE);
    return JSON.parse(await file.readFile("utf8"));
  } finally {
    await file.close();
  }
}

async function readPrivateText(filePath) {
  const flags = fsConstants.O_RDONLY | (SUPPORTS_POSIX_MODES ? fsConstants.O_NOFOLLOW : 0);
  const file = await open(filePath, flags);
  try {
    const metadata = await file.stat();
    if (!metadata.isFile()) throw leaseError("lease-path-unsafe", "The lease record is not a regular file.");
    if (SUPPORTS_POSIX_MODES) await file.chmod(PRIVATE_FILE_MODE);
    return await file.readFile("utf8");
  } finally {
    await file.close();
  }
}

async function regularFileExists(filePath) {
  try {
    const flags = fsConstants.O_RDONLY | (SUPPORTS_POSIX_MODES ? fsConstants.O_NOFOLLOW : 0);
    const file = await open(filePath, flags);
    try {
      const metadata = await file.stat();
      if (!metadata.isFile()) throw leaseError("lease-path-unsafe", "A lease marker is not a regular file.");
      return true;
    } finally {
      await file.close();
    }
  } catch (error) {
    if (error?.code === "ENOENT") return false;
    throw error;
  }
}

/**
 * Bounded, crash-recoverable file lease for processes on one host.
 *
 * A per-key fence directory keeps only the highest observed allocation marker;
 * delayed lower markers can never win because allocation re-reads the maximum
 * after exclusive creation. Lease transitions are claimed through one
 * immutable successor slot per predecessor. The slot contains the complete new
 * lease and can therefore be promoted to a lease commit after a crash between
 * claiming and publication. Only the current lease commit, its release marker,
 * its incoming successor slot and the highest fence marker are retained during
 * quiescent operation.
 *
 * The returned monotonically increasing fencingToken must still be enforced by
 * the protected data store. This adapter is not a distributed multi-node lock.
 */
export function createFileLeaseLock({
  lockDir,
  durabilityObserver,
  durabilityPlatform = process.platform
} = {}) {
  if (typeof lockDir !== "string" || !lockDir.trim()) throw new TypeError("lockDir is required.");
  if (durabilityObserver !== undefined && typeof durabilityObserver !== "function") {
    throw new TypeError("durabilityObserver must be a function.");
  }
  const rootDir = path.resolve(lockDir);

  async function observedDurability(step, operation) {
    try {
      await durabilityObserver?.(`before:${step}`);
      const result = await operation();
      await durabilityObserver?.(`after:${step}`);
      return result;
    } catch (error) {
      if (error?.code === "lease-durability-failed") throw error;
      const failure = leaseError("lease-durability-failed", `Durability step failed: ${step}.`);
      failure.cause = error;
      throw failure;
    }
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

  async function durableWriteExclusive(filePath, content = "", step = "lock-exclusive-write") {
    const targetDirectory = path.dirname(filePath);
    const stagingDirectory = ["fences", "leases", "releases", "successors"].includes(path.basename(targetDirectory))
      ? path.dirname(targetDirectory)
      : targetDirectory;
    const temporaryPath = path.join(stagingDirectory, `.durable-${process.pid}-${randomUUID()}.tmp`);
    try {
      const file = await open(
        temporaryPath,
        fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL,
        PRIVATE_FILE_MODE
      );
      try {
        await file.writeFile(content, "utf8");
        if (SUPPORTS_POSIX_MODES) await file.chmod(PRIVATE_FILE_MODE);
        await observedDurability(`${step}-file-fsync`, () => file.sync());
      } finally {
        await file.close();
      }
      let created = true;
      try {
        await link(temporaryPath, filePath);
      } catch (error) {
        if (error?.code !== "EEXIST") throw error;
        created = false;
      }
      if (created && SUPPORTS_POSIX_MODES) await chmod(filePath, PRIVATE_FILE_MODE);
      // Also sync on EEXIST: the other publisher may have linked the complete
      // inode but not yet made that namespace entry durable.
      await syncDirectory(targetDirectory, `${step}-directory-fsync`);
      return created;
    } finally {
      await rm(temporaryPath, { force: true });
      await syncDirectory(stagingDirectory, `${step}-staging-removal-directory-fsync`);
    }
  }

  const keyPaths = key => {
    const state = path.join(rootDir, `${encodeURIComponent(key)}.lease-state`);
    return {
      state,
      fences: path.join(state, "fences"),
      leases: path.join(state, "leases"),
      releases: path.join(state, "releases"),
      successors: path.join(state, "successors"),
      upgradeMarker: path.join(state, UPGRADE_MARKER_NAME)
    };
  };

  async function ensureKeyState(paths) {
    await privateDirectory(rootDir, { create: true });
    await syncDirectory(path.dirname(rootDir), "lock-root-parent-directory-fsync");
    await privateDirectory(paths.state, { create: true });
    await Promise.all([
      privateDirectory(paths.fences, { create: true }),
      privateDirectory(paths.leases, { create: true }),
      privateDirectory(paths.releases, { create: true }),
      privateDirectory(paths.successors, { create: true })
    ]);
    await syncDirectory(rootDir, "lock-state-parent-directory-fsync");
    await syncDirectory(paths.state, "lock-child-directories-fsync");
  }

  async function cleanupStaleStaging(paths) {
    const now = Date.now();
    let removed = false;
    for (const entry of await readdir(paths.state, { withFileTypes: true })) {
      if (!STAGING_FILE.test(entry.name) && !DURABLE_STAGING_FILE.test(entry.name)) continue;
      const stagingPath = path.join(paths.state, entry.name);
      let metadata;
      try {
        metadata = await lstat(stagingPath);
      } catch (error) {
        if (error?.code === "ENOENT") continue;
        throw error;
      }
      if (metadata.isSymbolicLink() || !metadata.isFile()) {
        throw leaseError("lease-path-unsafe", "A lease staging file is unsafe.");
      }
      if (now - metadata.mtimeMs >= STALE_STAGING_MS) {
        await rm(stagingPath, { force: true });
        removed = true;
      }
    }
    if (removed) await syncDirectory(paths.state, "lock-stale-staging-removal-directory-fsync");
  }

  async function fenceMarkers(paths) {
    const entries = await readdir(paths.fences, { withFileTypes: true });
    const markers = [];
    for (const entry of entries) {
      const match = FENCE_MARKER.exec(entry.name);
      if (!match) continue;
      if (!entry.isFile() || !UUID.test(match[2])) throw leaseError("lease-path-unsafe", "A fence marker is unsafe.");
      const token = Number(match[1]);
      if (!Number.isSafeInteger(token) || token <= 0) throw leaseError("lease-fence-corrupt", "A fence marker is invalid.");
      markers.push({ name: entry.name, token, leaseId: match[2].toLowerCase() });
    }
    markers.sort((left, right) => right.token - left.token || right.leaseId.localeCompare(left.leaseId));
    return markers;
  }

  async function pruneFenceMarkers(paths) {
    const markers = await fenceMarkers(paths);
    if (markers.length <= 1) return;
    for (const marker of markers.slice(1)) await rm(path.join(paths.fences, marker.name), { force: true });
    await syncDirectory(paths.fences, "lock-fence-prune-directory-fsync");
  }

  async function allocateFencingToken(paths, leaseId) {
    for (let attempt = 0; attempt < MAX_ALLOCATION_ATTEMPTS; attempt += 1) {
      const before = await fenceMarkers(paths);
      const token = (before[0]?.token ?? 0) + 1;
      if (!Number.isSafeInteger(token)) throw leaseError("lease-fence-exhausted", "The lease fencing token can no longer be represented safely.");
      const name = `${padToken(token)}-${leaseId}.fence`;
      const markerPath = path.join(paths.fences, name);
      if (!await durableWriteExclusive(markerPath, "", "lock-fence-marker")) continue;
      // The exclusive marker itself reserves this token. Competing allocators
      // see it before choosing their next value. Compaction happens after the
      // lease decision, when the highest marker is retained; a delayed lower
      // allocator can then only lose the immutable successor slot.
      return token;
    }
    throw leaseError("lease-fence-contention", "The lease fencing token could not be reserved because of sustained contention.");
  }

  async function leaseCandidates(paths) {
    const entries = await readdir(paths.leases, { withFileTypes: true });
    const candidates = [];
    for (const entry of entries) {
      const match = LEASE_COMMIT.exec(entry.name);
      if (!match) continue;
      if (!entry.isFile() || !UUID.test(match[2])) throw leaseError("lease-path-unsafe", "A lease commit is unsafe.");
      const fencingToken = Number(match[1]);
      if (!Number.isSafeInteger(fencingToken) || fencingToken <= 0) throw leaseError("lease-corrupt", "A lease commit is invalid.");
      candidates.push({ name: entry.name, fencingToken, leaseId: match[2].toLowerCase() });
    }
    candidates.sort((left, right) => (
      right.fencingToken - left.fencingToken || right.leaseId.localeCompare(left.leaseId)
    ));
    return candidates;
  }

  async function readCandidate(paths, candidate) {
    const lease = await readPrivateJson(path.join(paths.leases, candidate.name));
    if (
      lease?.leaseId !== candidate.leaseId
      || lease?.fencingToken !== candidate.fencingToken
      || typeof lease?.key !== "string"
      || typeof lease?.ownerId !== "string"
      || !Number.isFinite(Date.parse(lease?.expiresAt || ""))
    ) {
      throw leaseError("lease-corrupt", "The lease commit and file name do not match.");
    }
    return lease;
  }

  async function currentLease(paths) {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const candidate = (await leaseCandidates(paths))[0];
      if (!candidate) return null;
      try {
        return await readCandidate(paths, candidate);
      } catch (error) {
        if (error?.code !== "ENOENT") throw error;
      }
    }
    throw leaseError("lease-state-unstable", "Concurrent cleanup prevented a stable selection of the current lease.");
  }

  async function promoteSuccessor(paths, entry) {
    const slotPath = path.join(paths.successors, entry.name);
    let lease;
    try {
      lease = await readPrivateJson(slotPath);
    } catch (error) {
      if (error?.code === "ENOENT") return false;
      throw error;
    }
    if (
      !UUID.test(String(lease?.leaseId ?? ""))
      || !Number.isSafeInteger(lease?.fencingToken)
      || lease.fencingToken <= 0
    ) {
      throw leaseError("lease-corrupt", "A successor slot does not contain a valid lease.");
    }
    const commitPath = path.join(paths.leases, leaseCommitName(lease));
    try {
      await link(slotPath, commitPath);
      if (SUPPORTS_POSIX_MODES) await chmod(commitPath, PRIVATE_FILE_MODE);
    } catch (error) {
      if (error?.code === "ENOENT") return false;
      if (error?.code !== "EEXIST") throw error;
    }
    await syncDirectory(paths.leases, "lock-recovered-lease-commit-directory-fsync");
    return true;
  }

  async function recoverSuccessors(paths) {
    const entries = await readdir(paths.successors, { withFileTypes: true });
    for (const entry of entries) {
      if (!SUCCESSOR_SLOT.test(entry.name)) continue;
      if (!entry.isFile()) throw leaseError("lease-path-unsafe", "A successor slot is unsafe.");
      await promoteSuccessor(paths, entry);
    }
  }

  async function released(paths, lease) {
    return regularFileExists(path.join(paths.releases, releaseMarkerName(lease)));
  }

  async function pruneLeaseState(paths, winner) {
    // A concurrent writer's commit link can become visible before that writer
    // fsyncs the lease directory. Establish the selected winner's namespace
    // durability here before deleting any strictly older generation.
    await syncDirectory(paths.leases, "lock-winner-before-prune-directory-fsync");
    const candidates = await leaseCandidates(paths);
    let removedLeases = false;
    let removedReleases = false;
    let removedSuccessors = false;
    for (const candidate of candidates) {
      if (compareGeneration(candidate, winner) >= 0) continue;
      await rm(path.join(paths.leases, candidate.name), { force: true });
      removedLeases = true;
      await rm(path.join(paths.releases, `${padToken(candidate.fencingToken)}-${candidate.leaseId}.released`), { force: true });
      removedReleases = true;
    }

    const successorEntries = await readdir(paths.successors, { withFileTypes: true });
    for (const entry of successorEntries) {
      if (!SUCCESSOR_SLOT.test(entry.name) || !entry.isFile()) continue;
      let successor;
      try {
        successor = await readPrivateJson(path.join(paths.successors, entry.name));
      } catch (error) {
        if (error?.code === "ENOENT") continue;
        throw error;
      }
      // A higher, not-yet-promoted successor may be between its atomic slot
      // claim and commit link. Retain it for recovery; lower completed slots are
      // structurally obsolete and safe to remove.
      if (
        Number.isSafeInteger(successor?.fencingToken)
        && typeof successor?.leaseId === "string"
        && compareGeneration(successor, winner) >= 0
      ) continue;
      await rm(path.join(paths.successors, entry.name), { force: true });
      removedSuccessors = true;
    }

    const releaseEntries = await readdir(paths.releases, { withFileTypes: true });
    const currentRelease = releaseMarkerName(winner);
    for (const entry of releaseEntries) {
      if (entry.name === currentRelease) continue;
      const match = RELEASE_MARKER.exec(entry.name);
      if (match) {
        const release = { fencingToken: Number(match[1]), leaseId: match[2].toLowerCase() };
        if (Number.isSafeInteger(release.fencingToken) && compareGeneration(release, winner) > 0) continue;
      }
      await rm(path.join(paths.releases, entry.name), { force: true });
      removedReleases = true;
    }
    if (removedLeases) await syncDirectory(paths.leases, "lock-lease-prune-directory-fsync");
    if (removedSuccessors) await syncDirectory(paths.successors, "lock-successor-prune-directory-fsync");
    if (removedReleases) await syncDirectory(paths.releases, "lock-release-prune-directory-fsync");
  }

  async function stageSuccessor(paths, predecessorId, lease) {
    const temporaryPath = path.join(paths.state, `.lease-${process.pid}-${randomUUID()}.tmp`);
    const slotPath = path.join(paths.successors, `${predecessorId}.successor.json`);
    try {
      const stagedFile = await open(
        temporaryPath,
        fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL,
        PRIVATE_FILE_MODE
      );
      try {
        await stagedFile.writeFile(`${JSON.stringify(lease, null, 2)}\n`, "utf8");
        if (SUPPORTS_POSIX_MODES) await stagedFile.chmod(PRIVATE_FILE_MODE);
        await observedDurability("lock-staged-lease-file-fsync", () => stagedFile.sync());
      } finally {
        await stagedFile.close();
      }
      try {
        await link(temporaryPath, slotPath);
      } catch (error) {
        if (error?.code === "EEXIST") return false;
        throw error;
      }
      if (SUPPORTS_POSIX_MODES) await chmod(slotPath, PRIVATE_FILE_MODE);
      await syncDirectory(paths.successors, "lock-successor-slot-directory-fsync");
      const commitPath = path.join(paths.leases, leaseCommitName(lease));
      try {
        await link(temporaryPath, commitPath);
      } catch (error) {
        if (error?.code !== "EEXIST") throw error;
      }
      if (SUPPORTS_POSIX_MODES) await chmod(commitPath, PRIVATE_FILE_MODE);
      await syncDirectory(paths.leases, "lock-lease-commit-directory-fsync");
      return true;
    } finally {
      await rm(temporaryPath, { force: true });
      await syncDirectory(paths.state, "lock-staging-removal-directory-fsync");
    }
  }

  async function legacyArtifacts(key) {
    const legacyLockName = `${encodeURIComponent(key)}.lock.json`;
    const prefix = `${legacyLockName}.takeover-`;
    return (await readdir(rootDir, { withFileTypes: true }))
      .filter(entry => (
        entry.name === legacyLockName
        || entry.name === `${legacyLockName}.fence.log`
        || entry.name.startsWith(prefix)
      ))
      .map(entry => entry.name);
  }

  async function readUpgradeMarker(paths) {
    let marker;
    try {
      marker = await readPrivateJson(paths.upgradeMarker);
    } catch (error) {
      if (error?.code === "ENOENT") return null;
      throw error;
    }
    if (
      marker?.kind !== UPGRADE_MARKER.kind
      || marker?.version !== UPGRADE_MARKER.version
      || marker?.mixedVersionPolicy !== UPGRADE_MARKER.mixedVersionPolicy
    ) {
      throw leaseError("lease-upgrade-marker-corrupt", "The durable lock upgrade marker is invalid.");
    }
    return marker;
  }

  async function enforceUpgradeBoundary(key, paths) {
    if (!await readUpgradeMarker(paths)) {
      throw leaseError("lease-upgrade-incomplete", "The stop-the-world lock upgrade was not completed.");
    }
    const artifacts = await legacyArtifacts(key);
    if (artifacts.length) {
      throw leaseError(
        "legacy-lock-writer-detected",
        "Legacy artifacts reappeared after the lock upgrade was completed; all old processes must be stopped."
      );
    }
  }

  async function migrateLegacyState(key, paths) {
    if (await readUpgradeMarker(paths)) {
      await enforceUpgradeBoundary(key, paths);
      return;
    }
    const legacyLockPath = path.join(rootDir, `${encodeURIComponent(key)}.lock.json`);
    const legacyFencePath = `${legacyLockPath}.fence.log`;
    let legacyLease = null;
    let legacyFenceIds = [];
    try {
      legacyLease = await readPrivateJson(legacyLockPath);
    } catch (error) {
      if (error?.code !== "ENOENT") throw error;
    }
    try {
      legacyFenceIds = (await readPrivateText(legacyFencePath)).split("\n").filter(Boolean);
      if (!legacyFenceIds.every(id => UUID.test(id))) {
        throw leaseError("lease-fence-corrupt", "The existing lease fencing journal is damaged.");
      }
    } catch (error) {
      if (error?.code !== "ENOENT") throw error;
    }

    const validatedLegacy = legacyLease ? validateLegacyLease(key, legacyLease) : null;
    let legacyToken = validatedLegacy?.fencingToken ?? 0;
    const highWater = Math.max(legacyFenceIds.length, legacyToken);
    if (highWater > 0) {
      const existingHighWater = (await fenceMarkers(paths))[0]?.token ?? 0;
      if (existingHighWater < highWater) {
        const markerLeaseId = (legacyFenceIds[highWater - 1] || validatedLegacy?.leaseId || randomUUID()).toLowerCase();
        await durableWriteExclusive(
          path.join(paths.fences, `${padToken(highWater)}-${markerLeaseId}.fence`),
          "",
          "lock-legacy-fence-marker"
        );
      }
    }

    let migratedLegacy = validatedLegacy;
    if (validatedLegacy && validatedLegacy.leaseId === null) {
      const existingHighWater = (await fenceMarkers(paths))[0]?.token ?? 0;
      // API 1.0 had no prior fence namespace, so its deterministic migration
      // generation is always 1. A parallel upgrader may already have advanced
      // the new high-water; that later current lease must then compare > 1
      // instead of being mistaken for an equal-token migration conflict.
      legacyToken = 1;
      const leaseId = deterministicLegacyLeaseId(validatedLegacy);
      if (existingHighWater === 0) {
        await durableWriteExclusive(
          path.join(paths.fences, `${padToken(legacyToken)}-${leaseId}.fence`),
          "",
          "lock-v1-migration-fence-marker"
        );
      }
      migratedLegacy = { ...validatedLegacy, leaseId, fencingToken: legacyToken };
    }

    if (
      migratedLegacy
      && !await currentLease(paths)
    ) {
      await stageSuccessor(paths, "genesis", migratedLegacy);
      await recoverSuccessors(paths);
    }

    const migratedCurrent = await currentLease(paths);
    const legacySafelyRepresented = !migratedLegacy || (
      migratedCurrent?.leaseId === migratedLegacy.leaseId
      && migratedCurrent?.fencingToken === migratedLegacy.fencingToken
    ) || migratedCurrent?.fencingToken > migratedLegacy.fencingToken;
    if (!legacySafelyRepresented) {
      throw leaseError("lease-migration-incomplete", "The existing lease state could not be taken over safely.");
    }

    await rm(legacyLockPath, { force: true });
    await rm(legacyFencePath, { force: true });
    const legacyPrefix = `${path.basename(legacyLockPath)}.takeover-`;
    for (const entry of await readdir(rootDir, { withFileTypes: true })) {
      if (entry.name.startsWith(legacyPrefix)) {
        await rm(path.join(rootDir, entry.name), { recursive: true, force: true });
      }
    }
    if (migratedCurrent) await pruneLeaseState(paths, migratedCurrent);
    await pruneFenceMarkers(paths);
    // Sync unconditionally: a stopped legacy writer may have raced between the
    // initial read and the idempotent removals, so existence observed earlier
    // is not a sufficient durability signal for this namespace transition.
    await syncDirectory(rootDir, "lock-legacy-removal-directory-fsync");
    await durableWriteExclusive(
      paths.upgradeMarker,
      `${JSON.stringify(UPGRADE_MARKER, null, 2)}\n`,
      "lock-upgrade-boundary-marker"
    );
    await enforceUpgradeBoundary(key, paths);
  }

  async function assertCurrentLease(paths, expectedLease, at = Date.now()) {
    await enforceUpgradeBoundary(expectedLease.key, paths);
    await recoverSuccessors(paths);
    const current = await currentLease(paths);
    const expiresAtMs = Date.parse(current?.expiresAt || "");
    if (
      current?.leaseId !== expectedLease.leaseId
      || current?.fencingToken !== expectedLease.fencingToken
      || await released(paths, current)
      || !Number.isFinite(expiresAtMs)
      || expiresAtMs <= instantMs(at, "at")
    ) {
      throw leaseError("lease-fenced", "The collection run lock has expired, was released, or was taken over by a newer run.");
    }
    return true;
  }

  async function releaseIfOwner(paths, lease) {
    await enforceUpgradeBoundary(lease.key, paths);
    await recoverSuccessors(paths);
    const current = await currentLease(paths);
    if (current?.leaseId !== lease.leaseId || current?.fencingToken !== lease.fencingToken) return;
    await durableWriteExclusive(
      path.join(paths.releases, releaseMarkerName(lease)),
      "released\n",
      "lock-release-marker"
    );
  }

  function leaseHandle(paths, lease) {
    return Object.freeze({
      key: lease.key,
      leaseId: lease.leaseId,
      fencingToken: lease.fencingToken,
      assertCurrent: at => assertCurrentLease(paths, lease, at),
      release: () => releaseIfOwner(paths, lease)
    });
  }

  async function acquire(key, { ownerId, ttlMs, at } = {}) {
    if (typeof key !== "string" || !key.trim()) throw new TypeError("The lock key must not be empty.");
    if (typeof ownerId !== "string" || !ownerId.trim()) throw new TypeError("ownerId must not be empty.");
    if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0) throw new TypeError("ttlMs must be a positive integer.");
    const nowMs = instantMs(at ?? Date.now(), "at");
    const paths = keyPaths(key);
    await ensureKeyState(paths);
    await cleanupStaleStaging(paths);
    await migrateLegacyState(key, paths);
    await recoverSuccessors(paths);

    let current = await currentLease(paths);
    let currentExpiresAt = Date.parse(current?.expiresAt || "");
    if (current && !await released(paths, current) && Number.isFinite(currentExpiresAt) && currentExpiresAt > nowMs) {
      await pruneLeaseState(paths, current);
      await pruneFenceMarkers(paths);
      return null;
    }

    const leaseId = randomUUID();
    const fencingToken = await allocateFencingToken(paths, leaseId);
    current = await currentLease(paths);
    currentExpiresAt = Date.parse(current?.expiresAt || "");
    if (current && !await released(paths, current) && Number.isFinite(currentExpiresAt) && currentExpiresAt > nowMs) {
      await pruneLeaseState(paths, current);
      await pruneFenceMarkers(paths);
      return null;
    }

    const lease = {
      key,
      ownerId,
      leaseId,
      fencingToken,
      acquiredAt: new Date(nowMs).toISOString(),
      expiresAt: new Date(nowMs + ttlMs).toISOString()
    };
    const predecessorId = current?.leaseId ?? "genesis";
    if (!await stageSuccessor(paths, predecessorId, lease)) {
      await pruneFenceMarkers(paths);
      return null;
    }

    await recoverSuccessors(paths);
    const winner = await currentLease(paths);
    if (winner?.leaseId !== leaseId || winner?.fencingToken !== fencingToken) {
      await rm(path.join(paths.leases, leaseCommitName(lease)), { force: true });
      await syncDirectory(paths.leases, "lock-losing-lease-removal-directory-fsync");
      await pruneFenceMarkers(paths);
      return null;
    }
    await pruneLeaseState(paths, winner);
    await pruneFenceMarkers(paths);
    return leaseHandle(paths, lease);
  }

  return Object.freeze({ apiVersion: FILE_LEASE_LOCK_API_VERSION, acquire });
}

export default createFileLeaseLock;

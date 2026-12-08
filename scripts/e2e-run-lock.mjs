import { randomUUID } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync
} from "node:fs";
import { dirname, join, resolve } from "node:path";

export const E2E_RUN_LOCK_KIND = "defender-xdr-rbac-studio-e2e-run-lock";
export const E2E_RUN_LOCK_SCHEMA_VERSION = 1;
export const E2E_RUN_LOCK_OWNER_FILE = "owner.json";
export const DEFAULT_E2E_RUN_LOCK_STALE_AFTER_MS = 60_000;
export const DEFAULT_E2E_RUN_LOCK_HEARTBEAT_INTERVAL_MS = 5_000;

const OWNER_KEYS = Object.freeze([
  "acquiredAt",
  "heartbeatAt",
  "kind",
  "pid",
  "schemaVersion",
  "token",
  "worktreeRoot"
]);
const SAFE_TOKEN = /^[A-Za-z0-9._-]{8,128}$/u;

export class E2eRunLockError extends Error {
  constructor(code, message, options = {}) {
    super(message, options.cause ? { cause: options.cause } : undefined);
    this.name = "E2eRunLockError";
    this.code = code;
    this.details = options.details ?? null;
  }
}

function sameKeys(value, expected) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const keys = Object.keys(value).sort();
  return keys.length === expected.length && keys.every((key, index) => key === expected[index]);
}

function canonicalWorktreeRoot(worktreeRoot) {
  if (typeof worktreeRoot !== "string" || worktreeRoot.trim() === "") {
    throw new TypeError("E2E worktree root must be a non-empty string");
  }
  const canonical = realpathSync(resolve(worktreeRoot));
  if (!statSync(canonical).isDirectory()) throw new TypeError("E2E worktree root must be a directory");
  return canonical;
}

function timestamp(now) {
  const value = now();
  if (!Number.isFinite(value)) throw new TypeError("E2E lock clock must return finite epoch milliseconds");
  return new Date(value).toISOString();
}

function parseTimestamp(value) {
  if (typeof value !== "string") return null;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) && new Date(parsed).toISOString() === value ? parsed : null;
}

function normalizePositiveInteger(name, value, { allowZero = false } = {}) {
  if (!Number.isSafeInteger(value) || value < (allowZero ? 0 : 1)) {
    throw new TypeError(`${name} must be ${allowZero ? "a non-negative" : "a positive"} safe integer`);
  }
  return value;
}

function normalizeToken(tokenFactory) {
  if (typeof tokenFactory !== "function") throw new TypeError("E2E lock tokenFactory must be a function");
  const token = tokenFactory();
  if (typeof token !== "string" || !SAFE_TOKEN.test(token)) {
    throw new TypeError("E2E lock tokenFactory must return 8 to 128 safe path characters");
  }
  return token;
}

function defaultIsProcessAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid < 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    if (error?.code === "ESRCH") return false;
    // EPERM proves that a process exists even when it is owned by another user.
    // Unknown probe errors fail closed so a possibly live E2E run is not reaped.
    return true;
  }
}

function validOwner(value, worktreeRoot) {
  return sameKeys(value, OWNER_KEYS)
    && value.kind === E2E_RUN_LOCK_KIND
    && value.schemaVersion === E2E_RUN_LOCK_SCHEMA_VERSION
    && typeof value.token === "string"
    && SAFE_TOKEN.test(value.token)
    && Number.isSafeInteger(value.pid)
    && value.pid > 0
    && value.worktreeRoot === worktreeRoot
    && parseTimestamp(value.acquiredAt) !== null
    && parseTimestamp(value.heartbeatAt) !== null;
}

function readOwner(lockPath, worktreeRoot) {
  const ownerPath = join(lockPath, E2E_RUN_LOCK_OWNER_FILE);
  try {
    const parsed = JSON.parse(readFileSync(ownerPath, "utf8"));
    return validOwner(parsed, worktreeRoot)
      ? { state: "valid", owner: parsed, ownerPath }
      : { state: "invalid", owner: null, ownerPath };
  } catch (cause) {
    return {
      state: existsSync(ownerPath) ? "invalid" : "missing",
      owner: null,
      ownerPath,
      cause
    };
  }
}

function atomicWriteOwner(lockPath, owner) {
  const ownerPath = join(lockPath, E2E_RUN_LOCK_OWNER_FILE);
  const temporaryPath = join(lockPath, `.owner-${owner.token}.tmp`);
  try {
    writeFileSync(temporaryPath, `${JSON.stringify(owner, null, 2)}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
    renameSync(temporaryPath, ownerPath);
  } finally {
    rmSync(temporaryPath, { force: true });
  }
}

function existingLockStatus(lockPath, worktreeRoot, now, staleAfterMs, isProcessAlive) {
  const ownerResult = readOwner(lockPath, worktreeRoot);
  let fallbackTimestamp = 0;
  try {
    fallbackTimestamp = statSync(lockPath).mtimeMs;
  } catch (cause) {
    if (cause?.code === "ENOENT") return { state: "disappeared", ownerResult };
    throw new E2eRunLockError("e2e-lock-inspection-failed", "Could not inspect the existing E2E run lock", {
      cause,
      details: { lockPath }
    });
  }
  try {
    fallbackTimestamp = Math.max(fallbackTimestamp, statSync(ownerResult.ownerPath).mtimeMs);
  } catch {}

  const heartbeatTimestamp = ownerResult.state === "valid"
    ? parseTimestamp(ownerResult.owner.heartbeatAt)
    : fallbackTimestamp;
  const ageMs = Math.max(0, now() - heartbeatTimestamp);
  const ownerAlive = ownerResult.state === "valid" && isProcessAlive(ownerResult.owner.pid) === true;
  return {
    state: ageMs > staleAfterMs && !ownerAlive ? "stale" : "active",
    ownerResult,
    ageMs,
    ownerAlive
  };
}

function quarantineAndRemove(lockPath, suffix) {
  const quarantinePath = `${lockPath}.${suffix}`;
  try {
    renameSync(lockPath, quarantinePath);
  } catch (cause) {
    if (cause?.code === "ENOENT" || cause?.code === "EEXIST") return false;
    throw new E2eRunLockError("e2e-lock-reclaim-failed", "Could not quarantine an obsolete E2E run lock", {
      cause,
      details: { lockPath }
    });
  }
  try {
    rmSync(quarantinePath, { recursive: true, force: true });
  } catch (cause) {
    throw new E2eRunLockError("e2e-lock-cleanup-failed", "Could not remove a quarantined E2E run lock", {
      cause,
      details: { lockPath, quarantinePath }
    });
  }
  return true;
}

export function resolveE2eRunLockPath(worktreeRoot) {
  return join(canonicalWorktreeRoot(worktreeRoot), "artifacts", ".e2e-run.lock");
}

/**
 * Acquires a fail-fast, per-worktree E2E lease. The directory creation is the
 * atomic ownership boundary. Heartbeats are advisory freshness evidence, while
 * a live owner PID always vetoes stale recovery.
 */
export function acquireE2eRunLock(options = {}) {
  const worktreeRoot = canonicalWorktreeRoot(options.worktreeRoot);
  const lockPath = join(worktreeRoot, "artifacts", ".e2e-run.lock");
  const ownerPid = normalizePositiveInteger("E2E lock pid", options.pid ?? process.pid);
  const staleAfterMs = normalizePositiveInteger(
    "E2E lock staleAfterMs",
    options.staleAfterMs ?? DEFAULT_E2E_RUN_LOCK_STALE_AFTER_MS
  );
  const heartbeatIntervalMs = normalizePositiveInteger(
    "E2E lock heartbeatIntervalMs",
    options.heartbeatIntervalMs ?? DEFAULT_E2E_RUN_LOCK_HEARTBEAT_INTERVAL_MS,
    { allowZero: true }
  );
  if (heartbeatIntervalMs >= staleAfterMs) {
    throw new TypeError("E2E lock heartbeatIntervalMs must be smaller than staleAfterMs");
  }
  const now = options.now ?? Date.now;
  if (typeof now !== "function") throw new TypeError("E2E lock now must be a function");
  const isProcessAlive = options.isProcessAlive ?? defaultIsProcessAlive;
  if (typeof isProcessAlive !== "function") throw new TypeError("E2E lock isProcessAlive must be a function");
  const tokenFactory = options.tokenFactory ?? randomUUID;
  const token = normalizeToken(tokenFactory);
  mkdirSync(dirname(lockPath), { recursive: true, mode: 0o700 });

  let acquired = false;
  for (let attempt = 0; attempt < 8 && !acquired; attempt += 1) {
    try {
      mkdirSync(lockPath, { mode: 0o700 });
      acquired = true;
    } catch (cause) {
      if (cause?.code !== "EEXIST") {
        throw new E2eRunLockError("e2e-lock-acquire-failed", "Could not create the E2E run lock", {
          cause,
          details: { lockPath }
        });
      }
      const status = existingLockStatus(lockPath, worktreeRoot, now, staleAfterMs, isProcessAlive);
      if (status.state === "disappeared") continue;
      if (status.state === "active") {
        const owner = status.ownerResult.owner;
        const identity = owner ? `pid ${owner.pid}, acquired ${owner.acquiredAt}` : "owner initialization in progress";
        throw new E2eRunLockError(
          "e2e-run-active",
          `Another E2E run is active for this worktree (${identity})`,
          {
            details: {
              lockPath,
              worktreeRoot,
              owner,
              ageMs: status.ageMs,
              ownerAlive: status.ownerAlive
            }
          }
        );
      }
      quarantineAndRemove(lockPath, `stale-${token}-${attempt}`);
    }
  }
  if (!acquired) {
    throw new E2eRunLockError("e2e-lock-raced", "The E2E run lock changed repeatedly during acquisition", {
      details: { lockPath, worktreeRoot }
    });
  }

  let owner;
  try {
    const acquiredAt = timestamp(now);
    owner = {
      acquiredAt,
      heartbeatAt: acquiredAt,
      kind: E2E_RUN_LOCK_KIND,
      pid: ownerPid,
      schemaVersion: E2E_RUN_LOCK_SCHEMA_VERSION,
      token,
      worktreeRoot
    };
    atomicWriteOwner(lockPath, owner);
  } catch (cause) {
    try { quarantineAndRemove(lockPath, `failed-${token}`); } catch {}
    throw new E2eRunLockError("e2e-lock-owner-write-failed", "Could not publish E2E lock ownership", {
      cause,
      details: { lockPath, worktreeRoot }
    });
  }

  let released = false;
  let heartbeatError = null;
  let heartbeatTimer = null;

  const heartbeat = () => {
    if (released) throw new E2eRunLockError("e2e-lock-released", "Cannot heartbeat a released E2E run lock");
    const current = readOwner(lockPath, worktreeRoot);
    if (current.state !== "valid" || current.owner.token !== token) {
      throw new E2eRunLockError("e2e-lock-ownership-lost", "E2E lock ownership changed before heartbeat", {
        details: { lockPath, expectedToken: token, actualToken: current.owner?.token ?? null }
      });
    }
    owner = { ...owner, heartbeatAt: timestamp(now) };
    atomicWriteOwner(lockPath, owner);
    return { ...owner };
  };

  if (heartbeatIntervalMs > 0) {
    heartbeatTimer = setInterval(() => {
      try {
        heartbeat();
      } catch (error) {
        heartbeatError = error;
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
      }
    }, heartbeatIntervalMs);
    heartbeatTimer.unref?.();
  }

  const release = () => {
    if (released) return { status: "already-released", lockPath };
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
    const current = readOwner(lockPath, worktreeRoot);
    if (current.state !== "valid" || current.owner.token !== token) {
      throw new E2eRunLockError("e2e-lock-ownership-lost", "E2E lock ownership changed before release", {
        details: { lockPath, expectedToken: token, actualToken: current.owner?.token ?? null }
      });
    }
    if (!quarantineAndRemove(lockPath, `released-${token}`)) {
      throw new E2eRunLockError("e2e-lock-release-raced", "The E2E run lock changed during release", {
        details: { lockPath, expectedToken: token }
      });
    }
    released = true;
    return { status: "released", lockPath };
  };

  return Object.freeze({
    lockPath,
    token,
    worktreeRoot,
    get owner() { return { ...owner }; },
    heartbeat,
    assertHealthy() {
      if (heartbeatError) throw heartbeatError;
      if (released) throw new E2eRunLockError("e2e-lock-released", "The E2E run lock was already released");
      return true;
    },
    release
  });
}

export async function withE2eRunLock(options, operation) {
  if (typeof operation !== "function") throw new TypeError("withE2eRunLock requires an operation function");
  const lease = acquireE2eRunLock(options);
  try {
    return await operation(lease);
  } finally {
    lease.release();
  }
}

export default Object.freeze({
  E2eRunLockError,
  acquireE2eRunLock,
  resolveE2eRunLockPath,
  withE2eRunLock
});

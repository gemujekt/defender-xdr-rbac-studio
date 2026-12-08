import assert from "node:assert/strict";
import { fork } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  acquireE2eRunLock,
  E2eRunLockError,
  E2E_RUN_LOCK_KIND,
  E2E_RUN_LOCK_OWNER_FILE,
  E2E_RUN_LOCK_SCHEMA_VERSION,
  resolveE2eRunLockPath,
  withE2eRunLock
} from "../scripts/e2e-run-lock.mjs";

const testFile = fileURLToPath(import.meta.url);

async function holdLockForParent(worktreeRoot) {
  const lease = acquireE2eRunLock({ worktreeRoot, staleAfterMs: 10_000, heartbeatIntervalMs: 250 });
  const release = () => {
    try {
      lease.release();
      process.send?.({ type: "released" });
      process.exitCode = 0;
    } catch (error) {
      process.send?.({ type: "error", message: error?.stack || String(error) });
      process.exitCode = 1;
    } finally {
      process.disconnect?.();
    }
  };
  process.once("message", message => {
    if (message?.type === "release") release();
  });
  process.once("disconnect", () => {
    if (existsSync(lease.lockPath)) {
      try { lease.release(); } catch {}
    }
  });
  process.send?.({ type: "locked", pid: process.pid, lockPath: lease.lockPath });
}

function waitForMessage(child, expectedType, timeoutMs = 5_000) {
  return new Promise((resolveMessage, rejectMessage) => {
    const timer = setTimeout(() => rejectMessage(new Error(`Timed out waiting for child message ${expectedType}`)), timeoutMs);
    const onMessage = message => {
      if (message?.type !== expectedType) return;
      clearTimeout(timer);
      child.off("exit", onExit);
      child.off("message", onMessage);
      resolveMessage(message);
    };
    const onExit = (code, signal) => {
      clearTimeout(timer);
      child.off("message", onMessage);
      rejectMessage(new Error(`Lock child exited before ${expectedType}: code=${code} signal=${signal}`));
    };
    child.on("message", onMessage);
    child.once("exit", onExit);
  });
}

function waitForExit(child, timeoutMs = 5_000) {
  return new Promise((resolveExit, rejectExit) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      resolveExit({ code: child.exitCode, signal: child.signalCode });
      return;
    }
    const timer = setTimeout(() => rejectExit(new Error("Timed out waiting for lock child exit")), timeoutMs);
    child.once("exit", (code, signal) => {
      clearTimeout(timer);
      resolveExit({ code, signal });
    });
  });
}

if (process.argv[2] === "--hold-lock") {
  await holdLockForParent(process.argv[3]);
} else {
  const temporaryRoot = mkdtempSync(join(tmpdir(), "defender-rbac-e2e-lock-test-"));
  try {
    const firstWorktree = join(temporaryRoot, "worktree-a");
    const secondWorktree = join(temporaryRoot, "worktree-b");
    mkdirSync(firstWorktree);
    mkdirSync(secondWorktree);

    // Acquisition is an atomic directory claim scoped to the canonical
    // worktree, and publishes a strict owner record before returning.
    let acquisitionClock = Date.parse("2026-07-20T07:00:00.000Z");
    const acquired = acquireE2eRunLock({
      worktreeRoot: firstWorktree,
      staleAfterMs: 10_000,
      heartbeatIntervalMs: 0,
      now: () => acquisitionClock,
      tokenFactory: () => "acquired-token-0001"
    });
    assert.equal(acquired.lockPath, resolveE2eRunLockPath(firstWorktree));
    assert.notEqual(acquired.lockPath, resolveE2eRunLockPath(secondWorktree));
    const owner = JSON.parse(readFileSync(join(acquired.lockPath, E2E_RUN_LOCK_OWNER_FILE), "utf8"));
    assert.equal(owner.kind, E2E_RUN_LOCK_KIND);
    assert.equal(owner.schemaVersion, E2E_RUN_LOCK_SCHEMA_VERSION);
    assert.equal(owner.token, acquired.token);
    assert.equal(owner.pid, process.pid);
    assert.equal(owner.worktreeRoot, realpathSync(firstWorktree));
    acquisitionClock += 1_000;
    assert.equal(acquired.heartbeat().heartbeatAt, "2026-07-20T07:00:01.000Z");
    assert.equal(acquired.release().status, "released");
    assert.equal(acquired.release().status, "already-released");
    assert.equal(existsSync(acquired.lockPath), false);

    const publicationFailureWorktree = join(temporaryRoot, "publication-failure-worktree");
    mkdirSync(publicationFailureWorktree);
    assert.throws(
      () => acquireE2eRunLock({
        worktreeRoot: publicationFailureWorktree,
        heartbeatIntervalMs: 0,
        now: () => Number.NaN,
        tokenFactory: () => "failed-owner-token-0001"
      }),
      error => error instanceof E2eRunLockError && error.code === "e2e-lock-owner-write-failed"
    );
    assert.equal(existsSync(resolveE2eRunLockPath(publicationFailureWorktree)), false);

    // A real second process owns this lock. Contention must fail immediately
    // before any caller could start a build or Playwright process.
    const activeWorktree = join(temporaryRoot, "active-worktree");
    mkdirSync(activeWorktree);
    const child = fork(testFile, ["--hold-lock", activeWorktree], {
      stdio: ["ignore", "pipe", "pipe", "ipc"]
    });
    let childStderr = "";
    child.stderr.on("data", chunk => { childStderr += chunk.toString(); });
    try {
      const locked = await waitForMessage(child, "locked");
      assert.equal(locked.pid, child.pid);
      assert.throws(
        () => acquireE2eRunLock({ worktreeRoot: activeWorktree, heartbeatIntervalMs: 0 }),
        error => error instanceof E2eRunLockError
          && error.code === "e2e-run-active"
          && error.details?.owner?.pid === child.pid
          && error.details?.ownerAlive === true
      );
      child.send({ type: "release" });
      await waitForMessage(child, "released");
      const childExit = await waitForExit(child);
      assert.equal(childExit.code, 0, childStderr);
      assert.equal(existsSync(resolveE2eRunLockPath(activeWorktree)), false);
    } finally {
      if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
    }

    // A dead owner with an expired heartbeat is atomically quarantined. The
    // successful contender publishes a new token and removes the quarantine.
    const staleWorktree = join(temporaryRoot, "stale-worktree");
    mkdirSync(staleWorktree);
    const staleLockPath = resolveE2eRunLockPath(staleWorktree);
    mkdirSync(staleLockPath, { recursive: true });
    const staleTimestamp = "2026-07-20T08:00:00.000Z";
    writeFileSync(join(staleLockPath, E2E_RUN_LOCK_OWNER_FILE), `${JSON.stringify({
      acquiredAt: staleTimestamp,
      heartbeatAt: staleTimestamp,
      kind: E2E_RUN_LOCK_KIND,
      pid: 2_000_000_000,
      schemaVersion: E2E_RUN_LOCK_SCHEMA_VERSION,
      token: "obsolete-token-0001",
      worktreeRoot: realpathSync(staleWorktree)
    }, null, 2)}\n`);
    const recovered = acquireE2eRunLock({
      worktreeRoot: staleWorktree,
      staleAfterMs: 1_000,
      heartbeatIntervalMs: 0,
      now: () => Date.parse("2026-07-20T08:02:00.000Z"),
      isProcessAlive: () => false,
      tokenFactory: () => "recovered-token-0001"
    });
    const recoveredOwner = JSON.parse(readFileSync(join(recovered.lockPath, E2E_RUN_LOCK_OWNER_FILE), "utf8"));
    assert.equal(recoveredOwner.token, "recovered-token-0001");
    assert.deepEqual(readdirSync(dirname(recovered.lockPath)).filter(name => name.startsWith(".e2e-run.lock.")), []);
    recovered.release();

    // Cleanup is guaranteed even when the guarded operation rejects.
    const cleanupWorktree = join(temporaryRoot, "cleanup-worktree");
    mkdirSync(cleanupWorktree);
    const operationFailure = new Error("guarded E2E operation failed");
    await assert.rejects(
      withE2eRunLock(
        {
          worktreeRoot: cleanupWorktree,
          staleAfterMs: 10_000,
          heartbeatIntervalMs: 0,
          tokenFactory: () => "cleanup-token-0001"
        },
        async lease => {
          assert.equal(existsSync(lease.lockPath), true);
          throw operationFailure;
        }
      ),
      error => error === operationFailure
    );
    assert.equal(existsSync(resolveE2eRunLockPath(cleanupWorktree)), false);

    console.log("e2e run lock tests passed");
  } finally {
    rmSync(temporaryRoot, { recursive: true, force: true });
  }
}

import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { acquireE2eRunLock, E2eRunLockError } from "./e2e-run-lock.mjs";

const scriptDirectory = dirname(fileURLToPath(import.meta.url));
const projectRoot = resolve(scriptDirectory, "..");
const buildScript = resolve(scriptDirectory, "build.mjs");
const playwrightCli = createRequire(import.meta.url).resolve("@playwright/test/cli");
const signalExitCodes = Object.freeze({ SIGINT: 130, SIGTERM: 143 });

function childExitCode(code, signal) {
  if (Number.isInteger(code)) return code;
  return signalExitCodes[signal] ?? 1;
}

export async function runPlaywrightE2e(playwrightArguments = process.argv.slice(2), options = {}) {
  if (!Array.isArray(playwrightArguments) || playwrightArguments.some(argument => typeof argument !== "string")) {
    throw new TypeError("Playwright arguments must be an array of strings");
  }
  const root = options.projectRoot ?? projectRoot;
  const lock = acquireE2eRunLock({ ...(options.lockOptions ?? {}), worktreeRoot: root });
  let activeChild = null;
  let requestedSignal = null;

  const handleSignal = signal => {
    requestedSignal ??= signal;
    if (activeChild && activeChild.exitCode === null && activeChild.signalCode === null) {
      try { activeChild.kill(signal); } catch {}
    }
  };
  const signalHandlers = Object.fromEntries(
    Object.keys(signalExitCodes).map(signal => [signal, () => handleSignal(signal)])
  );
  for (const [signal, handler] of Object.entries(signalHandlers)) process.on(signal, handler);

  const runChild = (entryPoint, arguments_) => new Promise((resolveChild, rejectChild) => {
    if (requestedSignal) {
      resolveChild(signalExitCodes[requestedSignal] ?? 1);
      return;
    }
    const child = spawn(process.execPath, [entryPoint, ...arguments_], {
      cwd: root,
      env: process.env,
      stdio: "inherit",
      windowsHide: true
    });
    activeChild = child;
    let settled = false;
    child.once("error", error => {
      if (settled) return;
      settled = true;
      activeChild = null;
      rejectChild(error);
    });
    child.once("close", (code, signal) => {
      if (settled) return;
      settled = true;
      activeChild = null;
      resolveChild(childExitCode(code, signal));
    });
  });

  try {
    console.log(`E2E run lock acquired for ${lock.worktreeRoot} (pid ${process.pid}).`);
    const buildStatus = await runChild(buildScript, []);
    lock.assertHealthy();
    if (buildStatus !== 0) return buildStatus;
    const testStatus = await runChild(playwrightCli, ["test", ...playwrightArguments]);
    lock.assertHealthy();
    return requestedSignal ? signalExitCodes[requestedSignal] ?? testStatus : testStatus;
  } finally {
    for (const [signal, handler] of Object.entries(signalHandlers)) process.off(signal, handler);
    lock.release();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = await runPlaywrightE2e();
  } catch (error) {
    if (error instanceof E2eRunLockError && error.code === "e2e-run-active") {
      console.error(`E2E run blocked before build: ${error.message}`);
    } else {
      console.error(error?.stack || error);
    }
    process.exitCode = 1;
  }
}

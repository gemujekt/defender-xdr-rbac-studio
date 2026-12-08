// Local environment diagnosis for operators: `npm run doctor`.
//
// The setup guides list a dozen prerequisites across the deployment stages.
// This script checks the ones that break the documented commands on this
// machine and explains what to do next. It is
// read-only: it never installs anything, never touches a tenant, and probes
// the network only by trying to bind the local preview port on 127.0.0.1.
//
// Every probe is injectable so the unit suite can drive each verdict without
// depending on the machine that runs the tests.
import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { accessSync, constants, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDirectory = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_PROJECT_ROOT = resolve(scriptDirectory, "..");
export const PREVIEW_PORT = 8765;
export const SINGLE_FILE_BYTE_BUDGET = 2_800_000;
export const MINIMUM_POWERSHELL_VERSION = "7.4.0";
export const REQUIRED_PACKAGES = Object.freeze(["esbuild", "ajv", "ajv-formats", "@playwright/test"]);
export const BUILD_ARTIFACTS = Object.freeze(["index.html", "dist/site/index.html", "dist/defender-xdr-rbac-studio.html", "dist/SHA256SUMS"]);

export const STATUS = Object.freeze({ ok: "ok", notice: "notice", error: "error" });
const STATUS_ORDER = Object.freeze({ [STATUS.ok]: 0, [STATUS.notice]: 1, [STATUS.error]: 2 });
const STATUS_LABELS = Object.freeze({ [STATUS.ok]: "OK", [STATUS.notice]: "NOTICE", [STATUS.error]: "ERROR" });

const parseVersion = value => {
  const match = String(value ?? "").trim().match(/(\d+)\.(\d+)\.(\d+)/);
  return match ? match.slice(1, 4).map(Number) : null;
};
const compareVersions = (left, right) => {
  for (let index = 0; index < 3; index += 1) {
    if (left[index] !== right[index]) return left[index] < right[index] ? -1 : 1;
  }
  return 0;
};
const formatVersion = parts => parts.join(".");

function runCommand(command, args, { timeoutMs = 8000 } = {}) {
  try {
    const result = spawnSync(command, args, { encoding: "utf8", timeout: timeoutMs, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    if (result.error) return { available: false, code: result.error.code || "spawn-failed" };
    return { available: true, status: result.status, stdout: String(result.stdout || ""), stderr: String(result.stderr || "") };
  } catch (error) {
    return { available: false, code: error?.code || "spawn-failed" };
  }
}

function probePortAvailability(port, host = "127.0.0.1") {
  return new Promise(resolvePort => {
    const server = createServer();
    server.unref();
    server.once("error", error => resolvePort({ available: false, code: error?.code || "unknown" }));
    server.listen({ port, host, exclusive: true }, () => server.close(() => resolvePort({ available: true })));
  });
}

function probeWritableDirectory(directory) {
  try {
    if (!existsSync(directory)) return { exists: false, writable: false };
    accessSync(directory, constants.W_OK);
    const probe = mkdtempSync(join(directory, ".doctor-"));
    writeFileSync(join(probe, "probe"), "ok");
    rmSync(probe, { recursive: true, force: true });
    return { exists: true, writable: true };
  } catch (error) {
    return { exists: existsSync(directory), writable: false, code: error?.code || "unknown" };
  }
}

function playwrightBrowserCacheCandidates(env, home) {
  if (env.PLAYWRIGHT_BROWSERS_PATH && env.PLAYWRIGHT_BROWSERS_PATH !== "0") return [resolve(env.PLAYWRIGHT_BROWSERS_PATH)];
  const candidates = [];
  if (env.LOCALAPPDATA) candidates.push(join(env.LOCALAPPDATA, "ms-playwright"));
  candidates.push(join(home, "Library", "Caches", "ms-playwright"), join(home, ".cache", "ms-playwright"));
  return candidates;
}

export function createDefaultProbes({ projectRoot = DEFAULT_PROJECT_ROOT, env = process.env } = {}) {
  const require = createRequire(join(projectRoot, "package.json"));
  return {
    nodeVersion: () => process.versions.node,
    npmVersion: () => {
      const result = runCommand(process.platform === "win32" ? "npm.cmd" : "npm", ["--version"]);
      return result.available && result.status === 0 ? result.stdout.trim() : null;
    },
    packageResolvable: name => {
      try {
        require.resolve(`${name}/package.json`);
        return true;
      } catch {
        return false;
      }
    },
    fileStats: relativePath => {
      const path = join(projectRoot, relativePath);
      return existsSync(path) ? { exists: true, bytes: statSync(path).size } : { exists: false, bytes: 0 };
    },
    portAvailable: port => probePortAvailability(port),
    writableDirectory: relativePath => probeWritableDirectory(join(projectRoot, relativePath)),
    jsonFileCount: relativePath => {
      const path = join(projectRoot, relativePath);
      if (!existsSync(path)) return null;
      return readdirSync(path).filter(name => name.toLowerCase().endsWith(".json")).length;
    },
    powershellVersion: () => {
      const result = runCommand("pwsh", ["-NoLogo", "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"]);
      return result.available && result.status === 0 ? result.stdout.trim() : null;
    },
    popplerAvailable: () => {
      const info = runCommand("pdfinfo", ["-v"]);
      const raster = runCommand("pdftoppm", ["-v"]);
      return info.available && raster.available;
    },
    gitHead: () => {
      const result = runCommand("git", ["-C", projectRoot, "rev-parse", "--short", "HEAD"]);
      return result.available && result.status === 0 ? result.stdout.trim() : null;
    },
    playwrightBrowserInstalled: () => playwrightBrowserCacheCandidates(env, homedir()).some(directory => {
      if (!existsSync(directory)) return false;
      try {
        return readdirSync(directory).some(name => /^chromium(?:_headless_shell)?-\d+/i.test(name));
      } catch {
        return false;
      }
    })
  };
}

function readReferenceVersions(projectRoot) {
  const nodeVersionFile = join(projectRoot, ".node-version");
  const packageDocument = JSON.parse(readFileSync(join(projectRoot, "package.json"), "utf8"));
  const referenceNode = existsSync(nodeVersionFile) ? readFileSync(nodeVersionFile, "utf8").trim() : "24.14.1";
  const packageManager = String(packageDocument.packageManager || "npm@11.11.0");
  return { referenceNode, referenceNpm: packageManager.replace(/^npm@/, "") };
}

const finding = (id, status, label, detail, advice = null) => ({ id, status, label, detail, advice });

export async function runEnvironmentChecks({ projectRoot = DEFAULT_PROJECT_ROOT, probes = createDefaultProbes({ projectRoot }) } = {}) {
  const { referenceNode, referenceNpm } = readReferenceVersions(projectRoot);
  const findings = [];

  const nodeVersion = parseVersion(probes.nodeVersion());
  const referenceNodeVersion = parseVersion(referenceNode) || [20, 19, 4];
  if (!nodeVersion) {
    findings.push(finding("node", STATUS.error, "Node.js", "The Node.js version could not be determined.", `Install Node.js ${referenceNode}.`));
  } else if (nodeVersion[0] < referenceNodeVersion[0] || (nodeVersion[0] === referenceNodeVersion[0] && compareVersions(nodeVersion, referenceNodeVersion) < 0)) {
    findings.push(finding("node", STATUS.error, "Node.js", `Version ${formatVersion(nodeVersion)} is older than the minimum version ${referenceNode}.`, `Install Node.js ${referenceNode} or a newer version of the ${referenceNodeVersion[0]} series.`));
  } else if (nodeVersion[0] !== referenceNodeVersion[0]) {
    findings.push(finding("node", STATUS.notice, "Node.js", `Version ${formatVersion(nodeVersion)} differs from the reference series ${referenceNodeVersion[0]}.`, `Use Node.js ${referenceNode} for reproducible builds; other series are not part of the validated baseline.`));
  } else {
    findings.push(finding("node", STATUS.ok, "Node.js", `Version ${formatVersion(nodeVersion)}${compareVersions(nodeVersion, referenceNodeVersion) === 0 ? " matches the reference" : ` satisfies the reference ${referenceNode}`}.`));
  }

  const npmVersionText = probes.npmVersion();
  const npmVersion = parseVersion(npmVersionText);
  if (!npmVersion) {
    findings.push(finding("npm", STATUS.error, "npm", "npm cannot be invoked.", "Install Node.js including npm; the commands in the guide require npm."));
  } else if (compareVersions(npmVersion, parseVersion(referenceNpm) || [11, 11, 0]) === 0) {
    findings.push(finding("npm", STATUS.ok, "npm", `Version ${formatVersion(npmVersion)} matches the reference.`));
  } else {
    findings.push(finding("npm", STATUS.notice, "npm", `Version ${formatVersion(npmVersion)} differs from the reference ${referenceNpm}.`, `For reproducible deliveries use \`npm install -g npm@${referenceNpm}\` or Corepack; for local operation the installed version is usually sufficient.`));
  }

  const missingPackages = REQUIRED_PACKAGES.filter(name => !probes.packageResolvable(name));
  findings.push(missingPackages.length
    ? finding("dependencies", STATUS.error, "Project dependencies", `Cannot be resolved: ${missingPackages.join(", ")}.`, "Run `npm ci` in the project directory.")
    : finding("dependencies", STATUS.ok, "Project dependencies", `All ${REQUIRED_PACKAGES.length} checked packages are installed.`));

  const artifactStats = BUILD_ARTIFACTS.map(path => ({ path, ...probes.fileStats(path) }));
  const missingArtifacts = artifactStats.filter(item => !item.exists).map(item => item.path);
  const oversizedArtifacts = artifactStats.filter(item => item.exists && item.path.endsWith(".html") && item.bytes >= SINGLE_FILE_BYTE_BUDGET).map(item => item.path);
  if (missingArtifacts.length) {
    findings.push(finding("build", STATUS.notice, "Build artifacts", `Missing: ${missingArtifacts.join(", ")}.`, "Run `npm run build`; `npm run dev`, `npm run dev:live` and the delivery package need the generated files."));
  } else if (oversizedArtifacts.length) {
    findings.push(finding("build", STATUS.error, "Build artifacts", `Over the size budget of ${SINGLE_FILE_BYTE_BUDGET.toLocaleString("en-US")} bytes: ${oversizedArtifacts.join(", ")}.`, "Run `npm run build` again and check `npm run test:static`; the single file must not exceed the budget."));
  } else {
    const site = artifactStats.find(item => item.path === "dist/site/index.html");
    findings.push(finding("build", STATUS.ok, "Build artifacts", `All ${BUILD_ARTIFACTS.length} artifacts present; single file ${site.bytes.toLocaleString("en-US")} bytes.`));
  }

  const port = await probes.portAvailable(PREVIEW_PORT);
  findings.push(port.available
    ? finding("preview-port", STATUS.ok, `Port ${PREVIEW_PORT}`, "Free for `npm run dev` and `npm run dev:live`.")
    : finding("preview-port", STATUS.notice, `Port ${PREVIEW_PORT}`, `In use (${port.code || "unknown"}); the preview server cannot start there.`, `Stop the process using it or use, for example, \`node scripts/serve-static.mjs --port 8766 --root .\`.`));

  const varDirectory = probes.writableDirectory("var");
  if (!varDirectory.exists) {
    findings.push(finding("var-directory", STATUS.notice, "Working directory var/", "Does not exist yet.", "Created on the first run of `npm run dev:live`, `npm run sync:tenant` and the browser tests; the project directory must be writable for this."));
  } else if (!varDirectory.writable) {
    findings.push(finding("var-directory", STATUS.error, "Working directory var/", `Not writable (${varDirectory.code || "unknown"}).`, "Grant write access to `var/`; the collection service, live preview and test lock write there."));
  } else {
    findings.push(finding("var-directory", STATUS.ok, "Working directory var/", "Exists and is writable."));
  }

  const snapshotCount = probes.jsonFileCount("var/live-snapshots");
  findings.push(snapshotCount === null
    ? finding("live-snapshots", STATUS.notice, "Live preview var/live-snapshots/", "No directory exists.", "Only needed for `npm run dev:live`: place exporter output there so the tenant overview shows data.")
    : finding("live-snapshots", snapshotCount ? STATUS.ok : STATUS.notice, "Live preview var/live-snapshots/", `${snapshotCount} JSON file${snapshotCount === 1 ? "" : "s"} found.`, snapshotCount ? null : "For `npm run dev:live`, place at least one collector data state there."));

  const liveStore = probes.writableDirectory("var/live-store");
  findings.push(liveStore.exists
    ? finding("live-store", STATUS.ok, "Collection service store var/live-store/", liveStore.writable ? "Exists and is writable." : "Exists but is not writable.", liveStore.writable ? null : "Check write access; `npm run sync:tenant` publishes its data states there.")
    : finding("live-store", STATUS.notice, "Collection service store var/live-store/", "No store exists yet.", "Created by the first `npm run sync:tenant -- --once`; only required for stage 3."));

  const powershellVersion = parseVersion(probes.powershellVersion());
  if (!powershellVersion) {
    findings.push(finding("powershell", STATUS.notice, "PowerShell 7 (optional)", "`pwsh` cannot be invoked.", "Only required for the exporter `Export-DefenderRbacSnapshot.ps1`, the setup script `Initialize-DefenderRbacAccess.ps1` and `npm run test:powershell`; install PowerShell 7.4 or newer if data states are to be generated on this machine."));
  } else if (compareVersions(powershellVersion, parseVersion(MINIMUM_POWERSHELL_VERSION)) < 0) {
    findings.push(finding("powershell", STATUS.notice, "PowerShell 7 (optional)", `Version ${formatVersion(powershellVersion)} is below the validated minimum version ${MINIMUM_POWERSHELL_VERSION}.`, "Update PowerShell before using the exporter in production."));
  } else {
    findings.push(finding("powershell", STATUS.ok, "PowerShell 7 (optional)", `Version ${formatVersion(powershellVersion)} available.`));
  }

  findings.push(probes.popplerAvailable()
    ? finding("poppler", STATUS.ok, "Poppler (optional)", "`pdfinfo` and `pdftoppm` available.")
    : finding("poppler", STATUS.notice, "Poppler (optional)", "`pdfinfo` or `pdftoppm` is missing.", "Only required for `npm run manual:pdf:check` (raster check of the manual PDF)."));

  findings.push(probes.playwrightBrowserInstalled()
    ? finding("playwright-browsers", STATUS.ok, "Playwright browser (optional)", "Chromium is present in the Playwright cache.")
    : finding("playwright-browsers", STATUS.notice, "Playwright browser (optional)", "No Chromium found in the Playwright cache.", "Only required for `npm test` and `npm run test:e2e:*`: run `npx playwright install chromium`."));

  const gitHead = probes.gitHead();
  findings.push(gitHead
    ? finding("git", STATUS.ok, "Git (optional)", `Working revision ${gitHead}.`)
    : finding("git", STATUS.notice, "Git (optional)", "No Git revision detected.", "Only required for the delivery and release scripts; operation and tests run without Git."));

  const worst = findings.reduce((current, item) => (STATUS_ORDER[item.status] > STATUS_ORDER[current] ? item.status : current), STATUS.ok);
  // The report is meant to travel with support requests, so it carries no
  // absolute paths, host names or user names: only versions, verdicts and advice.
  return {
    schemaVersion: "1.0.0",
    checkedAt: new Date().toISOString(),
    platform: `${process.platform} ${process.arch}`,
    reference: { node: referenceNode, npm: referenceNpm, previewPort: PREVIEW_PORT, singleFileByteBudget: SINGLE_FILE_BYTE_BUDGET },
    summary: {
      status: worst,
      ok: findings.filter(item => item.status === STATUS.ok).length,
      notices: findings.filter(item => item.status === STATUS.notice).length,
      errors: findings.filter(item => item.status === STATUS.error).length
    },
    findings
  };
}

export function formatEnvironmentReport(report) {
  const lines = [
    `Environment diagnosis · Defender XDR Access Assurance Workbench · reference Node.js ${report.reference.node}, npm ${report.reference.npm}`,
    ""
  ];
  for (const item of report.findings) {
    lines.push(`[${STATUS_LABELS[item.status].padEnd(7)}] ${item.label}: ${item.detail}`);
    if (item.advice) lines.push(`          → ${item.advice}`);
  }
  lines.push("");
  const { ok, notices, errors, status } = report.summary;
  lines.push(`Result: ${ok} OK · ${notices} notice${notices === 1 ? "" : "s"} · ${errors} error${errors === 1 ? "" : "s"}`);
  lines.push(status === STATUS.error
    ? "At least one required prerequisite is missing. Fix the items marked ERROR before starting the application."
    : status === STATUS.notice
      ? "All required prerequisites are met. Notices concern optional tools or later stages."
      : "All checked prerequisites are met.");
  return `${lines.join("\n")}\n`;
}

function parseArguments(argv) {
  const options = { json: false, strict: false };
  for (const argument of argv) {
    if (argument === "--json") options.json = true;
    else if (argument === "--strict") options.strict = true;
    else if (argument === "--help" || argument === "-h") options.help = true;
    else throw new Error(`Unknown option: ${argument}`);
  }
  return options;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const options = parseArguments(process.argv.slice(2));
    if (options.help) {
      console.log("Usage: node scripts/check-environment.mjs [--json] [--strict]\n  --json    machine-readable output\n  --strict  treat notices as errors too (exit code 1)");
    } else {
      const report = await runEnvironmentChecks();
      process.stdout.write(options.json ? `${JSON.stringify(report, null, 2)}\n` : formatEnvironmentReport(report));
      const failed = report.summary.status === STATUS.error || (options.strict && report.summary.status === STATUS.notice);
      process.exitCode = failed ? 1 : 0;
    }
  } catch (error) {
    console.error(`Environment diagnosis failed: ${error.message}`);
    process.exitCode = 2;
  }
}

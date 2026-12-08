import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  BUILD_ARTIFACTS,
  PREVIEW_PORT,
  REQUIRED_PACKAGES,
  SINGLE_FILE_BYTE_BUDGET,
  STATUS,
  formatEnvironmentReport,
  runEnvironmentChecks
} from "../scripts/check-environment.mjs";

const repoRoot = join(fileURLToPath(new URL(".", import.meta.url)), "..");

const healthyProbes = () => ({
  nodeVersion: () => "24.14.1",
  npmVersion: () => "11.11.0",
  packageResolvable: () => true,
  fileStats: path => ({ exists: true, bytes: path.endsWith(".html") ? 1_842_000 : 512 }),
  portAvailable: async () => ({ available: true }),
  writableDirectory: () => ({ exists: true, writable: true }),
  jsonFileCount: () => 2,
  powershellVersion: () => "7.5.4",
  popplerAvailable: () => true,
  gitHead: () => "abc1234",
  playwrightBrowserInstalled: () => true
});

const findingById = (report, id) => {
  const item = report.findings.find(entry => entry.id === id);
  assert.ok(item, `finding ${id} must exist`);
  return item;
};

async function check(overrides = {}) {
  return runEnvironmentChecks({ projectRoot: repoRoot, probes: { ...healthyProbes(), ...overrides } });
}

// A fully equipped machine reports every check green and no advice.
{
  const report = await check();
  assert.equal(report.summary.status, STATUS.ok);
  assert.equal(report.summary.errors, 0);
  assert.equal(report.summary.notices, 0);
  assert.equal(report.summary.ok, report.findings.length);
  assert.ok(report.findings.every(item => item.advice === null), "green findings carry no advice");
  assert.equal(report.reference.node, "24.14.1");
  assert.equal(report.reference.previewPort, PREVIEW_PORT);
  assert.equal(report.reference.singleFileByteBudget, SINGLE_FILE_BYTE_BUDGET);
  const ids = report.findings.map(item => item.id);
  assert.deepEqual(ids, ["node", "npm", "dependencies", "build", "preview-port", "var-directory", "live-snapshots", "live-store", "powershell", "poppler", "playwright-browsers", "git"]);
  const text = formatEnvironmentReport(report);
  assert.match(text, /^Environment diagnosis · Defender XDR Access Assurance Workbench · reference Node\.js 24\.14\.1, npm 11\.11\.0/u);
  assert.match(text, /\[OK {5}\] Node\.js: Version 24\.14\.1 matches the reference\./u);
  assert.match(text, /Result: 12 OK · 0 notices · 0 errors/u);
  assert.match(text, /All checked prerequisites are met\./u);
  assert.doesNotMatch(text, /→/u, "no advice arrows without advice");
}

// Node.js: too old fails closed, a newer major is a notice, a newer patch of the reference major is fine.
{
  const tooOld = findingById(await check({ nodeVersion: () => "v18.20.4" }), "node");
  assert.equal(tooOld.status, STATUS.error);
  assert.match(tooOld.detail, /18\.20\.4 is older than the minimum version 24\.14\.1/u);
  const olderPatch = findingById(await check({ nodeVersion: () => "24.10.0" }), "node");
  assert.equal(olderPatch.status, STATUS.error);
  const newerMajor = findingById(await check({ nodeVersion: () => "26.1.0" }), "node");
  assert.equal(newerMajor.status, STATUS.notice);
  assert.match(newerMajor.detail, /differs from the reference series 24/u);
  const newerPatch = findingById(await check({ nodeVersion: () => "24.15.0" }), "node");
  assert.equal(newerPatch.status, STATUS.ok);
  assert.match(newerPatch.detail, /satisfies the reference 24\.14\.1/u);
  const unknown = findingById(await check({ nodeVersion: () => "" }), "node");
  assert.equal(unknown.status, STATUS.error);
}

// npm: missing is an error, a different version only a notice with the exact remedy.
{
  const missing = findingById(await check({ npmVersion: () => null }), "npm");
  assert.equal(missing.status, STATUS.error);
  const different = findingById(await check({ npmVersion: () => "10.9.2" }), "npm");
  assert.equal(different.status, STATUS.notice);
  assert.match(different.advice, /npm@11\.11\.0/u);
}

// Dependencies: every missing package is named and `npm ci` is the remedy.
{
  const report = await check({ packageResolvable: name => name !== "esbuild" && name !== "@playwright/test" });
  const item = findingById(report, "dependencies");
  assert.equal(item.status, STATUS.error);
  assert.match(item.detail, /esbuild, @playwright\/test/u);
  assert.match(item.advice, /npm ci/u);
  assert.equal(report.summary.status, STATUS.error);
  assert.match(formatEnvironmentReport(report), /At least one required prerequisite is missing/u);
  assert.ok(REQUIRED_PACKAGES.includes("esbuild"));
}

// Build artifacts: missing files ask for a build, an oversized single file fails closed.
{
  const missing = findingById(await check({ fileStats: path => ({ exists: path !== "dist/SHA256SUMS", bytes: 100 }) }), "build");
  assert.equal(missing.status, STATUS.notice);
  assert.match(missing.detail, /dist\/SHA256SUMS/u);
  assert.match(missing.advice, /npm run build/u);
  const oversized = findingById(await check({ fileStats: path => ({ exists: true, bytes: path === "index.html" ? SINGLE_FILE_BYTE_BUDGET : 10 }) }), "build");
  assert.equal(oversized.status, STATUS.error);
  assert.match(oversized.detail, /index\.html/u);
  assert.ok(BUILD_ARTIFACTS.includes("dist/defender-xdr-rbac-studio.html"));
}

// Preview port: a busy port explains the alternative instead of failing.
{
  const busy = findingById(await check({ portAvailable: async () => ({ available: false, code: "EADDRINUSE" }) }), "preview-port");
  assert.equal(busy.status, STATUS.notice);
  assert.match(busy.detail, /EADDRINUSE/u);
  assert.match(busy.advice, /--port 8766/u);
}

// Working directories: missing is a notice, unwritable is an error; live store stays optional.
{
  const missingVar = findingById(await check({ writableDirectory: path => (path === "var" ? { exists: false, writable: false } : { exists: true, writable: true }) }), "var-directory");
  assert.equal(missingVar.status, STATUS.notice);
  const readOnlyVar = findingById(await check({ writableDirectory: path => (path === "var" ? { exists: true, writable: false, code: "EACCES" } : { exists: true, writable: true }) }), "var-directory");
  assert.equal(readOnlyVar.status, STATUS.error);
  assert.match(readOnlyVar.detail, /EACCES/u);
  const noStore = findingById(await check({ writableDirectory: path => (path === "var/live-store" ? { exists: false, writable: false } : { exists: true, writable: true }) }), "live-store");
  assert.equal(noStore.status, STATUS.notice);
  assert.match(noStore.advice, /sync:tenant -- --once/u);
}

// Live snapshots: absent directory and empty directory are notices, files are fine.
{
  assert.equal(findingById(await check({ jsonFileCount: () => null }), "live-snapshots").status, STATUS.notice);
  const empty = findingById(await check({ jsonFileCount: () => 0 }), "live-snapshots");
  assert.equal(empty.status, STATUS.notice);
  assert.match(empty.detail, /0 JSON files/u);
  const one = findingById(await check({ jsonFileCount: () => 1 }), "live-snapshots");
  assert.equal(one.status, STATUS.ok);
  assert.match(one.detail, /1 JSON file found/u);
}

// Optional tooling never produces an error, only notices with the command that needs it.
{
  const report = await check({ powershellVersion: () => null, popplerAvailable: () => false, playwrightBrowserInstalled: () => false, gitHead: () => null });
  assert.equal(report.summary.status, STATUS.notice);
  assert.equal(report.summary.errors, 0);
  assert.equal(report.summary.notices, 4);
  assert.match(findingById(report, "powershell").advice, /Export-DefenderRbacSnapshot\.ps1/u);
  assert.match(findingById(report, "poppler").advice, /manual:pdf:check/u);
  assert.match(findingById(report, "playwright-browsers").advice, /npx playwright install chromium/u);
  assert.match(findingById(report, "git").advice, /delivery and release scripts/u);
  assert.match(formatEnvironmentReport(report), /All required prerequisites are met\. Notices concern optional tools/u);
  const oldPowershell = findingById(await check({ powershellVersion: () => "7.2.0" }), "powershell");
  assert.equal(oldPowershell.status, STATUS.notice);
  assert.match(oldPowershell.detail, /below the validated minimum version 7\.4\.0/u);
}

// The CLI emits machine-readable JSON with the same contract and rejects unknown options.
{
  const json = spawnSync(process.execPath, ["scripts/check-environment.mjs", "--json"], { cwd: repoRoot, encoding: "utf8", timeout: 60_000 });
  assert.ok([0, 1].includes(json.status), `doctor --json must exit 0 or 1, got ${json.status}: ${json.stderr}`);
  const report = JSON.parse(json.stdout);
  assert.equal(report.schemaVersion, "1.0.0");
  assert.ok(Array.isArray(report.findings) && report.findings.length === 12);
  assert.equal(report.projectRoot, undefined, "the support-facing report must not carry absolute paths");
  assert.ok(!JSON.stringify(report).includes(repoRoot), "the support-facing report must not leak the local project path");
  assert.ok(report.findings.every(item => Object.values(STATUS).includes(item.status)));
  assert.equal(json.status, report.summary.status === STATUS.error ? 1 : 0, "the exit code must follow the summary status");
  const unknown = spawnSync(process.execPath, ["scripts/check-environment.mjs", "--bogus"], { cwd: repoRoot, encoding: "utf8", timeout: 20_000 });
  assert.equal(unknown.status, 2);
  assert.match(unknown.stderr, /Unknown option: --bogus/u);
  const help = spawnSync(process.execPath, ["scripts/check-environment.mjs", "--help"], { cwd: repoRoot, encoding: "utf8", timeout: 20_000 });
  assert.equal(help.status, 0);
  assert.match(help.stdout, /--strict/u);
}

console.log("environment diagnosis suite ok");

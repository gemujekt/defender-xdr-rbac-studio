import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { runTenantContractLab } from "../src/application/tenant-contract-lab.mjs";

const repoRoot = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const manifestPath = join(repoRoot, "fixtures/tenant-snapshots/manifest.json");
const fixtureRoot = dirname(manifestPath);
const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const loadFixture = relativePath => JSON.parse(readFileSync(join(fixtureRoot, relativePath), "utf8"));

const report = await runTenantContractLab({ manifest, loadFixture });
assert.equal(report.status, "pass");
assert.deepEqual(report.summary, {
  cases: 20,
  passedCases: 20,
  failedCases: 0,
  scenarios: 9,
  uncoveredScenarios: 0,
  equivalenceGroups: 1,
  failedEquivalenceGroups: 0
});
assert.equal(report.definitionPack.status, "pass");
assert.equal(report.definitionPack.reviewedActions, 25);
assert.ok(report.scenarioCoverage.every(item => item.covered));
assert.equal(report.equivalence[0].status, "pass");
assert.deepEqual(await runTenantContractLab({ manifest, loadFixture }), report, "contract lab must be deterministic");

const wrongExpectation = structuredClone(manifest);
wrongExpectation.fixtures[0].expected.contract = "breaking";
const failed = await runTenantContractLab({ manifest: wrongExpectation, loadFixture });
assert.equal(failed.status, "fail");
assert.equal(failed.summary.failedCases, 1);
assert.ok(failed.cases[0].mismatches.some(item => item.field === "contract"));

const missingScenario = structuredClone(manifest);
missingScenario.fixtures = missingScenario.fixtures.filter(item => item.expected.contract !== "additive");
const uncovered = await runTenantContractLab({ manifest: missingScenario, loadFixture });
assert.equal(uncovered.status, "fail");
assert.equal(uncovered.scenarioCoverage.find(item => item.scenario === "additive-provider-drift").covered, false);

const duplicate = structuredClone(manifest);
duplicate.fixtures[1].path = duplicate.fixtures[0].path;
await assert.rejects(
  () => runTenantContractLab({ manifest: duplicate, loadFixture }),
  error => error.code === "contract-lab.fixture-duplicate"
);
await assert.rejects(
  () => runTenantContractLab({ manifest: { corpusVersion: "1.0.0" } }),
  error => error.code === "contract-lab.manifest-invalid"
);

const workDirectory = mkdtempSync(join(tmpdir(), "tenant-contract-lab-"));
const outputPath = join(workDirectory, "report.json");
const cli = join(repoRoot, "scripts/run-tenant-contract-lab.mjs");

const human = spawnSync(process.execPath, [cli], { cwd: repoRoot, encoding: "utf8" });
assert.equal(human.status, 0, human.stderr);
assert.match(human.stdout, /20\/20 cases/u);
assert.match(human.stdout, /Definition pack 3\.0\.0/u);

const json = spawnSync(process.execPath, [cli, "--json"], { cwd: repoRoot, encoding: "utf8" });
assert.equal(json.status, 0, json.stderr);
assert.equal(JSON.parse(json.stdout).status, "pass");

const output = spawnSync(process.execPath, [cli, "--output", outputPath], { cwd: repoRoot, encoding: "utf8" });
assert.equal(output.status, 0, output.stderr);
assert.equal(JSON.parse(readFileSync(outputPath, "utf8")).summary.cases, 20);
assert.equal(statSync(outputPath).mode & 0o777, 0o600);

const maliciousManifest = structuredClone(manifest);
maliciousManifest.fixtures = [{
  path: "../../package.json",
  case: "escape",
  expected: { schema: "invalid", semantic: "not-run", authority: "none", authoritativeCollections: [], contract: "not-run" }
}];
const maliciousPath = join(workDirectory, "manifest.json");
writeFileSync(maliciousPath, JSON.stringify(maliciousManifest));
const escaped = spawnSync(process.execPath, [cli, "--manifest", maliciousPath], { cwd: repoRoot, encoding: "utf8" });
assert.equal(escaped.status, 1);
assert.match(escaped.stderr, /fixture-path-escape/u);

console.log("tenant contract lab tests ok");

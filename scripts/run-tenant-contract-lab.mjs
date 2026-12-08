import { readFileSync, realpathSync } from "node:fs";
import { dirname, resolve, sep } from "node:path";

import { runTenantContractLab } from "../src/application/tenant-contract-lab.mjs";
import { parseJsonRejectingDuplicateKeys } from "../src/infrastructure/importers/strict-json.mjs";
import {
  parseNamedArguments,
  printFailure,
  writeTextFile
} from "./integrity-cli-helpers.mjs";

const USAGE = "Usage: npm run contract:lab -- [--manifest <fixtures/tenant-snapshots/manifest.json>] [--json] [--output <report.json>] [--force]";

function printHuman(report) {
  console.log(`Tenant Contract Lab ${report.corpusVersion}: ${report.status.toUpperCase()}`);
  console.log(`${report.summary.passedCases}/${report.summary.cases} cases · ${report.summary.scenarios - report.summary.uncoveredScenarios}/${report.summary.scenarios} scenarios · ${report.summary.equivalenceGroups - report.summary.failedEquivalenceGroups}/${report.summary.equivalenceGroups} equivalence groups`);
  console.log(`Definition pack ${report.definitionPack.version}: ${report.definitionPack.reviewedActions} reviewed actions from ${report.definitionPack.evidenceSources} evidence sources`);
  for (const item of report.cases.filter(entry => entry.status === "fail")) {
    console.log(`FAIL ${item.case} (${item.path})`);
    for (const mismatch of item.mismatches) console.log(`  ${mismatch.field}: expected ${JSON.stringify(mismatch.expected)}, received ${JSON.stringify(mismatch.actual)}`);
  }
  for (const item of report.scenarioCoverage.filter(entry => !entry.covered)) console.log(`UNCOVERED ${item.scenario}`);
  for (const item of report.equivalence.filter(entry => entry.status === "fail")) console.log(`DRIFT ${item.group}`);
}

async function main() {
  const options = parseNamedArguments(process.argv.slice(2), {
    values: ["--manifest", "--output"],
    booleans: ["--json", "--force"]
  });
  const manifestPath = resolve(options["--manifest"] || "fixtures/tenant-snapshots/manifest.json");
  const manifest = parseJsonRejectingDuplicateKeys(readFileSync(manifestPath, "utf8"));
  const fixtureRoot = realpathSync(dirname(manifestPath));
  const loadFixture = relativePath => {
    const requested = resolve(fixtureRoot, relativePath);
    if (!requested.startsWith(`${fixtureRoot}${sep}`)) {
      const error = new Error("Fixture paths must stay inside the manifest directory.");
      error.code = "contract-lab.fixture-path-escape";
      throw error;
    }
    const candidate = realpathSync(requested);
    if (!candidate.startsWith(`${fixtureRoot}${sep}`)) {
      const error = new Error("Fixture symlinks must stay inside the manifest directory.");
      error.code = "contract-lab.fixture-path-escape";
      throw error;
    }
    return parseJsonRejectingDuplicateKeys(readFileSync(candidate, "utf8"));
  };
  const report = await runTenantContractLab({
    manifest,
    loadFixture
  });
  if (options["--output"]) {
    const target = writeTextFile(options["--output"], `${JSON.stringify(report, null, 2)}\n`, {
      force: options["--force"] === true,
      mode: 0o600
    });
    console.log(`Contract lab report created: ${target}`);
  } else if (options["--json"]) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printHuman(report);
  }
  if (report.status !== "pass") process.exitCode = 1;
}

main().catch(error => printFailure(error, USAGE));

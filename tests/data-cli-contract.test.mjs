import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  CliHelpRequest,
  CliInputError,
  CliOutputConflictError,
  CliUsageError,
  defineCliUsage,
  parseNamedArguments,
  readJsonFile,
  requireOption,
  writeTextFile
} from "../scripts/integrity-cli-helpers.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

// Uniform command line contract for the data tools: help on
// --help/-h with exit 0, unknown options as invocation errors (exit 2), and
// file errors that name path and option without raw errno codes or the names
// of temporary files.

const repoRoot = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const packageScripts = JSON.parse(readFileSync(join(repoRoot, "package.json"), "utf8")).scripts;

const DATA_CLIS = Object.freeze({
  "validate:import": "scripts/validate-import.mjs",
  "snapshot:diff": "scripts/diff-tenant-snapshots.mjs",
  "snapshot:impact": "scripts/report-tenant-snapshot-impact.mjs",
  "tenant:preflight": "scripts/check-tenant-capabilities.mjs",
  "support:bundle": "scripts/create-tenant-support-bundle.mjs",
  "snapshot:keygen": "scripts/generate-snapshot-signing-key.mjs",
  "snapshot:sign": "scripts/sign-tenant-snapshot.mjs",
  "snapshot:verify": "scripts/verify-signed-tenant-snapshot.mjs",
  "evidence:create": "scripts/create-evidence-bundle.mjs",
  "evidence:keygen": "scripts/generate-evidence-bundle-signing-key.mjs",
  "evidence:sign": "scripts/sign-evidence-bundle.mjs",
  "evidence:verify": "scripts/verify-signed-evidence-bundle.mjs",
  "restore:plan": "scripts/plan-defender-rbac-restore.mjs",
  "validation:check": "scripts/validate-design-partner-run.mjs"
});

const workDirectory = mkdtempSync(join(tmpdir(), "data-cli-contract-"));
const run = (script, arguments_, options = {}) => spawnSync(process.execPath, [join(repoRoot, script), ...arguments_], {
  cwd: workDirectory,
  encoding: "utf8",
  ...options
});
const GERMAN_CLI_WORDING = /Aufruffehler|Fehlgeschlagen|Aufruf:|Unbekannte Option|Pflichtoption|Wert fehlt|Optionen:|Beispiele:|Ausführliche Hilfe/u;
const temporaryFiles = directory => readdirSync(directory).filter(name => name.endsWith(".tmp"));

try {
  // -------------------------------------------------------------------------
  // Argument parsing
  // -------------------------------------------------------------------------
  const spec = { values: ["--input", "--output", "--max-age-ms"], booleans: ["--json", "--force"] };
  for (const argv of [["--help"], ["-h"], ["--input", "x.json", "--help"], ["--bogus", "-h"]]) {
    assert.throws(() => parseNamedArguments(argv, spec), CliHelpRequest, `${argv.join(" ")} must request help`);
  }
  assert.deepEqual(parseNamedArguments(["--input", "a.json", "--json"], spec), { "--input": "a.json", "--json": true });
  assert.deepEqual(parseNamedArguments(["--input=a=b.json", "--output", "-"], spec), { "--input": "a=b.json", "--output": "-" });
  assert.deepEqual(parseNamedArguments(["--max-age-ms", "-5"], spec), { "--max-age-ms": "-5" }, "a negative number is a value, validated later");
  const expectUsage = (argv, pattern, code, options = spec) => assert.throws(
    () => parseNamedArguments(argv, options),
    error => error instanceof CliUsageError && pattern.test(error.message) && (!code || error.code === code),
    `${argv.join(" ")} must be rejected with ${pattern}`
  );
  expectUsage(["--jsn"], /^Unknown option: --jsn\. Did you mean --json\?$/u, "cli.unknown-option");
  expectUsage(["--frobnicate"], /^Unknown option: --frobnicate\.$/u, "cli.unknown-option");
  expectUsage(["-x"], /^Unknown option: -x\./u, "cli.unknown-option");
  expectUsage(["--json", "--json"], /^Option specified more than once: --json$/u, "cli.duplicate-option");
  expectUsage(["--input"], /^Missing value for --input\.$/u, "cli.missing-value");
  expectUsage(["--input", "--json"], /^Missing value for --input\.$/u, "cli.missing-value");
  expectUsage(["--input", ""], /^An empty value for --input is not allowed\.$/u, "cli.empty-value");
  expectUsage(["--input", "  "], /^An empty value for --input is not allowed\.$/u, "cli.empty-value");
  expectUsage(["--input="], /^An empty value for --input is not allowed\.$/u, "cli.empty-value");
  expectUsage(["--json=true"], /^The option --json does not take a value\.$/u, "cli.unexpected-value");
  expectUsage(["file.json"], /^Unexpected argument: file\.json\. Options start with --\.$/u);
  assert.deepEqual(parseNamedArguments(["a.json", "--json", "--", "--literal.json"], { booleans: ["--json"], positionals: true }), {
    "--json": true,
    _: ["a.json", "--literal.json"]
  }, "positionals are collected on request and -- ends option parsing");
  assert.throws(() => requireOption({}, "--input"), error => error instanceof CliUsageError && error.message === "Required option missing: --input");
  assert.throws(() => requireOption({ "--input": " " }, "--input"), CliUsageError);

  const usage = defineCliUsage({
    command: "npm run example --",
    summary: "Example tool.",
    synopsis: "npm run example -- --input <file>",
    options: [["--input <file>", "Input."]]
  });
  assert.equal(String(usage), "Usage:\n  npm run example -- --input <file>");
  assert.match(usage.help, /^Example tool\.\n\nUsage:\n {2}npm run example -- --input <file>\n\nOptions:\n {2}--input <file> +Input\.\n {2}-h, --help +Show this help/u);
  assert.match(usage.help, /Exit codes:\n {2}0 +Completed successfully\.\n {2}1 +.+\n {2}2 +Invocation error/u);
  assert.equal(usage.hint, "Full help: npm run example -- --help");

  // -------------------------------------------------------------------------
  // Input files
  // -------------------------------------------------------------------------
  const missing = join(workDirectory, "missing.json");
  assert.throws(() => readJsonFile(missing, { option: "--input" }), error => error instanceof CliInputError
    && error.code === "cli.input-not-found"
    && error.message === `Input file not found: ${missing} (--input)`);
  assert.throws(() => readJsonFile(workDirectory, { option: "--project" }), error => error.code === "cli.input-is-directory"
    && error.message.includes("(--project)"));
  const invalidJson = join(workDirectory, "broken.json");
  writeFileSync(invalidJson, "{not json");
  assert.throws(() => readJsonFile(invalidJson, { option: "--trust" }), error => error.code === "json.parse"
    && error.message.startsWith(`The input file is not valid JSON: ${invalidJson} (--trust).`));
  const duplicateJson = join(workDirectory, "duplicate.json");
  writeFileSync(duplicateJson, "{\"a\":1,\"a\":2}");
  assert.throws(() => readJsonFile(duplicateJson), error => error.code === "json.duplicate-key" && error.message.includes(duplicateJson));

  // -------------------------------------------------------------------------
  // Atomic output without raw errno codes or temporary file names
  // -------------------------------------------------------------------------
  const outputDirectory = join(workDirectory, "output");
  mkdirSync(outputDirectory);
  const target = join(outputDirectory, "report.json");
  writeTextFile(target, "one\n");
  assert.throws(() => writeTextFile(target, "two\n"), error => error instanceof CliOutputConflictError
    && error.code === "cli.output-exists"
    && error.message === `Output file already exists: ${target}. Overwrite deliberately with --force or choose a different path.`);
  assert.throws(() => writeTextFile(target, "two\n", { overwriteOption: null }), error => error.code === "cli.output-exists"
    && /are never overwritten/u.test(error.message));
  assert.equal(readFileSync(target, "utf8"), "one\n", "a refused write must leave the existing file untouched");
  writeTextFile(target, "two\n", { force: true });
  assert.equal(readFileSync(target, "utf8"), "two\n");
  const missingDirectory = join(workDirectory, "does-not-exist");
  assert.throws(() => writeTextFile(join(missingDirectory, "x.json"), "x"), error => error instanceof CliOutputConflictError
    && error.code === "cli.output-directory-missing"
    && error.message === `Target directory does not exist: ${missingDirectory}`);
  for (const force of [false, true]) {
    assert.throws(() => writeTextFile(outputDirectory, "x", { force }), error => error.code === "cli.output-is-directory");
  }
  assert.deepEqual(temporaryFiles(outputDirectory), [], "no temporary file may survive any failure");
  assert.deepEqual(temporaryFiles(workDirectory), []);

  // -------------------------------------------------------------------------
  // Every registered data CLI: help with exit 0, unknown option exit 2
  // -------------------------------------------------------------------------
  for (const [alias, script] of Object.entries(DATA_CLIS)) {
    assert.equal(packageScripts[alias], `node ${script}`, `${alias} must stay registered in package.json`);
    for (const flag of ["--help", "-h"]) {
      const help = run(script, [flag]);
      assert.equal(help.status, 0, `${alias} ${flag} must exit 0: ${help.stderr}`);
      assert.equal(help.stderr, "", `${alias} ${flag} must not write to stderr`);
      for (const section of ["\nUsage:\n", `npm run ${alias} -- `, "\nOptions:\n", "-h, --help", "\nExit codes:\n"]) {
        assert.ok(help.stdout.includes(section), `${alias} help must contain ${JSON.stringify(section)}`);
      }
      assert.doesNotMatch(help.stdout, GERMAN_CLI_WORDING, `${alias} help must be English`);
    }
    const helpWins = run(script, ["--does-not-exist", "--help"]);
    assert.equal(helpWins.status, 0, `${alias}: --help wins over other arguments`);

    const unknown = run(script, ["--does-not-exist"]);
    assert.equal(unknown.status, 2, `${alias} must reject unknown options: ${unknown.stderr}`);
    assert.equal(unknown.stdout, "");
    assert.match(unknown.stderr, /^Usage error · Unknown option: --does-not-exist\.\nUsage:\n/u);
    assert.ok(unknown.stderr.includes(`Full help: npm run ${alias} -- --help`), `${alias} must point to its help`);
    assert.doesNotMatch(unknown.stderr, GERMAN_CLI_WORDING);
  }

  // -------------------------------------------------------------------------
  // End-to-end file errors through a real CLI
  // -------------------------------------------------------------------------
  const snapshot = withRecomputedTenantSnapshotContentHash(JSON.parse(readFileSync(join(repoRoot, "fixtures/tenant-snapshots/valid/complete-canonical.json"), "utf8")));
  const snapshotPath = join(workDirectory, "snapshot.json");
  writeFileSync(snapshotPath, `${JSON.stringify(snapshot, null, 2)}\n`);
  const preflight = DATA_CLIS["tenant:preflight"];

  const noDirectory = run(preflight, ["--input", snapshotPath, "--output", join(missingDirectory, "report.json")]);
  assert.equal(noDirectory.status, 2);
  assert.match(noDirectory.stderr, /^Usage error · Target directory does not exist: /u);

  const reportPath = join(outputDirectory, "preflight.json");
  assert.equal(run(preflight, ["--input", snapshotPath, "--output", reportPath]).status, 0);
  const existing = run(preflight, ["--input", snapshotPath, "--output", reportPath]);
  assert.equal(existing.status, 2);
  assert.match(existing.stderr, /^Usage error · Output file already exists: .*preflight\.json\. Overwrite deliberately with --force/u);
  assert.equal(run(preflight, ["--input", snapshotPath, "--output", reportPath, "--force"]).status, 0);

  const missingInput = run(preflight, ["--input", missing]);
  assert.equal(missingInput.status, 1);
  assert.equal(missingInput.stderr, `Failed · cli.input-not-found: Input file not found: ${missing} (--input)\n`);

  const nationalNode = run(preflight, ["--input", snapshotPath, "--cloud", "china", "--connector", "connected-node"]);
  assert.equal(nationalNode.status, 1, "a national cloud with the connected Node collector must block the analysis");
  assert.match(nationalNode.stdout, /Analysis: blocked/u);
  assert.match(nationalNode.stdout, /BLOCKED +Connector: Connected collection service \(read-only\) supports only the Microsoft global cloud/u);

  const evidenceVerify = run(DATA_CLIS["evidence:verify"], [
    "--input", snapshotPath,
    "--public-key", snapshotPath,
    "--project", invalidJson,
    "--trust", invalidJson,
    "--now", "tomorrow"
  ]);
  assert.equal(evidenceVerify.status, 2, "invalid option values are reported before any file is read");
  assert.match(evidenceVerify.stderr, /^Usage error · --now must be a valid timestamp/u);
  const evidenceProject = run(DATA_CLIS["evidence:verify"], [
    "--input", snapshotPath,
    "--public-key", snapshotPath,
    "--project", invalidJson,
    "--trust", invalidJson
  ]);
  assert.equal(evidenceProject.status, 1);
  assert.match(evidenceProject.stderr, /Failed · json\.parse: The input file is not valid JSON: .*broken\.json \(--project\)/u, "JSON errors name file and option");

  for (const result of [noDirectory, existing, missingInput, evidenceProject]) {
    assert.doesNotMatch(result.stderr, /EEXIST|ENOENT|EISDIR|\.tmp\b/u, "raw errno codes and temporary file names must not leak");
    assert.doesNotMatch(result.stderr, GERMAN_CLI_WORDING);
  }
  assert.deepEqual(temporaryFiles(outputDirectory), []);

  console.log(`data CLI contract tests ok: ${Object.keys(DATA_CLIS).length} commands`);
} finally {
  rmSync(workDirectory, { recursive: true, force: true });
}

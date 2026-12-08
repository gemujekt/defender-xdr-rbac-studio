// Time-series diff of two tenant snapshots of the same tenant ("what changed
// since the last audit?"). Both files first pass the shared import trust
// assessment; only snapshots that are valid for schema, semantics and
// integrity are compared. The comparison itself is deterministic, read-only
// and creates no authority.
import { assessImportText } from "../src/app/node-import-trust.mjs";
import { diffTenantSnapshots } from "../src/domain/tenant-snapshot-timeline-diff.mjs";
import {
  CliUsageError,
  defineCliUsage,
  parseNamedArguments,
  readTextFile,
  runCli,
  severityLabel
} from "./integrity-cli-helpers.mjs";

const CHANGE_LABELS = { added: "ADDED", removed: "REMOVED", changed: "CHANGED" };
const MAX_PRINTED_ENTRIES_PER_COLLECTION = 50;
const TENANT_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const TRUST_DIMENSIONS = Object.freeze([
  ["schema", "Schema"],
  ["semantics", "Semantics"],
  ["integrity", "Integrity"]
]);

const USAGE = defineCliUsage({
  command: "npm run snapshot:diff --",
  summary: "Compare two reviewed tenant snapshots of the same tenant (read-only).",
  synopsis: "npm run snapshot:diff -- --before <old.json> --after <new.json> [--expected-tenant-id <guid>] [--json]",
  description: [
    "Both files must pass the schema, semantics and integrity checks. With",
    "--expected-tenant-id the comparison only runs if both snapshots belong to exactly this",
    "tenant; an empty or missing value is an invocation error and is never skipped."
  ],
  options: [
    ["--before <file>", "Older snapshot (comparison baseline). Required."],
    ["--after <file>", "Newer snapshot. Required."],
    ["--expected-tenant-id <guid>", "Expected tenant ID; the comparison is aborted on a mismatch."],
    ["--json", "Print the complete comparison result as JSON."]
  ],
  exitCodes: [
    ["0", "Comparison created (with or without changes)."],
    ["1", "Input invalid, not readable or tenant ID differs."],
    ["2", "Invocation error, e.g. missing --before/--after option, empty tenant ID or unknown option."]
  ],
  examples: [
    "npm run snapshot:diff -- --before may-audit-snapshot.json --after current-snapshot.json",
    "npm run snapshot:diff -- --before old.json --after new.json --expected-tenant-id 11111111-2222-4333-8444-555555555555 --json"
  ]
});

function parseInvocation(argv) {
  const options = parseNamedArguments(argv, {
    values: ["--before", "--after", "--expected-tenant-id"],
    booleans: ["--json"],
    positionals: true
  });
  const positional = options._;
  let beforePath = options["--before"];
  let afterPath = options["--after"];
  if (positional.length) {
    // Legacy form "<before> <after>": only without named file options.
    if (beforePath || afterPath || positional.length !== 2) {
      throw new CliUsageError(`Unexpected argument: ${positional[0]}. Specify files with --before and --after.`);
    }
    [beforePath, afterPath] = positional;
  }
  if (!beforePath) throw new CliUsageError("Required option missing: --before", { code: "cli.missing-option" });
  if (!afterPath) throw new CliUsageError("Required option missing: --after", { code: "cli.missing-option" });
  const expectedTenantId = options["--expected-tenant-id"];
  if (expectedTenantId !== undefined && !TENANT_ID_PATTERN.test(expectedTenantId.trim())) {
    throw new CliUsageError(`--expected-tenant-id must be a tenant ID in GUID format: ${expectedTenantId}`, { code: "cli.invalid-value" });
  }
  return {
    beforePath,
    afterPath,
    expectedTenantId: expectedTenantId?.trim().toLowerCase(),
    json: options["--json"] === true
  };
}

async function loadAssessedSnapshot(fileName, role, failures) {
  let input;
  let assessment;
  try {
    input = readTextFile(fileName, { option: role.option });
    assessment = await assessImportText(input.text, {
      maxAgeMs: 24 * 60 * 60 * 1000,
      externallyTrusted: false,
      allowDeletionAuthority: false
    });
  } catch (error) {
    failures.push(`${role.label}: ${error.message}`);
    return null;
  }
  const location = `${role.label} (${input.path})`;
  if (assessment.contract !== "tenant-snapshot") {
    failures.push(`${location}: not a tenant snapshot but “${assessment.contract}”. Verify signed snapshots with “npm run snapshot:verify” first and compare the contained snapshot.`);
    return null;
  }
  const trust = assessment.trust || {};
  for (const [dimension, label] of TRUST_DIMENSIONS) {
    if (trust[dimension]?.status === "fail") {
      const details = (assessment.diagnostics || [])
        .filter(diagnostic => diagnostic.severity === "error")
        .slice(0, 8)
        .map(diagnostic => `  - [${diagnostic.code}] ${diagnostic.path || "/"}: ${diagnostic.message}`);
      failures.push(`${location}: check “${label}” (${dimension}) failed.\n${details.join("\n")}`);
      return null;
    }
  }
  return assessment.document;
}

function printHuman(result) {
  const { meta, summary } = result;
  console.log(`Tenant ${meta.tenantDisplayName ?? meta.tenantId} (${meta.tenantId})`);
  console.log(`Period: ${meta.before.capturedAt} → ${meta.after.capturedAt} (${Math.round(meta.elapsedMs / 60000)} min)`);
  console.log(`Snapshots: ${meta.before.snapshotId ?? "?"} (${meta.before.status ?? "?"}) → ${meta.after.snapshotId ?? "?"} (${meta.after.status ?? "?"})`);
  console.log(meta.hasDifferences
    ? `Changes: ${summary.added} added · ${summary.removed} removed · ${summary.changed} changed · ${summary.unchanged} unchanged`
    : `No changes (${summary.unchanged} unchanged objects).`);
  for (const { collection, coverage, counts, entries } of result.collections) {
    if (!entries.length) continue;
    console.log(`\n${collection} [source before: ${coverage.before}, after: ${coverage.after}] · +${counts.added} / -${counts.removed} / ~${counts.changed}`);
    for (const entry of entries.slice(0, MAX_PRINTED_ENTRIES_PER_COLLECTION)) {
      const label = entry.label ? ` · ${entry.label}` : "";
      const keys = entry.changedKeys?.length ? ` · fields: ${entry.changedKeys.join(", ")}` : "";
      console.log(`  ${CHANGE_LABELS[entry.change]} ${entry.sourceId}${label}${keys}`);
      for (const [detail, values] of Object.entries(entry)) {
        if (!Array.isArray(values) || ["changedKeys"].includes(detail)) continue;
        console.log(`    ${detail}: ${values.join(", ")}`);
      }
    }
    if (entries.length > MAX_PRINTED_ENTRIES_PER_COLLECTION) {
      console.log(`  … ${entries.length - MAX_PRINTED_ENTRIES_PER_COLLECTION} more entries (complete with --json)`);
    }
  }
  for (const diagnostic of result.diagnostics) {
    console.log(`\n[${severityLabel(diagnostic.severity)}] ${diagnostic.code}: ${diagnostic.message}`);
  }
}

await runCli(USAGE, async () => {
  const invocation = parseInvocation(process.argv.slice(2));
  const failures = [];
  const before = await loadAssessedSnapshot(invocation.beforePath, { label: "Before state", option: "--before" }, failures);
  const after = await loadAssessedSnapshot(invocation.afterPath, { label: "After state", option: "--after" }, failures);
  if (!before || !after) {
    console.error(failures.join("\n"));
    process.exitCode = 1;
    return;
  }
  if (invocation.expectedTenantId !== undefined) {
    for (const [label, snapshot] of [["Before state", before], ["After state", after]]) {
      const actual = String(snapshot.tenant?.id ?? "").trim().toLowerCase();
      if (actual !== invocation.expectedTenantId) {
        console.error(`Tenant ID differs from --expected-tenant-id (${label}): ${snapshot.tenant?.id ?? "no tenant ID"}`);
        process.exitCode = 1;
        return;
      }
    }
  }
  let result;
  try {
    result = diffTenantSnapshots({ before, after });
  } catch (error) {
    console.error(`${error.code || "timeline-diff.failed"}: ${error.message}`);
    process.exitCode = 1;
    return;
  }
  if (invocation.json) console.log(JSON.stringify(result, null, 2));
  else printHuman(result);
});

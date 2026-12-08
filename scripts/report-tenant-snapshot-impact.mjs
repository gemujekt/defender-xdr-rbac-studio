import { assessImportText } from "../src/app/node-import-trust.mjs";
import { TENANT_CLOUD_PROFILES, TENANT_CONNECTOR_PROFILES } from "../src/domain/tenant-capability-preflight.mjs";
import { createTenantSnapshotImpactReport } from "../src/domain/tenant-snapshot-impact-report.mjs";
import {
  CliUsageError,
  defineCliUsage,
  parseNamedArguments,
  parseProfileOption,
  readTextFile,
  requireOption,
  runCli,
  severityLabel,
  writeTextFile
} from "./integrity-cli-helpers.mjs";

const CLOUDS = Object.keys(TENANT_CLOUD_PROFILES).join("|");
const CONNECTORS = Object.keys(TENANT_CONNECTOR_PROFILES).join("|");
const TRUST_LABELS = Object.freeze({ schema: "Schema", semantics: "Semantics", integrity: "Integrity" });
const DECISION_LABELS = Object.freeze({ "no-change": "no change", "review-required": "review required", blocked: "blocked" });
const RISK_LABELS = Object.freeze({ none: "none", low: "low", medium: "medium", high: "high", critical: "critical" });
const DIRECTION_LABELS = Object.freeze({ improved: "improved", regressed: "regressed", unchanged: "unchanged" });
// Readable label first, technical value in parentheses so scripts can still match it.
const labelled = (labels, value) => (labels[value] ? `${labels[value]} (${value})` : String(value));

const USAGE = defineCliUsage({
  command: "npm run snapshot:impact --",
  summary: "Create a scope-of-impact report between an accepted and a new tenant snapshot.",
  synopsis: `npm run snapshot:impact -- --before <old.json> --after <new.json> [--cloud ${CLOUDS}] [--connector ${CONNECTORS}] [--json | --output <report.json> [--force]]`,
  description: [
    "Both snapshots must pass the schema, semantics and integrity checks. The report assesses",
    "inventory changes, changes in capability readiness and newly appearing unknown actions."
  ],
  options: [
    ["--before <file>", "Accepted older snapshot. Required."],
    ["--after <file>", "New candidate. Required."],
    ["--cloud <profile>", `Cloud environment for the assessment (${CLOUDS}); default: global.`],
    ["--connector <profile>", `Connector (${CONNECTORS}); default: file-snapshot.`],
    ["--json", "Print the report as JSON to standard output."],
    ["--output <file>", "Write the report as a JSON file (file mode 0600)."],
    ["--force", "Deliberately overwrite an existing output file."]
  ],
  exitCodes: [
    ["0", "Report created; the decision is not “blocked”."],
    ["1", "Decision “blocked”, input invalid or not readable."],
    ["2", "Invocation error, e.g. unknown option or existing output file without --force."]
  ],
  examples: [
    "npm run snapshot:impact -- --before accepted-snapshot.json --after candidate-snapshot.json"
  ]
});

async function loadSnapshot(fileName, label) {
  const assessment = await assessImportText(readTextFile(fileName, { option: label }).text, {
    externallyTrusted: false,
    allowDeletionAuthority: false
  });
  if (assessment.contract !== "tenant-snapshot") throw new CliUsageError(`${label} must be a tenant snapshot; detected ${assessment.contract}.`);
  const failed = ["schema", "semantics", "integrity"].filter(name => assessment.trust?.[name]?.status !== "pass");
  if (failed.length) {
    const error = new Error(`${label}: check failed or not evidenced (${failed.map(name => `${TRUST_LABELS[name]} (${name})`).join(", ")}).`);
    error.code = "impact.untrusted-input";
    error.diagnostics = (assessment.diagnostics || []).filter(item => item.severity === "error").slice(0, 20);
    throw error;
  }
  return assessment;
}

function signedDelta(value) {
  return value > 0 ? `+${value}` : String(value);
}

function printHuman(report) {
  console.log(`Scope of impact report · ${report.tenant.displayName} (${report.tenant.id})`);
  console.log(`Decision: ${labelled(DECISION_LABELS, report.decision.status)} · Risk: ${labelled(RISK_LABELS, report.risk)}`);
  console.log(`Period: ${report.snapshots.before.capturedAt} → ${report.snapshots.after.capturedAt}`);
  console.log(`Changes: +${report.changeSummary.added} / -${report.changeSummary.removed} / ~${report.changeSummary.changed}`);
  for (const [name, value] of Object.entries(report.inventory.delta)) {
    if (value !== 0) console.log(`  ${name}: ${report.inventory.before[name]} → ${report.inventory.after[name]} (${signedDelta(value)})`);
  }
  const capabilityChanges = report.capabilityTransitions.filter(item => item.direction !== "unchanged");
  if (capabilityChanges.length) {
    console.log("Changes in capability readiness:");
    for (const item of capabilityChanges) console.log(`  ${item.id}: ${item.before} → ${item.after} (${DIRECTION_LABELS[item.direction] || item.direction})`);
  }
  for (const item of report.collections.filter(entry => entry.counts.added || entry.counts.removed || entry.counts.changed)) {
    const removal = item.removalEvidence === "unconfirmed" ? " · Removal NOT confirmed" : "";
    console.log(`${item.collection}: +${item.counts.added} / -${item.counts.removed} / ~${item.counts.changed}${removal}`);
  }
  if (report.actions.introducedUnknown.length) {
    console.log("New unknown Microsoft actions:");
    for (const action of report.actions.introducedUnknown) console.log(`  - ${action}`);
  }
  for (const diagnostic of report.diagnostics) console.log(`[${severityLabel(diagnostic.severity)}] ${diagnostic.code}: ${diagnostic.message}`);
}

await runCli(USAGE, async () => {
  const options = parseNamedArguments(process.argv.slice(2), {
    values: ["--before", "--after", "--cloud", "--connector", "--output"],
    booleans: ["--json", "--force"]
  });
  const beforePath = requireOption(options, "--before");
  const afterPath = requireOption(options, "--after");
  const cloud = parseProfileOption(options, "--cloud", TENANT_CLOUD_PROFILES, "global");
  const connector = parseProfileOption(options, "--connector", TENANT_CONNECTOR_PROFILES, "file-snapshot");
  if (options["--json"] && options["--output"]) throw new CliUsageError("--json and --output are mutually exclusive.");
  if (options["--force"] && !options["--output"]) throw new CliUsageError("--force is only allowed together with --output.");
  const beforeAssessment = await loadSnapshot(beforePath, "--before");
  const afterAssessment = await loadSnapshot(afterPath, "--after");
  const report = createTenantSnapshotImpactReport({
    before: beforeAssessment.document,
    after: afterAssessment.document,
    beforeAssessment,
    afterAssessment,
    cloud,
    connector
  });
  if (options["--output"]) {
    const target = writeTextFile(options["--output"], `${JSON.stringify(report, null, 2)}\n`, {
      force: options["--force"] === true,
      mode: 0o600
    });
    console.log(`Scope of impact report created: ${target}`);
  } else if (options["--json"]) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printHuman(report);
  }
  if (report.decision.status === "blocked") process.exitCode = 1;
});

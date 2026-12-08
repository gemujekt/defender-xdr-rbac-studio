import { assessImportText } from "../src/app/node-import-trust.mjs";
import {
  TENANT_CLOUD_PROFILES,
  TENANT_CONNECTOR_PROFILES,
  assessTenantCapabilityPreflight
} from "../src/domain/tenant-capability-preflight.mjs";
import {
  CliUsageError,
  defineCliUsage,
  parseNamedArguments,
  parseProfileOption,
  readTextFile,
  requireOption,
  runCli,
  writeTextFile
} from "./integrity-cli-helpers.mjs";

const CLOUDS = Object.keys(TENANT_CLOUD_PROFILES).join("|");
const CONNECTORS = Object.keys(TENANT_CONNECTOR_PROFILES).join("|");

const USAGE = defineCliUsage({
  command: "npm run tenant:preflight --",
  summary: "Check the capability readiness of a tenant snapshot (read-only, without tenant access).",
  synopsis: `npm run tenant:preflight -- --input <tenant-snapshot.json> [--cloud ${CLOUDS}] [--connector ${CONNECTORS}] [--json | --output <report.json> [--force]]`,
  description: [
    "Assesses import review, cloud environment, connector, source coverage, roles, Microsoft actions,",
    "assignment targets, group memberships and device scopes. The Connected Node collector is only",
    "allowed for the Microsoft global cloud; combined with a national cloud the analysis is blocked."
  ],
  options: [
    ["--input <file>", "Tenant snapshot (JSON) to check. Required."],
    ["--cloud <profile>", `Cloud environment for the assessment (${CLOUDS}); default: global.`],
    ["--connector <profile>", `Connector that produced the snapshot (${CONNECTORS}); default: file-snapshot.`],
    ["--json", "Print the report as JSON to standard output."],
    ["--output <file>", "Write the report as a JSON file (file mode 0600)."],
    ["--force", "Deliberately overwrite an existing output file."]
  ],
  exitCodes: [
    ["0", "Analysis approved (also with visible limitations)."],
    ["1", "Analysis blocked or input not readable."],
    ["2", "Invocation error, e.g. unknown option or unsupported profile."]
  ],
  examples: [
    "npm run tenant:preflight -- --input snapshot.json",
    "npm run tenant:preflight -- --input snapshot.json --cloud usgov --connector powershell-collector --json"
  ]
});

const STATUS_LABELS = Object.freeze({ ready: "READY", limited: "LIMITED", blocked: "BLOCKED" });
const OVERALL_LABELS = Object.freeze({ ready: "ready", limited: "limited", blocked: "blocked" });
const SEVERITY_LABELS = Object.freeze({ error: "Error", warning: "Warning", info: "Notice" });

function printHuman(report) {
  console.log(`Capability readiness · ${report.profile.cloudLabel} · ${report.profile.connectorLabel}`);
  console.log(`Result: ${OVERALL_LABELS[report.overall] || report.overall} · Analysis: ${report.safeToAnalyze ? "approved" : "blocked"} · Authoritative baseline: ${report.safeForAuthoritativeBaseline ? "yes" : "no"}`);
  for (const check of report.capabilities) {
    console.log(`${(STATUS_LABELS[check.status] || check.status.toUpperCase()).padEnd(14)} ${check.label}: ${check.detail}`);
  }
  if (report.unknownActions.length) {
    console.log(`Unknown Microsoft actions (${report.unknownActions.length}):`);
    for (const action of report.unknownActions) console.log(`  - ${action}`);
  }
  if (report.recommendations.length) {
    console.log("Recommended next steps:");
    for (const item of report.recommendations) console.log(`  - [${SEVERITY_LABELS[item.severity] || item.severity}] ${item.title}: ${item.detail}`);
  }
}

await runCli(USAGE, async () => {
  const options = parseNamedArguments(process.argv.slice(2), {
    values: ["--input", "--cloud", "--connector", "--output"],
    booleans: ["--json", "--force"]
  });
  const input = requireOption(options, "--input");
  const cloud = parseProfileOption(options, "--cloud", TENANT_CLOUD_PROFILES, "global");
  const connector = parseProfileOption(options, "--connector", TENANT_CONNECTOR_PROFILES, "file-snapshot");
  if (options["--json"] && options["--output"]) throw new CliUsageError("--json and --output are mutually exclusive.");
  if (options["--force"] && !options["--output"]) throw new CliUsageError("--force is only allowed together with --output.");
  const assessment = await assessImportText(readTextFile(input, { option: "--input" }).text, {
    externallyTrusted: false,
    allowDeletionAuthority: false
  });
  if (assessment.contract !== "tenant-snapshot") {
    throw new CliUsageError(`--input must be a tenant snapshot; detected ${assessment.contract}.`);
  }
  const report = assessTenantCapabilityPreflight({ snapshot: assessment.document, assessment, cloud, connector });
  if (options["--output"]) {
    const target = writeTextFile(options["--output"], `${JSON.stringify(report, null, 2)}\n`, {
      force: options["--force"] === true,
      mode: 0o600
    });
    console.log(`Capability readiness report created: ${target}`);
  } else if (options["--json"]) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    printHuman(report);
  }
  if (!report.safeToAnalyze) process.exitCode = 1;
});

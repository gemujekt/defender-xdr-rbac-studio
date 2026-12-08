import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { assessImportText } from "../src/app/node-import-trust.mjs";
import {
  TENANT_CLOUD_PROFILES,
  TENANT_CONNECTOR_PROFILES,
  assessTenantCapabilityPreflight
} from "../src/domain/tenant-capability-preflight.mjs";
import { createTenantSupportBundle } from "../src/domain/tenant-support-bundle.mjs";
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
const TRUST_LABELS = Object.freeze({ schema: "Schema", semantics: "Semantics", integrity: "Integrity" });

const USAGE = defineCliUsage({
  command: "npm run support:bundle --",
  summary: "Create a data-minimizing support bundle from a reviewed tenant snapshot.",
  synopsis: `npm run support:bundle -- --input <tenant-snapshot.json> --output <support-bundle.json> [--cloud ${CLOUDS}] [--connector ${CONNECTORS}] [--include-unassessed-action-text] [--force]`,
  description: [
    "The bundle contains counts, source status and capability readiness, but no names,",
    "memberships or raw data. Unknown Microsoft actions are only included",
    "in plain text with --include-unassessed-action-text."
  ],
  options: [
    ["--input <file>", "Reviewed tenant snapshot (JSON). Required."],
    ["--output <file>", "Target of the support bundle (file mode 0600). Required."],
    ["--cloud <profile>", `Cloud environment for the assessment (${CLOUDS}); default: global.`],
    ["--connector <profile>", `Connector (${CONNECTORS}); default: file-snapshot.`],
    ["--include-unassessed-action-text", "Include unknown technical actions in plain text."],
    ["--force", "Deliberately overwrite an existing output file."]
  ],
  examples: [
    "npm run support:bundle -- --input snapshot.json --output support-bundle.json"
  ]
});

await runCli(USAGE, async () => {
  const options = parseNamedArguments(process.argv.slice(2), {
    values: ["--input", "--output", "--cloud", "--connector"],
    booleans: ["--include-unassessed-action-text", "--force"]
  });
  const input = requireOption(options, "--input");
  const output = requireOption(options, "--output");
  const cloud = parseProfileOption(options, "--cloud", TENANT_CLOUD_PROFILES, "global");
  const connector = parseProfileOption(options, "--connector", TENANT_CONNECTOR_PROFILES, "file-snapshot");
  const { text } = readTextFile(input, { option: "--input" });
  const assessment = await assessImportText(text, {
    externallyTrusted: false,
    allowDeletionAuthority: false
  });
  if (assessment.contract !== "tenant-snapshot") {
    throw new CliUsageError(`--input must be a tenant snapshot; detected ${assessment.contract}.`);
  }
  const failedDimensions = ["schema", "semantics", "integrity"]
    .filter(dimension => assessment.trust?.[dimension]?.status === "fail");
  if (failedDimensions.length) {
    const error = new Error(`Snapshot check failed: ${failedDimensions.map(name => `${TRUST_LABELS[name]} (${name})`).join(", ")}.`);
    error.code = "support-bundle.untrusted-input";
    error.diagnostics = (assessment.diagnostics || []).filter(diagnostic => diagnostic.severity === "error").slice(0, 20);
    throw error;
  }

  const snapshot = assessment.document;
  const preflight = assessTenantCapabilityPreflight({ snapshot, assessment, cloud, connector });
  const packageDocument = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const bundle = await createTenantSupportBundle({
    snapshot,
    assessment,
    preflight,
    applicationRelease: packageDocument.version,
    includeUnassessedActionText: options["--include-unassessed-action-text"] === true,
    sha256: value => createHash("sha256").update(value, "utf8").digest("hex")
  });
  const target = writeTextFile(output, `${JSON.stringify(bundle, null, 2)}\n`, {
    force: options["--force"] === true,
    mode: 0o600
  });
  console.log(`Support bundle created: ${target}`);
  console.log(`Bundle ID: ${bundle.bundleId} · Capability readiness: ${bundle.capability.overall} · Privacy class: ${bundle.privacy.classification}`);
});

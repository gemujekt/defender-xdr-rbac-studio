import { deriveEd25519KeyId } from "../src/infrastructure/integrity/ed25519-key-material.mjs";
import { verifySignedEvidenceBundleEnvelope } from "../src/infrastructure/integrity/signed-evidence-bundle-envelope.mjs";
import {
  defineCliUsage,
  parseNamedArguments,
  parseNonNegativeSafeInteger,
  parseVerificationTime,
  readJsonFile,
  readTextFile,
  requireOption,
  runCli,
  severityLabel
} from "./integrity-cli-helpers.mjs";

const USAGE = defineCliUsage({
  command: "npm run evidence:verify --",
  summary: "Verify a signed evidence bundle against the key, source project and trust state.",
  synopsis: "npm run evidence:verify -- --input <signed.json> --public-key <public.pem> --project <source-project.json> --trust <trust-state.json> [--key-id <ed25519:fingerprint>] [--tenant-id <id>] [--project-id <id>] [--now <timestamp>] [--max-age-ms <milliseconds>] [--json]",
  description: [
    "A bundle is valid only if the signature, key, bundle hash, bundle content and the binding",
    "to the source project and trust state are all confirmed."
  ],
  options: [
    ["--input <file>", "Signed evidence bundle (JSON). Required."],
    ["--public-key <file>", "Trusted public Ed25519 key (PEM). Required."],
    ["--project <file>", "Source project the bundle is bound to (JSON). Required."],
    ["--trust <file>", "Trust state of the source project (JSON). Required."],
    ["--key-id <id>", "Expected key ID; default: derived from the key."],
    ["--tenant-id <id>", "Expected tenant ID."],
    ["--project-id <id>", "Expected project ID."],
    ["--now <timestamp>", "Verification time (ISO 8601); default: now."],
    ["--max-age-ms <milliseconds>", "Maximum age of the signature in milliseconds."],
    ["--json", "Print the verification result as JSON."]
  ],
  exitCodes: [
    ["0", "Evidence bundle fully verified."],
    ["1", "Verification failed or input not readable."],
    ["2", "Invocation error, e.g. missing required option or invalid timestamp."]
  ],
  examples: [
    "npm run evidence:verify -- --input evidence-bundle.signed.json --public-key evidence-public.pem --project source-project.json --trust source-trust.json --json"
  ]
});

await runCli(USAGE, () => {
  const options = parseNamedArguments(process.argv.slice(2), {
    values: [
      "--input",
      "--public-key",
      "--project",
      "--trust",
      "--key-id",
      "--tenant-id",
      "--project-id",
      "--now",
      "--max-age-ms"
    ],
    booleans: ["--json"]
  });
  const inputPath = requireOption(options, "--input");
  const publicKeyPath = requireOption(options, "--public-key");
  const projectPath = requireOption(options, "--project");
  const trustPath = requireOption(options, "--trust");
  const maxAgeMs = parseNonNegativeSafeInteger(options["--max-age-ms"], "--max-age-ms");
  const now = parseVerificationTime(options["--now"]);
  const { document: envelope } = readJsonFile(inputPath, { option: "--input" });
  const { text: publicKey } = readTextFile(publicKeyPath, { option: "--public-key" });
  const { document: project } = readJsonFile(projectPath, { option: "--project" });
  const { document: trust } = readJsonFile(trustPath, { option: "--trust" });
  const keyId = options["--key-id"] ?? deriveEd25519KeyId(publicKey);

  const result = verifySignedEvidenceBundleEnvelope(envelope, {
    trustedKeys: new Map([[keyId, publicKey]]),
    project,
    trust,
    expectedTenantId: options["--tenant-id"],
    expectedProjectId: options["--project-id"],
    now,
    maxAgeMs
  });
  const fullyVerified = result.valid === true
    && result.authentic === true
    && result.trusted === true
    && result.bundleHashValid === true
    && result.bundleValid === true
    && result.projectHashValid === true
    && result.trustHashValid === true
    && result.sourceBindingsVerified === true;
  const summary = {
    valid: fullyVerified,
    authentic: result.authentic,
    trusted: result.trusted,
    bundleHashValid: result.bundleHashValid,
    bundleValid: result.bundleValid,
    projectHashValid: result.projectHashValid,
    trustHashValid: result.trustHashValid,
    sourceBindingsVerified: result.sourceBindingsVerified,
    counts: result.counts,
    diagnostics: result.diagnostics,
    tenantId: envelope?.tenantId ?? null,
    projectId: envelope?.projectId ?? null,
    bundleHash: envelope?.bundleHash ?? null,
    signedAt: envelope?.signedAt ?? null,
    keyId: envelope?.signature?.keyId ?? null
  };
  if (options["--json"]) {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    console.log([
      fullyVerified ? "VALID" : "INVALID",
      result.authentic ? "authentic" : "not authentic",
      result.trusted ? "trusted key" : "untrusted key",
      result.sourceBindingsVerified ? "sources bound" : "source binding not confirmed"
    ].join(" · "));
    for (const diagnostic of result.diagnostics) {
      console.log(`  ${severityLabel(diagnostic.severity)} ${diagnostic.phase} ${diagnostic.code} ${diagnostic.path || "/"}: ${diagnostic.message}`);
    }
  }
  if (!fullyVerified) process.exitCode = 1;
});

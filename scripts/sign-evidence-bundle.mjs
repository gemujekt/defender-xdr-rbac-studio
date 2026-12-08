import { createSignedEvidenceBundleEnvelope } from "../src/infrastructure/integrity/signed-evidence-bundle-envelope.mjs";
import {
  CliUsageError,
  defineCliUsage,
  parseNamedArguments,
  parseVerificationTime,
  readJsonFile,
  readTextFile,
  requireOption,
  runCli,
  writeTextFile
} from "./integrity-cli-helpers.mjs";

const USAGE = defineCliUsage({
  command: "npm run evidence:sign --",
  summary: "Sign an evidence bundle with Ed25519.",
  synopsis: "npm run evidence:sign -- --input <bundle.json> --private-key <private.pem> --output <signed.json|-> --signed-at <timestamp> [--key-id <ed25519:fingerprint>] [--force]",
  options: [
    ["--input <file>", "Evidence bundle (JSON). Required."],
    ["--private-key <file>", "Private Ed25519 key (PEM). Required."],
    ["--output <file|->", "Target of the signed bundle, or - for standard output. Required."],
    ["--signed-at <timestamp>", "Signing time in UTC (ISO 8601). Required."],
    ["--key-id <id>", "Key ID; default: fingerprint derived from the key."],
    ["--force", "Deliberately overwrite an existing output file."]
  ],
  examples: [
    "npm run evidence:sign -- --input evidence-bundle.json --private-key evidence-private.pem --output evidence-bundle.signed.json --signed-at 2026-07-19T12:06:00.000Z"
  ]
});

await runCli(USAGE, () => {
  const options = parseNamedArguments(process.argv.slice(2), {
    values: ["--input", "--private-key", "--output", "--signed-at", "--key-id"],
    booleans: ["--force"]
  });
  const inputPath = requireOption(options, "--input");
  const privateKeyPath = requireOption(options, "--private-key");
  const output = requireOption(options, "--output");
  const signedAt = requireOption(options, "--signed-at");
  parseVerificationTime(signedAt, "--signed-at");
  if (output === "-" && options["--force"] === true) {
    throw new CliUsageError("--force is only allowed for an output file.");
  }
  const { document: bundle } = readJsonFile(inputPath, { option: "--input" });
  const { text: privateKey } = readTextFile(privateKeyPath, { option: "--private-key" });

  const envelope = createSignedEvidenceBundleEnvelope(bundle, {
    privateKey,
    keyId: options["--key-id"],
    signedAt
  });
  const serialized = `${JSON.stringify(envelope, null, 2)}\n`;
  if (output === "-") {
    process.stdout.write(serialized);
  } else {
    const path = writeTextFile(output, serialized, { force: options["--force"] === true });
    console.log(JSON.stringify({
      valid: true,
      output: path,
      tenantId: envelope.tenantId,
      projectId: envelope.projectId,
      bundleHash: envelope.bundleHash,
      signedAt: envelope.signedAt,
      keyId: envelope.signature.keyId
    }, null, 2));
  }
});

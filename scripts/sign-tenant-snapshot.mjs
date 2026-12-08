import {
  createSignedTenantSnapshotEnvelope
} from "../src/infrastructure/integrity/signed-tenant-snapshot-envelope.mjs";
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
} from "./snapshot-signing-cli-helpers.mjs";

const USAGE = defineCliUsage({
  command: "npm run snapshot:sign --",
  summary: "Sign a tenant snapshot with Ed25519 (RFC 8785, canonical JSON).",
  synopsis: "npm run snapshot:sign -- --input <snapshot.json> --private-key <private.pem> --output <signed.json|-> [--key-id <id>] [--signed-at <timestamp>] [--recompute-content-hash] [--allow-non-authoritative] [--force]",
  description: [
    "By default only authoritative snapshots are signed. With --output - the signed",
    "snapshot is written to standard output."
  ],
  options: [
    ["--input <file>", "Tenant snapshot to sign (JSON). Required."],
    ["--private-key <file>", "Private Ed25519 key (PEM). Required."],
    ["--output <file|->", "Target of the signed snapshot, or - for standard output. Required."],
    ["--key-id <id>", "Key ID; default: fingerprint derived from the key."],
    ["--signed-at <timestamp>", "Signing time (ISO 8601); default: now."],
    ["--recompute-content-hash", "Recompute contentHash before signing."],
    ["--allow-non-authoritative", "Also sign non-authoritative snapshots."],
    ["--force", "Deliberately overwrite an existing output file."]
  ],
  examples: [
    "npm run snapshot:sign -- --input snapshot.json --private-key /secure/private.pem --output snapshot.signed.json --recompute-content-hash"
  ]
});

await runCli(USAGE, () => {
  const options = parseNamedArguments(process.argv.slice(2), {
    values: ["--input", "--private-key", "--output", "--key-id", "--signed-at"],
    booleans: ["--recompute-content-hash", "--allow-non-authoritative", "--force"]
  });
  const inputPath = requireOption(options, "--input");
  const privateKeyPath = requireOption(options, "--private-key");
  const output = requireOption(options, "--output");
  parseVerificationTime(options["--signed-at"], "--signed-at");
  if (output === "-" && options["--force"] === true) {
    throw new CliUsageError("--force is only allowed for an output file.");
  }
  const { document: snapshot } = readJsonFile(inputPath, { option: "--input" });
  const { text: privateKey } = readTextFile(privateKeyPath, { option: "--private-key" });
  const envelope = createSignedTenantSnapshotEnvelope(snapshot, {
    privateKey,
    keyId: options["--key-id"],
    signedAt: options["--signed-at"],
    recomputeContentHash: options["--recompute-content-hash"] === true,
    requireAuthoritative: options["--allow-non-authoritative"] !== true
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
      snapshotId: envelope.snapshotId,
      contentHash: envelope.contentHash,
      keyId: envelope.signature.keyId
    }, null, 2));
  }
});

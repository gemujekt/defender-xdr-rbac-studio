import { deriveEd25519KeyId } from "../src/infrastructure/integrity/ed25519-key-material.mjs";
import { verifySignedTenantSnapshotEnvelope } from "../src/infrastructure/integrity/signed-tenant-snapshot-envelope.mjs";
import {
  defineCliUsage,
  parseNamedArguments,
  parseNonNegativeSafeInteger,
  readJsonFile,
  readTextFile,
  requireOption,
  runCli,
  severityLabel
} from "./snapshot-signing-cli-helpers.mjs";

const USAGE = defineCliUsage({
  command: "npm run snapshot:verify --",
  summary: "Verify a signed tenant snapshot: signature, key, contentHash, schema and authority.",
  synopsis: "npm run snapshot:verify -- --input <signed.json> --public-key <public.pem> [--key-id <fingerprint>] [--tenant-id <guid>] [--snapshot-id <guid>] [--max-age-ms <milliseconds>] [--allow-non-authoritative] [--json]",
  options: [
    ["--input <file>", "Signed snapshot (JSON). Required."],
    ["--public-key <file>", "Trusted public Ed25519 key (PEM). Required."],
    ["--key-id <fingerprint>", "Expected key ID; default: derived from the key."],
    ["--tenant-id <guid>", "Expected tenant ID."],
    ["--snapshot-id <guid>", "Expected snapshot ID."],
    ["--max-age-ms <milliseconds>", "Maximum age of the snapshot in milliseconds."],
    ["--allow-non-authoritative", "Do not treat non-authoritative snapshots as an error."],
    ["--json", "Print the verification result as JSON."]
  ],
  exitCodes: [
    ["0", "Snapshot fully valid."],
    ["1", "Verification failed or input not readable."],
    ["2", "Invocation error, e.g. invalid value for --max-age-ms."]
  ],
  examples: [
    "npm run snapshot:verify -- --input snapshot.signed.json --public-key /secure/public.pem --tenant-id <tenant-guid> --json"
  ]
});

await runCli(USAGE, () => {
  const options = parseNamedArguments(process.argv.slice(2), {
    values: ["--input", "--public-key", "--key-id", "--tenant-id", "--snapshot-id", "--max-age-ms"],
    booleans: ["--allow-non-authoritative", "--json"]
  });
  const inputPath = requireOption(options, "--input");
  const publicKeyPath = requireOption(options, "--public-key");
  const maxAgeMs = parseNonNegativeSafeInteger(options["--max-age-ms"], "--max-age-ms");
  const { document: envelope } = readJsonFile(inputPath, { option: "--input" });
  const { text: publicKey } = readTextFile(publicKeyPath, { option: "--public-key" });
  const keyId = options["--key-id"] ?? deriveEd25519KeyId(publicKey);
  const result = verifySignedTenantSnapshotEnvelope(envelope, {
    trustedKeys: new Map([[keyId, publicKey]]),
    expectedTenantId: options["--tenant-id"],
    expectedSnapshotId: options["--snapshot-id"],
    maxAgeMs,
    requireAuthoritative: options["--allow-non-authoritative"] !== true
  });
  const summary = {
    valid: result.valid,
    authentic: result.authentic,
    trusted: result.trusted,
    contentHashValid: result.contentHashValid,
    snapshotValid: result.snapshotValid,
    authoritative: result.authoritative,
    authoritativeCollections: result.authoritativeCollections,
    counts: result.counts,
    diagnostics: result.diagnostics,
    tenantId: envelope?.tenantId ?? null,
    snapshotId: envelope?.snapshotId ?? null,
    contentHash: envelope?.contentHash ?? null,
    keyId: envelope?.signature?.keyId ?? null
  };
  if (options["--json"]) {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    console.log(`${result.valid ? "VALID" : "INVALID"} · ${result.authentic ? "authentic" : "not authentic"} · ${result.trusted ? "trusted key" : "untrusted key"}`);
    for (const diagnostic of result.diagnostics) {
      console.log(`  ${severityLabel(diagnostic.severity)} ${diagnostic.phase} ${diagnostic.code} ${diagnostic.path || "/"}: ${diagnostic.message}`);
    }
  }
  if (!result.valid) process.exitCode = 1;
});

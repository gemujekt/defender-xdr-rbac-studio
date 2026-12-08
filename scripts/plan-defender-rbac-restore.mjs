import { planDefenderRbacRestore } from "../src/domain/defender-rbac-restore-planner.mjs";
import { validateTenantSnapshotDocument } from "../src/infrastructure/importers/tenant-snapshot-validation.mjs";
import { deriveEd25519KeyId } from "../src/infrastructure/integrity/ed25519-key-material.mjs";
import { verifySignedTenantSnapshotEnvelope } from "../src/infrastructure/integrity/signed-tenant-snapshot-envelope.mjs";
import { verifyTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";
import {
  CliUsageError,
  defineCliUsage,
  parseNamedArguments,
  parseNonNegativeSafeInteger,
  parseVerificationTime,
  readJsonFile,
  readTextFile,
  requireOption,
  runCli
} from "./snapshot-signing-cli-helpers.mjs";

const USAGE = defineCliUsage({
  command: "npm run restore:plan --",
  summary: "Derive a restore plan from a signed backup and the current snapshot (plan only, no changes).",
  synopsis: "npm run restore:plan -- --backup <signed-backup.json> --current <current-snapshot.json> --public-key <public.pem> --expected-contract-fingerprint <sha256:…> [--key-id <id>] [--now <timestamp>] [--max-current-age-ms <milliseconds>]",
  description: [
    "The backup must be authentic, trusted, authoritative and unmodified. The plan is",
    "printed as JSON; no Microsoft APIs are called and nothing in the tenant is changed."
  ],
  options: [
    ["--backup <file>", "Signed snapshot of the backup (JSON). Required."],
    ["--current <file>", "Current tenant snapshot (JSON). Required."],
    ["--public-key <file>", "Trusted public Ed25519 key (PEM). Required."],
    ["--expected-contract-fingerprint <value>", "Expected fingerprint of the data format: sha256: followed by 64 lowercase hex digits. Required."],
    ["--key-id <id>", "Expected key ID; default: derived from the key."],
    ["--now <timestamp>", "Verification time (ISO 8601); default: now."],
    ["--max-current-age-ms <milliseconds>", "Maximum age of the current snapshot in milliseconds."]
  ],
  exitCodes: [
    ["0", "Plan created; the backup is restorable."],
    ["1", "Not restorable, check failed or input not readable."],
    ["2", "Invocation error, e.g. invalid fingerprint or timestamp."]
  ],
  examples: [
    "npm run restore:plan -- --backup snapshot.signed.json --current current-snapshot.json --public-key /secure/public.pem --expected-contract-fingerprint sha256:<64 hex> --max-current-age-ms 900000 > restore-plan.json"
  ]
});

await runCli(USAGE, () => {
  const options = parseNamedArguments(process.argv.slice(2), {
    values: ["--backup", "--current", "--public-key", "--expected-contract-fingerprint", "--key-id", "--now", "--max-current-age-ms"]
  });
  const backupPath = requireOption(options, "--backup");
  const currentPath = requireOption(options, "--current");
  const publicKeyPath = requireOption(options, "--public-key");
  const expectedContractFingerprint = requireOption(options, "--expected-contract-fingerprint");
  if (!/^sha256:[a-f0-9]{64}$/u.test(expectedContractFingerprint)) {
    throw new CliUsageError("--expected-contract-fingerprint must have the form sha256:<64 lowercase hex digits>.", { code: "cli.invalid-value" });
  }
  const verificationNow = parseVerificationTime(options["--now"]);
  const maxCurrentAgeMs = parseNonNegativeSafeInteger(options["--max-current-age-ms"], "--max-current-age-ms");
  const { document: envelope } = readJsonFile(backupPath, { option: "--backup" });
  const { document: currentSnapshot } = readJsonFile(currentPath, { option: "--current" });
  const { text: publicKey } = readTextFile(publicKeyPath, { option: "--public-key" });
  const keyId = options["--key-id"] ?? deriveEd25519KeyId(publicKey);
  const plannerNow = maxCurrentAgeMs === undefined
    ? undefined
    : verificationNow ?? Date.now();

  const verification = verifySignedTenantSnapshotEnvelope(envelope, {
    trustedKeys: new Map([[keyId, publicKey]]),
    expectedTenantId: currentSnapshot?.tenant?.id,
    now: verificationNow,
    requireAuthoritative: true
  });
  const backupSnapshot = envelope?.snapshot;
  const currentValidation = validateTenantSnapshotDocument(currentSnapshot, { migrateLegacy: false });
  const currentHashVerification = verifyTenantSnapshotContentHash(currentSnapshot);
  const fullyVerified = verification.valid === true
    && verification.authentic === true
    && verification.trusted === true
    && verification.contentHashValid === true
    && verification.snapshotValid === true
    && verification.authoritative === true;

  const plan = planDefenderRbacRestore({
    backupSnapshot,
    currentSnapshot,
    now: plannerNow,
    maxCurrentAgeMs,
    expectedContractFingerprint,
    backupVerification: {
      verified: fullyVerified,
      valid: verification.valid,
      authentic: verification.authentic,
      trusted: verification.trusted,
      contentHashValid: verification.contentHashValid,
      snapshotValid: verification.snapshotValid,
      authoritative: verification.authoritative,
      method: "Ed25519/RFC8785 signed tenant snapshot envelope",
      keyId: envelope?.signature?.keyId ?? null,
      snapshotId: envelope?.snapshotId ?? null,
      contentHash: envelope?.contentHash ?? null
    },
    currentIntegrity: {
      ...currentHashVerification,
      snapshotId: currentSnapshot?.snapshotId ?? null,
      contentHash: currentSnapshot?.contentHash ?? null
    },
    backupValidation: verification.snapshotValidation,
    currentValidation
  });

  console.log(JSON.stringify(plan, null, 2));
  if (!plan.restorable) process.exitCode = 1;
});

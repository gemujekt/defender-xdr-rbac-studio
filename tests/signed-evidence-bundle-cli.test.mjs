import assert from "node:assert/strict";
import {
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  CliOutputDurabilityError,
  writeTextFile
} from "../scripts/integrity-cli-helpers.mjs";
import { createEvidenceBundle } from "../src/infrastructure/integrity/evidence-bundle.mjs";
import { evidenceBundleInput } from "./evidence-bundle-fixture-data.mjs";

const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const scripts = {
  create: join(projectRoot, "scripts", "create-evidence-bundle.mjs"),
  keygen: join(projectRoot, "scripts", "generate-evidence-bundle-signing-key.mjs"),
  sign: join(projectRoot, "scripts", "sign-evidence-bundle.mjs"),
  verify: join(projectRoot, "scripts", "verify-signed-evidence-bundle.mjs")
};
const temporaryDirectory = mkdtempSync(join(tmpdir(), "defender-rbac-evidence-cli-"));
const inputPath = join(temporaryDirectory, "evidence-input.json");
const projectPath = join(temporaryDirectory, "source-project.json");
const trustPath = join(temporaryDirectory, "source-trust.json");
const bundlePath = join(temporaryDirectory, "evidence-bundle.json");
const privateKeyPath = join(temporaryDirectory, "evidence-private.pem");
const publicKeyPath = join(temporaryDirectory, "evidence-public.pem");
const wrongPrivateKeyPath = join(temporaryDirectory, "wrong-private.pem");
const wrongPublicKeyPath = join(temporaryDirectory, "wrong-public.pem");
const signedPath = join(temporaryDirectory, "evidence-bundle.signed.json");
const signedAt = "2026-07-19T12:06:00.000Z";
const verificationNow = "2026-07-19T12:07:00.000Z";

const execute = arguments_ => spawnSync(process.execPath, arguments_, {
  cwd: projectRoot,
  encoding: "utf8"
});
const writeJson = (path, value) => writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`, "utf8");
const commonVerificationArguments = () => [
  scripts.verify,
  "--input", signedPath,
  "--public-key", publicKeyPath,
  "--project", projectPath,
  "--trust", trustPath,
  "--tenant-id", evidenceBundleInput.tenant.id,
  "--project-id", evidenceBundleInput.projectIdentity.id,
  "--now", verificationNow,
  "--json"
];

function createDirectoryDurabilityHarness(target, expectedText, {
  closeError,
  expectTemporary = false,
  failSync = false,
  openError
} = {}) {
  const events = [];
  const descriptor = Symbol("directory-descriptor");
  return {
    events,
    durability: {
      platform: "linux",
      observer(event) {
        events.push(event);
      },
      openDirectory(directory) {
        events.push("open-directory");
        assert.equal(directory, dirname(target));
        assert.equal(readFileSync(target, "utf8"), expectedText, "publication must precede directory fsync");
        assert.equal(
          readdirSync(directory).some(name => name.endsWith(".tmp")),
          expectTemporary,
          expectTemporary
            ? "failed cleanup must remain visible to the durability boundary"
            : "the same-directory staging link must be removed before directory fsync"
        );
        if (openError) throw openError;
        return descriptor;
      },
      syncDirectory(receivedDescriptor) {
        events.push("sync-directory");
        assert.equal(receivedDescriptor, descriptor);
        if (failSync) throw new Error("injected directory fsync failure");
      },
      closeDirectory(receivedDescriptor) {
        events.push("close-directory");
        assert.equal(receivedDescriptor, descriptor);
        if (closeError) throw closeError;
      }
    }
  };
}

try {
  const linkedOutputPath = join(temporaryDirectory, "durable-linked-output.txt");
  const linkedHarness = createDirectoryDurabilityHarness(linkedOutputPath, "linked output\n");
  assert.equal(
    writeTextFile(linkedOutputPath, "linked output\n", { durability: linkedHarness.durability }),
    linkedOutputPath
  );
  assert.deepEqual(linkedHarness.events, [
    "before:cli-output-directory-fsync",
    "open-directory",
    "sync-directory",
    "close-directory",
    "after:cli-output-directory-fsync"
  ]);

  const renamedOutputPath = join(temporaryDirectory, "durable-renamed-output.txt");
  writeFileSync(renamedOutputPath, "old output\n", "utf8");
  const renamedHarness = createDirectoryDurabilityHarness(renamedOutputPath, "new output\n");
  assert.equal(
    writeTextFile(renamedOutputPath, "new output\n", {
      force: true,
      durability: renamedHarness.durability
    }),
    renamedOutputPath
  );
  assert.deepEqual(renamedHarness.events, [
    "before:cli-output-directory-fsync",
    "open-directory",
    "sync-directory",
    "close-directory",
    "after:cli-output-directory-fsync"
  ]);

  const ambiguousOutputPath = join(temporaryDirectory, "ambiguous-durability-output.txt");
  const failingHarness = createDirectoryDurabilityHarness(
    ambiguousOutputPath,
    "published before durability failure\n",
    { failSync: true }
  );
  assert.throws(
    () => writeTextFile(ambiguousOutputPath, "published before durability failure\n", {
      durability: failingHarness.durability
    }),
    error => error instanceof CliOutputDurabilityError
      && error.code === "cli-output-durability-failed"
      && error.path === ambiguousOutputPath
      && error.cause?.message === "injected directory fsync failure",
    "a failed directory fsync must not be reported as successful publication"
  );
  assert.equal(
    readFileSync(ambiguousOutputPath, "utf8"),
    "published before durability failure\n",
    "the durability error must honestly preserve that atomic publication may already be visible"
  );
  assert.deepEqual(failingHarness.events, [
    "before:cli-output-directory-fsync",
    "open-directory",
    "sync-directory",
    "close-directory"
  ]);

  const cleanupFailureOutputPath = join(temporaryDirectory, "published-before-cleanup-failure.txt");
  const cleanupError = new Error("injected temporary unlink failure");
  const cleanupFailureHarness = createDirectoryDurabilityHarness(
    cleanupFailureOutputPath,
    "target linked before cleanup failure\n",
    { expectTemporary: true }
  );
  let retainedTemporaryPath;
  cleanupFailureHarness.durability.unlinkTemporary = temporaryPath => {
    cleanupFailureHarness.events.push("unlink-temporary");
    retainedTemporaryPath = temporaryPath;
    throw cleanupError;
  };
  assert.throws(
    () => writeTextFile(cleanupFailureOutputPath, "target linked before cleanup failure\n", {
      durability: cleanupFailureHarness.durability
    }),
    error => error instanceof CliOutputDurabilityError
      && error.code === "cli-output-durability-failed"
      && error.cause === cleanupError
      && error.directoryDurabilityConfirmed === true
      && error.temporaryCleanup === "failed",
    "a post-link temporary unlink failure must still cross the directory fsync boundary and then fail"
  );
  assert.deepEqual(cleanupFailureHarness.events, [
    "unlink-temporary",
    "before:cli-output-directory-fsync",
    "open-directory",
    "sync-directory",
    "close-directory",
    "after:cli-output-directory-fsync"
  ]);
  assert.equal(readFileSync(cleanupFailureOutputPath, "utf8"), "target linked before cleanup failure\n");
  assert.ok(retainedTemporaryPath, "the injected cleanup hook must expose the retained temporary path");
  assert.equal(readFileSync(retainedTemporaryPath, "utf8"), "target linked before cleanup failure\n");
  unlinkSync(retainedTemporaryPath);

  const openFailureOutputPath = join(temporaryDirectory, "directory-open-failure.txt");
  const openError = new Error("injected directory open failure");
  const openFailureHarness = createDirectoryDurabilityHarness(
    openFailureOutputPath,
    "published before directory open failure\n",
    { openError }
  );
  assert.throws(
    () => writeTextFile(openFailureOutputPath, "published before directory open failure\n", {
      durability: openFailureHarness.durability
    }),
    error => error instanceof CliOutputDurabilityError
      && error.cause === openError
      && error.directoryDurabilityConfirmed === false
      && error.temporaryCleanup === "complete"
  );
  assert.deepEqual(openFailureHarness.events, [
    "before:cli-output-directory-fsync",
    "open-directory"
  ], "a failed directory open must not attempt sync or close an absent descriptor");

  const closeFailureOutputPath = join(temporaryDirectory, "directory-close-failure.txt");
  const closeError = new Error("injected directory close failure");
  const closeFailureHarness = createDirectoryDurabilityHarness(
    closeFailureOutputPath,
    "published before directory close failure\n",
    { closeError }
  );
  assert.throws(
    () => writeTextFile(closeFailureOutputPath, "published before directory close failure\n", {
      durability: closeFailureHarness.durability
    }),
    error => error instanceof CliOutputDurabilityError
      && error.cause === closeError
      && error.directoryDurabilityConfirmed === false
      && error.temporaryCleanup === "complete"
  );
  assert.deepEqual(closeFailureHarness.events, [
    "before:cli-output-directory-fsync",
    "open-directory",
    "sync-directory",
    "close-directory"
  ], "an ambiguous close failure must be reported without retrying a potentially closed descriptor");

  const windowsOutputPath = join(temporaryDirectory, "windows-best-effort-output.txt");
  const windowsEvents = [];
  const unexpectedDirectoryOperation = () => {
    throw new Error("Windows best-effort publication must not claim directory fsync support");
  };
  assert.equal(
    writeTextFile(windowsOutputPath, "windows output\n", {
      durability: {
        platform: "win32",
        observer: event => { windowsEvents.push(event); },
        openDirectory: unexpectedDirectoryOperation,
        syncDirectory: unexpectedDirectoryOperation,
        closeDirectory: unexpectedDirectoryOperation
      }
    }),
    windowsOutputPath
  );
  assert.deepEqual(windowsEvents, ["unavailable:cli-output-directory-fsync"]);

  writeJson(inputPath, evidenceBundleInput);
  writeJson(projectPath, evidenceBundleInput.project);
  writeJson(trustPath, evidenceBundleInput.trust);

  const duplicateInputPath = join(temporaryDirectory, "duplicate-input.json");
  writeFileSync(duplicateInputPath, "{\"generatedAt\":\"first\",\"\\u0067eneratedAt\":\"second\"}", "utf8");
  const rejectedDuplicateInput = execute([
    scripts.create,
    "--input", duplicateInputPath,
    "--output", bundlePath
  ]);
  assert.equal(rejectedDuplicateInput.status, 1);
  assert.match(rejectedDuplicateInput.stderr, /json\.duplicate-key/);

  const created = execute([
    scripts.create,
    "--input", inputPath,
    "--output", bundlePath
  ]);
  assert.equal(created.status, 0, created.stderr || created.stdout);
  const createSummary = JSON.parse(created.stdout);
  assert.equal(createSummary.valid, true);
  assert.equal(createSummary.tenantId, evidenceBundleInput.tenant.id);
  assert.equal(createSummary.projectId, evidenceBundleInput.projectIdentity.id);
  assert.match(createSummary.bundleHash, /^sha256:[a-f0-9]{64}$/u);
  const bundle = JSON.parse(readFileSync(bundlePath, "utf8"));
  assert.deepEqual(bundle, createEvidenceBundle(structuredClone(evidenceBundleInput)));
  assert.equal(Object.hasOwn(bundle, "roles"), false, "the raw project must not be embedded in the evidence report");
  assert.equal(Object.hasOwn(bundle, "trust"), false, "the raw trust assessment must not be embedded in the evidence report");

  const bundleBeforeOverwrite = readFileSync(bundlePath, "utf8");
  const refusedOverwrite = execute([
    scripts.create,
    "--input", inputPath,
    "--output", bundlePath
  ]);
  assert.equal(refusedOverwrite.status, 2, "an existing output is an invocation error the caller resolves with --force or a new path");
  assert.match(refusedOverwrite.stderr, /Output file already exists: .*Overwrite deliberately with --force/u);
  assert.doesNotMatch(refusedOverwrite.stderr, /EEXIST|\.tmp/u, "raw errno codes and temporary file names must not leak");
  assert.equal(readFileSync(bundlePath, "utf8"), bundleBeforeOverwrite, "no-clobber failure must leave the published output intact");
  const forcedOverwrite = execute([
    scripts.create,
    "--input", inputPath,
    "--output", bundlePath,
    "--force"
  ]);
  assert.equal(forcedOverwrite.status, 0, forcedOverwrite.stderr || forcedOverwrite.stdout);
  assert.equal(readFileSync(bundlePath, "utf8"), bundleBeforeOverwrite);

  const generated = execute([
    scripts.keygen,
    "--private-key", privateKeyPath,
    "--public-key", publicKeyPath
  ]);
  assert.equal(generated.status, 0, generated.stderr || generated.stdout);
  assert.doesNotMatch(generated.stdout, /BEGIN (?:PRIVATE|PUBLIC) KEY/);
  const keySummary = JSON.parse(generated.stdout);
  assert.equal(keySummary.algorithm, "Ed25519");
  assert.equal(keySummary.purpose, "defender-rbac-evidence-bundle-signing");
  assert.match(keySummary.keyId, /^ed25519:[A-Za-z0-9_-]{43}$/u);
  assert.match(readFileSync(privateKeyPath, "utf8"), /BEGIN PRIVATE KEY/);
  assert.match(readFileSync(publicKeyPath, "utf8"), /BEGIN PUBLIC KEY/);
  if (process.platform !== "win32") assert.equal(statSync(privateKeyPath).mode & 0o777, 0o600);

  const generatedWrong = execute([
    scripts.keygen,
    "--private-key", wrongPrivateKeyPath,
    "--public-key", wrongPublicKeyPath
  ]);
  assert.equal(generatedWrong.status, 0, generatedWrong.stderr || generatedWrong.stdout);

  const duplicateBundlePath = join(temporaryDirectory, "duplicate-bundle.json");
  writeFileSync(duplicateBundlePath, "{\"kind\":\"first\",\"\\u006bind\":\"second\"}", "utf8");
  const duplicateSignPath = join(temporaryDirectory, "duplicate.signed.json");
  const rejectedDuplicateBundle = execute([
    scripts.sign,
    "--input", duplicateBundlePath,
    "--private-key", privateKeyPath,
    "--output", duplicateSignPath,
    "--signed-at", signedAt
  ]);
  assert.equal(rejectedDuplicateBundle.status, 1);
  assert.match(rejectedDuplicateBundle.stderr, /json\.duplicate-key/);

  const missingSignedAt = execute([
    scripts.sign,
    "--input", bundlePath,
    "--private-key", privateKeyPath,
    "--output", signedPath
  ]);
  assert.equal(missingSignedAt.status, 2);
  assert.match(missingSignedAt.stderr, /Required option missing: --signed-at/);

  const signed = execute([
    scripts.sign,
    "--input", bundlePath,
    "--private-key", privateKeyPath,
    "--output", signedPath,
    "--signed-at", signedAt,
    "--key-id", keySummary.keyId
  ]);
  assert.equal(signed.status, 0, signed.stderr || signed.stdout);
  assert.doesNotMatch(signed.stdout, /BEGIN PRIVATE KEY/);
  const signSummary = JSON.parse(signed.stdout);
  assert.equal(signSummary.keyId, keySummary.keyId);
  assert.equal(signSummary.bundleHash, createSummary.bundleHash);
  const envelope = JSON.parse(readFileSync(signedPath, "utf8"));
  assert.equal(envelope.signature.keyId, keySummary.keyId);
  assert.equal(Object.hasOwn(envelope.signature, "publicKey"), false);
  assert.doesNotMatch(readFileSync(signedPath, "utf8"), /PRIVATE KEY/);

  const signedBeforeOverwrite = readFileSync(signedPath, "utf8");
  const refusedSignedOverwrite = execute([
    scripts.sign,
    "--input", bundlePath,
    "--private-key", privateKeyPath,
    "--output", signedPath,
    "--signed-at", signedAt
  ]);
  assert.equal(refusedSignedOverwrite.status, 2);
  assert.match(refusedSignedOverwrite.stderr, /Output file already exists/u);
  assert.equal(readFileSync(signedPath, "utf8"), signedBeforeOverwrite, "failed sign publication must not alter the existing envelope");
  const forcedSignedOverwrite = execute([
    scripts.sign,
    "--input", bundlePath,
    "--private-key", privateKeyPath,
    "--output", signedPath,
    "--signed-at", signedAt,
    "--force"
  ]);
  assert.equal(forcedSignedOverwrite.status, 0, forcedSignedOverwrite.stderr || forcedSignedOverwrite.stdout);
  assert.equal(readFileSync(signedPath, "utf8"), signedBeforeOverwrite, "deterministic forced publication must reproduce the same envelope");

  const verified = execute([
    ...commonVerificationArguments(),
    "--key-id", keySummary.keyId
  ]);
  assert.equal(verified.status, 0, verified.stderr || verified.stdout);
  const verificationSummary = JSON.parse(verified.stdout);
  assert.deepEqual({
    valid: verificationSummary.valid,
    authentic: verificationSummary.authentic,
    trusted: verificationSummary.trusted,
    bundleHashValid: verificationSummary.bundleHashValid,
    bundleValid: verificationSummary.bundleValid,
    projectHashValid: verificationSummary.projectHashValid,
    trustHashValid: verificationSummary.trustHashValid,
    sourceBindingsVerified: verificationSummary.sourceBindingsVerified
  }, {
    valid: true,
    authentic: true,
    trusted: true,
    bundleHashValid: true,
    bundleValid: true,
    projectHashValid: true,
    trustHashValid: true,
    sourceBindingsVerified: true
  });
  assert.equal(Object.hasOwn(verificationSummary, "bundle"), false, "verification output must not echo evidence content");
  assert.doesNotMatch(verified.stdout, /BEGIN (?:PRIVATE|PUBLIC) KEY/);

  const missingSourceBinding = execute([
    scripts.verify,
    "--input", signedPath,
    "--public-key", publicKeyPath,
    "--project", projectPath,
    "--json"
  ]);
  assert.equal(missingSourceBinding.status, 2);
  assert.match(missingSourceBinding.stderr, /Required option missing: --trust/);

  const changedTrustPath = join(temporaryDirectory, "changed-trust.json");
  writeJson(changedTrustPath, { ...evidenceBundleInput.trust, authority: { authoritative: false } });
  const mismatchedTrust = execute(commonVerificationArguments().map(value => value === trustPath ? changedTrustPath : value));
  assert.equal(mismatchedTrust.status, 1);
  const mismatchedTrustSummary = JSON.parse(mismatchedTrust.stdout);
  assert.equal(mismatchedTrustSummary.authentic, true);
  assert.equal(mismatchedTrustSummary.trustHashValid, false);
  assert.equal(mismatchedTrustSummary.sourceBindingsVerified, false);
  assert.ok(mismatchedTrustSummary.diagnostics.some(item => item.code === "bundle.binding.trust-hash-mismatch"));

  const wrongExternalKey = execute(commonVerificationArguments().map(value => value === publicKeyPath ? wrongPublicKeyPath : value).concat([
    "--key-id", keySummary.keyId
  ]));
  assert.equal(wrongExternalKey.status, 1);
  const wrongKeySummary = JSON.parse(wrongExternalKey.stdout);
  assert.equal(wrongKeySummary.trusted, false);
  assert.equal(wrongKeySummary.authentic, false);
  assert.ok(wrongKeySummary.diagnostics.some(item => item.code === "trust.key-id-mismatch"));

  const tamperedPath = join(temporaryDirectory, "tampered.signed.json");
  const tampered = structuredClone(envelope);
  tampered.bundle.findings[0].message = "Tampered after signing";
  writeJson(tamperedPath, tampered);
  const tamperedVerification = execute(commonVerificationArguments().map(value => value === signedPath ? tamperedPath : value));
  assert.equal(tamperedVerification.status, 1);
  const tamperedSummary = JSON.parse(tamperedVerification.stdout);
  assert.equal(tamperedSummary.authentic, false);
  assert.equal(tamperedSummary.bundleHashValid, false);
  assert.ok(tamperedSummary.diagnostics.some(item => item.code === "content-hash.mismatch"));
  assert.ok(tamperedSummary.diagnostics.some(item => item.code === "signature.invalid"));

  const duplicateEnvelopePath = join(temporaryDirectory, "duplicate-envelope.json");
  const envelopeText = readFileSync(signedPath, "utf8");
  writeFileSync(
    duplicateEnvelopePath,
    envelopeText.replace(/("tenantId"\s*:\s*"[^"]+")/u, "$1,\n  \"tenant\\u0049d\": \"duplicate\""),
    "utf8"
  );
  const duplicateEnvelope = execute(commonVerificationArguments().map(value => value === signedPath ? duplicateEnvelopePath : value));
  assert.equal(duplicateEnvelope.status, 1);
  assert.match(duplicateEnvelope.stderr, /json\.duplicate-key/);

  const duplicateProjectPath = join(temporaryDirectory, "duplicate-project.json");
  writeFileSync(duplicateProjectPath, "{\"id\":\"first\",\"\\u0069d\":\"second\"}", "utf8");
  const duplicateSource = execute(commonVerificationArguments().map(value => value === projectPath ? duplicateProjectPath : value));
  assert.equal(duplicateSource.status, 1);
  assert.match(duplicateSource.stderr, /json\.duplicate-key/);

  const staleArguments = commonVerificationArguments();
  const nowIndex = staleArguments.indexOf("--now");
  staleArguments.splice(nowIndex, 2, "--now", "2026-07-19T13:06:00.001Z", "--max-age-ms", "3600000");
  const stale = execute(staleArguments);
  assert.equal(stale.status, 1);
  assert.ok(JSON.parse(stale.stdout).diagnostics.some(item => item.code === "signature.too-old"));

  assert.equal(
    readdirSync(temporaryDirectory).some(name => name.endsWith(".tmp")),
    false,
    "atomic publications must not leave temporary files behind"
  );

  console.log("signed evidence bundle CLI tests ok");
} finally {
  rmSync(temporaryDirectory, { recursive: true, force: true });
}

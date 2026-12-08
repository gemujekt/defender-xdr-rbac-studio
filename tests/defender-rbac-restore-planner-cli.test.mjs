import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { generateEd25519SigningKeyPair } from "../src/infrastructure/integrity/ed25519-key-material.mjs";
import { createSignedTenantSnapshotEnvelope } from "../src/infrastructure/integrity/signed-tenant-snapshot-envelope.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const cliPath = join(projectRoot, "scripts", "plan-defender-rbac-restore.mjs");
const fixturePath = join(projectRoot, "fixtures", "tenant-snapshots", "valid", "complete-canonical.json");
const temporaryDirectory = mkdtempSync(join(tmpdir(), "defender-rbac-restore-plan-cli-"));

const writeJson = (name, value) => {
  const path = join(temporaryDirectory, name);
  writeFileSync(path, JSON.stringify(value));
  return path;
};

try {
  const sourceSnapshot = JSON.parse(readFileSync(fixturePath, "utf8"));
  sourceSnapshot.producer.contractFingerprint = `sha256:${"c".repeat(64)}`;
  const signingKey = generateEd25519SigningKeyPair();
  const envelope = createSignedTenantSnapshotEnvelope(sourceSnapshot, {
    privateKey: signingKey.privateKey,
    recomputeContentHash: true,
    signedAt: "2026-07-17T10:01:00.000Z"
  });
  const currentSnapshot = withRecomputedTenantSnapshotContentHash({
    ...structuredClone(envelope.snapshot),
    snapshotId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2"
  });
  const envelopePath = writeJson("signed-backup.json", envelope);
  const currentPath = writeJson("current.json", currentSnapshot);
  const publicKeyPath = join(temporaryDirectory, "trusted-public.pem");
  writeFileSync(publicKeyPath, signingKey.publicKeyPem);

  const execute = (
    backupPath,
    currentSnapshotPath = currentPath,
    extraArguments = [],
    expectedFingerprint = `sha256:${"c".repeat(64)}`
  ) => spawnSync(process.execPath, [
    cliPath,
    "--backup", backupPath,
    "--current", currentSnapshotPath,
    "--public-key", publicKeyPath,
    ...(expectedFingerprint === null ? [] : ["--expected-contract-fingerprint", expectedFingerprint]),
    "--now", "2026-07-17T10:02:00.000Z",
    ...extraArguments
  ], {
    cwd: projectRoot,
    encoding: "utf8"
  });

  const successful = execute(envelopePath);
  assert.equal(successful.status, 0, successful.stderr || successful.stdout);
  assert.equal(successful.stderr, "");
  const plan = JSON.parse(successful.stdout);
  assert.equal(plan.kind, "defender-rbac-restore-dry-run");
  assert.equal(plan.mode, "read-only");
  assert.equal(plan.writeImplemented, false);
  assert.equal(plan.backup.verification.valid, true);
  assert.equal(plan.backup.verification.authentic, true);
  assert.equal(plan.backup.verification.trusted, true);
  assert.equal(plan.restorable, true);
  assert.deepEqual(plan.executionOrder, []);

  const missingExpected = execute(envelopePath, currentPath, [], null);
  assert.equal(missingExpected.status, 2);
  assert.match(missingExpected.stderr, /Required option missing: --expected-contract-fingerprint/);
  const invalidExpected = execute(envelopePath, currentPath, [], "sha256:ABC");
  assert.equal(invalidExpected.status, 2, "an invalid fingerprint is an invocation error like every other invalid option value");
  assert.match(invalidExpected.stderr, /^Usage error · --expected-contract-fingerprint must have the form sha256:<64 lowercase hex digits>\./u);

  const freshBounded = execute(envelopePath, currentPath, ["--max-current-age-ms", "180000"]);
  assert.equal(freshBounded.status, 0, freshBounded.stderr || freshBounded.stdout);
  const freshBoundedPlan = JSON.parse(freshBounded.stdout);
  assert.equal(freshBoundedPlan.restorable, true);
  assert.equal(freshBoundedPlan.temporalPolicy.currentAgeMs, 120000);

  const staleBounded = execute(envelopePath, currentPath, ["--max-current-age-ms", "60000"]);
  assert.equal(staleBounded.status, 1, staleBounded.stderr || staleBounded.stdout);
  const staleBoundedPlan = JSON.parse(staleBounded.stdout);
  assert.deepEqual(staleBoundedPlan.operations, []);
  assert.ok(staleBoundedPlan.blockers.some(blocker => blocker.code === "current-snapshot-too-old"));

  const tamperedEnvelope = structuredClone(envelope);
  tamperedEnvelope.snapshot.data.defenderRoleDefinitions[0].payload.description = "Tampered after signing";
  const tampered = execute(writeJson("tampered-backup.json", tamperedEnvelope));
  assert.equal(tampered.status, 1, tampered.stderr || tampered.stdout);
  assert.equal(tampered.stderr, "");
  const blockedPlan = JSON.parse(tampered.stdout);
  assert.equal(blockedPlan.restorable, false);
  assert.deepEqual(blockedPlan.operations, []);
  assert.ok(blockedPlan.blockers.some(blocker => blocker.code === "backup-verification-not-bound"));

  const tamperedCurrentSnapshot = structuredClone(currentSnapshot);
  tamperedCurrentSnapshot.data.defenderRoleDefinitions[0].payload.description = "Tampered current state without rehash";
  const currentTamper = execute(envelopePath, writeJson("tampered-current.json", tamperedCurrentSnapshot));
  assert.equal(currentTamper.status, 1, currentTamper.stderr || currentTamper.stdout);
  assert.equal(currentTamper.stderr, "");
  const currentTamperPlan = JSON.parse(currentTamper.stdout);
  assert.equal(currentTamperPlan.restorable, false);
  assert.deepEqual(currentTamperPlan.operations, []);
  assert.ok(currentTamperPlan.blockers.some(blocker => blocker.code === "current-content-hash-invalid"));

  console.log("Defender RBAC restore planner CLI tests ok");
} finally {
  rmSync(temporaryDirectory, { recursive: true, force: true });
}

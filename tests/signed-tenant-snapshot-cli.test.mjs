import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  DuplicateJsonKeyError,
  ForbiddenJsonKeyError,
  parseJsonRejectingDuplicateKeys
} from "../scripts/snapshot-signing-cli-helpers.mjs";

const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const scripts = {
  keygen: join(projectRoot, "scripts", "generate-snapshot-signing-key.mjs"),
  sign: join(projectRoot, "scripts", "sign-tenant-snapshot.mjs"),
  verify: join(projectRoot, "scripts", "verify-signed-tenant-snapshot.mjs")
};
const snapshotPath = join(projectRoot, "fixtures", "tenant-snapshots", "valid", "complete-canonical.json");
const temporaryDirectory = mkdtempSync(join(tmpdir(), "defender-rbac-signing-cli-"));
const privateKeyPath = join(temporaryDirectory, "snapshot-signing-private.pem");
const publicKeyPath = join(temporaryDirectory, "snapshot-signing-public.pem");
const signedPath = join(temporaryDirectory, "snapshot.signed.json");
const duplicateSnapshotPath = join(temporaryDirectory, "snapshot-duplicate-key.json");

const execute = arguments_ => spawnSync(process.execPath, arguments_, {
  cwd: projectRoot,
  encoding: "utf8"
});

assert.deepEqual(parseJsonRejectingDuplicateKeys("[1,1,{\"name\":\"same array values are valid\"}]"), [
  1,
  1,
  { name: "same array values are valid" }
]);
assert.throws(
  () => parseJsonRejectingDuplicateKeys("{\"outer\":{\"name\":1,\"\\u006eame\":2}}"),
  error => error instanceof DuplicateJsonKeyError
    && error.code === "json.duplicate-key"
    && error.path === "/outer/name",
  "decoded duplicate keys must be rejected at nested object levels"
);
assert.throws(
  () => parseJsonRejectingDuplicateKeys("[{\"id\":1,\"\\u0069d\":2}]"),
  error => error instanceof DuplicateJsonKeyError && error.path === "/0/id",
  "objects nested in arrays remain duplicate-key checked"
);
assert.throws(
  () => parseJsonRejectingDuplicateKeys("{\"id\":1,\"id\":2}"),
  error => error instanceof DuplicateJsonKeyError && error.path === "/id",
  "root object duplicate keys must be rejected"
);

for (const [document, expectedPath] of [
  ['{"__proto__":{"polluted":true}}', "/__proto__"],
  ['{"safe":{"constructor":{"prototype":{"polluted":true}}}}', "/safe/constructor"],
  ['{"safe":{"\\u0070rototype":true}}', "/safe/prototype"]
]) {
  assert.throws(
    () => parseJsonRejectingDuplicateKeys(document),
    error => error instanceof ForbiddenJsonKeyError
      && error.code === "json.forbidden-key"
      && error.path === expectedPath,
    `prototype-pollution key at ${expectedPath} must be rejected before JSON.parse`
  );
}

try {
  const generated = execute([
    scripts.keygen,
    "--private-key", privateKeyPath,
    "--public-key", publicKeyPath
  ]);
  assert.equal(generated.status, 0, generated.stderr || generated.stdout);
  assert.doesNotMatch(generated.stdout, /BEGIN (?:PRIVATE|PUBLIC) KEY/);
  const keySummary = JSON.parse(generated.stdout);
  assert.match(keySummary.keyId, /^ed25519:[A-Za-z0-9_-]{43}$/);
  assert.match(readFileSync(privateKeyPath, "utf8"), /BEGIN PRIVATE KEY/);
  assert.match(readFileSync(publicKeyPath, "utf8"), /BEGIN PUBLIC KEY/);
  if (process.platform !== "win32") {
    assert.equal(statSync(privateKeyPath).mode & 0o777, 0o600);
  }

  const privateKeyBeforeForceAttempt = readFileSync(privateKeyPath, "utf8");
  const publicKeyBeforeForceAttempt = readFileSync(publicKeyPath, "utf8");
  const removedForceOption = execute([
    scripts.keygen,
    "--private-key", privateKeyPath,
    "--public-key", publicKeyPath,
    "--force"
  ]);
  assert.equal(removedForceOption.status, 2);
  assert.match(removedForceOption.stderr, /Unknown option: --force/);
  assert.equal(readFileSync(privateKeyPath, "utf8"), privateKeyBeforeForceAttempt);
  assert.equal(readFileSync(publicKeyPath, "utf8"), publicKeyBeforeForceAttempt);

  const refusedOverwrite = execute([
    scripts.keygen,
    "--private-key", privateKeyPath,
    "--public-key", publicKeyPath
  ]);
  assert.equal(refusedOverwrite.status, 2);
  assert.match(refusedOverwrite.stderr, /Key file already exists: .*never overwritten/u);

  writeFileSync(duplicateSnapshotPath, "{\"kind\":\"first\",\"nested\":{\"id\":1,\"\\u0069d\":2}}", "utf8");
  const duplicateKeyImport = execute([
    scripts.sign,
    "--input", duplicateSnapshotPath,
    "--private-key", privateKeyPath,
    "--output", signedPath
  ]);
  assert.equal(duplicateKeyImport.status, 1);
  assert.match(duplicateKeyImport.stderr, /json\.duplicate-key/);

  const refusedBadHash = execute([
    scripts.sign,
    "--input", snapshotPath,
    "--private-key", privateKeyPath,
    "--output", signedPath,
    "--signed-at", "2026-07-17T10:01:00.000Z"
  ]);
  assert.equal(refusedBadHash.status, 1);
  assert.match(refusedBadHash.stderr, /content-hash.invalid/);

  const signed = execute([
    scripts.sign,
    "--input", snapshotPath,
    "--private-key", privateKeyPath,
    "--output", signedPath,
    "--signed-at", "2026-07-17T10:01:00.000Z",
    "--recompute-content-hash"
  ]);
  assert.equal(signed.status, 0, signed.stderr || signed.stdout);
  assert.equal(JSON.parse(signed.stdout).keyId, keySummary.keyId);
  assert.equal(JSON.parse(readFileSync(signedPath, "utf8")).signature.keyId, keySummary.keyId);

  const verified = execute([
    scripts.verify,
    "--input", signedPath,
    "--public-key", publicKeyPath,
    "--tenant-id", "11111111-1111-4111-8111-111111111111",
    "--snapshot-id", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
    "--json"
  ]);
  assert.equal(verified.status, 0, verified.stderr || verified.stdout);
  const verificationSummary = JSON.parse(verified.stdout);
  assert.equal(verificationSummary.valid, true);
  assert.equal(verificationSummary.authentic, true);
  assert.equal(verificationSummary.contentHashValid, true);
  assert.equal(Object.hasOwn(verificationSummary, "snapshotValidation"), false, "CLI output must not echo the embedded snapshot");

  const wrongTenant = execute([
    scripts.verify,
    "--input", signedPath,
    "--public-key", publicKeyPath,
    "--tenant-id", "99999999-9999-4999-8999-999999999999",
    "--json"
  ]);
  assert.equal(wrongTenant.status, 1);
  const wrongTenantSummary = JSON.parse(wrongTenant.stdout);
  assert.equal(wrongTenantSummary.authentic, true);
  assert.ok(wrongTenantSummary.diagnostics.some(item => item.code === "binding.unexpected-tenant"));

  const stale = execute([
    scripts.verify,
    "--input", signedPath,
    "--public-key", publicKeyPath,
    "--max-age-ms", "1",
    "--json"
  ]);
  assert.equal(stale.status, 1);
  assert.ok(JSON.parse(stale.stdout).diagnostics.some(item => item.code === "signature.too-old"));

  console.log("signed tenant snapshot CLI tests ok");
} finally {
  rmSync(temporaryDirectory, { recursive: true, force: true });
}

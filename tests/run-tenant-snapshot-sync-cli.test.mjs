import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  describeResult,
  detailLines,
  nextDelayMs,
  parseArguments,
  resolveConfiguration,
  sleep
} from "../scripts/run-tenant-snapshot-sync.mjs";

const script = fileURLToPath(new URL("../scripts/run-tenant-snapshot-sync.mjs", import.meta.url));
const TENANT_ID = "10000000-0000-4000-8000-00000000cc01";
const CLIENT_ID = "20000000-0000-4000-8000-00000000cc01";
const SECRET = "cli-test-secret-never-printed";

function run(args, { env = {}, preload = null } = {}) {
  const result = spawnSync(process.execPath, [...(preload ? ["--import", preload] : []), script, ...args], {
    encoding: "utf8",
    env: { PATH: process.env.PATH, ...env },
    timeout: 30_000
  });
  return { status: result.status, stdout: result.stdout, stderr: result.stderr };
}

function assertUsageError(result, pattern) {
  assert.equal(result.status, 2, `${result.stdout}\n${result.stderr}`);
  assert.match(result.stderr, pattern);
  assert.match(result.stderr, /Help: npm run sync:tenant -- --help/u);
  assert.doesNotMatch(result.stderr, /\n\s+at /u, "no stack trace");
  assert.doesNotMatch(result.stderr, /TypeError|RangeError/u);
}

const base = ["--tenant-id", TENANT_ID, "--client-id", CLIENT_ID];

// Help is a regular exit, not a usage error.
for (const flag of ["--help", "-h"]) {
  const result = run([flag]);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /Usage: npm run sync:tenant/u);
  assert.match(result.stdout, /--partial-retry-ms/u);
  assert.match(result.stdout, /Retry-After/u);
  assert.equal(result.stderr, "");
}

// Unknown or mistyped options never start a run.
assertUsageError(run([...base, "--polll-interval-ms", "60000"]), /Unknown option --polll-interval-ms\. Did you mean --poll-interval-ms\?/u);
assertUsageError(run([...base, "--include-mde-machine"]), /Did you mean --include-mde-machines\?/u);
assertUsageError(run(["--help-me"]), /Unknown option --help-me/u);
assertUsageError(run([...base, "positional"]), /Unexpected argument “positional”/u);
assertUsageError(run(["--tenant-id", "--client-id", CLIENT_ID]), /Missing value for --tenant-id/u);
assertUsageError(run([...base, "--once", "--once"]), /specified more than once/u);
assertUsageError(run([...base, "--once=yes"]), /does not take a value/u);

// Values are validated before anything is composed.
assertUsageError(run(["--tenant-id", "nope", "--client-id", CLIENT_ID]), /--tenant-id must be a GUID/u);
assertUsageError(run(["--tenant-id", TENANT_ID]), /required option --client-id is missing/u);
assertUsageError(run([...base, "--client-secret-env", "X", "--transport-timeout-ms", "300000"]), /--transport-timeout-ms must be between 1000 and 120000/u);
assertUsageError(run([...base, "--client-secret-env", "X", "--poll-interval-ms", "15m"]), /expects an integer/u);
assertUsageError(run([...base, "--client-secret-env", "X", "--partial-retry-ms", "3600000", "--poll-interval-ms", "600000"]), /must not be greater than --poll-interval-ms/u);
assertUsageError(run(base), /--certificate-file \(recommended\) or --client-secret-env/u);
assertUsageError(run([...base, "--client-secret-env", "UNSET_SECRET_VARIABLE"]), /UNSET_SECRET_VARIABLE is empty or not set/u);
assertUsageError(run([...base, "--client-secret-env", "not valid!"]), /name of an environment variable/u);
// Review: a secret passed in place of the variable name is never echoed.
{
  const leaked = "abc8Q~Secret.Value-123";
  const result = run([...base, "--client-secret-env", leaked]);
  assertUsageError(result, /not the secret itself/u);
  assert.ok(!result.stderr.includes(leaked) && !result.stdout.includes(leaked), "the rejected value must not reach the logs");
}
assertUsageError(run([...base, "positional"]), /npm run sync:tenant -- --tenant-id/u);
assertUsageError(run([...base, "--certificate-file", "/nonexistent/collector.pem"]), /not readable: The file was not found/u);

const workDir = await mkdtemp(join(tmpdir(), "defender-rbac-sync-cli-"));
try {
  // A certificate file without certificate block is rejected at start, with
  // the provider message and without a stack trace.
  const keyOnly = join(workDir, "key-only.pem");
  await writeFile(keyOnly, generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
  assertUsageError(run([...base, "--certificate-file", keyOnly]), /CERTIFICATE block/u);

  // --name=value syntax is accepted.
  assert.equal(parseArguments(["--poll-interval-ms=120000"])["--poll-interval-ms"], "120000");

  // An offline --once run against a rejecting token endpoint persists the
  // failure, prints the actionable cause and exits with 1.
  const preload = join(workDir, "fake-fetch.mjs");
  await writeFile(preload, `
globalThis.fetch = async url => {
  if (String(url).startsWith("https://login.microsoftonline.com/")) {
    return new Response(JSON.stringify({ error: "invalid_client", error_codes: [7000222], error_description: "expired ${SECRET}" }), { status: 401, headers: { "content-type": "application/json" } });
  }
  throw new Error("unexpected network access " + url);
};
`);
  const storeDir = join(workDir, "store");
  const failed = run([...base, "--client-secret-env", "CLI_SECRET", "--store-dir", storeDir, "--once"], {
    env: { CLI_SECRET: SECRET },
    preload
  });
  assert.equal(failed.status, 1, `${failed.stdout}\n${failed.stderr}`);
  assert.match(failed.stdout, /Collection service started: tenant 10000000-0000-4000-8000-00000000cc01/u);
  assert.match(failed.stdout, /Run finished: status=failed outcome=failure revision=1 freshness=unknown error=graph\.token-request-rejected next-run=/u);
  assert.match(failed.stdout, /Message: .*AADSTS7000222.*client secret has expired/u);
  assert.equal(`${failed.stdout}${failed.stderr}`.includes(SECRET), false, "the secret is never printed");
  const revisions = await readdir(join(storeDir, TENANT_ID, "revisions"));
  assert.equal(revisions.length, 1, "the failure is durable");
  const record = JSON.parse(await readFile(join(storeDir, TENANT_ID, "revisions", revisions[0]), "utf8"));
  assert.equal(record.syncState.consecutiveFailures, 1);
} finally {
  await rm(workDir, { recursive: true, force: true });
}

// Configuration defaults and freshness.
{
  const configuration = resolveConfiguration(parseArguments([...base, "--client-secret-env", "S"]), { S: SECRET });
  assert.equal(configuration.pollIntervalMs, 900_000);
  assert.equal(configuration.partialRetryMs, 60_000);
  assert.equal(configuration.maxRunDurationMs, 480_000);
  assert.equal(configuration.transportTimeoutMs, 60_000);
  assert.equal(configuration.includeMdeMachines, false);
  assert.deepEqual(configuration.credential, { clientSecret: SECRET });
}

// Scheduling: persisted failures follow the durable backoff; unpersisted
// failures (store or lease unavailable) back off locally instead of looping.
{
  const settings = { pollIntervalMs: 900_000 };
  assert.equal(nextDelayMs({ status: "busy" }, settings), 30_000);
  let streak = 0;
  const counter = () => { streak += 1; return streak; };
  assert.equal(nextDelayMs({ status: "failed", syncState: null }, settings, counter), 30_000);
  assert.equal(nextDelayMs({ status: "failed", syncState: null }, settings, counter), 60_000);
  assert.equal(nextDelayMs({ status: "failed", syncState: { nextAttemptAt: new Date(Date.now() - 1_000).toISOString() } }, settings, counter), 120_000);
  const later = nextDelayMs({ status: "failed", syncState: { nextAttemptAt: new Date(Date.now() + 40 * 60_000).toISOString() } }, settings);
  assert.ok(later > 39 * 60_000 && later <= 40 * 60_000, "a persisted backoff beyond the poll interval is respected");
  assert.equal(nextDelayMs({ status: "published", syncState: { nextAttemptAt: new Date(Date.now() + 10 * 3_600_000).toISOString() } }, settings), 7_200_000);
  assert.equal(nextDelayMs({ status: "published", syncState: {} }, settings), 900_000);
  for (let index = 0; index < 20; index += 1) counter();
  assert.equal(nextDelayMs({ status: "failed" }, settings, counter), 900_000, "the local backoff is capped at the poll interval");
}

// Result formatting keeps the documented first line and adds details.
{
  const line = describeResult({
    status: "failed",
    outcome: "failure",
    revision: 3,
    error: { code: "lease-fenced", message: "The lease has expired." },
    cause: { code: "graph.http-503", message: "The service reported a transient error." },
    syncState: { freshness: "stale", nextAttemptAt: "2026-09-27T10:00:00.000Z" }
  });
  assert.equal(line, "status=failed outcome=failure revision=3 freshness=stale error=lease-fenced cause=graph.http-503 next-run=2026-09-27T10:00:00.000Z");
  const details = detailLines({
    status: "published",
    outcome: "partial",
    sources: [
      { id: "defender-rbac", status: "complete", pages: 3, retries: 1, errors: [] },
      { id: "mde-machines", status: "forbidden", pages: 0, retries: 0, errors: [{ code: "mde.http-403", message: "Access\ndenied." }] }
    ]
  });
  assert.deepEqual(details, [
    "Source defender-rbac: complete · 3 pages · 1 retry",
    "Source mde-machines: forbidden · 0 pages · 0 retries · 1 error",
    "  mde.http-403: Access denied."
  ]);
  const leaseDetails = detailLines({ status: "failed", error: { code: "lease-fenced", message: "x" } });
  assert.ok(leaseDetails.some(entry => entry.includes("Another run")));
}

// The daemon's wait neither leaks abort listeners across cycles nor ignores
// an abort that arrives while waiting.
{
  const controller = new AbortController();
  let added = 0;
  let removed = 0;
  const signal = controller.signal;
  const originalAdd = signal.addEventListener.bind(signal);
  const originalRemove = signal.removeEventListener.bind(signal);
  signal.addEventListener = (...args) => { added += 1; return originalAdd(...args); };
  signal.removeEventListener = (...args) => { removed += 1; return originalRemove(...args); };
  for (let index = 0; index < 15; index += 1) await sleep(1, signal);
  assert.equal(added, 15);
  assert.equal(removed, 15, "every completed wait removes its abort listener");
  const startedAt = Date.now();
  const pending = sleep(60_000, signal);
  controller.abort();
  await pending;
  assert.ok(Date.now() - startedAt < 1_000, "an abort ends the wait immediately");
  await sleep(60_000, signal);
}

console.log("tenant snapshot sync CLI tests ok");

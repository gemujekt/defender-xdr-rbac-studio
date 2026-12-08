// Production collection service for the live tenant connection: composes the
// app-only token provider (client credentials, certificate recommended), the
// GET-only Microsoft transport, the Graph collector, the trust assessment,
// the durable snapshot repository and the lease lock into the tested polling
// orchestrator (src/application/run-tenant-snapshot-sync.mjs).
// Single run: --once (for cron/task scheduler). Continuous operation: without
// --once the process schedules the next run from the persisted sync state.
// Secrets reach the process only through a certificate file outside the
// package or an environment variable; they are never logged.
import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { assessImportDocument } from "../src/app/node-import-trust.mjs";
import { createTenantSnapshotPollingSync } from "../src/application/run-tenant-snapshot-sync.mjs";
import { createEntraClientCredentialsTokenProvider } from "../src/infrastructure/auth/entra-client-credentials-token-provider.mjs";
import { createGraphTenantSnapshotCollector } from "../src/infrastructure/collector/graph-tenant-snapshot-collector.mjs";
import { createMicrosoftGetTransport } from "../src/infrastructure/http/microsoft-get-transport.mjs";
import { createFileLeaseLock } from "../src/infrastructure/locks/file-lease-lock.mjs";
import { createFileTenantSnapshotStore } from "../src/infrastructure/persistence/file-tenant-snapshot-store.mjs";

const MINUTE = 60 * 1000;
const HOUR = 60 * MINUTE;
const MIB = 1024 * 1024;
const FRESHNESS_GRACE_MS = 5 * MINUTE;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const ENVIRONMENT_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/u;

const OPTIONS = Object.freeze({
  "--tenant-id": { kind: "value" },
  "--client-id": { kind: "value" },
  "--certificate-file": { kind: "value" },
  "--client-secret-env": { kind: "value" },
  "--store-dir": { kind: "value" },
  "--include-entra-roles": { kind: "flag" },
  "--include-pim": { kind: "flag" },
  "--include-mde-machines": { kind: "flag" },
  "--once": { kind: "flag" },
  "--force": { kind: "flag" },
  "--poll-interval-ms": { kind: "integer", fallback: 15 * MINUTE, minimum: MINUTE, maximum: 24 * HOUR },
  "--partial-retry-ms": { kind: "integer", fallback: MINUTE, minimum: 10_000, maximum: 24 * HOUR },
  "--max-run-duration-ms": { kind: "integer", fallback: 8 * MINUTE, minimum: 30_000, maximum: HOUR },
  "--max-age-ms": { kind: "integer", fallback: 24 * HOUR, minimum: MINUTE, maximum: 30 * 24 * HOUR },
  "--transport-timeout-ms": { kind: "integer", fallback: 60_000, minimum: 1_000, maximum: 120_000 },
  "--max-total-response-bytes": { kind: "integer", fallback: 64 * MIB, minimum: MIB, maximum: 512 * MIB },
  "--help": { kind: "flag" },
  "-h": { kind: "flag", alias: "--help" }
});

const usage = `Usage: npm run sync:tenant -- [options]
       (or: node scripts/run-tenant-snapshot-sync.mjs [options])

Required:
  --tenant-id <guid>              Tenant ID (directory ID) in Microsoft Entra ID
  --client-id <guid>              Application (client) ID of the collection service's app registration
  --certificate-file <path>       PEM file with the RSA private key and certificate (recommended)
  --client-secret-env <NAME>      Name of the environment variable holding the client secret (fallback)
                                  Specify exactly one of the two sign-in methods.

Scope (default: Defender RBAC, assignment targets and group memberships):
  --include-entra-roles           Also read Entra role definitions and assignments
  --include-pim                   Also read PIM schedules (also loads Entra role definitions)
  --include-mde-machines          Also read the device list through the Defender for Endpoint API

Operation:
  --store-dir <directory>         Durable snapshot store (default: var/live-store)
  --once                          Run exactly once and exit (for cron/task scheduler)
  --force                         Skip the due check and collect immediately
  --poll-interval-ms <n>          Interval between full runs (default: 900000 = 15 minutes; 60000 to 86400000)
  --partial-retry-ms <n>          First retry after a partial state (default: 60000; 10000 to 86400000).
                                  If the cause stays the same, the interval doubles up to the polling interval.
  --max-run-duration-ms <n>       Maximum duration of a run (default: 480000 = 8 minutes; 30000 to 3600000)
  --max-age-ms <n>                Maximum age of a data state for the trust assessment
                                  (default: 86400000 = 24 hours; 60000 to 2592000000)
  --transport-timeout-ms <n>      Time limit per HTTP request or page (default: 60000; 1000 to 120000).
                                  Transient errors (HTTP 429, 503, 504, network, timeout) are retried
                                  page by page; Retry-After is honored.
  --max-total-response-bytes <n>  Total budget per endpoint retrieval (default: 67108864 = 64 MiB; 1 MiB to 512 MiB)
  --help, -h                      Show this help

A data state counts as fresh until polling interval + maximum run duration + 5 minutes after it was captured.
Exit codes: 0 = run executed or not due, 1 = run failed, 2 = invocation or configuration error.`;

class CliUsageError extends Error {}

function editDistance(left, right) {
  const previous = Array.from({ length: right.length + 1 }, (_, index) => index);
  for (let i = 1; i <= left.length; i += 1) {
    let diagonal = previous[0];
    previous[0] = i;
    for (let j = 1; j <= right.length; j += 1) {
      const above = previous[j];
      previous[j] = Math.min(
        previous[j] + 1,
        previous[j - 1] + 1,
        diagonal + (left[i - 1] === right[j - 1] ? 0 : 1)
      );
      diagonal = above;
    }
  }
  return previous[right.length];
}

function suggestion(name) {
  let best = null;
  for (const candidate of Object.keys(OPTIONS)) {
    if (!candidate.startsWith("--")) continue;
    const distance = editDistance(name, candidate);
    if (distance <= 3 && (!best || distance < best.distance)) best = { candidate, distance };
  }
  return best ? ` Did you mean ${best.candidate}?` : "";
}

/** Strict parser: unknown, repeated or incomplete options are usage errors. */
export function parseArguments(argv) {
  const parsed = {};
  for (let index = 0; index < argv.length; index += 1) {
    const raw = argv[index];
    if (!raw.startsWith("-")) {
      throw new CliUsageError(`Unexpected argument “${raw}”. Options start with --; with npm run, “--” must precede the options (npm run sync:tenant -- --tenant-id …).`);
    }
    const separator = raw.startsWith("--") ? raw.indexOf("=") : -1;
    const givenName = separator > 0 ? raw.slice(0, separator) : raw;
    const spec = OPTIONS[givenName];
    if (!spec) throw new CliUsageError(`Unknown option ${givenName}.${suggestion(givenName)}`);
    const name = spec.alias ?? givenName;
    if (Object.hasOwn(parsed, name)) throw new CliUsageError(`The option ${name} was specified more than once.`);
    if (spec.kind === "flag") {
      if (separator > 0) throw new CliUsageError(`The option ${name} does not take a value.`);
      parsed[name] = true;
      continue;
    }
    let value;
    if (separator > 0) value = raw.slice(separator + 1);
    else {
      value = argv[index + 1];
      if (value === undefined || value.startsWith("--")) throw new CliUsageError(`Missing value for ${name}.`);
      index += 1;
    }
    if (!value.trim()) throw new CliUsageError(`Missing value for ${name}.`);
    parsed[name] = value.trim();
  }
  return parsed;
}

function integerSetting(parsed, name) {
  const spec = OPTIONS[name];
  if (!Object.hasOwn(parsed, name)) return spec.fallback;
  const raw = parsed[name];
  if (!/^\d+$/u.test(raw)) throw new CliUsageError(`${name} expects an integer in milliseconds or bytes, received: “${raw}”.`);
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < spec.minimum || value > spec.maximum) {
    throw new CliUsageError(`${name} must be between ${spec.minimum} and ${spec.maximum}, received: ${raw}.`);
  }
  return value;
}

function guidSetting(parsed, name, label) {
  const value = parsed[name];
  if (!value) throw new CliUsageError(`The required option ${name} is missing (${label}).`);
  if (!GUID.test(value)) {
    throw new CliUsageError(`${name} must be a GUID in the format xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx (${label}), received: “${value}”.`);
  }
  return value.toLowerCase();
}

function fileErrorText(error) {
  switch (error?.code) {
    case "ENOENT": return "The file was not found.";
    case "EACCES":
    case "EPERM": return "The service account lacks read permission.";
    case "EISDIR": return "The path is a directory, not a file.";
    default: return `The file is not readable (${error?.code || "unknown error"}).`;
  }
}

/** Reads and validates the whole configuration before anything is composed. */
export function resolveConfiguration(parsed, environment = process.env) {
  const tenantId = guidSetting(parsed, "--tenant-id", "tenant ID");
  const clientId = guidSetting(parsed, "--client-id", "client ID of the app registration");
  const pollIntervalMs = integerSetting(parsed, "--poll-interval-ms");
  const partialRetryMs = integerSetting(parsed, "--partial-retry-ms");
  const maxRunDurationMs = integerSetting(parsed, "--max-run-duration-ms");
  const maxAgeMs = integerSetting(parsed, "--max-age-ms");
  const transportTimeoutMs = integerSetting(parsed, "--transport-timeout-ms");
  const maxTotalResponseBodyBytes = integerSetting(parsed, "--max-total-response-bytes");
  if (partialRetryMs > pollIntervalMs) {
    throw new CliUsageError(`--partial-retry-ms (${partialRetryMs}) must not be greater than --poll-interval-ms (${pollIntervalMs}).`);
  }
  const certificateFile = parsed["--certificate-file"] ?? null;
  const clientSecretEnv = parsed["--client-secret-env"] ?? null;
  if (!certificateFile && !clientSecretEnv) {
    throw new CliUsageError("--certificate-file (recommended) or --client-secret-env is required.");
  }
  if (certificateFile && clientSecretEnv) {
    throw new CliUsageError("Specify exactly one sign-in method: --certificate-file or --client-secret-env.");
  }
  const warnings = [];
  let credential;
  if (certificateFile) {
    const certificatePath = resolve(certificateFile);
    try {
      credential = { certificatePem: readFileSync(certificatePath, "utf8") };
      if (process.platform !== "win32" && (statSync(certificatePath).mode & 0o077) !== 0) {
        warnings.push(`The certificate file ${certificatePath} is readable by other users; restrict permissions to the service account (chmod 600).`);
      }
    } catch (error) {
      throw new CliUsageError(`The certificate file ${certificatePath} is not readable: ${fileErrorText(error)}`);
    }
  } else {
    if (!ENVIRONMENT_NAME.test(clientSecretEnv)) {
      // The rejected value is never echoed: a common mistake is to pass the
      // secret itself instead of the variable name, and stderr ends up in logs.
      throw new CliUsageError("--client-secret-env expects the name of an environment variable (letters, digits, _), not the secret itself. The value you passed is not shown for security reasons.");
    }
    const secret = environment[clientSecretEnv];
    if (!secret) throw new CliUsageError(`The environment variable ${clientSecretEnv} is empty or not set.`);
    credential = { clientSecret: secret };
  }
  return {
    tenantId,
    clientId,
    credential,
    warnings,
    storeDir: resolve(parsed["--store-dir"] ?? "var/live-store"),
    includeEntraRoles: parsed["--include-entra-roles"] === true,
    includePim: parsed["--include-pim"] === true,
    includeMdeMachines: parsed["--include-mde-machines"] === true,
    once: parsed["--once"] === true,
    force: parsed["--force"] === true,
    pollIntervalMs,
    partialRetryMs,
    maxRunDurationMs,
    maxAgeMs,
    transportTimeoutMs,
    maxTotalResponseBodyBytes
  };
}

/** Composes the production chain; exported for the composition tests. */
export function composeTenantSnapshotSync(configuration, { fetchImpl } = {}) {
  const tokenProvider = createEntraClientCredentialsTokenProvider({
    tenantId: configuration.tenantId,
    clientId: configuration.clientId,
    ...configuration.credential,
    ...(fetchImpl ? { fetchImpl } : {})
  });
  const transport = createMicrosoftGetTransport({
    acquireAccessToken: tokenProvider.acquireAccessToken,
    timeoutMs: configuration.transportTimeoutMs,
    maxTotalResponseBodyBytes: configuration.maxTotalResponseBodyBytes,
    ...(fetchImpl ? { fetchImpl } : {})
  });
  const collector = createGraphTenantSnapshotCollector({
    transport,
    includeEntraRoles: configuration.includeEntraRoles,
    includePim: configuration.includePim,
    includeMdeMachines: configuration.includeMdeMachines
  });
  const store = createFileTenantSnapshotStore({ rootDir: configuration.storeDir });
  const lock = createFileLeaseLock({ lockDir: resolve(configuration.storeDir, ".locks") });

  // The collection service is the trusted collection path: it reads directly
  // and read-only from the Microsoft service. Only here may
  // externallyTrusted/allowDeletionAuthority be set; the BFF and the browser
  // keep assessing every delivered snapshot with both switches fixed to false.
  const validator = snapshot => assessImportDocument(snapshot, {
    maxAgeMs: configuration.maxAgeMs,
    externallyTrusted: true,
    allowDeletionAuthority: true
  });

  const sync = createTenantSnapshotPollingSync({
    collector,
    validator,
    store,
    lock,
    policy: {
      pollIntervalMs: configuration.pollIntervalMs,
      partialRetryMs: configuration.partialRetryMs,
      maxRunDurationMs: configuration.maxRunDurationMs,
      lockTtlMs: configuration.maxRunDurationMs + 2 * MINUTE,
      // Freshness must outlast the gap until the next run has finished;
      // otherwise the state would briefly turn stale in every cycle.
      freshnessTtlMs: configuration.pollIntervalMs + configuration.maxRunDurationMs + FRESHNESS_GRACE_MS
    }
  });
  return { sync, store, tokenProvider };
}

const timestamp = () => new Date().toISOString();
const singleLine = value => String(value ?? "").replaceAll(/\s+/gu, " ").trim();

export function describeResult(result) {
  const parts = [`status=${result.status}`, `outcome=${result.outcome}`];
  if (result.revision !== undefined) parts.push(`revision=${result.revision}`);
  if (result.syncState?.freshness) parts.push(`freshness=${result.syncState.freshness}`);
  if (result.error?.code) parts.push(`error=${result.error.code}`);
  if (result.cause?.code) parts.push(`cause=${result.cause.code}`);
  if (result.reason) parts.push(`reason=${result.reason}`);
  const nextAttemptAt = result.syncState?.nextAttemptAt ?? result.nextAttemptAt;
  if (nextAttemptAt) parts.push(`next-run=${nextAttemptAt}`);
  return parts.join(" ");
}

/** Human-readable follow-up lines: messages, causes, source states. */
export function detailLines(result) {
  const lines = [];
  if (result.error?.message) lines.push(`Message: ${singleLine(result.error.message)}`);
  if (result.cause?.message) lines.push(`Cause: ${singleLine(result.cause.message)}`);
  if (result.status === "failed" && result.error?.code === "lease-fenced") {
    lines.push("Notice: Another run took over the lock; this run saved nothing.");
  }
  for (const diagnostic of (Array.isArray(result.diagnostics) ? result.diagnostics : [])
    .filter(item => item?.severity !== "warning")
    .slice(0, 5)) {
    lines.push(`Diagnosis ${diagnostic.code ?? "unknown"}${diagnostic.path ? ` ${diagnostic.path}` : ""}: ${singleLine(diagnostic.message)}`);
  }
  for (const source of Array.isArray(result.sources) ? result.sources : []) {
    const head = `Source ${source.id}: ${source.status} · ${source.pages} page${source.pages === 1 ? "" : "s"} · ${source.retries} ${source.retries === 1 ? "retry" : "retries"}`;
    if (!source.errors.length) {
      lines.push(head);
      continue;
    }
    lines.push(`${head} · ${source.errors.length} ${source.errors.length === 1 ? "error" : "errors"}`);
    for (const entry of source.errors.slice(0, 3)) lines.push(`  ${entry.code}: ${singleLine(entry.message)}`);
    if (source.errors.length > 3) lines.push(`  … ${source.errors.length - 3} more errors in the stored data state`);
  }
  if (result.outcome === "partial" && result.syncState?.lastError?.message && !result.sources?.length) {
    lines.push(`Partial state: ${singleLine(result.syncState.lastError.message)}`);
  }
  return lines;
}

function scopeLabel(configuration) {
  const scopes = ["Defender RBAC", "assignment targets", "group memberships"];
  if (configuration.includeEntraRoles) scopes.push("Entra roles");
  if (configuration.includePim) scopes.push("PIM");
  if (configuration.includeMdeMachines) scopes.push("MDE devices");
  return scopes.join(", ");
}

async function main() {
  let configuration;
  let composed;
  try {
    const parsed = parseArguments(process.argv.slice(2));
    if (parsed["--help"]) {
      console.log(usage);
      return 0;
    }
    configuration = resolveConfiguration(parsed);
    composed = composeTenantSnapshotSync(configuration);
  } catch (error) {
    const message = error instanceof CliUsageError || error instanceof TypeError || error instanceof RangeError
      ? error.message
      : `The configuration is invalid (${error?.code || error?.name || "unknown error"}).`;
    console.error(`Error: ${singleLine(message)}\nHelp: npm run sync:tenant -- --help`);
    return 2;
  }
  for (const warning of configuration.warnings) console.error(`[${timestamp()}] Warning: ${warning}`);
  const { sync, tokenProvider } = composed;

  const abortController = new AbortController();
  let shuttingDown = false;
  for (const signalName of ["SIGINT", "SIGTERM"]) {
    process.on(signalName, () => {
      if (shuttingDown) {
        console.error(`[${timestamp()}] Second termination signal: the collection service exits immediately.`);
        process.exit(130);
      }
      shuttingDown = true;
      console.log(`[${timestamp()}] Termination signal received: the current step is being aborted.`);
      abortController.abort();
    });
  }

  const report = result => {
    console.log(`[${timestamp()}] Run finished: ${describeResult(result)}`);
    for (const line of detailLines(result)) console.log(`[${timestamp()}]   ${line}`);
  };

  async function runSingle(force) {
    try {
      const result = await sync.runOnce({ tenantId: configuration.tenantId, force, signal: abortController.signal });
      report(result);
      return result;
    } catch (error) {
      const code = typeof error?.code === "string" && error.code ? error.code : "unexpected-error";
      console.error(`[${timestamp()}] Run aborted: error=${code}`);
      console.error(`[${timestamp()}]   Message: ${singleLine(error?.message || "Unknown error.")}`);
      return { status: "failed", outcome: "failure", error: { code }, syncState: null, unpersisted: true };
    }
  }

  const credentialLabel = tokenProvider.credentialKind === "certificate" ? "certificate" : "client secret";
  console.log(`[${timestamp()}] Collection service started: tenant ${configuration.tenantId}, store ${configuration.storeDir}, sign-in by ${credentialLabel}, scope: ${scopeLabel(configuration)}.`);

  if (configuration.once) {
    const result = await runSingle(configuration.force);
    return result.status === "failed" ? 1 : 0;
  }

  let force = configuration.force;
  let unpersistedFailures = 0;
  while (!shuttingDown) {
    const result = await runSingle(force);
    force = false;
    if (shuttingDown) break;
    const delay = nextDelayMs(result, configuration, () => {
      unpersistedFailures += 1;
      return unpersistedFailures;
    });
    if (result.status !== "failed") unpersistedFailures = 0;
    console.log(`[${timestamp()}] Next run in ${Math.round(delay / 1000)} seconds.`);
    await sleep(delay, abortController.signal);
  }
  console.log(`[${timestamp()}] Collection service stopped.`);
  return 0;
}

/**
 * Next wake-up. A failure that could not be persisted (store or lease
 * unavailable) has no durable nextAttemptAt; it gets a local exponential
 * backoff instead of a tight retry loop.
 */
export function nextDelayMs(result, { pollIntervalMs }, nextUnpersistedFailureCount = () => 1) {
  if (result.status === "busy") return 30_000;
  const nextAttemptAt = Date.parse(result.syncState?.nextAttemptAt ?? result.nextAttemptAt ?? "");
  const scheduled = Number.isFinite(nextAttemptAt) ? nextAttemptAt - Date.now() : null;
  if (result.status === "failed" && (scheduled === null || scheduled < 5_000)) {
    const streak = nextUnpersistedFailureCount();
    return Math.min(Math.max(pollIntervalMs, 30_000), 30_000 * (2 ** Math.min(streak - 1, 10)));
  }
  if (scheduled === null) return pollIntervalMs;
  return Math.min(Math.max(scheduled, 5_000), 2 * HOUR);
}

// The abort listener is removed after every wait; otherwise a long-running
// daemon would accumulate one listener per cycle on the shared signal.
export const sleep = (ms, signal) => new Promise(resolveSleep => {
  if (signal.aborted) {
    resolveSleep();
    return;
  }
  const onAbort = () => {
    clearTimeout(timer);
    resolveSleep();
  };
  const timer = setTimeout(() => {
    signal.removeEventListener("abort", onAbort);
    resolveSleep();
  }, ms);
  signal.addEventListener("abort", onAbort, { once: true });
});

const isEntryPoint = Boolean(process.argv[1]) && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntryPoint) {
  const exitCode = await main();
  process.exitCode = exitCode;
  // Idle keep-alive connections must not delay the exit of a finished run.
  setTimeout(() => process.exit(exitCode), 5_000).unref();
}

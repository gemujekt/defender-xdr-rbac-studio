// Local live read-only preview: serves the built browser app and the
// GET-only reference BFF from the same 127.0.0.1 origin. The snapshot source
// is either a local directory with collector output
// (Export-DefenderRbacSnapshot.ps1, default) or, with --store-dir, the
// durable store of the collection service (scripts/run-tenant-snapshot-sync.mjs)
// with the real, persisted sync state per tenant.
// No OIDC, no tenant isolation, no production use: the process binds
// exclusively to 127.0.0.1 and issues one fixed local session.
//
// The module can also be imported (tests of the preview composition); the
// server starts only when the file is run directly with node.
import { readdir, readFile, stat } from "node:fs/promises";
import { createServer } from "node:http";
import { join, resolve } from "node:path";

import {
  createReadOnlyBffHttpHandler,
  DEFAULT_READ_ONLY_BFF_HTTP_LIMITS
} from "../src/infrastructure/http/read-only-bff-http-server.mjs";
import { createReadOnlyBffQueryService, READ_ONLY_BFF_DEFAULT_MAX_AGE_MS } from "../src/application/read-only-bff-query-service.mjs";
import { createFileTenantSnapshotStore } from "../src/infrastructure/persistence/file-tenant-snapshot-store.mjs";
import { nodeImportTrust } from "../src/app/node-import-trust.mjs";
import { containsSensitiveMaterial } from "../src/domain/sensitive-material.mjs";
import { parseJsonRejectingDuplicateKeys } from "../src/infrastructure/importers/strict-json.mjs";
import { authorizeLoopbackRequest } from "./local-loopback-http-security.mjs";
import {
  CommandLineUsageError,
  createRootFileResolver,
  describeListenError,
  handleClientError,
  installShutdownHandlers,
  isDirectEntryPoint,
  parseCommandLineOptions,
  parsePortOption,
  PLAIN_TEXT_RESPONSES,
  reportStartupFailure,
  sendPlainText,
  sendStaticFile,
  staticSecurityHeaders
} from "./serve-static.mjs";

export const LIVE_PREVIEW_DEFAULT_PORT = 8765;
export const LIVE_PREVIEW_MIN_MAX_AGE_MS = 60_000;
export const LIVE_PREVIEW_SCAN_TTL_MS = 2_000;
// A snapshot that cannot fit into one BFF response can never be served.
export const LIVE_PREVIEW_MAX_SNAPSHOT_FILE_BYTES = DEFAULT_READ_ONLY_BFF_HTTP_LIMITS.maxResponseBodyBytes;
export const LIVE_PREVIEW_ROLE = "Local preview";

const LOG_PREFIX = "Live preview";
const SYNC_STATE_API_VERSION = "1.1.0";
// Same default future-skew tolerance as the shared import trust boundary.
const MAX_FUTURE_SKEW_MS = 5 * 60 * 1_000;
const UUID_PATTERN = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iu;
const STORE_RECORD_INVALID_CODES = new Set(["record-corrupt", "store-path-unsafe"]);
const SYNC_OUTCOME_BY_STATUS = new Map([
  ["complete", "complete"],
  ["partial", "partial"],
  ["stale", "partial"],
  ["failed", "failure"]
]);

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const normalizedId = value => String(value ?? "").trim().toLowerCase();
const iso = milliseconds => Number.isFinite(milliseconds) ? new Date(milliseconds).toISOString() : null;
const instant = value => typeof value === "string" ? Date.parse(value) : Number.NaN;
const loggable = (value, maxLength = 200) => {
  const text = String(value ?? "").replace(/[\u0000-\u001f\u007f-\u009f]/gu, "?");
  return text.length > maxLength ? `${text.slice(0, maxLength)}…` : text;
};
const formatByteLimit = bytes => bytes >= 1024 * 1024
  ? `${(bytes / (1024 * 1024)).toLocaleString("en-US", { maximumFractionDigits: 1 })} MiB`
  : `${(bytes / 1024).toLocaleString("en-US", { maximumFractionDigits: 1 })} KiB`;
const fileSignature = metadata => `${metadata.size}:${metadata.mtimeMs}:${metadata.ctimeMs}:${metadata.ino}`;

// Translates the strict JSON parser's technical errors into the operator
// wording of the preview; unknown shapes fall back to a neutral text.
function describeJsonError(error) {
  const key = typeof error?.key === "string" ? ` “${loggable(error.key, 64)}”` : "";
  const path = loggable(error?.path || "/", 160);
  if (error?.code === "json.duplicate-key") return `duplicate key${key} at ${path}`;
  if (error?.code === "json.forbidden-key") return `forbidden key${key} at ${path}`;
  const message = String(error?.message ?? "");
  if (/nesting limit/u.test(message)) return "nested too deeply";
  const position = /at character (\d+)$/u.exec(message);
  if (position) return `syntax error at character ${Number(position[1]) + 1}`;
  return "syntax error";
}

function createLogger(logger) {
  const target = logger || console;
  const emit = (method, message) => {
    try {
      (target[method] || target.log || console.log).call(target, `${LOG_PREFIX}: ${message}`);
    } catch {
      // Logging must never affect request handling.
    }
  };
  return {
    info: message => emit("log", message),
    warn: message => emit("warn", message),
    error: message => emit("error", message)
  };
}

function diagnosticSummary(diagnostics, limit = 3) {
  if (!Array.isArray(diagnostics)) return [];
  return diagnostics
    .filter(diagnostic => asRecord(diagnostic) && (diagnostic.severity === undefined || diagnostic.severity === "error"))
    .slice(0, limit)
    .map(diagnostic => ({
      phase: loggable(diagnostic.phase || "assessment", 64),
      code: loggable(diagnostic.code || "assessment.failed", 128),
      path: loggable(diagnostic.path || "", 160)
    }));
}

function formatDiagnostics(diagnostics) {
  if (!Array.isArray(diagnostics) || diagnostics.length === 0) return "";
  return diagnostics
    .map(diagnostic => `${diagnostic.phase}/${diagnostic.code}${diagnostic.path ? ` at ${diagnostic.path}` : ""}`)
    .join("; ");
}

const REJECTION_LABELS = Object.freeze({
  "stored-evidence-invalid": "failed the trust check",
  "stored-evidence-sensitive": "contains material that must not be served",
  "stored-evidence-tenant-mismatch": "does not belong to the specified tenant",
  "stored-evidence-assessment-failed": "could not be assessed"
});

/**
 * Applies exactly the acceptance rules the read-only query service enforces
 * per request (trust assessment, tenant binding, disclosure safety), so the
 * directory scan never selects evidence that would be refused afterwards.
 * Validity is time-independent; freshness is re-evaluated per request.
 */
export async function evaluateTenantSnapshotDocument(document, {
  assessImportDocument = nodeImportTrust.assessImportDocument,
  maxAgeMs = READ_ONLY_BFF_DEFAULT_MAX_AGE_MS,
  now = Date.now()
} = {}) {
  const tenantId = normalizedId(document?.tenant?.id);
  let assessment;
  try {
    assessment = await assessImportDocument(document, {
      maxAgeMs,
      now,
      externallyTrusted: false,
      allowDeletionAuthority: false
    });
  } catch (error) {
    return {
      accepted: false,
      code: "stored-evidence-assessment-failed",
      diagnostics: [{ phase: "assessment", code: loggable(error?.code || "assessment.failed", 128), path: "" }]
    };
  }
  const assessed = asRecord(assessment?.document);
  if (assessment?.valid !== true || assessment?.contract !== "tenant-snapshot" || !assessed) {
    return { accepted: false, code: "stored-evidence-invalid", diagnostics: diagnosticSummary(assessment?.diagnostics) };
  }
  if (normalizedId(assessed.tenant?.id) !== tenantId) {
    return { accepted: false, code: "stored-evidence-tenant-mismatch", diagnostics: [] };
  }
  if (containsSensitiveMaterial(assessed)) {
    return { accepted: false, code: "stored-evidence-sensitive", diagnostics: [] };
  }
  return { accepted: true, code: null, diagnostics: [] };
}

function compareCandidates(left, right) {
  return Math.sign(left.capturedAtMs - right.capturedAtMs)
    || Math.sign(left.publishedAtMs - right.publishedAtMs)
    || (left.fileName < right.fileName ? -1 : left.fileName > right.fileName ? 1 : 0);
}

// A rejected or conflicting file blocks the tenant's sync state when it
// claims to be at least as recent as the served evidence. Untrusted files
// without a usable capture time fall back to the file modification time.
function isAtLeastAsRecent(candidate, latest) {
  if (!latest) return true;
  if (Number.isFinite(candidate.declaredCapturedAtMs)) return candidate.declaredCapturedAtMs >= latest.capturedAtMs;
  return candidate.mtimeMs >= latest.mtimeMs;
}

// An accepted snapshot whose capture or publication time lies beyond the
// shared future-skew tolerance fails the trust freshness check. Because the
// selection orders by capturedAt, such a file (for example from an exporter
// with a wrong clock) would otherwise shadow every genuinely newer export
// until the wall clock catches up. It is held back per scan, not cached as a
// rejection, so it becomes eligible once it is no longer in the future.
function futureTimestampDiagnostic(candidate, now) {
  const horizon = now + MAX_FUTURE_SKEW_MS;
  if (candidate.capturedAtMs > horizon) return { phase: "freshness", code: "freshness.timestamp-in-future", path: "/capturedAt" };
  if (Number.isFinite(candidate.publishedAtRawMs) && candidate.publishedAtRawMs > horizon) {
    return { phase: "freshness", code: "freshness.timestamp-in-future", path: "/publishedAt" };
  }
  return null;
}

function selectTenantView(tenantId, candidates, { now = Date.now() } = {}) {
  const ordered = [...candidates].sort(compareCandidates);
  const futureDated = new Map();
  for (const candidate of ordered) {
    const diagnostic = candidate.accepted ? futureTimestampDiagnostic(candidate, now) : null;
    if (diagnostic) futureDated.set(candidate, diagnostic);
  }
  const bySnapshot = new Map();
  for (const candidate of ordered.filter(entry => entry.accepted && !futureDated.has(entry))) {
    const copies = bySnapshot.get(candidate.snapshotId) || [];
    copies.push(candidate);
    bySnapshot.set(candidate.snapshotId, copies);
  }
  const usable = [];
  const conflicts = [];
  for (const [snapshotId, copies] of bySnapshot) {
    // Identical copies (same verified content hash) are harmless duplicates.
    // Diverging copies of one snapshot ID are ambiguous; neither is served.
    if (new Set(copies.map(copy => copy.contentHash)).size > 1) conflicts.push({ snapshotId, copies });
    else usable.push(copies[copies.length - 1]);
  }
  usable.sort(compareCandidates);
  const latest = usable[usable.length - 1] || null;
  const lastComplete = [...usable].reverse().find(entry => entry.status === "complete") || null;
  const blocking = [];
  for (const candidate of ordered) {
    if (!candidate.accepted && isAtLeastAsRecent(candidate, latest)) {
      blocking.push({ code: candidate.rejection.code, candidate, files: [candidate.fileName], diagnostics: candidate.rejection.diagnostics });
    } else if (futureDated.has(candidate)) {
      blocking.push({ code: "stored-evidence-invalid", candidate, files: [candidate.fileName], diagnostics: [futureDated.get(candidate)], futureDated: true });
    }
  }
  for (const conflict of conflicts) {
    const newest = conflict.copies[conflict.copies.length - 1];
    if (isAtLeastAsRecent(newest, latest)) {
      blocking.push({
        code: "stored-evidence-conflict",
        candidate: newest,
        files: conflict.copies.map(copy => copy.fileName),
        diagnostics: []
      });
    }
  }
  blocking.sort((left, right) => compareCandidates(left.candidate, right.candidate));
  return { tenantId, latest, lastComplete, blocking, conflicts, futureDated: [...futureDated].map(([candidate, diagnostic]) => ({ candidate, diagnostic })), candidates: ordered };
}

function viewFingerprint(view) {
  return JSON.stringify([
    view.latest?.snapshotId ?? null,
    view.latest?.contentHash ?? null,
    view.lastComplete?.snapshotId ?? null,
    view.lastComplete?.contentHash ?? null,
    view.blocking.map(entry => [entry.code, ...entry.files, entry.candidate.signature])
  ]);
}

function evidenceTimestampMs(candidate) {
  // The shared trust assessment measures freshness from publishedAt, falling
  // back to capturedAt; the synthetic sync state uses the same time base.
  return Number.isFinite(candidate.publishedAtRawMs) ? candidate.publishedAtRawMs : candidate.capturedAtMs;
}

function directorySyncState(view, { now, maxAgeMs }) {
  const newestBlocking = view.blocking[view.blocking.length - 1] || null;
  const latestStatus = view.latest?.status;
  const lastCompleteAtMs = view.lastComplete ? evidenceTimestampMs(view.lastComplete) : Number.NaN;
  const freshUntilMs = Number.isFinite(lastCompleteAtMs) ? lastCompleteAtMs + maxAgeMs : Number.NaN;
  let freshness = "unknown";
  if (Number.isFinite(freshUntilMs)) {
    if (lastCompleteAtMs > now + MAX_FUTURE_SKEW_MS) freshness = "unknown";
    else freshness = now <= freshUntilMs ? "fresh" : "stale";
  }
  let lastOutcome = "idle";
  let lastError = null;
  let consecutiveFailures = 0;
  if (newestBlocking) {
    lastOutcome = "failure";
    lastError = { code: newestBlocking.code };
    // Rejected or conflicting collector outputs at least as recent as the
    // served evidence; the preview has no scheduler of its own.
    consecutiveFailures = view.blocking.length;
  } else if (view.latest) {
    lastOutcome = SYNC_OUTCOME_BY_STATUS.get(latestStatus) || "partial";
    if (lastOutcome === "failure") {
      lastError = { code: "collection-failed" };
      consecutiveFailures = 1;
    }
  }
  const successful = view.latest && latestStatus !== "failed" ? view.latest : null;
  return {
    apiVersion: SYNC_STATE_API_VERSION,
    lastOutcome,
    freshness,
    consecutiveFailures,
    lastAttemptAt: null,
    lastSuccessfulCollectionAt: successful ? iso(evidenceTimestampMs(successful)) : null,
    lastCompleteAt: iso(lastCompleteAtMs),
    freshUntil: iso(freshUntilMs),
    nextAttemptAt: null,
    lastError
  };
}

function directoryQuarantine(view) {
  const newestBlocking = view.blocking[view.blocking.length - 1];
  if (!newestBlocking) return null;
  return {
    observedAt: iso(newestBlocking.candidate.mtimeMs),
    reason: newestBlocking.code,
    snapshotId: newestBlocking.candidate.snapshotId || null,
    contentHash: newestBlocking.candidate.contentHash || null,
    diagnostics: structuredClone(newestBlocking.diagnostics)
  };
}

const defaultFileSystem = Object.freeze({ readdir, readFile, stat });

/**
 * Snapshot directory source of the live preview. It scans `*.json` files,
 * evaluates every file version once (cache by name, size, mtime, ctime and
 * inode), shares one in-flight scan between concurrent requests and selects
 * `latest`/`last-complete` only among accepted snapshots:
 *
 * - order: capturedAt, then publishedAt, then file name (the last one wins);
 * - rejected files (trust assessment, disclosure safety) are never served; a
 *   rejected file at least as recent as the served evidence sets a
 *   quarantine entry and `lastOutcome: "failure"`;
 * - diverging copies of one snapshot ID are never served and are reported as
 *   `stored-evidence-conflict`;
 * - a snapshot dated beyond the future-skew tolerance is held back (reported
 *   as `stored-evidence-invalid` with a freshness diagnostic) until the clock
 *   reaches it, so it cannot shadow genuinely newer exports;
 * - the record revision is a process-local counter per tenant that increases
 *   whenever the selected evidence or its blocking state changes.
 */
export function createSnapshotDirectorySource({
  directory,
  assessImportDocument = nodeImportTrust.assessImportDocument,
  maxAgeMs = READ_ONLY_BFF_DEFAULT_MAX_AGE_MS,
  clock = Date.now,
  logger = console,
  scanTtlMs = LIVE_PREVIEW_SCAN_TTL_MS,
  maxFileBytes = LIVE_PREVIEW_MAX_SNAPSHOT_FILE_BYTES,
  fileSystem = defaultFileSystem
} = {}) {
  if (typeof directory !== "string" || !directory) throw new TypeError("directory is required");
  const log = createLogger(logger);
  const now = () => Number(clock());
  const fileCache = new Map();
  const documentCache = new Map();
  const revisions = new Map();
  const announced = new Set();
  let directoryState = null;
  let current = null;
  let inflight = null;

  const announceOnce = (key, level, message) => {
    if (announced.has(key)) return;
    announced.add(key);
    log[level](message);
  };

  async function readStable(filePath) {
    const before = await fileSystem.stat(filePath);
    if (!before.isFile()) return { kind: "not-file" };
    if (before.size > maxFileBytes) return { kind: "too-large", signature: fileSignature(before), metadata: before };
    const text = await fileSystem.readFile(filePath, "utf8");
    const after = await fileSystem.stat(filePath);
    if (fileSignature(before) !== fileSignature(after)) return { kind: "changing" };
    return { kind: "read", text: text.startsWith("\uFEFF") ? text.slice(1) : text, signature: fileSignature(after), metadata: after };
  }

  async function evaluateFile(fileName) {
    const filePath = join(directory, fileName);
    let read;
    try {
      read = await readStable(filePath);
    } catch (error) {
      if (error?.code === "ENOENT") return { kind: "gone" };
      return { kind: "ignored", signature: null, reason: `not readable (${error?.code || "unknown error"})` };
    }
    if (read.kind === "not-file" || read.kind === "changing") return { kind: read.kind };
    if (read.kind === "too-large") {
      return {
        kind: "ignored",
        signature: read.signature,
        reason: `larger than ${formatByteLimit(maxFileBytes)} (delivery limit of the read API)`
      };
    }
    let document;
    try {
      document = parseJsonRejectingDuplicateKeys(read.text);
    } catch (error) {
      return { kind: "ignored", signature: read.signature, reason: `not valid JSON (${describeJsonError(error)})` };
    }
    const tenantId = normalizedId(document?.tenant?.id);
    if (document?.kind !== "defender-rbac-tenant-snapshot" || !UUID_PATTERN.test(tenantId)) {
      return { kind: "ignored", signature: read.signature, reason: "not a tenant snapshot with a UUID tenant ID" };
    }
    const evaluation = await evaluateTenantSnapshotDocument(document, { assessImportDocument, maxAgeMs, now: now() });
    const capturedAtMs = instant(document.capturedAt);
    const publishedAtRawMs = instant(document.publishedAt);
    return {
      kind: "candidate",
      signature: read.signature,
      candidate: {
        fileName,
        signature: read.signature,
        mtimeMs: read.metadata.mtimeMs,
        tenantId,
        snapshotId: typeof document.snapshotId === "string" ? normalizedId(document.snapshotId) : "",
        rawSnapshotId: document.snapshotId,
        contentHash: typeof document.contentHash === "string" ? document.contentHash : "",
        status: document.status,
        declaredCapturedAtMs: capturedAtMs,
        capturedAtMs: Number.isFinite(capturedAtMs) ? capturedAtMs : Number.NEGATIVE_INFINITY,
        publishedAtRawMs,
        publishedAtMs: Number.isFinite(publishedAtRawMs) ? publishedAtRawMs : (Number.isFinite(capturedAtMs) ? capturedAtMs : Number.NEGATIVE_INFINITY),
        displayName: evaluation.accepted && typeof document.tenant?.displayName === "string" ? document.tenant.displayName : null,
        accepted: evaluation.accepted,
        rejection: evaluation.accepted ? null : { code: evaluation.code, diagnostics: evaluation.diagnostics }
      },
      document: evaluation.accepted ? document : null
    };
  }

  function reportFileVersion(fileName, evaluation) {
    const key = `file:${fileName}:${evaluation.signature}`;
    if (evaluation.kind === "ignored") {
      announceOnce(key, "warn", `File “${loggable(fileName)}” is ignored: ${evaluation.reason}.`);
    } else if (evaluation.kind === "candidate" && !evaluation.candidate.accepted) {
      const { candidate } = evaluation;
      const details = formatDiagnostics(candidate.rejection.diagnostics);
      announceOnce(key, "warn", `Snapshot “${loggable(fileName)}” (tenant ${candidate.tenantId}) ${REJECTION_LABELS[candidate.rejection.code] || "was rejected"} and is not served${details ? `: ${details}` : ""}.`);
    }
  }

  function reportDirectoryState(state, tenantCount) {
    if (state === directoryState) return;
    const previous = directoryState;
    directoryState = state;
    const target = `“${loggable(directory, 400)}”`;
    const hint = `Copy a tenant snapshot into it (e.g. “cp demo-data/02-nordlicht-werke-valid-tenant-snapshot.json ${loggable(directory, 400)}/”) or write there with “Export-DefenderRbacSnapshot.ps1 -OutFile”.`;
    if (state === "missing") log.warn(`Warning: The snapshot directory ${target} does not exist. Create it and ${hint.charAt(0).toLowerCase()}${hint.slice(1)}`);
    else if (state === "not-directory") log.warn(`Warning: ${target} is not a directory. Specify a directory with --snapshot-dir.`);
    else if (state === "unreadable") log.warn(`Warning: The snapshot directory ${target} is not readable. Check the permissions.`);
    else if (state === "empty") log.warn(`Warning: The snapshot directory ${target} contains no tenant snapshot; the tenant list stays empty. ${hint}`);
    else if (state === "no-snapshot") log.warn(`Warning: The snapshot directory ${target} contains no usable tenant snapshot file; the existing JSON files are ignored (details in the messages above). ${hint}`);
    else if (state === "no-valid") log.warn(`Warning: The snapshot directory ${target} contains no deliverable tenant snapshot; rejected, conflicting or future-dated files are not served (details in the messages above). ${hint}`);
    else if (state === "ok" && previous !== null) log.info(`The snapshot directory now contains ${tenantCount === 1 ? "1 tenant" : `${tenantCount} tenants`}.`);
  }

  function reportView(view) {
    for (const conflict of view.conflicts) {
      const files = conflict.copies.map(copy => `“${loggable(copy.fileName)}”`).join(", ");
      announceOnce(
        `conflict:${view.tenantId}:${conflict.snapshotId}:${conflict.copies.map(copy => copy.signature).join("|")}`,
        "warn",
        `Diverging copies of snapshot ${conflict.snapshotId} (tenant ${view.tenantId}): ${files} carry different content hashes. None of the copies is served; remove the incorrect copy.`
      );
    }
    for (const { candidate, diagnostic } of view.futureDated) {
      const timestampPath = diagnostic.path;
      const timestamp = iso(timestampPath === "/publishedAt" ? candidate.publishedAtRawMs : candidate.capturedAtMs);
      announceOnce(
        `future:${candidate.fileName}:${candidate.signature}`,
        "warn",
        `Snapshot “${loggable(candidate.fileName)}” (tenant ${view.tenantId}) is dated in the future (${timestampPath === "/publishedAt" ? "publishedAt" : "capturedAt"} ${timestamp}) and is held back until that time is at most five minutes ahead of the system time. Check the clock of the exporting system.`
      );
    }
    const newestBlocking = view.blocking[view.blocking.length - 1];
    if (newestBlocking) {
      const served = view.latest ? `the older valid data state “${loggable(view.latest.fileName)}” is served` : "no data state is served";
      const cause = newestBlocking.code === "stored-evidence-conflict"
        ? `Diverging copies exist for the newest snapshot`
        : newestBlocking.futureDated
          ? `The newest file “${loggable(newestBlocking.candidate.fileName)}” is dated in the future and is held back`
          : `The newest file “${loggable(newestBlocking.candidate.fileName)}” was rejected`;
      announceOnce(
        `blocking:${view.tenantId}:${viewFingerprint(view)}`,
        "warn",
        `Tenant ${view.tenantId}: ${cause}; ${served}. The sync status reports an error (${newestBlocking.code}).`
      );
    }
  }

  async function loadDocument(candidate, freshDocuments) {
    const fresh = freshDocuments.get(candidate.fileName);
    if (fresh && fresh.signature === candidate.signature) return fresh.document;
    const cached = documentCache.get(candidate.fileName);
    if (cached && cached.signature === candidate.signature) return cached.document;
    let read;
    try {
      read = await readStable(join(directory, candidate.fileName));
    } catch {
      return null;
    }
    if (read.kind !== "read" || read.signature !== candidate.signature) return null;
    try {
      const document = parseJsonRejectingDuplicateKeys(read.text);
      if (document?.snapshotId !== candidate.rawSnapshotId || document?.contentHash !== candidate.contentHash) return null;
      return document;
    } catch {
      return null;
    }
  }

  async function scanOnce(excluded) {
    let entries;
    try {
      entries = await fileSystem.readdir(directory, { withFileTypes: true });
    } catch (error) {
      fileCache.clear();
      documentCache.clear();
      reportDirectoryState(error?.code === "ENOENT" ? "missing" : error?.code === "ENOTDIR" ? "not-directory" : "unreadable", 0);
      return { complete: true, result: { tenants: new Map() } };
    }
    const present = new Set();
    let jsonEntries = 0;
    const freshDocuments = new Map();
    const candidatesByTenant = new Map();
    for (const entry of entries) {
      if (entry.isSymbolicLink() && entry.name.endsWith(".json")) {
        jsonEntries += 1;
        announceOnce(`symlink:${entry.name}`, "warn", `File “${loggable(entry.name)}” is a symbolic link and is ignored; store snapshots as regular files.`);
        continue;
      }
      if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
      jsonEntries += 1;
      if (excluded.has(entry.name)) continue;
      present.add(entry.name);
      let evaluation = fileCache.get(entry.name);
      let metadata = null;
      try {
        metadata = await fileSystem.stat(join(directory, entry.name));
      } catch {
        metadata = null;
      }
      if (!metadata) continue;
      if (!evaluation || evaluation.signature !== fileSignature(metadata)) {
        evaluation = await evaluateFile(entry.name);
        if (evaluation.kind === "gone" || evaluation.kind === "not-file" || evaluation.kind === "changing") {
          fileCache.delete(entry.name);
          continue;
        }
        if (evaluation.document) freshDocuments.set(entry.name, { signature: evaluation.signature, document: evaluation.document });
        const { document, ...cacheable } = evaluation;
        evaluation = cacheable;
        if (evaluation.signature) fileCache.set(entry.name, evaluation);
        reportFileVersion(entry.name, evaluation);
      }
      if (evaluation.kind !== "candidate") continue;
      const list = candidatesByTenant.get(evaluation.candidate.tenantId) || [];
      list.push(evaluation.candidate);
      candidatesByTenant.set(evaluation.candidate.tenantId, list);
    }
    for (const name of [...fileCache.keys()]) if (!present.has(name)) fileCache.delete(name);

    const tenants = new Map();
    const selectedDocuments = new Map();
    for (const [tenantId, candidates] of candidatesByTenant) {
      const view = selectTenantView(tenantId, candidates, { now: now() });
      for (const selected of [view.latest, view.lastComplete]) {
        if (!selected || selectedDocuments.has(selected.fileName)) continue;
        const document = await loadDocument(selected, freshDocuments);
        if (!document) {
          // The file changed after its evaluation: evaluate it again.
          fileCache.delete(selected.fileName);
          return { complete: false, unstable: selected.fileName };
        }
        selectedDocuments.set(selected.fileName, { signature: selected.signature, document });
      }
      view.latestDocument = view.latest ? selectedDocuments.get(view.latest.fileName).document : null;
      view.lastCompleteDocument = view.lastComplete ? selectedDocuments.get(view.lastComplete.fileName).document : null;
      tenants.set(tenantId, view);
    }
    documentCache.clear();
    for (const [name, value] of selectedDocuments) documentCache.set(name, value);

    for (const view of tenants.values()) {
      const fingerprint = viewFingerprint(view);
      const previous = revisions.get(view.tenantId);
      if (!previous) revisions.set(view.tenantId, { fingerprint, revision: 1 });
      else if (previous.fingerprint !== fingerprint) revisions.set(view.tenantId, { fingerprint, revision: previous.revision + 1 });
      view.revision = revisions.get(view.tenantId).revision;
      reportView(view);
    }
    const servable = [...tenants.values()].filter(view => view.latest).length;
    reportDirectoryState(
      servable > 0 ? "ok" : tenants.size > 0 ? "no-valid" : jsonEntries > 0 ? "no-snapshot" : "empty",
      tenants.size
    );
    return { complete: true, result: { tenants } };
  }

  async function performScan() {
    const excluded = new Set();
    const instability = new Map();
    for (let attempt = 0; attempt < 8; attempt += 1) {
      const outcome = await scanOnce(excluded);
      if (outcome.complete) return outcome.result;
      // A file that keeps changing (for example while a copy is still being
      // written) is left out of this scan instead of looping indefinitely.
      const failures = (instability.get(outcome.unstable) || 0) + 1;
      instability.set(outcome.unstable, failures);
      if (failures >= 2) excluded.add(outcome.unstable);
    }
    return current?.result ?? { tenants: new Map() };
  }

  async function scan() {
    if (current && now() - current.at < scanTtlMs) return current.result;
    if (!inflight) {
      inflight = performScan()
        .then(result => {
          current = { at: now(), result };
          return result;
        })
        .catch(error => {
          log.error(`The snapshot directory could not be evaluated (${loggable(error?.code || error?.message || "unknown error")}).`);
          return current?.result ?? { tenants: new Map() };
        })
        .finally(() => {
          inflight = null;
        });
    }
    return inflight;
  }

  async function listTenantAccess() {
    const { tenants } = await scan();
    return [...tenants.values()].map(view => ({
      tenantId: view.tenantId,
      // Only an accepted snapshot may name the tenant; an unverified file
      // must not be able to relabel it in the portfolio.
      displayName: view.latest?.displayName ?? null,
      roles: [LIVE_PREVIEW_ROLE]
    }));
  }

  async function read(tenantId) {
    const { tenants } = await scan();
    const view = tenants.get(normalizedId(tenantId));
    if (!view) return null;
    return {
      revision: view.revision,
      latestSnapshot: view.latestDocument,
      lastCompleteSnapshot: view.lastComplete && view.latest && view.lastComplete.fileName === view.latest.fileName
        ? view.latestDocument
        : view.lastCompleteDocument,
      artifact: null,
      lastCompleteArtifact: null,
      quarantine: directoryQuarantine(view),
      syncState: directorySyncState(view, { now: now(), maxAgeMs })
    };
  }

  function describeEvidence(detail) {
    const view = current?.result?.tenants?.get(normalizedId(detail?.tenantId));
    if (!view) return null;
    const snapshotId = normalizedId(detail?.snapshotId);
    const files = view.candidates
      .filter(candidate => snapshotId ? candidate.snapshotId === snapshotId : candidate === view.latest)
      .map(candidate => `“${loggable(candidate.fileName)}”`);
    return files.length > 0 ? `File ${files.join(", ")}` : null;
  }

  return Object.freeze({
    kind: "directory",
    location: directory,
    scan,
    read,
    listTenantAccess,
    describeEvidence
  });
}

/**
 * Durable store source (--store-dir). Records are served unchanged; the
 * tenant display name is taken only from a latest snapshot that passes the
 * shared trust assessment. A tenant whose record cannot be read stays in the
 * list so the UI can show the rejection (503 `stored-record-invalid`).
 */
export function createDurableStoreSource({
  store,
  location = null,
  assessImportDocument = nodeImportTrust.assessImportDocument,
  maxAgeMs = READ_ONLY_BFF_DEFAULT_MAX_AGE_MS,
  clock = Date.now,
  logger = console,
  scanTtlMs = LIVE_PREVIEW_SCAN_TTL_MS
} = {}) {
  if (typeof store?.read !== "function" || typeof store?.listTenantIds !== "function") {
    throw new TypeError("store.read and store.listTenantIds are required");
  }
  const log = createLogger(logger);
  const now = () => Number(clock());
  const nameCache = new Map();
  const announced = new Set();
  let storeState = null;
  let current = null;
  let inflight = null;

  const announceOnce = (key, level, message) => {
    if (announced.has(key)) return;
    announced.add(key);
    log[level](message);
  };

  async function read(tenantId) {
    try {
      return await store.read(tenantId);
    } catch (error) {
      if (STORE_RECORD_INVALID_CODES.has(error?.code)) {
        throw Object.assign(new Error("The stored sync record is invalid"), { code: "stored-record-invalid", cause: error });
      }
      throw error;
    }
  }

  async function assessedDisplayName(tenantId, record) {
    const snapshot = asRecord(record?.latestSnapshot);
    if (!snapshot) return null;
    const key = `${record.revision}:${snapshot.snapshotId}:${snapshot.contentHash}`;
    const cached = nameCache.get(tenantId);
    if (cached?.key === key) return cached.displayName;
    const evaluation = normalizedId(snapshot.tenant?.id) === tenantId
      ? await evaluateTenantSnapshotDocument(snapshot, { assessImportDocument, maxAgeMs, now: now() })
      : { accepted: false, code: "stored-evidence-tenant-mismatch", diagnostics: [] };
    const displayName = evaluation.accepted && typeof snapshot.tenant?.displayName === "string" ? snapshot.tenant.displayName : null;
    if (!evaluation.accepted) {
      const details = formatDiagnostics(evaluation.diagnostics);
      announceOnce(`name:${tenantId}:${key}`, "warn", `The stored state of tenant ${tenantId} (revision ${record.revision}) ${REJECTION_LABELS[evaluation.code] || "was rejected"}${details ? ` (${details})` : ""}; the display name is not adopted.`);
    }
    nameCache.set(tenantId, { key, displayName });
    return displayName;
  }

  function reportStoreState(state, count) {
    if (state === storeState) return;
    const previous = storeState;
    storeState = state;
    const target = `“${loggable(location || "snapshot store", 400)}”`;
    if (state === "empty") log.warn(`Warning: The snapshot store ${target} does not exist or does not contain a tenant yet. Fill it with “npm run sync:tenant” (see the live connection chapter of the manual).`);
    else if (state === "unreadable") log.warn(`Warning: The snapshot store ${target} is not readable or unsafe (e.g. a symbolic link).`);
    else if (state === "ok" && previous !== null) log.info(`The snapshot store now contains ${count === 1 ? "1 tenant" : `${count} tenants`}.`);
  }

  async function performListing() {
    let tenantIds;
    try {
      tenantIds = await store.listTenantIds();
    } catch (error) {
      reportStoreState("unreadable", 0);
      announceOnce(`list:${error?.code}`, "warn", `The tenants of the snapshot store could not be listed (${loggable(error?.code || "unknown error")}).`);
      return [];
    }
    const tenants = [];
    for (const tenantId of tenantIds) {
      let record;
      try {
        record = await store.read(tenantId);
      } catch (error) {
        announceOnce(
          `read:${tenantId}:${error?.code}`,
          "warn",
          `The store record of tenant ${tenantId} is not readable (${loggable(error?.code || "unknown error")}); the tenant stays in the list, retrievals are rejected.`
        );
        tenants.push({ tenantId, displayName: null });
        continue;
      }
      if (!record) continue;
      tenants.push({ tenantId, displayName: await assessedDisplayName(tenantId, record) });
    }
    reportStoreState(tenants.length > 0 ? "ok" : "empty", tenants.length);
    return tenants;
  }

  async function listTenants() {
    if (current && now() - current.at < scanTtlMs) return current.tenants;
    if (!inflight) {
      inflight = performListing()
        .then(tenants => {
          current = { at: now(), tenants };
          return tenants;
        })
        .catch(error => {
          log.error(`The snapshot store could not be evaluated (${loggable(error?.code || error?.message || "unknown error")}).`);
          return current?.tenants ?? [];
        })
        .finally(() => {
          inflight = null;
        });
    }
    return inflight;
  }

  async function listTenantAccess() {
    return (await listTenants()).map(entry => ({
      tenantId: entry.tenantId,
      displayName: entry.displayName,
      roles: [LIVE_PREVIEW_ROLE]
    }));
  }

  function describeEvidence(detail) {
    return detail?.tenantId && location ? `Store “${loggable(join(location, normalizedId(detail.tenantId)), 400)}”` : null;
  }

  return Object.freeze({
    kind: "store",
    location,
    scan: listTenants,
    read,
    listTenantAccess,
    describeEvidence
  });
}

function describeInternalError(error) {
  if (!error) return null;
  const name = loggable(error?.name || "Error", 64);
  const message = loggable(String(error?.message || "")
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gu, "Bearer [removed]")
    .replace(/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/gu, "[token removed]"), 300);
  return `${name}${error?.code ? ` ${loggable(error.code, 64)}` : ""}${message ? `: ${message}` : ""}`;
}

/**
 * Logs every BFF response with status >= 400 together with its request ID,
 * so the diagnostic reference shown in the UI can be found in the terminal.
 */
export function createBffRequestLogger({ logger = console, describeEvidence = null } = {}) {
  const log = createLogger(logger);
  return event => {
    if (!Number.isInteger(event?.status) || event.status < 400) return;
    const detail = asRecord(event.detail);
    const parts = [];
    if (detail?.selection) parts.push(detail.selection);
    if (detail?.snapshotId) parts.push(`Snapshot ${loggable(detail.snapshotId, 64)}`);
    const evidence = detail && describeEvidence ? describeEvidence(detail) : null;
    if (evidence) parts.push(evidence);
    const diagnostics = formatDiagnostics(detail?.diagnostics);
    if (diagnostics) parts.push(diagnostics);
    if (detail?.repositoryErrorCode) parts.push(`Store error ${loggable(detail.repositoryErrorCode, 64)}`);
    if (detail?.assessmentErrorCode) parts.push(`Assessment error ${loggable(detail.assessmentErrorCode, 64)}`);
    const internal = describeInternalError(event.error);
    if (internal) parts.push(internal);
    const line = `Request ${loggable(event.requestId, 128)} ${loggable(event.method, 16)} ${loggable(event.path, 512)} → ${event.status}${event.code ? ` ${event.code}` : ""}${parts.length ? ` (${parts.join("; ")})` : ""}`;
    if (event.status >= 500) log.error(line);
    else log.warn(line);
  };
}

const API_PATH = /^\/api\/v1(?:[/?]|$)/u;
const PUBLIC_ROUTES = Object.freeze({
  files: {
    "/": "index.html",
    "/index.html": "index.html"
  },
  directories: {
    "/dist/site": "dist/site"
  }
});

export function createLivePreviewRequestHandler({ port, publicFile, bffHandler, logger = console }) {
  const log = createLogger(logger);
  const currentPort = typeof port === "function" ? port : () => port;
  // Every served file may call only its own origin, where the BFF lives.
  const headers = staticSecurityHeaders("'self'");
  return (request, response) => {
    const requestAuthorization = authorizeLoopbackRequest(request, { port: currentPort() });
    if (!requestAuthorization.allowed) {
      sendPlainText(response, requestAuthorization.status, PLAIN_TEXT_RESPONSES.rejected, headers, { Connection: "close" });
      return;
    }
    if (typeof request.url === "string" && API_PATH.test(request.url)) {
      Promise.resolve(bffHandler(request, response)).catch(error => {
        log.error(`The read API request failed unexpectedly (${describeInternalError(error)}).`);
        if (!response.headersSent) sendPlainText(response, 500, "Internal error\n", headers);
        else response.destroy();
      });
      return;
    }
    if (!new Set(["GET", "HEAD"]).has(request.method || "")) {
      response.writeHead(405, { ...headers, Allow: "GET, HEAD" });
      response.end();
      return;
    }
    const fileName = publicFile(request.url);
    if (!fileName) {
      sendPlainText(response, 404, PLAIN_TEXT_RESPONSES.notFound, headers);
      return;
    }
    sendStaticFile(request, response, fileName, headers, {
      onReadError: error => log.warn(`File “${loggable(fileName, 400)}” could not be read (${error?.code || "unknown error"}); the request was answered with an error status.`)
    });
  };
}

export function parseLivePreviewArguments(argv, env = process.env) {
  const options = parseCommandLineOptions(argv, ["--port", "--root", "--snapshot-dir", "--store-dir", "--max-age-ms"]);
  if (options.has("--snapshot-dir") && options.has("--store-dir")) {
    throw new CommandLineUsageError("--snapshot-dir and --store-dir are mutually exclusive. Choose either a snapshot directory or the durable store.");
  }
  const port = parsePortOption(
    options.get("--port") ?? (env.PORT || LIVE_PREVIEW_DEFAULT_PORT),
    options.has("--port") || !env.PORT ? "--port" : "the PORT environment variable"
  );
  const maxAgeText = String(options.get("--max-age-ms") ?? READ_ONLY_BFF_DEFAULT_MAX_AGE_MS).trim();
  const maxAgeMs = /^\d{1,16}$/u.test(maxAgeText) ? Number(maxAgeText) : Number.NaN;
  if (!Number.isSafeInteger(maxAgeMs) || maxAgeMs < LIVE_PREVIEW_MIN_MAX_AGE_MS) {
    throw new CommandLineUsageError(`Invalid value for --max-age-ms: “${maxAgeText}”. An integer of at least ${LIVE_PREVIEW_MIN_MAX_AGE_MS} is expected (milliseconds, default ${READ_ONLY_BFF_DEFAULT_MAX_AGE_MS} = 24 hours).`);
  }
  return Object.freeze({
    port,
    root: resolve(options.get("--root") ?? "."),
    snapshotDirectory: options.has("--store-dir") ? null : resolve(options.get("--snapshot-dir") ?? "var/live-snapshots"),
    storeDirectory: options.has("--store-dir") ? resolve(options.get("--store-dir")) : null,
    maxAgeMs
  });
}

/**
 * Composes source, query service, BFF handler and static delivery and
 * starts listening. `port: 0` selects an ephemeral port (tests); the loopback
 * authority check then follows the port that was actually bound.
 */
export async function startLivePreview({
  port,
  root,
  snapshotDirectory = null,
  storeDirectory = null,
  maxAgeMs = READ_ONLY_BFF_DEFAULT_MAX_AGE_MS,
  logger = console,
  clock = Date.now
}) {
  const publicFile = createRootFileResolver(root, PUBLIC_ROUTES);
  const source = storeDirectory
    ? createDurableStoreSource({
      store: createFileTenantSnapshotStore({ rootDir: storeDirectory }),
      location: storeDirectory,
      maxAgeMs,
      clock,
      logger
    })
    : createSnapshotDirectorySource({ directory: snapshotDirectory, maxAgeMs, clock, logger });
  const bffHandler = createReadOnlyBffHttpHandler({
    queryService: createReadOnlyBffQueryService({
      repository: { read: tenantId => source.read(tenantId) },
      assessImportDocument: nodeImportTrust.assessImportDocument,
      assessmentOptions: { maxAgeMs },
      clock
    }),
    authenticate: async () => ({
      id: "local-preview-analyst",
      displayName: "Local preview without sign-in",
      tenantAccess: await source.listTenantAccess()
    }),
    onResult: createBffRequestLogger({ logger, describeEvidence: detail => source.describeEvidence(detail) })
  });
  // The bound port is captured once: after close() the server no longer
  // reports an address, while keep-alive requests may still arrive.
  let boundPort = port;
  const handler = createLivePreviewRequestHandler({
    port: () => boundPort,
    publicFile,
    bffHandler,
    logger
  });
  const server = createServer(handler);
  server.on("clientError", handleClientError);
  await new Promise((resolveListen, rejectListen) => {
    const onError = error => rejectListen(error);
    server.once("error", onError);
    server.listen(port, "127.0.0.1", () => {
      server.off("error", onError);
      boundPort = server.address().port;
      resolveListen();
    });
  });
  const log = createLogger(logger);
  server.on("error", error => log.warn(`Connection error (${error?.code || "unknown"}).`));
  return {
    server,
    source,
    port: boundPort,
    url: `http://127.0.0.1:${boundPort}/`,
    appAvailable: Boolean(publicFile("/")),
    close: () => new Promise(resolveClose => {
      server.close(() => resolveClose());
      server.closeAllConnections?.();
    })
  };
}

async function main(argv) {
  const options = parseLivePreviewArguments(argv);
  let preview;
  try {
    preview = await startLivePreview(options);
  } catch (error) {
    if (error instanceof CommandLineUsageError) throw error;
    console.error(`${LOG_PREFIX}: ${describeListenError(error, options.port)}`);
    process.exitCode = 1;
    return;
  }
  console.log(`Live read-only preview ready: ${preview.url}`);
  if (options.storeDirectory) console.log(`Durable snapshot store: ${options.storeDirectory}`);
  else console.log(`Snapshot directory: ${options.snapshotDirectory}`);
  console.log("Local preview only: no sign-in, no tenant isolation, no production use.");
  if (!preview.appAvailable) {
    console.warn(`${LOG_PREFIX}: Warning: The application (index.html) is missing under --root “${options.root}”. Run “npm run build” or start with “npm run dev:live”.`);
  }
  installShutdownHandlers(preview.server);
  // The first scan reports a missing, empty or inconsistent snapshot source
  // right at start instead of on the first browser request.
  await preview.source.scan();
}

if (isDirectEntryPoint(import.meta.url)) {
  main(process.argv.slice(2)).catch(error => reportStartupFailure(LOG_PREFIX, error));
}

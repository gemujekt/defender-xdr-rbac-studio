import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { mkdir, mkdtemp, readdir, rm, stat, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { nodeImportTrust } from "../src/app/node-import-trust.mjs";
import { createReadOnlyBffBrowserClient } from "../src/application/read-only-bff-browser-client.mjs";
import { createReadOnlyBffQueryService } from "../src/application/read-only-bff-query-service.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";
import { createFileTenantSnapshotStore } from "../src/infrastructure/persistence/file-tenant-snapshot-store.mjs";
import {
  createBffRequestLogger,
  createDurableStoreSource,
  createSnapshotDirectorySource,
  LIVE_PREVIEW_ROLE,
  parseLivePreviewArguments,
  startLivePreview
} from "../scripts/serve-live-readonly.mjs";

// Composition suite for scripts/serve-live-readonly.mjs: snapshot selection
// in directory mode, the synthetic sync state, the durable-store mode, the
// operator request log and the CLI process in both modes.
const projectRoot = fileURLToPath(new URL("..", import.meta.url));
const MAX_AGE_MS = 24 * 60 * 60 * 1_000;
const ISO_TIMESTAMP = /^\d{4}-\d\d-\d\dT\d\d:\d\d/u;

const readJson = path => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const demoSnapshot = readJson("../demo-data/02-nordlicht-werke-valid-tenant-snapshot.json");
const semanticInvalidSnapshot = readJson("../demo-data/90-invalid-semantic-unresolved-assignment.json");
const contosoComplete = withRecomputedTenantSnapshotContentHash(readJson("../fixtures/tenant-snapshots/valid/complete-canonical.json"));
const contosoPartial = withRecomputedTenantSnapshotContentHash(readJson("../fixtures/tenant-snapshots/valid/partial-next-link-failure.json"));
const DEMO_TENANT = demoSnapshot.tenant.id;
const CONTOSO_TENANT = contosoComplete.tenant.id;

/** Shifts every timestamp, applies an optional mutation and re-seals the hash. */
function variant(base, { deltaMs = 0, snapshotId, mutate, seal = true } = {}) {
  const copy = structuredClone(base);
  const walk = value => {
    if (typeof value === "string" && ISO_TIMESTAMP.test(value) && Number.isFinite(Date.parse(value))) {
      return new Date(Date.parse(value) + deltaMs).toISOString();
    }
    if (Array.isArray(value)) return value.map(walk);
    if (value && typeof value === "object") {
      for (const key of Object.keys(value)) if (key !== "contentHash") value[key] = walk(value[key]);
    }
    return value;
  };
  walk(copy);
  if (snapshotId) copy.snapshotId = snapshotId;
  mutate?.(copy);
  return seal ? withRecomputedTenantSnapshotContentHash(copy) : copy;
}

function captureLogger() {
  const lines = [];
  return {
    lines,
    logger: {
      log: message => lines.push(["info", message]),
      warn: message => lines.push(["warn", message]),
      error: message => lines.push(["error", message])
    },
    matching: pattern => lines.filter(([, message]) => pattern.test(message))
  };
}

async function snapshotDirectory(files) {
  const directory = await mkdtemp(join(tmpdir(), "defender-rbac-live-preview-"));
  for (const [name, content] of Object.entries(files)) {
    await writeFile(join(directory, name), typeof content === "string" ? content : JSON.stringify(content, null, 2), "utf8");
  }
  return directory;
}

function browserClient(origin) {
  return createReadOnlyBffBrowserClient({
    origin,
    fetchImpl: (url, init) => fetch(url, init),
    assessImportDocument: nodeImportTrust.assessImportDocument
  });
}

async function rejection(promise) {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  assert.fail("expected the browser client call to reject");
}

const temporaryPaths = [];
try {
  // --- Argument parsing -----------------------------------------------------
  {
    const parsed = parseLivePreviewArguments(["--port", "8841", "--snapshot-dir", "demo-data", "--max-age-ms", "60000"], {});
    assert.equal(parsed.port, 8841);
    assert.equal(parsed.maxAgeMs, 60_000);
    assert.equal(parsed.storeDirectory, null);
    assert.match(parsed.snapshotDirectory, /demo-data$/u);
    const store = parseLivePreviewArguments(["--store-dir", "var/live-store"], { PORT: "8842" });
    assert.equal(store.port, 8842, "PORT is the documented fallback for --port");
    assert.equal(store.snapshotDirectory, null);
    assert.throws(() => parseLivePreviewArguments([], { PORT: "abc" }), /PORT environment variable: “abc”/u);
  }

  // --- BFF-06: a corrupt newest file must not lock the tenant ----------------
  {
    const newerCorrupt = variant(demoSnapshot, {
      deltaMs: 60 * 60 * 1_000,
      snapshotId: "11000000-0000-4000-8000-0000000000c2",
      mutate: snapshot => { snapshot.tenant.displayName = "Nordlicht Werke (corrupted copy)"; }
    });
    newerCorrupt.contentHash = demoSnapshot.contentHash;
    const directory = await snapshotDirectory({
      "older-valid.json": demoSnapshot,
      "newer-corrupt.json": newerCorrupt
    });
    temporaryPaths.push(directory);
    const capture = captureLogger();
    const clockMs = Date.parse(demoSnapshot.publishedAt) + 60 * 60 * 1_000;
    const preview = await startLivePreview({
      port: 0,
      root: projectRoot,
      snapshotDirectory: directory,
      maxAgeMs: MAX_AGE_MS,
      logger: capture.logger,
      clock: () => clockMs
    });
    try {
      const client = browserClient(`http://127.0.0.1:${preview.port}`);
      const tenants = await client.tenants();
      assert.deepEqual(tenants.tenants, [{ tenantId: DEMO_TENANT, displayName: demoSnapshot.tenant.displayName, roles: [LIVE_PREVIEW_ROLE] }],
        "the display name must come from the validated snapshot, not from the corrupt newer file");
      const summary = await client.tenant(DEMO_TENANT);
      assert.equal(summary.snapshots.latest.snapshotId, demoSnapshot.snapshotId, "the older valid snapshot must be served as latest");
      assert.equal(summary.snapshots.lastComplete.snapshotId, demoSnapshot.snapshotId);
      assert.equal(summary.recordRevision, 1);
      const status = await client.syncStatus(DEMO_TENANT);
      assert.deepEqual(status.evidence, { latestAvailable: true, lastCompleteAvailable: true, quarantinePresent: true });
      assert.equal(status.sync.lastOutcome, "failure");
      assert.deepEqual(status.sync.lastError, { code: "stored-evidence-invalid" });
      assert.equal(status.sync.consecutiveFailures, 1);
      // BFF-11: no invented scheduler values; freshness on the trust time base.
      assert.equal(status.sync.lastAttemptAt, null);
      assert.equal(status.sync.nextAttemptAt, null);
      assert.equal(status.sync.lastCompleteAt, demoSnapshot.publishedAt);
      assert.equal(status.sync.freshUntil, new Date(Date.parse(demoSnapshot.publishedAt) + MAX_AGE_MS).toISOString());
      assert.equal(status.sync.freshness, "fresh");
      const latest = await client.latestSnapshot(DEMO_TENANT);
      assert.equal(latest.snapshot.snapshotId, demoSnapshot.snapshotId);
      assert.equal(latest.snapshot.tenant.displayName, demoSnapshot.tenant.displayName);
      const lastComplete = await client.lastCompleteSnapshot(DEMO_TENANT);
      assert.equal(lastComplete.selection, "last-complete");
      assert.equal(capture.matching(/“newer-corrupt\.json” .*failed the trust check.*integrity\/content-hash\.mismatch at \/contentHash/u).length, 1);
      assert.equal(capture.matching(/The newest file “newer-corrupt\.json” was rejected; the older valid data state “older-valid\.json” is served/u).length, 1);
      // Repeated scans must not repeat the warnings for the same file version.
      await preview.source.scan();
      await client.tenants();
      assert.equal(capture.matching(/newer-corrupt\.json/u).length, 2);
    } finally {
      await preview.close();
    }
  }

  // --- BFF-13 + BFF-08: rejected-only tenant and a findable request ID -------
  {
    const directory = await snapshotDirectory({ "invalid.json": semanticInvalidSnapshot });
    temporaryPaths.push(directory);
    const capture = captureLogger();
    const preview = await startLivePreview({ port: 0, root: projectRoot, snapshotDirectory: directory, logger: capture.logger });
    try {
      const client = browserClient(`http://127.0.0.1:${preview.port}`);
      const tenants = await client.tenants();
      assert.deepEqual(tenants.tenants, [{ tenantId: DEMO_TENANT, displayName: null, roles: [LIVE_PREVIEW_ROLE] }],
        "a tenant with only rejected files stays visible, but unnamed");
      const summary = await client.tenant(DEMO_TENANT);
      assert.equal(summary.snapshots.latest, null);
      assert.equal(summary.sync.lastOutcome, "failure");
      assert.equal(summary.sync.lastError.code, "stored-evidence-invalid");
      assert.equal(summary.sync.lastSuccessfulCollectionAt, null);
      const status = await client.syncStatus(DEMO_TENANT);
      assert.deepEqual(status.evidence, { latestAvailable: false, lastCompleteAvailable: false, quarantinePresent: true });
      const error = await rejection(client.latestSnapshot(DEMO_TENANT));
      assert.equal(error.code, "snapshot-not-found");
      assert.ok(error.requestId, "the client exposes the diagnostic reference");
      const logged = capture.matching(new RegExp(`Request ${error.requestId} GET /api/v1/tenants/${DEMO_TENANT}/snapshots/latest → 404 snapshot-not-found`, "u"));
      assert.equal(logged.length, 1, `the request ID shown to the user must be findable in the server log: ${JSON.stringify(capture.lines)}`);
      assert.equal(capture.matching(/contains no deliverable tenant snapshot; rejected, conflicting or future-dated files are not served/u).length, 1);
      assert.equal(capture.matching(/semantics\/unresolved-reference/u).length, 1);
    } finally {
      await preview.close();
    }
  }

  // --- BFF-12: diverging copies are detected; identical copies are harmless -
  {
    const newer = variant(demoSnapshot, { deltaMs: 30 * 60 * 1_000, snapshotId: "11000000-0000-4000-8000-0000000000d1" });
    const copyB = variant(newer, { mutate: snapshot => { snapshot.tenant.displayName = "Nordlicht Werke, KOPIE B"; } });
    assert.notEqual(copyB.contentHash, newer.contentHash);
    const directory = await snapshotDirectory({
      "older.json": demoSnapshot,
      "copy-a.json": newer,
      "copy-b.json": copyB
    });
    temporaryPaths.push(directory);
    const capture = captureLogger();
    const source = createSnapshotDirectorySource({ directory, logger: capture.logger, scanTtlMs: 0 });
    const record = await source.read(DEMO_TENANT);
    assert.equal(record.latestSnapshot.snapshotId, demoSnapshot.snapshotId, "neither diverging copy may be served");
    assert.equal(record.syncState.lastOutcome, "failure");
    assert.deepEqual(record.syncState.lastError, { code: "stored-evidence-conflict" });
    assert.equal(record.quarantine.reason, "stored-evidence-conflict");
    assert.deepEqual((await source.listTenantAccess()).map(entry => entry.displayName), [demoSnapshot.tenant.displayName]);
    for (let index = 0; index < 3; index += 1) await source.read(DEMO_TENANT);
    assert.equal(capture.matching(/Diverging copies of snapshot 11000000-0000-4000-8000-0000000000d1 .*“copy-a\.json”, “copy-b\.json”/u).length, 1,
      "the conflict must be reported exactly once per file version");

    const duplicates = await snapshotDirectory({ "a.json": newer, "b.json": newer });
    temporaryPaths.push(duplicates);
    const duplicateSource = createSnapshotDirectorySource({ directory: duplicates, logger: captureLogger().logger, scanTtlMs: 0 });
    const duplicateRecord = await duplicateSource.read(DEMO_TENANT);
    assert.equal(duplicateRecord.latestSnapshot.snapshotId, newer.snapshotId, "identical copies are not a conflict");
    assert.equal(duplicateRecord.syncState.lastOutcome, "complete");
    assert.equal(duplicateRecord.quarantine, null);
  }

  // --- BFF-12: deterministic tie-break (capturedAt, publishedAt, file name) --
  {
    const samePublication = variant(demoSnapshot, { snapshotId: "11000000-0000-4000-8000-0000000000e1" });
    const laterPublication = variant(demoSnapshot, {
      snapshotId: "11000000-0000-4000-8000-0000000000e2",
      mutate: snapshot => { snapshot.publishedAt = new Date(Date.parse(snapshot.publishedAt) + 1_000).toISOString(); }
    });
    // The file names contradict the expected winner, and every rule must hold
    // for both directory enumeration orders (readdir order is unspecified).
    const fs = await import("node:fs/promises");
    const enumerations = [
      ["natural", fs],
      ["reversed", { ...fs, readdir: async (...args) => (await fs.readdir(...args)).reverse() }],
      ["sorted", { ...fs, readdir: async (...args) => (await fs.readdir(...args)).sort((left, right) => (left.name < right.name ? -1 : 1)) }]
    ];
    const byPublication = await snapshotDirectory({ "a-later-publication.json": laterPublication, "z-earlier-publication.json": samePublication });
    temporaryPaths.push(byPublication);
    const byName = await snapshotDirectory({ "b.json": samePublication, "a.json": demoSnapshot });
    temporaryPaths.push(byName);
    for (const [order, fileSystem] of enumerations) {
      const publicationSource = createSnapshotDirectorySource({ directory: byPublication, logger: captureLogger().logger, fileSystem });
      assert.equal((await publicationSource.read(DEMO_TENANT)).latestSnapshot.snapshotId, laterPublication.snapshotId,
        `with equal capturedAt the later publishedAt wins regardless of the file name (${order})`);
      const nameSource = createSnapshotDirectorySource({ directory: byName, logger: captureLogger().logger, fileSystem });
      assert.equal((await nameSource.read(DEMO_TENANT)).latestSnapshot.snapshotId, samePublication.snapshotId,
        `with equal timestamps the lexicographically last file name wins (${order})`);
    }
  }

  // --- Review: a future-dated snapshot must not shadow newer exports ----------
  {
    const current = variant(demoSnapshot, { snapshotId: "11000000-0000-4000-8000-0000000000f1" });
    const future = variant(demoSnapshot, { deltaMs: 48 * 60 * 60 * 1_000, snapshotId: "11000000-0000-4000-8000-0000000000f2" });
    const directory = await snapshotDirectory({ "current.json": current, "future.json": future });
    temporaryPaths.push(directory);
    let clockMs = Date.parse(current.publishedAt) + 60 * 60 * 1_000;
    const capture = captureLogger();
    const source = createSnapshotDirectorySource({ directory, logger: capture.logger, clock: () => clockMs, scanTtlMs: 0, maxAgeMs: MAX_AGE_MS });
    let record = await source.read(DEMO_TENANT);
    assert.equal(record.latestSnapshot.snapshotId, current.snapshotId, "a snapshot dated beyond the skew tolerance must not become latest");
    assert.equal(record.lastCompleteSnapshot.snapshotId, current.snapshotId);
    assert.equal(record.syncState.lastOutcome, "failure");
    assert.deepEqual(record.syncState.lastError, { code: "stored-evidence-invalid" });
    assert.equal(record.syncState.freshness, "fresh", "freshness follows the served evidence");
    assert.equal(record.quarantine.reason, "stored-evidence-invalid");
    assert.deepEqual(record.quarantine.diagnostics, [{ phase: "freshness", code: "freshness.timestamp-in-future", path: "/capturedAt" }]);
    assert.equal(record.revision, 1);
    const queryService = createReadOnlyBffQueryService({
      repository: source,
      assessImportDocument: nodeImportTrust.assessImportDocument,
      assessmentOptions: { maxAgeMs: MAX_AGE_MS },
      clock: () => clockMs
    });
    const actor = { id: "local", tenantAccess: await source.listTenantAccess() };
    const latest = await queryService.execute({ path: `/api/v1/tenants/${DEMO_TENANT}/snapshots/latest`, actor });
    assert.equal(latest.status, 200);
    assert.equal(latest.body.snapshot.snapshotId, current.snapshotId);
    await source.read(DEMO_TENANT);
    assert.equal(capture.matching(/“future\.json” .*is dated in the future \(capturedAt .+\) and is held back/u).length, 1);
    assert.equal(capture.matching(/The newest file “future\.json” is dated in the future and is held back; the older valid data state “current\.json” is served/u).length, 1);
    // Once the clock reaches it, the file is an ordinary newer snapshot.
    clockMs = Date.parse(future.capturedAt);
    record = await source.read(DEMO_TENANT);
    assert.equal(record.latestSnapshot.snapshotId, future.snapshotId);
    assert.equal(record.syncState.lastOutcome, "complete");
    assert.equal(record.quarantine, null);
    assert.equal(record.revision, 2, "the selection change increases the revision");
  }

  // --- BFF-11: partial latest, older complete, freshness and revisions --------
  {
    const directory = await snapshotDirectory({
      "complete.json": contosoComplete,
      "partial.json": contosoPartial
    });
    temporaryPaths.push(directory);
    let clockMs = Date.parse(contosoComplete.publishedAt) + MAX_AGE_MS;
    const capture = captureLogger();
    const source = createSnapshotDirectorySource({ directory, logger: capture.logger, clock: () => clockMs, scanTtlMs: 0, maxAgeMs: MAX_AGE_MS });
    let record = await source.read(CONTOSO_TENANT);
    assert.equal(record.latestSnapshot.snapshotId, contosoPartial.snapshotId);
    assert.equal(record.lastCompleteSnapshot.snapshotId, contosoComplete.snapshotId);
    assert.equal(record.syncState.lastOutcome, "partial", "partial evidence stays partial");
    assert.equal(record.syncState.lastError, null);
    assert.equal(record.syncState.consecutiveFailures, 0);
    assert.equal(record.syncState.lastSuccessfulCollectionAt, contosoPartial.capturedAt, "without publishedAt the capture time is the time base");
    assert.equal(record.syncState.lastCompleteAt, contosoComplete.publishedAt);
    assert.equal(record.syncState.freshness, "fresh", "freshness follows the last complete evidence up to its limit");
    clockMs += 1;
    record = await source.read(CONTOSO_TENANT);
    assert.equal(record.syncState.freshness, "stale");
    assert.equal(record.revision, 1, "an unchanged selection keeps its revision");

    const newerComplete = variant(contosoComplete, { deltaMs: 2 * 60 * 60 * 1_000, snapshotId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaab1" });
    await writeFile(join(directory, "newer.json"), JSON.stringify(newerComplete), "utf8");
    record = await source.read(CONTOSO_TENANT);
    assert.equal(record.latestSnapshot.snapshotId, newerComplete.snapshotId);
    assert.ok(record.lastCompleteSnapshot === record.latestSnapshot, "one snapshot is assessed once per request");
    assert.equal(record.syncState.lastOutcome, "complete");
    assert.equal(record.revision, 2);
    await rm(join(directory, "newer.json"));
    record = await source.read(CONTOSO_TENANT);
    assert.equal(record.latestSnapshot.snapshotId, contosoPartial.snapshotId);
    assert.equal(record.revision, 3, "the revision never decreases, even when an older selection returns");
  }

  // --- BFF-14: single-flight scans, per-file cache, warnings once per version -
  {
    const directory = await snapshotDirectory({
      "valid.json": demoSnapshot,
      "garbage.json": "{ not json",
      "dupkey.json": "{\"kind\":\"defender-rbac-tenant-snapshot\",\"kind\":\"x\"}",
      "project.json": JSON.stringify({ kind: "defender-rbac-project" })
    });
    temporaryPaths.push(directory);
    const calls = { readdir: 0, readFile: 0 };
    const fs = await import("node:fs/promises");
    const fileSystem = {
      readdir: async (...args) => { calls.readdir += 1; return fs.readdir(...args); },
      readFile: async (...args) => { calls.readFile += 1; return fs.readFile(...args); },
      stat: (...args) => fs.stat(...args)
    };
    let clockMs = 1_000_000;
    const capture = captureLogger();
    const source = createSnapshotDirectorySource({ directory, logger: capture.logger, clock: () => clockMs, fileSystem });
    await Promise.all(Array.from({ length: 5 }, () => source.listTenantAccess()));
    assert.equal(calls.readdir, 1, "concurrent requests must share one in-flight scan");
    const firstReads = calls.readFile;
    assert.ok(firstReads >= 3);
    clockMs += 5_000;
    await Promise.all(Array.from({ length: 5 }, () => source.read(DEMO_TENANT)));
    assert.equal(calls.readdir, 2);
    assert.equal(calls.readFile, firstReads, "unchanged files must not be read or parsed again");
    assert.equal(capture.matching(/garbage\.json” is ignored: not valid JSON \(syntax error at character 3\)\.$/u).length, 1);
    assert.equal(capture.matching(/dupkey\.json” is ignored: not valid JSON \(duplicate key “kind” at \/kind\)\.$/u).length, 1);
    assert.doesNotMatch(JSON.stringify(capture.lines), /Expected a JSON|Duplicate JSON/u, "parser errors are reported with the preview wording");
    assert.equal(capture.matching(/project\.json” is ignored: not a tenant snapshot with a UUID tenant ID/u).length, 1);
    await writeFile(join(directory, "garbage.json"), "{ still not json }", "utf8");
    clockMs += 5_000;
    await source.scan();
    assert.equal(capture.matching(/garbage\.json” is ignored/u).length, 2, "a new file version is reported again");
    assert.equal(calls.readFile, firstReads + 1, "only the changed file is read again");
  }

  // --- BFF-13: missing, empty and recovering directory warnings ---------------
  {
    const parent = await mkdtemp(join(tmpdir(), "defender-rbac-live-preview-missing-"));
    temporaryPaths.push(parent);
    const directory = join(parent, "live-snapshots");
    const capture = captureLogger();
    const source = createSnapshotDirectorySource({ directory, logger: capture.logger, scanTtlMs: 0 });
    assert.deepEqual(await source.listTenantAccess(), []);
    await source.listTenantAccess();
    assert.equal(capture.matching(/Warning: The snapshot directory “.+live-snapshots” does not exist\. Create it/u).length, 1);
    assert.equal(capture.lines.find(([, message]) => /does not exist/u.test(message))[0], "warn", "a missing directory is a warning");
    await mkdir(directory);
    await source.listTenantAccess();
    assert.equal(capture.matching(/contains no tenant snapshot; the tenant list stays empty/u).length, 1);
    await writeFile(join(directory, "tenant.json"), JSON.stringify(demoSnapshot), "utf8");
    assert.equal((await source.listTenantAccess()).length, 1);
    assert.equal(capture.matching(/The snapshot directory now contains 1 tenant/u).length, 1);

    // JSON files that are all unusable are not reported as an empty directory.
    const unusable = await snapshotDirectory({ "notes.json": "{ not json", "project.json": JSON.stringify({ kind: "defender-rbac-project" }) });
    temporaryPaths.push(unusable);
    const unusableCapture = captureLogger();
    assert.deepEqual(await createSnapshotDirectorySource({ directory: unusable, logger: unusableCapture.logger }).listTenantAccess(), []);
    assert.equal(unusableCapture.matching(/contains no usable tenant snapshot file; the existing JSON files are ignored/u).length, 1);
    assert.equal(unusableCapture.matching(/contains no tenant snapshot; the tenant list stays empty/u).length, 0);
  }

  // --- Disclosure safety and size limit are applied at scan time --------------
  {
    const withSecret = variant(contosoComplete, {
      deltaMs: 60 * 60 * 1_000,
      snapshotId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaac1",
      mutate: snapshot => { snapshot.data.defenderRoleDefinitions[0].payload.accessToken = "tenant-secret"; }
    });
    const directory = await snapshotDirectory({ "complete.json": contosoComplete, "secret.json": withSecret });
    temporaryPaths.push(directory);
    const capture = captureLogger();
    const source = createSnapshotDirectorySource({ directory, logger: capture.logger });
    const record = await source.read(CONTOSO_TENANT);
    assert.equal(record.latestSnapshot.snapshotId, contosoComplete.snapshotId, "a snapshot with sensitive material is never selected");
    assert.equal(record.syncState.lastError.code, "stored-evidence-sensitive");
    assert.equal(capture.matching(/“secret\.json” .*contains material that must not be served/u).length, 1);
    assert.doesNotMatch(JSON.stringify(capture.lines), /tenant-secret/u);

    const small = createSnapshotDirectorySource({ directory, logger: capture.logger, maxFileBytes: 1_024 });
    assert.deepEqual(await small.listTenantAccess(), []);
    assert.equal(capture.matching(/is ignored: larger than/u).length, 2);
  }

  // --- Durable store source: validated names, typed failures ------------------
  {
    const tampered = structuredClone(contosoComplete);
    tampered.tenant.displayName = "Kompositionswerk MANIPULIERT";
    const corruptTenant = "33333333-3333-4333-8333-333333333333";
    const records = new Map([
      [DEMO_TENANT, { revision: 4, latestSnapshot: demoSnapshot, lastCompleteSnapshot: demoSnapshot, syncState: null }],
      [CONTOSO_TENANT, { revision: 2, latestSnapshot: tampered, lastCompleteSnapshot: tampered, syncState: null }]
    ]);
    const store = {
      listTenantIds: async () => [DEMO_TENANT, CONTOSO_TENANT, corruptTenant].sort(),
      read: async tenantId => {
        if (tenantId === corruptTenant) throw Object.assign(new Error("corrupt"), { code: "record-corrupt" });
        return structuredClone(records.get(tenantId) ?? null);
      }
    };
    let assessments = 0;
    const capture = captureLogger();
    let clockMs = 0;
    const source = createDurableStoreSource({
      store,
      location: "/var/live-store",
      logger: capture.logger,
      clock: () => clockMs,
      assessImportDocument: async (...args) => { assessments += 1; return nodeImportTrust.assessImportDocument(...args); }
    });
    const access = await source.listTenantAccess();
    assert.deepEqual(access.map(entry => [entry.tenantId, entry.displayName]), [
      [DEMO_TENANT, demoSnapshot.tenant.displayName],
      [CONTOSO_TENANT, null],
      [corruptTenant, null]
    ], "unverified names are dropped and unreadable records stay listed");
    clockMs += 5_000;
    await source.listTenantAccess();
    assert.equal(assessments, 2, "name assessments are cached per record revision");
    assert.equal(capture.matching(/tenant 11111111-1111-4111-8111-111111111111 \(revision 2\) failed the trust check/u).length, 1);
    assert.equal(capture.matching(/store record of tenant 33333333-3333-4333-8333-333333333333 is not readable \(record-corrupt\)/u).length, 1);
    await assert.rejects(source.read(corruptTenant), error => error.code === "stored-record-invalid" && error.cause.code === "record-corrupt");
    const queryService = createReadOnlyBffQueryService({
      repository: source,
      assessImportDocument: nodeImportTrust.assessImportDocument
    });
    const actor = { id: "local", tenantAccess: await source.listTenantAccess() };
    const corrupt = await queryService.execute({ path: `/api/v1/tenants/${corruptTenant}`, actor });
    assert.equal(corrupt.status, 503);
    assert.equal(corrupt.body.error.code, "stored-record-invalid");
    assert.equal(corrupt.internal.repositoryErrorCode, "record-corrupt");

    const failingList = createDurableStoreSource({
      store: { read: async () => null, listTenantIds: async () => { throw Object.assign(new Error("symlink"), { code: "store-path-unsafe" }); } },
      logger: capture.logger
    });
    assert.deepEqual(await failingList.listTenantAccess(), [], "a store listing failure must not surface as an authentication failure");
    assert.equal(capture.matching(/is not readable or unsafe/u).length, 1);
  }

  // --- Operator request log -------------------------------------------------
  {
    const capture = captureLogger();
    const log = createBffRequestLogger({ logger: capture.logger, describeEvidence: () => "File “newer.json”" });
    log({ requestId: "ok-request", method: "GET", path: "/api/v1/tenants", status: 200, code: null, detail: null, error: null });
    assert.equal(capture.lines.length, 0, "successful requests are not logged");
    log({
      requestId: "req-1",
      method: "GET",
      path: "/api/v1/tenants/x/snapshots/latest",
      status: 503,
      code: "stored-evidence-invalid",
      detail: { selection: "latest", snapshotId: "11000000-0000-4000-8000-000000000001", diagnostics: [{ phase: "integrity", code: "content-hash.mismatch", path: "/contentHash" }] },
      error: null
    });
    log({ requestId: "req-2", method: "GET", path: "/api/v1/session", status: 500, code: "internal-read-failed", detail: null, error: new TypeError("Bearer abc.def.ghi failed") });
    assert.deepEqual(capture.lines[0], ["error", "Live preview: Request req-1 GET /api/v1/tenants/x/snapshots/latest → 503 stored-evidence-invalid (latest; Snapshot 11000000-0000-4000-8000-000000000001; File “newer.json”; integrity/content-hash.mismatch at /contentHash)"]);
    assert.match(capture.lines[1][1], /→ 500 internal-read-failed \(TypeError: Bearer \[removed\] failed\)/u);
    const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbmFseXN0In0.c2lnbmF0dXJlLXZhbHVl";
    log({ requestId: "req-3", method: "GET", path: "/api/v1/session", status: 500, code: "internal-read-failed", detail: null, error: new Error(`token ${jwt} rejected`) });
    assert.match(capture.lines[2][1], /\(Error: token \[token removed\] rejected\)/u);
    assert.doesNotMatch(JSON.stringify(capture.lines), /eyJhbGciOiJSUzI1NiJ9/u, "tokens never reach the operator log");
  }

  // --- CLI process: directory mode falls back to the older valid snapshot ----
  const cliDirectory = await snapshotDirectory({
    "older-valid.json": demoSnapshot,
    "newer-corrupt.json": { ...variant(demoSnapshot, { deltaMs: 60_000, snapshotId: "11000000-0000-4000-8000-0000000000c3" }), contentHash: demoSnapshot.contentHash }
  });
  temporaryPaths.push(cliDirectory);
  await withPreviewProcess(["--snapshot-dir", cliDirectory], async ({ port, output }) => {
    const page = await get(port, "/");
    assert.equal(page.status, 200);
    assert.match(page.headers["content-security-policy"], /connect-src 'self';/u, "the preview app may call only its own origin, where the BFF lives");
    const tenants = await get(port, "/api/v1/tenants");
    assert.equal(tenants.status, 200);
    assert.equal(JSON.parse(tenants.body).tenants[0].displayName, demoSnapshot.tenant.displayName);
    const latest = await get(port, `/api/v1/tenants/${DEMO_TENANT}/snapshots/latest`);
    assert.equal(latest.status, 200);
    assert.equal(JSON.parse(latest.body).snapshot.snapshotId, demoSnapshot.snapshotId);
    const status = JSON.parse((await get(port, `/api/v1/tenants/${DEMO_TENANT}/sync/status`)).body);
    assert.equal(status.evidence.quarantinePresent, true);
    assert.equal(status.sync.lastOutcome, "failure");
    await waitFor(() => /newer-corrupt\.json” was rejected/u.test(output()), "the rejection must be logged");
  });

  // --- CLI process: durable store mode with tampered and corrupt records -----
  const storeDirectory = await mkdtemp(join(tmpdir(), "defender-rbac-live-preview-store-"));
  temporaryPaths.push(storeDirectory);
  const corruptTenant = "44444444-4444-4444-8444-444444444444";
  {
    const store = createFileTenantSnapshotStore({ rootDir: storeDirectory });
    const tamperedContoso = { ...structuredClone(contosoComplete), tenant: { ...contosoComplete.tenant, displayName: "Kompositionswerk MANIPULIERT" } };
    const corruptSnapshot = variant(demoSnapshot, { mutate: snapshot => { snapshot.tenant.id = corruptTenant; } });
    for (const [tenantId, snapshot] of [[DEMO_TENANT, demoSnapshot], [CONTOSO_TENANT, tamperedContoso], [corruptTenant, corruptSnapshot]]) {
      await store.publishAtomic({
        tenantId,
        expectedRevision: 0,
        publication: publication(snapshot),
        fence: {
          key: `tenant-snapshot-sync:${tenantId}`,
          leaseId: "00000000-0000-4000-8000-000000000001",
          fencingToken: 1,
          assertCurrent: async () => true
        }
      });
    }
    const revisionDirectory = join(storeDirectory, corruptTenant, "revisions");
    const [revisionFile] = (await readdir(revisionDirectory)).filter(name => name.endsWith(".json"));
    await writeFile(join(revisionDirectory, revisionFile), "{ corrupt", "utf8");
    assert.ok((await stat(join(revisionDirectory, revisionFile))).isFile());
  }
  await withPreviewProcess(["--store-dir", storeDirectory], async ({ port, output }) => {
    const tenants = JSON.parse((await get(port, "/api/v1/tenants")).body).tenants;
    assert.deepEqual(tenants.map(entry => [entry.tenantId, entry.displayName]), [
      [DEMO_TENANT, demoSnapshot.tenant.displayName],
      [CONTOSO_TENANT, null],
      [corruptTenant, null]
    ]);
    const tampered = await get(port, `/api/v1/tenants/${CONTOSO_TENANT}/snapshots/latest`);
    assert.equal(tampered.status, 503);
    const tamperedBody = JSON.parse(tampered.body);
    assert.equal(tamperedBody.error.code, "stored-evidence-invalid");
    assert.match(tamperedBody.error.message, /integrity\/content-hash\.mismatch/u);
    assert.equal(tampered.headers["x-request-id"], tamperedBody.requestId);
    const corrupt = await get(port, `/api/v1/tenants/${corruptTenant}`);
    assert.equal(corrupt.status, 503);
    assert.equal(JSON.parse(corrupt.body).error.code, "stored-record-invalid");
    await waitFor(
      () => output().includes(`Request ${tamperedBody.requestId} GET /api/v1/tenants/${CONTOSO_TENANT}/snapshots/latest → 503 stored-evidence-invalid`),
      "the request ID must be findable in the server log"
    );
    await waitFor(() => /Store error record-corrupt/u.test(output()), "the store failure cause must be logged");
    assert.match(output(), /Durable snapshot store:/u);
  });
} finally {
  for (const path of temporaryPaths) await rm(path, { recursive: true, force: true });
}

function publication(snapshot) {
  return {
    recordContract: {
      kind: "defender-rbac-tenant-snapshot-sync-record",
      version: "1.0.0",
      artifactVerification: "signed-envelope-external-trust-v1"
    },
    latestSnapshot: snapshot,
    lastCompleteSnapshot: snapshot,
    lastCompleteArtifact: null,
    observedSnapshot: snapshot,
    artifact: null,
    quarantine: null,
    drift: null,
    syncState: {
      apiVersion: "1.1.0",
      lastOutcome: "complete",
      freshness: "stale",
      consecutiveFailures: 0,
      lastAttemptAt: snapshot.publishedAt,
      lastSuccessfulCollectionAt: snapshot.publishedAt,
      lastCompleteAt: snapshot.capturedAt,
      freshUntil: snapshot.capturedAt,
      nextAttemptAt: null,
      lastError: null
    }
  };
}

function get(port, path) {
  return new Promise((resolve, reject) => {
    const request = httpRequest({ hostname: "127.0.0.1", port, path, method: "GET", headers: { Host: `127.0.0.1:${port}` } }, response => {
      const chunks = [];
      response.on("data", chunk => chunks.push(chunk));
      response.on("end", () => resolve({ status: response.statusCode, headers: response.headers, body: Buffer.concat(chunks).toString("utf8") }));
    });
    request.once("error", reject);
    request.end();
  });
}

async function waitFor(predicate, message, timeoutMs = 5_000) {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) assert.fail(message);
    await new Promise(resolve => setTimeout(resolve, 25));
  }
}

async function withPreviewProcess(arguments_, run) {
  const port = await freePort();
  const preview = spawn(process.execPath, ["scripts/serve-live-readonly.mjs", "--port", String(port), "--root", ".", ...arguments_], {
    cwd: projectRoot,
    stdio: ["ignore", "pipe", "pipe"]
  });
  let previewOutput = "";
  preview.stdout.on("data", chunk => { previewOutput += chunk.toString(); });
  preview.stderr.on("data", chunk => { previewOutput += chunk.toString(); });
  try {
    await waitFor(() => previewOutput.includes("Live read-only preview ready") || preview.exitCode !== null, "the preview did not start", 10_000);
    assert.equal(preview.exitCode, null, previewOutput);
    await run({ port, output: () => previewOutput });
    assert.doesNotMatch(previewOutput, /node:events|Unhandled/u);
  } finally {
    if (preview.exitCode === null) {
      const exited = new Promise(resolve => preview.once("exit", resolve));
      preview.kill("SIGTERM");
      await exited;
    }
  }
}

async function freePort() {
  const { createServer } = await import("node:net");
  const reservation = createServer();
  await new Promise((resolve, reject) => {
    reservation.once("error", reject);
    reservation.listen(0, "127.0.0.1", resolve);
  });
  const { port } = reservation.address();
  await new Promise(resolve => reservation.close(resolve));
  return port;
}

console.log("live read-only preview composition tests ok");

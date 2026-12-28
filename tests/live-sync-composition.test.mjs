import assert from "node:assert/strict";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assessImportDocument } from "../src/app/node-import-trust.mjs";
import { computeTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";
import { createReadOnlyBffQueryService } from "../src/application/read-only-bff-query-service.mjs";
import {
  composeTenantSnapshotSync,
  parseArguments,
  resolveConfiguration
} from "../scripts/run-tenant-snapshot-sync.mjs";

// End-to-end composition exactly as scripts/run-tenant-snapshot-sync.mjs wires
// it: CLI configuration -> token provider -> GET transport -> collector ->
// validator -> durable store -> lease lock -> orchestrator, then the
// read-only BFF query service serving the persisted record. Only fetch is
// replaced by a simulated Microsoft cloud; every other adapter is real.
const TENANT_ID = "10000000-0000-4000-8000-00000000ee01";
const CLIENT_ID = "20000000-0000-4000-8000-00000000ee01";
const USER_ID = "30000000-0000-4000-8000-00000000ee01";
const GROUP_ID = "30000000-0000-4000-8000-00000000ee02";
const MEMBER_ID = "30000000-0000-4000-8000-00000000ee03";
const SECRET_ENV = "SAMMELDIENST_TEST_GEHEIMNIS";
const SECRET = "composition-client-secret-never-logged";

const json = (body, { status = 200, headers = {} } = {}) => new Response(JSON.stringify(body), {
  status,
  headers: { "content-type": "application/json", ...headers }
});

const delay = (ms, signal) => new Promise((resolve, reject) => {
  const timer = setTimeout(resolve, ms);
  signal?.addEventListener("abort", () => {
    clearTimeout(timer);
    reject(new Error("aborted"));
  }, { once: true });
});

/**
 * Simulated Microsoft cloud. Tokens are audience-bound like the real
 * services: /api/machines only accepts a token for the legacy audience
 * https://api.securitycenter.microsoft.com and answers 403 otherwise.
 */
function createFakeMicrosoftCloud({ routes = {}, token = null, assignments = null, machines = null } = {}) {
  const log = [];
  const scopes = [];
  const attempts = new Map();
  const fetchImpl = async (rawUrl, init = {}) => {
    const method = init.method ?? "GET";
    const url = new URL(rawUrl);
    log.push(`${method} ${url.host}${url.pathname}${url.search}`);
    if (url.host === "login.microsoftonline.com") {
      assert.equal(url.pathname, `/${TENANT_ID}/oauth2/v2.0/token`);
      const body = new URLSearchParams(init.body);
      assert.equal(body.get("client_secret"), SECRET);
      scopes.push(body.get("scope"));
      const override = token?.(body);
      if (override) return override;
      return json({ token_type: "Bearer", expires_in: 3600, access_token: `token.${body.get("scope")}` });
    }
    const key = `${method} ${url.pathname}`;
    const attempt = (attempts.get(key) ?? 0) + 1;
    attempts.set(key, attempt);
    const authorization = init.headers?.Authorization ?? "";
    if (url.host === "api.security.microsoft.com") {
      if (authorization !== "Bearer token.https://api.securitycenter.microsoft.com/.default") {
        return json({ error: { code: "Forbidden", message: "wrong audience" } }, { status: 403 });
      }
    } else {
      assert.equal(authorization, "Bearer token.https://graph.microsoft.com/.default");
    }
    const override = await routes[key]?.({ url, init, attempt });
    if (override) return override;
    switch (key) {
      case "GET /v1.0/organization":
        return json({ value: [{ id: TENANT_ID, displayName: "Kompositionswerk", verifiedDomains: [{ name: "komposition.example" }] }] });
      case "GET /beta/roleManagement/defender/roleDefinitions":
        return json({ value: [{
          id: "d1000000-0000-4000-8000-00000000ee01",
          displayName: "Sicherheitsleser",
          description: null,
          isBuiltIn: false,
          rolePermissions: [{ allowedResourceActions: ["microsoft.xdr/configuration/security/read"] }]
        }] });
      case "GET /beta/roleManagement/defender/roleAssignments":
        return json({ value: assignments ?? [{
          id: "a1000000-0000-4000-8000-00000000ee01",
          displayName: "SOC Leser",
          description: null,
          roleDefinitionId: "d1000000-0000-4000-8000-00000000ee01",
          principalIds: [USER_ID, GROUP_ID],
          appScopeIds: ["/"]
        }] });
      case "GET /beta/roleManagement/defender/customAppScopes":
        return json({ value: [] });
      case "POST /v1.0/directoryObjects/getByIds": {
        const { ids } = JSON.parse(init.body);
        const directory = {
          [USER_ID]: { "@odata.type": "#microsoft.graph.user", id: USER_ID, displayName: "Ute Analyse", userPrincipalName: "ute@komposition.example" },
          [GROUP_ID]: { "@odata.type": "#microsoft.graph.group", id: GROUP_ID, displayName: "SOC Team" }
        };
        return json({ value: ids.filter(id => directory[id]).map(id => directory[id]) });
      }
      case `GET /v1.0/groups/${GROUP_ID}/transitiveMembers`:
        assert.equal(url.searchParams.get("$top"), "999");
        return json({ value: [{ "@odata.type": "#microsoft.graph.user", id: MEMBER_ID, displayName: "Max Mitglied" }] });
      case "GET /api/machines":
        return json({ value: machines ?? [{ id: "machine-1", computerDnsName: "pc1.komposition.example", rbacGroupId: 7, rbacGroupName: "SOC" }] });
      default:
        return json({ error: { code: "NotFound" } }, { status: 404 });
    }
  };
  return { fetchImpl, log, scopes, tokenRequests: () => log.filter(line => line.startsWith("POST login.")).length };
}

async function withStore(run) {
  const rootDir = await mkdtemp(join(tmpdir(), "defender-rbac-live-sync-"));
  try {
    return await run(join(rootDir, "live-store"));
  } finally {
    await rm(rootDir, { recursive: true, force: true });
  }
}

function configure(storeDir, extraArguments = [], overrides = {}) {
  const configuration = resolveConfiguration(parseArguments([
    "--tenant-id", TENANT_ID,
    "--client-id", CLIENT_ID,
    "--client-secret-env", SECRET_ENV,
    "--store-dir", storeDir,
    "--once",
    ...extraArguments
  ]), { [SECRET_ENV]: SECRET });
  return { ...configuration, ...overrides };
}

const actor = {
  id: "analyst-1",
  displayName: "Testanalyst",
  tenantAccess: [{ tenantId: TENANT_ID, displayName: "Kompositionswerk", roles: ["Leser"] }]
};

// 1. A complete run publishes an authoritative record; MDE receives a token
// for its legacy audience (api-node-02) and the store keeps one snapshot copy.
await withStore(async storeDir => {
  const cloud = createFakeMicrosoftCloud();
  const configuration = configure(storeDir, ["--include-mde-machines"]);
  assert.equal(configuration.partialRetryMs, 60_000);
  const { sync, store } = composeTenantSnapshotSync(configuration, { fetchImpl: cloud.fetchImpl });
  assert.equal(sync.policy.freshnessTtlMs, 15 * 60_000 + 8 * 60_000 + 5 * 60_000, "freshness outlasts the next run");

  const first = await sync.runOnce({ tenantId: TENANT_ID });
  assert.equal(first.status, "published", JSON.stringify(first, null, 2));
  assert.equal(first.outcome, "complete");
  assert.equal(first.revision, 1);
  assert.equal(first.syncState.freshness, "fresh");
  assert.ok(first.authoritativeCollections.includes("principals"));
  assert.deepEqual(first.sources.map(source => [source.id, source.status]), [
    ["defender-rbac", "complete"],
    ["entra-directory", "complete"],
    ["entra-groups", "complete"],
    ["mde-machines", "complete"]
  ]);
  assert.deepEqual(cloud.scopes, [
    "https://graph.microsoft.com/.default",
    "https://api.securitycenter.microsoft.com/.default"
  ]);
  assert.ok(cloud.log.includes("GET api.security.microsoft.com/api/machines"), "the documented MDE endpoint stays the call target");

  const record = await store.read(TENANT_ID);
  assert.equal(record.latestSnapshot.status, "complete");
  assert.equal(record.latestSnapshot.data.devices.length, 1);
  assert.ok(record.lastCompleteSnapshot === record.latestSnapshot, "aliasing survives the durable round trip");
  assert.ok(record.observedSnapshot === record.latestSnapshot, "an identical observed snapshot is stored only once");
  assert.equal(record.syncState.lastOutcome, "complete");
  const revisions = await readdir(join(storeDir, TENANT_ID, "revisions"));
  const raw = await readFile(join(storeDir, TENANT_ID, "revisions", revisions[0]), "utf8");
  assert.equal((raw.match(/"snapshotId":"/gu) ?? []).length <= 3, true, "compact, deduplicated encoding");
  assert.ok(raw.includes("\"$snapshotRef\":\"latestSnapshot\""));
  assert.equal(raw.includes("\n  "), false, "the record is stored without indentation");
  assert.equal(raw.includes(SECRET), false);

  const second = await sync.runOnce({ tenantId: TENANT_ID });
  assert.equal(second.status, "not-due", "an immediate second run must not collect again");

  const queryService = createReadOnlyBffQueryService({ repository: store, assessImportDocument });
  const latest = await queryService.execute({ path: `/api/v1/tenants/${TENANT_ID}/snapshots/latest`, actor });
  assert.equal(latest.status, 200, JSON.stringify(latest.body, null, 2));
  assert.equal(latest.body.recordRevision, 1);
  assert.equal(latest.body.snapshot.tenant.displayName, "Kompositionswerk");
  assert.equal(latest.body.assessment.valid, true);
  assert.equal(
    latest.body.assessment.authoritative,
    false,
    "the serving path keeps deletion authority disabled regardless of the sync validator"
  );
  const status = await queryService.execute({ path: `/api/v1/tenants/${TENANT_ID}/sync/status`, actor });
  assert.equal(status.status, 200);
  assert.equal(status.body.sync.lastOutcome, "complete");
  assert.equal(status.body.evidence.latestAvailable, true);
  assert.equal(status.body.evidence.lastCompleteAvailable, true);
});

// 1b. A service principal exactly as Microsoft Graph returns it, with both
// credential lists, must not make the served data state unusable. It occurs as
// target of an Entra role and as member of a group.
await withStore(async storeDir => {
  const [servicePrincipal] = JSON.parse(await readFile(new URL("../fixtures/graph/directory-principals.json", import.meta.url), "utf8")).value
    .filter(item => item["@odata.type"] === "#microsoft.graph.servicePrincipal");
  assert.deepEqual([servicePrincipal.keyCredentials, servicePrincipal.passwordCredentials], [[], []]);
  const member = { ...servicePrincipal, id: "30000000-0000-4000-8000-00000000ee04" };
  const cloud = createFakeMicrosoftCloud({
    routes: {
      "GET /v1.0/roleManagement/directory/roleDefinitions": () => json({ value: [{ id: "5d6b6bb7-de71-4623-b4af-96380a352509", templateId: "5d6b6bb7-de71-4623-b4af-96380a352509", displayName: "Security Reader", isBuiltIn: true }] }),
      "GET /v1.0/roleManagement/directory/roleAssignments": () => json({ value: [{ id: "entra-1", roleDefinitionId: "5d6b6bb7-de71-4623-b4af-96380a352509", principalId: servicePrincipal.id, directoryScopeId: "/", appScopeId: null }] }),
      "POST /v1.0/directoryObjects/getByIds": ({ init }) => json({
        value: [
          { "@odata.type": "#microsoft.graph.user", id: USER_ID, displayName: "Ute Analyse", userPrincipalName: "ute@komposition.example" },
          { "@odata.type": "#microsoft.graph.group", id: GROUP_ID, displayName: "SOC Team" },
          servicePrincipal
        ].filter(item => JSON.parse(init.body).ids.includes(item.id))
      }),
      [`GET /v1.0/groups/${GROUP_ID}/transitiveMembers`]: () => json({ value: [member] })
    }
  });
  const { sync, store } = composeTenantSnapshotSync(configure(storeDir, ["--include-entra-roles"]), { fetchImpl: cloud.fetchImpl });
  const result = await sync.runOnce({ tenantId: TENANT_ID });
  assert.equal(result.outcome, "complete", JSON.stringify(result.sources, null, 2));
  const queryService = createReadOnlyBffQueryService({ repository: store, assessImportDocument });
  const latest = await queryService.execute({ path: `/api/v1/tenants/${TENANT_ID}/snapshots/latest`, actor });
  assert.equal(latest.status, 200, JSON.stringify(latest.body.error, null, 2));
  assert.equal(latest.body.assessment.valid, true);
  for (const id of [servicePrincipal.id, member.id]) {
    const { payload } = latest.body.snapshot.data.principals.find(entity => entity.sourceId === id);
    assert.deepEqual(Object.keys(payload).sort(), ["@odata.type", "accountEnabled", "appId", "appOwnerOrganizationId", "displayName", "id", "servicePrincipalType", "tags"]);
  }

  // A data state that an earlier version stored with the complete object.
  const record = structuredClone(await store.read(TENANT_ID));
  const stored = record.latestSnapshot;
  for (const entity of stored.data.principals) if (entity.sourceId === servicePrincipal.id) entity.payload = servicePrincipal;
  stored.contentHash = computeTenantSnapshotContentHash(stored);
  const earlier = await createReadOnlyBffQueryService({
    repository: { read: async () => ({ ...record, latestSnapshot: stored, lastCompleteSnapshot: stored, observedSnapshot: stored }) },
    assessImportDocument
  }).execute({ path: `/api/v1/tenants/${TENANT_ID}/snapshots/latest`, actor });
  assert.equal(earlier.status, 200, JSON.stringify(earlier.body.error, null, 2));
});

// 2. A rejected token is persisted as a failure with backoff and the Entra
// cause; exactly one token request is made (api-node-01, api-node-07).
await withStore(async storeDir => {
  const cloud = createFakeMicrosoftCloud({
    token: () => json({
      error: "invalid_client",
      error_description: `AADSTS7000215: Invalid client secret provided. ${SECRET}`,
      error_codes: [7000215],
      correlation_id: "abababab-0000-4000-8000-000000000001"
    }, { status: 401 })
  });
  const { sync, store } = composeTenantSnapshotSync(configure(storeDir), { fetchImpl: cloud.fetchImpl });
  const before = Date.now();
  const result = await sync.runOnce({ tenantId: TENANT_ID });
  assert.equal(result.status, "failed");
  assert.equal(result.error.code, "graph.token-request-rejected", JSON.stringify(result, null, 2));
  assert.equal(result.cause, undefined, "the failure itself was persisted, not a lease or store error");
  assert.equal(cloud.tokenRequests(), 1);
  const record = await store.read(TENANT_ID);
  assert.equal(record.revision, 1);
  assert.equal(record.syncState.lastOutcome, "failure");
  assert.equal(record.syncState.consecutiveFailures, 1);
  assert.equal(record.syncState.lastError.code, "graph.token-request-rejected");
  assert.match(record.syncState.lastError.message, /AADSTS7000215/u);
  assert.equal(JSON.stringify(record).includes(SECRET), false, "the secret never reaches the store");
  assert.ok(Date.parse(record.syncState.nextAttemptAt) > before, "the retry is backed off");
  assert.equal(record.latestSnapshot, null);

  const status = await createReadOnlyBffQueryService({ repository: store, assessImportDocument })
    .execute({ path: `/api/v1/tenants/${TENANT_ID}/sync/status`, actor });
  assert.equal(status.body.sync.lastOutcome, "failure");
  assert.equal(status.body.sync.lastError.code, "graph.token-request-rejected");
});

// 3. A failing run after a successful one keeps the published snapshot and
// persists the failure; a missing mandatory permission is named. A 403 on a
// single Defender collection only makes the run partial (api-node-09).
await withStore(async storeDir => {
  let forbid = "none";
  const forbidden = () => json(
    { error: { code: "Authorization_RequestDenied" } },
    { status: 403, headers: { "request-id": "cdcdcdcd-0000-4000-8000-000000000403" } }
  );
  const cloud = createFakeMicrosoftCloud({
    routes: {
      "GET /beta/roleManagement/defender/roleDefinitions": () => (forbid === "all" ? forbidden() : null),
      "GET /beta/roleManagement/defender/roleAssignments": () => (forbid === "all" ? forbidden() : null),
      "GET /beta/roleManagement/defender/customAppScopes": () => (forbid === "none" ? null : forbidden())
    }
  });
  const { sync, store } = composeTenantSnapshotSync(configure(storeDir), { fetchImpl: cloud.fetchImpl });
  assert.equal((await sync.runOnce({ tenantId: TENANT_ID })).outcome, "complete");
  forbid = "app-scopes";
  const partial = await sync.runOnce({ tenantId: TENANT_ID, force: true });
  assert.equal(partial.status, "published");
  assert.equal(partial.outcome, "partial");
  assert.match(partial.syncState.lastError.message, /defender-rbac: incomplete \(graph\.http-403\)/u);
  const partialSources = Object.fromEntries(partial.sources.map(entry => [entry.id, entry.status]));
  assert.equal(partialSources["defender-rbac"], "partial");
  assert.equal(partialSources["entra-directory"], "complete", "an app-scope 403 leaves the principal references complete");
  assert.deepEqual(partial.authoritativeCollections, [], "a partial run carries no deletion authority");
  forbid = "all";
  const failed = await sync.runOnce({ tenantId: TENANT_ID, force: true });
  assert.equal(failed.status, "failed");
  assert.equal(failed.error.code, "graph.http-403");
  assert.match(failed.error.message, /RoleManagement\.Read\.Defender/u);
  assert.match(failed.error.message, /cdcdcdcd-0000-4000-8000-000000000403/u);
  const record = await store.read(TENANT_ID);
  assert.equal(record.revision, 3);
  assert.equal(record.syncState.consecutiveFailures, 1);
  assert.equal(record.syncState.lastError.code, "graph.http-403");
  assert.equal(record.latestSnapshot.status, "partial", "the failure never replaces the published snapshot");
  assert.equal(record.lastCompleteSnapshot.status, "complete");
  assert.equal(record.syncState.lastCompleteAt, record.lastCompleteSnapshot.capturedAt);
});

// 4. Throttling and transient 5xx are retried per page: the pagination
// resumes at the failed page and the run stays complete (api-node-05).
await withStore(async storeDir => {
  const assignmentPage = id => ({
    id,
    displayName: id,
    description: null,
    roleDefinitionId: "d1000000-0000-4000-8000-00000000ee01",
    principalIds: [USER_ID],
    appScopeIds: ["/"]
  });
  const pageRequests = [];
  const cloud = createFakeMicrosoftCloud({
    routes: {
      "GET /beta/roleManagement/defender/roleAssignments": ({ url, attempt }) => {
        pageRequests.push(url.search);
        if (!url.searchParams.has("$skiptoken")) {
          return json({
            value: [assignmentPage("a1000000-0000-4000-8000-00000000ee01")],
            "@odata.nextLink": "https://graph.microsoft.com/beta/roleManagement/defender/roleAssignments?$skiptoken=zwei"
          });
        }
        if (attempt === 2) return json({ error: { code: "TooManyRequests" } }, { status: 429, headers: { "Retry-After": "1" } });
        return json({ value: [assignmentPage("a1000000-0000-4000-8000-00000000ee02")] });
      },
      "POST /v1.0/directoryObjects/getByIds": ({ attempt }) => attempt === 1
        ? json({ error: { code: "serviceNotAvailable" } }, { status: 503, headers: { "Retry-After": "0" } })
        : null
    }
  });
  const { sync } = composeTenantSnapshotSync(configure(storeDir), { fetchImpl: cloud.fetchImpl });
  const startedAt = Date.now();
  const result = await sync.runOnce({ tenantId: TENANT_ID });
  assert.equal(result.outcome, "complete", JSON.stringify(result.sources, null, 2));
  assert.ok(Date.now() - startedAt >= 900, "Retry-After: 1 is honoured");
  assert.deepEqual(pageRequests, ["", "?$skiptoken=zwei", "?$skiptoken=zwei"], "page one is not read again");
  const defender = result.sources.find(source => source.id === "defender-rbac");
  assert.equal(defender.retries, 1);
  assert.equal(result.sources.find(source => source.id === "entra-directory").retries, 1);
});

// 5. A tenant without Defender assignments publishes a complete, valid
// state (api-node-03); MDE answering 404 is an empty inventory (api-node-10).
await withStore(async storeDir => {
  const cloud = createFakeMicrosoftCloud({
    assignments: [],
    routes: { "GET /api/machines": () => json({ error: { code: "ResourceNotFound" } }, { status: 404 }) }
  });
  const { sync, store } = composeTenantSnapshotSync(configure(storeDir, ["--include-mde-machines"]), { fetchImpl: cloud.fetchImpl });
  const result = await sync.runOnce({ tenantId: TENANT_ID });
  assert.equal(result.status, "published", JSON.stringify(result, null, 2));
  assert.equal(result.outcome, "complete");
  const record = await store.read(TENANT_ID);
  assert.equal(record.latestSnapshot.data.principals.length, 0);
  assert.equal(record.latestSnapshot.data.devices.length, 0);
  assert.equal(cloud.log.some(line => line.includes("getByIds")), false);
});

// 6. A permanently forbidden optional source publishes partial states whose
// retry delay escalates while the cause is unchanged (api-node-11).
await withStore(async storeDir => {
  const cloud = createFakeMicrosoftCloud({
    routes: { "GET /api/machines": () => json({ error: { code: "Forbidden" } }, { status: 403 }) }
  });
  const { sync, store } = composeTenantSnapshotSync(configure(storeDir, ["--include-mde-machines"]), { fetchImpl: cloud.fetchImpl });
  const first = await sync.runOnce({ tenantId: TENANT_ID });
  assert.equal(first.outcome, "partial");
  const mde = first.sources.find(source => source.id === "mde-machines");
  assert.equal(mde.status, "forbidden");
  assert.match(mde.errors[0].message, /Machine\.Read\.All/u);
  assert.match(first.syncState.lastError.message, /mde-machines: access denied \(mde\.http-403\)/u);
  const firstDelay = Date.parse(first.syncState.nextAttemptAt) - Date.parse(first.syncState.lastAttemptAt);
  assert.equal(firstDelay, 60_000);
  const second = await sync.runOnce({ tenantId: TENANT_ID, force: true });
  const secondDelay = Date.parse(second.syncState.nextAttemptAt) - Date.parse(second.syncState.lastAttemptAt);
  assert.equal(secondDelay, 120_000);
  assert.equal((await store.read(TENANT_ID)).syncState.consecutivePartialRuns, 2);
});

// 7. The run deadline ends a slow Defender collection gracefully: the source
// becomes partial with named causes instead of a collector timeout that would
// discard everything (api-node-04).
await withStore(async storeDir => {
  const cloud = createFakeMicrosoftCloud({
    routes: {
      "GET /beta/roleManagement/defender/roleAssignments": async ({ init }) => {
        await delay(5_000, init.signal);
        return null;
      }
    }
  });
  // Shorter than the CLI minimum on purpose: the budget arithmetic is the same.
  const configuration = configure(storeDir, [], { maxRunDurationMs: 2_000 });
  const { sync, store } = composeTenantSnapshotSync(configuration, { fetchImpl: cloud.fetchImpl });
  const startedAt = Date.now();
  const result = await sync.runOnce({ tenantId: TENANT_ID });
  assert.ok(Date.now() - startedAt < 2_000, "the collector stops within the reserve");
  assert.equal(result.status, "published", JSON.stringify(result, null, 2));
  assert.equal(result.outcome, "partial");
  const defender = result.sources.find(source => source.id === "defender-rbac");
  assert.equal(defender.status, "partial");
  assert.deepEqual(defender.errors.map(entry => entry.code), ["graph.deadline-exceeded", "collection-deadline-exceeded"]);
  assert.match(defender.errors[1].message, /customAppScopes/u);
  const record = await store.read(TENANT_ID);
  assert.equal(record.latestSnapshot.status, "partial");
  assert.equal(record.syncState.lastOutcome, "partial");
});

console.log("live sync composition tests ok");

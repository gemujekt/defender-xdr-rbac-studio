import assert from "node:assert/strict";
import { mkdtemp, readdir, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { assessImportDocument } from "../src/app/node-import-trust.mjs";
import { composeTenantSnapshotSync, parseArguments, resolveConfiguration } from "../scripts/run-tenant-snapshot-sync.mjs";

// Load test of the real chain (token provider, transport, collector,
// validator, store, lease) for a large tenant: 30,000 transitive group members
// and 30,000 MDE devices. The run must degrade in a controlled way instead of
// failing: memberships are paged with $top=999, MDE pages hold 10,000 devices,
// and optional detail that would exceed the snapshot budget is shed honestly.
const TENANT_ID = "10000000-0000-4000-8000-00000000bb01";
const CLIENT_ID = "20000000-0000-4000-8000-00000000bb01";
const GROUP_ID = "40000000-0000-4000-8000-00000000bb01";
const MEMBERS = 30_000;
let DEVICES = 30_000;
const MEMBER_PAGE = 999;
const DEVICE_PAGE = 10_000;

const memberId = index => `30000000-0000-4000-8000-${String(index).padStart(12, "0")}`;
const member = index => ({
  "@odata.type": "#microsoft.graph.user",
  id: memberId(index),
  displayName: `Benutzer ${index}`,
  userPrincipalName: `benutzer${index}@gross.example`
});
const device = index => ({
  id: `m${String(index).padStart(39, "0")}`,
  computerDnsName: `pc${index}.gross.example`,
  osPlatform: "Windows11",
  version: "24H2",
  healthStatus: "Active",
  riskScore: "Low",
  exposureLevel: "Medium",
  rbacGroupId: 100 + (index % 20),
  rbacGroupName: `Device group ${index % 20}`,
  lastSeen: "2026-09-27T08:00:00.000Z",
  machineTags: ["gross"]
});

const json = body => new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
let counters = { memberPages: 0, devicePages: 0 };

const fetchImpl = async (rawUrl, init = {}) => {
  const url = new URL(rawUrl);
  if (url.host === "login.microsoftonline.com") {
    const scope = new URLSearchParams(init.body).get("scope");
    return json({ token_type: "Bearer", expires_in: 3600, access_token: `token.${scope}` });
  }
  const key = `${init.method ?? "GET"} ${url.pathname}`;
  switch (key) {
    case "GET /v1.0/organization":
      return json({ value: [{ id: TENANT_ID, displayName: "Gross AG" }] });
    case "GET /beta/roleManagement/defender/roleDefinitions":
      return json({ value: [{ id: "d1", displayName: "Leser", rolePermissions: [{ allowedResourceActions: ["microsoft.xdr/configuration/security/read"] }] }] });
    case "GET /beta/roleManagement/defender/roleAssignments":
      return json({ value: [{ id: "a1", displayName: "Alle", roleDefinitionId: "d1", principalIds: [GROUP_ID], appScopeIds: ["/"] }] });
    case "GET /beta/roleManagement/defender/customAppScopes":
      return json({ value: [] });
    case "POST /v1.0/directoryObjects/getByIds":
      return json({ value: [{ "@odata.type": "#microsoft.graph.group", id: GROUP_ID, displayName: "Alle Mitarbeitenden" }] });
    case `GET /v1.0/groups/${GROUP_ID}/transitiveMembers`: {
      counters.memberPages += 1;
      const top = Number(url.searchParams.get("$top") ?? 100);
      const skip = Number(url.searchParams.get("$skiptoken") ?? 0);
      const value = [];
      for (let index = skip; index < Math.min(skip + top, MEMBERS); index += 1) value.push(member(index));
      const next = skip + top < MEMBERS
        ? { "@odata.nextLink": `https://graph.microsoft.com/v1.0/groups/${GROUP_ID}/transitiveMembers?$top=${top}&$skiptoken=${skip + top}` }
        : {};
      return json({ value, ...next });
    }
    case "GET /api/machines": {
      counters.devicePages += 1;
      const skip = Number(url.searchParams.get("$skip") ?? 0);
      const value = [];
      for (let index = skip; index < Math.min(skip + DEVICE_PAGE, DEVICES); index += 1) value.push(device(index));
      const next = skip + DEVICE_PAGE < DEVICES ? { "@odata.nextLink": `https://api.security.microsoft.com/api/machines?$skip=${skip + DEVICE_PAGE}` } : {};
      return json({ value, ...next });
    }
    default:
      return new Response(JSON.stringify({ error: { code: "NotFound" } }), { status: 404, headers: { "content-type": "application/json" } });
  }
};

async function runScenario(devices) {
  DEVICES = devices;
  counters = { memberPages: 0, devicePages: 0 };
  const rootDir = await mkdtemp(join(tmpdir(), "defender-rbac-large-tenant-"));
  try {
    const storeDir = join(rootDir, "live-store");
    const configuration = resolveConfiguration(parseArguments([
      "--tenant-id", TENANT_ID,
      "--client-id", CLIENT_ID,
      "--client-secret-env", "GROSS_SECRET",
      "--store-dir", storeDir,
      "--include-mde-machines",
      "--once"
    ]), { GROSS_SECRET: "large-tenant-secret" });
    const { sync, store } = composeTenantSnapshotSync(configuration, { fetchImpl });
    const startedAt = Date.now();
    const result = await sync.runOnce({ tenantId: TENANT_ID });
    const elapsedMs = Date.now() - startedAt;
    assert.equal(result.status, "published", JSON.stringify(result, null, 2));
    assert.equal(counters.memberPages, Math.ceil(MEMBERS / MEMBER_PAGE), "memberships are paged with the documented maximum");
    assert.equal(counters.devicePages, Math.ceil(DEVICES / DEVICE_PAGE), "10,000 devices fit into one MDE page");
    const record = await store.read(TENANT_ID);
    const snapshot = record.latestSnapshot;
    assert.equal((await assessImportDocument(snapshot, { maxAgeMs: 86_400_000 })).valid, true);
    const snapshotBytes = Buffer.byteLength(JSON.stringify(snapshot));
    const revisions = await readdir(join(storeDir, TENANT_ID, "revisions"));
    const revisionBytes = (await stat(join(storeDir, TENANT_ID, "revisions", revisions[0]))).size;
    assert.ok(snapshotBytes <= 28 * 1024 * 1024, `snapshot ${snapshotBytes} bytes stays below the BFF budget`);
    assert.ok(revisionBytes < snapshotBytes * 1.6, `revision ${revisionBytes} bytes stores the snapshot about once`);
    console.log(`large tenant (${MEMBERS} members, ${DEVICES} devices): ${elapsedMs} ms, snapshot ${(snapshotBytes / 1048576).toFixed(1)} MiB, revision ${(revisionBytes / 1048576).toFixed(1)} MiB, rss ${Math.round(process.memoryUsage().rss / 1048576)} MiB`);
    return { result, snapshot };
  } finally {
    await rm(rootDir, { recursive: true, force: true });
  }
}

// 30,000 members and 30,000 devices fit completely.
{
  const { result, snapshot } = await runScenario(30_000);
  assert.equal(result.outcome, "complete", JSON.stringify(result.sources, null, 2));
  assert.equal(snapshot.data.groupMemberships[0].payload.memberIds.length, MEMBERS);
  assert.equal(snapshot.data.principals.length, MEMBERS + 1);
  assert.equal(snapshot.data.devices.length, 30_000);
}

// A device inventory beyond the snapshot budget is shed, not the run.
{
  const { result, snapshot } = await runScenario(90_000);
  const byId = Object.fromEntries(result.sources.map(source => [source.id, source]));
  assert.equal(byId["defender-rbac"].status, "complete");
  assert.equal(byId["entra-directory"].status, "complete");
  assert.equal(byId["entra-groups"].status, "complete", "memberships are kept while the budget allows");
  assert.equal(byId["mde-machines"].status, "partial");
  assert.equal(byId["mde-machines"].errors[0].code, "mde.snapshot-size-limit");
  assert.match(byId["mde-machines"].errors[0].message, /90,000 devices/u);
  assert.equal(result.outcome, "partial");
  assert.equal(snapshot.data.devices.length, 0);
  assert.equal(snapshot.data.groupMemberships[0].payload.memberIds.length, MEMBERS);
}

console.log("live sync large tenant tests ok");

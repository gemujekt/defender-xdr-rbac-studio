import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { assessImportDocument } from "../src/app/node-import-trust.mjs";
import {
  createGraphTenantSnapshotCollector,
  GRAPH_COLLECTOR_PRODUCER,
  GRAPH_TENANT_SNAPSHOT_COLLECTOR_API_VERSION
} from "../src/infrastructure/collector/graph-tenant-snapshot-collector.mjs";
import { containsSensitiveMaterial } from "../src/domain/sensitive-material.mjs";
import { verifyTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";
import { validateTenantSnapshotDocument } from "../src/infrastructure/importers/tenant-snapshot-validation.mjs";

const TENANT_ID = "10000000-0000-4000-8000-00000000aa01";
const USER_REFERENCED = "20000000-0000-4000-8000-00000000aa01";
const USER_UNREFERENCED = "20000000-0000-4000-8000-00000000aa02";
const USER_MEMBER = "20000000-0000-4000-8000-00000000aa03";
const GROUP_REFERENCED = "30000000-0000-4000-8000-00000000aa01";
const GROUP_SECOND = "30000000-0000-4000-8000-00000000aa02";
const SERVICE_PRINCIPAL = "40000000-0000-4000-8000-00000000aa01";
const DIRECTORY_OBJECTS_BY_IDS = "https://graph.microsoft.com/v1.0/directoryObjects/getByIds";
const ORGANIZATION = "https://graph.microsoft.com/v1.0/organization?$select=id,displayName,verifiedDomains";
const ROLE_DEFINITIONS = "https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions";
const ROLE_ASSIGNMENTS = "https://graph.microsoft.com/beta/roleManagement/defender/roleAssignments";
const CUSTOM_APP_SCOPES = "https://graph.microsoft.com/beta/roleManagement/defender/customAppScopes";
const MDE_MACHINES = "https://api.security.microsoft.com/api/machines";
const groupMembersUrl = (groupId, { top = true } = {}) => (
  `https://graph.microsoft.com/v1.0/groups/${groupId}/transitiveMembers${top ? "?$top=999" : ""}`
);

assert.equal(GRAPH_TENANT_SNAPSHOT_COLLECTOR_API_VERSION, "1.1.0");
assert.equal(GRAPH_COLLECTOR_PRODUCER.release, "1.1.0");
assert.equal(GRAPH_COLLECTOR_PRODUCER.normalizerVersion, "defender-beta@1", "restore compatibility requires a stable normalizer");

function graphPages() {
  return new Map([
    [ORGANIZATION, [{
      value: [{ id: TENANT_ID, displayName: "Testwerk GmbH", verifiedDomains: [{ name: "testwerk.example" }] }]
    }]],
    [ROLE_DEFINITIONS, [{
      value: [{
        id: "d1000000-0000-4000-8000-00000000aa01",
        displayName: "Sicherheitsleser",
        description: null,
        isBuiltIn: false,
        rolePermissions: [{ allowedResourceActions: ["microsoft.xdr/configuration/security/read"] }]
      }]
    }]],
    [ROLE_ASSIGNMENTS, [{
      value: [{
        id: "a1000000-0000-4000-8000-00000000aa01",
        displayName: "SOC Leser",
        description: null,
        roleDefinitionId: "d1000000-0000-4000-8000-00000000aa01",
        principalIds: [USER_REFERENCED, GROUP_REFERENCED, SERVICE_PRINCIPAL],
        appScopeIds: ["/"]
      }]
    }]],
    [CUSTOM_APP_SCOPES, [{ value: [] }]],
    [groupMembersUrl(GROUP_REFERENCED), [{
      value: [{ "@odata.type": "#microsoft.graph.user", id: USER_MEMBER, displayName: "Max Mitglied", mail: "max@testwerk.example" }]
    }]]
  ]);
}

function graphDirectoryObjects() {
  return new Map([
    [USER_REFERENCED, {
      "@odata.type": "#microsoft.graph.user",
      id: USER_REFERENCED,
      displayName: "Ute Analyse",
      userPrincipalName: "ute@testwerk.example"
    }],
    [USER_UNREFERENCED, {
      "@odata.type": "#microsoft.graph.user",
      id: USER_UNREFERENCED,
      displayName: "Nie Referenziert",
      userPrincipalName: "nie@testwerk.example"
    }],
    [GROUP_REFERENCED, {
      "@odata.type": "#microsoft.graph.group",
      id: GROUP_REFERENCED,
      displayName: "SOC Team"
    }],
    [GROUP_SECOND, {
      "@odata.type": "#microsoft.graph.group",
      id: GROUP_SECOND,
      displayName: "Hidden group"
    }],
    [SERVICE_PRINCIPAL, {
      "@odata.type": "#microsoft.graph.servicePrincipal",
      id: SERVICE_PRINCIPAL,
      displayName: "Automatisierung",
      appId: "50000000-0000-4000-8000-00000000aa01"
    }]
  ]);
}

function transportFailure(failure) {
  const error = new Error("transport failure");
  error.code = failure.code ?? "http-error";
  for (const field of ["status", "retryAfterMs", "requestId", "serviceCode", "pagesRead", "retries", "upstream"]) {
    if (failure[field] !== undefined) error[field] = failure[field];
  }
  return error;
}

function fakeTransport(pagesByUrl, {
  failures = new Map(),
  directoryObjects = graphDirectoryObjects(),
  directoryResolver = null,
  capabilities,
  beforeGet = null,
  resultExtras = {}
} = {}) {
  const calls = [];
  const throwQueuedFailure = key => {
    const failureQueue = failures.get(key);
    if (!failureQueue?.length) return;
    throw transportFailure(failureQueue.shift());
  };
  return {
    calls,
    ...(capabilities ? { capabilities } : {}),
    getJsonPages: async ({ url, tenantId, deadlineAt }) => {
      assert.equal(tenantId, TENANT_ID, "the collector must forward the tenant context on every request");
      calls.push({ operation: "get", url, deadlineAt });
      await beforeGet?.(url);
      throwQueuedFailure(url);
      const pages = pagesByUrl.get(url);
      if (!pages) {
        const error = new Error("unexpected url");
        error.code = "target-not-allowed";
        throw error;
      }
      return { pages, pageCount: pages.length, responseBodyBytes: 0, tenantId, endpointId: url, ...(resultExtras[url] ?? {}) };
    },
    getDirectoryObjectsByIds: async ({ ids, types, tenantId }) => {
      assert.equal(tenantId, TENANT_ID, "the collector must bind every principal batch to the tenant");
      assert.ok(ids.length > 0 && ids.length <= 1000, "principal batches must contain at most 1000 ids");
      calls.push({ operation: "getByIds", ids: [...ids], ...(types ? { types: [...types] } : {}) });
      throwQueuedFailure(DIRECTORY_OBJECTS_BY_IDS);
      const items = directoryResolver
        ? await directoryResolver({ ids, types })
        : ids.flatMap(id => directoryObjects.has(id) ? [directoryObjects.get(id)] : []);
      return {
        items,
        itemCount: items.length,
        responseBodyBytes: 0,
        tenantId,
        endpointId: "graph-directory-objects-by-ids"
      };
    }
  };
}

function collectContext({ deadlineMs = 60_000 } = {}) {
  const collectedAt = new Date().toISOString();
  return {
    tenantId: TENANT_ID,
    collectedAt,
    deadlineAt: new Date(Date.now() + deadlineMs).toISOString()
  };
}

const collectorWith = (transport, options = {}) => createGraphTenantSnapshotCollector({
  transport,
  random: () => 0,
  sleep: async () => {},
  ...options
});

const assess = snapshot => assessImportDocument(snapshot, {
  externallyTrusted: true,
  allowDeletionAuthority: true,
  maxAgeMs: 24 * 60 * 60 * 1000
});

const source = (snapshot, id) => snapshot.sources.find(candidate => candidate.id === id);

// A clean run produces a complete, hash-valid, authoritative snapshot.
{
  const transport = fakeTransport(graphPages());
  const snapshot = await collectorWith(transport).collect(collectContext());

  assert.equal(snapshot.status, "complete", "all sources succeeded, so the snapshot must be complete");
  assert.equal(snapshot.tenant.displayName, "Testwerk GmbH");
  assert.deepEqual(snapshot.tenant.verifiedDomains, ["testwerk.example"]);
  assert.equal(verifyTenantSnapshotContentHash(snapshot).valid, true, "the declared content hash must match");

  const validation = validateTenantSnapshotDocument(snapshot);
  assert.equal(validation.valid, true, JSON.stringify(validation.diagnostics, null, 2));

  const assessment = await assess(snapshot);
  assert.equal(assessment.valid, true, "the trust pipeline must accept the collector snapshot");
  assert.equal(assessment.authoritative, true, "a complete first-party run must be deletion-authoritative");
  for (const collection of ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes", "principals"]) {
    assert.ok(
      assessment.authoritativeCollections.includes(collection),
      `authoritative collections must include ${collection}`
    );
  }

  const principalIds = snapshot.data.principals.map(entity => entity.sourceId);
  assert.ok(principalIds.includes(USER_REFERENCED), "referenced users are resolved");
  assert.ok(principalIds.includes(GROUP_REFERENCED), "referenced groups are resolved");
  assert.ok(principalIds.includes(SERVICE_PRINCIPAL), "referenced service principals are resolved");
  assert.ok(principalIds.includes(USER_MEMBER), "transitive members become principals");
  assert.ok(!principalIds.includes(USER_UNREFERENCED), "unreferenced directory entries stay out of the snapshot");
  assert.deepEqual(principalIds, [...principalIds].sort((left, right) => left.localeCompare(right, "en")), "entities are sorted by id");

  const userEntity = snapshot.data.principals.find(entity => entity.sourceId === USER_REFERENCED);
  assert.equal(userEntity.payload["@odata.type"], "#microsoft.graph.user", "getByIds preserves principal types");
  assert.equal(userEntity.sourceKind, "graph-entra");
  const memberEntity = snapshot.data.principals.find(entity => entity.sourceId === USER_MEMBER);
  assert.equal(memberEntity.payload.mail, "max@testwerk.example", "the principal keeps the full member payload");

  const membership = snapshot.data.groupMemberships.find(entity => entity.sourceId === GROUP_REFERENCED);
  assert.deepEqual(membership.payload.memberIds, [USER_MEMBER]);
  assert.deepEqual(
    membership.payload.members,
    [{ "@odata.type": "#microsoft.graph.user", id: USER_MEMBER }],
    "membership members carry only type and id; the payload lives once in principals"
  );
  assert.equal(membership.payload.relationship, "transitive");
  assert.equal(membership.sourceKind, "graph-groups");

  const sourceIds = snapshot.sources.map(entry => entry.id);
  assert.deepEqual(sourceIds, ["defender-rbac", "entra-directory", "entra-groups"]);
  assert.ok(snapshot.sources.every(entry => entry.readOnly === true));
  assert.ok(snapshot.sources.every(entry => entry.status === "complete"));
  assert.equal(source(snapshot, "entra-directory").pages, 2, "the /organization page is attributed to the directory source like in PowerShell");
  const directoryCalls = transport.calls.filter(call => call.operation === "getByIds");
  assert.equal(directoryCalls.length, 1, "all three referenced principals fit into one bounded batch");
  assert.deepEqual(directoryCalls[0].ids, [USER_REFERENCED, GROUP_REFERENCED, SERVICE_PRINCIPAL]);
  assert.ok(!directoryCalls[0].ids.includes(USER_UNREFERENCED), "unreferenced tenant users are never requested");
  assert.ok(
    transport.calls.some(call => call.url === groupMembersUrl(GROUP_REFERENCED)),
    "transitive members are requested with the documented maximum page size of 999"
  );
  assert.equal(
    transport.calls.some(call => call.url === "https://graph.microsoft.com/v1.0/users"
      || call.url === "https://graph.microsoft.com/v1.0/groups"
      || call.url === "https://graph.microsoft.com/v1.0/servicePrincipals"),
    false,
    "the collector must never enumerate full principal collections"
  );
  const deadlines = transport.calls.filter(call => call.operation === "get").map(call => call.deadlineAt);
  assert.ok(deadlines.every(value => Number.isFinite(value) && value < Date.parse(collectContext().deadlineAt)), "every call carries the reserved soft deadline");
}

// A tenant without any Defender assignment publishes a valid complete state:
// the /organization page proves the directory read (api-node-03).
{
  const pages = graphPages();
  pages.set(ROLE_ASSIGNMENTS, [{ value: [] }]);
  const transport = fakeTransport(pages);
  const snapshot = await collectorWith(transport).collect(collectContext());
  assert.equal(snapshot.status, "complete");
  assert.equal(transport.calls.some(call => call.operation === "getByIds"), false, "no empty principal request is sent");
  const directory = source(snapshot, "entra-directory");
  assert.equal(directory.status, "complete");
  assert.equal(directory.pages, 1);
  const assessment = await assess(snapshot);
  assert.equal(assessment.valid, true, JSON.stringify(assessment.diagnostics?.filter(item => item.severity === "error"), null, 2));
  assert.equal(assessment.authoritative, true);
}

// The same empty tenant without a readable /organization cannot prove the
// directory read: the source fails honestly and the snapshot stays valid.
{
  const pages = graphPages();
  pages.set(ROLE_ASSIGNMENTS, [{ value: [] }]);
  const failures = new Map([[ORGANIZATION, [{ status: 403, requestId: "a0000000-0000-4000-8000-00000000f403" }]]]);
  const snapshot = await collectorWith(fakeTransport(pages, { failures })).collect(collectContext());
  assert.equal(snapshot.status, "partial");
  const directory = source(snapshot, "entra-directory");
  assert.equal(directory.status, "failed");
  assert.equal(directory.errors[0].code, "graph.directory-read-unverified");
  assert.match(directory.errors[0].message, /Directory\.Read\.All/u);
  assert.equal(snapshot.tenant.displayName, TENANT_ID, "tenant metadata falls back to the id");
  assert.equal((await assess(snapshot)).valid, true, "an honest partial snapshot must stay publishable");
}

// A cosmetic /organization failure does not affect a tenant with references.
{
  const failures = new Map([[ORGANIZATION, [{ status: 403 }]]]);
  const snapshot = await collectorWith(fakeTransport(graphPages(), { failures })).collect(collectContext());
  assert.equal(snapshot.status, "complete");
  assert.equal(source(snapshot, "entra-directory").errors.length, 0);
}

// An /organization answer that does not name the tenant aborts fail-closed.
{
  const pages = graphPages();
  pages.set(ORGANIZATION, [{ value: [{ id: "99999999-0000-4000-8000-000000000099", displayName: "Fremd" }] }]);
  await assert.rejects(
    collectorWith(fakeTransport(pages)).collect(collectContext()),
    error => error.code === "graph.tenant-binding-failed" && error.message.includes(TENANT_ID)
  );
}

// Throttling honours Retry-After exactly and still yields a complete run.
{
  const failures = new Map([[ROLE_DEFINITIONS, [{ status: 429, retryAfterMs: 30_000 }, { status: 429 }]]]);
  const sleeps = [];
  const snapshot = await collectorWith(fakeTransport(graphPages(), { failures }), {
    sleep: async ms => { sleeps.push(ms); }
  }).collect(collectContext({ deadlineMs: 5 * 60_000 }));
  assert.equal(snapshot.status, "complete");
  assert.equal(source(snapshot, "defender-rbac").retries, 2);
  assert.deepEqual(sleeps, [30_000, 2_000], "Retry-After first, then the exponential backoff of the second attempt");
}

// 503, 504, network errors and timeouts are transient and retried as well.
{
  for (const failure of [{ status: 503 }, { status: 504 }, { code: "network-failed" }, { code: "request-timeout" }]) {
    const failures = new Map([[ROLE_ASSIGNMENTS, [failure]]]);
    const sleeps = [];
    const snapshot = await collectorWith(fakeTransport(graphPages(), { failures }), {
      sleep: async ms => { sleeps.push(ms); }
    }).collect(collectContext());
    assert.equal(snapshot.status, "complete", JSON.stringify(failure));
    assert.deepEqual(sleeps, [1_000], JSON.stringify(failure));
  }
}

// Jitter only shortens the backoff, never below half of it.
{
  const failures = new Map([[ROLE_DEFINITIONS, [{ status: 503 }]]]);
  const sleeps = [];
  await collectorWith(fakeTransport(graphPages(), { failures }), {
    random: () => 0.999,
    sleep: async ms => { sleeps.push(ms); }
  }).collect(collectContext());
  assert.ok(sleeps[0] >= 500 && sleeps[0] <= 1_000, String(sleeps[0]));
}

// A Retry-After that does not fit the remaining run budget is not awaited;
// the source becomes partial with an actionable, retryable error.
{
  const failures = new Map([[CUSTOM_APP_SCOPES, [{ status: 429, retryAfterMs: 120_000, requestId: "b0000000-0000-4000-8000-00000000f429" }]]]);
  const sleeps = [];
  const snapshot = await collectorWith(fakeTransport(graphPages(), { failures }), {
    sleep: async ms => { sleeps.push(ms); }
  }).collect(collectContext({ deadlineMs: 30_000 }));
  assert.deepEqual(sleeps, []);
  const defender = source(snapshot, "defender-rbac");
  assert.equal(defender.status, "partial");
  assert.equal(defender.errors[0].code, "graph.http-429");
  assert.equal(defender.errors[0].retryable, true);
  assert.match(defender.errors[0].message, /120 seconds/u);
  assert.ok(defender.requestIds.includes("b0000000-0000-4000-8000-00000000f429"), "request ids of failed calls are recorded");
  assert.equal(source(snapshot, "entra-directory").status, "complete", "an app-scope failure does not taint the principal references");
  assert.equal((await assess(snapshot)).valid, true);
}

// A failed assignment read makes the principal references incomplete, so the
// directory source cannot claim deletion authority either.
{
  const failures = new Map([[ROLE_ASSIGNMENTS, [{ status: 503 }]]]);
  const snapshot = await collectorWith(fakeTransport(graphPages(), { failures }), {
    retry: { maxAttempts: 1 }
  }).collect(collectContext());
  assert.equal(source(snapshot, "defender-rbac").status, "partial");
  const directory = source(snapshot, "entra-directory");
  assert.equal(directory.status, "partial", "principals derived from incomplete assignments are not complete either");
  assert.ok(directory.errors.some(entry => entry.code === "graph.principal-references-incomplete"));
  assert.equal((await assess(snapshot)).valid, true);
}

// A transport that retries per page itself is not retried a second time; its
// retry counters are carried into the source.
{
  const failures = new Map([[ROLE_ASSIGNMENTS, [{ status: 503, retries: 3 }]]]);
  const transport = fakeTransport(graphPages(), {
    failures,
    capabilities: { transientRetries: true },
    resultExtras: { [ROLE_DEFINITIONS]: { retries: 2, requestIds: ["c0000000-0000-4000-8000-000000000001"] } }
  });
  const sleeps = [];
  const snapshot = await collectorWith(transport, { sleep: async ms => { sleeps.push(ms); } }).collect(collectContext());
  assert.deepEqual(sleeps, [], "no second retry layer");
  const defender = source(snapshot, "defender-rbac");
  assert.equal(defender.retries, 5);
  assert.ok(defender.requestIds.includes("c0000000-0000-4000-8000-000000000001"));
  assert.equal(defender.errors[0].code, "graph.http-503");
  assert.match(defender.errors[0].message, /after 3 retries/u);
  assert.equal(transport.calls.filter(call => call.url === ROLE_ASSIGNMENTS).length, 1);
}

// The deadline reserve stops work between Defender collections: the skipped
// collections are named and the source cannot claim completeness (api-node-04).
{
  let now = Date.now();
  const pages = graphPages();
  const transport = fakeTransport(pages, {
    beforeGet: async url => {
      if (url === ROLE_DEFINITIONS) now += 55_000;
    }
  });
  const realNow = Date.now;
  Date.now = () => now;
  let snapshot;
  try {
    snapshot = await collectorWith(transport).collect({
      tenantId: TENANT_ID,
      collectedAt: new Date(now).toISOString(),
      deadlineAt: new Date(now + 60_000).toISOString()
    });
  } finally {
    Date.now = realNow;
  }
  const defender = source(snapshot, "defender-rbac");
  assert.equal(defender.status, "partial");
  assert.deepEqual(defender.errors.map(entry => entry.code), ["collection-deadline-exceeded", "collection-deadline-exceeded"]);
  assert.match(defender.errors[0].message, /roleAssignments/u);
  assert.match(defender.errors[1].message, /customAppScopes/u);
  assert.equal(transport.calls.some(call => call.url === ROLE_ASSIGNMENTS), false);
  assert.equal(snapshot.status, "partial");
  assert.equal((await assess(snapshot)).valid, true);
}

// Without any read page before the deadline the source is unavailable.
{
  const realNow = Date.now;
  const start = realNow();
  Date.now = () => start + 59_500;
  let snapshot;
  try {
    snapshot = await collectorWith(fakeTransport(graphPages())).collect({
      tenantId: TENANT_ID,
      collectedAt: new Date(start).toISOString(),
      deadlineAt: new Date(start + 60_000).toISOString()
    });
  } finally {
    Date.now = realNow;
  }
  assert.equal(source(snapshot, "defender-rbac").status, "unavailable");
}

// A rejected Graph token aborts with the sanitized Entra cause (api-node-07).
{
  const failures = new Map([[ORGANIZATION, [{
    code: "authorization-failed",
    upstream: {
      code: "token-request-rejected",
      status: 401,
      oauthError: "invalid_client",
      aadstsCode: "AADSTS7000215",
      correlationId: "d0000000-0000-4000-8000-000000000001"
    }
  }]]]);
  const transport = fakeTransport(graphPages(), { failures });
  await assert.rejects(
    collectorWith(transport).collect(collectContext()),
    error => {
      assert.equal(error.code, "graph.token-request-rejected");
      assert.match(error.message, /AADSTS7000215/u);
      assert.match(error.message, /client secret is invalid/u);
      assert.match(error.message, /d0000000-0000-4000-8000-000000000001/u);
      return true;
    }
  );
  assert.equal(transport.calls.length, 1, "no further source requests a new token after the rejection");
}

// HTTP 401 aborts the whole run: every later call would fail identically.
{
  const failures = new Map([[ROLE_DEFINITIONS, [{ status: 401 }]]]);
  await assert.rejects(
    collectorWith(fakeTransport(graphPages(), { failures })).collect(collectContext()),
    error => error.code === "graph.http-401"
  );
  const directoryFailures = new Map([[DIRECTORY_OBJECTS_BY_IDS, [{ status: 401 }]]]);
  await assert.rejects(
    collectorWith(fakeTransport(graphPages(), { failures: directoryFailures })).collect(collectContext()),
    error => error.code === "graph.http-401"
  );
}

// HTTP 403 on a mandatory source aborts with the missing permission named
// (PS-21: shared failure model with the PowerShell exporter). For Defender
// RBAC this holds only when every collection answers 403 (api-node-09).
{
  const failures = new Map([
    [ROLE_DEFINITIONS, [{ status: 403, serviceCode: "Authorization_RequestDenied" }]],
    [ROLE_ASSIGNMENTS, [{ status: 403 }]],
    [CUSTOM_APP_SCOPES, [{ status: 403 }]]
  ]);
  await assert.rejects(
    collectorWith(fakeTransport(graphPages(), { failures })).collect(collectContext()),
    error => error.code === "graph.http-403"
      && error.message.includes("RoleManagement.Read.Defender")
      && error.message.includes("Authorization_RequestDenied")
  );
  const directoryFailures = new Map([[DIRECTORY_OBJECTS_BY_IDS, [{ status: 403 }]]]);
  await assert.rejects(
    collectorWith(fakeTransport(graphPages(), { failures: directoryFailures })).collect(collectContext()),
    error => error.code === "graph.http-403" && error.message.includes("Directory.Read.All")
  );
}

// A 403 on a single Defender collection keeps the other two collections and
// makes the source partial instead of discarding the whole run.
{
  const failures = new Map([[CUSTOM_APP_SCOPES, [{ status: 403, serviceCode: "Authorization_RequestDenied" }]]]);
  const snapshot = await collectorWith(fakeTransport(graphPages(), { failures })).collect(collectContext());
  const defender = source(snapshot, "defender-rbac");
  assert.equal(defender.status, "partial");
  assert.equal(defender.errors.length, 1);
  assert.equal(defender.errors[0].code, "graph.http-403");
  assert.match(defender.errors[0].message, /RoleManagement\.Read\.Defender/u);
  assert.match(defender.errors[0].message, /Authorization_RequestDenied/u);
  assert.equal(snapshot.data.defenderRoleDefinitions.length, 1);
  assert.equal(snapshot.data.defenderRoleAssignments.length, 1);
  assert.equal(source(snapshot, "entra-directory").status, "complete");
  assert.equal(snapshot.status, "partial");
  assert.equal((await assess(snapshot)).valid, true);
}

// HTTP 403 on an optional source keeps the run partial instead of failing it.
{
  const failures = new Map([[
    "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$expand=roleDefinition",
    [{ status: 403 }]
  ]]);
  const pages = graphPages();
  pages.set("https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions", [{ value: [] }]);
  pages.set("https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?$expand=roleDefinition", [{ value: [] }]);
  const snapshot = await collectorWith(fakeTransport(pages, { failures }), { includePim: true }).collect(collectContext());
  assert.equal(snapshot.status, "partial", "a forbidden source must make the snapshot honestly partial");
  const pimSource = source(snapshot, "pim-active-instances");
  assert.equal(pimSource.status, "forbidden");
  assert.equal(pimSource.errors[0].code, "graph.http-403");
  assert.match(pimSource.errors[0].message, /RoleManagement\.Read\.Directory/u);
  assert.equal(source(snapshot, "defender-rbac").status, "complete", "the Defender evidence must survive a forbidden PIM source");
  assert.equal(source(snapshot, "entra-directory").status, "partial", "principals referenced by PIM may be missing");
}

// Entra assignments and PIM instances embed their role definition like the
// PowerShell exporter (PS-22); a service rejecting $expand is asked without.
{
  const pages = graphPages();
  const assignmentUrl = "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments";
  pages.set("https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions", [{ value: [] }]);
  pages.set(`${assignmentUrl}?$expand=roleDefinition`, [{
    value: [{
      id: "e1000000-0000-4000-8000-00000000aa01",
      principalId: USER_REFERENCED,
      roleDefinitionId: "62e90394-69f5-4237-9190-012177145e10",
      directoryScopeId: "/",
      roleDefinition: { id: "62e90394-69f5-4237-9190-012177145e10", displayName: "Global Administrator" }
    }]
  }]);
  const transport = fakeTransport(pages);
  const snapshot = await collectorWith(transport, { includeEntraRoles: true }).collect(collectContext());
  assert.equal(snapshot.status, "complete");
  assert.equal(snapshot.data.entraRoleAssignments[0].payload.roleDefinition.displayName, "Global Administrator");
  assert.ok(transport.calls.some(call => call.url === `${assignmentUrl}?$expand=roleDefinition`));

  const fallbackPages = graphPages();
  fallbackPages.set("https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions", [{ value: [] }]);
  fallbackPages.set(assignmentUrl, [{ value: [] }]);
  const failures = new Map([[`${assignmentUrl}?$expand=roleDefinition`, [{ status: 400, serviceCode: "Request_UnsupportedQuery" }]]]);
  const fallback = await collectorWith(fakeTransport(fallbackPages, { failures }), { includeEntraRoles: true }).collect(collectContext());
  assert.equal(source(fallback, "entra-role-assignments").status, "complete", "the plain collection is read after a rejected expansion");
}

// PIM without licence answers HTTP 400; the message points at the licence.
{
  const pages = graphPages();
  pages.set("https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions", [{ value: [] }]);
  const active = "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances";
  const eligible = "https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances";
  const licence = { status: 400, serviceCode: "AadPremiumLicenseRequired" };
  const failures = new Map([
    [`${active}?$expand=roleDefinition`, [licence]],
    [active, [licence]],
    [`${eligible}?$expand=roleDefinition`, [licence]],
    [eligible, [licence]]
  ]);
  const snapshot = await collectorWith(fakeTransport(pages, { failures }), { includePim: true }).collect(collectContext());
  const pimSource = source(snapshot, "pim-active-instances");
  assert.equal(pimSource.status, "failed");
  assert.equal(pimSource.errors.length, 1, "only the final attempt is reported");
  assert.match(pimSource.errors[0].message, /Entra ID P2/u);
  assert.match(pimSource.errors[0].message, /AadPremiumLicenseRequired/u);
}

// Principal resolution is bounded to the documented maximum of 1000 ids per
// request and never falls back to tenant-wide directory enumeration.
{
  const principalIds = Array.from(
    { length: 1001 },
    (_, index) => `50000000-0000-4000-8000-${index.toString(16).padStart(12, "0")}`
  );
  const pages = graphPages();
  pages.get(ROLE_ASSIGNMENTS)[0].value[0].principalIds = principalIds;
  const directoryObjects = new Map(principalIds.map(id => [id, {
    "@odata.type": "#microsoft.graph.user",
    id,
    displayName: `Principal ${id.slice(-4)}`
  }]));
  const transport = fakeTransport(pages, { directoryObjects });
  const snapshot = await collectorWith(transport).collect(collectContext());
  assert.equal(snapshot.status, "complete");
  assert.equal(snapshot.data.principals.length, 1001);
  const calls = transport.calls.filter(call => call.operation === "getByIds");
  assert.deepEqual(calls.map(call => call.ids.length), [1000, 1]);
  assert.ok(calls.every(call => !Object.hasOwn(call, "types")), "resolved ids need no fallback request");
}

// A typed fallback is scoped to unresolved ids and preserves a complete run.
{
  const directoryObjects = graphDirectoryObjects();
  const transport = fakeTransport(graphPages(), {
    directoryResolver: ({ ids, types }) => ids.flatMap(id => {
      if (id === SERVICE_PRINCIPAL && !types) return [];
      return directoryObjects.has(id) ? [directoryObjects.get(id)] : [];
    })
  });
  const snapshot = await collectorWith(transport).collect(collectContext());
  assert.equal(snapshot.status, "complete");
  const calls = transport.calls.filter(call => call.operation === "getByIds");
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[1].ids, [SERVICE_PRINCIPAL]);
  assert.deepEqual(calls[1].types, ["user", "group", "servicePrincipal"]);
}

// Principal throttling keeps the bounded retry behavior.
{
  const failures = new Map([[DIRECTORY_OBJECTS_BY_IDS, [{ status: 429 }]]]);
  const sleeps = [];
  const snapshot = await collectorWith(fakeTransport(graphPages(), { failures }), {
    sleep: async ms => { sleeps.push(ms); }
  }).collect(collectContext());
  assert.equal(snapshot.status, "complete");
  assert.deepEqual(sleeps, [1000]);
  assert.equal(source(snapshot, "entra-directory").retries, 1);
}

// Non-GUID assignment data is retained as an honest partial diagnostic and is
// never serialized into the Microsoft request body.
{
  const pages = graphPages();
  pages.get(ROLE_ASSIGNMENTS)[0].value[0].principalIds.push("not-a-guid");
  const transport = fakeTransport(pages);
  const snapshot = await collectorWith(transport).collect(collectContext());
  assert.equal(snapshot.status, "partial");
  assert.ok(source(snapshot, "entra-directory").errors.some(error => error.code === "graph.principal-id-invalid"));
  assert.ok(transport.calls
    .filter(call => call.operation === "getByIds")
    .every(call => !call.ids.includes("not-a-guid")));
}

// A 403 on one group (hidden membership) does not stop the other groups
// (api-node-09); the source is partial and names Member.Read.Hidden.
{
  const pages = graphPages();
  pages.get(ROLE_ASSIGNMENTS)[0].value[0].principalIds.push(GROUP_SECOND);
  pages.set(groupMembersUrl(GROUP_SECOND), [{ value: [] }]);
  const failures = new Map([[groupMembersUrl(GROUP_REFERENCED), [{ status: 403 }]]]);
  const transport = fakeTransport(pages, { failures });
  const snapshot = await collectorWith(transport).collect(collectContext());
  assert.equal(snapshot.status, "partial");
  const groups = source(snapshot, "entra-groups");
  assert.equal(groups.status, "partial");
  assert.equal(groups.errors.length, 1);
  assert.match(groups.errors[0].message, new RegExp(GROUP_REFERENCED, "u"));
  assert.match(groups.errors[0].message, /Member\.Read\.Hidden/u);
  assert.ok(transport.calls.some(call => call.url === groupMembersUrl(GROUP_SECOND)), "the second group is still read");
  assert.deepEqual(snapshot.data.groupMemberships.map(entity => entity.sourceId), [GROUP_SECOND]);
}

// Without Member.Read.Hidden, Graph can answer with an empty list instead of an
// error. An assigned or nested group with hidden membership is then unknown.
{
  const nestedId = "30000000-0000-4000-8000-00000000aa03";
  const hiddenGroup = (id, displayName) => ({ "@odata.type": "#microsoft.graph.group", id, displayName, visibility: "HiddenMembership" });
  const collectHidden = async ({ assignedMembers = [], nestedMembers = [], failures = new Map() } = {}) => {
    const pages = graphPages();
    pages.get(ROLE_ASSIGNMENTS)[0].value[0].principalIds.push(GROUP_SECOND);
    pages.set(groupMembersUrl(GROUP_SECOND), [{ value: assignedMembers }]);
    pages.get(groupMembersUrl(GROUP_REFERENCED))[0].value.push(hiddenGroup(nestedId, "Nested hidden"));
    pages.set(groupMembersUrl(nestedId), [{ value: nestedMembers }]);
    const directoryObjects = graphDirectoryObjects();
    directoryObjects.set(GROUP_SECOND, hiddenGroup(GROUP_SECOND, "M365 Hidden"));
    return collectorWith(fakeTransport(pages, { directoryObjects, failures })).collect(collectContext());
  };
  const denied = new Map([[groupMembersUrl(nestedId), [{ status: 403 }]]]);
  for (const snapshot of [await collectHidden(), await collectHidden({ failures: denied })]) {
    const groups = source(snapshot, "entra-groups");
    assert.equal(snapshot.status, "partial");
    assert.equal(groups.status, "partial");
    assert.deepEqual(groups.errors.map(error => error.code), ["graph.group-members-hidden", "graph.group-members-hidden"]);
    assert.match(groups.errors[0].message, new RegExp(`${GROUP_SECOND} "M365 Hidden".*Member\\.Read\\.Hidden`, "u"));
    assert.match(groups.errors[1].message, new RegExp(`${nestedId} "Nested hidden"`, "u"));
    assert.deepEqual(snapshot.data.groupMemberships.map(entity => entity.sourceId), [GROUP_REFERENCED]);
    assert.equal((await assess(snapshot)).valid, true);
  }
  const member = { "@odata.type": "#microsoft.graph.user", id: USER_MEMBER, displayName: "Max Mitglied" };
  const visible = await collectHidden({ assignedMembers: [member], nestedMembers: [member] });
  assert.equal(visible.status, "complete");
  assert.deepEqual(visible.data.groupMemberships.map(entity => entity.sourceId), [GROUP_REFERENCED, GROUP_SECOND, nestedId]);
}

// Only when every group answers 403 is the groups source forbidden, and a
// 403 can never be mistaken for an empty group.
{
  const failures = new Map([[groupMembersUrl(GROUP_REFERENCED), [{ status: 403 }]]]);
  const snapshot = await collectorWith(fakeTransport(graphPages(), { failures })).collect(collectContext());
  assert.equal(snapshot.status, "partial");
  assert.equal(source(snapshot, "entra-groups").status, "forbidden");
  assert.equal(snapshot.data.groupMemberships.length, 0);
}

// A service rejecting $top on transitiveMembers is asked without it once and
// the remaining groups follow the same shape.
{
  const pages = graphPages();
  pages.get(ROLE_ASSIGNMENTS)[0].value[0].principalIds.push(GROUP_SECOND);
  pages.set(groupMembersUrl(GROUP_REFERENCED, { top: false }), pages.get(groupMembersUrl(GROUP_REFERENCED)));
  pages.set(groupMembersUrl(GROUP_SECOND, { top: false }), [{ value: [] }]);
  const failures = new Map([[groupMembersUrl(GROUP_REFERENCED), [{ status: 400, serviceCode: "Request_UnsupportedQuery" }]]]);
  const transport = fakeTransport(pages, { failures });
  const snapshot = await collectorWith(transport).collect(collectContext());
  assert.equal(source(snapshot, "entra-groups").status, "complete");
  assert.ok(transport.calls.some(call => call.url === groupMembersUrl(GROUP_SECOND, { top: false })));
  assert.equal(transport.calls.some(call => call.url === groupMembersUrl(GROUP_SECOND)), false);
}

// An unresolvable referenced principal is recorded and blocks completeness.
{
  const directoryObjects = graphDirectoryObjects();
  directoryObjects.delete(USER_REFERENCED);
  const snapshot = await collectorWith(fakeTransport(graphPages(), { directoryObjects })).collect(collectContext());
  assert.equal(snapshot.status, "partial");
  assert.ok(
    source(snapshot, "entra-directory").errors.some(error => error.code === "graph.principal-not-found"),
    "unresolved principals must be booked as source errors"
  );
}

// Graph returns partner-organization references (CSP, GDAP) only when their
// type is named. One extra request asks for the ids that are still missing.
{
  const partner = {
    "@odata.type": "#microsoft.graph.directoryObjectPartnerReference",
    id: USER_REFERENCED,
    displayName: "Contoso Partner SOC",
    objectType: "Group",
    externalPartnerTenantId: "12121212-1212-4212-8212-121212121212"
  };
  const directoryObjects = graphDirectoryObjects();
  directoryObjects.delete(USER_REFERENCED);
  const directoryResolver = ({ ids, types }) => types?.includes("directoryObjectPartnerReference")
    ? ids.filter(id => id === partner.id).map(() => partner)
    : ids.flatMap(id => directoryObjects.has(id) ? [directoryObjects.get(id)] : []);
  const transport = fakeTransport(graphPages(), { directoryResolver });
  const snapshot = await collectorWith(transport).collect(collectContext());
  assert.equal(snapshot.status, "complete");
  assert.deepEqual(snapshot.data.principals.find(entity => entity.sourceId === USER_REFERENCED).payload, partner);
  const calls = transport.calls.filter(call => call.operation === "getByIds");
  assert.deepEqual(calls.map(call => call.types ?? null), [null, ["user", "group", "servicePrincipal"], ["directoryObjectPartnerReference"]]);
  assert.deepEqual(calls[2].ids, [USER_REFERENCED]);
  assert.equal((await assess(snapshot)).valid, true);
}

// A rejected partner check leaves the not-found finding as it is, says so and
// is not repeated for further batches; only a rejected token stops the run.
{
  const missing = Array.from({ length: 1001 }, (_, index) => `60000000-0000-4000-8000-${index.toString(16).padStart(12, "0")}`);
  const run = status => {
    const pages = graphPages();
    pages.get(ROLE_ASSIGNMENTS)[0].value[0].principalIds = [USER_REFERENCED, ...missing];
    const transport = fakeTransport(pages, {
      directoryResolver: ({ ids, types }) => {
        if (types?.includes("directoryObjectPartnerReference")) throw transportFailure({ status });
        const directoryObjects = graphDirectoryObjects();
        return ids.flatMap(id => directoryObjects.has(id) ? [directoryObjects.get(id)] : []);
      }
    });
    return { transport, collected: collectorWith(transport).collect(collectContext()) };
  };
  for (const status of [400, 403]) {
    const { transport, collected } = run(status);
    const snapshot = await collected;
    const directory = source(snapshot, "entra-directory");
    assert.equal(snapshot.status, "partial");
    assert.equal(directory.status, "partial");
    assert.deepEqual([...new Set(directory.errors.map(error => error.code))], ["graph.principal-not-found"]);
    assert.equal(directory.errors.length, missing.length);
    assert.ok(directory.errors.every(error => error.message.includes(`check for partner-organization objects was not possible (graph.http-${status})`)));
    assert.equal(transport.calls.filter(call => call.types?.includes("directoryObjectPartnerReference")).length, 1);
    assert.equal((await assess(snapshot)).valid, true);
  }
  await assert.rejects(run(401).collected, error => error.code === "graph.http-401");
}

// Ids that no call could check are not asked for again as partner references.
{
  const transport = fakeTransport(graphPages(), {
    directoryResolver: () => { throw transportFailure({ status: 400 }); }
  });
  const snapshot = await collectorWith(transport).collect(collectContext());
  assert.ok(source(snapshot, "entra-directory").errors.some(error => error.code === "graph.principal-unchecked"));
  assert.equal(transport.calls.filter(call => call.operation === "getByIds").length, 2);
}

function mdePages(count) {
  return Array.from({ length: count }, (_, index) => ({
    id: `machine-${String(index).padStart(6, "0")}`,
    computerDnsName: `host${index}.testwerk.example`,
    osPlatform: "Windows11",
    healthStatus: "Active",
    rbacGroupId: index % 2 ? 140 : 0,
    rbacGroupName: index % 2 ? "SOC devices" : null
  }));
}

// MDE machines are read with their own audience and form device groups.
{
  const pages = graphPages();
  pages.set(MDE_MACHINES, [{ value: mdePages(4) }]);
  const snapshot = await collectorWith(fakeTransport(pages), { includeMdeMachines: true }).collect(collectContext());
  assert.equal(snapshot.status, "complete");
  assert.equal(snapshot.data.devices.length, 4);
  assert.deepEqual(snapshot.data.deviceGroupObservations.map(entity => entity.payload.deviceCount), [2]);
}

// Machine payloads keep only the RBAC-relevant fields; network addresses and
// VM metadata never enter the snapshot (size budget of large tenants).
{
  const pages = graphPages();
  pages.set(MDE_MACHINES, [{
    value: [{
      ...mdePages(1)[0],
      lastIpAddress: "10.0.0.4",
      lastExternalIpAddress: "203.0.113.7",
      ipAddresses: [{ ipAddress: "10.0.0.4", macAddress: "001122334455", type: "Ethernet", operationalStatus: "Up" }],
      vmMetadata: { vmId: "vm-1", cloudProvider: "Azure", resourceId: "/subscriptions/x", subscriptionId: "y" },
      machineTags: ["soc"],
      riskScore: "Low"
    }]
  }]);
  const snapshot = await collectorWith(fakeTransport(pages), { includeMdeMachines: true }).collect(collectContext());
  const [device] = snapshot.data.devices;
  assert.deepEqual(Object.keys(device.payload).sort(), [
    "computerDnsName", "healthStatus", "id", "machineTags", "osPlatform", "rbacGroupId", "rbacGroupName", "riskScore"
  ]);
  assert.equal(JSON.stringify(snapshot).includes("203.0.113.7"), false);
  assert.equal((await assess(snapshot)).valid, true);
}

// The documented MDE 404 "no recent machines" is an empty, authoritative
// inventory on the first page (parity with PowerShell, PS-23/api-node-10);
// a 404 after a page was read remains an error.
{
  const failures = new Map([[MDE_MACHINES, [{ status: 404, pagesRead: 0 }]]]);
  const snapshot = await collectorWith(fakeTransport(graphPages(), { failures }), { includeMdeMachines: true }).collect(collectContext());
  const mde = source(snapshot, "mde-machines");
  assert.equal(mde.status, "complete");
  assert.equal(mde.pages, 1);
  assert.equal(snapshot.data.devices.length, 0);
  assert.equal(snapshot.status, "complete");

  const laterFailures = new Map([[MDE_MACHINES, [{ status: 404, pagesRead: 1 }]]]);
  const later = await collectorWith(fakeTransport(graphPages(), { failures: laterFailures }), { includeMdeMachines: true }).collect(collectContext());
  assert.equal(source(later, "mde-machines").status, "failed");
  assert.equal(source(later, "mde-machines").errors[0].code, "mde.http-404");
}

// MDE authorization failures never abort the Graph part.
{
  for (const [failure, expectedStatus, expectedCode] of [
    [{ status: 403 }, "forbidden", "mde.http-403"],
    [{ status: 401 }, "forbidden", "mde.http-401"],
    [{
      code: "authorization-failed",
      upstream: { code: "token-request-rejected", status: 400, oauthError: "invalid_resource", aadstsCode: "AADSTS500011" }
    }, "failed", "mde.token-request-rejected"]
  ]) {
    const failures = new Map([[MDE_MACHINES, [failure]]]);
    const snapshot = await collectorWith(fakeTransport(graphPages(), { failures }), { includeMdeMachines: true }).collect(collectContext());
    const mde = source(snapshot, "mde-machines");
    assert.equal(mde.status, expectedStatus, JSON.stringify(failure));
    assert.equal(mde.errors[0].code, expectedCode);
    assert.equal(source(snapshot, "defender-rbac").status, "complete");
    assert.equal(snapshot.status, "partial");
    if (expectedStatus === "forbidden" && failure.status === 403) {
      assert.match(mde.errors[0].message, /Machine\.Read\.All/u);
      assert.match(mde.errors[0].message, /api\.securitycenter\.microsoft\.com/u);
    }
    if (expectedCode === "mde.token-request-rejected") assert.match(mde.errors[0].message, /WindowsDefenderATP/u);
  }
}

// Size budget: optional detail is shed in a fixed order with an honest error
// entry per shed source; mandatory data alone must fit (api-node-06).
{
  const pages = graphPages();
  pages.set(MDE_MACHINES, [{ value: mdePages(400) }]);
  const baseline = await collectorWith(fakeTransport(pages), { includeMdeMachines: true }).collect(collectContext());
  const baselineBytes = Buffer.byteLength(JSON.stringify(baseline));
  const devicesBytes = Buffer.byteLength(JSON.stringify(baseline.data.devices));
  const budget = baselineBytes - Math.floor(devicesBytes / 2);
  const shed = await collectorWith(fakeTransport(pages), {
    includeMdeMachines: true,
    maxSnapshotBytes: budget
  }).collect(collectContext());
  assert.equal(shed.data.devices.length, 0);
  assert.equal(shed.data.deviceGroupObservations.length, 0);
  const mde = source(shed, "mde-machines");
  assert.equal(mde.status, "partial");
  assert.equal(mde.errors[0].code, "mde.snapshot-size-limit");
  assert.match(mde.errors[0].message, /400 devices/u);
  assert.equal(shed.data.groupMemberships.length, 1, "memberships are kept while the budget allows");
  assert.equal(verifyTenantSnapshotContentHash(shed).valid, true, "the hash is recomputed after shedding");
  assert.ok(Buffer.byteLength(JSON.stringify(shed)) <= budget);
  assert.equal((await assess(shed)).valid, true);

  await assert.rejects(
    collectorWith(fakeTransport(pages), { includeMdeMachines: true, maxSnapshotBytes: 2048 }).collect(collectContext()),
    error => error.code === "snapshot-too-large"
  );
}

// The canonical-JSON node limit sheds MDE devices instead of aborting the
// Graph evidence (previously canonical.node-limit threw from collect()).
{
  const pages = graphPages();
  pages.set(MDE_MACHINES, [{ value: mdePages(95_000) }]);
  const snapshot = await collectorWith(fakeTransport(pages), {
    includeMdeMachines: true,
    maxSnapshotBytes: 512 * 1024 * 1024
  }).collect(collectContext());
  assert.equal(snapshot.data.devices.length, 0);
  assert.equal(source(snapshot, "mde-machines").errors[0].code, "mde.snapshot-size-limit");
  assert.match(source(snapshot, "mde-machines").errors[0].message, /JSON nodes/u);
  assert.equal(source(snapshot, "defender-rbac").status, "complete");
  assert.equal(verifyTenantSnapshotContentHash(snapshot).valid, true);
}

// Review: verified domains are deduplicated case-insensitively and trimmed,
// and a blank display name falls back to the tenant id; otherwise the
// snapshot validator rejects the run (duplicate-set-value / pattern \S).
{
  const pages = graphPages();
  pages.set(ORGANIZATION, [{
    value: [{
      id: TENANT_ID,
      displayName: "   ",
      verifiedDomains: [{ name: "Testwerk.example" }, { name: "testwerk.example " }, { name: " " }, { name: "b.example" }]
    }]
  }]);
  const snapshot = await collectorWith(fakeTransport(pages)).collect(collectContext());
  assert.deepEqual(snapshot.tenant.verifiedDomains, ["b.example", "Testwerk.example"]);
  assert.equal(snapshot.tenant.displayName, TENANT_ID);
  const assessment = await assess(snapshot);
  assert.equal(assessment.valid, true, JSON.stringify(assessment.diagnostics?.filter(item => item.severity === "error"), null, 2));
  assert.equal(snapshot.status, "complete");
}

// A service principal is stored with a fixed field list, no matter whether it is
// an assignment target or a group member. Graph returns credential metadata,
// notes and addresses with it that no analysis needs.
{
  const [servicePrincipal] = JSON.parse(readFileSync(new URL("../fixtures/graph/directory-principals.json", import.meta.url), "utf8")).value
    .filter(item => item["@odata.type"] === "#microsoft.graph.servicePrincipal");
  assert.ok(Object.hasOwn(servicePrincipal, "passwordCredentials"), "the fixture has the complete Graph shape");
  const expected = Object.fromEntries(["@odata.type", "id", "appId", "displayName", "servicePrincipalType", "accountEnabled", "appOwnerOrganizationId", "tags"]
    .map(field => [field, servicePrincipal[field]]));
  const member = { ...servicePrincipal, id: "40000000-0000-4000-8000-00000000aa02" };
  const agent = { "@odata.type": "#microsoft.graph.agentIdentity", id: "40000000-0000-4000-8000-00000000aa03", displayName: "Agent", servicePrincipalType: "ServiceIdentity", keyCredentials: [] };
  const untyped = { id: "40000000-0000-4000-8000-00000000aa04", displayName: "Without type", servicePrincipalType: "Application", passwordCredentials: [] };
  const pages = graphPages();
  pages.set(groupMembersUrl(GROUP_REFERENCED), [{ value: [member, agent, untyped] }]);
  const directoryObjects = graphDirectoryObjects();
  directoryObjects.set(SERVICE_PRINCIPAL, { ...servicePrincipal, id: SERVICE_PRINCIPAL });
  const snapshot = await collectorWith(fakeTransport(pages, { directoryObjects })).collect(collectContext());
  const payloadOf = id => snapshot.data.principals.find(entity => entity.sourceId === id).payload;
  assert.deepEqual(payloadOf(SERVICE_PRINCIPAL), { ...expected, id: SERVICE_PRINCIPAL });
  assert.deepEqual(payloadOf(member.id), { ...expected, id: member.id });
  assert.deepEqual(payloadOf(agent.id), { "@odata.type": agent["@odata.type"], id: agent.id, displayName: "Agent", servicePrincipalType: "ServiceIdentity" });
  assert.deepEqual(payloadOf(untyped.id), { "@odata.type": "#microsoft.graph.directoryObject", id: untyped.id, displayName: "Without type", servicePrincipalType: "Application" });
  assert.doesNotMatch(JSON.stringify(snapshot), /Credentials|alternativeNames/u);
  assert.equal(containsSensitiveMaterial(snapshot), false);
  // Users and groups keep every field of the source.
  assert.equal(payloadOf(USER_REFERENCED).userPrincipalName, "ute@testwerk.example");
}

// Review: a failed /organization read with referenced principals still yields
// tenant.verifiedDomains (PS-26 e) and does not stack two parentheses in
// operator messages.
{
  const failures = new Map([[ORGANIZATION, [{ status: 403, serviceCode: "Authorization_RequestDenied" }]]]);
  const snapshot = await collectorWith(fakeTransport(graphPages(), { failures })).collect(collectContext());
  assert.deepEqual(snapshot.tenant.verifiedDomains, []);
  assert.equal(snapshot.tenant.displayName, TENANT_ID);
  assert.equal((await assess(snapshot)).valid, true);

  const groupFailures = new Map([[groupMembersUrl(GROUP_REFERENCED), [{ status: 404, serviceCode: "Request_ResourceNotFound", requestId: "c0000000-0000-4000-8000-0000000000f1" }]]]);
  const failed = await collectorWith(fakeTransport(graphPages(), { failures: groupFailures })).collect(collectContext());
  const message = source(failed, "entra-groups").errors[0].message;
  assert.match(message, /\(HTTP 404, error code Request_ResourceNotFound, request-id c0000000-0000-4000-8000-0000000000f1\)/u);
  assert.doesNotMatch(message, /\)\s*\(/u, "status and diagnostics share one parenthesis");
}

// Review (PS-26 b): repeated or empty Defender resource actions are repaired
// like ConvertTo-NormalizedDefenderRoleDefinition in PowerShell (same codes,
// paths and evidence field) instead of failing the whole snapshot with
// duplicate-set-value; the Graph payload itself is not mutated.
{
  const pages = graphPages();
  const rawDefinition = {
    id: "d1000000-0000-4000-8000-00000000aa01",
    displayName: "Sicherheitsleser",
    futureProviderField: "retained",
    rolePermissions: [{
      allowedResourceActions: ["microsoft.xdr/configuration/security/read", "MICROSOFT.XDR/CONFIGURATION/SECURITY/READ", "  "],
      excludedResourceActions: ["microsoft.xdr/excluded", "microsoft.xdr/excluded"],
      futurePermissionField: "retained"
    }]
  };
  pages.set(ROLE_DEFINITIONS, [{ value: [rawDefinition] }]);
  const snapshot = await collectorWith(fakeTransport(pages)).collect(collectContext());
  const payload = snapshot.data.defenderRoleDefinitions[0].payload;
  assert.deepEqual(payload.rolePermissions[0].allowedResourceActions, ["microsoft.xdr/configuration/security/read"]);
  assert.deepEqual(payload.rolePermissions[0].excludedResourceActions, ["microsoft.xdr/excluded"]);
  assert.equal(payload.futureProviderField, "retained");
  assert.equal(payload.rolePermissions[0].futurePermissionField, "retained");
  assert.deepEqual(payload._defenderRbacCollector, {
    normalizationVersion: "1.0.0",
    repairs: [
      { code: "duplicate-set-value-removed", path: "/rolePermissions/0/allowedResourceActions/1", value: "MICROSOFT.XDR/CONFIGURATION/SECURITY/READ" },
      { code: "empty-set-value-removed", path: "/rolePermissions/0/allowedResourceActions/2", value: "  " },
      { code: "duplicate-set-value-removed", path: "/rolePermissions/0/excludedResourceActions/1", value: "microsoft.xdr/excluded" }
    ]
  });
  assert.equal(rawDefinition.rolePermissions[0].allowedResourceActions.length, 3, "the Graph payload stays untouched");
  assert.equal(rawDefinition._defenderRbacCollector, undefined);
  assert.equal(snapshot.status, "complete");
  const assessment = await assess(snapshot);
  assert.equal(assessment.valid, true, JSON.stringify(assessment.diagnostics?.filter(item => item.severity === "error"), null, 2));
  assert.equal(assessment.authoritative, true);
}

// An aborted run stops immediately.
{
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    collectorWith(fakeTransport(graphPages())).collect({ ...collectContext(), signal: controller.signal }),
    error => error.code === "collection-aborted"
  );
}

console.log("graph tenant snapshot collector tests ok");

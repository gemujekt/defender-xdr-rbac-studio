import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { findAccessHolders } from "../src/domain/access-holders.mjs";
import { APP_SCOPE_DATA_SOURCES, createAppScopeResolver, mapAssignmentAppScopes, parseAppScope } from "../src/domain/app-scope.mjs";
import { exploreEffectiveAccess } from "../src/domain/effective-access-explorer.mjs";
import { objectIdKey } from "../src/domain/object-id.mjs";
import { mapSnapshotDeviceGroups } from "../src/domain/tenant-snapshot-project-mapping.mjs";
import { validateTenantSnapshotSemantics } from "../src/domain/tenant-snapshot-semantics.mjs";

const GUID = "7ABCDEF0-1234-4ABC-8DEF-0123456789AB";
const DEVICE_SPELLINGS = [
  "/DeviceGroup/10",
  "/DeviceGroups/10",
  "/devicegroup/10",
  "/DEVICEGROUPS/10",
  "/MicrosoftDefenderForEndpoint/DeviceGroup/10",
  "/MicrosoftDefenderForEndpoint/DeviceGroups/10",
  "/microsoftdefenderforendpoint/devicegroups/10",
  "/Mde/DeviceGroup/10",
  "/Mde/DeviceGroups/10",
  " /DeviceGroup/10 "
];

// 1. Object IDs are compared without case and braces; other IDs stay as they are.
assert.equal(objectIdKey(GUID), GUID.toLowerCase());
assert.equal(objectIdKey(`{${GUID}}`), GUID.toLowerCase());
assert.equal(objectIdKey(` ${GUID.toLowerCase()} `), GUID.toLowerCase());
assert.equal(objectIdKey("00000003-0000-0000-C000-000000000000"), "00000003-0000-0000-c000-000000000000", "Microsoft also uses object IDs without an RFC 4122 variant");
assert.equal(objectIdKey("Role-A"), "Role-A");
assert.equal(objectIdKey("{Role-A}"), "{Role-A}");
assert.equal(objectIdKey(7), "7");
assert.equal(objectIdKey(null), "");
assert.equal(objectIdKey({ id: 1 }), "");

// 2. Every known spelling of a device scope names the same scope.
for (const spelling of DEVICE_SPELLINGS) {
  const scope = parseAppScope(spelling);
  assert.deepEqual([scope.kind, scope.id, scope.dataSources, scope.key], ["device", "10", ["endpoint", "vulnerability"], "/devicegroup/10"], spelling);
  assert.equal(scope.raw, spelling, "the raw value stays as delivered");
}
assert.equal(parseAppScope(`/DeviceGroups/{${GUID}}`).key, parseAppScope(`/Mde/DeviceGroup/${GUID.toLowerCase()}`).key);
assert.deepEqual(["/UserGroupId/00123", "/UserGroupIds/00123"].map(value => parseAppScope(value).key), ["/usergroupid/00123", "/usergroupid/00123"]);
for (const [value, kind, dataSources] of [
  ["/", "all", []],
  ["Mde", "workload", ["endpoint", "vulnerability"]],
  ["mde", "workload", ["endpoint", "vulnerability"]],
  ["SecureScoreExternal", "workload", ["exposure"]],
  ["/UserGroupIds/1", "identity", ["identity"]],
  ["/AdDomain/corp.example", "identity", ["identity"]],
  ["/Domain/corp.example", "identity", ["identity"]],
  ["/OrganizationalUnit/OU=EU,DC=corp", "identity", ["identity"]],
  ["/CloudSet/123", "cloud", ["cloud"]],
  ["/DataCollection/1", "sentinel", ["sentinel"]],
  ["/Workspace/1", "sentinel", ["sentinel"]],
  ["/SentinelWorkspace/1", "sentinel", ["sentinel"]]
]) {
  const scope = parseAppScope(value);
  assert.deepEqual([scope.kind, scope.dataSources], [kind, dataSources], value);
}
assert.notEqual(parseAppScope("/AdDomain/a").key, parseAppScope("/Domain/a").key, "different scope types never become the same scope");

// 3. Unknown forms stay unknown. No data source is guessed.
for (const value of ["/DeviceCollection/10", "/Mdi/DeviceGroup/10", "/DeviceGroup/", "/DeviceGroup", "DeviceGroup/10", "10", "/Mde", "Mdx", "", null, undefined, { id: "/DeviceGroup/10" }]) {
  const scope = parseAppScope(value);
  assert.deepEqual([scope.kind, scope.id, scope.dataSources], ["unknown", null, []], String(value));
}

// 4. Definitions: type and ID as in the Graph documentation, or the full path as ID.
{
  const documented = { id: "10", type: "DeviceGroups", displayName: "Tier 0 systems" };
  const path = { id: "/DeviceGroup/10", type: "DeviceGroup", displayName: "Tier 0 systems" };
  const longPath = { id: "/MicrosoftDefenderForEndpoint/DeviceGroups/10", displayName: "Tier 0 systems" };
  const field = { id: "x", appScopeId: "/DeviceGroups/10", displayName: "Tier 0 systems" };
  const legacyType = { id: "10", scopeType: "/DeviceGroup", displayName: "Tier 0 systems" };
  for (const definition of [documented, path, longPath, field, legacyType]) {
    const resolve = createAppScopeResolver([definition]);
    for (const spelling of DEVICE_SPELLINGS) {
      const scope = resolve(spelling);
      assert.equal(scope.definition, definition, `${spelling} ${JSON.stringify(definition)}`);
      assert.equal(scope.kind, "device");
    }
    assert.equal(resolve("/DeviceGroup/11").definition, null);
    assert.equal(resolve("/UserGroupId/10").definition, null, "the same ID of another type is another scope");
  }
  // An assignment may name only the ID. The kind then comes from the definition.
  const bare = createAppScopeResolver([documented])("10");
  assert.deepEqual([bare.definition, bare.kind, bare.id, bare.key], [documented, "device", "10", "/devicegroup/10"]);
  // Two definitions with this ID leave open which one is meant.
  const ambiguous = createAppScopeResolver([documented, { id: "10", type: "UserGroupIds", displayName: "corp" }])("10");
  assert.deepEqual([ambiguous.definition, ambiguous.kind, ambiguous.dataSources], [null, "unknown", []]);
  // A type that the application does not know is found, but not interpreted.
  const future = { id: "9", type: "FutureScopes", displayName: "Future" };
  const unknown = createAppScopeResolver([future])("/FutureScopes/9");
  assert.deepEqual([unknown.definition, unknown.kind, unknown.dataSources], [future, "unknown", []]);
  assert.equal(createAppScopeResolver([future])("/FutureScope/9").definition, null);
}

// 5. What an import stores for one assignment.
{
  const definitions = [{ id: "10", type: "DeviceGroups", displayName: "Tier 0 systems" }, { id: "00123", type: "UserGroupIds", description: "corp.example" }];
  const all = ["endpoint", "vulnerability", "office", "identity"];
  const mapped = mapAssignmentAppScopes(["Mdi", "/DeviceGroups/10", "/UserGroupId/00123", "/Unknown/1"], definitions, all);
  assert.deepEqual(mapped.dataSources, ["identity", "endpoint", "vulnerability"]);
  assert.deepEqual(mapped.scopeRefs, [
    { id: "Mdi", kind: "workload", label: "Mdi", raw: null, resolved: true },
    { id: "/DeviceGroups/10", kind: "device", label: "Tier 0 systems", raw: definitions[0], resolved: true },
    { id: "/UserGroupId/00123", kind: "identity", label: "corp.example", raw: definitions[1], resolved: true },
    { id: "/Unknown/1", kind: "workload", label: "/Unknown/1", raw: null, resolved: false }
  ], "the scope ID stays as delivered and an unknown scope stays visible as unresolved");
  // A name alone does not say which data an unknown scope type covers.
  assert.deepEqual(mapAssignmentAppScopes(["/FutureScopes/9"], [{ id: "9", type: "FutureScopes", displayName: "Future" }], all), {
    dataSources: [],
    scopeRefs: [{ id: "/FutureScopes/9", kind: "workload", label: "Future", raw: { id: "9", type: "FutureScopes", displayName: "Future" }, resolved: false }]
  });
  assert.deepEqual(mapAssignmentAppScopes(["/"], [], all).dataSources, all);
  assert.deepEqual(mapAssignmentAppScopes([], [], all), { dataSources: [], scopeRefs: [] });
}

// 6. The acceptance criterion: check, import and both directions of the access
// question give the same answer for every spelling and every definition form.
{
  const at = "2026-12-28T10:00:00.000Z";
  const ids = { role: "20000000-0000-4000-8000-000000000001", assignment: "30000000-0000-4000-8000-000000000001", user: "50000000-0000-4000-8000-000000000001" };
  const wrap = (sourceKind, payload) => ({ sourceId: payload.id, sourceKind, capturedAt: at, rawRef: null, payload });
  const source = (id, kind, endpoint, apiVersion, collections) => ({ id, kind, collections, apiVersion, endpoint, readOnly: true, status: "complete", startedAt: at, completedAt: at, pages: 1, retries: 0, requestIds: [], errors: [] });
  const snapshotWith = (appScopeId, definition) => ({
    kind: "defender-rbac-tenant-snapshot", schemaVersion: "1.0.0", snapshotId: "90000000-0000-4000-8000-000000000001", capturedAt: at, publishedAt: at, status: "complete",
    contentHash: `sha256:${"0".repeat(64)}`, producer: { name: "test", release: "1", normalizerVersion: "defender-beta@1" },
    tenant: { id: "10000000-0000-4000-8000-000000000001", displayName: "Tenant", verifiedDomains: [] },
    requiredCollections: ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes", "principals"],
    sources: [
      source("defender-rbac", "graph-defender", "/roleManagement/defender", "beta", ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes"]),
      source("entra-directory", "graph-entra", "/directoryObjects/getByIds", "v1.0", ["principals"]),
      source("mde-machines", "mde-machines", "/api/machines", "v1", ["devices", "deviceGroupObservations"])
    ],
    data: {
      defenderRoleDefinitions: [wrap("graph-defender", { id: ids.role, displayName: "Responder", rolePermissions: [{ allowedResourceActions: ["microsoft.xdr/secops/securitydata/response/manage"] }] })],
      defenderRoleAssignments: [wrap("graph-defender", { id: ids.assignment, displayName: "Tier 0 response", roleDefinitionId: ids.role, principalIds: [ids.user], appScopeIds: [appScopeId.trim()] })],
      defenderCustomAppScopes: [wrap("graph-defender", definition)],
      entraRoleDefinitions: [], entraRoleAssignments: [], pimActiveInstances: [], pimEligibleInstances: [], groupMemberships: [], devices: [],
      principals: [wrap("graph-entra", { id: ids.user, "@odata.type": "#microsoft.graph.user", displayName: "Mara", userPrincipalName: "mara@example.invalid" })],
      deviceGroupObservations: [wrap("mde-machines", { id: "10", rbacGroupId: 10, rbacGroupName: "Tier 0 systems", deviceIds: [] }), wrap("mde-machines", { id: "11", rbacGroupId: 11, rbacGroupName: "Lab", deviceIds: [] })]
    }
  });
  const answersOf = (appScopeId, definition) => {
    const snapshot = snapshotWith(appScopeId, definition), semantics = validateTenantSnapshotSemantics(snapshot);
    const payload = snapshot.data.defenderRoleAssignments[0].payload;
    const { dataSources, scopeRefs } = mapAssignmentAppScopes(payload.appScopeIds, [definition], ["endpoint"]);
    const deviceScopeRefs = scopeRefs.filter(scope => scope.kind === "device");
    const project = {
      schemaVersion: "1.1.0", meta: { mode: "snapshot-readonly" }, workloads: { endpoint: { active: true, status: "active" }, vulnerability: { active: true, status: "active" } },
      sync: { mode: "file", status: "complete", sourceName: "Snapshot", lastUpdatedAt: at, trust: { schema: { status: "pass" }, semantics: { status: "pass" }, completeness: { status: "pass" } } },
      principals: [{ id: ids.user, type: "user", displayName: "Mara" }],
      roles: [{ id: ids.role, source: "unified", kind: "graph-beta", name: "Responder", permissions: { "sec.response": "manage" }, unknownResourceActions: [],
        assignments: [{ id: ids.assignment, name: "Tier 0 response", principalIds: [ids.user], dataSources, deviceScopes: deviceScopeRefs.map(scope => scope.label), deviceScopeRefs, scopeRefs, rawAppScopeIds: payload.appScopeIds, reviewRequired: scopeRefs.some(scope => !scope.resolved) }] }],
      importedEntraRoles: [],
      deviceGroups: mapSnapshotDeviceGroups({ deviceGroupObservations: snapshot.data.deviceGroupObservations }).deviceGroups
    };
    const query = { asOf: at, membershipEdges: [], membershipComplete: true };
    const forward = exploreEffectiveAccess(project, { ...query, principalId: ids.user });
    const holders = target => findAccessHolders(project, { ...query, ...target }).holders.map(holder => [holder.principal.id, holder.status]);
    return {
      findings: semantics.diagnostics.map(item => item.code),
      authoritative: semantics.authoritative,
      dataSources,
      unresolved: scopeRefs.filter(scope => !scope.resolved).length,
      scopes: forward.paths.map(path => path.distinctScopes.filter(scope => scope.kind === "device").map(scope => [scope.id, scope.name])),
      deviceGroups: forward.paths.map(path => path.deviceGroups.map(link => link.deviceGroup.id)),
      byPermission: holders({ permissionId: "sec.response" }),
      byDeviceGroup: holders({ deviceGroupId: "10" }),
      byOtherDeviceGroup: holders({ deviceGroupId: "11" })
    };
  };
  const expected = answersOf("/DeviceGroup/10", { id: "/DeviceGroup/10", type: "DeviceGroup", displayName: "Tier 0 systems" });
  assert.deepEqual(expected.findings, []);
  assert.equal(expected.authoritative, true);
  assert.equal(expected.byDeviceGroup.length, 1);
  assert.deepEqual(expected.byOtherDeviceGroup, []);
  assert.deepEqual(expected.scopes, [[["10", "Tier 0 systems"]]]);
  for (const spelling of DEVICE_SPELLINGS) {
    for (const definition of [{ id: "10", type: "DeviceGroups", displayName: "Tier 0 systems" }, { id: "/DeviceGroup/10", displayName: "Tier 0 systems" }, { id: "/MicrosoftDefenderForEndpoint/DeviceGroups/10", displayName: "Tier 0 systems" }]) {
      assert.deepEqual(answersOf(spelling, definition), expected, `${spelling} ${JSON.stringify(definition)}`);
    }
    // The name of the scope may differ from the name of the device group.
    const renamed = answersOf(spelling, { id: "10", type: "DeviceGroups", displayName: "TLV1" });
    assert.deepEqual([renamed.byDeviceGroup, renamed.scopes[0][0]], [expected.byDeviceGroup, ["10", "Tier 0 systems"]], `${spelling}: the ID decides, not the name`);
  }
}

// 7. The format of the Microsoft Graph documentation passes the check.
{
  const snapshot = JSON.parse(readFileSync(new URL("../fixtures/tenant-snapshots/valid/microsoft-docs-defender-shapes.json", import.meta.url), "utf8"));
  assert.deepEqual(snapshot.data.defenderCustomAppScopes.map(item => [item.payload.id, item.payload.type]), [["00567", "DeviceGroups"], ["00123", "UserGroupIds"]]);
  assert.deepEqual(snapshot.data.defenderRoleAssignments.map(item => item.payload.appScopeIds), [["Mdi", "/UserGroupId/00123"], ["/DeviceGroup/00567"], ["/"]]);
  const result = validateTenantSnapshotSemantics(snapshot);
  assert.deepEqual(result.diagnostics, []);
  assert.equal(result.authoritative, true);
}

// 8. A scope without any definition is reported as unknown, in every spelling.
for (const spelling of ["/DeviceGroup/99", "/Mde/DeviceGroups/99"]) {
  const snapshot = JSON.parse(readFileSync(new URL("../fixtures/tenant-snapshots/valid/microsoft-docs-defender-shapes.json", import.meta.url), "utf8"));
  snapshot.data.defenderRoleAssignments[1].payload.appScopeIds = [spelling];
  const [finding, ...rest] = validateTenantSnapshotSemantics(snapshot).diagnostics;
  assert.deepEqual([finding.code, finding.severity, finding.details.referencedId, rest], ["unresolved-reference", "error", spelling, []]);
}

assert.ok(Object.isFrozen(APP_SCOPE_DATA_SOURCES));
console.log("application scope tests ok");

import assert from "node:assert/strict";

import {
  DEVICE_EVIDENCE_KINDS,
  evaluateSnapshotFeatureReadiness,
  inferSnapshotWorkloads,
  mapSnapshotDeviceGroups,
  mapSnapshotMembershipEvidence
} from "../src/domain/tenant-snapshot-project-mapping.mjs";

const entity = (sourceKind, payload, extra = {}) => ({
  sourceId: String(payload.id ?? ""),
  sourceKind,
  capturedAt: "2026-07-20T09:30:00.000Z",
  rawRef: null,
  payload,
  ...extra
});

// The MDE aggregation names its groups `rbacGroupName`; a mapper that only
// accepts `name`/`displayName` drops the whole device evidence silently.
{
  const { deviceGroups, diagnostics } = mapSnapshotDeviceGroups({
    deviceGroupObservations: [
      entity("mde-machines", { id: "140", rbacGroupId: 140, rbacGroupName: "EU Workstations", deviceIds: ["m1", "m2"], deviceCount: 2 })
    ],
    devices: [
      entity("mde-machines", { id: "m1", rbacGroupId: 140, rbacGroupName: "EU Workstations" }),
      entity("mde-machines", { id: "m2", rbacGroupId: 140, rbacGroupName: "EU Workstations" })
    ]
  });
  assert.equal(deviceGroups.length, 1, "an MDE-observed device group must survive the mapping");
  const [group] = deviceGroups;
  assert.equal(group.id, "140");
  assert.equal(group.name, "EU Workstations");
  assert.equal(group.deviceCount, 2);
  assert.deepEqual(group.deviceIds, ["m1", "m2"]);
  assert.equal(group.evidenceKind, DEVICE_EVIDENCE_KINDS.OBSERVATION);
  // Rules, rank, remediation and ACL have no public API path and must not be invented.
  assert.equal(group.rank, null);
  assert.deepEqual(group.rules, []);
  assert.deepEqual(group.accessGroupIds, []);
  assert.equal(Object.hasOwn(group, "remediation"), false);
  assert.match(group.description, /no public API path/u);
  assert.deepEqual(diagnostics, []);
}

// A complete analysis path is explicit about every capability.
{
  const snapshot = { sources: [
    { kind:"graph-defender", status:"complete", collections:["defenderRoleDefinitions","defenderRoleAssignments"], errors:[] },
    { kind:"graph-entra", status:"complete", collections:["principals"], errors:[] },
    { kind:"graph-groups", status:"complete", collections:["groupMemberships"], errors:[] },
    { kind:"portal-evidence", status:"complete", collections:["deviceGroupObservations"], errors:[] }
  ], data:{groupMemberships:[entity("graph-groups",{id:"grp-1",groupId:"grp-1",memberIds:["usr-1"]})]} };
  const roles = [{
    id:"role-1",
    permissions:{"sec.data.basic":"read"},
    rawResourceActions:["microsoft.xdr/secops/securitydata/basics/read"],
    unknownResourceActions:[],
    assignments:[{principalIds:["grp-1"],dataSources:["endpoint"]}]
  }];
  const principals = [{id:"grp-1",type:"group",displayName:"SOC"}];
  const memberships = [{memberId:"usr-1",groupId:"grp-1",relationship:"transitive"}];
  const readiness = evaluateSnapshotFeatureReadiness({snapshot,roles,principals,deviceGroups:[{id:"dg-1"}],transitiveMemberships:memberships});
  assert.equal(readiness.overall, "ready");
  assert.deepEqual(readiness.summary, {ready:5,limited:0,blocked:0});
  assert.equal(readiness.capabilities.find(item => item.id === "effective-access").status, "ready");
}

// Integrity-valid but incomplete content must never be presented as fully ready.
{
  const snapshot = { sources: [
    {kind:"graph-defender",status:"complete",collections:["defenderRoleDefinitions","defenderRoleAssignments"],errors:[]},
    {kind:"graph-entra",status:"partial",collections:["principals"],errors:[{code:"failed"}]},
    {kind:"graph-groups",status:"partial",collections:["groupMemberships"],errors:[{code:"failed"}]}
  ] };
  const readiness = evaluateSnapshotFeatureReadiness({
    snapshot,
    roles:[{id:"role-1",permissions:{},rawResourceActions:["future/action"],unknownResourceActions:["future/action"],assignments:[{principalIds:["grp-1"],dataSources:["office"]}]}],
    principals:[{id:"grp-1",type:"group",displayName:"Unresolved",unresolved:true}]
  });
  assert.equal(readiness.overall, "limited");
  assert.equal(readiness.capabilities.find(item => item.id === "permission-matrix").status, "limited");
  assert.equal(readiness.capabilities.find(item => item.id === "effective-access").status, "limited");
  // Visible readiness texts: correct singular, no raw status values, only the limits that apply.
  const permissionDetail = readiness.capabilities.find(item => item.id === "permission-matrix").detail;
  assert.equal(permissionDetail, "1 delivered action is unknown in the action catalog and 1 role has no assigned permission.");
  const identityDetail = readiness.capabilities.find(item => item.id === "identity-resolution").detail;
  assert.equal(identityDetail, "1 assignment target is marked as unresolved and the source of the assignment targets is incomplete.");
  for (const item of readiness.capabilities) assert.doesNotMatch(item.detail, /\b(ready|blocked|partial|Principal)\b/u, item.id);
}

// A successfully queried empty group is authoritative zero evidence, not a
// missing membership result.
{
  const snapshot = {
    sources:[
      {kind:"graph-defender",status:"complete",collections:["defenderRoleDefinitions","defenderRoleAssignments"],errors:[]},
      {kind:"graph-entra",status:"complete",collections:["principals"],errors:[]},
      {kind:"graph-groups",status:"complete",collections:["groupMemberships"],errors:[]}
    ],
    data:{groupMemberships:[entity("graph-groups",{id:"grp-empty",groupId:"grp-empty",memberIds:[]})]}
  };
  const readiness = evaluateSnapshotFeatureReadiness({
    snapshot,
    roles:[{id:"role-1",permissions:{"sec.data.basic":"read"},rawResourceActions:["microsoft.xdr/secops/securitydata/basics/read"],unknownResourceActions:[],assignments:[{principalIds:["grp-empty"],dataSources:["endpoint"]}]}],
    principals:[{id:"grp-empty",type:"group",displayName:"Empty group"}]
  });
  assert.equal(readiness.capabilities.find(item => item.id === "effective-access").status, "ready");
}

// A retained Entra assignment without its role definition stays usable as
// evidence, but role inventory and permission conclusions remain limited.
{
  const snapshot = {
    sources:[
      {kind:"graph-defender",status:"complete",collections:["defenderRoleDefinitions","defenderRoleAssignments"],errors:[]},
      {kind:"graph-entra",status:"complete",collections:["entraRoleDefinitions"],errors:[]},
      {kind:"graph-entra",status:"complete",collections:["entraRoleAssignments"],errors:[]},
      {kind:"graph-entra",status:"complete",collections:["principals"],errors:[]}
    ],
    data:{entraRoleAssignments:[entity("graph-entra",{id:"entra-as-1",roleDefinitionId:"missing-role",principalId:"usr-1"})]}
  };
  const readiness = evaluateSnapshotFeatureReadiness({
    snapshot,
    roles:[{id:"role-1",permissions:{"sec.data.basic":"read"},rawResourceActions:["microsoft.xdr/secops/securitydata/basics/read"],unknownResourceActions:[],assignments:[]}],
    entraRoles:[{id:"entra-missing",unresolvedDefinition:true,permissions:{},assignments:[{principalIds:["usr-1"]}]}],
    principals:[{id:"usr-1",type:"user",displayName:"Analyst"}]
  });
  assert.equal(readiness.capabilities.find(item => item.id === "role-inventory").status, "limited");
  assert.equal(readiness.capabilities.find(item => item.id === "permission-matrix").status, "limited");
  assert.equal(readiness.capabilities.find(item => item.id === "effective-access").status, "limited");
  assert.equal(readiness.capabilities.find(item => item.id === "role-inventory").evidence.unresolvedRoleDefinitionCount, 1);
  assert.match(readiness.capabilities.find(item => item.id === "role-inventory").detail, /1 referenced role definition is missing\.$/u);
  assert.equal(readiness.capabilities.find(item => item.id === "permission-matrix").detail, "1 role has no assigned permission and the role inventory is incomplete.");
}

// Existing objects do not hide an incomplete source or a missing assignment
// reference.
{
  const snapshot = {sources:[
    {kind:"graph-defender",status:"partial",collections:["defenderRoleDefinitions","defenderRoleAssignments"],errors:[{code:"page-failed"}]},
    {kind:"graph-entra",status:"complete",collections:["principals"],errors:[]}
  ]};
  const readiness = evaluateSnapshotFeatureReadiness({
    snapshot,
    roles:[{id:"role-1",permissions:{"sec.data.basic":"read"},rawResourceActions:["microsoft.xdr/secops/securitydata/basics/read"],unknownResourceActions:[],assignments:[{principalIds:["missing-user"],dataSources:["endpoint"]}]}],
    principals:[{id:"known-user",type:"user"}]
  });
  assert.equal(readiness.capabilities.find(item => item.id === "role-inventory").status, "limited");
  assert.equal(readiness.capabilities.find(item => item.id === "identity-resolution").status, "limited");
  assert.equal(readiness.capabilities.find(item => item.id === "effective-access").status, "limited");
}

// Assignment references activate the local view but do not invent a portal
// activation claim.
{
  const workloads = inferSnapshotWorkloads([
    {assignments:[{dataSources:["endpoint","identity"]}]}
  ], [{id:"endpoint"},{id:"identity"},{id:"office"}]);
  assert.deepEqual(workloads, {
    endpoint:{active:true,status:"unknown",evidence:"assignment-reference"},
    identity:{active:true,status:"unknown",evidence:"assignment-reference"},
    office:{active:false,status:"inactive",evidence:"not-observed"}
  });
}

// Portal evidence keeps everything it declares and is marked as such.
{
  const { deviceGroups } = mapSnapshotDeviceGroups({
    deviceGroupObservations: [
      entity("portal-evidence", {
        id: "dg-tier0",
        name: "Tier 0 systems",
        description: "Domain Controller",
        rank: 1,
        remediation: "Semi - approval required for all folders",
        rules: [{ property: "tag", operator: "equals", values: ["Tier0"] }],
        accessGroupIds: ["grp-tier0"],
        deviceCount: 34
      })
    ]
  });
  const [group] = deviceGroups;
  assert.equal(group.evidenceKind, DEVICE_EVIDENCE_KINDS.PORTAL);
  assert.equal(group.rank, 1);
  assert.equal(group.remediation, "Semi - approval required for all folders");
  assert.deepEqual(group.accessGroupIds, ["grp-tier0"]);
  assert.equal(group.deviceCount, 34);
  assert.equal(group.description, "Domain Controller");
}

// Portal evidence plus observed devices for the same group becomes mixed.
{
  const { deviceGroups } = mapSnapshotDeviceGroups({
    deviceGroupObservations: [entity("portal-evidence", { id: "140", name: "EU Workstations", rank: 3 })],
    devices: [entity("mde-machines", { id: "m1", rbacGroupId: "140" })]
  });
  assert.equal(deviceGroups.length, 1);
  assert.equal(deviceGroups[0].evidenceKind, DEVICE_EVIDENCE_KINDS.MIXED);
  assert.deepEqual(deviceGroups[0].deviceIds, ["m1"]);
  assert.equal(deviceGroups[0].rank, 3);
}

// A group that only appears as a device reference still exists in the tenant.
{
  const { deviceGroups, diagnostics } = mapSnapshotDeviceGroups({
    deviceGroupObservations: [],
    devices: [
      entity("mde-machines", { id: "m9", rbacGroupId: 77, rbacGroupName: "Lab Servers" }),
      entity("mde-machines", { id: "m8", rbacGroupId: 77 })
    ]
  });
  assert.equal(deviceGroups.length, 1);
  assert.equal(deviceGroups[0].name, "Lab Servers");
  assert.deepEqual(deviceGroups[0].deviceIds, ["m8", "m9"]);
  assert.equal(deviceGroups[0].deviceCount, 2);
  assert.ok(diagnostics.some(item => item.code === "device-group-derived-from-devices"));
}

// Unassigned devices (rbacGroupId 0) never create a synthetic group.
{
  const { deviceGroups, diagnostics } = mapSnapshotDeviceGroups({
    devices: [entity("mde-machines", { id: "m1", rbacGroupId: 0 }), entity("mde-machines", { id: "m2", rbacGroupId: "0" })]
  });
  assert.deepEqual(deviceGroups, []);
  const notice = diagnostics.find(item => item.code === "devices-without-device-group");
  assert.ok(notice);
  assert.match(notice.message, /2 devices are not assigned/u);
}

// Identity, naming fallback, ordering and duplicate handling stay deterministic.
{
  const input = {
    deviceGroupObservations: [
      entity("mde-machines", { id: "zulu", rbacGroupId: "zulu" }),
      entity("mde-machines", { id: "alpha", rbacGroupName: "Alpha" }),
      entity("mde-machines", { id: "alpha", rbacGroupName: "Alpha again" })
    ]
  };
  const first = mapSnapshotDeviceGroups(input);
  const second = mapSnapshotDeviceGroups(input);
  assert.deepEqual(first.deviceGroups.map(group => group.id), ["alpha", "zulu"]);
  assert.equal(first.deviceGroups[0].name, "Alpha again", "the later observation wins");
  assert.equal(first.deviceGroups[1].name, "Device scope zulu", "a nameless group still needs a non-blank label");
  assert.ok(first.diagnostics.some(item => item.code === "device-group-observation-duplicate"));
  assert.equal(JSON.stringify(first), JSON.stringify(second), "mapping must be deterministic");
}

// Aggregated membership payloads become flat, deduplicated member→group edges.
{
  const { transitiveMemberships, diagnostics } = mapSnapshotMembershipEvidence([
    entity("graph-groups", {
      id: "grp-1",
      groupId: "grp-1",
      memberIds: ["usr-b", "usr-a", "usr-a"],
      members: [{ id: "usr-c" }],
      relationship: "transitive"
    }),
    entity("graph-groups", { id: "grp-0", groupId: "grp-0", memberId: "usr-a", relationship: "direct" })
  ], { sourceName: "Nordlicht Collector" });

  assert.deepEqual(transitiveMemberships.map(edge => `${edge.groupId}/${edge.memberId}/${edge.relationship}`), [
    "grp-0/usr-a/direct",
    "grp-1/usr-a/transitive",
    "grp-1/usr-b/transitive",
    "grp-1/usr-c/transitive"
  ]);
  assert.equal(transitiveMemberships[0].provenance.source, "Nordlicht Collector");
  assert.equal(transitiveMemberships[0].provenance.evidenceId, "grp-0");
  assert.equal(transitiveMemberships[0].provenance.capturedAt, "2026-07-20T09:30:00.000Z");
  assert.deepEqual(diagnostics, []);
}

// An undeclared relationship stays conservative. An empty, identified group is
// valid positive evidence and does not create a validation notice.
{
  const { transitiveMemberships, diagnostics } = mapSnapshotMembershipEvidence([
    entity("graph-groups", { id: "grp-2", groupId: "grp-2", memberIds: ["usr-x"] }),
    entity("graph-groups", { id: "grp-3", groupId: "grp-3", memberIds: [] }),
    { sourceKind: "graph-groups", payload: { memberIds: ["usr-y"] } },
    null
  ]);
  assert.equal(transitiveMemberships.length, 1);
  assert.equal(transitiveMemberships[0].relationship, "transitive");
  assert.ok(!diagnostics.some(item => item.code === "membership-evidence-empty"));
  assert.ok(diagnostics.some(item => item.code === "membership-evidence-group-missing"));
  assert.ok(diagnostics.some(item => item.code === "membership-evidence-invalid"));
}

// Empty and absent inputs stay safe.
{
  assert.deepEqual(mapSnapshotDeviceGroups().deviceGroups, []);
  assert.deepEqual(mapSnapshotDeviceGroups({}).diagnostics, []);
  assert.deepEqual(mapSnapshotMembershipEvidence().transitiveMemberships, []);
}

console.log("tenant snapshot project mapping tests ok");

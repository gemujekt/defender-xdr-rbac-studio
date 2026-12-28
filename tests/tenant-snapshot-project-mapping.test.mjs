import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  DEVICE_EVIDENCE_KINDS,
  alignDirectoryReferences,
  evaluateSnapshotFeatureReadiness,
  inferSnapshotWorkloads,
  joinActiveEntraAssignments,
  makeAssignmentIdsUnique,
  mapSnapshotDeviceGroups,
  mapSnapshotMembershipEvidence,
  reducedEvidenceCollections,
  snapshotStatesAllEntraAssignments,
  unknownDeviceGroupFields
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

// The type of an unresolved placeholder is only assumed. It must not be
// reported a second time as a group without membership evidence.
{
  const snapshot = {
    sources:[
      {kind:"graph-defender",status:"complete",collections:["defenderRoleDefinitions","defenderRoleAssignments"],errors:[]},
      {kind:"graph-entra",status:"partial",collections:["principals"],errors:[]},
      {kind:"graph-groups",status:"complete",collections:["groupMemberships"],errors:[]}
    ],
    data:{groupMemberships:[entity("graph-groups",{id:"grp-1",groupId:"grp-1",memberIds:["usr-1"]})]}
  };
  const readiness = evaluateSnapshotFeatureReadiness({
    snapshot,
    roles:[{id:"role-1",permissions:{"sec.data.basic":"read"},rawResourceActions:[],unknownResourceActions:[],assignments:[{principalIds:["grp-1","gone-1","gone-2"],dataSources:["endpoint"]}]}],
    principals:[{id:"grp-1",type:"group"},{id:"gone-1",type:"group",unresolved:true},{id:"gone-2",type:"group",unresolved:true}]
  });
  const effective = readiness.capabilities.find(item => item.id === "effective-access");
  assert.equal(effective.status, "limited");
  assert.equal(effective.detail, "Unresolved assignment targets limit the access statement.");
  assert.equal(effective.evidence.uncoveredGroupCount, 0);
}

// Service principals and partner objects are stored as "group" but have no
// members, so no membership evidence is missing for them.
{
  const readiness = evaluateSnapshotFeatureReadiness({
    snapshot: { sources: [
      {kind:"graph-defender",status:"complete",collections:["defenderRoleDefinitions","defenderRoleAssignments"],errors:[]},
      {kind:"graph-entra",status:"complete",collections:["principals"],errors:[]}
    ] },
    roles:[{id:"role-1",permissions:{"sec.data.basic":"read"},rawResourceActions:[],unknownResourceActions:[],assignments:[{principalIds:["sp-1","partner-1"],dataSources:["endpoint"]}]}],
    principals:[{id:"sp-1",type:"group",objectType:"#microsoft.graph.servicePrincipal"},{id:"partner-1",type:"group",raw:{"@odata.type":"#microsoft.graph.directoryObjectPartnerReference"}}]
  });
  assert.equal(readiness.capabilities.find(item => item.id === "effective-access").status, "ready");
  assert.equal(readiness.capabilities.find(item => item.id === "effective-access").evidence.assignedGroupCount, 0);
}

// Graph lists an active directory role assignment as role assignment and as PIM
// schedule instance. The published fixtures show both forms.
{
  const fixture = name => JSON.parse(readFileSync(new URL(`../fixtures/graph/${name}.json`, import.meta.url), "utf8")).value;
  const assignments = fixture("entra-role-assignments"), instances = fixture("pim-role-assignment-schedule-instances");
  const joined = joinActiveEntraAssignments(assignments, instances);
  assert.deepEqual(joined.map(item => [item.assignment.id, item.kind, item.instance?.assignmentType]), [
    [assignments[0].id, "direct", "Assigned"],
    [assignments[1].id, "pim-active", "Activated"]
  ]);
  assert.equal(joined[1].instance, instances[1], "both records stay available as evidence");

  const [permanent] = assignments, instance = instances[0];
  const kinds = (...active) => joinActiveEntraAssignments([permanent], active).map(item => [item.assignment.id, item.kind, item.instance !== null]);
  assert.deepEqual(kinds({ ...instance, id: "other" }), [[permanent.id, "direct", true]], "the origin ID joins the records");
  assert.deepEqual(kinds({ ...instance, roleAssignmentOriginId: null }), [[permanent.id, "direct", true]], "the instance ID is the fallback");
  assert.deepEqual(kinds({ ...instance, principalId: "someone-else" }), [[permanent.id, "direct", false], [instance.id, "direct", false]], "another assignment target is another assignment");
  assert.equal(kinds(instance, { ...instance, assignmentType: "Activated" }).length, 2, "one record is joined only once");
  assert.deepEqual(joinActiveEntraAssignments([], instances).map(item => item.kind), ["direct", "pim-active"]);

  const roles = [{ assignments: [{ id: "x", externalId: "x", kind: "direct" }] }, { assignments: [{ id: "x", externalId: "x", kind: "direct" }, { id: "x", externalId: "x", kind: "direct" }, { id: "y" }] }];
  makeAssignmentIdsUnique(roles);
  assert.deepEqual(roles.flatMap(role => role.assignments).map(item => item.id), ["x", "direct-x", "direct-x-2", "y"]);
  assert.equal(roles[1].assignments[0].externalId, "x");
}

// Evidence of the current project that the new snapshot does not state.
{
  const source = (collection, status = "complete") => ({ status, collections: [collection], errors: [] });
  const project = {
    importedEntraRoles: [{ assignments: [{ kind: "direct" }, { kind: "pim-active", scheduleInstance: {} }, { kind: "pim-eligible" }] }],
    graphImports: { evidence: { transitiveMemberships: [{}, {}] } }
  };
  Object.assign(project.importedEntraRoles[0], { externalId: "r1" });
  const incomingOf = (assignments = [], transitiveMemberships = [], externalId = "r1") => ({ importedEntraRoles: [{ externalId, assignments }], graphImports: { evidence: { transitiveMemberships } } });
  const reduced = (sources, incoming = incomingOf(), stored = project) => reducedEvidenceCollections({ project: stored, incoming, snapshot: { sources } }).map(item => [item.collection, item.count, item.status]);
  assert.deepEqual(reduced([source("entraRoleAssignments"), source("pimActiveInstances", "partial")]), [
    ["pimActiveInstances", 1, "partial"], ["pimEligibleInstances", 1, "missing"], ["groupMemberships", 2, "missing"]
  ]);
  assert.deepEqual(reduced(["entraRoleAssignments", "pimActiveInstances", "pimEligibleInstances", "groupMemberships"].map(name => source(name))), []);
  assert.deepEqual(reducedEvidenceCollections({ project: {}, snapshot: { sources: [] } }), []);
  // A project file does not prove that a missing record ended, even if its sources were complete.
  const memberships = count => ({ graphImports: { evidence: { transitiveMemberships: Array.from({ length: count }, () => ({})), snapshot: { sources: [{ collections: ["groupMemberships"], status: "complete" }] } } } });
  const fromProjectFile = (stored, incoming) => reducedEvidenceCollections({ project: memberships(stored), incoming: memberships(incoming), snapshot: memberships(0).graphImports.evidence.snapshot, sourceProvesAbsence: false }).map(item => [item.collection, item.count, item.received, item.status]);
  assert.deepEqual(fromProjectFile(3, 2), [["groupMemberships", 3, 2, "fewer"]]);
  assert.deepEqual(fromProjectFile(3, 0), [], "memberships that the file does not state stay stored");
  assert.deepEqual(fromProjectFile(3, 3), []);
  // The same records from the same incomplete sources lose nothing.
  const same = incomingOf(project.importedEntraRoles[0].assignments, [{}, {}]);
  assert.deepEqual(reduced([source("pimActiveInstances", "partial"), source("groupMemberships", "partial")], same), []);
  // Fewer records from an incomplete source, or a source that was complete before.
  assert.deepEqual(reduced([source("groupMemberships", "partial")], incomingOf(project.importedEntraRoles[0].assignments, [{}])), [["groupMemberships", 2, "partial"]]);
  const before = { ...project, graphImports: { evidence: { transitiveMemberships: [{}, {}], snapshot: { sources: [source("groupMemberships")] } } } };
  assert.deepEqual(reduced([source("groupMemberships", "partial")], same, before), [["groupMemberships", 2, "partial"]]);
  // A role that the file does not contain keeps its assignments.
  assert.deepEqual(reduced([], incomingOf([], [{}, {}], "another-role")), []);

  const all = ["entraRoleDefinitions", "entraRoleAssignments", "pimActiveInstances", "pimEligibleInstances"].map(name => source(name));
  assert.equal(snapshotStatesAllEntraAssignments({ sources: [...all, source("principals", "partial")] }), true, "unresolved objects do not make the assignments incomplete");
  assert.equal(snapshotStatesAllEntraAssignments({ sources: all.slice(0, 3) }), false);
  assert.equal(snapshotStatesAllEntraAssignments({ sources: [...all.slice(0, 3), source("pimEligibleInstances", "partial")] }), false);

  // Without the license for PIM, a tenant has no PIM assignments.
  const noLicense = (name, code = "graph.pim-license-required") => ({ status: "unavailable", collections: [name], errors: [{ code }] });
  const direct = all.slice(0, 2);
  assert.equal(snapshotStatesAllEntraAssignments({ sources: [...direct, noLicense("pimActiveInstances"), noLicense("pimEligibleInstances")] }), true);
  assert.equal(snapshotStatesAllEntraAssignments({ sources: direct }), false, "PIM that was excluded from the export proves nothing");
  assert.equal(snapshotStatesAllEntraAssignments({ sources: [...direct, noLicense("pimActiveInstances")] }), false);
  assert.equal(snapshotStatesAllEntraAssignments({ sources: [...direct, noLicense("pimActiveInstances"), noLicense("pimEligibleInstances", "graph.http-403")] }), false);
  assert.equal(snapshotStatesAllEntraAssignments({ sources: [all[0], source("entraRoleAssignments", "partial"), noLicense("pimActiveInstances"), noLicense("pimEligibleInstances")] }), false);
}

// Empty settings of an observed group are unknown; declared values are not.
{
  const observed = { evidenceKind: DEVICE_EVIDENCE_KINDS.OBSERVATION, rank: null, rules: [], accessGroupIds: [] };
  assert.deepEqual(unknownDeviceGroupFields(observed), ["rank", "rules", "remediation", "accessGroupIds"]);
  assert.deepEqual(unknownDeviceGroupFields({ ...observed, rank: 2, accessGroupIds: ["g"] }), ["rules", "remediation"]);
  // Empty cells of a portal record: every other group has a rank and a remediation level.
  for (const evidenceKind of [DEVICE_EVIDENCE_KINDS.MIXED, DEVICE_EVIDENCE_KINDS.PORTAL]) {
    assert.deepEqual(unknownDeviceGroupFields({ ...observed, evidenceKind }), ["rank", "rules", "remediation"]);
    assert.deepEqual(unknownDeviceGroupFields({ ...observed, evidenceKind, rank: 1, remediation: "Full remediation", rulesText: "DeviceTag Equals Tier0" }), []);
  }
  assert.deepEqual(unknownDeviceGroupFields({ rank: null }), ["rank"]);
  assert.deepEqual(unknownDeviceGroupFields({}), ["rank"]);
  assert.deepEqual(unknownDeviceGroupFields({ rank: null, isDefault: true }), []);
  assert.deepEqual(unknownDeviceGroupFields(undefined), []);
}

// Built-in Entra roles without an effect in Defender have no permissions to map;
// they do not limit the permission matrix or the access statement.
{
  const complete = ["defenderRoleDefinitions", "defenderRoleAssignments", "entraRoleDefinitions", "entraRoleAssignments", "pimActiveInstances", "pimEligibleInstances", "principals"];
  const readiness = roles => evaluateSnapshotFeatureReadiness({
    snapshot: { sources: [{ kind: "graph-defender", status: "complete", collections: complete, errors: [] }], data: {} },
    roles: [{ id: "role-1", permissions: { "sec.data.basic": "read" }, rawResourceActions: ["microsoft.xdr/secops/securitydata/basics/read"], unknownResourceActions: [], assignments: [] }],
    entraRoles: roles.map(([displayName, templateId], index) => ({ id: `entra-${index}`, displayName, templateId, permissions: {}, raw: { isBuiltIn: true }, assignments: [{ principalIds: ["usr-1"] }] })),
    principals: [{ id: "usr-1", type: "user", displayName: "Analyst" }]
  }).capabilities.find(item => item.id === "permission-matrix");
  assert.equal(readiness([["Billing Administrator", "b0f54661-2d74-4c50-afa3-1ec803f12efe"]]).status, "ready");
  assert.equal(readiness([["Billing Administrator", "b0f54661-2d74-4c50-afa3-1ec803f12efe"], ["Cloud App Security Administrator", "892c5842-a9a6-463a-8041-72aa08ca3cf6"]]).detail, "1 role has no assigned permission.");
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
  assert.match(readiness.capabilities.find(item => item.id === "role-inventory").detail, /1 referenced role definition is missing\. Not contained in the file: Active PIM assignments, PIM eligibilities\.$/u);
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
    office:{active:false,status:"unknown",evidence:"not-observed"}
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

// The machine inventory and the portal record describe the same group: ID and
// devices come from the machines, the settings from the portal.
{
  const machine = (id, name) => entity("mde-machines", { id: String(id), rbacGroupId: id, rbacGroupName: name, deviceIds: [`m${id}`], deviceCount: 1 });
  const portal = (id, name, values = {}) => entity("portal-evidence", { id, name, rank: "2", remediation: "Full remediation", rules: "", accessGroupIds: ["grp-1"], ...values });
  const map = (...deviceGroupObservations) => mapSnapshotDeviceGroups({ deviceGroupObservations });
  const settings = group => [group.id, group.externalId, group.name, group.rank, group.remediation, group.accessGroupIds, group.deviceIds, group.deviceCount, group.evidenceKind];
  const joined = [["7", "7", "Servers", 2, "Full remediation", ["grp-1"], ["m7"], 1, "mixed"]];

  const byId = map(machine(7, "Servers"), portal("7", "Servers"));
  assert.deepEqual(byId.deviceGroups.map(settings), joined);
  assert.deepEqual(byId.diagnostics, []);
  assert.equal(byId.deviceGroups[0].machineRecord.raw.rbacGroupId, 7, "both records stay available as evidence");
  assert.equal(byId.deviceGroups[0].provenance.sourceKind, "portal-evidence");

  const byName = map(portal("portal-device-group-row-1", " servers "), machine(7, "Servers"));
  assert.deepEqual(byName.deviceGroups.map(settings), [["7", "7", "servers", 2, "Full remediation", ["grp-1"], ["m7"], 1, "mixed"]]);
  assert.deepEqual(byName.diagnostics, []);

  const empty = map(machine(7, "Servers"), portal("7", "Servers", { rank: "", remediation: "" })).deviceGroups[0];
  assert.equal(empty.rank, null);
  assert.deepEqual(unknownDeviceGroupFields(empty), ["rank", "rules", "remediation"]);

  const unnamed = map(machine(7, "Servers"), portal("7", ""));
  assert.deepEqual([unnamed.deviceGroups.map(group => group.name), unnamed.diagnostics], [["Servers"], []]);

  // An ID match wins over a name match; a differing name is reported.
  const moved = map(machine(7, "Servers"), machine(8, "Lab"), portal("8", "Servers"));
  assert.deepEqual(moved.deviceGroups.map(group => [group.id, group.name, group.evidenceKind]), [["7", "Servers", "device-observation"], ["8", "Servers (ID 8)", "mixed"]]);
  assert.deepEqual(moved.diagnostics.map(item => [item.severity, item.code]), [["warning", "device-group-name-differs"], ["warning", "device-group-name-ambiguous"]]);

  // Without a unique name nothing is guessed: every record stays, under a unique name.
  const ambiguous = map(machine(7, "Servers"), portal("row-1", "Servers"), portal("row-2", "servers", { rank: "3" }));
  assert.deepEqual(ambiguous.deviceGroups.map(group => [group.id, group.name, group.rank, group.evidenceKind]), [
    ["7", "Servers", null, "device-observation"], ["row-1", "Servers (ID row-1)", 2, "portal-evidence"], ["row-2", "servers (ID row-2)", 3, "portal-evidence"]
  ]);
  assert.equal(ambiguous.diagnostics.filter(item => item.code === "device-group-name-ambiguous" && item.severity === "warning").length, 2);
  assert.equal(map(machine(7, "Servers"), machine(9, "SERVERS"), portal("row-1", "Servers")).deviceGroups.length, 3);

  // A portal export that covers only some groups does not document all of them.
  const partly = map(machine(7, "Servers"), machine(8, "Lab"), portal("7", "Servers")).deviceGroups;
  const readiness = evaluateSnapshotFeatureReadiness({ deviceGroups: partly, snapshot: { sources: [{ kind: "portal-evidence", status: "complete", collections: ["deviceGroupObservations"], errors: [] }] } });
  const scopes = readiness.capabilities.find(item => item.id === "device-scopes");
  assert.equal(scopes.status, "limited");
  assert.equal(scopes.detail, "1 device scope is known only from the machine inventory. Assignment rules, rank, remediation level, and access groups are documented for the other 1.");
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
  const { transitiveMemberships, capturedGroupIds, diagnostics } = mapSnapshotMembershipEvidence([
    entity("graph-groups", { id: "grp-2", groupId: "grp-2", memberIds: ["usr-x"] }),
    entity("graph-groups", { id: "grp-3", groupId: "grp-3", memberIds: [] }),
    entity("graph-groups", { id: "grp-4", groupId: "grp-4" }),
    { sourceKind: "graph-groups", payload: { memberIds: ["usr-y"] } },
    null
  ]);
  assert.equal(transitiveMemberships.length, 1);
  assert.deepEqual(capturedGroupIds, ["grp-2", "grp-3"], "a captured empty group differs from a group whose members nobody stated");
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
  assert.deepEqual(mapSnapshotMembershipEvidence().capturedGroupIds, []);
}

// The same object ID can be written in upper case or in braces. References get
// the spelling of their directory object; an access group without a directory
// object becomes a placeholder.
{
  const group = "b0000000-0000-4000-8000-0000000000ab", user = "A0000000-0000-4000-8000-0000000000CD", missing = "C0000000-0000-4000-8000-0000000000EF";
  const deviceGroups = [
    { id: "1", name: "Tier 0", accessGroupIds: [group.toUpperCase(), `{${group}}`, missing] },
    { id: "2", name: "Lab", accessGroupIds: [missing.toLowerCase()] },
    { id: "3", name: "Observed" }
  ];
  const edge = (memberId, groupId) => ({ memberId, groupId, relationship: "transitive", provenance: { evidenceId: "x" } });
  const input = {
    principals: [{ id: group, externalId: group, type: "group" }, { id: "local-1", externalId: user, type: "user" }],
    deviceGroups,
    transitiveMemberships: [edge(user.toLowerCase(), `{${group}}`), edge(user, group), edge("unknown-member", group)]
  };
  const before = structuredClone(input);
  const aligned = alignDirectoryReferences(input);
  assert.deepEqual(input, before, "the input stays unchanged");
  assert.deepEqual(aligned.deviceGroups.map(item => item.accessGroupIds), [[group, missing], [missing], undefined]);
  assert.deepEqual(aligned.transitiveMemberships.map(item => [item.memberId, item.groupId]), [["local-1", group], ["unknown-member", group]]);
  assert.deepEqual(aligned.placeholders, [{
    id: missing, externalId: missing, type: "group", displayName: `Unresolved access group: ${missing}`,
    imported: true, unresolved: true, resolutionReason: "directory-object-not-in-snapshot"
  }]);
  assert.deepEqual(alignDirectoryReferences(), { deviceGroups: [], transitiveMemberships: [], placeholders: [] });

  // Membership evidence and its coverage use the same comparison.
  const membership = [{ sourceId: group, sourceKind: "graph-groups", payload: { groupId: group.toUpperCase(), memberIds: [user], members: [{ id: user.toLowerCase() }] } }];
  assert.equal(mapSnapshotMembershipEvidence(membership).transitiveMemberships.length, 1);
  const readiness = evaluateSnapshotFeatureReadiness({
    snapshot: { sources: [{ status: "complete", errors: [], collections: ["principals", "groupMemberships", "defenderRoleDefinitions", "defenderRoleAssignments"] }], data: { groupMemberships: membership } },
    roles: [{ id: "r", permissions: { x: "read" }, rawResourceActions: ["x"], assignments: [{ principalIds: [group] }] }],
    principals: input.principals
  });
  assert.equal(readiness.capabilities.find(item => item.id === "effective-access").evidence.uncoveredGroupCount, 0);
  const activation = { id: "i", roleAssignmentOriginId: "a", principalId: `{${user}}`, roleDefinitionId: group.toUpperCase(), assignmentType: "Activated" };
  assert.equal(joinActiveEntraAssignments([{ id: "a", principalId: user, roleDefinitionId: group }], [activation]).length, 1);
}

console.log("tenant snapshot project mapping tests ok");

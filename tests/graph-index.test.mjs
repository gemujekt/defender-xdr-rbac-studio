import assert from "node:assert/strict";
import {
  buildGraphIndex,
  graphEdgeKey,
  graphPath,
  graphRelations,
  graphRoleIntersections,
  mergeGraphEdgeAssignments,
  normalizeSearchText
} from "../src/domain/graph-index.mjs";
import { exploreEffectiveAccess } from "../src/domain/effective-access-explorer.mjs";
import { graphAssignmentStatus } from "../src/domain/graph-assignment-status.mjs";

const model = {
  nodes:[
    {id:"role-a", type:"role", label:"SOC Überwachung", roleIds:["a"], refId:"a"},
    {id:"role-b", type:"role", label:"Incident Response", roleIds:["b"], refId:"b"},
    {id:"assignment-a", type:"assignment", label:"EU Betrieb", roleIds:["a"], refId:"assignment-a"},
    {id:"assignment-b", type:"assignment", label:"EU Reaktion", roleIds:["b"], refId:"assignment-b"},
    {id:"principal", type:"principal", label:"SG-XDR-EU", roleIds:["a", "b"], refId:"group-object-id"},
    {id:"source", type:"source", label:"Microsoft Defender for Endpoint", roleIds:["a", "b"], refId:"endpoint"},
    {id:"scope", type:"scope", label:"EU Workstations", roleIds:["a", "b"], refId:"device-group-id"}
  ],
  edges:[
    {from:"role-a", to:"assignment-a"}, {from:"role-b", to:"assignment-b"},
    {from:"assignment-a", to:"principal"}, {from:"assignment-b", to:"principal"},
    {from:"assignment-a", to:"source"}, {from:"assignment-b", to:"source"},
    {from:"source", to:"scope"}
  ]
};

assert.equal(normalizeSearchText("  Überwachung\nEU "), "uberwachung eu");
const index = buildGraphIndex(model, new Map([["a", "SOC Überwachung"], ["b", "Incident Response"]]));
assert.equal(index.length, model.nodes.length);
const assignmentIndex = index.find(item => item.nodeId === "assignment-a");
assert.match(assignmentIndex.option, /^Assignment:/);
assert.equal(assignmentIndex.search.includes("assignments"), true, "English assignment aliases must remain searchable");
const principalIndex = index.find(item => item.nodeId === "principal");
assert.match(principalIndex.option, /^Assignment target:/);
assert.equal(principalIndex.search.includes("principals"), true, "English principal aliases must remain searchable");
const scopeIndex = index.find(item => item.nodeId === "scope");
assert.match(scopeIndex.option, /^Scope:/);
assert.equal(scopeIndex.search.includes("scopes"), true, "English scope aliases must remain searchable");
assert.equal(index.find(item => item.nodeId === "scope").search.includes("microsoft defender for endpoint"), true, "scope search must include the reverse neighbor");
assert.equal(index.find(item => item.nodeId === "principal").search.includes("soc uberwachung"), true, "shared objects must include owning role names");
assert.deepEqual(graphRelations(model, "source").before.map(node => node.id).sort(), ["assignment-a", "assignment-b"]);
assert.deepEqual(graphRelations(model, "source").after.map(node => node.id), ["scope"]);
const intersections = graphRoleIntersections(model);
assert.equal(intersections.length, 1);
assert.deepEqual(intersections[0].roleIds, ["a", "b"]);
assert.deepEqual(intersections[0].nodes.map(node => node.id).sort(), ["principal", "scope", "source"]);

// Path tracing. Shared data sources are one node, so only the assignments listed
// on the edges tell which scope belongs to which assignment.
const node = (id, type) => ({ id, type, label: id });
const edge = (from, to, ...assignments) => ({ from, to, assignments });
const of = (id, targets) => ({ id, ...(targets ? { targets } : {}) });
const shared = {
  nodes: [
    ...["role-1", "role-2"].map(id => node(id, "role")),
    ...["a1", "a2", "a3"].map(id => node(id, "assignment")),
    ...["group-1", "group-2", "group-3", "group-4"].map(id => node(id, "principal")),
    ...["endpoint", "vulnerability"].map(id => node(id, "source")),
    ...["tier0", "workstations", "servers", "list-3", "list-4", "open"].map(id => node(id, "scope"))
  ],
  edges: [
    // Role 1 has two assignments on the same source with different scopes, role 2 a third one.
    edge("role-1", "a1", of("a1")), edge("role-1", "a2", of("a2")), edge("role-2", "a3", of("a3")),
    edge("a1", "group-1", of("a1")), edge("a2", "group-2", of("a2")), edge("a3", "group-3", of("a3")), edge("a3", "group-4", of("a3")),
    edge("a1", "endpoint", of("a1")), edge("a1", "vulnerability", of("a1")), edge("a2", "endpoint", of("a2")), edge("a3", "endpoint", of("a3")),
    edge("endpoint", "tier0", of("a1")), edge("vulnerability", "tier0", of("a1")),
    edge("endpoint", "workstations", of("a2")), edge("endpoint", "servers", of("a1"), of("a2")),
    // Scopes of assignment 3 come from access lists, so they belong to single groups.
    edge("endpoint", "list-3", of("a3", ["group-3"])), edge("endpoint", "list-4", of("a3", ["group-4"])), edge("endpoint", "open", of("a3"))
  ]
};
const onPath = (path, type) => shared.nodes.filter(item => item.type === type && path.nodeIds.has(item.id)).map(item => item.id);
const scopesOf = id => onPath(graphPath(shared, id), "scope");
assert.deepEqual(scopesOf("a1"), ["tier0", "servers"], "an assignment shows only its own scopes");
assert.deepEqual(scopesOf("a2"), ["workstations", "servers"], "the second assignment of the same role shows only its own scopes");
assert.deepEqual(scopesOf("group-1"), ["tier0", "servers"], "a group shows only the scopes of its assignment");
assert.deepEqual(scopesOf("group-2"), ["workstations", "servers"]);
assert.deepEqual(scopesOf("role-1"), ["tier0", "workstations", "servers"], "a role shows the scopes of all of its assignments and none of other roles");
assert.deepEqual(scopesOf("role-2"), ["list-3", "list-4", "open"]);
assert.deepEqual(scopesOf("group-3"), ["list-3", "open"], "a scope from an access list belongs only to the listed group and to nobody else");
assert.deepEqual(onPath(graphPath(shared, "group-3"), "principal"), ["group-3"], "other targets of the same assignment are not on the path of a group");
assert.deepEqual(onPath(graphPath(shared, "list-4"), "principal"), ["group-4"], "a scope from an access list leads back only to the listed group");
assert.deepEqual(onPath(graphPath(shared, "endpoint"), "assignment"), ["a1", "a2", "a3"], "a data source shows all assignments through it");
assert.deepEqual(scopesOf("endpoint"), ["tier0", "workstations", "servers", "list-3", "list-4", "open"]);
assert.deepEqual(onPath(graphPath(shared, "vulnerability"), "assignment"), ["a1"]);
assert.deepEqual(onPath(graphPath(shared, "servers"), "assignment"), ["a1", "a2"], "a scope shows all assignments that reach it");
assert.deepEqual(scopesOf("servers"), ["tier0", "workstations", "servers"], "each of these assignments is shown with its own scopes");
assert.deepEqual(onPath(graphPath(shared, "tier0"), "assignment"), ["a1"]);
assert.equal(graphPath(shared, "a2").edgeKeys.has(graphEdgeKey({ from: "endpoint", to: "tier0" })), false, "the edge of another assignment stays off the path");
assert.equal(graphPath(shared, "a1").edgeKeys.has(graphEdgeKey({ from: "a2", to: "endpoint" })), false);
assert.deepEqual([...graphPath(shared, "unknown").nodeIds], ["unknown"]);

assert.deepEqual(mergeGraphEdgeAssignments([of("a1", ["group-1"])], [of("a1", ["group-2"]), of("a2")]), [of("a1", ["group-1", "group-2"]), of("a2")]);
assert.deepEqual(mergeGraphEdgeAssignments([of("a1", ["group-1"])], [of("a1")]), [of("a1")], "an edge for all targets includes the listed ones");

// Models without the list (older callers) keep every edge of a source on the path.
assert.deepEqual([...graphPath(model, "assignment-a").nodeIds].sort(), ["assignment-a", "principal", "role-a", "scope", "source"]);
assert.deepEqual([...graphPath(model, "scope").nodeIds].sort(), ["assignment-a", "assignment-b", "principal", "role-a", "role-b", "scope", "source"]);

// The graph takes the status of an assignment from the rules of Effective access.
const asOf = "2026-12-28T12:00:00.000Z";
const assignment = (id, extra = {}) => ({ id, name: id, principalIds: ["group"], dataSources: ["endpoint"], ...extra });
const activityProject = {
  meta: { mode: "actual" },
  sync: { status: "complete" },
  workloads: { endpoint: { active: true, status: "active" }, office: { active: false, status: "inactive" } },
  principals: [{ id: "group", type: "group", displayName: "Group" }],
  // Reached only through an access list: this makes the scope uncertain, not the time.
  deviceGroups: [{ id: "tier0", name: "Tier 0", rank: 1, rules: [], accessGroupIds: ["group"] }],
  roles: [{ id: "role", name: "Role", source: "unified", permissions: { "sec.live.basic": "manage" }, assignments: [
    assignment("unlimited"),
    assignment("current", { validFrom: "2026-01-01T00:00:00Z", validTo: "2027-01-01T00:00:00Z" }),
    assignment("future", { validFrom: "2027-01-01T00:00:00Z" }),
    assignment("expired", { validTo: "2026-01-01T00:00:00Z" }),
    assignment("review", { reviewRequired: true }),
    assignment("switched-off", { dataSources: ["office"] })
  ] }],
  importedEntraRoles: [{ id: "entra", displayName: "Entra", source: "entra", permissions: { "sec.live.basic": "manage" }, assignments: [
    { id: "pim", kind: "pim-eligible", principalIds: ["group"], directoryScopeId: "/" },
    { id: "direct", kind: "direct", principalIds: ["group"], directoryScopeId: "/" }
  ] }]
};
const effective = new Map(exploreEffectiveAccess(activityProject, { principalId: "group", asOf }).paths.map(path => [path.assignment.id, path.effect]));
const graphRoles = [...activityProject.roles, ...activityProject.importedEntraRoles];
const graphStatus = new Map(graphRoles.flatMap(role => role.assignments.map(item => [item.id, graphAssignmentStatus(activityProject, role, item, { asOf, dataSource: item.dataSources?.[0] })])));
const activeEffects = new Set(["confirmed", "modeled", "possible"]);
assert.equal(graphStatus.size, 8);
for (const [id, status] of graphStatus) assert.equal(status.active, activeEffects.has(effective.get(id)), `graph and Effective access must agree on ${id}`);
assert.deepEqual([...graphStatus].filter(([, item]) => item.active).map(([id]) => id), ["unlimited", "current", "direct"]);
assert.deepEqual([...graphStatus].map(([id, item]) => [id, item.status, item.reason]).filter(([, status]) => status !== "active"), [
  ["future", "inactive", "not-yet-valid"],
  ["expired", "inactive", "expired"],
  ["review", "undetermined", "review-required"],
  ["switched-off", "inactive", "data-source-inactive"],
  ["pim", "inactive", "eligible-not-active"]
]);

console.log("graph index suite ok");

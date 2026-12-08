import assert from "node:assert/strict";
import { buildGraphIndex, graphRelations, graphRoleIntersections, normalizeSearchText } from "../src/domain/graph-index.mjs";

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
assert.match(assignmentIndex.option, /^Assignment ·/);
assert.equal(assignmentIndex.search.includes("assignments"), true, "English assignment aliases must remain searchable");
const principalIndex = index.find(item => item.nodeId === "principal");
assert.match(principalIndex.option, /^Assignment target ·/);
assert.equal(principalIndex.search.includes("principals"), true, "English principal aliases must remain searchable");
const scopeIndex = index.find(item => item.nodeId === "scope");
assert.match(scopeIndex.option, /^Scope ·/);
assert.equal(scopeIndex.search.includes("scopes"), true, "English scope aliases must remain searchable");
assert.equal(index.find(item => item.nodeId === "scope").search.includes("microsoft defender for endpoint"), true, "scope search must include the reverse neighbor");
assert.equal(index.find(item => item.nodeId === "principal").search.includes("soc uberwachung"), true, "shared objects must include owning role names");
assert.deepEqual(graphRelations(model, "source").before.map(node => node.id).sort(), ["assignment-a", "assignment-b"]);
assert.deepEqual(graphRelations(model, "source").after.map(node => node.id), ["scope"]);
const intersections = graphRoleIntersections(model);
assert.equal(intersections.length, 1);
assert.deepEqual(intersections[0].roleIds, ["a", "b"]);
assert.deepEqual(intersections[0].nodes.map(node => node.id).sort(), ["principal", "scope", "source"]);

console.log("graph index suite ok");

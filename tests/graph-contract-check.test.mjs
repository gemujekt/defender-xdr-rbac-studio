import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  collectGraphRoutes,
  derivesFrom,
  findProperty,
  formatGraphContractReport,
  GRAPH_COLLECTION_CONTRACT,
  parseCsdl,
  resolveRoute,
  runGraphContractCheck,
  validatePayload
} from "../scripts/graph-contract-check.mjs";

// Offline suite for the Microsoft Graph contract check. The live comparison
// against graph.microsoft.com runs with `npm run graph:contract` and in the
// scheduled graph-contract workflow; this suite pins the checker's own logic.

const repoRoot = join(fileURLToPath(new URL(".", import.meta.url)), "..");

const csdl = `<?xml version="1.0" encoding="utf-8"?><edmx:Edmx Version="4.0" xmlns:edmx="http://docs.oasis-open.org/odata/ns/edmx"><edmx:DataServices>
<Schema Namespace="microsoft.graph" Alias="graph" xmlns="http://docs.oasis-open.org/odata/ns/edm">
<EnumType Name="color"><Member Name="red" Value="0" /><Member Name="blue" Value="1" /></EnumType>
<EntityType Name="entity" Abstract="true"><Key><PropertyRef Name="id" /></Key><Property Name="id" Type="Edm.String" Nullable="false" /></EntityType>
<EntityType Name="directoryObject" BaseType="graph.entity" OpenType="false"><Property Name="deletedDateTime" Type="Edm.DateTimeOffset" /></EntityType>
<EntityType Name="user" BaseType="graph.directoryObject"><Property Name="displayName" Type="Edm.String" /><Property Name="accountEnabled" Type="Edm.Boolean" /></EntityType>
<EntityType Name="group" BaseType="graph.directoryObject"><Property Name="displayName" Type="Edm.String" /><NavigationProperty Name="transitiveMembers" Type="Collection(graph.directoryObject)" /></EntityType>
<ComplexType Name="permission"><Property Name="allowedResourceActions" Type="Collection(Edm.String)" Nullable="false" /></ComplexType>
<ComplexType Name="bag" OpenType="true" />
<EntityType Name="roleDefinition" BaseType="graph.entity"><Property Name="displayName" Type="Edm.String" /><Property Name="rolePermissions" Type="Collection(graph.permission)" Nullable="false" /><Property Name="tint" Type="graph.color" /><Property Name="extras" Type="graph.bag" Nullable="false" /></EntityType>
<EntityType Name="rbacApplication" BaseType="graph.entity"><NavigationProperty Name="roleDefinitions" Type="Collection(graph.roleDefinition)" ContainsTarget="true" /></EntityType>
<EntityType Name="roleManagement"><NavigationProperty Name="directory" Type="graph.rbacApplication" ContainsTarget="true" /></EntityType>
<Action Name="getByIds" IsBound="true"><Parameter Name="bindingParameter" Type="Collection(graph.directoryObject)" Nullable="false" /><Parameter Name="ids" Type="Collection(Edm.String)" Nullable="false" /><Parameter Name="types" Type="Collection(Edm.String)" /><ReturnType Type="Collection(graph.directoryObject)" /></Action>
<EntityContainer Name="GraphService"><Singleton Name="roleManagement" Type="microsoft.graph.roleManagement" /><EntitySet Name="groups" EntityType="microsoft.graph.group" /><EntitySet Name="directoryObjects" EntityType="microsoft.graph.directoryObject" /></EntityContainer>
</Schema></edmx:DataServices></edmx:Edmx>`;

const model = parseCsdl(csdl);
const models = { "v1.0": model, beta: model };

// Parsing: aliases resolve to the namespace, inheritance is walked, operations and container are read.
assert.equal(model.types.get("microsoft.graph.user").base, "microsoft.graph.directoryObject");
assert.equal(findProperty(model, "microsoft.graph.user", "id").declaredOn, "microsoft.graph.entity");
assert.equal(findProperty(model, "microsoft.graph.roleDefinition", "rolePermissions").type, "Collection(microsoft.graph.permission)");
assert.ok(derivesFrom(model, "microsoft.graph.group", "microsoft.graph.directoryObject"));
assert.deepEqual([...model.enums.get("microsoft.graph.color").members], ["red", "blue"]);
assert.equal(model.singletons.get("roleManagement"), "microsoft.graph.roleManagement");
assert.equal(model.operations.find(operation => operation.name === "getByIds").params[1].name, "ids");

// Routes: singleton, contained navigation, key segment and bound operation resolve; unknown segments fail with a reason.
assert.equal(resolveRoute(models, "/v1.0/roleManagement/directory/roleDefinitions").type, "microsoft.graph.roleDefinition");
assert.equal(resolveRoute(models, "/v1.0/groups/{id}/transitiveMembers").type, "microsoft.graph.directoryObject");
assert.equal(resolveRoute(models, "/v1.0/directoryObjects/getByIds").operation.name, "getByIds");
assert.match(resolveRoute(models, "/v1.0/roleManagement/defender/roleDefinitions").reason, /no navigation property 'defender'/u);
assert.match(resolveRoute(models, "/v1.0/organization").reason, /neither an entity set nor a singleton/u);
assert.match(resolveRoute(models, "/v2.0/groups").reason, /unknown API version/u);

// Payloads: types, enums, nullability, derived types, open types and annotations.
const check = (typeName, value) => {
  const reports = [];
  validatePayload(model, typeName, value, "item", (kind, where, message) => reports.push({ kind, where, message }));
  return reports;
};
assert.deepEqual(check("microsoft.graph.roleDefinition", {
  "@odata.etag": "W/1",
  _defenderRbacCollector: { normalizationVersion: "1.0.0" },
  id: "r1",
  displayName: null,
  rolePermissions: [{ allowedResourceActions: ["a"] }],
  tint: "blue",
  extras: { anything: [1, 2] }
}), []);
assert.deepEqual(check("microsoft.graph.roleDefinition", { id: "r1", rolePermissions: {}, tint: "green", extras: [], unknownField: 1 }).map(report => `${report.kind}:${report.where}`), [
  "type:item/rolePermissions",
  "type:item/tint",
  "type:item/extras",
  "undeclared:item/unknownField"
]);
assert.deepEqual(check("microsoft.graph.roleDefinition", { id: "r1", rolePermissions: [{ allowedResourceActions: null }] }).map(report => report.message), [
  "null for the non-nullable Collection(Edm.String)"
]);
assert.deepEqual(check("microsoft.graph.directoryObject", { "@odata.type": "#microsoft.graph.user", id: "u1", displayName: "Ada", accountEnabled: true }), []);
assert.deepEqual(check("microsoft.graph.directoryObject", { id: "u1", displayName: "Ada" }).map(report => report.kind), ["undeclared"]);
assert.deepEqual(check("microsoft.graph.directoryObject", { "@odata.type": "#microsoft.graph.device", id: "d1" }).map(report => report.where), ["item/@odata.type"]);
assert.deepEqual(check("microsoft.graph.user", { id: "u1", accountEnabled: "yes" }).map(report => report.message), ["expected a boolean, got string"]);

// Both collectors expose the same Graph routes, read from their allowlists.
const routes = collectGraphRoutes(repoRoot);
assert.deepEqual(routes.node, routes.powershell);
assert.deepEqual(routes.node, [
  "/beta/roleManagement/defender/customAppScopes",
  "/beta/roleManagement/defender/roleAssignments",
  "/beta/roleManagement/defender/roleDefinitions",
  "/v1.0/directoryObjects/getByIds",
  "/v1.0/groups/{id}/transitiveMembers",
  "/v1.0/organization",
  "/v1.0/roleManagement/directory/roleAssignmentScheduleInstances",
  "/v1.0/roleManagement/directory/roleAssignments",
  "/v1.0/roleManagement/directory/roleDefinitions",
  "/v1.0/roleManagement/directory/roleEligibilityScheduleInstances"
]);

// Against a metadata document that lacks the Defender and PIM surface the full run fails closed.
const result = runGraphContractCheck({ models, repoRoot });
const errors = result.findings.filter(finding => finding.severity === "error");
assert.ok(errors.some(finding => finding.subject === "/beta/roleManagement/defender/roleDefinitions"));
assert.ok(errors.some(finding => finding.subject === "/v1.0/organization"));
assert.ok(errors.some(finding => finding.area === "fields" && finding.subject === "defenderRoleAssignments"));
assert.match(formatGraphContractReport(result), /Graph contract check failed with \d+ finding\(s\)\.$/u);

// Command line contract: help, invocation errors and unavailable metadata use distinct exit codes.
const cli = args => spawnSync(process.execPath, [join(repoRoot, "scripts/check-graph-contract.mjs"), ...args], { encoding: "utf8" });
// The application joins role assignments and PIM instances by this property.
assert.ok(GRAPH_COLLECTION_CONTRACT.pimActiveInstances.read.includes("roleAssignmentOriginId"));

const help = cli(["--help"]);
assert.equal(help.status, 0);
assert.match(help.stdout, /npm run graph:contract/u);
assert.equal(cli(["--unknown"]).status, 2);
assert.equal(cli(["--metadata-dir"]).status, 2);
const empty = mkdtempSync(join(tmpdir(), "graph-contract-"));
try {
  const missing = cli(["--metadata-dir", empty]);
  assert.equal(missing.status, 3);
  assert.match(missing.stderr, /metadata is unavailable/u);
} finally {
  rmSync(empty, { recursive: true, force: true });
}

console.log("graph contract check suite ok");

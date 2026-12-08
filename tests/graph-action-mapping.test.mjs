import assert from "node:assert/strict";
import {
  DEFENDER_GRAPH_ACTION_MAPPING,
  DEFENDER_GRAPH_ACTION_MAPPING_VERSION,
  GRAPH_ACTION_MAPPING_API_VERSION,
  mapGraphActions
} from "../src/domain/graph-action-mapping.mjs";

const catalog = [
  { id:"sec.data.basic", levels:["read"] },
  { id:"sec.alerts", levels:["manage"] },
  { id:"sec.response", levels:["manage"] },
  { id:"sec.live.basic", levels:["manage"] },
  { id:"sec.live.advanced", levels:["manage"] },
  { id:"sec.file.collection", levels:["manage"] },
  { id:"sec.email.quarantine", levels:["manage"] },
  { id:"sec.email.advanced", levels:["manage"] },
  { id:"posture.exception", levels:["manage"] },
  { id:"posture.remediation", levels:["manage"] },
  { id:"posture.application", levels:["manage"] },
  { id:"posture.vulnerability", levels:["read"] },
  { id:"posture.exposure", levels:["read", "manage"] },
  { id:"raw.email.metadata", levels:["read"] },
  { id:"raw.email.content", levels:["read"] },
  { id:"raw.email.alertContent", levels:["read"] },
  { id:"raw.email.quarantineContent", levels:["read"] },
  { id:"auth.authorization", levels:["read", "manage"] },
  { id:"auth.core", levels:["read", "manage"] },
  { id:"auth.detection", levels:["manage"] },
  { id:"auth.system", levels:["read", "manage"] }
];

const rolePermissions = allowedResourceActions => [{ allowedResourceActions }];

assert.equal(GRAPH_ACTION_MAPPING_API_VERSION, "3.0.0");
assert.equal(DEFENDER_GRAPH_ACTION_MAPPING_VERSION, "3.0.0");
assert.equal(DEFENDER_GRAPH_ACTION_MAPPING.version, DEFENDER_GRAPH_ACTION_MAPPING_VERSION);
assert.equal(Object.isFrozen(DEFENDER_GRAPH_ACTION_MAPPING), true);
assert.equal(Object.isFrozen(DEFENDER_GRAPH_ACTION_MAPPING.actions), true);
assert.equal(Object.keys(DEFENDER_GRAPH_ACTION_MAPPING.actions).length, 25);

const allKnown = mapGraphActions(
  rolePermissions(Object.keys(DEFENDER_GRAPH_ACTION_MAPPING.actions)),
  catalog
);
assert.equal(allKnown.apiVersion, GRAPH_ACTION_MAPPING_API_VERSION);
assert.equal(allKnown.mappingVersion, DEFENDER_GRAPH_ACTION_MAPPING_VERSION);
assert.deepEqual(allKnown.unknown, []);
assert.deepEqual(allKnown.raw, Object.keys(DEFENDER_GRAPH_ACTION_MAPPING.actions));
assert.equal(allKnown.mapped.length, 25);
assert.deepEqual(allKnown.permissions, {
  "sec.data.basic":"read",
  "raw.email.metadata":"read",
  "raw.email.content":"read",
  "raw.email.alertContent":"read",
  "raw.email.quarantineContent":"read",
  "sec.alerts":"manage",
  "sec.response":"manage",
  "sec.live.basic":"manage",
  "sec.live.advanced":"manage",
  "sec.file.collection":"manage",
  "sec.email.quarantine":"manage",
  "sec.email.advanced":"manage",
  "posture.exception":"manage",
  "posture.remediation":"manage",
  "posture.application":"manage",
  "posture.vulnerability":"read",
  "posture.exposure":"read",
  "auth.authorization":"read-manage",
  "auth.core":"read-manage",
  "auth.detection":"manage",
  "auth.system":"read-manage"
});

const caseVariant = "MICROSOFT.XDR/SECOPS/SECURITYDATA/ALERTS/MANAGE";
assert.deepEqual(mapGraphActions(rolePermissions([caseVariant]), catalog), {
  apiVersion:GRAPH_ACTION_MAPPING_API_VERSION,
  mappingVersion:DEFENDER_GRAPH_ACTION_MAPPING_VERSION,
  permissions:{ "sec.alerts":"manage" },
  unknown:[],
  raw:[caseVariant],
  mapped:[{action:caseVariant,grants:[{permissionId:"sec.alerts",level:"manage"}]}]
});

const aggregateRead = "microsoft.xdr/configuration/*/read";
const aggregateResult = mapGraphActions(rolePermissions([aggregateRead]), catalog);
assert.deepEqual(aggregateResult.permissions, {
  "auth.authorization":"read",
  "auth.core":"read",
  "auth.system":"read"
}, "a reviewed aggregate action must yield every explicitly declared local grant");
assert.deepEqual(aggregateResult.mapped, [{
  action:aggregateRead,
  grants:[
    {permissionId:"auth.authorization",level:"read"},
    {permissionId:"auth.core",level:"read"},
    {permissionId:"auth.system",level:"read"}
  ]
}]);

const collectiveActions = [
  "microsoft.xdr/secops/securitydata/*/read",
  "microsoft.xdr/secops/*/read",
  "microsoft.xdr/configuration/authorization/read",
  "microsoft.xdr/configuration/security/*/read",
  "microsoft.xdr/configuration/system/read",
  "microsoft.xdr/configuration/system/manage",
  "microsoft.xdr/configuration/*/read",
  "microsoft.xdr/secops/securitydata/basics/read"
];
const collectiveResult = mapGraphActions(rolePermissions(collectiveActions), catalog);
assert.deepEqual(collectiveResult.unknown, [], "every collective action string must be classified");
assert.equal(collectiveResult.mapped.length, collectiveActions.length);

const collectiveManageActions = [
  "microsoft.xdr/secops/securitydata/*/manage",
  "microsoft.xdr/configuration/*/manage"
];
const collectiveManageResult = mapGraphActions(rolePermissions(collectiveManageActions), catalog);
assert.deepEqual(collectiveManageResult.unknown, []);
assert.deepEqual(collectiveManageResult.permissions, {
  "sec.alerts":"manage",
  "sec.response":"manage",
  "sec.live.basic":"manage",
  "sec.live.advanced":"manage",
  "sec.file.collection":"manage",
  "sec.email.quarantine":"manage",
  "sec.email.advanced":"manage",
  "auth.authorization":"manage",
  "auth.core":"manage",
  "auth.detection":"manage",
  "auth.system":"manage"
});

const deceptiveUnknown = "  provider/prefix/microsoft.xdr/secops/securitydata/alerts/manage/suffix \r\nΔ";
const deceptiveResult = mapGraphActions(rolePermissions([deceptiveUnknown]), catalog);
assert.deepEqual(deceptiveResult.permissions, {}, "a known substring must never produce a grant");
assert.deepEqual(deceptiveResult.unknown, [deceptiveUnknown], "unknown actions must remain string-exact");

const unsupportedLocalLevel = "microsoft.xdr/secops/securitydata/alerts/manage";
const unsupportedResult = mapGraphActions(
  rolePermissions([unsupportedLocalLevel]),
  [{ id:"sec.alerts", levels:["read"] }]
);
assert.deepEqual(unsupportedResult.permissions, {}, "a local level mismatch must fail closed");
assert.deepEqual(unsupportedResult.unknown, [unsupportedLocalLevel]);

const missingLocalPermission = "microsoft.xdr/securityposture/read";
assert.deepEqual(mapGraphActions(rolePermissions([missingLocalPermission]), []).permissions, {});
assert.deepEqual(mapGraphActions(rolePermissions([missingLocalPermission]), []).unknown, [missingLocalPermission]);

const duplicateLocalDefinition = "microsoft.xdr/configuration/security/read";
const ambiguousResult = mapGraphActions(rolePermissions([duplicateLocalDefinition]), [
  { id:"auth.core", levels:["read"] },
  { id:"auth.core", levels:["read", "manage"] }
]);
assert.deepEqual(ambiguousResult.permissions, {}, "ambiguous local definitions must fail closed");
assert.deepEqual(ambiguousResult.unknown, [duplicateLocalDefinition]);

const partialGrant = mapGraphActions(rolePermissions([
  "microsoft.xdr/configuration/security/read",
  "microsoft.xdr/configuration/security/manage"
]), [{ id:"auth.core", levels:["read"] }]);
assert.deepEqual(partialGrant.permissions, { "auth.core":"read" });
assert.deepEqual(partialGrant.unknown, ["microsoft.xdr/configuration/security/manage"]);

const repeatedUnknown = "microsoft.xdr/future/action";
assert.deepEqual(
  mapGraphActions(rolePermissions([repeatedUnknown, repeatedUnknown]), catalog).unknown,
  [repeatedUnknown, repeatedUnknown],
  "the mapper must not silently deduplicate source evidence"
);

assert.deepEqual(
  mapGraphActions(rolePermissions(["__proto__", "constructor"]), catalog).unknown,
  ["__proto__", "constructor"],
  "inherited object properties must never be interpreted as mapping entries"
);

assert.deepEqual(mapGraphActions(null, catalog).permissions, {});
assert.deepEqual(mapGraphActions([{ allowedResourceActions:[null, 42, {}] }], catalog).unknown, []);

console.log("graph action mapping suite ok");

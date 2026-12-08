import assert from "node:assert/strict";
import {
  buildScenarioDiff,
  compareProjectModels,
  PROJECT_SCENARIO_DIFF_API_VERSION,
  PROJECT_SCENARIO_RESOURCE_GROUPS
} from "../src/domain/project-scenario-diff.mjs";

assert.equal(PROJECT_SCENARIO_DIFF_API_VERSION, "1.0.0");
assert.deepEqual(PROJECT_SCENARIO_RESOURCE_GROUPS, [
  "principals",
  "roles",
  "assignments",
  "scopes",
  "deviceGroups"
]);

const baseline = {
  schemaVersion: "1.1.0",
  meta: { tenantName: "Contoso" },
  principals: [
    { id: "p1", type: "group", displayName: "SOC", providerClassification: { tier: "standard" } },
    { id: "p2", type: "user", displayName: "Legacy Operator" }
  ],
  roles: [
    {
      id: "r1",
      name: "Responder",
      permissions: { alerts: "read" },
      providerExtension: { level: "legacy", evidence: { source: "graph" } },
      providerSequence: ["first", "second"],
      assignments: [{
        id: "a1",
        name: "EU response",
        principalIds: ["p1"],
        dataSources: ["office", "endpoint"],
        includeFutureSources: false,
        deviceScopes: ["US", "EU"],
        deviceScopeRefs: [{ id: "scope-object", label: "Object scope", providerMode: "v1" }],
        providerControl: { approval: "required" }
      }]
    },
    {
      id: "r2",
      name: "Retired Reader",
      permissions: { alerts: "read" },
      assignments: []
    }
  ],
  importedEntraRoles: [{
    id: "er1",
    displayName: "Directory Reader",
    permissions: { directory: "read" },
    assignments: [{
      id: "ea1",
      name: "Legacy directory assignment",
      principalIds: ["p2"],
      appScopeId: "/administrativeUnits/eu"
    }]
  }],
  deviceGroups: [
    {
      id: "dg1",
      name: "EU endpoints",
      rank: 1,
      rules: [
        { property: "tag", operator: "equals", values: ["workstation", "eu"] },
        { property: "risk", operator: "notEquals", values: ["low"] }
      ],
      accessGroupIds: ["p1"],
      providerBoundary: { version: 1 }
    },
    {
      id: "dg-old",
      name: "Legacy devices",
      rank: 2,
      rules: [],
      accessGroupIds: ["p2"]
    }
  ]
};

const scenario = {
  ...structuredClone(baseline),
  principals: [
    { id: "p1", type: "group", displayName: "SOC", providerClassification: { tier: "privileged", evidence: "reviewed" } },
    { id: "p3", type: "group", displayName: "External Response" }
  ],
  roles: [
    {
      id: "r1",
      name: "Responder",
      permissions: { alerts: "manage", liveResponse: "manage" },
      providerExtension: { level: "preview", evidence: { source: "graph" }, unknownFlag: true },
      providerSequence: ["first", "second"],
      assignments: [{
        id: "a1",
        name: "EU response",
        principalIds: ["p3", "p1"],
        dataSources: ["cloud", "endpoint", "office"],
        includeFutureSources: true,
        deviceScopes: ["Global"],
        deviceScopeRefs: [{ id: "scope-object", label: "Object scope", providerMode: "v2", unknownFlag: true }],
        providerControl: { approval: "none", providerUnknown: ["keep", "this"] }
      }]
    },
    {
      id: "r3",
      name: "Cloud Operator",
      permissions: { cloud: "manage" },
      assignments: [{
        id: "a3",
        name: "Cloud production",
        principalIds: ["p3"],
        dataSources: ["cloud"],
        cloudScopes: ["/subscriptions/production"]
      }]
    }
  ],
  importedEntraRoles: [{
    id: "er1",
    displayName: "Directory Reader",
    permissions: { directory: "read" },
    assignments: []
  }],
  deviceGroups: [
    {
      id: "dg1",
      name: "EU endpoints",
      rank: 1,
      rules: [
        { property: "risk", operator: "notEquals", values: ["low"] },
        { property: "tag", operator: "equals", values: ["eu", "workstation"] }
      ],
      accessGroupIds: ["p3", "p1"],
      isDefault: true,
      providerBoundary: { version: 2, providerUnknown: "preserved" }
    },
    {
      id: "dg2",
      name: "Cloud devices",
      rank: 2,
      rules: [{ property: "tag", operator: "equals", values: ["cloud"] }],
      accessGroupIds: ["p3"]
    }
  ]
};

const untouchedBaseline = structuredClone(baseline);
const untouchedScenario = structuredClone(scenario);
const diff = compareProjectModels(baseline, scenario);

assert.equal(diff.valid, true);
assert.equal(diff.hasChanges, true);
assert.equal(diff.risk.level, "critical");
assert.equal(diff.risk.score, 95);
assert.deepEqual(diff.summary.resources.principals, { total: 3, add: 1, remove: 1, change: 1 });
assert.deepEqual(diff.summary.resources.roles, { total: 3, add: 1, remove: 1, change: 1 });
assert.deepEqual(diff.summary.resources.assignments, { total: 3, add: 1, remove: 1, change: 1 });
assert.deepEqual(diff.summary.resources.deviceGroups, { total: 3, add: 1, remove: 1, change: 1 });
assert.ok(diff.summary.resources.scopes.add > 0);
assert.ok(diff.summary.resources.scopes.remove > 0);
assert.ok(diff.summary.resources.scopes.change > 0);

const changedRole = diff.changes.find(change => change.resourceGroup === "roles" && change.id === "r1");
assert.equal(changedRole.action, "change");
assert.ok(changedRole.changedPaths.includes("/permissions/alerts"));
assert.ok(changedRole.changedPaths.includes("/providerExtension/unknownFlag"));
assert.deepEqual(changedRole.before.providerExtension, { evidence: { source: "graph" }, level: "legacy" });
assert.deepEqual(changedRole.after.providerExtension, {
  evidence: { source: "graph" },
  level: "preview",
  unknownFlag: true
});
assert.equal(changedRole.risk.level, "critical", "permission expansion on an assigned role is critical");
assert.ok(changedRole.risk.factors.some(factor => factor.code === "unclassified-field-change"));

const changedAssignment = diff.changes.find(change => change.resourceGroup === "assignments" && change.id === "a1");
assert.equal(changedAssignment.action, "change");
assert.deepEqual(changedAssignment.after.principalIds, ["p1", "p3"]);
assert.deepEqual(changedAssignment.after.providerControl, {
  approval: "none",
  providerUnknown: ["keep", "this"]
});
assert.equal(changedAssignment.risk.level, "critical");
assert.equal(
  changedAssignment.risk.factors.find(factor => factor.code === "assignment-access-expanded")?.message,
  "Bindings of assignment targets, sources, or scopes were potentially expanded."
);
assert.ok(changedAssignment.risk.factors.some(factor => factor.code === "unclassified-field-change"));

const changedObjectScope = diff.changes.find(change => (
  change.resourceGroup === "scopes"
  && change.assignmentId === "a1"
  && change.scopeId === "scope-object"
));
assert.equal(changedObjectScope.action, "change");
assert.deepEqual(changedObjectScope.after.value, {
  id: "scope-object",
  label: "Object scope",
  providerMode: "v2",
  unknownFlag: true
});
assert.equal(
  changedObjectScope.risk.factors.find(factor => factor.code === "scope-changed")?.message,
  "A scope binding was changed. Without documented vendor semantics, this is conservatively treated as access-relevant."
);

const changedDeviceGroup = diff.changes.find(change => change.resourceGroup === "deviceGroups" && change.id === "dg1");
assert.equal(changedDeviceGroup.action, "change");
assert.deepEqual(changedDeviceGroup.after.providerBoundary, {
  providerUnknown: "preserved",
  version: 2
});
assert.equal(changedDeviceGroup.risk.level, "critical");
assert.equal(
  changedDeviceGroup.risk.factors.find(factor => factor.code === "device-group-acl-expanded")?.message,
  "The Entra access list of a device scope was changed."
);
const removedDeviceGroup = diff.changes.find(change => change.resourceGroup === "deviceGroups" && change.id === "dg-old");
assert.equal(
  removedDeviceGroup.risk.factors.find(factor => factor.code === "device-group-removed")?.message,
  "A device scope is removed and may change device assignment or the effect of its access list."
);
const addedDeviceGroup = diff.changes.find(change => change.resourceGroup === "deviceGroups" && change.id === "dg2");
assert.equal(
  addedDeviceGroup.risk.factors.find(factor => factor.code === "device-group-added")?.message,
  "A new device scope affects device assignment and portal access."
);

assert.ok(diff.affected.principals.some(item => item.id === "p3" && item.direct));
assert.ok(diff.affected.roles.some(item => item.id === "er1" && !item.direct), "a removed referenced principal reaches its unchanged Entra role");
assert.ok(diff.affected.assignments.some(item => item.id === "ea1" && item.direct));
assert.ok(diff.affected.scopes.some(item => item.scopeId === "/administrativeUnits/eu" && item.direct));
assert.ok(diff.affected.deviceGroups.some(item => item.id === "dg1" && item.direct));
assert.deepEqual(baseline, untouchedBaseline, "baseline must not be mutated");
assert.deepEqual(scenario, untouchedScenario, "scenario must not be mutated");

const reorderedScenario = structuredClone(scenario);
reorderedScenario.principals.reverse();
reorderedScenario.roles.reverse();
reorderedScenario.deviceGroups.reverse();
reorderedScenario.roles.find(role => role.id === "r1").assignments[0].principalIds.reverse();
reorderedScenario.roles.find(role => role.id === "r1").assignments[0].dataSources.reverse();
reorderedScenario.deviceGroups.find(group => group.id === "dg1").rules.reverse();
reorderedScenario.deviceGroups.find(group => group.id === "dg1").rules[1].values.reverse();
assert.deepEqual(
  compareProjectModels(baseline, reorderedScenario),
  diff,
  "entity and known-set ordering must not affect deterministic output"
);

const knownSetsReordered = structuredClone(baseline);
knownSetsReordered.principals.reverse();
knownSetsReordered.roles.reverse();
knownSetsReordered.deviceGroups.reverse();
knownSetsReordered.roles.find(role => role.id === "r1").assignments[0].dataSources.reverse();
knownSetsReordered.roles.find(role => role.id === "r1").assignments[0].deviceScopes.reverse();
knownSetsReordered.deviceGroups.find(group => group.id === "dg1").rules.reverse();
knownSetsReordered.deviceGroups.find(group => group.id === "dg1").rules[1].values.reverse();
const reorderOnly = compareProjectModels(baseline, knownSetsReordered);
assert.equal(reorderOnly.hasChanges, false);
assert.equal(reorderOnly.summary.total, 0);
assert.equal(reorderOnly.risk.level, "none");

const unknownOrderChanged = structuredClone(baseline);
unknownOrderChanged.roles.find(role => role.id === "r1").providerSequence.reverse();
const unknownOrderDiff = compareProjectModels(baseline, unknownOrderChanged);
assert.equal(unknownOrderDiff.summary.total, 1, "unknown arrays retain order semantics");
assert.deepEqual(unknownOrderDiff.changes[0].changedPaths, ["/providerSequence"]);
assert.deepEqual(unknownOrderDiff.changes[0].before.providerSequence, ["first", "second"]);
assert.deepEqual(unknownOrderDiff.changes[0].after.providerSequence, ["second", "first"]);
assert.equal(unknownOrderDiff.changes[0].risk.level, "high");

const unknownValuesBefore = structuredClone(baseline);
unknownValuesBefore.roles.find(role => role.id === "r1").providerExtension.values = ["first", "second"];
const unknownValuesAfter = structuredClone(unknownValuesBefore);
unknownValuesAfter.roles.find(role => role.id === "r1").providerExtension.values.reverse();
const unknownValuesDiff = compareProjectModels(unknownValuesBefore, unknownValuesAfter);
assert.deepEqual(
  unknownValuesDiff.changes[0].changedPaths,
  ["/providerExtension/values"],
  "a provider field named values must not inherit Device-Rule set semantics"
);

const opaqueProviderScenario = structuredClone(baseline);
opaqueProviderScenario.roles.find(role => role.id === "r1").raw = { sourceValue: "unclassified" };
const opaqueProviderDiff = compareProjectModels(baseline, opaqueProviderScenario);
assert.equal(
  opaqueProviderDiff.changes.find(change => change.resourceGroup === "roles" && change.id === "r1")
    ?.risk.factors.find(factor => factor.code === "opaque-provider-evidence-changed")?.message,
  "A technical vendor record without a functional mapping was changed. Without additional functional classification, the risk must not be rated lower."
);

assert.deepEqual(buildScenarioDiff({ baseline, scenario }), diff);

const invalidScenario = structuredClone(baseline);
invalidScenario.principals.push(structuredClone(invalidScenario.principals[0]));
const invalid = compareProjectModels(baseline, invalidScenario);
assert.equal(invalid.valid, false);
assert.ok(invalid.findings.some(item => item.code === "duplicate-identity"));
assert.throws(
  () => compareProjectModels(null, scenario),
  { name: "TypeError", message: "The baseline and the scenario must be valid project objects." }
);

console.log("project scenario diff domain tests ok");

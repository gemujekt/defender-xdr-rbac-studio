import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";

import { buildScenarioDiff } from "../src/domain/project-scenario-diff.mjs";

// The overview renders the scenario diff synchronously on the main thread.
// Before the linear rewrite, 20,000 added principals took 12-18 s (quadratic
// risk-factor aggregation and Array.shift traversal); the budget below keeps a
// wide safety margin over the current ~0.2 s while still failing any
// quadratic regression by an order of magnitude.
const PRINCIPAL_COUNT = 20_000;
const DEVICE_GROUP_COUNT = 2_000;
const ROLE_COUNT = 2_000;
const BUDGET_MS = 2_000;

const compareText = (left, right) => left < right ? -1 : left > right ? 1 : 0;

function measure(label, run) {
  run();
  const samples = [];
  for (let index = 0; index < 3; index += 1) {
    const startedAt = performance.now();
    const result = run();
    samples.push({ ms: performance.now() - startedAt, result });
  }
  samples.sort((left, right) => left.ms - right.ms);
  const median = samples[1];
  assert.ok(median.ms < BUDGET_MS, `${label}: ${median.ms.toFixed(1)} ms exceeds the ${BUDGET_MS} ms budget`);
  return median;
}

function assertSortedUnique(values, label) {
  for (let index = 1; index < values.length; index += 1) {
    assert.ok(compareText(values[index - 1], values[index]) < 0, `${label} must be sorted and free of duplicates`);
  }
}

const principals = Array.from({ length: PRINCIPAL_COUNT }, (_, index) => ({
  id: `principal-${String(index).padStart(5, "0")}`,
  type: index % 4 === 0 ? "user" : "group",
  displayName: `Principal ${index}`
}));
const deviceGroups = Array.from({ length: DEVICE_GROUP_COUNT }, (_, index) => ({
  id: `device-group-${String(index).padStart(4, "0")}`,
  name: `Device Group ${index}`,
  rank: index + 1,
  rules: [{ property: "tag", operator: "contains", values: [`scale-${index}`] }],
  accessGroupIds: [principals[(index * 7) % PRINCIPAL_COUNT].id]
}));
const project = (overrides = {}) => ({
  schemaVersion: "1.1.0",
  meta: { tenantName: "Scenario diff scale" },
  principals: [],
  roles: [],
  deviceGroups,
  importedEntraRoles: [],
  ...overrides
});

// 1. Adding the maximum number of principals (the S7 import-apply profile).
{
  const baseline = project();
  const scenario = project({ principals });
  const { ms, result } = measure("20,000 added principals", () => buildScenarioDiff({ baseline, scenario }));
  assert.equal(result.summary.actions.add, PRINCIPAL_COUNT);
  const factor = result.risk.factors.find(item => item.code === "principal-added");
  assert.equal(factor.resources.length, PRINCIPAL_COUNT);
  assertSortedUnique(factor.resources, "principal-added resources");
  assert.equal(result.affected.counts.principals, PRINCIPAL_COUNT);
  assert.equal(result.affected.counts.deviceGroups, DEVICE_GROUP_COUNT, "ACL edges must reach every device group");
  console.log(`scenario diff scale: ${PRINCIPAL_COUNT} added principals in ${ms.toFixed(1)} ms`);
}

// 2. Many roles with many assignment changes exercise the role lookup that
// formerly scanned every role once per changed assignment and scope.
{
  const roles = Array.from({ length: ROLE_COUNT }, (_, index) => ({
    id: `role-${String(index).padStart(4, "0")}`,
    name: `Role ${index}`,
    permissions: { alerts: index % 2 ? "manage" : "read" },
    assignments: [{
      id: `assignment-${index}`,
      name: `Assignment ${index}`,
      principalIds: [principals[index].id],
      deviceScopes: [deviceGroups[index % DEVICE_GROUP_COUNT].id]
    }]
  }));
  const baseline = project({ principals, roles });
  const scenario = project({
    principals,
    roles: roles.map((role, index) => ({
      ...role,
      assignments: [{
        ...role.assignments[0],
        principalIds: [principals[index].id, principals[(index + 1) % PRINCIPAL_COUNT].id],
        deviceScopes: [deviceGroups[(index + 1) % DEVICE_GROUP_COUNT].id]
      }]
    }))
  });
  const { ms, result } = measure("2,000 roles with changed assignments and scopes", () => buildScenarioDiff({ baseline, scenario }));
  assert.equal(result.summary.resources.assignments.change, ROLE_COUNT);
  assert.equal(result.summary.resources.scopes.add, ROLE_COUNT);
  assert.equal(result.summary.resources.scopes.remove, ROLE_COUNT);
  for (const factor of result.risk.factors) assertSortedUnique(factor.resources, `${factor.code} resources`);
  const expanded = result.risk.factors.find(item => item.code === "assignment-access-expanded");
  assert.equal(expanded.level, "critical", "manage roles with expanded bindings stay critical");
  assert.equal(expanded.resources.length, ROLE_COUNT);
  console.log(`scenario diff scale: ${ROLE_COUNT} roles with changed assignments in ${ms.toFixed(1)} ms`);
}

// 3. A hub principal shared by every assignment makes one node with thousands
// of neighbours; the traversal must stay linear in the number of edges.
{
  const hub = principals[0].id;
  const roles = Array.from({ length: 10 }, (_, roleIndex) => ({
    id: `hub-role-${roleIndex}`,
    name: `Hub role ${roleIndex}`,
    permissions: { alerts: "read" },
    assignments: Array.from({ length: 2_000 }, (_, index) => ({
      id: `hub-assignment-${roleIndex}-${index}`,
      name: `Hub assignment ${roleIndex}-${index}`,
      principalIds: [hub, principals[(roleIndex * 2_000 + index) % PRINCIPAL_COUNT].id]
    }))
  }));
  const baseline = project({ principals, roles });
  const scenario = project({ principals: principals.map((item, index) => index === 0 ? { ...item, displayName: "Renamed hub" } : item), roles });
  const { ms, result } = measure("hub principal with 20,000 assignment edges", () => buildScenarioDiff({ baseline, scenario }));
  assert.equal(result.summary.total, 1);
  assert.equal(result.affected.counts.assignments, 20_000);
  assert.equal(result.affected.counts.roles, 10);
  assertSortedUnique(result.affected.assignments.map(item => item.qualifiedId), "affected assignments");
  console.log(`scenario diff scale: hub traversal over 20,000 assignments in ${ms.toFixed(1)} ms`);
}

console.log("project scenario diff performance tests ok");

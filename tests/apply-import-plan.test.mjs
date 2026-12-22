import assert from "node:assert/strict";
import { applyImportPlan } from "../src/application/apply-import-plan.mjs";
import { buildImportPlan } from "../src/domain/import-review.mjs";

const current = {
  principals: [{ id: "local-p1", externalId: "source-p1", displayName: "SOC", type: "group" }],
  roles: [
    { id: "local-r1", externalId: "source-r1", name: "Analyst", assignments: [{ principalIds: ["local-p1"] }] },
    { id: "local-old", externalId: "source-old", name: "Obsolete", assignments: [] }
  ],
  deviceGroups: [{ id: "local-dg", externalId: "source-dg", name: "Tier 0", rank: 1, accessGroupIds: ["local-p1"] }],
  importedEntraRoles: []
};

const incoming = {
  principals: [{ id: "import-p1", externalId: "source-p1", displayName: "SOC", type: "group" }],
  roles: [{ id: "import-r1", externalId: "source-r1", name: "Analyst", assignments: [{ principalIds: ["import-p1"] }], description: "updated" }],
  deviceGroups: [{ id: "import-dg", externalId: "source-dg", name: "Tier 0", rank: 1, accessGroupIds: ["import-p1"] }],
  importedEntraRoles: []
};

const plan = buildImportPlan({
  current,
  incoming,
  authoritativeCollections: ["principals", "roles", "deviceGroups", "importedEntraRoles"]
});
const applied = applyImportPlan({ current, incoming, plan, authoritative: true });

assert.equal(applied.roles.length, 1);
assert.equal(applied.roles[0].id, "local-r1", "local identity must remain stable on update");
assert.equal(applied.roles[0].description, "updated");
assert.deepEqual(applied.roles[0].assignments[0].principalIds, ["local-p1"]);
assert.deepEqual(applied.deviceGroups[0].accessGroupIds, ["local-p1"]);
assert.equal(current.roles.length, 2, "application use case must not mutate the current model");
assert.equal(Object.hasOwn(applied.roles[0], "sourcePresence"), false, "imports without observation context must keep the previous model shape");

{
  const groups = { deviceGroups: [{ id: "7", name: "Servers", rank: 1, rules: ["kept"] }, { id: "8", name: "Lab", rank: 2 }] };
  const renamed = { deviceGroups: [{ id: "8", name: "Servers", rank: 1 }] };
  const result = applyImportPlan({ current: groups, incoming: renamed, plan: buildImportPlan({ current: groups, incoming: renamed }) });
  assert.deepEqual(result.deviceGroups.map(({ id, name, rank }) => [id, name, rank]), [["7", "Servers (ID 7)", null], ["8", "Servers", 1]], "a retained device group must not block the group that has its name or rank now");
  assert.deepEqual(result.deviceGroups[0].rules, ["kept"]);
  assert.equal(groups.deviceGroups[0].name, "Servers");
}

const nonAuthoritativeCurrent = {
  principals: [{ id: "retained-principal", externalId: "source-retained-principal", displayName: "Retained Principal", type: "group" }],
  roles: [{ id: "retained-role", externalId: "source-retained-role", name: "Retained Role", assignments: [{ principalIds: ["retained-principal"] }] }],
  deviceGroups: [{ id: "retained-scope", externalId: "source-retained-scope", name: "Retained Scope", accessGroupIds: ["retained-principal"] }],
  importedEntraRoles: [{ id: "retained-entra-role", externalId: "source-retained-entra-role", displayName: "Retained Entra Role" }]
};
const nonAuthoritativeIncoming = { principals: [], roles: [], deviceGroups: [], importedEntraRoles: [] };
const retainedPlan = buildImportPlan({
  current: nonAuthoritativeCurrent,
  incoming: nonAuthoritativeIncoming,
  authoritativeCollections: []
});
const hostileResolutions = new Map(
  retainedPlan.entries
    .map((entry, index) => [entry, index])
    .filter(([entry]) => entry.status === "retained")
    .map(([, index]) => [index, "incoming"])
);
const retainedApplied = applyImportPlan({
  current: nonAuthoritativeCurrent,
  incoming: nonAuthoritativeIncoming,
  plan: retainedPlan,
  resolutions: hostileResolutions,
  authoritative: true
});
assert.deepEqual(
  retainedApplied,
  nonAuthoritativeCurrent,
  "non-authoritative absences must remain retained even with hostile incoming resolutions and unrelated global authority"
);
assert.equal(retainedPlan.counts.retained, 4);
assert.equal(retainedPlan.counts.removed, 0);

const observation = {
  observedAt: "2026-07-20T12:34:56+02:00",
  sourceName: "Live Read-only BFF",
  sourceRevision: 42,
  snapshotId: "snapshot-42"
};
const expectedObservedPresence = {
  status: "observed",
  observedAt: "2026-07-20T10:34:56.000Z",
  sourceName: "Live Read-only BFF",
  sourceRevision: 42,
  snapshotId: "snapshot-42"
};
const expectedAbsentPresence = {
  status: "absent-non-authoritative",
  observedAt: "2026-07-20T09:00:00.000Z",
  absentAt: "2026-07-20T10:34:56.000Z",
  sourceName: "Live Read-only BFF",
  sourceRevision: 42,
  snapshotId: "snapshot-42"
};
const presenceCurrent = {
  principals: [
    { id: "present-principal", externalId: "source-present-principal", displayName: "Present Principal", type: "group" },
    {
      id: "absent-principal",
      externalId: "source-absent-principal",
      displayName: "Absent Principal",
      type: "group",
      sourcePresence: { status: "observed", observedAt: "2026-07-20T09:00:00.000Z", sourceRevision: 41 }
    }
  ],
  roles: [{ id: "present-role", externalId: "source-present-role", name: "Present Role", description: "before", assignments: [] }],
  deviceGroups: [{ id: "present-scope", externalId: "source-present-scope", name: "Present Scope", accessGroupIds: ["present-principal"] }],
  importedEntraRoles: []
};
const presenceIncoming = {
  principals: [{ id: "incoming-present-principal", externalId: "source-present-principal", displayName: "Present Principal", type: "group" }],
  roles: [{ id: "incoming-present-role", externalId: "source-present-role", name: "Present Role", description: "after", assignments: [] }],
  deviceGroups: [{ id: "incoming-present-scope", externalId: "source-present-scope", name: "Present Scope", accessGroupIds: ["incoming-present-principal"] }],
  importedEntraRoles: [{
    id: "incoming-entra-role",
    externalId: "source-entra-role",
    displayName: "New Entra Role",
    sourcePresence: { status: "absent-non-authoritative", sourceName: "untrusted incoming metadata" }
  }]
};
const presencePlan = buildImportPlan({ current: presenceCurrent, incoming: presenceIncoming });
const presenceApplied = applyImportPlan({
  current: presenceCurrent,
  incoming: presenceIncoming,
  plan: presencePlan,
  observation
});
assert.deepEqual(presenceApplied.principals.find(item => item.id === "present-principal")?.sourcePresence, expectedObservedPresence);
assert.deepEqual(presenceApplied.principals.find(item => item.id === "absent-principal")?.sourcePresence, expectedAbsentPresence);
assert.deepEqual(presenceApplied.roles[0].sourcePresence, expectedObservedPresence);
assert.equal(presenceApplied.roles[0].description, "after");
assert.deepEqual(presenceApplied.deviceGroups[0].sourcePresence, expectedObservedPresence);
assert.deepEqual(presenceApplied.importedEntraRoles[0].sourcePresence, expectedObservedPresence, "locally derived presence must replace incoming presence metadata");
assert.equal(Object.hasOwn(presenceCurrent.principals[0], "sourcePresence"), false, "presence marking must not mutate the current model");

const withoutPresence = item => {
  const next = structuredClone(item);
  delete next.sourcePresence;
  return next;
};
const followUpIncoming = {
  principals: presenceApplied.principals.filter(item => item.id !== "absent-principal").map(withoutPresence),
  roles: presenceApplied.roles.map(withoutPresence),
  deviceGroups: presenceApplied.deviceGroups.map(withoutPresence),
  importedEntraRoles: presenceApplied.importedEntraRoles.map(withoutPresence)
};
const followUpPlan = buildImportPlan({ current: presenceApplied, incoming: followUpIncoming });
assert.equal(followUpPlan.counts.updated, 0, "presence metadata must not manufacture updates on a subsequent refresh");
assert.equal(followUpPlan.counts.retained, 1);
assert.equal(followUpPlan.entries.find(entry => entry.displayName === "Present Principal")?.status, "unchanged");
assert.equal(followUpPlan.entries.find(entry => entry.displayName === "Present Role")?.status, "unchanged");
assert.equal(followUpPlan.entries.find(entry => entry.displayName === "Present Scope")?.status, "unchanged");

const reappearedIncoming = {
  ...followUpIncoming,
  principals: [
    ...followUpIncoming.principals,
    { id: "incoming-absent-principal", externalId: "source-absent-principal", displayName: "Absent Principal", type: "group" }
  ]
};
const reappearedPlan = buildImportPlan({ current: presenceApplied, incoming: reappearedIncoming });
assert.equal(reappearedPlan.entries.find(entry => entry.displayName === "Absent Principal")?.status, "unchanged");
const reappearedApplied = applyImportPlan({
  current: presenceApplied,
  incoming: reappearedIncoming,
  plan: reappearedPlan,
  observation: { ...observation, observedAt: "2026-07-20T13:00:00.000Z", sourceRevision: 43, snapshotId: "snapshot-43" }
});
assert.deepEqual(reappearedApplied.principals.find(item => item.id === "absent-principal")?.sourcePresence, {
  status: "observed",
  observedAt: "2026-07-20T13:00:00.000Z",
  sourceName: "Live Read-only BFF",
  sourceRevision: 43,
  snapshotId: "snapshot-43"
});

assert.throws(
  () => applyImportPlan({ current: presenceCurrent, incoming: presenceIncoming, plan: presencePlan, observation: { observedAt: "not-a-date" } }),
  /observation\.observedAt must be a valid timestamp/
);
assert.throws(
  () => applyImportPlan({ current: presenceCurrent, incoming: presenceIncoming, plan: presencePlan, observation: { accessToken: "never persist" } }),
  /observation contains unsupported field accessToken/
);

// The same content captured later is no change, but its evidence is renewed.
{
  const capturedRole = (id, capturedAt, extra = {}) => ({
    id, externalId: "source-role", name: "SOC", provenance: { capturedAt }, ...extra,
    assignments: [{ id: "as-1", principalIds: [], sourceRecord: { capturedAt } }]
  });
  const stored = { principals: [], deviceGroups: [], importedEntraRoles: [], roles: [capturedRole("local-role", "2026-01-01T00:00:00.000Z", { createdAt: "2026-01-01T00:00:00.000Z" })] };
  const later = { roles: [capturedRole("source-role", "2026-01-02T00:00:00.000Z", { createdAt: "2026-01-02T00:00:00.000Z", sourcePresence: { status: "untrusted" } })] };
  const laterPlan = buildImportPlan({ current: stored, incoming: later });
  assert.equal(laterPlan.counts.unchanged, 1);
  const [role] = applyImportPlan({ current: stored, incoming: later, plan: laterPlan }).roles;
  assert.equal(role.id, "local-role");
  assert.equal(role.createdAt, "2026-01-01T00:00:00.000Z");
  assert.equal(role.provenance.capturedAt, "2026-01-02T00:00:00.000Z");
  assert.equal(role.assignments[0].sourceRecord.capturedAt, "2026-01-02T00:00:00.000Z");
  assert.equal(Object.hasOwn(role, "sourcePresence"), false);
}

console.log("apply import plan tests ok");

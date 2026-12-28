import assert from "node:assert/strict";
import { applyImportPlan, matchResolution } from "../src/application/apply-import-plan.mjs";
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

// A name without an ID that several targets have: the decision names the target,
// and without a target the reference stays visible as an unresolved one.
{
  const twins = { principals: [{ id: "a", externalId: "ext-a", displayName: "Anna Berger", type: "user" }, { id: "b", externalId: "ext-b", displayName: "Anna Berger", type: "user" }], roles: [] };
  const named = { principals: [{ id: "csv-1", displayName: "Anna Berger", type: "group", unresolved: true }], roles: [{ id: "r", name: "Admin", assignments: [{ id: "as", principalIds: ["csv-1"] }] }] };
  const twinPlan = buildImportPlan({ current: twins, incoming: named });
  assert.deepEqual(twinPlan.entries[0].matchIndexes, [0, 1]);
  const decide = resolution => applyImportPlan({ current: twins, incoming: named, plan: twinPlan, resolutions: new Map([[0, resolution]]) });
  const matched = decide("match:1");
  assert.deepEqual(matched.principals, twins.principals, "the chosen target keeps its own data");
  assert.deepEqual(matched.roles[0].assignments[0].principalIds, ["b"]);
  for (const resolution of ["existing", "match:7"]) {
    const kept = decide(resolution);
    assert.deepEqual(kept.principals.map(item => [item.id, item.unresolved === true]), [["a", false], ["b", false], ["unresolved-csv-1", true]], resolution);
    assert.deepEqual(kept.roles[0].assignments[0].principalIds, ["unresolved-csv-1"]);
  }
  const single = buildImportPlan({ current: { principals: [twins.principals[0]] }, incoming: named, collections: ["principals"] });
  assert.deepEqual([single.entries[0].status, single.entries[0].currentIndex, single.entries[0].matchIndexes], ["conflict", null, [0]], "an unresolved name never replaces the only target with this name");
}

// Two existing targets fit the imported one: the references follow the choice.
{
  const twins = { principals: [{ id: "p1", externalId: "e1", displayName: "Anna Berger", type: "user" }, { id: "p2", externalId: "e2", displayName: "Anna Berger", type: "user" }], roles: [], deviceGroups: [], importedEntraRoles: [] };
  const file = { principals: [{ id: "col-1", displayName: "Anna Berger", type: "user" }], roles: [{ id: "r", name: "Colleague role", assignments: [{ id: "a", principalIds: ["col-1"] }] }], deviceGroups: [], importedEntraRoles: [] };
  const twinPlan = buildImportPlan({ current: twins, incoming: file }), conflict = twinPlan.entries.findIndex(entry => entry.reason === "multiple-matches");
  const applyWith = (resolution, incoming = file) => applyImportPlan({ current: twins, incoming, plan: buildImportPlan({ current: twins, incoming }), resolutions: new Map(resolution ? [[conflict, resolution]] : []) });
  const targets = model => model.roles[0].assignments[0].principalIds;

  assert.deepEqual(twinPlan.entries[conflict].matchIndexes, [0, 1]);
  assert.deepEqual(targets(applyWith(matchResolution(1))), ["p2"]);
  assert.equal(applyWith(matchResolution(1)).principals.length, 2);
  assert.deepEqual(targets(applyWith("incoming")), ["col-1"]);
  for (const resolution of ["existing", undefined, matchResolution(7)]) {
    const kept = applyWith(resolution), [id] = targets(kept), placeholder = kept.principals.find(principal => principal.id === id);
    assert.deepEqual([placeholder?.unresolved, placeholder?.type, placeholder?.displayName], [true, "user", "Unresolved assignment target: Anna Berger"], "no reference may point to a target that does not exist");
    assert.equal(kept.principals.length, 3);
  }
  assert.equal(applyWith("existing", { ...file, roles: [] }).principals.length, 2, "without a reference no placeholder is needed");

  // The imported IDs can point to different existing targets.
  const crossed = structuredClone(file);
  crossed.principals[0] = { id: "p1", externalId: "e2", displayName: "Anna Berger", type: "group" };
  crossed.roles = [];
  crossed.deviceGroups = [{ id: "g", name: "Servers", accessGroupIds: ["p1", "e2"] }];
  const crossedModel = applyWith("existing", crossed), references = crossedModel.deviceGroups[0].accessGroupIds;
  assert.deepEqual(references, ["unresolved-e2", "unresolved-e2"]);
  assert.equal(crossedModel.principals.at(-1).id, "unresolved-e2");
}

// An older data state cannot show that an object went missing before it was last seen.
{
  const seen = { principals: [], roles: [{ id: "r", externalId: "r", name: "Newer role", assignments: [], sourcePresence: { status: "observed", observedAt: "2026-07-20T09:30:00.000Z" } }], deviceGroups: [], importedEntraRoles: [] }, empty = { principals: [], roles: [], deviceGroups: [], importedEntraRoles: [] };
  const presenceAt = observedAt => applyImportPlan({ current: seen, incoming: empty, plan: buildImportPlan({ current: seen, incoming: empty }), observation: { observedAt, sourceName: "export.json" } }).roles[0].sourcePresence;
  assert.deepEqual(presenceAt("2026-05-20T09:30:00.000Z"), { status: "absent-non-authoritative", observedAt: "2026-07-20T09:30:00.000Z", sourceName: "export.json" });
  assert.equal(presenceAt("2026-07-21T09:30:00.000Z").absentAt, "2026-07-21T09:30:00.000Z");
}

// A role without an ID that has the name of several existing roles.
{
  const soc = (id, externalId, extra = {}) => ({ id, externalId, name: "SOC", permissions: {}, assignments: [], ...extra });
  const current = { principals: [], roles: [soc("s1", "e1"), soc("s2", "e2"), { id: "s3", name: "SOC (imported)", permissions: {}, assignments: [] }] };
  const incoming = { roles: [{ id: "csv-1", name: "SOC", permissions: { "sec.alerts": "manage" }, assignments: [{ id: "a", principalIds: [] }] }] };
  const socPlan = buildImportPlan({ current, incoming, collections: ["roles"] }), [entry] = socPlan.entries;
  assert.deepEqual([entry.reason, entry.matchIndexes, entry.separateName], ["multiple-matches", [0, 1], "SOC (imported 2)"]);
  const decide = resolution => applyImportPlan({ current, incoming, plan: socPlan, resolutions: new Map([[0, resolution]]) }).roles.map(role => [role.id, role.externalId, role.name, role.assignments.length]);
  const untouched = current.roles.map(role => [role.id, role.externalId, role.name, 0]);
  assert.deepEqual(decide("existing"), untouched);
  assert.deepEqual(decide(matchResolution(1)), [untouched[0], ["s2", "e2", "SOC", 1], untouched[2]], "the chosen role keeps its IDs");
  assert.deepEqual(decide("incoming"), [...untouched, ["csv-1", undefined, "SOC (imported 2)", 1]]);
}
{
  const current = { roles: [{ id: "s1", externalId: "e1", name: "SOC", assignments: [] }] }, incoming = { roles: [{ id: "csv-1", name: "SOC", assignments: [{ id: "a", principalIds: [] }] }] };
  const [role] = applyImportPlan({ current, incoming, plan: buildImportPlan({ current, incoming, collections: ["roles"] }), resolutions: new Map([[0, "incoming"]]) }).roles;
  assert.deepEqual([role.id, role.externalId, role.assignments.length], ["s1", "e1", 1], "a file without the source ID does not remove it");
}

// Two records of a file share the name of one local record without an ID. Only
// one of them can be meant; the other one must not overwrite it.
{
  const local = { principals: [], roles: [{ id: "local", name: "SOC", permissions: {}, assignments: [] }], deviceGroups: [], importedEntraRoles: [] };
  const file = { ...local, roles: [{ id: "a", externalId: "id-a", name: "SOC", permissions: { "sec.alerts": "manage" }, assignments: [] }, { id: "b", externalId: "id-b", name: "SOC", permissions: { "sec.response": "manage" }, assignments: [] }] };
  const plan = buildImportPlan({ current: local, incoming: file });
  const accepted = applyImportPlan({ current: local, incoming: file, plan, resolutions: new Map(plan.entries.map((entry, index) => [index, "incoming"])) });
  assert.deepEqual(accepted.roles.map(role => [role.name, Object.keys(role.permissions)[0]]), [["SOC", "sec.alerts"], ["SOC", "sec.response"]]);
  // Next to a role without an ID the same name would be ambiguous.
  const kept = applyImportPlan({ current: local, incoming: file, plan, resolutions: new Map([[0, "existing"], [1, "incoming"]]) });
  assert.deepEqual(kept.roles.map(role => [role.id, role.name]), [["local", "SOC"], ["b", "SOC (imported)"]]);
}

console.log("apply import plan tests ok");

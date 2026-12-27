import assert from "node:assert/strict";

import { exploreEffectiveAccess } from "../src/domain/effective-access-explorer.mjs";
import { buildProjectChangeReport } from "../src/domain/project-change-report.mjs";

const T1 = "2026-12-01T12:00:00.000Z", T2 = "2026-12-24T12:00:00.000Z";
const ALL = ["defenderRoleDefinitions", "defenderRoleAssignments", "principals", "entraRoleDefinitions", "entraRoleAssignments", "pimActiveInstances", "pimEligibleInstances", "groupMemberships", "deviceGroupObservations"];
const user = (id, extra = {}) => ({ id, externalId: `x-${id}`, type: "user", displayName: id.toUpperCase(), ...extra });
const group = (id, extra = {}) => ({ id, externalId: `x-${id}`, type: "group", displayName: id.toUpperCase(), ...extra });
const edge = (memberId, groupId) => ({ memberId, groupId, relationship: "transitive", provenance: { source: "test", evidenceId: `${memberId}-${groupId}` } });
const assignment = (id, principalIds, extra = {}) => ({
  id, externalId: `x-${id}`, name: `Assignment ${id}`, assignmentType: "unified", principalIds, dataSources: ["endpoint"], includeFutureSources: false,
  dataCollections: [], deviceScopes: [], identityScopes: [], cloudScopes: [], validFrom: null, validTo: null, reviewRequired: false, ...extra
});
const role = (id, permissions, assignments, extra = {}) => ({ id, externalId: `x-${id}`, source: "unified", kind: "graph-beta", name: `Role ${id}`, permissions, assignments, unknownResourceActions: [], ...extra });

function side(asOf, { collections = ALL, edges = [], ...project }) {
  return {
    asOf, membershipEdges: edges, membershipComplete: collections.includes("groupMemberships"),
    project: {
      schemaVersion: "1.1.0", meta: { mode: "snapshot-readonly", tenantId: "t" },
      sync: { mode: "file", status: "complete", lastUpdatedAt: asOf }, workloads: { endpoint: { active: true, status: "active" }, office: { active: true, status: "active" } },
      principals: [], roles: [], importedEntraRoles: [], deviceGroups: [],
      graphImports: { evidence: { snapshot: { sources: [{ id: "s", status: "complete", errors: [], collections }] } } }, ...project
    }
  };
}
const report = (before, after) => buildProjectChangeReport({ before: side(T1, before), after: side(T2, after) });
const person = (result, id) => result.people.find(item => item.id === id);
const items = (result, id) => (person(result, id)?.items || []).map(item => [item.direction, item.causes.map(cause => cause.code), item.permissions.map(permission => permission.id)]);

const base = () => ({
  principals: [user("ada"), user("ben"), group("soc"), group("ir")],
  roles: [role("r1", { "sec.alerts": "read", "sec.response": "manage" }, [assignment("a1", ["soc"])]), role("r2", { "sec.live.basic": "manage" }, [assignment("a2", ["ir"])])],
  edges: [edge("ada", "soc"), edge("ben", "ir")],
  deviceGroups: [{ id: "d1", name: "Servers", rank: 1, rules: [], accessGroupIds: ["soc"] }]
});

// 1. Same content, new export: nothing changed.
{
  const next = base();
  next.principals.reverse(); next.roles.reverse();
  next.roles.forEach(item => { item.updatedAt = T2; item.raw = { exportedAt: T2 }; item.sourcePresence = { status: "observed", observedAt: T2 }; });
  next.deviceGroups[0].deviceCount = 99;
  const result = report(base(), next);
  assert.equal(result.hasChanges, false);
  assert.deepEqual([result.people, result.objects, result.limits], [[], [], []]);
}

// 2. Every cause, in both directions.
const variants = {
  "membership": model => { model.edges.push(edge("ben", "soc")); return ["ben", "membership", ["sec.alerts", "sec.response"]]; },
  "assignment": model => { model.roles[1].assignments.push(assignment("a3", ["soc"])); return ["ada", "assignment", ["sec.live.basic"]]; },
  "target": model => { model.roles[1].assignments[0].principalIds.push("ada"); return ["ada", "target", ["sec.live.basic"]]; },
  "role-permission": model => { model.roles[0].permissions["posture.vulnerability"] = "read"; return ["ada", "role-permission", ["posture.vulnerability"]]; },
  "role": model => { model.roles.push(role("r3", { "auth.core": "manage" }, [assignment("a9", ["soc"])])); return ["ada", "role", ["auth.core"]]; }
};
for (const [name, change] of Object.entries(variants)) {
  const next = base(), [id, cause, permissions] = change(next);
  const forward = report(base(), next), backward = report(next, base());
  assert.deepEqual(items(forward, id)[0], ["gained", [`${cause}-added`], permissions], `${name} added`);
  assert.deepEqual(items(backward, id)[0], ["lost", [`${cause}-removed`], permissions], `${name} removed`);
  assert.deepEqual([forward, backward].map(result => items(result, id).slice(1).map(item => item[0])), name === "membership" ? [["device-scope-gained"], ["device-scope-lost"]] : [[], []], `${name}: the new group is also on the access list of a device scope`);
  assert.equal(person(forward, id).effect, "more");
  assert.equal(person(backward, id).effect, "less");
  assert.deepEqual([forward.summary.people.more, backward.summary.people.less], [1, 1], name);
}
{
  const next = base(); variants.membership(next);
  const result = report(base(), next), change = result.objects.find(item => item.kind === "membership");
  assert.deepEqual([change.name, change.effect, change.details[0].added.map(item => item.name)], ["SOC", "more", ["BEN"]]);
  assert.equal(person(result, "ben").items[0].causes[0].group.name, "SOC");
}

// 3. Level changes and PIM.
{
  const next = base(); next.roles[0].permissions["sec.alerts"] = "read-manage";
  assert.deepEqual(items(report(base(), next), "ada"), [["raised", ["role-permission-added"], ["sec.alerts"]]]);
  assert.deepEqual(items(report(next, base()), "ada"), [["lowered", ["role-permission-removed"], ["sec.alerts"]]]);
}
{
  const eligible = base(), active = base();
  const entra = kind => [{ id: "e", externalId: "x-e", displayName: "Security Administrator", permissions: { "auth.core": "manage" }, unknownResourceActions: [], assignments: [{ id: kind, externalId: kind, kind, assignmentType: kind, name: "PIM", principalIds: ["ada"], directoryScopeId: "/", startDateTime: null, endDateTime: null }] }];
  eligible.importedEntraRoles = entra("pim-eligible"); active.importedEntraRoles = entra("pim-active");
  assert.deepEqual(items(report(base(), eligible), "ada"), [["eligible", ["role-added"], ["auth.core"]]]);
  assert.deepEqual(items(report(eligible, active), "ada").map(item => item[0]), ["activated"]);
  assert.deepEqual(items(report(active, eligible), "ada").map(item => item[0]), ["deactivated"]);
}

// 4. Each state is evaluated at its own time: an activation that has ended since is lost, an unchanged one is not.
{
  const limited = () => { const model = base(); model.roles[1].assignments[0].validFrom = "2026-11-01T00:00:00.000Z"; model.roles[1].assignments[0].validTo = "2026-12-10T00:00:00.000Z"; return model; };
  assert.deepEqual(items(report(limited(), limited()), "ben"), [["deactivated", ["ended"], ["sec.live.basic"]]]);
}

// 5. Two ways to the same permission: losing one of them is no loss.
{
  const both = base(); both.roles[1].assignments[0].principalIds.push("soc"); both.edges.push(edge("ada", "ir"));
  const one = base(); one.roles[1].assignments[0].principalIds.push("soc");
  assert.deepEqual(items(report(both, one), "ada"), []);
}

// 6. Scopes: removing the limit is more access, adding one is less.
{
  const limited = base(); limited.roles[0].assignments[0].deviceScopes = ["Servers"];
  const wider = report(limited, base()), narrower = report(base(), limited);
  const change = person(wider, "ada").items[0];
  assert.deepEqual([change.direction, person(wider, "ada").effect, person(narrower, "ada").effect], ["scope", "more", "less"]);
  assert.deepEqual(change.scopes, [{ dimension: "device", before: ["Servers"], after: null, added: [], removed: [], effect: "more" }], "null means: no limit");
  const other = base(); other.roles[0].assignments[0].deviceScopes = ["Servers", "Clients"];
  assert.deepEqual(person(report(limited, other), "ada").items[0].scopes[0].added, ["Clients"]);
  const sources = base(); sources.roles[0].assignments[0].dataSources = ["endpoint", "office"];
  assert.deepEqual(person(report(base(), sources), "ada").items[0].scopes.map(item => [item.dimension, item.added]), [["data-source", ["office"]]]);
}

// 7. Access lists of device scopes reach the person as well.
{
  const next = base(); next.deviceGroups[0].accessGroupIds = ["soc", "ir"];
  const result = report(base(), next);
  assert.deepEqual(person(result, "ben").items.map(item => [item.direction, item.deviceScopes.map(scope => scope.name)]), [["device-scope-gained", ["Servers"]]]);
  assert.equal(result.objects.find(item => item.kind === "device-group").effect, "more");
  const open = base(); open.deviceGroups[0].accessGroupIds = [];
  const opened = report(base(), open);
  assert.deepEqual(opened.people, [], "an opened device scope is reported once, not for every person");
  assert.deepEqual([opened.objects[0].kind, opened.objects[0].effect], ["device-group", "more"]);
}

// 8. A file import has no deletion authority: a missing role is "no longer observed", never "removed".
{
  const next = base(); next.roles[1].sourcePresence = { status: "absent-non-authoritative", absentAt: T2 };
  const result = report(base(), next);
  assert.deepEqual(items(result, "ben").map(item => item[0]), ["unobserved"]);
  assert.equal(person(result, "ben").effect, "uncertain");
  assert.deepEqual(result.objects.map(item => [item.kind, item.action]), [["role", "unobserved"]]);
  assert.deepEqual(report(next, structuredClone(next)).people, [], "an object that stays unobserved is no new change");
}

// 9. A larger or smaller export is no change of rights.
{
  const core = { ...base(), collections: ["defenderRoleDefinitions", "defenderRoleAssignments", "principals"], edges: [] };
  const full = base();
  full.importedEntraRoles = [{ id: "e", externalId: "x-e", displayName: "Security Reader", permissions: { "auth.core": "read" }, unknownResourceActions: [], assignments: [{ id: "e1", externalId: "e1", kind: "direct", name: "Direct", principalIds: ["ada"], directoryScopeId: "/" }] }];
  const first = report(core, full);
  assert.ok(first.people.length >= 2);
  assert.ok(first.people.every(item => item.effect === "uncertain" && item.items.every(change => change.direction === "first-captured")), JSON.stringify(first.people));
  assert.deepEqual(first.limits.map(item => [item.side, item.collection]).sort(), [["before", "deviceGroupObservations"], ["before", "entraRoleAssignments"], ["before", "groupMemberships"], ["before", "pimActiveInstances"], ["before", "pimEligibleInstances"]]);
  assert.deepEqual(first.summary.people, { total: 2, more: 0, less: 0, mixed: 0, uncertain: 2 });
  assert.equal(first.objects.some(item => item.kind === "membership"), false, "memberships are only compared if both states contain them");
  // A way that only the larger export can show must not colour the access that both states show.
  const extraWay = structuredClone(full), direct = structuredClone(core);
  for (const model of [extraWay, direct]) model.roles[1].assignments[0].principalIds.push("ada");
  extraWay.importedEntraRoles[0].permissions = { "sec.live.basic": "read-manage" };
  assert.deepEqual(items(report(direct, extraWay), "ada").map(item => item[0]), ["first-captured", "first-captured"], "a higher level through first captured data is no higher level");
  extraWay.importedEntraRoles[0].permissions = { "sec.live.basic": "manage" };
  assert.equal(items(report(direct, extraWay), "ada").some(item => item[0] === "scope"), false, "a second, first captured way is no new scope");
  const observed = structuredClone(full); observed.deviceGroups.push({ id: "d9", externalId: "9", name: "Observed", rank: null, rules: [], accessGroupIds: [], evidenceKind: "device-observation" });
  assert.deepEqual(report(core, observed).objects.filter(item => item.kind === "device-group").map(item => item.action), ["first-captured"]);
  assert.deepEqual(report(full, observed).objects.filter(item => item.kind === "device-group").map(item => item.action), ["added"]);
  const later = report(full, core);
  assert.ok(later.people.every(item => item.items.every(change => change.direction === "no-longer-captured")));
}

// 10. New IDs in the model, same objects in the directory.
{
  const next = base();
  const rename = id => `new-${id}`;
  next.principals.forEach(item => { item.id = rename(item.id); });
  next.edges = next.edges.map(item => edge(rename(item.memberId), rename(item.groupId)));
  next.roles.forEach(item => { item.id = rename(item.id); item.assignments.forEach(entry => { entry.id = rename(entry.id); entry.principalIds = entry.principalIds.map(rename); }); });
  next.deviceGroups[0].accessGroupIds = next.deviceGroups[0].accessGroupIds.map(rename);
  assert.equal(report(base(), next).hasChanges, false);
}

// 11. Readable object details.
{
  const next = base();
  next.roles[0].name = "Renamed"; next.roles[0].permissions = { "sec.alerts": "manage" };
  next.roles[1].assignments[0].principalIds = ["soc"]; next.deviceGroups[0].rank = 2;
  const result = report(base(), next), details = kind => result.objects.find(item => item.kind === kind).details;
  assert.deepEqual(details("role").map(item => item.field), ["name", "permissions"]);
  assert.deepEqual(details("role")[1].entries, [{ id: "sec.alerts", before: "read", after: "manage" }, { id: "sec.response", before: "manage", after: null }]);
  assert.deepEqual([details("assignment")[0].field, details("assignment")[0].added.map(item => item.name), details("assignment")[0].removed.map(item => item.name)], ["targets", ["SOC"], ["IR"]]);
  assert.deepEqual(details("device-group"), [{ field: "rank", before: 1, after: 2 }]);
  assert.deepEqual(result.objects.map(item => item.effect), ["mixed", "mixed", "neutral"]);
}

// 12. A group that is assigned but whose members are unknown is reported itself.
{
  const before = { ...base(), collections: ["defenderRoleDefinitions", "defenderRoleAssignments", "principals"], edges: [] }, after = structuredClone(before);
  after.roles[1].assignments[0].principalIds.push("soc");
  const result = report(before, after);
  assert.deepEqual(result.people.map(item => [item.id, item.type, item.items[0].direction]), [["soc", "group", "gained"]]);
  assert.deepEqual(result.limits.map(item => [item.side, item.collection]), [["both", "groupMemberships"]], "data that neither state contains is no difference, except for the missing group members");
}

{
  const before = base(), after = base();
  for (const model of [before, after]) { model.principals.push(group("empty")); model.roles.push(role("r9", { "auth.core": "read" }, [assignment("a9", ["empty"])])); }
  after.roles[2].permissions = { "auth.core": "manage" };
  const result = report(before, after);
  assert.deepEqual(result.people.map(item => [item.id, item.items[0].direction]), [["empty", "raised"]], "an assigned group without known members must not disappear from the answer");
}

// 13. Random states: the effective access of each person is the independent reference.
{
  let seed = 20261224;
  const random = limit => { seed = (seed * 1103515245 + 12345) % 2147483648; return Math.floor(seed / 65536) % limit; };
  const pick = (list, count) => [...new Set(Array.from({ length: count }, () => list[random(list.length)]))];
  const users = ["u1", "u2", "u3"], groups = ["g1", "g2", "g3"], permissions = ["p1", "p2", "p3"], levels = ["read", "manage", "read-manage"];
  const randomModel = () => ({
    principals: [...users.map(id => user(id)), ...groups.map(id => group(id))],
    roles: ["r1", "r2"].map(id => role(id, Object.fromEntries(pick(permissions, 2).map(permission => [permission, levels[random(3)]])), Array.from({ length: random(3) }, (_, index) => assignment(`${id}-${index}`, pick([...users, ...groups], 1 + random(2)), {
      ...(random(4) === 0 ? { assignmentType: "pim-eligible" } : {}), ...(random(4) === 0 ? { validTo: "2026-12-10T00:00:00.000Z" } : {}), ...(random(3) === 0 ? { deviceScopes: [["Servers", "Clients"][random(2)]] } : {})
    })))),
    edges: pick(users.flatMap(id => groups.map(groupId => `${id}|${groupId}`)), random(5)).map(pair => edge(...pair.split("|"))),
    deviceGroups: [{ id: "d1", name: "Servers", rank: 1, rules: [], accessGroupIds: pick(groups, 2) }]
  });
  const levelsOf = (state, id) => {
    const result = new Map();
    for (const path of exploreEffectiveAccess(state.project, { principalId: id, asOf: state.asOf, membershipEdges: state.membershipEdges, membershipComplete: true }).paths) {
      if (path.activity.status === "active") for (const grant of path.grants) result.set(grant.action, new Set([...(result.get(grant.action) || []), ...(grant.level === "read-manage" ? ["read", "manage"] : [grant.level])]));
    }
    return new Map([...result].map(([permission, values]) => [permission, [...values].sort().join("+")]));
  };
  const mirror = { gained: "lost", activated: "deactivated", raised: "lowered", eligible: "no-longer-eligible", scope: "scope", "device-scope-gained": "device-scope-lost" };
  const directions = (result, id) => (person(result, id)?.items || []).flatMap(item => [...item.permissions, ...item.deviceScopes].map(target => `${item.direction}:${target.id}`)).sort();
  let changes = 0;
  for (let round = 0; round < 400; round += 1) {
    const one = side(T1, randomModel()), two = side(T2, randomModel());
    const forward = buildProjectChangeReport({ before: one, after: two });
    for (const id of users) {
      const from = levelsOf(one, id), to = levelsOf(two, id), found = new Map((person(forward, id)?.items || []).flatMap(item => item.permissions.map(permission => [permission.id, item.direction])));
      for (const permission of permissions) {
        const [before, after] = [from.get(permission), to.get(permission)], direction = found.get(permission);
        if (!before && after) assert.ok(["gained", "activated"].includes(direction), `${round} ${id} ${permission}: ${direction}`);
        else if (before && !after) assert.ok(["lost", "deactivated"].includes(direction), `${round} ${id} ${permission}: ${direction}`);
        else if (before && before !== after) assert.ok(["raised", "lowered"].includes(direction), `${round} ${id} ${permission}: ${direction}`);
        else assert.ok([undefined, "scope", "eligible", "no-longer-eligible"].includes(direction), `${round} ${id} ${permission}: ${direction}`);
        if (direction) changes += 1;
      }
    }
    // The way back is the mirror image as long as both states are read at the same time.
    const same = { ...two, asOf: T1 }, there = buildProjectChangeReport({ before: one, after: same }), back = buildProjectChangeReport({ before: same, after: one });
    const reversed = Object.fromEntries(Object.entries(mirror).flatMap(([left, right]) => [[left, right], [right, left]]));
    for (const id of users) {
      const loose = value => value.replace(/^deactivated:/u, "lost:").replace(/^activated:/u, "gained:");
      assert.deepEqual(directions(there, id).map(value => { const [direction, target] = value.split(":"); return loose(`${reversed[direction]}:${target}`); }).sort(), directions(back, id).map(loose).sort(), `round ${round}: ${id}`);
    }
  }
  assert.ok(changes > 500, `only ${changes} changes were exercised`);
}

// 14. Large tenants.
{
  const people = 20_000, groups = 200;
  const model = shift => ({
    principals: [...Array.from({ length: groups }, (_, index) => group(`g${index}`)), ...Array.from({ length: people }, (_, index) => user(`u${index}`))],
    roles: Array.from({ length: 50 }, (_, index) => role(`r${index}`, { "sec.alerts": "manage", [`p${index}`]: "manage" }, [assignment(`a${index}`, [`g${index}`, `g${index + 100}`])])),
    edges: Array.from({ length: people * 3 }, (_, index) => edge(`u${index % people}`, `g${(index * 7 + Math.floor(index / people) + (index % 50 === 0 ? shift : 0)) % groups}`))
  });
  const before = model(0), after = model(3), started = process.cpuUsage(), result = report(before, after), used = process.cpuUsage(started), duration = (used.user + used.system) / 1000;
  assert.ok(result.people.length > 100);
  // Processor time, so that a busy machine does not fail the check.
  assert.ok(duration < 8_000, `comparison used ${Math.round(duration)} ms`);
  console.log(`project change report ok · ${result.people.length} of ${people} people changed in ${Math.round(duration)} ms`);
}

assert.throws(() => buildProjectChangeReport({ before: side(T1, base()) }), TypeError);

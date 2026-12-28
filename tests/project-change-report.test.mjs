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
const report = (before, after, catalog = undefined) => buildProjectChangeReport({ before: side(T1, before), after: side(T2, after), catalog });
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

// 15. The same rules as effective access: data sources, included permissions, activation.
{
  const all = ["endpoint", "office"], sources = { "sec.alerts": all, "sec.response": all, "sec.live.basic": ["endpoint"], "sec.email.advanced": ["office"], "sec.actions.hard": all, "sec.actions.soft": all, "sec.actions.query": all };
  const catalog = { permissionSources: id => sources[id] ?? null, entraMapping: () => null };
  const found = (before, after) => { const result = report(before, after, catalog); return items(result, "ada"); };

  const noEffect = base(); noEffect.roles[0].permissions["sec.email.advanced"] = "manage";
  assert.deepEqual(found(base(), noEffect), [], "a permission without a matching data source is no new access");
  const wider = base(); wider.roles[1].assignments[0].principalIds.push("ada");
  const widerOffice = structuredClone(wider); widerOffice.roles[1].assignments[0].dataSources = ["endpoint", "office"];
  assert.deepEqual(found(wider, widerOffice), [], "another data source in which the permission does not exist is no other scope");

  const hard = base(); hard.roles[0].permissions = { "sec.alerts": "read", "sec.response": "manage", "sec.actions.hard": "manage" };
  const gained = report(base(), hard, catalog);
  assert.deepEqual(person(gained, "ada").items[0].permissions.map(item => [item.id, item.impliedBy]), [["sec.actions.hard", null], ["sec.actions.query", "sec.actions.hard"], ["sec.actions.soft", "sec.actions.hard"]]);
  const soft = base(); soft.roles[0].permissions = { "sec.alerts": "read", "sec.response": "manage", "sec.actions.soft": "manage" };
  assert.deepEqual(found(soft, hard).map(item => [item[0], item[2]]), [["gained", ["sec.actions.hard"]]], "soft and query actions were possible before and still are");
  assert.deepEqual(found(hard, soft).map(item => [item[0], item[2]]), [["lost", ["sec.actions.hard"]]]);

  const both = office => { const model = base(); model.roles[0].permissions["sec.email.advanced"] = "manage"; model.roles[0].assignments[0].dataSources = ["endpoint", "office"]; model.workloads = { endpoint: { active: true, status: "active" }, office: { active: office, status: office ? "active" : "inactive" } }; return model; };
  const off = report(both(true), both(false), catalog), ada = person(off, "ada");
  assert.equal(off.hasChanges, true, "a workload that was switched off is a change");
  assert.deepEqual(ada.items.map(item => [item.direction, item.causes.map(cause => cause.code), item.permissions.map(permission => permission.id), item.scopes.map(scope => [scope.dimension, scope.removed])]),
    [["lost", ["workload-deactivated"], ["sec.email.advanced"], []], ["scope", ["workload-deactivated"], ["sec.alerts", "sec.response"], [["data-source", ["office"]]]]]);
  assert.deepEqual(ada.items[0].causes[0].dataSources, ["office"]);
  assert.equal(ada.effect, "less");
  assert.deepEqual(items(report(both(false), both(true), catalog), "ada").map(item => [item[0], item[1]]), [["gained", ["workload-activated"]], ["scope", ["workload-activated"]]]);
}

// An administrator of all devices keeps access to every device scope.
{
  const sources = { "sec.live.basic": ["endpoint"] }, levels = { "sec.live.basic": { endpoint: "manage" } };
  const catalog = { permissionSources: id => sources[id] ?? null, entraMapping: () => levels };
  const both = templateId => { const model = base(); model.importedEntraRoles = [{ id: "e", externalId: templateId, templateId, displayName: "Entra role", permissions: { "sec.live.basic": "manage" }, unknownResourceActions: [], assignments: [{ id: "e1", externalId: "e1", kind: "direct", name: "Direct", principalIds: ["ben"], directoryScopeId: "/" }] }]; return model; };
  const without = templateId => { const model = both(templateId); model.roles[1].assignments = []; return model; };
  const changes = templateId => (person(report(both(templateId), without(templateId), catalog), "ben")?.items || []).flatMap(item => item.scopes.map(scope => scope.dimension));
  assert.deepEqual(changes("194ae4cb-b126-40b2-bd5b-6091b380977d"), [], "Security Administrator");
  assert.deepEqual(changes("5f2222b1-57c3-48ba-8ad5-d4759f1fde6f"), ["device"], "Security Operator");
  // What such a role reaches on devices is not stated. This is not "no device scope".
  const operator = "5f2222b1-57c3-48ba-8ad5-d4759f1fde6f", [lost, found] = [report(both(operator), without(operator), catalog), report(without(operator), both(operator), catalog)].map(result => person(result, "ben"));
  assert.deepEqual([lost, found].map(item => item.items[0].scopes), [
    [{ dimension: "device", before: null, after: [], added: [], removed: [], effect: "uncertain", stated: false }],
    [{ dimension: "device", before: [], after: null, added: [], removed: [], effect: "uncertain", stated: false }]
  ]);
  assert.deepEqual([lost.effect, found.effect], ["uncertain", "uncertain"]);
  const narrower = both(operator); narrower.roles[1].assignments[0].deviceScopes = ["Servers"];
  assert.deepEqual(person(report(narrower, without(operator), catalog), "ben").items[0].scopes.map(scope => [scope.before, scope.after, scope.removed, scope.effect]), [[["Servers"], [], ["Servers"], "less"]]);
  // An assignment that no longer covers devices really has no device scope.
  const office = base(); office.roles[1].assignments[0].dataSources = ["office"];
  assert.deepEqual(report(base(), office, catalog).objects.find(item => item.kind === "assignment").details.filter(item => item.dimension === "device").map(item => [item.after, item.stated, item.effect]), [[[], undefined, "less"]]);
}

// 17. The evidence of each group decides, not only that of the whole source.
{
  const compare = (before, after, capturedBefore, capturedAfter, extra = {}) => buildProjectChangeReport({ before: { ...side(T1, before), capturedGroupIds: capturedBefore }, after: { ...side(T2, after), capturedGroupIds: capturedAfter, ...extra } });
  const unread = base(); unread.edges = unread.edges.filter(item => item.groupId !== "soc");
  const result = compare(base(), unread, ["soc", "ir"], ["ir"]);
  assert.deepEqual(items(result, "ada").map(item => [item[0], item[2]]), [["no-longer-captured", ["sec.alerts", "sec.response"]]], "nobody has lost anything");
  assert.deepEqual([person(result, "ada").effect, result.summary.people.less], ["uncertain", 0]);
  assert.deepEqual(result.objects.map(item => [item.kind, item.name, item.action, item.effect, item.details]), [["membership", "SOC", "no-longer-captured", "uncertain", []]]);
  assert.deepEqual(result.uncapturedGroups, { before: [], after: [{ id: "soc", name: "SOC" }] });
  const back = compare(unread, base(), ["ir"], ["soc", "ir"]);
  assert.deepEqual(items(back, "ada").map(item => item[0]), ["first-captured"]);
  assert.deepEqual(back.objects.map(item => [item.action, item.effect]), [["first-captured", "uncertain"]]);

  // Captured and empty: these people really are no longer members.
  assert.deepEqual(items(compare(base(), unread, ["soc", "ir"], ["soc", "ir"]), "ada").map(item => item[0]), ["lost"]);
  // The same for the device scopes that Ada only reaches through the group.
  const direct = model => { const next = structuredClone(model); next.roles[0].assignments[0].principalIds.push("ada"); return next; };
  const scopesOf = captured => person(compare(direct(base()), direct(unread), ["soc", "ir"], captured), "ada").items.map(item => [item.direction, item.deviceScopes.map(scope => scope.name)]);
  assert.deepEqual([scopesOf(["soc", "ir"]), scopesOf(["ir"])], [[["device-scope-lost", ["Servers"]]], [["no-longer-captured", ["Servers"]]]]);
  // The assignment is gone, so its group is no longer read. The access is lost all the same.
  const listed = base(); listed.deviceGroups = [];
  const unassigned = structuredClone(unread); unassigned.roles[0].assignments = []; unassigned.deviceGroups = [];
  const lost = compare(listed, unassigned, ["soc", "ir"], ["ir"]);
  assert.deepEqual(items(lost, "ada").map(item => [item[0], item[1]]), [["lost", ["assignment-removed"]]]);
  assert.deepEqual(lost.objects.map(item => item.kind), ["assignment"], "no statement about members that nobody read");
  // A second way that may still exist unseen leaves the loss open.
  const twoWays = base(); twoWays.roles[1].permissions = { "sec.response": "manage" }; twoWays.edges.push(edge("ada", "ir"));
  const oneUnseen = structuredClone(twoWays); oneUnseen.edges = [];
  assert.deepEqual(items(compare(twoWays, oneUnseen, ["soc", "ir"], ["soc"]), "ada").map(item => [item[0], item[2]]), [["lost", ["sec.alerts"]], ["no-longer-captured", ["sec.response"]]]);
  // An incomplete source does not question a group that was read itself.
  assert.deepEqual(items(compare(base(), unread, ["soc", "ir"], ["soc"], { membershipComplete: false }), "ada").map(item => item[0]), ["lost"]);
}

// 18. The report names where a permission applies, as effective access does.
{
  const reader = "5d6b6bb7-de71-4623-b4af-96380a352509", sources = { "sec.response": ["endpoint", "office", "cloudApps"], "sec.data.basic": ["endpoint", "office"] };
  const catalog = { permissionSources: id => sources[id] ?? null, entraMapping: () => ({ "sec.response": { office: "manage" }, "sec.data.basic": { endpoint: "read", office: "read" } }) };
  const withReader = directoryScopeId => { const model = base(); model.roles = []; model.importedEntraRoles = [{ id: "e", externalId: reader, templateId: reader, displayName: "Security Reader", permissions: { "sec.response": "manage", "sec.data.basic": "read" }, unknownResourceActions: [], assignments: [{ id: "e1", externalId: "e1", kind: "direct", name: "Direct", principalIds: ["ben"], directoryScopeId }] }]; return model; };
  const without = () => { const model = withReader("/"); model.importedEntraRoles = []; return model; };
  const permissions = directoryScopeId => person(report(without(), withReader(directoryScopeId), catalog), "ben").items[0].permissions.map(item => [item.id, item.reach.sources, item.reach.limited, item.directoryScopes]);
  assert.deepEqual(permissions("/"), [["sec.data.basic", ["endpoint", "office"], false, []], ["sec.response", ["office"], true, []]]);
  assert.deepEqual(permissions("/administrativeUnits/7").map(item => item[3]), [["/administrativeUnits/7"], ["/administrativeUnits/7"]]);
  const gone = person(report(withReader("/"), without(), catalog), "ben").items[0];
  assert.deepEqual([gone.direction, gone.permissions[1].reach.sources], ["lost", ["office"]]);
}

// 19. A state that version 0.5.0 stored: it knew neither the plural of the scope
// type nor the product prefix, so it kept technical IDs and asked for a review.
{
  const servers = "52000000-0000-4000-8000-000000000002", clients = "52000000-0000-4000-8000-000000000003";
  const stored = (rawAppScopeIds, scopeRefs, extra) => ({ id: "a1", externalId: "x-a1", assignmentType: "unified", name: "Assignment a1", principalIds: ["soc"], includeFutureSources: false, dataCollections: [], identityScopes: [], cloudScopes: [],
    deviceScopes: scopeRefs.filter(item => item.kind === "device").map(item => item.label), deviceScopeRefs: scopeRefs.filter(item => item.kind === "device"), scopeRefs, unresolvedScopeRefs: scopeRefs.filter(item => !item.resolved), reviewRequired: scopeRefs.some(item => !item.resolved), rawAppScopeIds, validFrom: null, validTo: null, ...extra });
  const model = assigned => { const result = base(); result.roles[0].assignments = [assigned]; return result; };
  const now = raw => stored(raw, [{ id: raw[0], kind: "device", label: "Production servers", raw: { id: servers, type: "DeviceGroups" }, resolved: true }, { id: raw[1], kind: "device", label: "Workstations", raw: { id: clients, type: "DeviceGroups" }, resolved: true }], { dataSources: ["endpoint", "vulnerability"] });
  const unresolved = (id, kind) => ({ id, kind, label: id, raw: null, resolved: false });
  const singular = [`/DeviceGroup/${servers}`, `/DeviceGroup/${clients}`], prefixed = singular.map(id => `/MicrosoftDefenderForEndpoint${id}`), upper = singular.map(id => id.toUpperCase());
  const stored050 = {
    "scope definitions in the plural": [singular, stored(singular, singular.map(id => unresolved(id, "device")), { dataSources: ["endpoint", "vulnerability"] })],
    "one of two known": [singular, stored(singular, [{ id: singular[0], kind: "device", label: "Production servers", raw: {}, resolved: true }, unresolved(singular[1], "device")], { dataSources: ["endpoint", "vulnerability"] })],
    "with the product name": [prefixed, stored(prefixed, prefixed.map(id => unresolved(id, "workload")), { dataSources: [] })],
    "another spelling in the new file": [singular, stored(upper, upper.map(id => unresolved(id, "device")), { dataSources: ["endpoint", "vulnerability"] })]
  };
  for (const [name, [raw, before]] of Object.entries(stored050)) for (const [direction, result] of [["forward", report(model(before), model(now(raw)))], ["back", report(model(now(raw)), model(before))]]) {
    assert.deepEqual([result.people, result.objects], [[], []], `${name}, ${direction}: nothing changed in the tenant`);
  }
  const workload = ["mde"], old = stored(workload, [unresolved("mde", "workload")], { dataSources: [] }), current = stored(workload, [{ id: "mde", kind: "workload", label: "mde", raw: null, resolved: true }], { dataSources: ["endpoint", "vulnerability"] });
  assert.deepEqual([report(model(old), model(current))].map(result => [result.people, result.objects]), [[[], []]], "a workload in another spelling");
  // The definitions that 0.5.0 kept name the scopes of its state.
  const kept = assigned => ({ ...model(assigned), graphImports: { evidence: { snapshot: { sources: [{ id: "s", status: "complete", errors: [], collections: ALL }] }, customAppScopes: [{ id: servers, type: "DeviceGroups", displayName: "Production servers" }, { id: clients, type: "DeviceGroups", displayName: "Workstations" }] } } });
  for (const [name, [raw, before]] of Object.entries(stored050)) assert.deepEqual([report(kept(before), model(now(raw))), report(kept(before), kept(before))].map(result => [result.people, result.objects]), [[[], []], [[], []]], name);
  // A real change is still one, and it has names.
  const moved = now(singular); moved.rawAppScopeIds = [singular[0]]; moved.scopeRefs.pop(); moved.deviceScopeRefs = moved.scopeRefs; moved.deviceScopes = ["Production servers"];
  const change = report(kept(stored050["scope definitions in the plural"][1]), model(moved));
  assert.deepEqual(change.objects.map(item => item.details.filter(detail => detail.field === "scope").map(detail => [detail.dimension, detail.added, detail.removed])), [[["device", [], ["Workstations"]]]]);
  assert.equal(person(change, "ada").items[0].direction, "scope");
  // Unclear on both sides stays unclear; a review that somebody finished is a change of the model.
  const open = stored050["scope definitions in the plural"][1], reviewed = { ...open, reviewRequired: false };
  assert.deepEqual(report(model(open), model(reviewed)).objects.map(item => item.details.map(detail => detail.field)), [["status"]]);
  // Two device scopes with the same name are two device scopes.
  const twin = id => stored([`/DeviceGroup/${id}`], [{ id: `/DeviceGroup/${id}`, kind: "device", label: "Servers", raw: {}, resolved: true }], { dataSources: ["endpoint"] });
  assert.deepEqual(report(model(twin("1")), model(twin("2"))).objects[0].details.map(detail => [detail.added, detail.removed]), [[["Servers (2)"], ["Servers (1)"]]]);
}

// 16. A role whose effect is not known: gained or lost is "undetermined", never silence.
{
  const withRole = (extra, permissions = {}) => { const model = base(); model.roles.push(role("later", permissions, [assignment("a7", ["ada"])], extra)); return model; };
  const undetermined = (before, after) => (person(report(before, after), "ada")?.items || []).map(item => [item.direction, item.causes.map(cause => cause.code), item.roles, item.permissions.map(permission => permission.id)]);
  const unknown = { unknownResourceActions: ["microsoft.xdr/x/y/manage"] };
  assert.deepEqual(undetermined(base(), withRole(unknown)), [["undetermined", ["role-added"], [{ id: "later", name: "Role later", reason: "unknown-actions" }], []]]);
  assert.deepEqual(undetermined(withRole(unknown), base()), [["undetermined", ["role-removed"], [{ id: "later", name: "Role later", reason: "unknown-actions" }], []]]);
  assert.equal(person(report(base(), withRole(unknown)), "ada").effect, "uncertain");
  assert.deepEqual(report(base(), withRole(unknown)).summary.people, { total: 1, more: 0, less: 0, mixed: 0, uncertain: 1 });
  assert.deepEqual(undetermined(withRole(unknown), withRole(unknown)), []);
  assert.deepEqual(undetermined(withRole(unknown), withRole({ unknownResourceActions: ["microsoft.xdr/x/y/manage", "microsoft.xdr/z/manage"] })), [["undetermined", ["role-actions-changed"], [{ id: "later", name: "Role later", reason: "unknown-actions" }], []]]);
  const mixed = undetermined(base(), withRole(unknown, { "auth.core": "read" }));
  assert.deepEqual(mixed.map(item => [item[0], item[3]]), [["gained", ["auth.core"]], ["undetermined", []]], "the known permissions of the role are still reported");
  assert.equal(person(report(base(), withRole(unknown, { "auth.core": "read" })), "ada").effect, "more");

  const entra = (templateId, extra = {}) => { const model = base(); model.importedEntraRoles = [{ id: "e", externalId: templateId, templateId, displayName: "Entra role", permissions: {}, unknownResourceActions: [], raw: { isBuiltIn: true }, assignments: [{ id: "e1", externalId: "e1", kind: "direct", name: "Direct", principalIds: ["ada"], directoryScopeId: "/" }], ...extra }]; return model; };
  assert.deepEqual(undetermined(base(), entra("892c5842-a9a6-463a-8041-72aa08ca3cf6"))[0].slice(0, 3), ["undetermined", ["role-added"], [{ id: "e", name: "Entra role", reason: "unmapped" }]], "Cloud App Security Administrator");
  assert.deepEqual(undetermined(base(), entra("own", { raw: { isBuiltIn: false } })).map(item => item[2][0].reason), ["custom"]);
  assert.deepEqual(report(base(), entra("b0f54661-2d74-4c50-afa3-1ec803f12efe")).people, [], "Billing Administrator has no effect in Defender");
  // A role that is only not observed any more is named once, with its known permissions.
  const partly = withRole(unknown, { "auth.core": "read" }), gone = structuredClone(partly); gone.roles.at(-1).sourcePresence = { status: "absent-non-authoritative", absentAt: T2 };
  assert.deepEqual(undetermined(partly, gone).map(item => [item[0], item[3]]), [["unobserved", ["auth.core"]]]);
  // A kind of data that only one state contains is no change.
  const core = { ...base(), collections: ["defenderRoleDefinitions", "defenderRoleAssignments", "principals", "groupMemberships"] };
  assert.deepEqual(undetermined(core, entra("892c5842-a9a6-463a-8041-72aa08ca3cf6")).map(item => item[0]), ["first-captured"]);
  assert.deepEqual(undetermined(entra("892c5842-a9a6-463a-8041-72aa08ca3cf6"), core).map(item => item[0]), ["no-longer-captured"]);
  // Another way to the same role is no change either.
  const twice = withRole(unknown); twice.roles.at(-1).assignments.push(assignment("a8", ["soc"]));
  assert.deepEqual(undetermined(withRole(unknown), twice), []);
}

// 13. Random states: the effective access of each person is the independent reference.
{
  let seed = 20261224;
  const random = limit => { seed = (seed * 1103515245 + 12345) % 2147483648; return Math.floor(seed / 65536) % limit; };
  const pick = (list, count) => [...new Set(Array.from({ length: count }, () => list[random(list.length)]))];
  const users = ["u1", "u2", "u3"], groups = ["g1", "g2", "g3"], permissions = ["sec.actions.hard", "sec.actions.soft", "sec.actions.query", "p1", "p2", "p3"], levels = ["read", "manage", "read-manage"];
  const randomSources = { p1: ["endpoint"], p2: ["office"], p3: ["endpoint", "office"], "sec.actions.hard": ["endpoint", "office"], "sec.actions.soft": ["endpoint", "office"], "sec.actions.query": ["endpoint", "office"] };
  const randomCatalog = { permissionSources: id => randomSources[id] ?? null, entraMapping: () => null };
  const randomModel = () => ({
    principals: [...users.map(id => user(id)), ...groups.map(id => group(id))],
    workloads: { endpoint: { active: true, status: "active" }, office: random(3) ? { active: true, status: "active" } : { active: false, status: "inactive" } },
    roles: ["r1", "r2"].map(id => role(id, Object.fromEntries(pick(permissions, 3).map(permission => [permission, levels[random(3)]])), Array.from({ length: random(3) }, (_, index) => assignment(`${id}-${index}`, pick([...users, ...groups], 1 + random(2)), {
      dataSources: [["endpoint"], ["office"], ["endpoint", "office"]][random(3)],
      ...(random(4) === 0 ? { assignmentType: "pim-eligible" } : {}), ...(random(4) === 0 ? { validTo: "2026-12-10T00:00:00.000Z" } : {}), ...(random(3) === 0 ? { deviceScopes: [["Servers", "Clients"][random(2)]] } : {})
    })))),
    edges: pick(users.flatMap(id => groups.map(groupId => `${id}|${groupId}`)), random(5)).map(pair => edge(...pair.split("|"))),
    deviceGroups: [{ id: "d1", name: "Servers", rank: 1, rules: [], accessGroupIds: pick(groups, 2) }]
  });
  const levelsOf = (state, id) => {
    const result = new Map();
    for (const path of exploreEffectiveAccess(state.project, { principalId: id, asOf: state.asOf, membershipEdges: state.membershipEdges, membershipComplete: true, catalog: randomCatalog }).paths) {
      for (const grant of path.grants) if (["confirmed", "modeled", "possible"].includes(grant.effect) && grant.applies !== "no") result.set(grant.action, new Set([...(result.get(grant.action) || []), ...(grant.level === "read-manage" ? ["read", "manage"] : [grant.level])]));
    }
    return new Map([...result].map(([permission, values]) => [permission, [...values].sort().join("+")]));
  };
  const mirror = { gained: "lost", activated: "deactivated", raised: "lowered", eligible: "no-longer-eligible", scope: "scope", "device-scope-gained": "device-scope-lost" };
  const directions = (result, id) => (person(result, id)?.items || []).flatMap(item => [...item.permissions, ...item.deviceScopes].map(target => `${item.direction}:${target.id}`)).sort();
  let changes = 0;
  for (let round = 0; round < 400; round += 1) {
    const one = side(T1, randomModel()), two = side(T2, randomModel());
    const forward = buildProjectChangeReport({ before: one, after: two, catalog: randomCatalog });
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
    const same = { ...two, asOf: T1 }, there = buildProjectChangeReport({ before: one, after: same, catalog: randomCatalog }), back = buildProjectChangeReport({ before: same, after: one, catalog: randomCatalog });
    const reversed = Object.fromEntries(Object.entries(mirror).flatMap(([left, right]) => [[left, right], [right, left]]));
    for (const id of users) {
      const loose = value => value.replace(/^deactivated:/u, "lost:").replace(/^activated:/u, "gained:");
      assert.deepEqual(directions(there, id).map(value => { const [direction, target] = value.split(":"); return loose(`${reversed[direction]}:${target}`); }).sort(), directions(back, id).map(loose).sort(), `round ${round}: ${id}`);
    }
  }
  assert.ok(changes > 500, `only ${changes} changes were exercised`);
}

// A device scope gets an access group whose members the state does not contain:
// nobody can say who reaches it, so "nobody is affected" would be wrong.
{
  const compare = (before, after, captured) => buildProjectChangeReport({ before: { ...side(T1, before), capturedGroupIds: ["soc", "ir"] }, after: { ...side(T2, after), capturedGroupIds: captured } });
  const next = base(); next.principals.push(group("late")); next.deviceGroups[0].accessGroupIds = [...next.deviceGroups[0].accessGroupIds, "late"];
  const scope = { id: next.deviceGroups[0].id, name: next.deviceGroups[0].name, groups: [{ id: "late", name: "LATE" }] };
  assert.deepEqual(compare(base(), next, ["soc", "ir"]).undeterminedDeviceScopes, [scope]);
  assert.deepEqual(compare(base(), next, ["soc", "ir", "late"]).undeterminedDeviceScopes, [], "an empty group that was read is known");
  assert.deepEqual(compare(base(), base(), ["soc", "ir"]).undeterminedDeviceScopes, []);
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

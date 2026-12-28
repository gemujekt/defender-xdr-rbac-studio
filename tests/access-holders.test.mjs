import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { ACCESS_HOLDER_STATUSES, findAccessHolders, roleReferences } from "../src/domain/access-holders.mjs";
import { exploreEffectiveAccess } from "../src/domain/effective-access-explorer.mjs";

const asOf = "2026-12-24T12:00:00.000Z";

function assignment(id, principalIds, overrides = {}) {
  return {
    id, name: `Assignment ${id}`, principalIds, dataSources: ["endpoint"], includeFutureSources: false,
    dataCollections: [], deviceScopes: [], identityScopes: [], cloudScopes: [],
    validFrom: null, validTo: null, reviewRequired: false, ...overrides
  };
}

function role(id, permissions, assignments, overrides = {}) {
  return { id, source: "unified", kind: "custom", name: `Role ${id}`, permissions, assignments, unknownResourceActions: [], ...overrides };
}

const user = (id, displayName = id) => ({ id, type: "user", displayName, upn: `${id}@example.invalid` });
const group = (id, displayName = id) => ({ id, type: "group", displayName });
const member = (memberId, groupId) => ({ memberId, groupId, relationship: "direct", provenance: { source: "test", evidenceId: `${memberId}-${groupId}` } });

function observedProject(overrides = {}) {
  return {
    schemaVersion: "1.1.0",
    meta: { tenantName: "Holders", mode: "snapshot-readonly" },
    sync: {
      mode: "file", status: "complete", sourceName: "Snapshot", lastUpdatedAt: "2026-12-24T11:00:00.000Z",
      trust: { schema: { status: "pass" }, semantics: { status: "pass" }, completeness: { status: "pass" } }
    },
    workloads: { endpoint: { active: true, status: "active" }, office: { active: true, status: "active" } },
    principals: [], roles: [], importedEntraRoles: [], deviceGroups: [], ...overrides
  };
}

// The data sources of each permission, and what the Entra roles of a test map to.
const catalogOf = (sources, entra = {}) => ({ permissionSources: id => sources[id] ?? null, entraMapping: role => entra[role.id] ?? null });
const securityAdministrator = "194ae4cb-b126-40b2-bd5b-6091b380977d", securityReader = "5d6b6bb7-de71-4623-b4af-96380a352509";
const entraRole = (id, displayName, templateId, permissions, assignments, extra = {}) => ({ id, displayName, templateId, externalId: templateId, source: "entra", permissions, unknownResourceActions: [], assignments, raw: { isBuiltIn: true }, ...extra });
const directory = (id, principalIds, extra = {}) => ({ id, name: "Directory", kind: "direct", principalIds, directoryScopeId: "/", appScopeId: null, ...extra });

const names = result => result.holders.map(holder => holder.principal.id);
const holder = (result, id) => result.holders.find(item => item.principal.id === id);

assert.deepEqual(ACCESS_HOLDER_STATUSES, ["confirmed", "modeled", "possible", "indeterminate", "inactive", "not-applicable"]);

// 1. Direct, through a group and through a nested group.
{
  const project = observedProject({
    principals: [user("ada", "Ada"), user("ben", "Ben"), user("cem", "Cem"), user("dora", "Dora"), group("soc", "SOC"), group("inner", "Inner")],
    roles: [
      role("responder", { "sec.live.advanced": "manage", "sec.alerts": "read" }, [assignment("a1", ["soc", "ada"])]),
      role("reader", { "sec.alerts": "read" }, [assignment("a2", ["dora"])])
    ]
  });
  const before = structuredClone(project);
  const result = findAccessHolders(project, {
    permissionId: "sec.live.advanced", asOf, membershipComplete: true,
    membershipEdges: [member("ben", "soc"), member("inner", "soc"), member("cem", "inner")]
  });
  assert.equal(result.valid, true);
  assert.deepEqual(names(result), ["ada", "ben", "cem"], "holders are sorted by name and never include people without the permission");
  assert.equal(holder(result, "ada").paths[0].relationship.kind, "direct");
  assert.deepEqual(holder(result, "ben").paths[0].relationship.via.map(item => item.name), ["SOC"]);
  assert.deepEqual(holder(result, "cem").paths[0].relationship.via.map(item => item.name), ["Inner", "SOC"], "the way names every group from the person to the assigned group");
  assert.ok(result.holders.every(item => item.status === "confirmed" && item.level === "manage"));
  assert.deepEqual(result.groups.map(item => [item.principal.id, item.knownMemberCount, item.memberEvidence]), [["inner", 1, "complete"], ["soc", 2, "complete"]]);
  assert.deepEqual(result.summary.holders, { active: 3, indeterminate: 0, inactive: 0, notApplicable: 0 });
  assert.deepEqual(project, before, "the search must not change the project");
}

// 2. An assigned group without known members must never look like "nobody".
{
  const project = observedProject({
    principals: [group("hidden", "Hidden members"), group("part", "Partly known"), user("eve", "Eve")],
    roles: [role("r", { "sec.alerts": "manage" }, [assignment("a1", ["hidden", "part"])])]
  });
  const result = findAccessHolders(project, { permissionId: "sec.alerts", asOf, membershipEdges: [member("eve", "part")], membershipComplete: false });
  assert.deepEqual(names(result), ["eve"]);
  assert.deepEqual(result.groups.map(item => [item.principal.id, item.knownMemberCount, item.memberEvidence]), [["hidden", 0, "none"], ["part", 1, "partial"]]);
  assert.equal(result.summary.groupsWithoutKnownMembers, 1);
  assert.equal(result.complete, false);
}

// 3. Eligible, expired and review-required assignments are not counted as active.
{
  const project = observedProject({
    principals: [user("act"), user("eli"), user("exp"), user("rev"), user("two")],
    roles: [role("r", { "sec.alerts": "manage" }, [
      assignment("act", ["act", "two"]),
      assignment("eli", ["eli", "two"], { assignmentType: "pim-eligible" }),
      assignment("exp", ["exp"], { validTo: "2026-12-01T00:00:00.000Z" }),
      assignment("rev", ["rev"], { reviewRequired: true })
    ])]
  });
  const result = findAccessHolders(project, { permissionId: "sec.alerts", asOf, membershipComplete: true });
  assert.deepEqual(result.summary.holders, { active: 2, indeterminate: 1, inactive: 2, notApplicable: 0 });
  assert.equal(holder(result, "two").status, "confirmed", "an active way outranks an eligible one");
  assert.equal(holder(result, "two").paths.length, 2);
  assert.equal(holder(result, "two").paths[0].status, "confirmed", "the strongest way comes first");
  assert.equal(holder(result, "eli").paths[0].activity.reason, "eligible-not-active");
  assert.equal(holder(result, "exp").paths[0].activity.reason, "expired");
  assert.equal(holder(result, "rev").status, "indeterminate");
}

// 4. The level filter and the strongest level of a person.
{
  const project = observedProject({
    principals: [user("read"), user("both"), user("rm")],
    roles: [
      role("r1", { "posture.exceptions": "read" }, [assignment("a1", ["read", "both"])]),
      role("r2", { "posture.exceptions": "manage" }, [assignment("a2", ["both"])]),
      role("r3", { "posture.exceptions": "read-manage" }, [assignment("a3", ["rm"])])
    ]
  });
  const any = findAccessHolders(project, { permissionId: "posture.exceptions", asOf, membershipComplete: true });
  assert.deepEqual(any.holders.map(item => [item.principal.id, item.level]), [["both", "read-manage"], ["read", "read"], ["rm", "read-manage"]]);
  const manage = findAccessHolders(project, { permissionId: "posture.exceptions", level: "manage", asOf, membershipComplete: true });
  assert.deepEqual(manage.holders.map(item => [item.principal.id, item.level]), [["both", "manage"], ["rm", "read-manage"]]);
}

// 5. A role can contain the permission while its assignment covers other data sources.
{
  const project = observedProject({
    principals: [user("mail"), user("dev"), user("open")],
    roles: [role("r", { "sec.quarantine": "manage" }, [
      assignment("a1", ["mail"], { dataSources: ["office"] }),
      assignment("a2", ["dev"], { dataSources: ["endpoint"] }),
      assignment("a3", ["open"], { dataSources: [] })
    ])]
  });
  const result = findAccessHolders(project, { permissionId: "sec.quarantine", asOf, membershipComplete: true, catalog: catalogOf({ "sec.quarantine": ["office"] }) });
  assert.equal(holder(result, "mail").status, "confirmed");
  assert.equal(holder(result, "dev").status, "not-applicable");
  assert.equal(holder(result, "open").status, "possible", "an unknown coverage must not be reported as confirmed");
  assert.deepEqual(result.summary.holders, { active: 2, indeterminate: 0, inactive: 0, notApplicable: 1 });
  assert.throws(() => findAccessHolders(project, { permissionId: "sec.quarantine", asOf, catalog: {} }), /catalog/u);
}

// 6. Device scopes: named in the assignment, by access list, open, unknown list, Entra role.
{
  const project = observedProject({
    principals: [user("named"), user("acl"), user("stranger"), user("admin"), user("mailer"), group("allowed"), group("other")],
    roles: [role("r", { "sec.live.basic": "manage", "sec.quarantine": "manage" }, [
      assignment("named", ["named"], { deviceScopes: ["Servers"] }),
      assignment("free", ["allowed", "other"]),
      assignment("mail", ["mailer"], { dataSources: ["office"] })
    ])],
    importedEntraRoles: [entraRole("entra-sa", "Security Administrator", securityAdministrator, { "sec.live.basic": "manage" }, [directory("e1", ["admin"])])],
    deviceGroups: [
      { id: "dg-servers", name: "Servers", rank: 1, rules: [], accessGroupIds: ["allowed"] },
      { id: "dg-open", name: "Ungrouped devices", rank: null, rules: [], accessGroupIds: [], isDefault: true },
      { id: "dg-observed", name: "Observed", rank: null, rules: [], accessGroupIds: [], evidenceKind: "device-observation" }
    ]
  });
  const query = { asOf, membershipComplete: true, membershipEdges: [member("acl", "allowed"), member("stranger", "other")] };
  const servers = findAccessHolders(project, { ...query, deviceGroupId: "dg-servers" });
  assert.deepEqual(servers.holders.map(item => [item.principal.id, item.paths[0].deviceRelation]), [["acl", "access-list"], ["admin", "entra-role"], ["named", "named-scope"]]);
  assert.deepEqual(holder(servers, "acl").paths[0].permissions.map(item => item.id), ["sec.live.basic", "sec.quarantine"]);
  const open = findAccessHolders(project, { ...query, deviceGroupId: "dg-open", permissionId: "sec.live.basic" });
  assert.deepEqual(open.holders.map(item => [item.principal.id, item.paths[0].deviceRelation]), [["acl", "open-access-list"], ["admin", "entra-role"], ["stranger", "open-access-list"]], "a device scope that an assignment does not name stays out");
  const observed = findAccessHolders(project, { ...query, deviceGroupId: "dg-observed" });
  assert.equal(holder(observed, "acl").paths[0].deviceRelation, "access-list-unknown");
  assert.equal(holder(observed, "acl").status, "indeterminate", "an access list that is not in the data state must not read as open or closed");
  assert.equal(holder(observed, "admin").status, "confirmed");
  assert.throws(() => findAccessHolders(project, { ...query, deviceGroupId: "missing" }), error => error.code === "device-group-not-found");
}

// 7. Roles with unmapped provider actions may contain the permission.
{
  const project = observedProject({
    principals: [user("ada")],
    roles: [role("r", { "sec.alerts": "read" }, [assignment("a1", ["ada"])], { unknownResourceActions: ["microsoft.xdr/future/read"] }), role("idle", {}, [], { unknownResourceActions: ["microsoft.xdr/other"] })]
  });
  const result = findAccessHolders(project, { permissionId: "sec.live.basic", asOf, membershipComplete: true });
  assert.deepEqual(result.holders, []);
  assert.deepEqual(result.rolesWithUnknownActions.map(item => item.id), ["r"], "only assigned roles matter");
  assert.equal(result.complete, false);
}

assert.throws(() => findAccessHolders(observedProject(), { asOf }), /permissionId/u);
assert.throws(() => findAccessHolders(observedProject(), { permissionId: "x", level: "write", asOf }), /level/u);

// 8. Both directions must agree for every identity, permission and device scope.
const fromFile = file => { const document = JSON.parse(readFileSync(file, "utf8")); return document.project || document; };
const mixedProject = observedProject({
  principals: [user("u1"), user("u2"), user("u3"), user("u4"), group("g1"), group("g2"), group("g3"), group("g4")],
  roles: [
    role("r1", { "sec.alerts": "read", "sec.live.basic": "manage", "sec.actions.hard": "manage" }, [assignment("m1", ["g1", "u2"]), assignment("m2", ["g2"], { assignmentType: "pim-eligible" }), assignment("m3", ["g3"], { deviceScopes: ["Servers"] })]),
    role("r2", { "sec.alerts": "manage" }, [assignment("m4", ["g4"], { validTo: "2026-12-01T00:00:00.000Z" }), assignment("m5", ["g1"], { reviewRequired: true }), assignment("m6", ["g2", "u4"], { dataSources: ["office"] })])
  ],
  importedEntraRoles: [{ id: "entra", displayName: "Security Reader", permissions: { "sec.alerts": "read" }, unknownResourceActions: [], assignments: [{ id: "e1", principalIds: ["g3", "u1"], directoryScopeId: "/" }] }],
  deviceGroups: [{ id: "d1", name: "Servers", rank: 1, rules: [], accessGroupIds: ["g1", "g4"] }, { id: "d2", name: "Ungrouped devices", rank: null, rules: [], accessGroupIds: [], isDefault: true }]
});
for (const [file, project, minimum] of [
  ["demo-data/01", fromFile("demo-data/01-nordlicht-werke-demo-project.json"), 20],
  ["fixture S1", fromFile("fixtures/design-partner/generated/S1-reference-analysis.project.json"), 1],
  ["mixed project", mixedProject, 20]
]) {
  const users = project.principals.filter(item => item.type === "user").map(item => item.id), groups = project.principals.filter(item => item.type === "group").map(item => item.id);
  const membershipEdges = [...users.flatMap((id, index) => groups.filter((_, position) => (position + index) % 3 === 0).map(groupId => member(id, groupId))), ...(groups[1] ? [member(groups[0], groups[1])] : [])];
  const query = { asOf, membershipEdges, membershipComplete: true };
  const permissionIds = [...new Set([...project.roles, ...(project.importedEntraRoles || [])].flatMap(item => Object.keys(item.permissions || {})).concat("sec.actions.soft", "sec.actions.query", "sec.approve.soft"))];
  const reports = new Map(project.principals.map(item => [item.id, exploreEffectiveAccess(project, { ...query, principalId: item.id })]));
  let compared = 0;
  for (const permissionId of permissionIds) {
    const result = findAccessHolders(project, { ...query, permissionId });
    for (const [principalId, report] of reports) {
      const expected = report.paths.flatMap(path => path.grants.filter(grant => grant.action === permissionId).map(grant => [path.id, grant.effect])).sort();
      const entry = [...result.holders, ...result.groups].find(item => item.principal.id === principalId);
      assert.deepEqual((entry?.paths || []).map(path => [path.id, path.effect]).sort(), expected, `${file}: ${principalId} · ${permissionId}`);
      compared += expected.length;
    }
  }
  for (const deviceGroup of project.deviceGroups) {
    const result = findAccessHolders(project, { ...query, deviceGroupId: deviceGroup.id });
    for (const [principalId, report] of reports) {
      const expected = report.paths.filter(path => path.deviceGroups.some(link => link.deviceGroup.id === deviceGroup.id) && path.grants.length).map(path => path.id).sort();
      const entry = [...result.holders, ...result.groups].find(item => item.principal.id === principalId);
      const actual = (entry?.paths || []).filter(path => ["named-scope", "access-list", "open-access-list"].includes(path.deviceRelation)).map(path => path.id).sort();
      assert.deepEqual(actual, expected, `${file}: ${principalId} · ${deviceGroup.id}`);
    }
  }
  assert.ok(compared >= minimum, `${file} must exercise a meaningful number of ways, got ${compared}`);

  // The number of permissions of a person is the number of questions “Who can
  // do this?” in which the person appears with that status.
  const endpointOnly = { permissionSources: id => id === "sec.data.basic" ? ["endpoint", "sentinel"] : ["endpoint"], entraMapping: role => Object.fromEntries(Object.entries(role.permissions || {}).map(([id, level]) => [id, { endpoint: level }])) };
  for (const catalog of [undefined, endpointOnly]) {
    const answers = permissionIds.map(permissionId => findAccessHolders(project, { ...query, permissionId, catalog }));
    for (const principal of project.principals) {
      const statuses = answers.map(result => [...result.holders, ...result.groups].find(item => item.principal.id === principal.id)?.status);
      const count = (...wanted) => statuses.filter(status => wanted.includes(status)).length;
      assert.deepEqual(exploreEffectiveAccess(project, { ...query, principalId: principal.id, catalog }).summary.permissions, {
        active: count("confirmed", "modeled", "possible"),
        indeterminate: count("indeterminate"),
        inactive: count("inactive"),
        notApplicable: count("not-applicable")
      }, `${file}: number of permissions of ${principal.id}`);
    }
  }
}

// 9. Role references of an identity: assigned directly, or only through groups.
{
  const roles = [
    role("r1", {}, [assignment("a1", ["ada", "soc"]), assignment("a2", ["soc"])]),
    role("r2", {}, [assignment("a3", ["outer"])]),
    role("r3", {}, [assignment("a4", ["empty"]), { id: "broken" }])
  ];
  const references = roleReferences(roles, [member("ada", "soc"), member("ben", "soc"), member("soc", "outer"), member("outer", "soc"), member("cem", "outer")]);
  const of = id => ({ direct: [...(references.get(id)?.direct || [])], throughGroups: [...(references.get(id)?.throughGroups || [])] });
  assert.deepEqual(of("ada"), { direct: ["r1"], throughGroups: ["r2"] }, "a role that is assigned directly is not named again for the group");
  assert.deepEqual(of("ben"), { direct: [], throughGroups: ["r1", "r2"] }, "nested groups count, and a membership cycle ends");
  assert.deepEqual(of("soc"), { direct: ["r1"], throughGroups: ["r2"] });
  assert.deepEqual(of("empty"), { direct: ["r3"], throughGroups: [] });
  assert.deepEqual(of("dora"), { direct: [], throughGroups: [] });
}

// 11. A role whose effect in Defender is not known makes the answer incomplete.
{
  const sources = { "sec.alerts": ["endpoint", "office", "cloudApps"], "sec.live.basic": ["endpoint"] };
  const permissionQuery = { permissionId: "sec.alerts", asOf, membershipComplete: true, catalog: catalogOf(sources) };
  const withRoles = (importedEntraRoles, roles = []) => observedProject({ principals: [user("jonas"), user("mara")], importedEntraRoles,
    roles: [role("responder", { "sec.alerts": "manage" }, [assignment("a1", ["jonas"])]), ...roles], deviceGroups: [{ id: "servers", name: "Servers", rank: 1, rules: [], accessGroupIds: [] }] });
  const cloudAppSecurity = assignments => entraRole("cas", "Cloud App Security Administrator", "892c5842-a9a6-463a-8041-72aa08ca3cf6", {}, assignments);

  const unmapped = findAccessHolders(withRoles([cloudAppSecurity([directory("e1", ["mara"])])]), permissionQuery);
  assert.deepEqual(names(unmapped), ["jonas"]);
  assert.equal(unmapped.complete, false, "Mara may hold the permission through a role without a mapping");
  assert.deepEqual(unmapped.rolesWithoutKnownEffect, [{ id: "cas", name: "Cloud App Security Administrator", source: "entra", reason: "unmapped", dataSources: ["cloudApps", "identity"] }]);

  const elsewhere = findAccessHolders(withRoles([cloudAppSecurity([directory("e1", ["mara"])])]), { ...permissionQuery, permissionId: "sec.live.basic" });
  assert.equal(elsewhere.complete, true, "a role for cloud applications cannot start a live response session");
  assert.deepEqual(elsewhere.rolesWithoutKnownEffect, []);
  assert.equal(findAccessHolders(withRoles([cloudAppSecurity([directory("e1", ["mara"])])]), { ...permissionQuery, permissionId: undefined, deviceGroupId: "servers" }).complete, true, "nor reach a device scope");
  assert.equal(findAccessHolders(withRoles([cloudAppSecurity([])]), permissionQuery).complete, true, "a role that nobody has does not matter");
  assert.equal(findAccessHolders(withRoles([cloudAppSecurity([directory("e1", ["mara"], { kind: "pim-active", assignmentType: "pim-active", endDateTime: "2026-12-01T00:00:00.000Z" })])]), permissionQuery).complete, true, "nor an assignment that has ended");

  // Twenty ordinary roles of a normal tenant must not raise an alarm.
  const harmless = [["b0f54661-2d74-4c50-afa3-1ec803f12efe", "Billing Administrator"], ["88d8e3e3-8f55-4a1e-953a-9b9898b8876b", "Directory Readers"], ["69091246-20e8-4a56-aa4d-066075b2a7a8", "Teams Administrator"], ["c430b396-e693-46cc-96f3-db01bf8bb62a", "Attack Simulation Administrator"]]
    .map(([templateId, name], index) => entraRole(`harmless-${index}`, name, templateId, {}, [directory(`h${index}`, ["mara"])]));
  const calm = findAccessHolders(withRoles(harmless), permissionQuery);
  assert.equal(calm.complete, true);
  assert.deepEqual([calm.rolesWithoutKnownEffect, calm.rolesNotAssessed], [[], []]);

  const newer = findAccessHolders(withRoles([entraRole("new", "Brand New Administrator", "ffffffff-0000-4000-8000-000000000001", {}, [directory("n1", ["mara"])])]), permissionQuery);
  assert.deepEqual([newer.complete, newer.rolesWithoutKnownEffect, newer.rolesNotAssessed], [true, [], [{ id: "new", name: "Brand New Administrator" }]], "a built-in role that this version does not know is named");

  const own = findAccessHolders(withRoles([entraRole("own", "Helpdesk custom", "own", {}, [directory("o1", ["mara"])], { raw: { isBuiltIn: false } }),
    entraRole("lost", "Unresolved Entra role: 7", null, {}, [directory("l1", ["mara"])], { unresolvedDefinition: true, raw: {} })],
  [role("empty", {}, [assignment("x1", ["mara"])]), role("mail", {}, [assignment("x2", ["mara"], { dataSources: ["office"] })], { unresolvedDefinition: true }), role("draft", {}, [])]), permissionQuery);
  assert.equal(own.complete, false);
  assert.deepEqual(own.rolesWithoutKnownEffect.map(item => [item.name, item.source, item.reason]), [["Helpdesk custom", "entra", "custom"], ["Role empty", "unified", "empty"], ["Role mail", "unified", "unresolved"], ["Unresolved Entra role: 7", "entra", "unresolved"]]);
  const live = findAccessHolders(withRoles([], [role("mail", {}, [assignment("x2", ["mara"], { dataSources: ["office"] })], { unresolvedDefinition: true })]), { ...permissionQuery, permissionId: "sec.live.basic" });
  assert.equal(live.complete, true, "an unresolved role for Defender for Office 365 cannot give an endpoint permission");
  const unknownAction = role("later", {}, [assignment("x3", ["mara"], { dataSources: ["office"] })], { unknownResourceActions: ["microsoft.xdr/later/manage"] });
  const ended = structuredClone(unknownAction); ended.assignments[0].validTo = "2026-12-01T00:00:00.000Z"; ended.permissions = { "posture.exposure": "read" };
  assert.deepEqual([findAccessHolders(withRoles([], [ended]), permissionQuery)].map(result => [result.rolesWithUnknownActions, result.complete]), [[[], true]], "an ended assignment gives nothing, whatever its role contains");
  assert.equal(findAccessHolders(withRoles([], [unknownAction]), permissionQuery).complete, false);
  assert.equal(findAccessHolders(withRoles([], [unknownAction]), { ...permissionQuery, permissionId: "sec.live.basic" }).complete, true);

  // Parity: what makes the person view undetermined is named in the reverse question.
  for (const imported of [[cloudAppSecurity([directory("e1", ["mara"])])], harmless, [entraRole("own", "Own", "own", {}, [directory("o1", ["mara"])], { raw: { isBuiltIn: false } })], [entraRole("new", "New", "ffffffff-0000-4000-8000-000000000001", {}, [directory("n1", ["mara"])])]]) {
    const project = withRoles(imported), decision = exploreEffectiveAccess(project, { principalId: "mara", asOf, membershipComplete: true, catalog: catalogOf(sources) }).decision.status;
    const reverse = findAccessHolders(project, permissionQuery), named = [...reverse.rolesWithoutKnownEffect, ...reverse.rolesNotAssessed].length > 0;
    assert.equal(decision, named ? "indeterminate" : "none", imported.map(item => item.displayName).join(", "));
  }
}

// Mapped roles that also work in Defender for Cloud Apps, outside the mapping.
{
  const operator = "5f2222b1-57c3-48ba-8ad5-d4759f1fde6f", sources = { "sec.alerts": ["endpoint", "cloudApps"], "sec.response": ["endpoint", "cloudApps"], "sec.live.basic": ["endpoint"], "posture.exposure": ["exposure", "cloudApps"] };
  const mapping = { op: { "sec.response": { endpoint: "manage" }, "posture.exposure": { exposure: "read" } }, soc: { "sec.response": { endpoint: "manage" } } };
  const ask = (assignments, query) => findAccessHolders(observedProject({
    principals: [user("jonas"), user("mara")], deviceGroups: [{ id: "servers", name: "Servers", rank: 1, rules: [], accessGroupIds: [] }],
    roles: [role("responder", { "sec.alerts": "manage" }, [assignment("a1", ["jonas"])])],
    importedEntraRoles: [entraRole("op", "Security Operator", operator, { "sec.response": "manage", "posture.exposure": "read" }, assignments), entraRole("soc", "Entra SOC Identity Responder", "58f930cc-fcf4-4152-852c-1d7dbf502139", { "sec.response": "manage" }, [directory("s1", ["mara"])])]
  }), { asOf, membershipComplete: true, catalog: catalogOf(sources, mapping), ...query });
  const assigned = [directory("e1", ["mara"]), directory("e2", ["jonas"])], named = [{ id: "op", name: "Security Operator" }];
  const alerts = ask(assigned, { permissionId: "sec.alerts" });
  assert.deepEqual([alerts.rolesWithCloudAppsAccess, alerts.complete, names(alerts)], [named, true, ["jonas"]], "named once, without a person and without questioning the answer");
  assert.deepEqual(ask(assigned, { permissionId: "sec.response" }).rolesWithCloudAppsAccess, [], "the mapping gives this permission, so its people are in the list");
  assert.deepEqual(ask(assigned, { permissionId: "sec.live.basic" }).rolesWithCloudAppsAccess, [], "the permission does not exist in Defender for Cloud Apps");
  assert.deepEqual([ask(assigned, { permissionId: "posture.exposure" }), ask(assigned, { permissionId: "posture.exposure", level: "manage" })].map(result => result.rolesWithCloudAppsAccess), [[], named], "the mapping only gives read access");
  assert.deepEqual(ask(assigned, { deviceGroupId: "servers", permissionId: "sec.alerts" }).rolesWithCloudAppsAccess, []);
  // Microsoft gives Security Reader and Global Reader only read access there.
  const levels = { "sec.alerts": ["manage"], "posture.exposure": ["read", "manage"] }, readers = query => findAccessHolders(observedProject({ principals: [user("mara")], importedEntraRoles: [entraRole("reader", "Security Reader", securityReader, { "raw.x": "read" }, [directory("r1", ["mara"])])] }), { asOf, membershipComplete: true, catalog: { ...catalogOf(sources, { reader: { "raw.x": { office: "read" } } }), permissionLevels: id => levels[id] ?? null }, ...query }).rolesWithCloudAppsAccess.length;
  assert.deepEqual([readers({ permissionId: "sec.alerts" }), readers({ permissionId: "posture.exposure" }), readers({ permissionId: "posture.exposure", level: "manage" })], [0, 1, 0], "a role that only reads is not named for a permission that manages");
  assert.deepEqual(ask([], { permissionId: "sec.alerts" }).rolesWithCloudAppsAccess, []);
  assert.deepEqual(ask([directory("e1", ["mara"], { kind: "pim-active", endDateTime: "2026-12-01T00:00:00.000Z" })], { permissionId: "sec.alerts" }).rolesWithCloudAppsAccess, [], "an ended assignment does not matter");
}

// A role that Microsoft lists with access in Defender for Cloud Apps also has it there.
{
  const sources = { "sec.alerts": ["endpoint", "office", "cloudApps", "sentinel"], "auth.core": ["endpoint", "office", "cloudApps"], "sec.live.basic": ["endpoint"] }, both = { endpoint: "manage", office: "manage" };
  const mapping = { ga: { "sec.alerts": both, "auth.core": both, "sec.live.basic": { endpoint: "manage" } }, ca: { "sec.alerts": { office: "manage" } }, sr: { "sec.alerts": { office: "manage" }, "auth.core": { office: "read" } }, ex: { "sec.alerts": both } };
  const project = observedProject({ workloads: { cloudApps: { active: true, status: "active" } },
    principals: [user("ga"), user("ca"), user("sr"), user("ex"), user("uni")], roles: [role("cloud", { "sec.alerts": "manage" }, [assignment("a1", ["uni"], { dataSources: ["cloudApps"] })])],
    importedEntraRoles: [entraRole("ga", "Global Administrator", "62e90394-69f5-4237-9190-012177145e10", { "sec.alerts": "manage", "auth.core": "manage", "sec.live.basic": "manage" }, [directory("e1", ["ga", "uni"])]), entraRole("sr", "Security Reader", securityReader, { "sec.alerts": "manage", "auth.core": "read" }, [directory("e2", ["sr"])]),
      entraRole("ca", "Compliance Administrator", "17315797-102d-40b4-93e0-432062caca18", { "sec.alerts": "manage" }, [directory("e4", ["ca"])]), entraRole("ex", "Exchange Administrator", "29232cdf-9323-42fd-ade2-1d097af3e4de", { "sec.alerts": "manage" }, [directory("e3", ["ex"])])]
  });
  const query = { asOf, membershipComplete: true, catalog: catalogOf(sources, mapping) }, ask = permissionId => findAccessHolders(project, { ...query, permissionId });
  const reach = (permissionId, id) => { const { sources: found, builtInSources, limited } = holder(ask(permissionId), id).reach; return [found, builtInSources, limited]; };
  assert.deepEqual(reach("sec.alerts", "ga"), [["endpoint", "office"], ["cloudApps"], true]);
  assert.deepEqual(reach("sec.alerts", "ca"), [["office"], ["cloudApps"], true], "Compliance Administrator manages alerts there");
  assert.deepEqual(reach("sec.alerts", "sr"), [["office"], [], true], "Security Reader only reads in Defender for Cloud Apps");
  assert.deepEqual(reach("auth.core", "sr"), [["office"], ["cloudApps"], true]);
  assert.deepEqual(reach("sec.alerts", "ex"), [["endpoint", "office"], [], true], "Learn does not list this role there");
  assert.deepEqual(reach("sec.live.basic", "ga"), [["endpoint"], [], false], "the permission does not exist there");
  assert.deepEqual(reach("sec.alerts", "uni"), [["cloudApps", "endpoint", "office"], [], true], "the Unified RBAC way already names it");
  const grant = exploreEffectiveAccess(project, { ...query, principalId: "ca" }).paths[0].grants[0];
  assert.deepEqual([grant.reach.sources, grant.reach.builtInSources, grant.reach.limited], [["office"], ["cloudApps"], true], "the same rule in the person view");
}

// 12. Data sources in which a permission really applies, without those that are switched off.
{
  const sources = { "sec.response": ["endpoint", "office", "identity"], "sec.email.advanced": ["office"], "auth.system": ["endpoint", "office", "identity"], "sec.live.basic": ["endpoint"] };
  const mapping = { reader: { "sec.response": { office: "manage" }, "auth.system": { office: "read-manage", identity: "read" } } };
  const project = observedProject({
    workloads: { endpoint: { active: true, status: "active" }, office: { active: false, status: "inactive" }, identity: { active: true, status: "unknown" } },
    principals: [user("jonas"), user("otto"), user("ida")],
    roles: [role("mail", { "sec.email.advanced": "manage", "sec.response": "manage" }, [assignment("a1", ["otto"], { dataSources: ["endpoint", "office"], deviceScopes: ["Servers"], identityScopes: ["corp.example"] })]),
      role("identity", { "sec.response": "manage" }, [assignment("a2", ["ida"], { dataSources: ["identity"] })])],
    importedEntraRoles: [entraRole("reader", "Security Reader", securityReader, { "sec.response": "manage", "auth.system": "read-manage" }, [directory("e1", ["jonas"])])],
    deviceGroups: [{ id: "servers", name: "Servers", rank: 1, rules: [], accessGroupIds: [] }]
  });
  const ask = (permissionId, extra = {}) => findAccessHolders(project, { permissionId, asOf, membershipComplete: true, catalog: catalogOf(sources, mapping), ...extra });
  const response = ask("sec.response");
  assert.deepEqual(holder(response, "jonas").reach, { sources: ["office"], builtInSources: [], available: 3, limited: true, inactiveSources: [], levels: { office: "manage" } }, "Security Reader: only Microsoft Defender for Office 365");
  assert.equal(holder(response, "jonas").status, "confirmed", "an Entra role does not depend on the activation of Unified RBAC");
  assert.deepEqual(holder(response, "otto").reach, { sources: ["endpoint"], builtInSources: [], available: 3, limited: true, inactiveSources: ["office"], levels: { endpoint: "manage" } });
  assert.equal(holder(response, "otto").status, "confirmed", "the remaining data source is activated");
  assert.equal(holder(response, "ida").status, "possible", "the activation of Defender for Identity is not known");
  assert.deepEqual(holder(response, "otto").paths[0].scopes.map(scope => [scope.kind, scope.name]), [["identity", "corp.example"], ["device", "Servers"]]);

  assert.deepEqual([response.inactiveSources, response.unknownActivationSources], [["office"], ["identity"]]);

  const mail = ask("sec.email.advanced");
  assert.deepEqual([holder(mail, "otto").status, holder(mail, "otto").paths[0].reach.sources, holder(mail, "otto").paths[0].reach.inactiveSources], ["inactive", [], ["office"]]);
  assert.deepEqual(mail.summary.holders, { active: 0, indeterminate: 0, inactive: 1, notApplicable: 0 });
  assert.deepEqual([mail.complete, mail.inactiveSources], [false, ["office"]], "without Unified RBAC the earlier permission model of the product decides");
  assert.deepEqual([ask("sec.live.basic").complete, ask("sec.live.basic").inactiveSources], [true, []]);

  const report = exploreEffectiveAccess(project, { principalId: "otto", asOf, membershipComplete: true, catalog: catalogOf(sources, mapping) });
  assert.deepEqual(report.paths[0].grants.map(grant => [grant.action, grant.effect, grant.reach.sources, grant.reach.inactiveSources]), [["sec.email.advanced", "inactive", [], ["office"]], ["sec.response", "confirmed", ["endpoint"], ["office"]]]);
  assert.deepEqual(report.summary.permissions, { active: 1, indeterminate: 0, inactive: 1, notApplicable: 0 });
  assert.deepEqual(report.paths[0].distinctScopes.map(scope => [scope.id ?? scope.name, scope.status]), [["endpoint", "confirmed"], ["office", "inactive"], ["servers", "confirmed"], ["corp.example", "confirmed"]]);

  // Two limited ways together can cover everything.
  const together = structuredClone(project);
  together.workloads.office = { active: true, status: "active" };
  together.roles[1].assignments[0].principalIds.push("otto");
  assert.deepEqual([holder(ask("sec.response"), "otto").reach.limited, holder(findAccessHolders(together, { permissionId: "sec.response", asOf, membershipComplete: true, catalog: catalogOf(sources, mapping) }), "otto").paths.map(path => path.reach.limited)], [true, [true, true]]);
  together.workloads.identity.status = "active";
  assert.equal(holder(findAccessHolders(together, { permissionId: "sec.response", asOf, membershipComplete: true, catalog: catalogOf(sources, mapping) }), "otto").reach.limited, false);

  // The level counts per data source.
  assert.deepEqual(holder(ask("auth.system"), "jonas").reach, { sources: ["identity", "office"], builtInSources: [], available: 3, limited: true, inactiveSources: [], levels: { identity: "read", office: "read-manage" } });
  assert.deepEqual(holder(ask("auth.system", { level: "manage" }), "jonas").reach.sources, ["office"], "Security Reader manages nothing in Defender for Identity");
}

// 13. Permissions that another permission includes.
{
  const all = ["endpoint", "office", "sentinel"], sources = { "sec.actions.hard": all, "sec.actions.soft": all, "sec.actions.query": all, "sec.approve.hard": all, "sec.approve.soft": all, "auth.authorization": all, "sec.data.basic": all };
  const project = observedProject({
    workloads: { endpoint: { active: true, status: "active" }, sentinel: { active: true, status: "active" } },
    principals: [user("hard"), user("soft"), user("query"), user("approver"), user("rbac"), user("local")],
    roles: [role("hard", { "sec.actions.hard": "manage", "sec.approve.hard": "manage" }, [assignment("a1", ["hard"])]), role("soft", { "sec.actions.soft": "manage" }, [assignment("a2", ["soft"])]), role("query", { "sec.actions.query": "manage" }, [assignment("a3", ["query"])]),
      role("rbac", { "auth.authorization": "read" }, [assignment("a4", ["rbac"], { dataSources: ["endpoint", "sentinel"] }), assignment("a5", ["local"])])]
  });
  for (const catalog of [undefined, catalogOf(sources)]) {
    const ask = permissionId => findAccessHolders(project, { permissionId, asOf, membershipComplete: true, catalog });
    assert.deepEqual(names(ask("sec.actions.hard")), ["hard"]);
    assert.deepEqual(names(ask("sec.actions.soft")), ["hard", "soft"]);
    assert.deepEqual(names(ask("sec.actions.query")), ["hard", "query", "soft"]);
    assert.deepEqual(names(ask("sec.approve.soft")), ["hard"]);
    assert.deepEqual(names(ask("sec.data.basic")), ["rbac"], "Authorization includes read access on Microsoft Sentinel only");
    assert.deepEqual(holder(ask("sec.actions.soft"), "hard").paths[0].permissions.map(item => [item.id, item.level, item.impliedBy]), [["sec.actions.soft", "manage", { permissionId: "sec.actions.hard", level: "manage" }]]);
    assert.equal(holder(ask("sec.actions.soft"), "soft").paths[0].permissions[0].impliedBy, null);
    assert.deepEqual(holder(ask("sec.data.basic"), "rbac").reach.sources, ["sentinel"]);
    const grants = id => exploreEffectiveAccess(project, { principalId: id, asOf, membershipComplete: true, catalog }).paths.flatMap(path => path.grants.map(grant => [grant.action, grant.impliedBy?.permissionId ?? null]));
    assert.deepEqual(grants("hard"), [["sec.actions.hard", null], ["sec.actions.query", "sec.actions.hard"], ["sec.actions.soft", "sec.actions.hard"], ["sec.approve.hard", null], ["sec.approve.soft", "sec.approve.hard"]]);
    assert.deepEqual(grants("rbac"), [["auth.authorization", null], ["sec.data.basic", "auth.authorization"]]);
    assert.deepEqual(grants("local"), [["auth.authorization", null]], "an inclusion that has no effect here is not listed");
  }
}

// 14. Members of a group that were never captured are unknown; a captured empty group has 0 members.
{
  const project = observedProject({
    principals: [user("mara"), user("jonas"), group("audit", "Audit"), group("empty", "Empty"), group("lost", "Lost"), group("tier0", "Tier 0")],
    roles: [role("r", { "sec.alerts": "manage" }, [assignment("a1", ["mara", "empty"]), assignment("a2", ["audit"], { dataSources: ["office"] })])],
    deviceGroups: [{ id: "t0", name: "Tier 0 systems", rank: 1, rules: [], accessGroupIds: ["tier0"] }, { id: "observed", name: "Observed", rank: null, rules: [], accessGroupIds: [], evidenceKind: "device-observation" }]
  });
  const query = { asOf, membershipComplete: true, membershipEdges: [member("jonas", "audit")] };
  const covered = findAccessHolders(project, { ...query, permissionId: "sec.alerts", capturedGroupIds: ["audit", "empty"] });
  assert.deepEqual(covered.groups.map(item => [item.principal.id, item.knownMemberCount, item.memberEvidence]), [["audit", 1, "complete"], ["empty", 0, "complete"]]);
  assert.equal(covered.complete, true);
  const uncovered = findAccessHolders(project, { ...query, permissionId: "sec.alerts", capturedGroupIds: ["audit"] });
  assert.deepEqual(uncovered.groups.map(item => [item.principal.id, item.memberEvidence]), [["audit", "complete"], ["empty", "none"]]);
  assert.deepEqual([uncovered.complete, uncovered.summary.groupsWithoutKnownMembers], [false, 1]);

  const device = extra => findAccessHolders(project, { ...query, deviceGroupId: "t0", ...extra });
  const unknown = device({ capturedGroupIds: ["audit", "empty"] });
  assert.deepEqual(unknown.holders.map(item => [item.principal.id, item.status, item.paths[0].deviceRelation]), [["mara", "indeterminate", "access-members-unknown"]], "an assignment only for Office 365 stays out");
  assert.deepEqual([unknown.complete, unknown.accessGroupsWithoutMembers], [false, [{ id: "tier0", name: "Tier 0" }]]);
  const known = device({ capturedGroupIds: ["audit", "empty", "tier0"] });
  assert.deepEqual([known.holders, known.complete, known.accessGroupsWithoutMembers], [[], true, []]);
  const incomplete = device({ membershipComplete: false });
  assert.deepEqual([incomplete.holders.map(item => item.status), incomplete.complete], [["indeterminate"], false], "without membership data nobody may be left out");
  const listed = device({ capturedGroupIds: ["audit", "empty", "tier0"], membershipEdges: [member("jonas", "audit"), member("mara", "tier0")] });
  assert.deepEqual(listed.holders.map(item => [item.principal.id, item.status]), [["mara", "confirmed"]]);

  const placeholder = structuredClone(project);
  placeholder.principals.find(item => item.id === "tier0").unresolved = true;
  assert.equal(findAccessHolders(placeholder, { ...query, deviceGroupId: "t0", capturedGroupIds: ["audit", "empty", "tier0"] }).complete, false, "an unresolved group has unknown members");
  const officeOnly = structuredClone(project);
  officeOnly.roles[0].assignments = [assignment("a2", ["audit"], { dataSources: ["office"] })];
  assert.equal(findAccessHolders(officeOnly, { ...query, deviceGroupId: "t0", capturedGroupIds: ["audit"] }).complete, true, "without a role for devices the members of the access group do not matter");
  const inventory = device({ deviceGroupId: "observed", capturedGroupIds: ["audit", "empty"] });
  assert.deepEqual([inventory.holders.map(item => item.status), inventory.complete, inventory.accessListKnown], [["indeterminate"], false, false]);

  // A nested group that only a direct membership names has unknown members of its own.
  const nested = structuredClone(project);
  nested.principals.push(group("inner", "Inner"));
  const through = relationship => findAccessHolders(nested, { ...query, permissionId: "sec.alerts", capturedGroupIds: ["audit", "empty"], membershipEdges: [{ ...member("inner", "audit"), relationship }] });
  assert.deepEqual([through("transitive").complete, through("direct").complete], [true, false]);
  assert.equal(through("transitive").groups.find(item => item.principal.id === "inner").memberEvidence, "with-parent");

  // An incomplete source questions the whole answer once, not every person: a
  // group that was captured itself has known members.
  const partial = device({ membershipComplete: false, capturedGroupIds: ["audit", "empty", "tier0"], membershipEdges: [member("jonas", "audit"), member("mara", "tier0")] });
  assert.deepEqual([partial.holders.map(item => [item.principal.id, item.status]), partial.accessGroupsWithoutMembers, partial.complete, partial.membershipsUnconfirmed], [[["mara", "confirmed"]], [], false, true]);
  assert.deepEqual(device({ membershipComplete: false, capturedGroupIds: ["audit", "empty", "tier0"] }).holders, [], "Mara is not on the access list");
  assert.deepEqual(device({ membershipComplete: false, capturedGroupIds: ["audit"] }).holders.map(item => item.status), ["indeterminate"]);
  assert.deepEqual(device({ membershipComplete: false, capturedGroupIds: [] }).holders.map(item => item.status), ["indeterminate"], "a local model lists no captured group");
  const partialGroups = findAccessHolders(project, { ...query, permissionId: "sec.alerts", membershipComplete: false, capturedGroupIds: ["audit"] });
  assert.deepEqual([partialGroups.groups.map(item => [item.principal.id, item.memberEvidence]), partialGroups.complete], [[["audit", "partial"], ["empty", "none"]], false]);
  // Age or another incomplete source changes the confidence, never the members.
  for (const change of [item => { item.sync.status = "partial"; }, item => { item.sync.lastUpdatedAt = "2026-12-20T11:00:00.000Z"; }]) {
    const aged = structuredClone(project); change(aged);
    const answer = findAccessHolders(aged, { ...query, deviceGroupId: "t0", capturedGroupIds: ["audit", "empty", "tier0"], membershipEdges: [member("mara", "tier0")] });
    assert.deepEqual([answer.holders.map(item => [item.principal.id, item.status]), answer.complete, answer.membershipsUnconfirmed], [[["mara", "possible"]], false, false]);
  }

  // The person view uses the same evidence.
  const person = capturedGroupIds => exploreEffectiveAccess(project, { ...query, principalId: "mara", capturedGroupIds });
  assert.deepEqual(person(["audit", "empty", "tier0"]).memberships, { complete: true, groupsWithoutMembers: [], accessGroupsWithoutMembers: [] });
  assert.deepEqual(person(["audit"]).memberships, { complete: false, groupsWithoutMembers: [{ id: "empty", name: "Empty" }], accessGroupsWithoutMembers: [{ id: "tier0", name: "Tier 0" }] });
  assert.deepEqual(person(["audit", "empty"]).memberships, { complete: true, groupsWithoutMembers: [], accessGroupsWithoutMembers: [{ id: "tier0", name: "Tier 0" }] }, "the role is certain, the device scope is not");
  assert.deepEqual(person(["audit", "empty"]).paths[0].undeterminedDeviceGroups, [{ id: "observed", name: "Observed", reason: "access-list-unknown" }, { id: "t0", name: "Tier 0 systems", reason: "access-members-unknown" }]);
}

// 15. A device scope of an assignment that cannot be resolved is a gap, not a dropped assignment.
{
  const project = deviceScopes => observedProject({
    principals: [user("ada")], deviceGroups: [{ id: "servers", name: "Servers", rank: 1, rules: [], accessGroupIds: [] }],
    roles: [role("r", { "sec.live.basic": "manage" }, [assignment("a1", ["ada"], deviceScopes)])]
  });
  const ask = deviceScopes => findAccessHolders(project(deviceScopes), { asOf, membershipComplete: true, deviceGroupId: "servers", catalog: catalogOf({ "sec.live.basic": ["endpoint"] }) });
  const technical = ask({ deviceScopes: ["/DeviceGroup/99"], deviceScopeRefs: [{ id: "/DeviceGroup/99", kind: "device", label: "/DeviceGroup/99" }] });
  assert.deepEqual([technical.holders, technical.complete, technical.assignmentsWithUnresolvedScope], [[], false, [{ id: "a1", name: "Assignment a1", role: "Role r", scopes: ["/DeviceGroup/99"] }]]);
  const other = ask({ deviceScopes: ["Workstations"], deviceScopeRefs: [{ id: "/DeviceGroup/98", kind: "device", label: "Workstations" }] });
  assert.deepEqual([other.complete, other.assignmentsWithUnresolvedScope], [true, []], "another device scope that is known by name is no gap");
  const both = ask({ deviceScopes: ["Servers", "/DeviceGroup/99"] });
  assert.deepEqual([names(both), both.complete], [["ada"], true], "the assignment already names this device scope");
  const mailOnly = ask({ dataSources: ["office"], deviceScopes: ["/DeviceGroup/99"] });
  assert.equal(mailOnly.complete, true, "an assignment without an endpoint permission does not matter");
}

// 16. Entra roles and device scopes, and Entra roles for a part of the directory.
{
  const project = observedProject({
    principals: [user("admin"), user("reader"), user("unit")], deviceGroups: [{ id: "t0", name: "Tier 0", rank: 1, rules: [], accessGroupIds: [] }],
    importedEntraRoles: [
      entraRole("sa", "Security Administrator", securityAdministrator, { "sec.data.basic": "read" }, [directory("e1", ["admin"])]),
      entraRole("sr", "Security Reader", securityReader, { "sec.data.basic": "read" }, [directory("e2", ["reader"]), directory("e3", ["unit"], { directoryScopeId: "/administrativeUnits/7" })])
    ]
  });
  const query = { asOf, membershipComplete: true, catalog: catalogOf({ "sec.data.basic": ["endpoint", "office"] }, { sa: { "sec.data.basic": { endpoint: "read", office: "read" } }, sr: { "sec.data.basic": { endpoint: "read", office: "read" } } }) };
  const device = findAccessHolders(project, { ...query, deviceGroupId: "t0" });
  assert.deepEqual(device.holders.map(item => [item.principal.id, item.status, item.paths[0].deviceRelation]), [["admin", "confirmed", "entra-role"], ["reader", "possible", "entra-role-limited"], ["unit", "possible", "entra-role-limited"]]);
  const permission = findAccessHolders(project, { ...query, permissionId: "sec.data.basic" });
  assert.deepEqual(permission.holders.map(item => [item.principal.id, item.status, item.paths[0].directoryScopes]), [["admin", "confirmed", []], ["reader", "confirmed", []], ["unit", "possible", ["/administrativeUnits/7"]]]);
  const report = exploreEffectiveAccess(project, { ...query, principalId: "unit" });
  assert.deepEqual([report.decision.status, report.paths[0].effect, report.paths[0].directoryScopes], ["possible", "possible", ["/administrativeUnits/7"]]);
}

// 10. Large tenants stay interactive.
{
  const people = 20_000, groupCount = 200;
  const project = observedProject({
    principals: [...Array.from({ length: groupCount }, (_, index) => group(`g${index}`)), ...Array.from({ length: people }, (_, index) => user(`u${index}`))],
    roles: Array.from({ length: 50 }, (_, index) => role(`r${index}`, { "sec.alerts": "manage", "sec.response": "manage" }, [assignment(`a${index}`, [`g${index * 2}`, `g${index * 2 + 1}`]), assignment(`b${index}`, [`g${index + 100}`])]))
  });
  const membershipEdges = Array.from({ length: people * 3 }, (_, index) => member(`u${index % people}`, `g${(index * 7 + Math.floor(index / people)) % groupCount}`));
  const started = process.cpuUsage();
  const result = findAccessHolders(project, { permissionId: "sec.alerts", asOf, membershipEdges, membershipComplete: true });
  const used = process.cpuUsage(started), duration = (used.user + used.system) / 1000;
  assert.ok(result.holders.length > 10_000);
  // Processor time, so that a busy machine does not fail the check. The budget
  // only has to reveal an evaluation per person.
  assert.ok(duration < 8_000, `reverse search used ${Math.round(duration)} ms`);
  console.log(`access holders ok · ${result.holders.length} of ${people} people in ${Math.round(duration)} ms`);
}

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
  const appliesTo = ({ dataSources }) => !dataSources.length ? "unknown" : dataSources.includes("office") ? "yes" : "no";
  const result = findAccessHolders(project, { permissionId: "sec.quarantine", asOf, membershipComplete: true, grantApplies: appliesTo });
  assert.equal(holder(result, "mail").status, "confirmed");
  assert.equal(holder(result, "dev").status, "not-applicable");
  assert.equal(holder(result, "open").status, "possible", "an unknown coverage must not be reported as confirmed");
  assert.deepEqual(result.summary.holders, { active: 2, indeterminate: 0, inactive: 0, notApplicable: 1 });
  assert.throws(() => findAccessHolders(project, { permissionId: "sec.quarantine", asOf, grantApplies: () => "maybe" }), /grantApplies/u);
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
    importedEntraRoles: [{ id: "entra-sa", displayName: "Security Administrator", source: "entra", permissions: { "sec.live.basic": "manage" }, unknownResourceActions: [],
      assignments: [{ id: "e1", name: "Directory", principalIds: ["admin"], directoryScopeId: "/" }] }],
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
    role("r1", { "sec.alerts": "read", "sec.live.basic": "manage" }, [assignment("m1", ["g1", "u2"]), assignment("m2", ["g2"], { assignmentType: "pim-eligible" }), assignment("m3", ["g3"], { deviceScopes: ["Servers"] })]),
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
  const permissionIds = [...new Set([...project.roles, ...(project.importedEntraRoles || [])].flatMap(item => Object.keys(item.permissions || {})))];
  const reports = new Map(project.principals.map(item => [item.id, exploreEffectiveAccess(project, { ...query, principalId: item.id })]));
  let compared = 0;
  for (const permissionId of permissionIds) {
    const result = findAccessHolders(project, { ...query, permissionId });
    for (const [principalId, report] of reports) {
      const expected = report.paths.filter(path => path.grants.some(grant => grant.action === permissionId)).map(path => [path.id, path.effect]).sort();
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
  const bySource = ({ dataSources, entraRole }) => entraRole || dataSources.includes("endpoint") ? "yes" : dataSources.length ? "no" : "unknown";
  for (const grantApplies of [undefined, bySource]) {
    const answers = permissionIds.map(permissionId => findAccessHolders(project, { ...query, permissionId, grantApplies }));
    for (const principal of project.principals) {
      const statuses = answers.map(result => [...result.holders, ...result.groups].find(item => item.principal.id === principal.id)?.status);
      const count = (...wanted) => statuses.filter(status => wanted.includes(status)).length;
      assert.deepEqual(exploreEffectiveAccess(project, { ...query, principalId: principal.id, grantApplies }).summary.permissions, {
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

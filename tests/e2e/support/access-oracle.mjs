// Independent reference for "Who can do this?" and "What changed?".
//
// Builds random tenant exports from a simple model and calculates the expected
// answers from that model. It deliberately imports nothing from src/: a mistake
// in the application must not repeat itself here. Only reference tables are read
// as data: the permission catalog, the names of the data sources and Microsoft's
// mapping of Entra roles. The rules below come from Microsoft Learn (as of
// 2026-12-28), not from the application.
import { readFileSync } from "node:fs";

const read = path => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8");
const template = read("src/presentation/index.template.html");

function literal(marker, open, close) {
  const begin = template.indexOf(open, template.indexOf(marker));
  let depth = 0, quote = null;
  for (let position = begin; position < template.length; position += 1) {
    const character = template[position];
    if (quote) { if (character === "\\") position += 1; else if (character === quote) quote = null; continue; }
    if (`"'\``.includes(character)) quote = character;
    else if (character === open) depth += 1;
    else if (character === close && --depth === 0) return template.slice(begin, position + 1);
  }
  throw new Error(`Reference table not found: ${marker}`);
}
const evaluate = source => new Function(`return ${source}`)();
export const PERMISSIONS = new Map(evaluate(literal("const permissionCatalog = [", "[", "]")).map(item => [item.id, item]));
const entraCatalog = evaluate(literal("const entraRoleCatalog = [", "[", "]"));
const helpers = template.slice(template.indexOf("const grantLevels = "), template.indexOf("const entraGrantMatrix = "));
const entraMatrix = new Function(`${helpers}; return ${literal("const entraGrantMatrix = {", "{", "}")}`)();
const ENTRA_ROLES = new Map(entraCatalog.filter(role => entraMatrix[role.id]).map(role => [role.templateId, { name: role.displayName, permissions: role.permissions, bySource: entraMatrix[role.id] }]));
export const SOURCE_NAMES = new Map(evaluate(literal("const dataSources = [", "[", "]")).map(item => [item.id, item.name]));
const ACTIONS = new Map(JSON.parse(read("definitions/microsoft-defender-actions.v3.json")).actions.map(item => [item.action, item.grants]));

const ALL_SOURCES = new Set([...PERMISSIONS.values()].flatMap(item => item.sources).concat("endpoint", "vulnerability", "office", "identity", "cloudApps", "cloud", "exposure", "threatIntelligence", "sentinel"));
const SCOPE_SOURCES = { Mde: ["endpoint", "vulnerability"], Mdo: ["office"], Mdi: ["identity"], SecureScoreExternal: ["exposure"] };
const DEVICE_SOURCES = ["endpoint", "vulnerability"];
// custom-permissions-details: “Includes the Execute soft actions and Execute query
// actions permissions”, “Includes query actions”, “Includes the Approve soft
// actions permission”. compare-rbac-roles, Microsoft Sentinel: Authorization
// (read or manage) also gives Security data basics (read) on the workspace.
const INCLUDED = [["sec.actions.hard", "sec.actions.soft"], ["sec.actions.hard", "sec.actions.query"], ["sec.actions.soft", "sec.actions.query"], ["sec.approve.hard", "sec.approve.soft"]];
// defender-endpoint/rbac: only these two get unrestricted access to all devices.
const ALL_DEVICE_ROLES = new Set(["62e90394-69f5-4237-9190-012177145e10", "194ae4cb-b126-40b2-bd5b-6091b380977d"]);
// Entra roles outside the mapping: Defender for Cloud Apps lists the first one
// with full access, and Defender for Identity follows its permissions. For the
// second one Microsoft states “not applicable”. The third one is an own role.
const CLOUD_APP_ADMINISTRATOR = "892c5842-a9a6-463a-8041-72aa08ca3cf6", BILLING_ADMINISTRATOR = "b0f54661-2d74-4c50-afa3-1ec803f12efe", OWN_ENTRA_ROLE = "95000000-0000-4000-8000-000000000001";
const OTHER_ENTRA_ROLES = new Map([
  [CLOUD_APP_ADMINISTRATOR, { name: "Cloud App Security Administrator", builtIn: true, unclearIn: ["cloudApps", "identity"] }],
  [BILLING_ADMINISTRATOR, { name: "Billing Administrator", builtIn: true, unclearIn: [] }],
  [OWN_ENTRA_ROLE, { name: "Own directory role", builtIn: false, unclearIn: null }]
]);
// defender-cloud-apps/manage-admins: Entra roles with access there by default.
const CLOUD_APP_ACCESS = new Set(["Global Administrator", "Security Administrator", "Security Operator", "Security Reader", "Global Reader", "Compliance Administrator", "Compliance Data Administrator"]);
const UNKNOWN_ACTION = "microsoft.xdr/preview/not-yet-documented/manage";
const DAY = 86_400_000;
const id = (prefix, number) => `${prefix}${String(number).padStart(7, "0")}-0000-4000-8000-000000000000`;
const union = lists => new Set(lists.flatMap(list => [...list]));

function randomSource(seed) {
  let value = seed * 7919 + 17;
  const next = limit => { value = (value * 1_103_515_245 + 12_345) % 2_147_483_648; return Math.floor(value / 65_536) % limit; };
  const pick = list => list[next(list.length)];
  const sample = (list, count) => { const rest = [...list], result = []; while (result.length < count && rest.length) result.push(...rest.splice(next(rest.length), 1)); return result; };
  return { next, pick, sample };
}

export function buildTenant(seed, { people = 130, groupCount = 22, baseTime = Date.now() - 2 * 3_600_000 } = {}) {
  const { next, pick, sample } = randomSource(seed);
  const users = new Map(Array.from({ length: people }, (_, index) => [id(5, index), `Person ${String(index).padStart(5, "0")}`]));
  const groups = new Map(Array.from({ length: groupCount }, (_, index) => [id(4, index), `Group ${String(index).padStart(2, "0")}`]));
  const userIds = [...users.keys()], groupIds = [...groups.keys()];
  const members = new Map(groupIds.map(group => [group, new Set(sample(userIds, next(Math.max(2, Math.round(people / 9)))))]));
  sample(groupIds, 3).forEach(group => members.get(group).clear());
  const parentOf = new Map(Array.from({ length: 6 }, (_, index) => [groupIds[groupCount - 1 - index], groupIds[next(8)]]));
  // accessList: null = only seen in the device inventory, [] = open to every assigned role
  const deviceGroups = new Map(Array.from({ length: 7 }, (_, index) => [String(100 + index), { name: `Device group ${index}`, accessList: index === 5 ? null : index === 6 ? [] : sample(groupIds, 1 + next(3)) }]));
  const roles = new Map(Array.from({ length: 11 }, (_, index) => [id(2, index), { name: `Role ${String(index).padStart(2, "0")}`, actions: new Set(sample([...ACTIONS.keys()], 1 + next(5))) }]));
  const assignments = new Map(Array.from({ length: 20 }, (_, index) => {
    if (index === 4) return [id(3, index), { name: "Assignment 04", role: pick([...roles.keys()]), targets: new Set(sample(groupIds, 2)), scopes: ["/DeviceGroup/100", "/DeviceGroup/102"] }];
    const scopes = [["/"], ["Mde"], ["Mdo"], ["Mdi", "Mdo"], sample([100, 101, 102, 103, 104, 105], 2).map(number => `/DeviceGroup/${number}`), ["Mde", "Mdo", "SecureScoreExternal"]][next(6)];
    return [id(3, index), { name: `Assignment ${String(index).padStart(2, "0")}`, role: pick([...roles.keys()]), targets: new Set([...sample(groupIds, 1 + next(2)), ...(next(10) < 3 ? [pick(userIds)] : [])]), scopes }];
  }));
  const entra = new Map(Array.from({ length: 9 }, (_, index) => {
    const role = pick([...ENTRA_ROLES.keys()]), target = pick([...groupIds, ...userIds.slice(0, 10)]), kind = ["direct", "active", "eligible"][index % 3];
    // The second one is an activation of one person that has already ended.
    return [id(7, index), index === 1 ? { role, target: userIds[3], kind, ended: true } : { role, target, kind, ended: kind === "active" && next(10) < 4 }];
  }));
  // One role contains an action that Microsoft does not document.
  roles.get(id(2, 2)).actions.add(UNKNOWN_ACTION);
  // Authorization alone, for every data source.
  roles.get(id(2, 3)).actions = new Set(["microsoft.xdr/configuration/authorization/read"]);
  Object.assign(assignments.get(id(3, 5)), { role: id(2, 3), scopes: ["/"] });
  // Entra roles without a mapping, and one for a part of the directory only.
  entra.set(id(7, 100), { role: CLOUD_APP_ADMINISTRATOR, target: groupIds[3], kind: "direct", ended: false });
  entra.set(id(7, 101), { role: BILLING_ADMINISTRATOR, target: userIds[5], kind: "direct", ended: false });
  entra.set(id(7, 102), { role: OWN_ENTRA_ROLE, target: userIds[6], kind: "eligible", ended: false });
  entra.set(id(7, 103), { role: "fe930be7-5e62-47db-91af-98c3a49a38b1", target: groupIds[4], kind: "direct", ended: false, directory: "/administrativeUnits/a7000000-0000-4000-8000-000000000001" });
  // The export names this access group, but not who belongs to it.
  const closed = id(4, 900), uncaptured = new Set([closed]);
  groups.set(closed, "Group closed"); members.set(closed, new Set());
  deviceGroups.get("104").accessList.push(closed);
  return { baseTime, users, groups, members, parentOf, deviceGroups, roles, assignments, entra, uncaptured };
}

/**
 * The same tenant as a local model. It also contains the permissions that no
 * Microsoft Graph action describes, and data sources that are switched off.
 */
export function buildModel(seed, options = {}) {
  const tenant = buildTenant(seed, options), { next, sample } = randomSource(seed + 5_000);
  const executing = ["sec.actions.hard", "sec.actions.soft", "sec.actions.query", "sec.approve.hard", "sec.approve.soft", "sec.playbooks", "auth.authorization"];
  tenant.roles.forEach(role => { role.granted = new Map(sample([...executing, ...sample([...PERMISSIONS.keys()], 4)], 1 + next(5)).map(permission => [permission, new Set(PERMISSIONS.get(permission).levels.slice(0, 1 + next(2)))])); });
  // Each of the stronger permissions alone, so that every inclusion is asked for.
  ["sec.actions.hard", "sec.actions.soft", "sec.approve.hard", "auth.authorization"].forEach((permission, index) => {
    tenant.roles.get(id(2, index)).granted = new Map([[permission, new Set([PERMISSIONS.get(permission).levels.at(-1)])]]);
    Object.assign(tenant.assignments.get(id(3, index + 5)), { role: id(2, index), scopes: index % 2 ? ["/"] : ["Mdo", "SecureScoreExternal"] });
  });
  tenant.switchedOff = new Set(sample(["endpoint", "vulnerability", "office", "identity", "exposure", "sentinel"], 1 + next(3)));
  tenant.entra = new Map([...tenant.entra].filter(([, item]) => ENTRA_ROLES.has(item.role)));
  tenant.local = true;
  return tenant;
}

/** The model as a project file. Its memberships are never complete evidence. */
export function exportModel(tenant) {
  const at = value => new Date(value).toISOString(), named = scopes => scopes.filter(scope => scope.startsWith("/DeviceGroup/")).map(scope => tenant.deviceGroups.get(scope.split("/").at(-1)).name);
  const level = levels => levels.size > 1 ? "read-manage" : [...levels][0];
  return { kind: "defender-rbac-project", envelopeVersion: 2, exportedAt: at(tenant.baseTime), producer: { name: "Reference model", release: "1.0.0", schemaVersion: "1.1.0" }, project: {
    schemaVersion: "1.1.0", meta: { tenantId: "90000000-0000-4000-8000-000000000010", tenantName: "Reference model", mode: "design", catalogDate: "2026-12-28" },
    workloads: Object.fromEntries([...SOURCE_NAMES.keys()].map(source => [source, tenant.switchedOff.has(source) ? { active: false, status: "inactive" } : { active: true, status: "active" }])),
    principals: [...[...tenant.users].map(([key, displayName]) => ({ id: key, type: "user", displayName, upn: `${displayName.replace(" ", ".").toLowerCase()}@reference.example` })), ...[...tenant.groups].map(([key, displayName]) => ({ id: key, type: "group", displayName }))],
    roles: [...tenant.roles].map(([key, role]) => ({ id: key, source: "unified", kind: "custom", name: role.name, description: "", permissions: Object.fromEntries([...role.granted].map(([permission, levels]) => [permission, level(levels)])), unknownResourceActions: [],
      assignments: [...tenant.assignments].filter(([, item]) => item.role === key).map(([assignmentId, item]) => ({ id: assignmentId, name: item.name, assignmentType: "unified", principalIds: [...item.targets], dataSources: [...sourcesOf(item)], includeFutureSources: item.scopes.includes("/"), dataCollections: [], deviceScopes: named(item.scopes), identityScopes: [], cloudScopes: [], validFrom: null, validTo: null, reviewRequired: false })) })),
    deviceGroups: [...tenant.deviceGroups].filter(([, group]) => group.accessList).map(([key, group], index) => ({ id: key, name: group.name, rank: index + 1, remediation: "full", rules: [{ property: "tag", operator: "equals", values: [key] }], rulesText: "", accessGroupIds: group.accessList })),
    importedEntraRoles: [...new Set([...tenant.entra.values()].map(item => item.role))].map(role => ({ id: `entra-${role}`, externalId: role, templateId: role, displayName: ENTRA_ROLES.get(role).name, source: "entra", permissions: ENTRA_ROLES.get(role).permissions, unknownResourceActions: [],
      assignments: [...tenant.entra].filter(([, item]) => item.role === role).map(([key, item]) => ({ id: key, name: "Directory role", kind: `${item.kind === "direct" ? "direct" : `pim-${item.kind}`}`, assignmentType: item.kind === "direct" ? "direct" : `pim-${item.kind}`, principalIds: [item.target], directoryScopeId: item.directory || "/", appScopeId: null, startDateTime: at(tenant.baseTime - 3 * DAY), endDateTime: item.kind === "active" ? at(tenant.baseTime + (item.ended ? -2 : 5) * DAY) : null })) })),
    graphImports: { roleDefinitions: [], roleAssignments: [], importedAt: null, evidence: { transitiveMemberships: [...tenant.groups.keys()].flatMap(group => [...allMembers(tenant, group), ...childGroups(tenant, group)].map(memberId => ({ memberId, groupId: group, relationship: "transitive", provenance: { source: "Reference model", evidenceId: `${group}-${memberId}` } }))) } }
  } };
}

/**
 * The members of one assigned group are not in the export, although the source
 * calls itself complete, or says itself that it is not (`partial`).
 */
export function withoutOneGroup(tenant) {
  const result = structuredClone(tenant), linked = new Set([...tenant.parentOf].flat()), targets = new Set([...tenant.assignments.values()].flatMap(item => [...item.targets]));
  const unread = [...tenant.groups.keys()].find(group => targets.has(group) && !linked.has(group) && tenant.members.get(group).size > 2);
  if (!unread) throw new Error("The tenant has no suitable group.");
  result.members.set(unread, new Set()); result.uncaptured.add(unread);
  return result;
}

/** Another source without data, as in a tenant without a license for PIM. */
export function withoutPim(tenant) {
  return { ...structuredClone(tenant), entra: new Map([...tenant.entra].filter(([, item]) => item.kind === "direct")) };
}

/** The same tenant some time later: every kind of change that the report explains. */
export function changeTenant(tenant, seed) {
  const { pick } = randomSource(seed + 1_000), later = structuredClone(tenant), groupIds = [...later.groups.keys()], userIds = [...later.users.keys()];
  const assigned = [...later.assignments.values()].flatMap(item => [...item.targets]).filter(target => later.groups.has(target));
  for (let count = 0; count < 4; count += 1) later.members.get(pick(assigned)).add(pick(userIds));
  for (let count = 0; count < 5; count += 1) { const list = later.members.get(pick(assigned)); if (list.size) list.delete(pick([...list])); }
  const assignmentIds = [...later.assignments.keys()], roleIds = [...later.roles.keys()], entraIds = [...later.entra.keys()];
  later.assignments.delete(assignmentIds[1]);
  later.assignments.set(id(3, 9_999_999), { name: "Assignment new", role: pick(roleIds), targets: new Set([pick(groupIds)]), scopes: ["Mde", "Mdo"] });
  later.assignments.get(assignmentIds[2]).targets.add(pick(groupIds));
  later.assignments.get(assignmentIds[3]).scopes = ["/"];
  later.assignments.get(assignmentIds[4]).scopes = ["/DeviceGroup/101"];
  later.roles.get(roleIds[0]).actions.add("microsoft.xdr/configuration/system/manage");
  const reduced = later.roles.get(roleIds[1]).actions; reduced.delete([...reduced][0]); if (!reduced.size) reduced.add("microsoft.xdr/configuration/security/read");
  later.entra.set(id(7, 9_999_999), { ...later.entra.get(entraIds[2]), kind: "active", ended: false });
  later.entra.delete(entraIds[2]); later.entra.delete(entraIds[0]);
  // The administrator for cloud applications moves from a group to one person.
  later.entra.set(id(7, 100), { ...later.entra.get(id(7, 100)), target: userIds[7] });
  later.entra.set(id(7, 104), { role: BILLING_ADMINISTRATOR, target: userIds[8], kind: "direct", ended: false });
  const listed = later.deviceGroups.get("100"); listed.accessList = [...listed.accessList, pick(groupIds.filter(group => !listed.accessList.includes(group)))];
  return later;
}

// --- memberships, resolved by definition instead of by an index
const childGroups = (tenant, group) => [...tenant.parentOf].filter(([, parent]) => parent === group).flatMap(([child]) => [child, ...childGroups(tenant, child)]);
const allMembers = (tenant, group) => union([group, ...childGroups(tenant, group)].map(item => tenant.members.get(item)));

// An export contains only the groups that an assignment or a device scope names.
function exportedGroups(tenant) {
  const targets = union([...tenant.assignments.values()].map(item => item.targets).concat([[...tenant.entra.values()].map(item => item.target)], [...tenant.deviceGroups.values()].map(item => item.accessList || [])));
  return { targets, groups: [...union([...targets].filter(target => tenant.groups.has(target)).map(group => [group, ...childGroups(tenant, group)]))].sort() };
}

export function exportTenant(tenant, capturedAt, snapshotId, { incomplete = null } = {}) {
  const time = offset => new Date(capturedAt + offset).toISOString(), at = value => new Date(value).toISOString();
  const entity = (sourceKind, sourceId, payload) => ({ sourceId, sourceKind, capturedAt: time(0), rawRef: null, payload });
  const snapshot = JSON.parse(read("demo-data/05-nordlicht-werke-extended-tenant-snapshot.json"));
  Object.assign(snapshot, { snapshotId, capturedAt: time(0), publishedAt: time(60_000), tenant: { id: "90000000-0000-4000-8000-000000000009", displayName: "Reference tenant", verifiedDomains: ["reference.example"] } });
  snapshot.sources.push({ ...structuredClone(snapshot.sources[0]), id: "defender-device-groups-portal", kind: "portal-evidence", apiVersion: null, endpoint: null, pages: 0, collections: ["deviceGroupObservations"] });
  snapshot.sources.forEach(source => Object.assign(source, { startedAt: time(-20_000), completedAt: time(30_000) }));
  const { targets, groups } = exportedGroups(tenant);
  const users = [...union(groups.map(group => tenant.members.get(group)).concat([[...targets].filter(target => tenant.users.has(target))]))].sort();
  const entra = kind => [...tenant.entra].filter(([, item]) => item.kind === kind).map(([assignmentId, item]) => [assignmentId, item, { id: assignmentId, roleDefinitionId: item.role, principalId: item.target, directoryScopeId: item.directory || "/", appScopeId: null }]);
  const started = at(tenant.baseTime - 3 * DAY);
  snapshot.data = {
    ...snapshot.data,
    defenderRoleDefinitions: [...tenant.roles].map(([roleId, role]) => entity("graph-defender", roleId, { id: roleId, displayName: role.name, description: "", isBuiltIn: false, rolePermissions: [{ allowedResourceActions: [...role.actions].sort() }] })),
    defenderRoleAssignments: [...tenant.assignments].map(([assignmentId, item]) => entity("graph-defender", assignmentId, { id: assignmentId, displayName: item.name, roleDefinitionId: item.role, principalIds: [...item.targets].sort(), appScopeIds: item.scopes })),
    defenderCustomAppScopes: [...union([...tenant.assignments.values()].map(item => item.scopes.filter(scope => scope.startsWith("/DeviceGroup/"))))].map(scope => entity("graph-defender", scope, { id: scope, displayName: tenant.deviceGroups.get(scope.split("/").at(-1)).name, type: "DeviceGroup" })),
    // Microsoft Graph lists every role definition, whether it is assigned or not.
    entraRoleDefinitions: [...ENTRA_ROLES].map(([templateId, role]) => entity("graph-entra", templateId, { id: templateId, templateId, displayName: role.name, description: "", isBuiltIn: true, rolePermissions: [{ allowedResourceActions: ["microsoft.directory/auditLogs/allProperties/read"] }] })).concat([...OTHER_ENTRA_ROLES].map(([templateId, role]) => entity("graph-entra", templateId, { id: templateId, templateId, displayName: role.name, description: "", isBuiltIn: role.builtIn, rolePermissions: [{ allowedResourceActions: ["microsoft.directory/users/standard/read"] }] }))),
    entraRoleAssignments: entra("direct").map(([assignmentId, , payload]) => entity("graph-entra", assignmentId, payload)),
    pimActiveInstances: entra("active").map(([assignmentId, item, payload]) => entity("graph-pim", assignmentId, { ...payload, startDateTime: started, endDateTime: at(tenant.baseTime + (item.ended ? -2 : 5) * DAY), assignmentType: "Activated", memberType: "Direct" })),
    pimEligibleInstances: entra("eligible").map(([assignmentId, , payload]) => entity("graph-pim", assignmentId, { ...payload, startDateTime: started, endDateTime: null, memberType: "Direct" })),
    principals: [...groups.map(group => entity("graph-entra", group, { id: group, displayName: tenant.groups.get(group), "@odata.type": "#microsoft.graph.group" })), ...users.map(user => entity("graph-entra", user, { id: user, displayName: tenant.users.get(user), userPrincipalName: `${tenant.users.get(user).replace(" ", ".").toLowerCase()}@reference.example`, "@odata.type": "#microsoft.graph.user" }))],
    groupMemberships: groups.filter(group => !tenant.uncaptured.has(group)).map(group => entity("graph-groups", group, { id: group, groupId: group, memberIds: [...allMembers(tenant, group), ...childGroups(tenant, group)].sort(), relationship: "transitive" })),
    devices: [],
    deviceGroupObservations: [...tenant.deviceGroups].map(([groupId, group], index) => group.accessList === null
      ? entity("mde-machines", groupId, { id: groupId, rbacGroupId: Number(groupId), rbacGroupName: group.name, deviceIds: [], deviceCount: 3 })
      : entity("portal-evidence", groupId, { id: groupId, name: group.name, rank: String(index + 1), remediation: "Full remediation", rules: "Tag = x", accessGroupIds: group.accessList, deviceIds: [] }))
  };
  // `incomplete` names the collection whose source could not read everything.
  const affected = snapshot.sources.filter(source => source.collections.some(collection => collection.startsWith(incomplete ?? "-")));
  affected.forEach(source => Object.assign(source, { status: "partial", errors: [{ code: "reference.incomplete", message: "Not everything could be read.", retryable: false }] }));
  if (affected.length) snapshot.status = "partial";
  return snapshot;
}

// --- expected answers
const sourcesOf = item => item.scopes.includes("/") ? ALL_SOURCES : union(item.scopes.map(scope => SCOPE_SOURCES[scope] || DEVICE_SOURCES));
function waysOf(tenant) {
  const switchedOff = tenant.switchedOff || new Set();
  const defender = [...tenant.assignments].flatMap(([key, item]) => {
    const grants = new Map(), role = tenant.roles.get(item.role);
    if (role.granted) role.granted.forEach((levels, permission) => grants.set(permission, new Set(levels)));
    else for (const action of role.actions) for (const grant of ACTIONS.get(action) || []) grants.set(grant.permissionId, new Set([...(grants.get(grant.permissionId) || []), grant.level]));
    const only = new Map();
    for (const [stronger, weaker] of INCLUDED) if (grants.get(stronger)?.has("manage") && !grants.has(weaker)) grants.set(weaker, new Set(["manage"]));
    if (grants.has("auth.authorization") && !grants.has("sec.data.basic")) { grants.set("sec.data.basic", new Set(["read"])); only.set("sec.data.basic", ["sentinel"]); }
    const named = item.scopes.filter(scope => scope.startsWith("/DeviceGroup/")).map(scope => tenant.deviceGroups.get(scope.split("/").at(-1)).name), sources = sourcesOf(item);
    // An inclusion that has no effect in the data sources of the assignment does not exist there.
    for (const [permission, places] of only) if (!places.some(source => sources.has(source))) grants.delete(permission);
    return [...item.targets].map(target => ({ key, target, grants, only, sources, switchedOff, everything: item.scopes.includes("/"), named, state: "active", entra: null, unclear: !role.granted && [...role.actions].some(action => !ACTIONS.has(action)) ? { name: role.name, kind: "action" } : null }));
  });
  const directory = [...tenant.entra].filter(([, item]) => item.role !== BILLING_ADMINISTRATOR).map(([key, item]) => {
    const mapped = ENTRA_ROLES.get(item.role), other = OTHER_ENTRA_ROLES.get(item.role);
    return {
      key, target: item.target, only: new Map(), sources: new Set(), switchedOff: new Set(), named: [], entra: mapped || { bySource: {} }, everyDevice: ALL_DEVICE_ROLES.has(item.role), directory: item.directory || "/",
      state: item.kind === "eligible" ? "eligible" : item.ended ? "ended" : "active", unclear: other ? { name: other.name, kind: "role", places: other.unclearIn } : null,
      grants: new Map(Object.entries(mapped?.bySource || {}).map(([permission, levels]) => [permission, new Set(Object.values(levels).flatMap(level => level.split("-")))]))
    };
  });
  return [...defender, ...directory];
}
// The data sources in which a permission has an effect on this way, switched off or not.
const coveredSources = (way, permission, only = [...ALL_SOURCES]) => PERMISSIONS.get(permission).sources.filter(source => only.includes(source) && (!way.only.has(permission) || way.only.get(permission).includes(source)) && (way.entra ? way.entra.bySource[permission]?.[source] : way.sources.has(source)));
const effectiveSources = (way, permission, only) => coveredSources(way, permission, only).filter(source => !way.switchedOff.has(source));
const hasEffect = (way, permission, only) => effectiveSources(way, permission, only).length > 0;
const reachesDevices = way => DEVICE_SOURCES.some(source => way.sources.has(source));
const STATUSES = ["confirmed", "possible", "indeterminate", "inactive", "not-applicable"];
// Microsoft Graph does not say whether a workload uses Unified RBAC, so an
// imported Defender assignment is never more than "possible". The same holds for
// an Entra role that only applies to a part of the directory, and for everything
// in a local model.
const activeStatus = (way, tenant) => way.state !== "active" ? "inactive" : way.entra && way.directory === "/" && !tenant.local ? "confirmed" : "possible";
const permissionStatus = (way, permission, tenant, only) => hasEffect(way, permission, only) ? activeStatus(way, tenant) : coveredSources(way, permission, only).length ? "inactive" : "not-applicable";
const strongest = map => new Map([...map].map(([name, statuses]) => [name, STATUSES.find(status => statuses.includes(status))]));

/** { permission: Map(id -> Map(person -> status)), "device-access": Map(...) } */
export function expectedHolders(tenant, { retained = false } = {}) {
  const ways = waysOf(tenant), members = new Map([...tenant.groups.keys()].map(group => [group, allMembers(tenant, group)]));
  const people = way => members.get(way.target) || new Set([way.target]);
  const collect = judge => {
    const found = new Map();
    for (const way of ways) for (const person of people(way)) {
      const status = judge(way, person); if (!status) continue;
      const name = tenant.users.get(person);
      // While objects are kept as "not observed", nothing counts as confirmed.
      found.set(name, [...(found.get(name) || []), retained && status === "confirmed" ? "possible" : status]);
    }
    return strongest(found);
  };
  // Nobody may be left out because the members of an access group are not known.
  const membersKnown = group => !tenant.local && !tenant.uncaptured.has(group);
  const answers = {
    permission: new Map([...PERMISSIONS.keys()].map(permission => [permission, collect(way => way.grants.has(permission) ? permissionStatus(way, permission, tenant) : null)])),
    "device-access": new Map([...tenant.deviceGroups].filter(([, group]) => !tenant.local || group.accessList).map(([groupId, group]) => [groupId, collect((way, person) => {
      const statuses = [...way.grants.keys()].map(permission => permissionStatus(way, permission, tenant, DEVICE_SOURCES)).filter(status => status !== "not-applicable");
      if (!statuses.length) return null;
      const status = STATUSES.find(item => statuses.includes(item));
      if (way.entra) return status === "confirmed" && !way.everyDevice ? "possible" : status;
      if (way.named.length) return way.named.includes(group.name) ? status : null;
      const uncertain = status === "inactive" ? status : "indeterminate";
      if (group.accessList === null) return uncertain;
      if (!group.accessList.length || group.accessList.some(item => members.get(item).has(person))) return status;
      return group.accessList.every(membersKnown) ? null : uncertain;
    })]))
  };
  return { ...answers, cloudAppRoles: expectedCloudAppRoles(tenant), reach: expectedReach(tenant, ways, people, answers.permission, retained), unclear: expectedUnclearRoles(tenant, ways) };
}

/**
 * Map(permission -> Map(person -> { only, off })): the data sources if there are
 * fewer than the permission has, and those that are switched off. If nothing
 * else is missing, naming the ones that are switched off is enough.
 */
function expectedReach(tenant, ways, people, permissions, retained) {
  return new Map([...permissions].map(([permission, answers]) => {
    const found = new Map();
    for (const way of ways) if (way.grants.has(permission)) for (const person of people(way)) {
      const name = tenant.users.get(person), status = permissionStatus(way, permission, tenant);
      if ((retained && status === "confirmed" ? "possible" : status) === answers.get(name)) found.set(name, { on: new Set([...(found.get(name)?.on || []), ...effectiveSources(way, permission)]), covered: new Set([...(found.get(name)?.covered || []), ...coveredSources(way, permission)]), builtIn: found.get(name)?.builtIn || worksInCloudApps(way, permission, way.grants.get(permission)) });
    }
    const names = sources => sources.map(source => SOURCE_NAMES.get(source)).sort().join("|") || null;
    return [permission, new Map([...found].map(([name, { on, covered, builtIn }]) => [name, { [builtIn && !on.has("cloudApps") ? "documented" : "only"]: on.size && covered.size < PERMISSIONS.get(permission).sources.length ? names([...on]) : null, off: names([...covered].filter(source => !on.has(source))) }]))];
  }));
}

// Security Reader and Global Reader only read there, so they manage nothing.
const worksInCloudApps = (way, permission, levels) => Boolean(way.entra?.name) && CLOUD_APP_ACCESS.has(way.entra.name) && PERMISSIONS.get(permission).sources.includes("cloudApps")
  && !(levels.has("manage") && ["Security Reader", "Global Reader"].includes(way.entra.name));

/** Map(permission -> names of the mapped roles without this permission that also work in Defender for Cloud Apps). */
export function expectedCloudAppRoles(tenant) {
  const ways = waysOf(tenant).filter(way => way.entra?.name && way.state !== "ended" && CLOUD_APP_ACCESS.has(way.entra.name));
  return new Map([...PERMISSIONS].map(([id, permission]) => [id, permission.sources.includes("cloudApps") ? [...new Set(ways.filter(way => !way.grants.has(id) && (permission.levels.includes("read") || !["Security Reader", "Global Reader"].includes(way.entra.name))).map(way => way.entra.name))].sort().join("|") : ""]));
}

/** Roles that may give the requested access without the data saying so, for each question. */
function expectedUnclearRoles(tenant, ways) {
  const unclear = ways.filter(way => way.unclear && way.state !== "ended");
  const names = test => [...new Set(unclear.filter(test).map(way => way.unclear.name))].sort().join("|");
  return {
    permission: new Map([...PERMISSIONS].map(([id, permission]) => [id, names(way => way.entra ? !way.unclear.places || way.unclear.places.some(source => permission.sources.includes(source)) : permission.sources.some(source => way.sources.has(source)))])),
    "device-access": new Map([...tenant.deviceGroups].map(([id, group]) => [id, names(way => way.entra ? !way.unclear.places || way.unclear.places.some(source => DEVICE_SOURCES.includes(source)) : way.named.length ? way.named.includes(group.name) : reachesDevices(way))]))
  };
}

/** Map(person -> Map(scope -> status)): every scope once, whatever number of assignments names it. */
export function expectedScopes(tenant) {
  const result = new Map([...tenant.users.values()].map(name => [name, new Map()]));
  for (const way of waysOf(tenant)) {
    const people = tenant.groups.has(way.target) ? allMembers(tenant, way.target) : new Set([way.target]);
    // The whole tenant is an application scope of an export; a local model only lists the data sources.
    const scopes = [...[...way.sources].map(source => `data source ${source}`), ...way.named.map(name => `device scope ${name}`), ...(way.everything ? ["future data sources"] : []), ...(way.everything && !tenant.local || way.entra && way.directory === "/" ? ["entire tenant"] : []), ...(way.entra && way.directory !== "/" ? [way.directory] : [])];
    const off = scope => [...way.switchedOff].some(source => scope === `data source ${source}`) || way.sources.size > 0 && [...way.sources].every(source => way.switchedOff.has(source));
    for (const person of people) for (const scope of scopes) {
      const found = result.get(tenant.users.get(person));
      found.set(scope, [...(found.get(scope) || []), off(scope) || way.state !== "active" ? "inactive" : way.grants.size ? activeStatus(way, tenant) : "indeterminate"]);
    }
  }
  return new Map([...result].map(([name, found]) => [name, strongest(found)]));
}

const weight = levels => (levels.has("read") ? 1 : 0) + (levels.has("manage") ? 2 : 0);
// Device scopes named by the assignments; null means that none of them limits the
// devices. They only concern a permission that applies to devices on that way.
function devicesOf(ways, permission) {
  const onDevices = ways.filter(way => hasEffect(way, permission, DEVICE_SOURCES) && (!way.entra || way.everyDevice));
  return onDevices.some(way => !way.named.length) ? null : [...union(onDevices.map(way => way.named))].sort();
}
const limitsOf = (ways, permission) => JSON.stringify([[...union(ways.map(way => effectiveSources(way, permission)))].sort(), ways.some(way => way.everything), devicesOf(ways, permission), [...union(ways.map(way => way.entra ? [way.directory] : []))].sort()]);
function deviceText(before, after, permission) {
  const from = devicesOf(before, permission), to = devicesOf(after, permission), names = (list, ways) => list === null ? "no limit" : list.join(", ") || (ways.some(way => way.entra && hasEffect(way, permission, DEVICE_SOURCES)) ? "not stated" : "none");
  if (JSON.stringify(from) === JSON.stringify(to)) return null;
  if (from === null || to === null) return `Device scopes: ${names(from, before)} → ${names(to, after)}`;
  const added = to.filter(name => !from.includes(name)), removed = from.filter(name => !to.includes(name));
  return `Device scopes: ${[added.length ? `added ${names(added)}` : "", removed.length ? `removed ${names(removed)}` : ""].filter(Boolean).join("; ")}`;
}
function accessOf(tenant, ways, who) {
  const groups = [...tenant.groups.keys()].filter(group => group !== who && (allMembers(tenant, group).has(who) || childGroups(tenant, group).includes(who))), own = new Set([who, ...groups]);
  const mine = ways.filter(way => own.has(way.target) && way.state !== "ended"), permissions = new Map();
  for (const way of mine) for (const [permission, levels] of way.grants) {
    if (!hasEffect(way, permission)) continue;
    const entry = permissions.get(permission) || { active: new Set(), eligible: new Set(), ways: [], all: [] };
    levels.forEach(level => entry[way.state].add(level)); if (way.state === "active") entry.ways.push(way);
    entry.all.push(way);
    permissions.set(permission, entry);
  }
  const byList = mine.some(way => way.state === "active" && !way.entra && !way.named.length && reachesDevices(way));
  const unclear = new Map();
  for (const way of mine) if (way.unclear) unclear.set(way.unclear.name, unclear.get(way.unclear.name) === "active" ? "active" : way.state);
  return { permissions, unclear, unclearWays: mine.filter(way => way.unclear), devices: byList ? [...tenant.deviceGroups].filter(([, group]) => group.accessList?.some(item => own.has(item))).map(([, group]) => group.name) : null };
}

/**
 * Map(person or group -> Map(kind of change -> sorted permission or device scope
 * names)). The extra entry "devices" maps a permission to the device scope text.
 */
export function expectedChanges(before, after) {
  const result = new Map(), waysBefore = waysOf(before), waysAfter = waysOf(after), nothing = { active: new Set(), eligible: new Set(), ways: [], all: [] };
  // A way through a group whose members the later export does not contain may still
  // exist there, as long as the assignment still names that group.
  const unseen = (ways, who) => ways.filter(way => way.target !== who && after.uncaptured.has(way.target) && waysAfter.some(item => item.key === way.key && item.target === way.target));
  const targets = new Set([...waysBefore, ...waysAfter].map(way => way.target));
  // An assigned group stands for itself if neither export shows a member. A group
  // that lost its last assignment is no longer exported, and neither are its members.
  const exported = new Map([before, after].map(tenant => [tenant, new Set(exportedGroups(tenant).groups)]));
  const empty = group => [before, after].every(tenant => !exported.get(tenant).has(group) || !allMembers(tenant, group).size && !childGroups(tenant, group).length);
  const unread = group => after.uncaptured.has(group) && waysAfter.some(way => way.target === group);
  for (const who of [...before.users.keys(), ...[...before.groups.keys()].filter(group => targets.has(group) && (empty(group) || unread(group)))]) {
    const from = accessOf(before, waysBefore, who), to = accessOf(after, waysAfter, who), changes = new Map(), devices = new Map();
    const note = (kind, name) => changes.set(kind, [...(changes.get(kind) || []), name].sort());
    for (const permission of new Set([...from.permissions.keys(), ...to.permissions.keys()])) {
      const old = from.permissions.get(permission) || nothing, now = to.permissions.get(permission) || nothing, label = PERMISSIONS.get(permission).label;
      const hidden = unseen(old.all, who), stillPossible = state => union([now[state], ...hidden.filter(way => way.state === state).map(way => way.grants.get(permission))]);
      const less = (state, kind) => note(weight(stillPossible(state)) < weight(old[state]) ? kind : "no-longer-captured", label);
      if (old.active.size && now.active.size) {
        const difference = weight(now.active) - weight(old.active), seen = old.ways.filter(way => !hidden.includes(way));
        if (difference > 0) note("raised", label);
        else if (difference) less("active", "lowered");
        else if (seen.length && limitsOf(seen, permission) !== limitsOf(now.ways, permission)) { note("scope", label); devices.set(label, deviceText(seen, now.ways, permission)); }
      } else if (now.active.size) note("gained", label);
      else if (old.active.size) note(hidden.some(way => way.state === "active") ? "no-longer-captured" : "lost", label);
      else if (weight(now.eligible) > weight(old.eligible)) note("eligible", label);
      else if (weight(now.eligible) < weight(old.eligible)) less("eligible", "no-longer-eligible");
    }
    // What a role without a known effect gives or takes away stays undetermined.
    for (const name of new Set([...from.unclear.keys(), ...to.unclear.keys()])) if (from.unclear.get(name) !== to.unclear.get(name) && !unseen(from.unclearWays.filter(way => way.unclear.name === name), who).length) note("undetermined", name);
    if (from.devices && to.devices) {
      // Only an export that knows every group on the access list can deny a person.
      const complete = (tenant, name) => [...tenant.deviceGroups.values()].find(group => group.name === name).accessList.every(group => group === who || !tenant.uncaptured.has(group));
      to.devices.filter(name => !from.devices.includes(name)).forEach(name => note(complete(before, name) ? "device-scope-gained" : "first-captured", name));
      from.devices.filter(name => !to.devices.includes(name)).forEach(name => note(complete(after, name) ? "device-scope-lost" : "no-longer-captured", name));
    }
    if (changes.size) result.set(before.users.get(who) || before.groups.get(who), Object.assign(changes, { devices }));
  }
  return result;
}

/** True if the later export no longer contains an object of the earlier one. */
export function losesObjects(before, after) {
  const ids = tenant => new Set(["principals", "defenderRoleDefinitions", "deviceGroupObservations"].flatMap(collection => exportTenant(tenant, tenant.baseTime, "x").data[collection].map(item => item.sourceId)));
  const later = ids(after);
  return [...ids(before)].some(item => !later.has(item));
}

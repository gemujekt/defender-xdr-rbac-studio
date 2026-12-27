// Independent reference for "Who can do this?" and "What changed?".
//
// Builds random tenant exports from a simple model and calculates the expected
// answers from that model. It deliberately imports nothing from src/: a mistake
// in the application must not repeat itself here. Only two reference tables are
// read as data, the permission catalog and Microsoft's mapping of Entra roles.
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
const ACTIONS = new Map(JSON.parse(read("definitions/microsoft-defender-actions.v3.json")).actions.map(item => [item.action, item.grants]));

const ALL_SOURCES = new Set([...PERMISSIONS.values()].flatMap(item => item.sources).concat("endpoint", "vulnerability", "office", "identity", "cloudApps", "cloud", "exposure", "threatIntelligence", "sentinel"));
const SCOPE_SOURCES = { Mde: ["endpoint", "vulnerability"], Mdo: ["office"], Mdi: ["identity"], SecureScoreExternal: ["exposure"] };
const DEVICE_SOURCES = ["endpoint", "vulnerability"];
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
  return { baseTime, users, groups, members, parentOf, deviceGroups, roles, assignments, entra };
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

export function exportTenant(tenant, capturedAt, snapshotId) {
  const time = offset => new Date(capturedAt + offset).toISOString(), at = value => new Date(value).toISOString();
  const entity = (sourceKind, sourceId, payload) => ({ sourceId, sourceKind, capturedAt: time(0), rawRef: null, payload });
  const snapshot = JSON.parse(read("demo-data/05-nordlicht-werke-extended-tenant-snapshot.json"));
  Object.assign(snapshot, { snapshotId, capturedAt: time(0), publishedAt: time(60_000), tenant: { id: "90000000-0000-4000-8000-000000000009", displayName: "Reference tenant", verifiedDomains: ["reference.example"] } });
  snapshot.sources.push({ ...structuredClone(snapshot.sources[0]), id: "defender-device-groups-portal", kind: "portal-evidence", apiVersion: null, endpoint: null, pages: 0, collections: ["deviceGroupObservations"] });
  snapshot.sources.forEach(source => Object.assign(source, { startedAt: time(-20_000), completedAt: time(30_000) }));
  const { targets, groups } = exportedGroups(tenant);
  const users = [...union(groups.map(group => tenant.members.get(group)).concat([[...targets].filter(target => tenant.users.has(target))]))].sort();
  const entra = kind => [...tenant.entra].filter(([, item]) => item.kind === kind).map(([assignmentId, item]) => [assignmentId, item, { id: assignmentId, roleDefinitionId: item.role, principalId: item.target, directoryScopeId: "/", appScopeId: null }]);
  const started = at(tenant.baseTime - 3 * DAY);
  snapshot.data = {
    ...snapshot.data,
    defenderRoleDefinitions: [...tenant.roles].map(([roleId, role]) => entity("graph-defender", roleId, { id: roleId, displayName: role.name, description: "", isBuiltIn: false, rolePermissions: [{ allowedResourceActions: [...role.actions].sort() }] })),
    defenderRoleAssignments: [...tenant.assignments].map(([assignmentId, item]) => entity("graph-defender", assignmentId, { id: assignmentId, displayName: item.name, roleDefinitionId: item.role, principalIds: [...item.targets].sort(), appScopeIds: item.scopes })),
    defenderCustomAppScopes: [...union([...tenant.assignments.values()].map(item => item.scopes.filter(scope => scope.startsWith("/DeviceGroup/"))))].map(scope => entity("graph-defender", scope, { id: scope, displayName: tenant.deviceGroups.get(scope.split("/").at(-1)).name, type: "DeviceGroup" })),
    // Microsoft Graph lists every role definition, whether it is assigned or not.
    entraRoleDefinitions: [...ENTRA_ROLES].map(([templateId, role]) => entity("graph-entra", templateId, { id: templateId, templateId, displayName: role.name, description: "", isBuiltIn: true, rolePermissions: [{ allowedResourceActions: ["microsoft.directory/auditLogs/allProperties/read"] }] })),
    entraRoleAssignments: entra("direct").map(([assignmentId, , payload]) => entity("graph-entra", assignmentId, payload)),
    pimActiveInstances: entra("active").map(([assignmentId, item, payload]) => entity("graph-pim", assignmentId, { ...payload, startDateTime: started, endDateTime: at(tenant.baseTime + (item.ended ? -2 : 5) * DAY), assignmentType: "Activated", memberType: "Direct" })),
    pimEligibleInstances: entra("eligible").map(([assignmentId, , payload]) => entity("graph-pim", assignmentId, { ...payload, startDateTime: started, endDateTime: null, memberType: "Direct" })),
    principals: [...groups.map(group => entity("graph-entra", group, { id: group, displayName: tenant.groups.get(group), "@odata.type": "#microsoft.graph.group" })), ...users.map(user => entity("graph-entra", user, { id: user, displayName: tenant.users.get(user), userPrincipalName: `${tenant.users.get(user).replace(" ", ".").toLowerCase()}@reference.example`, "@odata.type": "#microsoft.graph.user" }))],
    groupMemberships: groups.map(group => entity("graph-groups", group, { id: group, groupId: group, memberIds: [...allMembers(tenant, group), ...childGroups(tenant, group)].sort(), relationship: "transitive" })),
    devices: [],
    deviceGroupObservations: [...tenant.deviceGroups].map(([groupId, group], index) => group.accessList === null
      ? entity("mde-machines", groupId, { id: groupId, rbacGroupId: Number(groupId), rbacGroupName: group.name, deviceIds: [], deviceCount: 3 })
      : entity("portal-evidence", groupId, { id: groupId, name: group.name, rank: String(index + 1), remediation: "Full remediation", rules: "Tag = x", accessGroupIds: group.accessList, deviceIds: [] }))
  };
  return snapshot;
}

// --- expected answers
function waysOf(tenant) {
  const defender = [...tenant.assignments.values()].flatMap(item => {
    const grants = new Map();
    for (const action of tenant.roles.get(item.role).actions) for (const grant of ACTIONS.get(action)) grants.set(grant.permissionId, new Set([...(grants.get(grant.permissionId) || []), grant.level]));
    const named = item.scopes.filter(scope => scope.startsWith("/DeviceGroup/")).map(scope => tenant.deviceGroups.get(scope.split("/").at(-1)).name);
    const sources = item.scopes.includes("/") ? ALL_SOURCES : union(item.scopes.map(scope => SCOPE_SOURCES[scope] || DEVICE_SOURCES));
    return [...item.targets].map(target => ({ target, grants, sources, everything: item.scopes.includes("/"), named, state: "active", entra: null }));
  });
  const directory = [...tenant.entra.values()].map(item => ({
    target: item.target, sources: new Set(), named: [], entra: ENTRA_ROLES.get(item.role), state: item.kind === "eligible" ? "eligible" : item.ended ? "ended" : "active",
    grants: new Map(Object.entries(ENTRA_ROLES.get(item.role).permissions).map(([permission, level]) => [permission, new Set(level === "read-manage" ? ["read", "manage"] : [level])]))
  }));
  return [...defender, ...directory];
}
const hasEffect = (way, permission, only = [...ALL_SOURCES]) => PERMISSIONS.get(permission).sources.some(source => only.includes(source) && (way.entra ? way.entra.bySource[permission]?.[source] : way.sources.has(source)));
const reachesDevices = way => DEVICE_SOURCES.some(source => way.sources.has(source));
const STATUSES = ["confirmed", "possible", "indeterminate", "inactive", "not-applicable"];
// Microsoft Graph does not say whether a workload uses Unified RBAC, so a
// Defender assignment is never more than "possible".
const activeStatus = way => way.state !== "active" ? "inactive" : way.entra ? "confirmed" : "possible";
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
  return {
    permission: new Map([...PERMISSIONS.keys()].map(permission => [permission, collect(way => !way.grants.has(permission) ? null : hasEffect(way, permission) ? activeStatus(way) : "not-applicable")])),
    "device-access": new Map([...tenant.deviceGroups].map(([groupId, group]) => [groupId, collect((way, person) => {
      if (![...way.grants.keys()].some(permission => hasEffect(way, permission, DEVICE_SOURCES))) return null;
      if (way.entra) return activeStatus(way);
      if (way.named.length) return way.named.includes(group.name) ? "possible" : null;
      if (group.accessList === null) return "indeterminate";
      return !group.accessList.length || group.accessList.some(item => members.get(item).has(person)) ? "possible" : null;
    })]))
  };
}

/** Map(person -> Map(scope -> status)): every scope once, whatever number of assignments names it. */
export function expectedScopes(tenant) {
  const result = new Map([...tenant.users.values()].map(name => [name, new Map()]));
  for (const way of waysOf(tenant)) {
    const people = tenant.groups.has(way.target) ? allMembers(tenant, way.target) : new Set([way.target]);
    const scopes = [...[...way.sources].map(source => `data source ${source}`), ...way.named.map(name => `device scope ${name}`), ...(way.everything ? ["future data sources"] : []), ...(way.everything || way.entra ? ["entire tenant"] : [])];
    for (const person of people) for (const scope of scopes) {
      const found = result.get(tenant.users.get(person));
      found.set(scope, [...(found.get(scope) || []), way.grants.size ? activeStatus(way) : "indeterminate"]);
    }
  }
  return new Map([...result].map(([name, found]) => [name, strongest(found)]));
}

const weight = levels => (levels.has("read") ? 1 : 0) + (levels.has("manage") ? 2 : 0);
// Device scopes named by the assignments; null means that none of them limits the devices.
const devicesOf = ways => ways.some(way => !way.entra && !way.named.length && reachesDevices(way)) ? null : [...union(ways.map(way => way.named))].sort();
const limitsOf = ways => JSON.stringify([[...union(ways.map(way => way.sources))].sort(), ways.some(way => way.everything), devicesOf(ways), ways.some(way => way.entra)]);
function deviceText(before, after) {
  const from = devicesOf(before), to = devicesOf(after), names = list => list === null ? "no limit" : list.join(", ") || "none";
  if (JSON.stringify(from) === JSON.stringify(to)) return null;
  if (from === null || to === null) return `Device scopes: ${names(from)} → ${names(to)}`;
  const added = to.filter(name => !from.includes(name)), removed = from.filter(name => !to.includes(name));
  return `Device scopes: ${[added.length ? `added ${names(added)}` : "", removed.length ? `removed ${names(removed)}` : ""].filter(Boolean).join("; ")}`;
}
function accessOf(tenant, ways, who) {
  const groups = [...tenant.groups.keys()].filter(group => group !== who && (allMembers(tenant, group).has(who) || childGroups(tenant, group).includes(who))), own = new Set([who, ...groups]);
  const mine = ways.filter(way => own.has(way.target) && way.state !== "ended"), permissions = new Map();
  for (const way of mine) for (const [permission, levels] of way.grants) {
    const entry = permissions.get(permission) || { active: new Set(), eligible: new Set(), ways: [] };
    levels.forEach(level => entry[way.state].add(level)); if (way.state === "active") entry.ways.push(way);
    permissions.set(permission, entry);
  }
  const byList = mine.some(way => way.state === "active" && !way.entra && !way.named.length && reachesDevices(way));
  return { permissions, devices: byList ? [...tenant.deviceGroups].filter(([, group]) => group.accessList?.some(item => own.has(item))).map(([, group]) => group.name) : null };
}

/**
 * Map(person or group -> Map(kind of change -> sorted permission or device scope
 * names)). The extra entry "devices" maps a permission to the device scope text.
 */
export function expectedChanges(before, after) {
  const result = new Map(), waysBefore = waysOf(before), waysAfter = waysOf(after), nothing = { active: new Set(), eligible: new Set(), ways: [] };
  const targets = new Set([...waysBefore, ...waysAfter].map(way => way.target));
  // An assigned group stands for itself if neither export shows a member. A group
  // that lost its last assignment is no longer exported, and neither are its members.
  const exported = new Map([before, after].map(tenant => [tenant, new Set(exportedGroups(tenant).groups)]));
  const empty = group => [before, after].every(tenant => !exported.get(tenant).has(group) || !allMembers(tenant, group).size && !childGroups(tenant, group).length);
  for (const who of [...before.users.keys(), ...[...before.groups.keys()].filter(group => targets.has(group) && empty(group))]) {
    const from = accessOf(before, waysBefore, who), to = accessOf(after, waysAfter, who), changes = new Map(), devices = new Map();
    const note = (kind, name) => changes.set(kind, [...(changes.get(kind) || []), name].sort());
    for (const permission of new Set([...from.permissions.keys(), ...to.permissions.keys()])) {
      const old = from.permissions.get(permission) || nothing, now = to.permissions.get(permission) || nothing, label = PERMISSIONS.get(permission).label;
      if (old.active.size && now.active.size) {
        const difference = weight(now.active) - weight(old.active);
        if (difference) note(difference > 0 ? "raised" : "lowered", label);
        else if (limitsOf(old.ways) !== limitsOf(now.ways)) { note("scope", label); devices.set(label, deviceText(old.ways, now.ways)); }
      } else if (now.active.size) note("gained", label);
      else if (old.active.size) note("lost", label);
      else if (weight(now.eligible) !== weight(old.eligible)) note(weight(now.eligible) > weight(old.eligible) ? "eligible" : "no-longer-eligible", label);
    }
    if (from.devices && to.devices) {
      to.devices.filter(name => !from.devices.includes(name)).forEach(name => note("device-scope-gained", name));
      from.devices.filter(name => !to.devices.includes(name)).forEach(name => note("device-scope-lost", name));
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

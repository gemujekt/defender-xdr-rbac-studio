import { combineAccessLevels } from "./access-holders.mjs";
import {
  compareText,
  DEVICE_DATA_SOURCES,
  diagnostic,
  finishDiagnostics,
  identifier,
  prepareAccessModel,
  principalDescriptor,
  scopeIdentity
} from "./effective-access-explorer.mjs";
import { collectionSourceStatus, unknownDeviceGroupFields } from "./tenant-snapshot-project-mapping.mjs";

export const PROJECT_CHANGE_REPORT_API_VERSION = "1.0.0";

const LEVEL_WEIGHT = Object.freeze({ read: 1, manage: 2, "read-manage": 3 });
const MEMBERSHIPS = "groupMemberships";
const COVERED_COLLECTIONS = Object.freeze(["defenderRoleAssignments", "entraRoleAssignments", "pimActiveInstances", "pimEligibleInstances", MEMBERSHIPS, "deviceGroupObservations"]);
// A state outranks the ones after it when a person has several ways.
const STATES = Object.freeze(["active", "indeterminate", "unobserved", "eligible", "none"]);
const STATE_ORDER = new Map(STATES.map((state, index) => [state, index]));
const NOT_YET = new Set(["eligible-not-active", "not-yet-valid"]);
const KIND_ORDER = Object.freeze({ role: 0, assignment: 1, membership: 2, "device-group": 3, principal: 4 });
const DIRECTION_EFFECT = Object.freeze({
  gained: "more", raised: "more", activated: "more", eligible: "more", "device-scope-gained": "more",
  lost: "less", lowered: "less", deactivated: "less", "no-longer-eligible": "less", "device-scope-lost": "less",
  undetermined: "uncertain", unobserved: "uncertain", "first-captured": "uncertain", "no-longer-captured": "uncertain"
});
const DIRECTION_ORDER = new Map(["gained", "activated", "raised", "device-scope-gained", "eligible", "lost", "deactivated", "lowered", "device-scope-lost",
  "no-longer-eligible", "scope", "undetermined", "unobserved", "first-captured", "no-longer-captured"].map((direction, index) => [direction, index]));

const asArray = value => Array.isArray(value) ? value : [];
const sorted = values => [...values].sort(compareText);
const uniqueText = values => sorted(new Set(asArray(values).map(scopeIdentity).filter(Boolean)));
const absent = entity => entity?.sourcePresence?.status === "absent-non-authoritative";
const byText = select => (left, right) => select(left).localeCompare(select(right), "en") || compareText(left.id, right.id);
const difference = (left, right) => { const known = new Set(right); return left.filter(value => !known.has(value)); };
const references = entity => [entity?.id, entity?.externalId, entity?.templateId].map(identifier).filter(Boolean);

function combineEffects(effects) {
  const values = new Set(effects);
  if (values.has("mixed") || (values.has("more") && values.has("less"))) return "mixed";
  return values.has("more") ? "more" : values.has("less") ? "less" : values.has("uncertain") ? "uncertain" : "neutral";
}

// The same directory object can have another ID in the older model. The later
// ID is used on both sides; provider IDs decide, never display names.
function identityMap(before, after) {
  const known = new Map();
  for (const entity of after) for (const reference of references(entity)) if (!known.has(reference)) known.set(reference, identifier(entity.id));
  return new Map(before.map(entity => {
    const id = identifier(entity?.id);
    return [id, references(entity).map(reference => known.get(reference)).find(Boolean) || id];
  }));
}

function coverage(project) {
  const snapshot = project.graphImports?.evidence?.snapshot;
  // Without a data state the model itself is the complete statement.
  if (!snapshot || !Array.isArray(snapshot.sources)) return Object.fromEntries(COVERED_COLLECTIONS.map(collection => [collection, true]));
  return Object.fromEntries(COVERED_COLLECTIONS.map(collection => [collection, collectionSourceStatus(snapshot, collection) === "complete"]));
}

function assignmentCollection(evaluated) {
  if (evaluated.role.collection !== "importedEntraRoles") return "defenderRoleAssignments";
  const { kind, assignmentType } = evaluated.source.entity;
  if ([kind, assignmentType].includes("pim-eligible")) return "pimEligibleInstances";
  return [kind, assignmentType].includes("pim-active") ? "pimActiveInstances" : "entraRoleAssignments";
}

// Limits of an assignment by dimension. For devices, null means "no limit".
function assignmentLimits(entity, entraRole) {
  const devices = uniqueText([...asArray(entity.deviceScopes), ...asArray(entity.deviceScopeRefs).map(item => item?.label || item?.name || item)]);
  const sources = uniqueText(entity.dataSources);
  const reachesDevices = !entraRole && (devices.length > 0 || sources.some(source => DEVICE_DATA_SOURCES.has(source)));
  return {
    "data-source": [...sources, ...(entity.includeFutureSources === true ? ["*"] : [])],
    device: reachesDevices ? (devices.length ? devices : null) : [],
    identity: uniqueText(entity.identityScopes),
    cloud: uniqueText(entity.cloudScopes),
    "data-collection": uniqueText(entity.dataCollections),
    directory: uniqueText([entity.directoryScopeId, entity.appScopeId, ...asArray(entity.directoryScopeIds)].filter(Boolean)),
    other: uniqueText(asArray(entity.unresolvedScopeRefs))
  };
}
const DIMENSIONS = Object.freeze(["data-source", "device", "identity", "cloud", "data-collection", "directory", "other"]);

function assignmentState(evaluated) {
  if (evaluated.activity.status === "unknown") return "indeterminate";
  if (evaluated.activity.status === "inactive") return NOT_YET.has(evaluated.activity.reason) ? "eligible" : "none";
  if (evaluated.activation === "inactive") return "none";
  return absent(evaluated.roleEntity) ? "unobserved" : "active";
}

function prepareSide(side, name, maps, add) {
  if (!side?.project || typeof side.project !== "object") throw new TypeError(`The comparison requires a project for “${name}”.`);
  // The comparison needs only who belongs to which group, not the evidence of
  // each membership; that keeps it fast for tenants with many group members.
  const model = prepareAccessModel(side.project, { asOf: side.asOf, membershipComplete: side.membershipComplete }, (severity, code, path, message, details) => add(severity, code, `/${name}${path}`, message, details));
  const principalKey = id => maps.principals.get(id) || id;
  const principals = new Map([...model.principals.values()].map(entry => [principalKey(entry.id), { ...principalDescriptor(entry), entity: entry.entity }]));
  const parents = new Map();
  for (const edge of asArray(side.membershipEdges)) {
    const memberId = identifier(edge?.memberId), groupId = identifier(edge?.groupId);
    if (memberId === groupId || !model.principals.has(memberId) || principals.get(principalKey(groupId))?.type !== "group") continue;
    const member = principalKey(memberId);
    if (!parents.has(member)) parents.set(member, new Set());
    parents.get(member).add(principalKey(groupId));
  }
  const withMembers = new Set([...parents.values()].flatMap(groups => [...groups]));
  const closures = new Map();
  const groupsOf = id => {
    if (closures.has(id)) return closures.get(id);
    const found = new Set(), queue = [id];
    while (queue.length) for (const parent of parents.get(queue.pop()) || []) if (parent !== id && !found.has(parent)) { found.add(parent); queue.push(parent); }
    closures.set(id, found);
    return found;
  };
  const roles = new Map(), assignments = new Map(), byTarget = new Map();
  for (const collection of ["roles", "importedEntraRoles"]) {
    for (const entity of asArray(side.project[collection])) {
      const key = `${collection}/${maps.roles.get(identifier(entity?.id)) || identifier(entity?.id)}`;
      roles.set(key, { key, collection, id: identifier(entity?.id), name: identifier(entity?.name ?? entity?.displayName) || identifier(entity?.id), entity });
    }
  }
  for (const evaluated of model.assignments) {
    const roleKey = `${evaluated.role.collection}/${maps.roles.get(evaluated.role.id) || evaluated.role.id}`;
    const key = `${roleKey}/${maps.assignments.get(evaluated.source.id) || evaluated.source.id}`;
    const entity = evaluated.source.entity;
    const item = {
      key, roleKey, id: evaluated.source.id, name: evaluated.descriptor.name, entity,
      role: { id: evaluated.role.id, name: evaluated.role.name, source: evaluated.role.source },
      targets: new Set(evaluated.targets.map(target => principalKey(target.id))),
      grants: new Map(evaluated.actions.grants.map(grant => [grant.action, grant.level])),
      limits: assignmentLimits(entity, evaluated.role.collection === "importedEntraRoles"),
      state: assignmentState(evaluated), activity: evaluated.activity, collection: assignmentCollection(evaluated)
    };
    item.signature = JSON.stringify([item.state, [...item.grants].sort(), item.limits]);
    assignments.set(key, item);
    for (const target of item.targets) {
      if (!byTarget.has(target)) byTarget.set(target, []);
      byTarget.get(target).push(item);
    }
  }
  const deviceGroups = new Map();
  for (const entry of model.deviceGroups.values()) {
    const key = maps.deviceGroups.get(entry.id) || entry.id, unknown = unknownDeviceGroupFields(entry.entity);
    const list = unknown.includes("accessGroupIds") || !Array.isArray(entry.entity.accessGroupIds) ? null : sorted(new Set(entry.entity.accessGroupIds.map(identifier).filter(Boolean).map(principalKey)));
    deviceGroups.set(key, { key, id: entry.id, name: identifier(entry.entity.name) || entry.id, entity: entry.entity, list, unknown });
  }
  return { name, model, principals, groupsOf, parents, withMembers, roles, assignments, byTarget, deviceGroups, covered: coverage(side.project) };
}

// All assignments of an identity: direct ones and those of its groups.
function waysOf(side, id) {
  const ways = (side.byTarget.get(id) || []).map(assignment => ({ assignment, target: id }));
  for (const groupId of side.groupsOf(id)) for (const assignment of side.byTarget.get(groupId) || []) ways.push({ assignment, target: groupId });
  return ways;
}

function permissionStates(ways) {
  const result = new Map();
  for (const way of ways) {
    if (way.assignment.state === "none") continue;
    for (const [id, level] of way.assignment.grants) {
      const current = result.get(id);
      if (!current || STATE_ORDER.get(way.assignment.state) < STATE_ORDER.get(current.state)) result.set(id, { state: way.assignment.state, levels: [level], ways: [way] });
      else if (current.state === way.assignment.state) { current.levels.push(level); current.ways.push(way); }
    }
  }
  for (const item of result.values()) item.level = combineAccessLevels(item.levels);
  return result;
}

function combinedLimits(ways) {
  return Object.fromEntries(DIMENSIONS.map(dimension => {
    const values = ways.map(way => way.assignment.limits[dimension]);
    return [dimension, values.some(value => value === null) ? null : sorted(new Set(values.flat()))];
  }));
}

function limitChanges(before, after) {
  return DIMENSIONS.flatMap(dimension => {
    const from = before[dimension], to = after[dimension];
    if (JSON.stringify(from) === JSON.stringify(to)) return [];
    if (from === null || to === null) return [{ dimension, before: from, after: to, added: [], removed: [], effect: to === null ? "more" : "less" }];
    const added = difference(to, from), removed = difference(from, to);
    return [{ dimension, before: from, after: to, added, removed, effect: added.length && removed.length ? "mixed" : added.length ? "more" : "less" }];
  });
}

// Why a way exists on one side and has no equal on the other one.
function causeOf(way, id, permissionId, other, suffix) {
  const { assignment, target } = way, counterpart = other.assignments.get(assignment.key);
  const cause = (code, group = null) => ({ code, assignment: { id: assignment.id, name: assignment.name }, role: assignment.role, group });
  if (!counterpart) return cause(`${other.roles.has(assignment.roleKey) ? "assignment" : "role"}-${suffix}`);
  if (!counterpart.targets.has(target)) return cause(`target-${suffix}`);
  if (target !== id && !other.groupsOf(id).has(target)) return cause(`membership-${suffix}`, target);
  const level = counterpart.grants.get(permissionId);
  if (!level || LEVEL_WEIGHT[level] < LEVEL_WEIGHT[assignment.grants.get(permissionId)]) return cause(`role-permission-${suffix}`);
  if (counterpart.state !== assignment.state) return cause(counterpart.activity.reason === "expired" ? "ended" : counterpart.state === "unobserved" ? "unobserved" : assignment.activity.reason === "expired" ? "ended" : `status-${suffix}`);
  if (counterpart.signature !== assignment.signature) return cause("scope-changed");
  return null;
}

function uniqueCauses(ways, id, permissionId, own, other, suffix) {
  const causes = new Map();
  for (const way of ways) {
    const cause = causeOf(way, id, permissionId, other, suffix);
    if (!cause) continue;
    if (cause.group) cause.group = { id: own.principals.get(cause.group)?.id || cause.group, name: own.principals.get(cause.group)?.displayName || cause.group };
    causes.set(`${cause.code}|${cause.assignment.id}|${cause.group?.id || ""}`, cause);
  }
  return [...causes.values()].sort((left, right) => compareText(left.code, right.code) || compareText(left.assignment.id, right.assignment.id));
}

// A way whose kind of data the other state does not contain says nothing about a change.
const comparableWays = (ways, id, other) => ways.filter(way => other.covered[way.assignment.collection] && (way.target === id || other.covered[MEMBERSHIPS]));
const comparable = (ways, id, other) => comparableWays(ways, id, other).length > 0;
const levelOf = (ways, permissionId) => combineAccessLevels(ways.map(way => way.assignment.grants.get(permissionId)));

function permissionChange(id, permissionId, from, to, before, after) {
  const fromState = from?.state || "none", toState = to?.state || "none";
  const gaining = STATE_ORDER.get(toState) < STATE_ORDER.get(fromState);
  if (fromState === toState) {
    // Without a clear state on both sides there is no statement about a change.
    if (!["active", "eligible"].includes(fromState)) return null;
    const active = fromState === "active";
    const levelChange = (old, next) => LEVEL_WEIGHT[next] > LEVEL_WEIGHT[old] ? "up" : LEVEL_WEIGHT[next] < LEVEL_WEIGHT[old] ? "down" : null;
    const waysFrom = comparableWays(from.ways, id, after), waysTo = comparableWays(to.ways, id, before);
    const measured = waysFrom.length && waysTo.length ? levelChange(levelOf(waysFrom, permissionId), levelOf(waysTo, permissionId)) : null;
    if (measured === "up") return { direction: active ? "raised" : "eligible", causes: uniqueCauses(waysTo, id, permissionId, after, before, "added"), scopes: [] };
    if (measured === "down") return { direction: active ? "lowered" : "no-longer-eligible", causes: uniqueCauses(waysFrom, id, permissionId, before, after, "removed"), scopes: [] };
    // The rest of a difference comes from data that only one state contains.
    const captured = levelChange(from.level, to.level);
    if (captured === "up") return { direction: "first-captured", causes: uniqueCauses(to.ways, id, permissionId, after, before, "added"), scopes: [] };
    if (captured === "down") return { direction: "no-longer-captured", causes: uniqueCauses(from.ways, id, permissionId, before, after, "removed"), scopes: [] };
    if (!active || !waysFrom.length || !waysTo.length) return null;
    const scopes = limitChanges(combinedLimits(waysFrom), combinedLimits(waysTo));
    if (!scopes.length) return null;
    const causes = [...uniqueCauses(waysTo, id, permissionId, after, before, "added"), ...uniqueCauses(waysFrom, id, permissionId, before, after, "removed")];
    return { direction: "scope", causes: [...new Map(causes.map(cause => [`${cause.code}|${cause.assignment.id}|${cause.group?.id || ""}`, cause])).values()], scopes };
  }
  if (gaining) {
    const causes = uniqueCauses(to.ways, id, permissionId, after, before, "added");
    if (!comparable(to.ways, id, before)) return { direction: "first-captured", causes, scopes: [] };
    const direction = { active: fromState === "none" ? "gained" : fromState === "eligible" ? "activated" : "gained", indeterminate: "undetermined", unobserved: "undetermined", eligible: "eligible" }[toState];
    // An object that was merely not observed before was never lost.
    return { direction: toState === "active" && ["unobserved", "indeterminate"].includes(fromState) ? "undetermined" : direction, causes, scopes: [] };
  }
  const causes = uniqueCauses(from.ways, id, permissionId, before, after, "removed");
  if (toState === "unobserved") return { direction: comparable(from.ways, id, after) ? "unobserved" : "no-longer-captured", causes, scopes: [] };
  if (!comparable(from.ways, id, after)) return { direction: "no-longer-captured", causes, scopes: [] };
  if (toState === "indeterminate") return { direction: "undetermined", causes, scopes: [] };
  if (fromState === "eligible") return { direction: "no-longer-eligible", causes, scopes: [] };
  if (fromState !== "active") return { direction: "undetermined", causes, scopes: [] };
  return { direction: toState === "eligible" || causes.every(cause => cause.code === "ended") && causes.length ? "deactivated" : "lost", causes, scopes: [] };
}

// Device scopes a person reaches by access list. Only scopes with a known, named
// list on both sides count here; a scope that was opened or closed for everyone
// is one object change and not a change for each person.
function comparableAccessLists(before, after) {
  const index = { before: new Map(), after: new Map(), names: new Map() };
  for (const [key, to] of after.deviceGroups) {
    const from = before.deviceGroups.get(key);
    if (!from?.list?.length || !to.list?.length || JSON.stringify(from.list) === JSON.stringify(to.list) && !before.covered[MEMBERSHIPS]) continue;
    index.names.set(key, to.name);
    for (const [side, list] of [["before", from.list], ["after", to.list]]) {
      for (const groupId of list) {
        if (!index[side].has(groupId)) index[side].set(groupId, []);
        index[side].get(groupId).push(key);
      }
    }
  }
  return index;
}

const reachesByList = ways => ways.some(way => way.assignment.state === "active" && way.assignment.limits.device === null);
const reachedByList = (side, id, type, index) => new Set([...(type === "group" ? [id] : []), ...side.groupsOf(id)].flatMap(groupId => index.get(groupId) || []));

function groupItems(changes) {
  const grouped = new Map();
  for (const { permissionId, from, to, change } of changes) {
    const key = JSON.stringify([change.direction, change.causes.map(cause => [cause.code, cause.assignment.id, cause.group?.id]), change.scopes]);
    if (!grouped.has(key)) grouped.set(key, { direction: change.direction, effect: change.direction === "scope" ? combineEffects(change.scopes.map(scope => scope.effect)) : DIRECTION_EFFECT[change.direction], causes: change.causes, scopes: change.scopes, permissions: [], deviceScopes: [] });
    grouped.get(key).permissions.push({ id: permissionId, before: from?.level || null, after: to?.level || null });
  }
  return [...grouped.values()];
}

function subjectChanges(id, before, after, lists) {
  const subject = after.principals.get(id) || before.principals.get(id);
  const waysBefore = waysOf(before, id), waysAfter = waysOf(after, id);
  const signature = ways => ways.map(way => `${way.assignment.key}|${way.target}|${way.assignment.signature}`).sort().join("\n");
  const items = [];
  if (signature(waysBefore) !== signature(waysAfter)) {
    const from = permissionStates(waysBefore), to = permissionStates(waysAfter);
    items.push(...groupItems(sorted(new Set([...from.keys(), ...to.keys()])).flatMap(permissionId => {
      const change = permissionChange(id, permissionId, from.get(permissionId), to.get(permissionId), before, after);
      return change ? [{ permissionId, from: from.get(permissionId), to: to.get(permissionId), change }] : [];
    })));
  }
  // If only one side is limited by access lists, the scope change already says so.
  if ((before.covered[MEMBERSHIPS] && after.covered[MEMBERSHIPS] || subject.type === "group") && reachesByList(waysBefore) && reachesByList(waysAfter)) {
    const listed = [reachedByList(before, id, subject.type, lists.before), reachedByList(after, id, subject.type, lists.after)];
    const scopes = (left, right) => sorted(difference([...left], [...right])).map(key => ({ id: key, name: lists.names.get(key) }));
    for (const [direction, found] of [["device-scope-gained", scopes(listed[1], listed[0])], ["device-scope-lost", scopes(listed[0], listed[1])]]) {
      if (found.length) items.push({ direction, effect: DIRECTION_EFFECT[direction], causes: [], scopes: [], permissions: [], deviceScopes: found });
    }
  }
  if (!items.length) return null;
  items.sort((left, right) => DIRECTION_ORDER.get(left.direction) - DIRECTION_ORDER.get(right.direction) || compareText(left.permissions[0]?.id || "", right.permissions[0]?.id || ""));
  const effects = items.map(item => item.effect).filter(effect => effect !== "uncertain");
  return { id: subject.id, name: subject.displayName, type: subject.type, userPrincipalName: subject.userPrincipalName || null, inCurrentState: after.principals.has(id), effect: effects.length ? combineEffects(effects) : "uncertain", items };
}

function named(side, other, keys) {
  return keys.map(key => side.principals.get(key) || other.principals.get(key) || { id: key, displayName: key }).map(item => ({ id: item.id, name: item.displayName })).sort(byText(item => item.name));
}
const setChange = (field, from, to, name = values => values) => {
  const added = difference(to, from), removed = difference(from, to);
  return added.length || removed.length ? [{ field, added: name(added), removed: name(removed) }] : [];
};
const valueChange = (field, before, after) => JSON.stringify(before ?? null) === JSON.stringify(after ?? null) ? [] : [{ field, before: before ?? null, after: after ?? null }];
const sizeEffect = detail => detail.added.length && detail.removed.length ? "mixed" : detail.added.length ? "more" : "less";

function presenceChange(from, to, covered, otherCovered) {
  if (from && !absent(from.entity) && to && absent(to.entity)) return covered ? "unobserved" : "no-longer-captured";
  if (from && absent(from.entity) && to && !absent(to.entity)) return "observed-again";
  if (!from) return absent(to.entity) ? null : otherCovered ? "added" : "first-captured";
  if (!to) return covered ? "removed" : "no-longer-captured";
  return null;
}

function roleChange(from, to) {
  const permissions = [from, to].map(role => role.entity.permissions || {});
  const entries = sorted(new Set(permissions.flatMap(Object.keys))).filter(id => permissions[0][id] !== permissions[1][id]).map(id => ({ id, before: permissions[0][id] || null, after: permissions[1][id] || null }));
  const details = [
    ...valueChange("name", from.name, to.name),
    ...(entries.length ? [{ field: "permissions", entries }] : []),
    ...setChange("unknown-actions", uniqueText(from.entity.unknownResourceActions), uniqueText(to.entity.unknownResourceActions))
  ];
  const effects = entries.map(entry => (LEVEL_WEIGHT[entry.after] || 0) > (LEVEL_WEIGHT[entry.before] || 0) ? "more" : "less");
  return { details, effect: combineEffects([...effects, ...(details.some(item => item.field === "unknown-actions") ? ["uncertain"] : [])]) };
}

function assignmentChange(from, to, before, after) {
  const time = entity => [entity.validFrom ?? entity.startDateTime ?? null, entity.validTo ?? entity.endDateTime ?? null];
  const targets = setChange("targets", sorted(from.targets), sorted(to.targets)).map(item => ({ ...item, added: named(after, before, item.added), removed: named(before, after, item.removed) }));
  const scopes = limitChanges(from.limits, to.limits);
  const status = from.state !== to.state ? [{ field: "status", before: from.state, after: to.state }] : [];
  const statusEffect = status.length ? [STATE_ORDER.get(to.state) < STATE_ORDER.get(from.state) ? "more" : "less"] : [];
  return {
    details: [...valueChange("name", from.name, to.name), ...targets, ...scopes.map(scope => ({ field: "scope", ...scope })), ...status, ...valueChange("period", time(from.entity), time(to.entity))],
    effect: combineEffects([...targets.map(sizeEffect), ...scopes.map(scope => scope.effect), ...statusEffect])
  };
}

function deviceGroupChange(from, to, before, after) {
  const unknown = new Set([...from.unknown, ...to.unknown]), details = [...valueChange("name", from.name, to.name)], effects = [];
  if (from.list && to.list) {
    for (const item of setChange("access-list", from.list, to.list)) {
      details.push({ ...item, added: named(after, before, item.added), removed: named(before, after, item.removed), openBefore: !from.list.length, openAfter: !to.list.length });
      effects.push(!to.list.length ? "more" : !from.list.length ? "less" : sizeEffect(item));
    }
  }
  if (!unknown.has("rank")) details.push(...valueChange("rank", from.entity.rank, to.entity.rank));
  if (!unknown.has("remediation")) details.push(...valueChange("remediation", from.entity.remediation, to.entity.remediation));
  if (!unknown.has("rules") && (JSON.stringify(from.entity.rules ?? []) !== JSON.stringify(to.entity.rules ?? []) || identifier(from.entity.rulesText) !== identifier(to.entity.rulesText))) details.push({ field: "rules" });
  return { details, effect: combineEffects(effects) };
}

function compareCollection(kind, from, to, { change, covered, extra = () => ({}), neutral = false }) {
  const result = [];
  for (const key of sorted(new Set([...from.keys(), ...to.keys()]))) {
    const before = from.get(key), after = to.get(key), entity = after || before;
    const action = presenceChange(before, after, covered.after(entity), covered.before(entity));
    const base = { kind, id: entity.id, name: entity.name, inCurrentState: !!after, ...extra(entity) };
    if (action) result.push({ ...base, action, effect: action === "added" ? (neutral ? "neutral" : "more") : action === "removed" ? (neutral ? "neutral" : "less") : "uncertain", details: [] });
    else if (before && after && !absent(after.entity)) {
      const { details, effect } = change(before, after);
      if (details.length) result.push({ ...base, action: "changed", effect, details });
    }
  }
  return result;
}

function objectChanges(before, after) {
  const entra = item => item.collection === "importedEntraRoles";
  const roleCovered = side => role => !entra(role) || side.covered.entraRoleAssignments;
  const roles = compareCollection("role", before.roles, after.roles, { change: roleChange, covered: { before: roleCovered(before), after: roleCovered(after) }, extra: item => ({ roleSource: entra(item) ? "entra" : "unified" }) });
  // A new or missing role already states what happens to its assignments.
  const explained = new Set(roles.filter(item => item.action !== "changed").flatMap(item => [before, after].flatMap(side => [...side.roles.values()].filter(role => role.id === item.id).map(role => role.key))));
  const inScope = side => new Map([...side.assignments].filter(([, item]) => !explained.has(item.roleKey)));
  const assignmentCovered = side => item => side.covered[item.collection];
  const assignments = compareCollection("assignment", inScope(before), inScope(after), {
    change: (from, to) => assignmentChange(from, to, before, after),
    covered: { before: assignmentCovered(before), after: assignmentCovered(after) },
    extra: item => ({ role: item.role })
  });
  const always = { before: () => true, after: () => true };
  // A device scope without evidence kind was modeled or comes from the portal.
  const deviceCovered = side => item => !item.entity.evidenceKind || side.covered.deviceGroupObservations;
  const deviceGroups = compareCollection("device-group", before.deviceGroups, after.deviceGroups, { change: (from, to) => deviceGroupChange(from, to, before, after), covered: { before: deviceCovered(before), after: deviceCovered(after) }, neutral: true });
  // People who are only group members appear in the membership changes.
  const referenced = side => new Set([...side.byTarget.keys(), ...[...side.deviceGroups.values()].flatMap(item => item.list || [])]);
  const relevant = new Set([...referenced(before), ...referenced(after)]);
  const principalView = side => new Map([...side.principals].filter(([key]) => relevant.has(key)).map(([key, item]) => [key, { id: item.id, name: item.displayName, entity: item.entity, unresolved: item.unresolved, type: item.type }]));
  const principals = compareCollection("principal", principalView(before), principalView(after), {
    change: (from, to) => ({ details: [...valueChange("name", from.name, to.name), ...valueChange("found", !from.unresolved, !to.unresolved)], effect: "neutral" }),
    covered: always, extra: item => ({ principalType: item.type }), neutral: true
  });
  const memberships = [];
  if (before.covered[MEMBERSHIPS] && after.covered[MEMBERSHIPS]) {
    const members = side => { const result = new Map(); for (const [member, groups] of side.parents) for (const groupId of groups) { if (!result.has(groupId)) result.set(groupId, []); result.get(groupId).push(member); } return result; };
    const [from, to] = [members(before), members(after)];
    for (const groupId of sorted(new Set([...from.keys(), ...to.keys()]))) {
      for (const item of setChange("members", from.get(groupId) || [], to.get(groupId) || [])) {
        const target = after.principals.get(groupId) || before.principals.get(groupId);
        memberships.push({ kind: "membership", id: target?.id || groupId, name: target?.displayName || groupId, inCurrentState: after.principals.has(groupId), action: "changed", effect: relevant.has(groupId) ? sizeEffect(item) : "neutral", details: [{ ...item, added: named(after, before, item.added), removed: named(before, after, item.removed) }] });
      }
    }
  }
  return [...roles, ...assignments, ...memberships, ...deviceGroups, ...principals].sort((left, right) => KIND_ORDER[left.kind] - KIND_ORDER[right.kind] || left.name.localeCompare(right.name, "en") || compareText(left.id, right.id));
}

/**
 * Compares two states of one tenant: what changed for each person and why, and
 * which roles, assignments, groups and device scopes changed. Each state is
 * evaluated at its own `asOf`, so an activation that was valid when the older
 * state was captured counts there. Data that only one state contains is reported
 * as captured or no longer captured, never as a change of rights, and an object
 * that a source without deletion authority does not contain is "unobserved".
 *
 * A side is { project, asOf, membershipEdges, membershipComplete }.
 */
export function buildProjectChangeReport({ before: beforeSide, after: afterSide } = {}) {
  if (!beforeSide?.project || !afterSide?.project) throw new TypeError("The comparison requires an earlier and a later project state.");
  const collected = new Map();
  const add = (severity, code, path, message, details) => { const key = `${code}\u0000${path}`; if (!collected.has(key)) collected.set(key, diagnostic(severity, code, path, message, details)); };
  const all = (project, select) => ["roles", "importedEntraRoles"].flatMap(collection => asArray(project[collection])).flatMap(select);
  const maps = {
    principals: identityMap(asArray(beforeSide.project.principals), asArray(afterSide.project.principals)),
    roles: identityMap(all(beforeSide.project, role => [role]), all(afterSide.project, role => [role])),
    assignments: identityMap(all(beforeSide.project, role => asArray(role?.assignments)), all(afterSide.project, role => asArray(role?.assignments))),
    deviceGroups: identityMap(asArray(beforeSide.project.deviceGroups), asArray(afterSide.project.deviceGroups))
  };
  const none = { principals: new Map(), roles: new Map(), assignments: new Map(), deviceGroups: new Map() };
  const before = prepareSide(beforeSide, "before", maps, add), after = prepareSide(afterSide, "after", none, add);

  const lists = comparableAccessLists(before, after);
  const targets = new Set([...before.byTarget.keys(), ...after.byTarget.keys()]);
  const people = [];
  for (const id of new Set([...before.principals.keys(), ...after.principals.keys()])) {
    const type = (after.principals.get(id) || before.principals.get(id)).type;
    // A group stands for its members where they are unknown. An assigned group
    // without any known member is shown itself, so that its change is not lost.
    if (type === "group" && (!targets.has(id) || before.covered[MEMBERSHIPS] && after.covered[MEMBERSHIPS] && (before.withMembers.has(id) || after.withMembers.has(id)))) continue;
    const entry = subjectChanges(id, before, after, lists);
    if (entry) people.push(entry);
  }
  people.sort((left, right) => Number(left.type === "group") - Number(right.type === "group") || byText(item => item.name)(left, right));
  const objects = objectChanges(before, after);
  // Data that neither state contains is no difference. Missing group members are
  // named anyway, because then only the groups can be compared.
  const limits = COVERED_COLLECTIONS.flatMap(collection => {
    if (before.covered[collection] === after.covered[collection]) return collection === MEMBERSHIPS && !before.covered[collection] ? [{ side: "both", collection }] : [];
    return [{ side: before.covered[collection] ? "after" : "before", collection }];
  });
  const tally = (list, effects) => Object.fromEntries([["total", list.length], ...effects.map(effect => [effect, list.filter(item => item.effect === effect).length])]);
  const { diagnostics, counts } = finishDiagnostics([...collected.values()]);
  return {
    apiVersion: PROJECT_CHANGE_REPORT_API_VERSION,
    valid: counts.error === 0,
    hasChanges: people.length > 0 || objects.length > 0,
    asOf: { before: before.model.asOf.value, after: after.model.asOf.value },
    coverage: { before: before.covered, after: after.covered },
    limits,
    people,
    objects,
    summary: { people: tally(people, ["more", "less", "mixed", "uncertain"]), objects: tally(objects, ["more", "less", "mixed", "neutral", "uncertain"]) },
    diagnostics,
    counts
  };
}

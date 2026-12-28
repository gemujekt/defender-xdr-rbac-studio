import { combineAccessLevels, combineReach } from "./access-holders.mjs";
import { createAppScopeResolver, mapAssignmentAppScopes, parseAppScope } from "./app-scope.mjs";
import { reachesEveryDevice } from "./defender-access-rules.mjs";
import { objectIdKey } from "./object-id.mjs";
import {
  assessAssignmentActivity,
  assignmentGrants,
  catalogOf,
  combineActivation,
  compareText,
  DEVICE_DATA_SOURCES,
  diagnostic,
  finishDiagnostics,
  identifier,
  limitedDirectoryScopes,
  membershipKnowledge,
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
const references = entity => [entity?.id, entity?.externalId, entity?.templateId].map(objectIdKey).filter(Boolean);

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

// The reading of an application scope depends on the version that imported it:
// 0.5.0 did not know every spelling, kept the technical ID as the name and asked
// for a review. The raw values and definitions are what the tenant states, so
// what was not recognized then is read again here, with the current rules.
const SCOPE_FIELD_OF_KIND = Object.freeze({ device: "deviceScopes", identity: "identityScopes", cloud: "cloudScopes", sentinel: "dataCollections" });
const refId = ref => identifier(ref?.id ?? ref);
const refLabel = ref => identifier(ref?.label) || identifier(ref?.name) || refId(ref);
function readAgain(entity, definitions) {
  const stored = asArray(entity.scopeRefs);
  if (stored.every(ref => ref?.resolved !== false)) return entity;
  const { scopeRefs } = mapAssignmentAppScopes(stored.map(refId), definitions), added = { dataSources: [] };
  const refs = stored.map((ref, index) => {
    const current = scopeRefs[index], field = SCOPE_FIELD_OF_KIND[current.kind];
    if (ref?.resolved !== false || ref.kind === current.kind && !current.resolved) return ref;
    if (ref.kind !== current.kind || !field) added.dataSources.push(...parseAppScope(refId(ref)).dataSources);
    if (field && ref.kind !== current.kind) (added[field] ??= []).push(refId(ref));
    return current;
  });
  if (refs.every((ref, index) => ref === stored[index])) return entity;
  const unresolvedScopeRefs = refs.filter(ref => ref?.resolved === false);
  return {
    ...entity, scopeRefs: refs, unresolvedScopeRefs, reviewRequired: entity.reviewRequired === true && unresolvedScopeRefs.length > 0,
    ...Object.fromEntries(Object.entries(added).map(([field, values]) => [field, [...new Set([...asArray(entity[field]), ...values])]]))
  };
}
function withCurrentReading(project) {
  const definitions = createAppScopeResolver(project.graphImports?.evidence?.customAppScopes);
  const roles = asArray(project.roles).map(role => {
    const assignments = asArray(role?.assignments), current = assignments.map(entity => entity && typeof entity === "object" ? readAgain(entity, definitions) : entity);
    return current.some((entity, index) => entity !== assignments[index]) ? { ...role, assignments: current } : role;
  });
  return roles.some((role, index) => role !== project.roles[index]) ? { ...project, roles } : project;
}

// The same scope has the same key in every state, whatever its name was there.
// `names` collects the names by key; a technical ID is only used without one.
function scopeKeys(entity, names, values) {
  const keys = new Map(), refs = [...asArray(entity.scopeRefs), ...asArray(entity.deviceScopeRefs)];
  const note = (key, name) => { if (!names.has(key) || names.get(key).startsWith("/")) names.set(key, name); return key; };
  for (const ref of refs) {
    const scope = parseAppScope(refId(ref));
    if (!SCOPE_FIELD_OF_KIND[scope.kind]) continue;
    for (const name of [refId(ref), refLabel(ref)]) if (name && !keys.has(name)) keys.set(name, scope.key);
    note(scope.key, refLabel(ref));
  }
  return sorted(new Set(uniqueText(values).map(value => {
    const scope = parseAppScope(value), known = keys.get(value) ?? (SCOPE_FIELD_OF_KIND[scope.kind] ? scope.key : null);
    return known ?? note(`name:${value}`, value);
  })));
}

// Limits of an assignment by dimension. For devices, null means "no limit",
// which among the Entra roles only holds for the administrators of all devices.
function assignmentLimits(entity, entraRole, everyDevice, names) {
  const devices = scopeKeys(entity, names, [...asArray(entity.deviceScopes), ...asArray(entity.deviceScopeRefs).map(refLabel)]);
  const sources = uniqueText(entity.dataSources);
  const reachesDevices = !entraRole && (devices.length > 0 || sources.some(source => DEVICE_DATA_SOURCES.has(source)));
  return {
    "data-source": [...sources, ...(entity.includeFutureSources === true ? ["*"] : [])],
    device: everyDevice ? null : reachesDevices ? (devices.length ? devices : null) : [],
    identity: scopeKeys(entity, names, entity.identityScopes),
    cloud: scopeKeys(entity, names, entity.cloudScopes),
    "data-collection": scopeKeys(entity, names, entity.dataCollections),
    directory: uniqueText([entity.directoryScopeId, entity.appScopeId, ...asArray(entity.directoryScopeIds)].filter(Boolean)),
    // A scope of a known kind already counts there, with or without a name.
    other: uniqueText(asArray(entity.unresolvedScopeRefs)).filter(value => !["workload", ...Object.keys(SCOPE_FIELD_OF_KIND)].includes(parseAppScope(value).kind))
  };
}
const DIMENSIONS = Object.freeze(["data-source", "device", "identity", "cloud", "data-collection", "directory", "other"]);
// A limit only concerns the data sources that have this kind of scope.
const DIMENSION_SOURCES = Object.freeze({ device: DEVICE_DATA_SOURCES, identity: new Set(["identity"]), cloud: new Set(["cloud"]), "data-collection": new Set(["sentinel"]) });

// How far an Entra role reaches devices is not stated, except for the
// administrators of all devices. This marks it until the limits are compared.
const NOT_STATED = "\u0000not-stated";

// Limits of one permission: the assignment and the data sources in which it applies.
function permissionLimits(assignment, permissionId) {
  const { sources } = assignment.grants.get(permissionId) || {};
  let { limits } = assignment;
  if (!sources) return limits;
  if (assignment.collection !== "defenderRoleAssignments" && limits.device !== null) limits = { ...limits, device: [NOT_STATED] };
  return Object.fromEntries(DIMENSIONS.map(dimension => [dimension, dimension === "data-source" ? [...sources, ...limits[dimension].filter(value => value === "*")]
    : DIMENSION_SOURCES[dimension] && !sources.some(id => DIMENSION_SOURCES[dimension].has(id)) ? [] : limits[dimension]]));
}

function assignmentState(evaluated) {
  if (evaluated.activity.status === "unknown") return "indeterminate";
  if (evaluated.activity.status === "inactive") return NOT_YET.has(evaluated.activity.reason) ? "eligible" : "none";
  if (evaluated.activation.size && combineActivation([...evaluated.activation.values()]) === "inactive") return "none";
  return absent(evaluated.roleEntity) ? "unobserved" : "active";
}

// The permissions of an assignment as in effective access. One without a matching
// data source, or whose data sources are switched off, is no access.
function permissionGrants(evaluated, state, catalog) {
  const result = new Map();
  for (const grant of assignmentGrants(evaluated.source, evaluated.actions, evaluated.activation, { catalog })) {
    // A role can name a permission and get another level of it through a second one.
    const known = result.get(grant.action);
    result.set(grant.action, known ? { ...known, level: combineAccessLevels([known.level, grant.level]), impliedBy: null } : {
      level: grant.level, reach: grant.reach, state: grant.applies === "no" || grant.activation === "inactive" ? "none" : state, impliedBy: grant.impliedBy?.permissionId ?? null,
      sources: catalog && grant.applies === "yes" ? grant.reach.sources : null, inactiveSources: grant.reach.inactiveSources
    });
  }
  return result;
}

// A role with an effect in Defender that the project does not explain completely.
function unclearRole(evaluated) {
  const { effect, unknownActions } = evaluated.actions;
  if (unknownActions.length) return { reason: "unknown-actions", actions: sorted(unknownActions.map(item => item.action)) };
  return ["known", "none"].includes(effect.status) ? null : { reason: effect.status, actions: [] };
}

function prepareSide(side, name, maps, add, catalog, names) {
  if (!side?.project || typeof side.project !== "object") throw new TypeError(`The comparison requires a project for “${name}”.`);
  const project = withCurrentReading(side.project);
  // The comparison needs only who belongs to which group, not the evidence of
  // each membership; that keeps it fast for tenants with many group members.
  const model = prepareAccessModel(project, { asOf: side.asOf, membershipComplete: side.membershipComplete }, (severity, code, path, message, details) => add(severity, code, `/${name}${path}`, message, details));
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
  const covered = coverage(side.project), local = !Array.isArray(side.project.graphImports?.evidence?.snapshot?.sources);
  // A local model is the complete statement about its groups. A data state
  // answers for each group; the source as a whole says too much or too little.
  const membershipKnown = local ? () => true : membershipKnowledge(side, model.principals, asArray(side.membershipEdges).map(edge => ({ memberId: identifier(edge?.memberId), groupId: identifier(edge?.groupId), relationship: edge?.relationship ?? "direct" })));
  const knows = key => membershipKnown(principals.get(key)?.id ?? key);
  const statesMembers = local || covered[MEMBERSHIPS] || asArray(side.capturedGroupIds).length > 0;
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
    for (const entity of asArray(project[collection])) {
      const key = `${collection}/${maps.roles.get(identifier(entity?.id)) || identifier(entity?.id)}`;
      roles.set(key, { key, collection, id: identifier(entity?.id), name: identifier(entity?.name ?? entity?.displayName) || identifier(entity?.id), entity });
    }
  }
  for (const evaluated of model.assignments) {
    const roleKey = `${evaluated.role.collection}/${maps.roles.get(evaluated.role.id) || evaluated.role.id}`;
    const key = `${roleKey}/${maps.assignments.get(evaluated.source.id) || evaluated.source.id}`;
    const entity = evaluated.source.entity, state = assignmentState(evaluated);
    const item = {
      key, roleKey, id: evaluated.source.id, name: evaluated.descriptor.name, entity,
      role: { id: evaluated.role.id, name: evaluated.role.name, source: evaluated.role.source },
      targets: new Set(evaluated.targets.map(target => principalKey(target.id))),
      grants: permissionGrants(evaluated, state, catalog), unclear: unclearRole(evaluated), directoryScopes: limitedDirectoryScopes(evaluated.source),
      state, activity: evaluated.activity, collection: assignmentCollection(evaluated), evaluated
    };
    item.limits = assignmentLimits(entity, evaluated.role.collection === "importedEntraRoles", evaluated.role.collection === "importedEntraRoles" && !item.directoryScopes.length && reachesEveryDevice(evaluated.roleEntity), names);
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
  return { name, model, principals, groupsOf, parents, withMembers, roles, assignments, byTarget, deviceGroups, covered, knows, statesMembers };
}

// An import asks for a review if a scope has no definition. If the other state
// names exactly the same scopes, only their names were missing. Nothing changed.
function alignReviews(before, after, catalog) {
  const openScopes = item => item.entity.reviewRequired === true && item.activity.reason === "review-required" ? asArray(item.entity.unresolvedScopeRefs).length : 0;
  for (const [key, from] of before.assignments) {
    const to = after.assignments.get(key);
    if (!to || JSON.stringify(from.limits) !== JSON.stringify(to.limits)) continue;
    for (const [item, other, side] of [[from, to, before], [to, from, after]]) {
      if (!openScopes(item) || asArray(other.entity.unresolvedScopeRefs).length || other.entity.reviewRequired === true) continue;
      item.activity = assessAssignmentActivity({ ...item.entity, reviewRequired: false }, side.model.asOf.value ?? undefined).activity;
      item.state = assignmentState({ ...item.evaluated, activity: item.activity });
      item.grants = permissionGrants(item.evaluated, item.state, catalog);
    }
  }
  for (const side of [before, after]) for (const item of side.assignments.values()) {
    item.signature = JSON.stringify([item.state, [...item.grants].map(([id, { reach, ...grant }]) => [id, grant]).sort((left, right) => compareText(left[0], right[0])), item.unclear, item.limits]);
  }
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
    for (const [id, { state, level }] of way.assignment.grants) {
      if (state === "none") continue;
      const current = result.get(id);
      if (!current || STATE_ORDER.get(state) < STATE_ORDER.get(current.state)) result.set(id, { state, levels: [level], ways: [way] });
      else if (current.state === state) { current.levels.push(level); current.ways.push(way); }
    }
  }
  for (const item of result.values()) item.level = combineAccessLevels(item.levels);
  return result;
}

function combinedLimits(ways, permissionId) {
  const limits = ways.map(way => permissionLimits(way.assignment, permissionId));
  return Object.fromEntries(DIMENSIONS.map(dimension => {
    const values = limits.map(item => item[dimension]);
    return [dimension, values.some(value => value === null) ? null : sorted(new Set(values.flat()))];
  }));
}

function limitChanges(before, after, names) {
  return DIMENSIONS.flatMap(dimension => {
    const from = before[dimension], to = after[dimension];
    if (JSON.stringify(from) === JSON.stringify(to)) return [];
    // Different scopes with the same name are told apart by their ID.
    const keys = [...new Set([...(from || []), ...(to || [])])], nameOf = key => names.get(key) ?? key;
    const label = key => keys.some(other => other !== key && nameOf(other) === nameOf(key)) ? `${nameOf(key)} (${key.split("/").at(-1)})` : nameOf(key);
    const stated = values => values && values.filter(value => value !== NOT_STATED).map(label), scope = { dimension, before: stated(from), after: stated(to) };
    if (from === null || to === null) {
      const other = from ?? to, unclear = other.length === 1 && other[0] === NOT_STATED;
      return [{ ...scope, added: [], removed: [], effect: unclear ? "uncertain" : to === null ? "more" : "less", ...(unclear ? { stated: false } : {}) }];
    }
    const added = difference(scope.after, scope.before), removed = difference(scope.before, scope.after);
    if (!added.length && !removed.length) return [];
    return [{ ...scope, added, removed, effect: added.length && removed.length ? "mixed" : added.length ? "more" : "less" }];
  });
}

// Why a way exists on one side and has no equal on the other one.
function causeOf(way, id, permissionId, other, suffix) {
  const { assignment, target } = way, counterpart = other.assignments.get(assignment.key);
  const cause = (code, group = null) => ({ code, assignment: { id: assignment.id, name: assignment.name }, role: assignment.role, group });
  if (!counterpart) return cause(`${other.roles.has(assignment.roleKey) ? "assignment" : "role"}-${suffix}`);
  if (!counterpart.targets.has(target)) return cause(`target-${suffix}`);
  if (target !== id && !other.groupsOf(id).has(target)) return cause(`membership-${suffix}`, target);
  const own = assignment.grants.get(permissionId), theirs = counterpart.grants.get(permissionId);
  if (own && (!theirs || LEVEL_WEIGHT[theirs.level] < LEVEL_WEIGHT[own.level])) return cause(`role-permission-${suffix}`);
  if (own) {
    // Switched off in one of the two states, seen from either side.
    const theirsOff = (own.sources || []).filter(source => theirs.inactiveSources.includes(source)), ownOff = own.inactiveSources.filter(source => theirs.sources?.includes(source));
    if (theirsOff.length || ownOff.length) return { ...cause(`workload-${(suffix === "removed") === (theirsOff.length > 0) ? "deactivated" : "activated"}`), dataSources: theirsOff.length ? theirsOff : ownOff };
  }
  if (counterpart.state !== assignment.state) return cause(counterpart.activity.reason === "expired" ? "ended" : counterpart.state === "unobserved" ? "unobserved" : assignment.activity.reason === "expired" ? "ended" : `status-${suffix}`);
  if (!own) return JSON.stringify(counterpart.unclear) !== JSON.stringify(assignment.unclear) ? cause("role-actions-changed") : null;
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

// A way whose kind of data the other state does not contain says nothing about a
// change. The same holds for a way through a group whose members were not read
// there. If the assignment to that group is gone, its members do not matter.
function isComparable(way, id, other) {
  if (!other.covered[way.assignment.collection]) return false;
  if (way.target === id) return true;
  return other.assignments.get(way.assignment.key)?.targets.has(way.target) ? other.knows(way.target) : other.statesMembers;
}
const comparableWays = (ways, id, other) => ways.filter(way => isComparable(way, id, other));
const unseenWays = (ways, id, other) => ways.filter(way => !isComparable(way, id, other));
const levelOf = (ways, permissionId) => combineAccessLevels(ways.map(way => way.assignment.grants.get(permissionId).level));

function permissionChange(id, permissionId, from, to, before, after) {
  const fromState = from?.state || "none", toState = to?.state || "none";
  const gaining = STATE_ORDER.get(toState) < STATE_ORDER.get(fromState);
  if (fromState === toState) {
    // Without a clear state on both sides there is no statement about a change.
    if (!["active", "eligible"].includes(fromState)) return null;
    const active = fromState === "active";
    const levelChange = (old, next) => LEVEL_WEIGHT[next] > LEVEL_WEIGHT[old] ? "up" : LEVEL_WEIGHT[next] < LEVEL_WEIGHT[old] ? "down" : null;
    const waysFrom = comparableWays(from.ways, id, after), waysTo = comparableWays(to.ways, id, before);
    // A way that only one state can show may exist in the other one as well.
    // Another level is only certain if it differs even then.
    const change = levelChange(from.level, to.level), [less, more] = change === "up" ? [from, to] : [to, from], unseen = change === "up" ? unseenWays(to.ways, id, before) : unseenWays(from.ways, id, after);
    const certain = change && LEVEL_WEIGHT[combineAccessLevels([less.level, levelOf(unseen, permissionId)].filter(Boolean))] < LEVEL_WEIGHT[more.level];
    if (change === "up") return { direction: certain ? active ? "raised" : "eligible" : "first-captured", causes: uniqueCauses(certain ? waysTo : to.ways, id, permissionId, after, before, "added"), scopes: [] };
    if (change === "down") return { direction: certain ? active ? "lowered" : "no-longer-eligible" : "no-longer-captured", causes: uniqueCauses(certain ? waysFrom : from.ways, id, permissionId, before, after, "removed"), scopes: [] };
    if (!active || !waysFrom.length || !waysTo.length) return null;
    const scopes = limitChanges(combinedLimits(waysFrom, permissionId), combinedLimits(waysTo, permissionId), after.names);
    if (!scopes.length) return null;
    const causes = [...uniqueCauses(waysTo, id, permissionId, after, before, "added"), ...uniqueCauses(waysFrom, id, permissionId, before, after, "removed")];
    return { direction: "scope", causes: [...new Map(causes.map(cause => [`${cause.code}|${cause.assignment.id}|${cause.group?.id || ""}`, cause])).values()], scopes };
  }
  if (gaining) {
    const causes = uniqueCauses(to.ways, id, permissionId, after, before, "added");
    if (unseenWays(to.ways, id, before).length) return { direction: "first-captured", causes, scopes: [] };
    const direction = { active: fromState === "none" ? "gained" : fromState === "eligible" ? "activated" : "gained", indeterminate: "undetermined", unobserved: "undetermined", eligible: "eligible" }[toState];
    // An object that was merely not observed before was never lost.
    return { direction: toState === "active" && ["unobserved", "indeterminate"].includes(fromState) ? "undetermined" : direction, causes, scopes: [] };
  }
  const causes = uniqueCauses(from.ways, id, permissionId, before, after, "removed");
  if (unseenWays(from.ways, id, after).length) return { direction: "no-longer-captured", causes, scopes: [] };
  if (toState === "unobserved") return { direction: "unobserved", causes, scopes: [] };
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
    if (!from?.list?.length || !to.list?.length || JSON.stringify(from.list) === JSON.stringify(to.list) && !(before.statesMembers && after.statesMembers)) continue;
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

const reachesByList = ways => ways.some(way => way.assignment.state === "active" && way.assignment.limits.device === null && way.assignment.collection === "defenderRoleAssignments");
const reachedByList = (side, id, type, index) => new Set([...(type === "group" ? [id] : []), ...side.groupsOf(id)].flatMap(groupId => index.get(groupId) || []));

function groupItems(changes) {
  const grouped = new Map();
  for (const { permissionId, from, to, change } of changes) {
    const key = JSON.stringify([change.direction, change.causes.map(cause => [cause.code, cause.assignment.id, cause.group?.id]), change.scopes]);
    if (!grouped.has(key)) grouped.set(key, { direction: change.direction, effect: change.direction === "scope" ? combineEffects(change.scopes.map(scope => scope.effect)) : DIRECTION_EFFECT[change.direction], causes: change.causes, scopes: change.scopes, permissions: [], deviceScopes: [], roles: [] });
    const { ways } = to || from, grants = ways.map(way => way.assignment.grants.get(permissionId)), partly = ways.every(way => way.assignment.directoryScopes.length);
    grouped.get(key).permissions.push({ id: permissionId, before: from?.level || null, after: to?.level || null, impliedBy: grants.every(grant => grant.impliedBy) ? grants[0].impliedBy : null,
      reach: combineReach(grants), directoryScopes: partly ? sorted(new Set(ways.flatMap(way => way.assignment.directoryScopes))) : [] });
  }
  return [...grouped.values()];
}

// Roles whose permissions are not completely known, with their strongest ways.
function unclearRoles(ways) {
  const result = new Map();
  for (const way of ways) {
    const { state, unclear, roleKey } = way.assignment;
    if (!unclear || state === "none") continue;
    const current = result.get(roleKey);
    if (!current || STATE_ORDER.get(state) < STATE_ORDER.get(current.state)) result.set(roleKey, { state, unclear, role: way.assignment.role, ways: [way] });
    else if (current.state === state) current.ways.push(way);
  }
  return result;
}

// Such a role may give more or less than before, so its change must not be silent.
function unclearRoleChanges(id, waysBefore, waysAfter, before, after) {
  const from = unclearRoles(waysBefore), to = unclearRoles(waysAfter);
  return sorted(new Set([...from.keys(), ...to.keys()])).flatMap(key => {
    const [old, now] = [from.get(key), to.get(key)];
    if (old && now && old.state === now.state && JSON.stringify(old.unclear) === JSON.stringify(now.unclear)) return [];
    const gaining = !old || now && STATE_ORDER.get(now.state) <= STATE_ORDER.get(old.state);
    const [entry, own, other] = gaining ? [now, after, before] : [old, before, after];
    const direction = unseenWays(entry.ways, id, other).length ? gaining ? "first-captured" : "no-longer-captured" : now?.state === "unobserved" ? "unobserved" : "undetermined";
    return [{ direction, effect: "uncertain", causes: uniqueCauses(entry.ways, id, null, own, other, gaining ? "added" : "removed"), scopes: [], permissions: [], deviceScopes: [], roles: [{ id: entry.role.id, name: entry.role.name, reason: entry.unclear.reason }] }];
  });
}

function subjectChanges(id, before, after, lists) {
  const subject = after.principals.get(id) || before.principals.get(id);
  const waysBefore = waysOf(before, id), waysAfter = waysOf(after, id);
  const signature = ways => ways.map(way => `${way.assignment.key}|${way.target}|${way.assignment.signature}`).sort().join("\n");
  const items = [];
  if (signature(waysBefore) !== signature(waysAfter)) {
    const from = permissionStates(waysBefore), to = permissionStates(waysAfter);
    const known = groupItems(sorted(new Set([...from.keys(), ...to.keys()])).flatMap(permissionId => {
      const change = permissionChange(id, permissionId, from.get(permissionId), to.get(permissionId), before, after);
      return change ? [{ permissionId, from: from.get(permissionId), to: to.get(permissionId), change }] : [];
    }));
    // The known permissions of the same role may already say the same.
    const said = item => JSON.stringify([item.direction, item.causes]), repeated = new Set(known.map(said));
    items.push(...known, ...unclearRoleChanges(id, waysBefore, waysAfter, before, after).filter(item => !repeated.has(said(item))));
  }
  // If only one side is limited by access lists, the scope change already says so.
  if ((before.statesMembers && after.statesMembers || subject.type === "group") && reachesByList(waysBefore) && reachesByList(waysAfter)) {
    const listed = [reachedByList(before, id, subject.type, lists.before), reachedByList(after, id, subject.type, lists.after)];
    // Only a state that knows the members of every group on the list can deny it.
    for (const [left, right, side, certain, open] of [[listed[1], listed[0], before, "device-scope-gained", "first-captured"], [listed[0], listed[1], after, "device-scope-lost", "no-longer-captured"]]) {
      const missing = sorted(difference([...left], [...right])), denied = key => side.deviceGroups.get(key).list.every(groupId => groupId === id || side.knows(groupId));
      for (const [direction, keys] of [[certain, missing.filter(denied)], [open, missing.filter(key => !denied(key))]]) {
        if (keys.length) items.push({ direction, effect: DIRECTION_EFFECT[direction], causes: [], scopes: [], permissions: [], deviceScopes: keys.map(key => ({ id: key, name: lists.names.get(key) })), roles: [] });
      }
    }
  }
  if (!items.length) return null;
  items.sort((left, right) => DIRECTION_ORDER.get(left.direction) - DIRECTION_ORDER.get(right.direction) || compareText(left.permissions[0]?.id || "", right.permissions[0]?.id || "") || compareText(left.roles[0]?.name || "", right.roles[0]?.name || ""));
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
  const scopes = limitChanges(from.limits, to.limits, after.names);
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

const referenced = side => new Set([...side.byTarget.keys(), ...[...side.deviceGroups.values()].flatMap(item => item.list || [])]);
// Groups that `side` uses without knowing the members that the other state shows.
const uncaptured = (side, other) => new Set(!side.statesMembers ? [] : [...referenced(side)].filter(id => side.principals.get(id)?.type === "group" && other.withMembers.has(id) && !side.knows(id)));

// Device scopes with an access group that only this state names and whose members
// it does not contain. Nobody can say who reaches such a device scope.
const undeterminedDeviceScopes = (before, after) => [...after.deviceGroups].flatMap(([key, item]) => {
  const earlier = new Set(before.deviceGroups.get(key)?.list || []);
  const groups = (item.list || []).filter(id => !earlier.has(id) && !after.knows(id));
  return groups.length ? [{ id: item.id, name: item.name, groups: groups.map(id => ({ id: after.principals.get(id)?.id || id, name: after.principals.get(id)?.displayName || id })).sort(byText(group => group.name)) }] : [];
}).sort(byText(item => item.name));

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
  const relevant = new Set([...referenced(before), ...referenced(after)]);
  const principalView = side => new Map([...side.principals].filter(([key]) => relevant.has(key)).map(([key, item]) => [key, { id: item.id, name: item.displayName, entity: item.entity, unresolved: item.unresolved, type: item.type }]));
  const principals = compareCollection("principal", principalView(before), principalView(after), {
    change: (from, to) => ({ details: [...valueChange("name", from.name, to.name), ...valueChange("found", !from.unresolved, !to.unresolved)], effect: "neutral" }),
    covered: always, extra: item => ({ principalType: item.type }), neutral: true
  });
  const memberships = [];
  if (before.statesMembers && after.statesMembers) {
    const members = side => { const result = new Map(); for (const [member, groups] of side.parents) for (const groupId of groups) { if (!result.has(groupId)) result.set(groupId, []); result.get(groupId).push(member); } return result; };
    const [from, to] = [members(before), members(after)];
    for (const groupId of sorted(new Set([...from.keys(), ...to.keys()]))) {
      const target = after.principals.get(groupId) || before.principals.get(groupId);
      // Nobody read the members there. That only matters while the group is used.
      const unread = !after.knows(groupId) ? "no-longer-captured" : !before.knows(groupId) ? "first-captured" : null;
      if (unread) {
        if (uncaptured(before, after).has(groupId) || uncaptured(after, before).has(groupId)) memberships.push({ kind: "membership", id: target?.id || groupId, name: target?.displayName || groupId, inCurrentState: after.principals.has(groupId), action: unread, effect: "uncertain", details: [] });
        continue;
      }
      for (const item of setChange("members", from.get(groupId) || [], to.get(groupId) || [])) {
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
 * A side is { project, asOf, membershipEdges, membershipComplete,
 * capturedGroupIds }. The memberships and `catalog` have the same meaning as for
 * `findAccessHolders`, so that a change is reported exactly where effective
 * access differs.
 */
export function buildProjectChangeReport({ before: beforeSide, after: afterSide, catalog: suppliedCatalog } = {}) {
  if (!beforeSide?.project || !afterSide?.project) throw new TypeError("The comparison requires an earlier and a later project state.");
  const catalog = catalogOf({ catalog: suppliedCatalog });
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
  // Names of the later state first; its import may know more of them.
  const names = new Map(), after = prepareSide(afterSide, "after", none, add, catalog, names), before = prepareSide(beforeSide, "before", maps, add, catalog, names);
  after.names = names;
  alignReviews(before, after, catalog);

  const lists = comparableAccessLists(before, after);
  const targets = new Set([...before.byTarget.keys(), ...after.byTarget.keys()]);
  const people = [];
  for (const id of new Set([...before.principals.keys(), ...after.principals.keys()])) {
    const type = (after.principals.get(id) || before.principals.get(id)).type;
    // A group stands for its members where they are unknown. An assigned group
    // without any known member is shown itself, so that its change is not lost.
    if (type === "group" && (!targets.has(id) || [before, after].every(side => side.knows(id) || side.statesMembers && !side.byTarget.has(id)) && (before.withMembers.has(id) || after.withMembers.has(id)))) continue;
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
    // Groups whose members only the other state contains.
    uncapturedGroups: { before: named(before, after, [...uncaptured(before, after)]), after: named(after, before, [...uncaptured(after, before)]) },
    undeterminedDeviceScopes: undeterminedDeviceScopes(before, after),
    people,
    objects,
    summary: { people: tally(people, ["more", "less", "mixed", "uncertain"]), objects: tally(objects, ["more", "less", "mixed", "neutral", "uncertain"]) },
    diagnostics,
    counts
  };
}

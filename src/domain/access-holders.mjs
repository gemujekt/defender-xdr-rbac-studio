import { hasCloudAppsAccess, reachesEveryDevice } from "./defender-access-rules.mjs";
import {
  ACCESS_STATUS_ORDER,
  ACCESS_STATUSES,
  accessStatus,
  ACTIVE_ACCESS_STATUSES,
  assignmentGrants,
  catalogOf,
  combineAccessLevels,
  compareText,
  DEFAULT_MAX_MEMBERSHIP_DEPTH,
  deviceAccessList,
  DEVICE_DATA_SOURCES,
  diagnostic,
  distinctScopes,
  effectForPath,
  EXPLICIT_DEVICE_SCOPE_FIELDS,
  finishDiagnostics,
  identifier,
  includesManage,
  isEntraAssignment,
  limitedDirectoryScopes,
  membershipProof,
  pathDeviceGroups,
  prepareAccessModel,
  principalDescriptor,
  resolveMemberships,
  stableId,
  strongestStatus
} from "./effective-access-explorer.mjs";

export { combineAccessLevels };

export const ACCESS_HOLDERS_API_VERSION = "1.0.0";

export const ACCESS_HOLDER_STATUSES = ACCESS_STATUSES;

const LEVEL_FILTERS = new Set(["any", "manage"]);

const byName = (left, right) => (
  left.principal.displayName.localeCompare(right.principal.displayName, "en")
  || compareText(left.principal.id, right.principal.id)
);

export class AccessHoldersError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "AccessHoldersError";
    this.code = code;
  }
}

// How an assignment relates to the requested device scope, as far as this does
// not depend on the individual person: "named-scope", "access-list-unknown",
// "entra-role" (an administrator that reaches every device),
// "entra-role-limited", "access-list" (to be checked per person) or null.
function assignmentDeviceRelation(evaluated, entry, model, add) {
  if (isEntraAssignment(evaluated.source)) return reachesEveryDevice(evaluated.roleEntity) ? "entra-role" : "entra-role-limited";
  if (evaluated.scopes.some(scope => EXPLICIT_DEVICE_SCOPE_FIELDS.has(scope.field))) {
    const links = pathDeviceGroups({
      assignment: evaluated.source,
      scopes: evaluated.scopes,
      selectedPrincipal: { id: "", type: "group" },
      reachable: new Map(),
      deviceGroups: model.deviceGroups,
      pathIdentity: "",
      membershipComplete: true,
      add
    });
    return links.some(link => link.deviceGroup.id === entry.id) ? "named-scope" : null;
  }
  if (![...evaluated.activation.keys()].some(source => DEVICE_DATA_SOURCES.has(source))) return null;
  const list = deviceAccessList(entry.entity);
  if (!list) return "access-list-unknown";
  return list.length ? "access-list" : "open-access-list";
}

const TECHNICAL_REFERENCE = /^(?:\/.+|\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/iu;

// Device scopes of an assignment that may be the requested one: only a technical
// reference is known, or the name fits several device scopes. A device scope
// with another name is another one.
function unresolvedDeviceScopes(evaluated, entry, model) {
  return evaluated.realScopes().filter(scope => scope.kind === "device" && scope.id === undefined
    && (TECHNICAL_REFERENCE.test(scope.name) || scope.name.trim().toLowerCase() === identifier(entry.entity.name).toLowerCase())).map(scope => scope.name);
}

// Permissions that answer the question. Without a requested permission, only
// those that apply to devices matter.
function matchingGrants(evaluated, { permissionId, level }, options) {
  return assignmentGrants(evaluated.source, evaluated.actions, evaluated.activation, options)
    .filter(grant => (!permissionId || grant.action === permissionId) && (level === "any" || includesManage(grant.level)) && (permissionId || grant.applies !== "no"));
}

// Could an assignment give the requested access if its role contained it?
function couldMatter(evaluated, { permissionId, deviceEntry }, options, model, add) {
  const { effect } = evaluated.actions;
  if (isEntraAssignment(evaluated.source)) {
    if (!effect.dataSources) return true;
    const own = permissionId ? options.catalog?.permissionSources(permissionId) : null;
    return effect.dataSources.some(id => (!own || own.includes(id)) && (!deviceEntry || DEVICE_DATA_SOURCES.has(id)));
  }
  if (deviceEntry && !assignmentDeviceRelation(evaluated, deviceEntry, model, add) && !unresolvedDeviceScopes(evaluated, deviceEntry, model).length) return false;
  if (!permissionId) return true;
  const assumed = { grants: [{ action: permissionId, level: "read-manage" }] };
  return assignmentGrants(evaluated.source, assumed, evaluated.activation, options)[0].applies !== "no";
}

// Data sources of several ways or permissions together. Two limited ways can
// cover everything, and a way with an unknown reach leaves the question open.
export function combineReach(items) {
  // Most people have one way, or several ways that reach the same.
  if (items.every(item => item.reach === items[0].reach)) return items[0].reach;
  const sources = [...new Set(items.flatMap(item => item.reach.sources))].sort(compareText), levels = {};
  for (const { reach } of items) for (const [id, level] of Object.entries(reach.levels)) levels[id] = combineAccessLevels([levels[id], level].filter(Boolean));
  const available = items.some(item => item.reach.available === null) ? null : Math.max(...items.map(item => item.reach.available));
  return {
    sources,
    builtInSources: [...new Set(items.flatMap(item => item.reach.builtInSources))].filter(id => !sources.includes(id)).sort(compareText),
    available,
    limited: available !== null && sources.length > 0 && sources.length < available,
    inactiveSources: [...new Set(items.flatMap(item => item.reach.inactiveSources))].filter(id => !sources.includes(id)).sort(compareText),
    levels
  };
}

// Every identity below a group. The search runs from the assigned group down,
// so people without any matching assignment are never evaluated.
function memberIndex(edges) {
  const members = new Map();
  for (const edge of edges) {
    if (!members.has(edge.groupId)) members.set(edge.groupId, new Set());
    members.get(edge.groupId).add(edge.memberId);
  }
  return members;
}

function membersBelow(groupId, members, maxDepth) {
  const found = new Set();
  let level = [groupId];
  for (let depth = 0; depth < maxDepth && level.length; depth += 1) {
    const next = [];
    for (const id of level) {
      for (const memberId of members.get(id) || []) {
        if (memberId === groupId || found.has(memberId)) continue;
        found.add(memberId);
        next.push(memberId);
      }
    }
    level = next;
  }
  return found;
}

/**
 * Lists for every identity the IDs of the roles that are assigned to it
 * directly, and of those it only has through a group or a nested group. The
 * activity of an assignment does not matter here.
 */
export function roleReferences(roles, membershipEdges, maxDepth = DEFAULT_MAX_MEMBERSHIP_DEPTH) {
  const references = new Map();
  const of = id => {
    if (!references.has(id)) references.set(id, { direct: new Set(), throughGroups: new Set() });
    return references.get(id);
  };
  const targets = new Map();
  for (const role of roles) {
    for (const assignment of role.assignments || []) {
      for (const targetId of assignment.principalIds || []) {
        of(targetId).direct.add(role.id);
        if (!targets.has(targetId)) targets.set(targetId, new Set());
        targets.get(targetId).add(role.id);
      }
    }
  }
  const members = memberIndex(membershipEdges);
  for (const [targetId, roleIds] of targets) {
    for (const memberId of membersBelow(targetId, members, maxDepth)) {
      const { direct, throughGroups } = of(memberId);
      for (const roleId of roleIds) if (!direct.has(roleId)) throughGroups.add(roleId);
    }
  }
  return references;
}

const unresolvedGroup = (model, id) => model.principals.get(id)?.entity.unresolved === true;

function deviceStatus(status, deviceRelation) {
  if (!ACTIVE_ACCESS_STATUSES.has(status)) return status;
  if (["access-list-unknown", "access-members-unknown"].includes(deviceRelation)) return "indeterminate";
  return deviceRelation === "entra-role-limited" ? "possible" : status;
}

function comparePaths(left, right) {
  return ACCESS_STATUS_ORDER.get(left.status) - ACCESS_STATUS_ORDER.get(right.status)
    || Number(includesManage(right.level)) - Number(includesManage(left.level))
    || left.relationship.via.length - right.relationship.via.length
    || left.role.name.localeCompare(right.role.name, "en")
    || compareText(left.id, right.id);
}

/**
 * Answers the reverse question of `exploreEffectiveAccess`: who holds a
 * permission, who reaches a device scope, and on which way. The function is
 * read-only and deterministic; evaluation time and memberships are supplied by
 * the caller in the same form as for `exploreEffectiveAccess`.
 *
 * `catalog` states the data sources of each permission and the mapping of each
 * Entra role: { permissionSources(id), entraMapping(role) }. A way on which the
 * permission has no effect stays in the result with the status "not-applicable"
 * and is never counted as access.
 *
 * `capturedGroupIds` lists the groups whose members the data state contains,
 * even if there are none.
 */
export function findAccessHolders(project, query = {}) {
  const permissionId = identifier(query.permissionId) || null;
  const deviceGroupId = identifier(query.deviceGroupId) || null;
  const level = query.level ?? "any";
  if (!permissionId && !deviceGroupId) throw new TypeError("The search for access holders requires “permissionId” or “deviceGroupId”.");
  if (!LEVEL_FILTERS.has(level)) throw new TypeError("The technical source field “level” must be “any” or “manage”.");
  const catalog = catalogOf(query);

  const collected = new Map();
  const add = (severity, code, path, message, details) => {
    const key = `${code}\u0000${path}`;
    if (!collected.has(key)) collected.set(key, diagnostic(severity, code, path, message, details));
  };
  const model = prepareAccessModel(project, query, add);
  const deviceEntry = deviceGroupId ? model.deviceGroups.get(deviceGroupId) : null;
  if (deviceGroupId && !deviceEntry) {
    throw new AccessHoldersError("device-group-not-found", `The device scope ${JSON.stringify(deviceGroupId)} is not present in the unambiguous project index.`);
  }
  const accessList = new Set(deviceEntry ? deviceAccessList(deviceEntry.entity) ?? [] : []);
  const accessGroupsWithoutMembers = [...accessList].filter(id => !model.membershipKnown(id))
    .map(id => ({ id, name: model.principals.has(id) ? principalDescriptor(model.principals.get(id)).displayName : id })).sort((left, right) => left.name.localeCompare(right.name, "en") || compareText(left.id, right.id));
  const options = { catalog, level, onlySources: deviceEntry ? DEVICE_DATA_SOURCES : null };

  const inCloudApps = permissionId && !deviceEntry && catalog?.permissionSources(permissionId)?.includes("cloudApps");
  // A permission without a read level is of no use to a role that only reads.
  const manage = level === "manage" || catalog?.permissionLevels?.(permissionId)?.includes("read") === false;
  const relevant = [], cloudAppsRoles = new Map(), unknownRoles = new Map(), assignmentsWithUnresolvedScope = [];
  for (const evaluated of model.assignments) {
    let realScopes;
    evaluated.realScopes = () => (realScopes ??= distinctScopes(evaluated.scopes, model.deviceGroups));
    if (evaluated.targets.length && evaluated.activity.reason !== "expired" && (!["known", "none"].includes(evaluated.actions.effect.status) || evaluated.actions.unknownActions.length)) {
      if (couldMatter(evaluated, { permissionId, deviceEntry }, options, model, add)) unknownRoles.set(evaluated.role.qualifiedId, evaluated);
    }
    const grants = matchingGrants(evaluated, { permissionId, level }, options);
    if (!grants.length) {
      const { role, targets, activity, actions, roleEntity } = evaluated;
      if (inCloudApps && targets.length && activity.reason !== "expired" && actions.effect.status === "known" && isEntraAssignment(evaluated.source) && hasCloudAppsAccess(roleEntity, { manage })) cloudAppsRoles.set(role.qualifiedId, { id: role.id, name: role.name });
      continue;
    }
    const deviceRelation = deviceEntry ? assignmentDeviceRelation(evaluated, deviceEntry, model, add) : null;
    if (deviceEntry && !deviceRelation) {
      const scopes = evaluated.targets.length && grants.some(grant => grant.applies !== "no") ? unresolvedDeviceScopes(evaluated, deviceEntry, model) : [];
      if (scopes.length) assignmentsWithUnresolvedScope.push({ id: evaluated.descriptor.id, name: evaluated.descriptor.name, role: evaluated.role.name, scopes });
      continue;
    }
    evaluated.directoryScopes = limitedDirectoryScopes(evaluated.source);
    evaluated.limits = evaluated.realScopes().filter(scope => !["data-source", "future-data-source", "tenant", "directory"].includes(scope.kind)).map(({ kind, id, name }) => ({ kind, id: id ?? null, name })).sort((left, right) => left.name.localeCompare(right.name, "en"));
    for (const target of evaluated.targets) relevant.push({ evaluated, target, grants, deviceRelation });
  }

  const members = memberIndex(model.membershipEdges);
  const wanted = new Map();
  const want = (principalId, item) => {
    if (!wanted.has(principalId)) wanted.set(principalId, []);
    wanted.get(principalId).push(item);
  };
  const below = new Map();
  for (const item of relevant) {
    want(item.target.id, item);
    if (item.target.type !== "group") continue;
    if (!below.has(item.target.id)) below.set(item.target.id, membersBelow(item.target.id, members, model.maxDepth));
    for (const memberId of below.get(item.target.id)) want(memberId, item);
  }

  const valid = ![...collected.values()].some(item => item.severity === "error");
  const names = new Map();
  const nameOf = id => {
    if (!names.has(id)) names.set(id, principalDescriptor(model.principals.get(id)).displayName);
    return names.get(id);
  };
  // The same for everybody whose way has the same evidence.
  const accessOf = (evaluated, grants, relationship, deviceRelation) => {
    const key = `${relationship.provenanceKnown}|${deviceRelation}`, known = (evaluated.access ??= new Map()).get(key);
    if (known) return known;
    const permissions = grants.map(grant => {
      const effect = effectForPath(evaluated.activity, model.evidence, relationship, grant.activation, evaluated.directoryScopes.length > 0);
      const checkedEffect = !valid && effect === "confirmed" ? "indeterminate" : effect;
      return { id: grant.action, level: grant.level, applies: grant.applies, effect: checkedEffect, status: deviceStatus(accessStatus(checkedEffect, grant.applies), deviceRelation), reach: grant.reach, impliedBy: grant.impliedBy ?? null };
    });
    const status = strongestStatus(permissions.map(item => item.status)), leading = permissions.filter(item => item.status === status);
    const access = { status, effect: leading[0].effect, level: combineAccessLevels(leading.map(item => item.level)), reach: combineReach(leading), permissions };
    evaluated.access.set(key, access);
    return access;
  };
  // Many people share the same combination of ways, for example the same groups.
  const reachNumbers = new Map(), combinedReaches = new Map();
  const reachOf = leading => {
    const reaches = [...new Set(leading.map(path => path.reach))];
    if (reaches.length === 1) return reaches[0];
    const key = reaches.map(reach => reachNumbers.get(reach) ?? reachNumbers.set(reach, reachNumbers.size).get(reach)).sort((left, right) => left - right).join(",");
    if (!combinedReaches.has(key)) combinedReaches.set(key, combineReach(leading));
    return combinedReaches.get(key);
  };
  const holders = [];
  const groups = [];
  for (const [principalId, items] of wanted) {
    const principal = principalDescriptor(model.principals.get(principalId));
    const reachable = resolveMemberships(principalId, model.adjacency, model.maxDepth, add);
    const onAccessList = [...reachable].some(([id, proof]) => accessList.has(id) && (proof.depth > 0 || principal.type === "group"));
    const paths = [];
    for (const { evaluated, target, grants, deviceRelation: relation } of items) {
      const proof = reachable.get(target.id);
      if (!proof || (relation === "access-list" && !onAccessList && !accessGroupsWithoutMembers.length)) continue;
      const deviceRelation = relation === "access-list" && !onAccessList ? "access-members-unknown" : relation;
      const relationship = membershipProof(principal, target, proof);
      paths.push({
        id: stableId("path", principalId, evaluated.role.collection, evaluated.role.id, evaluated.descriptor.id, target.id),
        ...accessOf(evaluated, grants, relationship, deviceRelation),
        deviceRelation,
        relationship: {
          kind: relationship.kind,
          target: { id: target.id, name: target.displayName, type: target.type },
          via: proof.chain.map(edge => ({ id: edge.groupId, name: nameOf(edge.groupId) })),
          provenanceKnown: relationship.provenanceKnown
        },
        assignment: { id: evaluated.descriptor.id, name: evaluated.descriptor.name, type: evaluated.descriptor.type },
        role: { id: evaluated.role.id, qualifiedId: evaluated.role.qualifiedId, name: evaluated.role.name, source: evaluated.role.source },
        dataSources: [...evaluated.activation.keys()],
        scopes: evaluated.limits,
        directoryScopes: evaluated.directoryScopes,
        activity: evaluated.activity
      });
    }
    if (!paths.length) continue;
    paths.sort(comparePaths);
    const status = paths[0].status, leading = paths.filter(path => path.status === status);
    const entry = { principal, status, level: combineAccessLevels(leading.map(path => path.level)), reach: reachOf(leading), paths };
    if (principal.type !== "group") {
      holders.push(entry);
      continue;
    }
    const known = below.get(principalId) || membersBelow(principalId, members, model.maxDepth);
    const knownMemberCount = [...known].filter(id => principalDescriptor(model.principals.get(id)).type !== "group").length;
    // A nested group without an own record is part of the record of its parent.
    const memberEvidence = model.membershipKnown(principalId) ? model.membershipComplete ? "complete" : "partial" : model.membershipStated && !items.some(item => item.target.id === principalId) && !unresolvedGroup(model, principalId) ? "with-parent" : knownMemberCount ? "partial" : "none";
    groups.push({ ...entry, knownMemberCount, memberEvidence });
  }
  holders.sort(byName);
  groups.sort(byName);

  const byRoleName = (left, right) => left.name.localeCompare(right.name, "en") || compareText(left.id, right.id);
  const unknown = [...unknownRoles.values()];
  const rolesWithUnknownActions = unknown.filter(item => item.actions.unknownActions.length)
    .map(item => ({ id: item.role.id, name: item.role.name, count: item.actions.unknownActions.length })).sort(byRoleName);
  const withoutActions = unknown.filter(item => !item.actions.unknownActions.length);
  const rolesWithoutKnownEffect = withoutActions.filter(item => item.actions.effect.status !== "unlisted").map(item => ({
    id: item.role.id, name: item.role.name, source: isEntraAssignment(item.source) ? "entra" : "unified", reason: item.actions.effect.status, dataSources: item.actions.effect.dataSources
  })).sort(byRoleName);
  const rolesNotAssessed = withoutActions.filter(item => item.actions.effect.status === "unlisted").map(item => ({ id: item.role.id, name: item.role.name })).sort(byRoleName);
  // Where Unified RBAC is switched off, the earlier permission model of the product decides.
  const inactiveSources = [...new Set(relevant.flatMap(item => item.grants.flatMap(grant => grant.reach.inactiveSources)))].sort(compareText);
  const unknownActivationSources = [...new Set(relevant.flatMap(item => item.grants.flatMap(grant => grant.reach.sources.filter(id => item.evaluated.activation.get(id) === "unknown"))))].sort(compareText);
  const usesAccessList = relevant.some(item => item.deviceRelation === "access-list");
  // Said once for the whole answer: the source of the members is incomplete.
  const membershipsUnconfirmed = groups.some(item => item.memberEvidence === "partial") || usesAccessList && !model.membershipComplete && !accessGroupsWithoutMembers.length;
  const accessListKnown = !relevant.some(item => item.deviceRelation === "access-list-unknown");
  const count = test => holders.filter(item => test(item.status)).length;
  const { diagnostics, counts } = finishDiagnostics([...collected.values()]);
  const groupsWithoutKnownMembers = groups.filter(item => item.memberEvidence === "none").length;
  return {
    apiVersion: ACCESS_HOLDERS_API_VERSION,
    valid,
    // Complete means: no further person can be missing from the list, except
    // through a built-in role in `rolesNotAssessed`, or through the access that a
    // role in `rolesWithCloudAppsAccess` has in Defender for Cloud Apps itself.
    complete: valid && model.evidence.level === "observed-complete" && groups.every(item => ["complete", "with-parent"].includes(item.memberEvidence))
      && !membershipsUnconfirmed && !(usesAccessList && accessGroupsWithoutMembers.length) && accessListKnown && !assignmentsWithUnresolvedScope.length
      && !rolesWithUnknownActions.length && !rolesWithoutKnownEffect.length && !inactiveSources.length,
    query: { permissionId, deviceGroupId, level, asOf: model.asOf.value, membershipComplete: model.membershipComplete },
    evidence: model.evidence,
    holders,
    groups,
    rolesWithUnknownActions,
    rolesWithoutKnownEffect,
    rolesNotAssessed,
    rolesWithCloudAppsAccess: [...cloudAppsRoles.values()].sort(byRoleName),
    membershipsUnconfirmed,
    accessListKnown,
    accessGroupsWithoutMembers: usesAccessList ? accessGroupsWithoutMembers : [],
    assignmentsWithUnresolvedScope,
    inactiveSources,
    unknownActivationSources,
    summary: {
      holders: {
        active: count(status => ACTIVE_ACCESS_STATUSES.has(status)),
        indeterminate: count(status => status === "indeterminate"),
        inactive: count(status => status === "inactive"),
        notApplicable: count(status => status === "not-applicable")
      },
      groups: groups.length,
      groupsWithoutKnownMembers,
      roles: new Set(relevant.map(item => item.evaluated.role.qualifiedId)).size,
      assignments: new Set(relevant.map(item => item.evaluated.source.path)).size
    },
    diagnostics,
    counts
  };
}

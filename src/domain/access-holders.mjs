import {
  ACCESS_STATUS_ORDER,
  ACCESS_STATUSES,
  accessStatus,
  ACTIVE_ACCESS_STATUSES,
  assignmentDataSources,
  compareText,
  DEFAULT_MAX_MEMBERSHIP_DEPTH,
  DEVICE_DATA_SOURCES,
  diagnostic,
  effectForPath,
  EXPLICIT_DEVICE_SCOPE_FIELDS,
  finishDiagnostics,
  grantApplicability,
  identifier,
  membershipProof,
  pathDeviceGroups,
  prepareAccessModel,
  principalDescriptor,
  resolveMemberships,
  stableId
} from "./effective-access-explorer.mjs";
import { unknownDeviceGroupFields } from "./tenant-snapshot-project-mapping.mjs";

export const ACCESS_HOLDERS_API_VERSION = "1.0.0";

export const ACCESS_HOLDER_STATUSES = ACCESS_STATUSES;

const LEVEL_FILTERS = new Set(["any", "manage"]);

const includesManage = level => level === "manage" || level === "read-manage";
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

/** Combines access levels: read on one way and manage on another is both. */
export function combineAccessLevels(levels) {
  const values = new Set(levels.filter(Boolean));
  if (values.has("read-manage") || (values.has("read") && values.has("manage"))) return "read-manage";
  return values.has("manage") ? "manage" : values.has("read") ? "read" : null;
}

// How an assignment relates to the requested device scope, as far as this does
// not depend on the individual person: "named-scope", "access-list-unknown",
// "entra-role", "access-list" (to be checked per person) or null.
function assignmentDeviceRelation(evaluated, entry, model, add) {
  if (evaluated.role.collection === "importedEntraRoles") return "entra-role";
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
  if (!evaluated.dataSources.some(source => DEVICE_DATA_SOURCES.has(source))) return null;
  const list = entry.entity.accessGroupIds;
  if (list === undefined || unknownDeviceGroupFields(entry.entity).includes("accessGroupIds")) return "access-list-unknown";
  if (!Array.isArray(list)) return "access-list-unknown";
  return list.length ? "access-list" : "open-access-list";
}

function matchingGrants(evaluated, { permissionId, level, grantApplies }) {
  return evaluated.actions.grants
    .filter(grant => (!permissionId || grant.action === permissionId) && (level === "any" || includesManage(grant.level)))
    .map(grant => ({ id: grant.action, level: grant.level, applies: grantApplicability(grantApplies, evaluated.source, evaluated.dataSources, grant.action) }))
    // Without a requested permission, only those that apply to devices matter.
    .filter(grant => permissionId || grant.applies !== "no");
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

function pathStatus(effect, applies, deviceRelation) {
  const status = accessStatus(effect, applies);
  return deviceRelation === "access-list-unknown" && ACTIVE_ACCESS_STATUSES.has(status) ? "indeterminate" : status;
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
 * `grantApplies` may say for a role and its assignment whether a permission has
 * an effect there ("yes", "no" or "unknown"). A way that does not apply stays
 * in the result with the status "not-applicable" and is never counted as access.
 */
export function findAccessHolders(project, query = {}) {
  const permissionId = identifier(query.permissionId) || null;
  const deviceGroupId = identifier(query.deviceGroupId) || null;
  const level = query.level ?? "any";
  if (!permissionId && !deviceGroupId) throw new TypeError("The search for access holders requires “permissionId” or “deviceGroupId”.");
  if (!LEVEL_FILTERS.has(level)) throw new TypeError("The technical source field “level” must be “any” or “manage”.");
  if (query.grantApplies !== undefined && typeof query.grantApplies !== "function") throw new TypeError("grantApplies must be a function.");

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
  const accessList = new Set((Array.isArray(deviceEntry?.entity.accessGroupIds) ? deviceEntry.entity.accessGroupIds : []).map(identifier).filter(Boolean));

  const relevant = [];
  for (const evaluated of model.assignments) {
    evaluated.dataSources = assignmentDataSources(evaluated.source);
    const grants = matchingGrants(evaluated, { permissionId, level, grantApplies: query.grantApplies });
    if (!grants.length) continue;
    const deviceRelation = deviceEntry ? assignmentDeviceRelation(evaluated, deviceEntry, model, add) : null;
    if (deviceEntry && !deviceRelation) continue;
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
  const holders = [];
  const groups = [];
  for (const [principalId, items] of wanted) {
    const principal = principalDescriptor(model.principals.get(principalId));
    const reachable = resolveMemberships(principalId, model.adjacency, model.maxDepth, add);
    const onAccessList = [...reachable].some(([id, proof]) => accessList.has(id) && (proof.depth > 0 || principal.type === "group"));
    const paths = [];
    for (const { evaluated, target, grants, deviceRelation } of items) {
      const proof = reachable.get(target.id);
      if (!proof || (deviceRelation === "access-list" && !onAccessList)) continue;
      const relationship = membershipProof(principal, target, proof);
      const effect = effectForPath(evaluated.activity, model.evidence, relationship, true, evaluated.activation);
      const checkedEffect = !valid && effect === "confirmed" ? "indeterminate" : effect;
      const applies = grants.some(grant => grant.applies === "yes") ? "yes" : grants.some(grant => grant.applies === "unknown") ? "unknown" : "no";
      paths.push({
        id: stableId("path", principalId, evaluated.role.collection, evaluated.role.id, evaluated.descriptor.id, target.id),
        status: pathStatus(checkedEffect, applies, deviceRelation),
        effect: checkedEffect,
        applies,
        level: combineAccessLevels(grants.map(grant => grant.level)),
        permissions: grants,
        deviceRelation,
        relationship: {
          kind: relationship.kind,
          target: { id: target.id, name: target.displayName, type: target.type },
          via: proof.chain.map(edge => ({ id: edge.groupId, name: nameOf(edge.groupId) })),
          provenanceKnown: relationship.provenanceKnown
        },
        assignment: { id: evaluated.descriptor.id, name: evaluated.descriptor.name, type: evaluated.descriptor.type },
        role: { id: evaluated.role.id, qualifiedId: evaluated.role.qualifiedId, name: evaluated.role.name, source: evaluated.role.source },
        dataSources: evaluated.dataSources,
        activity: evaluated.activity
      });
    }
    if (!paths.length) continue;
    paths.sort(comparePaths);
    const status = paths[0].status;
    const entry = { principal, status, level: combineAccessLevels(paths.filter(path => path.status === status).map(path => path.level)), paths };
    if (principal.type !== "group") {
      holders.push(entry);
      continue;
    }
    const known = below.get(principalId) || membersBelow(principalId, members, model.maxDepth);
    const knownMemberCount = [...known].filter(id => principalDescriptor(model.principals.get(id)).type !== "group").length;
    groups.push({ ...entry, knownMemberCount, memberEvidence: model.membershipComplete ? "complete" : knownMemberCount ? "partial" : "none" });
  }
  holders.sort(byName);
  groups.sort(byName);

  const rolesWithUnknownActions = [...new Map(model.assignments
    .filter(item => item.targets.length && item.actions.unknownActions.length)
    .map(item => [item.role.qualifiedId, { id: item.role.id, name: item.role.name, count: item.actions.unknownActions.length }])).values()]
    .sort((left, right) => left.name.localeCompare(right.name, "en") || compareText(left.id, right.id));
  const count = test => holders.filter(item => test(item.status)).length;
  const { diagnostics, counts } = finishDiagnostics([...collected.values()]);
  const groupsWithoutKnownMembers = groups.filter(item => item.memberEvidence === "none").length;
  return {
    apiVersion: ACCESS_HOLDERS_API_VERSION,
    valid,
    // Complete means: no further person can be missing from the list.
    complete: valid && model.evidence.level === "observed-complete" && (model.membershipComplete || !groups.length) && !rolesWithUnknownActions.length,
    query: { permissionId, deviceGroupId, level, asOf: model.asOf.value, membershipComplete: model.membershipComplete },
    evidence: model.evidence,
    holders,
    groups,
    rolesWithUnknownActions,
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

import { DEFENDER_ACTION_DEFINITION_PACK } from "./defender-action-definition-pack.mjs";

export const GRAPH_ACTION_MAPPING_API_VERSION = "3.0.0";
export const DEFENDER_GRAPH_ACTION_MAPPING_VERSION = DEFENDER_ACTION_DEFINITION_PACK.version;

/**
 * Versioned, auditable contract between Microsoft Defender Graph resource actions
 * and the application's local permission model. Keys are compared exactly after
 * ASCII-compatible case folding; values are never inferred from action fragments.
 *
 * The authoritative, data-only compatibility contract lives in
 * definitions/microsoft-defender-actions.v3.json. Only entries explicitly marked
 * `reviewed` are executable mappings. Candidate or deprecated entries remain
 * evidence and can never grant access. Aggregate actions containing `*` are exact
 * Microsoft keys, never local runtime glob patterns.
 */
const reviewedActions = Object.fromEntries(DEFENDER_ACTION_DEFINITION_PACK.actions
  .filter(entry => entry.status === "reviewed")
  .map(entry => [entry.action, Object.freeze({
    grants: Object.freeze(entry.grants.map(grant => Object.freeze({ ...grant }))),
    sourceRefs: Object.freeze([...entry.sourceRefs]),
    status: entry.status
  })]));

export const DEFENDER_GRAPH_ACTION_MAPPING = Object.freeze({
  id: DEFENDER_ACTION_DEFINITION_PACK.id,
  version: DEFENDER_GRAPH_ACTION_MAPPING_VERSION,
  reviewedAt: DEFENDER_ACTION_DEFINITION_PACK.reviewedAt,
  provenance: Object.freeze(DEFENDER_ACTION_DEFINITION_PACK.sources.map(source => source.title)),
  support: DEFENDER_ACTION_DEFINITION_PACK.support,
  definitionPackSchemaVersion: DEFENDER_ACTION_DEFINITION_PACK.schemaVersion,
  actions: Object.freeze(reviewedActions)
});

const SUPPORTED_ATOMIC_LEVELS = new Set(["read", "manage"]);

function localPermissionLevels(permissionCatalog) {
  if (!Array.isArray(permissionCatalog)) return new Map();

  const result = new Map();
  const ambiguous = new Set();
  for (const candidate of permissionCatalog) {
    if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) continue;
    if (typeof candidate.id !== "string" || !candidate.id || !Array.isArray(candidate.levels)) continue;
    if (result.has(candidate.id)) {
      ambiguous.add(candidate.id);
      continue;
    }
    result.set(candidate.id, new Set(candidate.levels.filter(level => SUPPORTED_ATOMIC_LEVELS.has(level))));
  }
  for (const id of ambiguous) result.delete(id);
  return result;
}

function resourceActions(rolePermissions) {
  if (!Array.isArray(rolePermissions)) return [];
  return rolePermissions.flatMap(permission => {
    if (!permission || typeof permission !== "object" || !Array.isArray(permission.allowedResourceActions)) return [];
    return permission.allowedResourceActions.filter(value => typeof value === "string");
  });
}

function mergeAtomicGrant(current, incoming) {
  if (!current || current === incoming) return incoming;
  return "read-manage";
}

/**
 * Maps Defender Graph rolePermissions into local permission grants.
 *
 * The function is fail-closed: an action grants access only when it has an exact
 * mapping and its local permission definition unambiguously supports the mapped
 * atomic level. Every other string is returned unchanged in `unknown`.
 */
export function mapGraphActions(rolePermissions = [], permissionCatalog = []) {
  const permissions = {};
  const unknown = [];
  const mapped = [];
  const raw = resourceActions(rolePermissions);
  const catalog = localPermissionLevels(permissionCatalog);

  for (const originalAction of raw) {
    const actionKey = originalAction.toLowerCase();
    const mapping = Object.hasOwn(DEFENDER_GRAPH_ACTION_MAPPING.actions, actionKey)
      ? DEFENDER_GRAPH_ACTION_MAPPING.actions[actionKey]
      : null;
    if (!mapping) {
      unknown.push(originalAction);
      continue;
    }
    const supportedGrants = mapping.grants.filter(candidate => catalog.get(candidate.permissionId)?.has(candidate.level));
    if (supportedGrants.length !== mapping.grants.length) {
      unknown.push(originalAction);
      continue;
    }
    for (const candidate of supportedGrants) {
      permissions[candidate.permissionId] = mergeAtomicGrant(permissions[candidate.permissionId], candidate.level);
    }
    mapped.push({
      action: originalAction,
      grants: supportedGrants.map(candidate => ({ ...candidate }))
    });
  }

  return {
    apiVersion: GRAPH_ACTION_MAPPING_API_VERSION,
    mappingVersion: DEFENDER_GRAPH_ACTION_MAPPING_VERSION,
    permissions,
    unknown,
    raw,
    mapped
  };
}

export default mapGraphActions;

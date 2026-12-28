import { objectIdKey } from "./object-id.mjs";

export const APP_SCOPE_API_VERSION = "1.0.0";

// Application scopes of Microsoft Graph that stand for whole data sources.
export const APP_SCOPE_DATA_SOURCES = Object.freeze({
  Mde: Object.freeze(["endpoint", "vulnerability"]),
  Mdo: Object.freeze(["office"]),
  Mdi: Object.freeze(["identity"]),
  Mda: Object.freeze(["cloudApps"]),
  Mdc: Object.freeze(["cloud"]),
  SecureScoreExternal: Object.freeze(["exposure"])
});
const WORKLOAD_TOKENS = new Map(Object.keys(APP_SCOPE_DATA_SOURCES).map(token => [token.toLowerCase(), token]));

// Scope types that name a single object, by their lower-case spelling. Microsoft
// writes the type in the plural in customAppScopes and in the singular in
// appScopeIds of role assignments.
const SCOPE_TYPES = new Map(Object.entries({
  DeviceGroup: ["device", ["endpoint", "vulnerability"], "DeviceGroups"],
  UserGroupId: ["identity", ["identity"], "UserGroupIds"],
  AdDomain: ["identity", ["identity"]],
  Domain: ["identity", ["identity"]],
  OrganizationalUnit: ["identity", ["identity"]],
  CloudSet: ["cloud", ["cloud"]],
  DataCollection: ["sentinel", ["sentinel"]],
  Workspace: ["sentinel", ["sentinel"]],
  SentinelWorkspace: ["sentinel", ["sentinel"]]
}).flatMap(([type, [kind, dataSources, plural]]) => [type, plural].filter(Boolean)
  .map(spelling => [spelling.toLowerCase(), { type: type.toLowerCase(), kind, dataSources }])));

const STRUCTURED_SCOPE_PATTERN = /^\/(?:(?:MicrosoftDefenderForEndpoint|Mde)\/)?([a-z]+)\/(.+)$/iu;

const text = value => typeof value === "string" || typeof value === "number" ? String(value).trim() : "";

/**
 * Reads one application scope of a Defender role assignment.
 *
 * `kind` is "all" for the whole tenant, "workload" for a data source token such
 * as "Mde", "device", "identity", "cloud" or "sentinel" for a single object, and
 * "unknown" for everything else. `key` is equal for all spellings of the same
 * scope and only meant for comparisons. An unknown form gets no data source.
 */
export function parseAppScope(value) {
  const scope = text(value);
  const result = (kind, id, dataSources, key) => ({ raw: value, kind, id, dataSources: [...dataSources], key });
  if (scope === "/") return result("all", null, [], "/");
  const token = WORKLOAD_TOKENS.get(scope.toLowerCase());
  if (token) return result("workload", token, APP_SCOPE_DATA_SOURCES[token], token.toLowerCase());
  const [, typeName = "", rawId = ""] = STRUCTURED_SCOPE_PATTERN.exec(scope) || [];
  const type = SCOPE_TYPES.get(typeName.toLowerCase()), id = rawId.trim();
  if (type && id) return result(type.kind, id, type.dataSources, `/${type.type}/${objectIdKey(id).toLowerCase()}`);
  return result("unknown", null, [], objectIdKey(scope).toLowerCase());
}

const typedScope = (definition, id) => {
  const type = (text(definition.type) || text(definition.scopeType)).replace(/^\/+|\/+$/gu, "");
  return type && id && !id.startsWith("/") ? parseAppScope(`/${type}/${id}`) : null;
};

/**
 * Prepares the lookup of scope definitions (customAppScopes). A definition names
 * its scope by type and ID, as Microsoft Graph documents it, or with the full
 * path as ID. The returned function adds the matching `definition` or null.
 */
export function createAppScopeResolver(definitions = []) {
  const byKey = new Map(), byId = new Map();
  for (const definition of Array.isArray(definitions) ? definitions : []) {
    if (!definition || typeof definition !== "object" || Array.isArray(definition)) continue;
    const names = [definition.id, definition.appScopeId, definition.scopeId, definition.externalId].map(text).filter(Boolean);
    for (const scope of [...names.map(parseAppScope), ...names.map(name => typedScope(definition, name)).filter(Boolean)]) {
      const paths = scope.kind === "unknown" && !scope.key.startsWith("/") ? byId : byKey;
      if (!paths.has(scope.key)) paths.set(scope.key, new Set());
      paths.get(scope.key).add(definition);
    }
  }
  return value => {
    const scope = parseAppScope(value);
    const definition = byKey.get(scope.key)?.values().next().value;
    if (definition) return { ...scope, definition };
    // Without a type the ID must be unique; otherwise the scope stays unknown.
    const candidates = scope.kind === "unknown" ? [...byId.get(scope.key) || []] : [];
    if (candidates.length !== 1) return { ...scope, definition: null };
    return { ...scope, ...typedScope(candidates[0], text(value)), raw: value, definition: candidates[0] };
  };
}

/**
 * The scopes of one assignment as the project stores them. `allDataSources` are
 * the data sources that the scope "/" stands for. The stored kind of an unknown
 * scope is "workload", as in earlier versions. `resolved` is false if the scope
 * has no definition or a type whose data sources are not known.
 */
export function mapAssignmentAppScopes(appScopeIds = [], definitions = [], allDataSources = []) {
  const resolve = typeof definitions === "function" ? definitions : createAppScopeResolver(definitions);
  const scopes = appScopeIds.map(resolve);
  return {
    dataSources: scopes.some(scope => scope.kind === "all") ? [...allDataSources] : [...new Set(scopes.flatMap(scope => scope.dataSources))],
    scopeRefs: scopes.map(({ raw, kind, definition }) => ({
      id: raw,
      kind: kind === "unknown" ? "workload" : kind,
      label: definition?.displayName || definition?.name || definition?.description || raw,
      raw: definition,
      resolved: kind === "all" || kind === "workload" || kind !== "unknown" && definition !== null
    }))
  };
}

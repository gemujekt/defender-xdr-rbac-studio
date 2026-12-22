// Contract check between the Microsoft Graph requests and response shapes the
// workbench relies on and Microsoft's published CSDL ($metadata) for v1.0 and
// beta. It needs no tenant: Microsoft serves $metadata without sign-in.
//
// The check covers four things:
//   1. every allowlisted route resolves segment by segment in the CSDL,
//   2. every $select/$expand option names a declared property,
//   3. every field the workbench reads exists with a usable type, and every
//      documented property is either read or deliberately ignored with a reason,
//   4. every recorded or synthetic Graph payload in fixtures/ and demo-data/
//      matches the declared types.
// It cannot prove runtime behaviour (permissions, paging, throttling, values).
import { readFileSync, readdirSync, statSync } from "node:fs";
import path from "node:path";

export const GRAPH_METADATA_URLS = Object.freeze({
  "v1.0": "https://graph.microsoft.com/v1.0/$metadata",
  beta: "https://graph.microsoft.com/beta/$metadata"
});

// Findings that fail the check. doc-conflict, review and info are reported only.
export const FAILING_SEVERITIES = Object.freeze(["error", "warning"]);

// ---------------------------------------------------------------- CSDL model
const attributes = text => Object.fromEntries([...text.matchAll(/([A-Za-z:]+)="([^"]*)"/gu)].map(match => [match[1], match[2]]));

/**
 * Parses an OData CSDL document into a lookup model. CSDL is regular enough for
 * a pattern-based reader; the check never evaluates anything from the document.
 */
export function parseCsdl(xml) {
  const model = { types: new Map(), enums: new Map(), singletons: new Map(), entitySets: new Map(), operations: [] };
  const aliases = new Map();
  for (const match of xml.matchAll(/<Schema ([^>]*)>/gu)) {
    const schema = attributes(match[1]);
    if (schema.Alias) aliases.set(schema.Alias, schema.Namespace);
  }
  const normalize = typeName => {
    if (!typeName) return typeName;
    const collection = /^Collection\((.*)\)$/u.exec(typeName);
    if (collection) return `Collection(${normalize(collection[1])})`;
    if (typeName.startsWith("Edm.")) return typeName;
    const dot = typeName.lastIndexOf(".");
    const namespace = typeName.slice(0, dot);
    return `${aliases.get(namespace) ?? namespace}${typeName.slice(dot)}`;
  };
  for (const schemaMatch of xml.matchAll(/<Schema ([^>]*)>([\s\S]*?)<\/Schema>/gu)) {
    const namespace = attributes(schemaMatch[1]).Namespace;
    const body = schemaMatch[2];
    for (const typeMatch of body.matchAll(/<(EntityType|ComplexType) ([^>]*?)(\/>|>([\s\S]*?)<\/\1>)/gu)) {
      const typeAttributes = attributes(typeMatch[2]);
      const inner = typeMatch[4] ?? "";
      const props = new Map();
      const navs = new Map();
      for (const property of inner.matchAll(/<Property ([^>]*?)\/?>/gu)) {
        const a = attributes(property[1]);
        props.set(a.Name, { type: normalize(a.Type), nullable: a.Nullable !== "false" });
      }
      for (const navigation of inner.matchAll(/<NavigationProperty ([^>]*?)\/?>/gu)) {
        const a = attributes(navigation[1]);
        navs.set(a.Name, { type: normalize(a.Type), containsTarget: a.ContainsTarget === "true" });
      }
      const name = `${namespace}.${typeAttributes.Name}`;
      model.types.set(name, {
        kind: typeMatch[1],
        name,
        base: normalize(typeAttributes.BaseType),
        open: typeAttributes.OpenType === "true",
        props,
        navs
      });
    }
    for (const enumMatch of body.matchAll(/<EnumType ([^>]*?)>([\s\S]*?)<\/EnumType>/gu)) {
      const a = attributes(enumMatch[1]);
      model.enums.set(`${namespace}.${a.Name}`, {
        flags: a.IsFlags === "true",
        members: new Set([...enumMatch[2].matchAll(/<Member Name="([^"]+)"/gu)].map(member => member[1]))
      });
    }
    for (const operation of body.matchAll(/<(Action|Function) ([^>]*?)>([\s\S]*?)<\/\1>/gu)) {
      const a = attributes(operation[2]);
      const returnType = /<ReturnType ([^>]*?)\/?>/u.exec(operation[3]);
      model.operations.push({
        kind: operation[1],
        name: a.Name,
        bound: a.IsBound === "true",
        params: [...operation[3].matchAll(/<Parameter ([^>]*?)\/?>/gu)].map(parameter => {
          const p = attributes(parameter[1]);
          return { name: p.Name, type: normalize(p.Type), nullable: p.Nullable !== "false" };
        }),
        returns: returnType ? normalize(attributes(returnType[1]).Type) : null
      });
    }
    const container = /<EntityContainer [^>]*>([\s\S]*?)<\/EntityContainer>/u.exec(body);
    if (container) {
      for (const singleton of container[1].matchAll(/<Singleton ([^>]*?)(\/>|>)/gu)) {
        const a = attributes(singleton[1]);
        model.singletons.set(a.Name, normalize(a.Type));
      }
      for (const entitySet of container[1].matchAll(/<EntitySet ([^>]*?)(\/>|>)/gu)) {
        const a = attributes(entitySet[1]);
        model.entitySets.set(a.Name, normalize(a.EntityType));
      }
    }
  }
  return model;
}

const unwrap = typeName => /^Collection\((.*)\)$/u.exec(typeName)?.[1] ?? typeName;

function typeChain(model, typeName) {
  const chain = [];
  const seen = new Set();
  let current = model.types.get(typeName);
  while (current && !seen.has(current.name)) {
    seen.add(current.name);
    chain.push(current);
    current = current.base ? model.types.get(current.base) : null;
  }
  return chain;
}
export const findProperty = (model, typeName, name) => {
  for (const type of typeChain(model, typeName)) if (type.props.has(name)) return { ...type.props.get(name), declaredOn: type.name };
  return null;
};
export const findNavigation = (model, typeName, name) => {
  for (const type of typeChain(model, typeName)) if (type.navs.has(name)) return { ...type.navs.get(name), declaredOn: type.name };
  return null;
};
export const declaredProperties = (model, typeName) => {
  const names = new Set();
  for (const type of typeChain(model, typeName)) for (const name of type.props.keys()) names.add(name);
  return names;
};
const isOpen = (model, typeName) => typeChain(model, typeName).some(type => type.open);
export const derivesFrom = (model, typeName, baseName) => typeChain(model, typeName).some(type => type.name === baseName);

/** Resolves /version/segment/... through singletons, entity sets, keys, navigation and bound operations. */
export function resolveRoute(models, route) {
  const [, version, ...segments] = route.split("/");
  const model = models[version];
  if (!model) return { ok: false, reason: `unknown API version ${version}` };
  let current = null;
  const trail = [];
  for (const [index, segment] of segments.entries()) {
    if (index === 0) {
      if (model.singletons.has(segment)) current = { type: model.singletons.get(segment), collection: false };
      else if (model.entitySets.has(segment)) current = { type: model.entitySets.get(segment), collection: true };
      else return { ok: false, reason: `'${segment}' is neither an entity set nor a singleton in ${version}` };
      trail.push(`${segment}: ${current.collection ? `Collection(${current.type})` : current.type}`);
      continue;
    }
    if (segment === "{id}") {
      if (!current.collection) return { ok: false, reason: `key segment after the single value ${current.type}` };
      current = { type: current.type, collection: false };
      trail.push("{id}");
      continue;
    }
    if (current.collection) {
      const operation = model.operations.find(candidate => candidate.name === segment && candidate.bound
        && candidate.params[0]?.type === `Collection(${current.type})`);
      if (!operation) return { ok: false, reason: `'${segment}' follows Collection(${current.type}) but is no bound operation` };
      trail.push(`${segment}(): bound ${operation.kind} -> ${operation.returns}`);
      current = { type: unwrap(operation.returns), collection: /^Collection/u.test(operation.returns), operation };
      continue;
    }
    const navigation = findNavigation(model, current.type, segment);
    if (!navigation) return { ok: false, reason: `${current.type} has no navigation property '${segment}'` };
    current = { type: unwrap(navigation.type), collection: /^Collection/u.test(navigation.type) };
    trail.push(`${segment}: ${navigation.type}`);
  }
  return { ok: true, ...current, trail };
}

// ------------------------------------------------------------ value checking
const STRING_TYPES = new Set(["Edm.String", "Edm.Guid", "Edm.DateTimeOffset", "Edm.Date", "Edm.TimeOfDay", "Edm.Duration", "Edm.Binary"]);
const NUMBER_TYPES = new Set(["Edm.Int16", "Edm.Int32", "Edm.Int64", "Edm.Double", "Edm.Single", "Edm.Decimal", "Edm.Byte", "Edm.SByte"]);

/**
 * Validates one payload object against a CSDL type. report(kind, where, message)
 * receives kind "type" for type violations and "undeclared" for unknown keys.
 * Keys starting with "@" (OData annotations) or "_" (collector annotations) are skipped.
 */
export function validatePayload(model, typeName, value, where, report) {
  validateObject(model, typeName, value, where, report);
}

function validateValue(model, typeName, value, where, report, nullable) {
  if (value === null) {
    if (!nullable) report("type", where, `null for the non-nullable ${typeName}`);
    return;
  }
  const collection = /^Collection\((.*)\)$/u.exec(typeName);
  if (collection) {
    if (!Array.isArray(value)) return report("type", where, `expected an array (${typeName}), got ${typeof value}`);
    value.forEach((item, index) => validateValue(model, collection[1], item, `${where}[${index}]`, report, false));
    return;
  }
  if (STRING_TYPES.has(typeName)) {
    if (typeof value !== "string") report("type", where, `expected a string (${typeName}), got ${typeof value}`);
    return;
  }
  if (typeName === "Edm.Boolean") {
    if (typeof value !== "boolean") report("type", where, `expected a boolean, got ${typeof value}`);
    return;
  }
  if (NUMBER_TYPES.has(typeName)) {
    if (typeof value !== "number" && !(typeName === "Edm.Int64" && typeof value === "string")) report("type", where, `expected a number (${typeName}), got ${typeof value}`);
    return;
  }
  if (model.enums.has(typeName)) {
    const enumType = model.enums.get(typeName);
    if (typeof value !== "string") return report("type", where, `expected an enum string (${typeName})`);
    for (const member of enumType.flags ? value.split(",").map(part => part.trim()) : [value]) {
      if (!enumType.members.has(member)) report("type", where, `'${member}' is not a member of ${typeName}`);
    }
    return;
  }
  if (model.types.has(typeName)) validateObject(model, typeName, value, where, report);
}

function validateObject(model, typeName, value, where, report) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return report("type", where, `expected an object (${typeName}), got ${Array.isArray(value) ? "an array" : typeof value}`);
  }
  let effective = typeName;
  const declared = value["@odata.type"];
  if (typeof declared === "string") {
    const full = declared.replace(/^#/u, "");
    if (!model.types.has(full)) report("type", `${where}/@odata.type`, `${declared} is not a type in the metadata`);
    else if (!derivesFrom(model, full, typeName)) report("type", `${where}/@odata.type`, `${declared} does not derive from ${typeName}`);
    else effective = full;
  }
  for (const [key, child] of Object.entries(value)) {
    if (key.startsWith("@") || key.includes("@odata.") || key.startsWith("_")) continue;
    const property = findProperty(model, effective, key);
    if (property) {
      validateValue(model, property.type, child, `${where}/${key}`, report, property.nullable);
      continue;
    }
    const navigation = findNavigation(model, effective, key);
    if (navigation) {
      validateValue(model, navigation.type, child, `${where}/${key}`, report, true);
      continue;
    }
    if (!isOpen(model, effective)) report("undeclared", `${where}/${key}`, `${effective} declares no property '${key}'`);
  }
}

// -------------------------------------------------------- workbench contract
/**
 * What the workbench reads per collection, and every other documented property
 * with the reason it is ignored. A documented property in neither list is
 * reported for review, which is how new Microsoft properties surface.
 */
export const GRAPH_COLLECTION_CONTRACT = Object.freeze({
  defenderRoleDefinitions: {
    version: "beta",
    type: "microsoft.graph.unifiedRoleDefinition",
    read: ["id", "displayName", "description", "isBuiltIn", "rolePermissions", "rolePermissions/allowedResourceActions", "rolePermissions/excludedResourceActions"],
    ignored: {
      allowedPrincipalTypes: "restricts who may be assigned; grants no access",
      deletedDateTime: "deleted role definitions are not returned by the list",
      isEnabled: "Defender Unified RBAC roles cannot be disabled",
      isPrivileged: "Microsoft's classification; the workbench rates risk with its own model",
      resourceScopes: "deprecated by Microsoft in favour of assignment scopes",
      templateId: "custom Defender roles have no template",
      version: "not used for access evaluation"
    },
    nested: { "rolePermissions/condition": "not evaluated; a conditional permission is shown as unconditional (README: known limits)" }
  },
  defenderRoleAssignments: {
    version: "beta",
    type: "microsoft.graph.unifiedRoleAssignmentMultiple",
    read: ["id", "displayName", "description", "roleDefinitionId", "principalIds", "appScopeIds", "directoryScopeIds"],
    ignored: { condition: "not evaluated; a conditional assignment is shown as unconditional (README: known limits)" }
  },
  defenderCustomAppScopes: {
    version: "beta",
    type: "microsoft.graph.customAppScope",
    read: ["id", "displayName", "type"],
    ignored: { customAttributes: "workload-specific open dictionary; kept as raw evidence only" }
  },
  entraRoleDefinitions: {
    version: "v1.0",
    type: "microsoft.graph.unifiedRoleDefinition",
    read: ["id", "displayName", "description", "templateId", "isBuiltIn", "isEnabled", "rolePermissions", "rolePermissions/allowedResourceActions"],
    ignored: {
      deletedDateTime: "deleted role definitions are not returned by the list",
      isPrivileged: "Microsoft's classification; the workbench rates risk with its own model",
      resourceScopes: "deprecated by Microsoft in favour of assignment scopes",
      version: "not used for access evaluation"
    },
    nested: {
      "rolePermissions/condition": "not evaluated; a conditional permission is shown as unconditional (README: known limits)",
      "rolePermissions/excludedResourceActions": "built-in Entra roles reach Defender through Microsoft's documented role mapping, not through action evaluation"
    }
  },
  entraRoleAssignments: {
    version: "v1.0",
    type: "microsoft.graph.unifiedRoleAssignment",
    read: ["id", "roleDefinitionId", "principalId", "directoryScopeId", "appScopeId"],
    ignored: {
      condition: "not evaluated; a conditional assignment is shown as unconditional (README: known limits)",
      principalOrganizationId: "cross-tenant principals are not modelled"
    }
  },
  pimActiveInstances: {
    version: "v1.0",
    type: "microsoft.graph.unifiedRoleAssignmentScheduleInstance",
    read: ["id", "roleDefinitionId", "principalId", "directoryScopeId", "appScopeId", "startDateTime", "endDateTime", "assignmentType", "memberType", "roleAssignmentOriginId", "roleAssignmentScheduleId"],
    ignored: {}
  },
  pimEligibleInstances: {
    version: "v1.0",
    type: "microsoft.graph.unifiedRoleEligibilityScheduleInstance",
    read: ["id", "roleDefinitionId", "principalId", "directoryScopeId", "appScopeId", "startDateTime", "endDateTime", "memberType", "roleEligibilityScheduleId"],
    ignored: {}
  },
  principals: {
    version: "v1.0",
    type: "microsoft.graph.directoryObject",
    read: ["id", "user/displayName", "user/userPrincipalName", "user/mail", "group/displayName", "group/mail", "group/securityEnabled", "servicePrincipal/displayName", "servicePrincipal/appId", "servicePrincipal/servicePrincipalType", "directoryObjectPartnerReference/displayName", "directoryObjectPartnerReference/objectType"],
    coverage: false
  },
  organization: {
    version: "v1.0",
    type: "microsoft.graph.organization",
    read: ["id", "displayName", "verifiedDomains", "verifiedDomains/name"],
    coverage: false // read with $select, so other properties are never returned
  }
});

// Deliberate test markers for additive provider fields (forward compatibility).
const ADDITIVE_TEST_MARKER = /^(future[A-Z]|providerPreview)/u;
// Microsoft Learn example responses that contradict the CSDL. The workbench
// accepts both shapes (schemas/tenant-snapshot.schema.json).
export const KNOWN_DOCUMENTATION_CONFLICTS = Object.freeze({
  "defenderCustomAppScopes/description": "The Learn example 'List customAppScopes' (beta) shows description; the CSDL and the resource page do not declare it.",
  "defenderCustomAppScopes/customAttributes": "The Learn example shows customAttributes as []; the CSDL declares a non-nullable open dictionary object."
});
// Fixture folders whose files are deliberately broken.
const INTENTIONALLY_INVALID = /(^|\/)(invalid-[a-z-]+|contract-drift)\/|(^|\/)90-invalid-/u;

const GRAPH_FIXTURE_COLLECTIONS = Object.freeze({
  "defender-custom-app-scopes.json": "defenderCustomAppScopes",
  "defender-role-assignments.json": "defenderRoleAssignments",
  "defender-role-definitions-page-1.json": "defenderRoleDefinitions",
  "defender-role-definitions-page-2.json": "defenderRoleDefinitions",
  "directory-principals.json": "principals",
  "entra-role-assignments.json": "entraRoleAssignments",
  "entra-role-definitions.json": "entraRoleDefinitions",
  "group-transitive-members-page-1.json": "principals",
  "group-transitive-members-page-2.json": "principals",
  "pim-role-assignment-schedule-instances.json": "pimActiveInstances",
  "pim-role-eligibility-schedule-instances.json": "pimEligibleInstances"
});
const GRAPH_BUNDLE_COLLECTIONS = Object.freeze({
  "defender.roleDefinitions": "defenderRoleDefinitions",
  "defender.roleAssignments": "defenderRoleAssignments",
  "defender.customAppScopes": "defenderCustomAppScopes",
  "entra.roleDefinitions": "entraRoleDefinitions",
  "entra.roleAssignments": "entraRoleAssignments",
  "entra.roleAssignmentScheduleInstances": "pimActiveInstances",
  "entra.roleEligibilityScheduleInstances": "pimEligibleInstances",
  "entra.principals": "principals",
  "entra.directoryObjects": "principals"
});

function jsonFiles(directory) {
  const files = [];
  for (const name of readdirSync(directory).sort()) {
    const full = path.join(directory, name);
    if (statSync(full).isDirectory()) files.push(...jsonFiles(full));
    else if (name.endsWith(".json")) files.push(full);
  }
  return files;
}

/** Extracts the Graph routes from both collectors' allowlists. */
export function collectGraphRoutes(repoRoot) {
  const transport = readFileSync(path.join(repoRoot, "src/infrastructure/http/microsoft-get-transport.mjs"), "utf8");
  const powershell = readFileSync(path.join(repoRoot, "src/powershell/DefenderRbacSnapshot.psm1"), "utf8");
  const node = [...transport.matchAll(/origin: "https:\/\/graph\.microsoft\.com",\s*pathPrefix: "([^"]+)"/gu)]
    .map(match => (match[1] === "/v1.0/groups/" ? "/v1.0/groups/{id}/transitiveMembers" : match[1]));
  if (/url: "https:\/\/graph\.microsoft\.com\/v1\.0\/directoryObjects\/getByIds"/u.test(transport)) node.push("/v1.0/directoryObjects/getByIds");
  const ps = [];
  for (const match of powershell.matchAll(/\$path -cmatch '\^(\/(?:v1\\\.0|beta)\/[^']+?)\/\?\$'/gu)) {
    const route = match[1].replace(/\\\./gu, ".").replace(/\[0-9a-fA-F\]\{8\}-[^/]+?\{12\}/u, "{id}");
    const alternation = /\(([^)]+)\)/u.exec(route);
    if (alternation) for (const option of alternation[1].split("|")) ps.push(route.replace(alternation[0], option));
    else ps.push(route);
  }
  return { node: [...new Set(node)].sort(), powershell: [...new Set(ps)].sort() };
}

/**
 * Runs the full contract check. models: { "v1.0": parsed CSDL, beta: parsed CSDL }.
 * Returns passes, findings (severity error|warning|doc-conflict|review|info) and payload statistics.
 */
export function runGraphContractCheck({ models, repoRoot }) {
  const findings = [];
  const passes = [];
  const add = (severity, area, subject, message) => findings.push({ severity, area, subject, message });
  const pass = (area, subject, message) => passes.push({ area, subject, message });
  const read = file => readFileSync(path.join(repoRoot, file), "utf8");
  const collectorSource = read("src/infrastructure/collector/graph-tenant-snapshot-collector.mjs");

  // 1. Routes
  const routes = collectGraphRoutes(repoRoot);
  const onlyPs = routes.powershell.filter(route => !routes.node.includes(route));
  const onlyNode = routes.node.filter(route => !routes.powershell.includes(route));
  if (!routes.node.length || !routes.powershell.length) add("error", "routes", "allowlists", "no Graph routes found in the collector sources");
  else if (onlyPs.length || onlyNode.length) add("warning", "routes", "PowerShell vs. Node", `allowlists differ (PowerShell only: ${onlyPs.join(", ") || "-"}; Node only: ${onlyNode.join(", ") || "-"})`);
  else pass("routes", "PowerShell vs. Node", `both collectors allow the same ${routes.node.length} Graph routes`);
  const resolved = new Map();
  for (const route of [...new Set([...routes.node, ...routes.powershell])].sort()) {
    const result = resolveRoute(models, route);
    if (!result.ok) add("error", "routes", route, result.reason);
    else {
      resolved.set(route, result);
      pass("routes", route, result.trail.join(" -> "));
    }
  }
  const getByIds = resolved.get("/v1.0/directoryObjects/getByIds")?.operation;
  if (getByIds) {
    const names = getByIds.params.map(parameter => parameter.name);
    if (names.includes("ids") && names.includes("types")) pass("routes", "getByIds body", "parameters ids and types are declared");
    else add("error", "routes", "getByIds body", `declared parameters are ${names.join(", ")}`);
    const typeLists = [...collectorSource.matchAll(/types: \[((?:"[A-Za-z]+",?\s*)+)\]/gu)];
    for (const typeName of typeLists.flatMap(list => [...list[1].matchAll(/"([A-Za-z]+)"/gu)].map(match => match[1]))) {
      const full = `microsoft.graph.${typeName}`;
      if (models["v1.0"].types.has(full) && derivesFrom(models["v1.0"], full, "microsoft.graph.directoryObject")) pass("routes", `getByIds types=${typeName}`, "is a directoryObject type");
      else add("error", "routes", `getByIds types=${typeName}`, "is not a directoryObject type");
    }
  }

  // 2. Query options used by the Node collector (the PowerShell exporter uses the same, see its Pester suite).
  const queries = [];
  for (const match of collectorSource.matchAll(/\/v1\.0\/organization\?\$select=([A-Za-z,]+)/gu)) queries.push({ route: "/v1.0/organization", select: match[1].split(",") });
  if (/\?\$expand=roleDefinition/u.test(collectorSource)) {
    for (const route of ["/v1.0/roleManagement/directory/roleAssignments", "/v1.0/roleManagement/directory/roleAssignmentScheduleInstances", "/v1.0/roleManagement/directory/roleEligibilityScheduleInstances"]) {
      queries.push({ route, expand: ["roleDefinition"] });
    }
  }
  for (const query of queries) {
    const target = resolved.get(query.route);
    if (!target) continue;
    const model = models[query.route.split("/")[1]];
    for (const field of query.select ?? []) {
      if (field === "id" || findProperty(model, target.type, field)) pass("query", `${query.route} $select=${field}`, `declared on ${target.type}`);
      else add("error", "query", `${query.route} $select=${field}`, `${target.type} declares no property ${field}`);
    }
    for (const field of query.expand ?? []) {
      const navigation = findNavigation(model, target.type, field);
      if (navigation) pass("query", `${query.route} $expand=${field}`, `navigation property to ${navigation.type}`);
      else add("error", "query", `${query.route} $expand=${field}`, `${target.type} declares no navigation property ${field}`);
    }
  }

  // 3. Fields read and documented-property coverage
  const codeText = [
    collectorSource,
    read("src/powershell/DefenderRbacSnapshot.psm1"),
    ...readdirSync(path.join(repoRoot, "src/domain")).filter(name => name.endsWith(".mjs")).sort().map(name => read(`src/domain/${name}`)),
    ...readdirSync(path.join(repoRoot, "src/application")).filter(name => name.endsWith(".mjs")).sort().map(name => read(`src/application/${name}`)),
    read("src/presentation/index.template.html")
  ].join("\n");
  for (const [collection, contract] of Object.entries(GRAPH_COLLECTION_CONTRACT)) {
    const model = models[contract.version];
    if (!model.types.has(contract.type)) {
      add("error", "fields", collection, `${contract.type} does not exist in ${contract.version}`);
      continue;
    }
    for (const field of contract.read) {
      const leaf = field.split("/").pop();
      if (!new RegExp(`\\b${leaf}\\b`, "u").test(codeText)) add("warning", "fields", `${collection}.${field}`, "listed as read but not referenced in the code; update the contract");
      const result = resolveField(model, contract.type, field);
      if (result.ok) pass("fields", `${collection}.${field}`, `${contract.version} ${result.type}`);
      else add("error", "fields", `${collection}.${field}`, `${contract.version}: ${result.reason}`);
    }
    if (contract.coverage === false) continue;
    const topLevelRead = new Set(contract.read.map(field => field.split("/")[0]));
    const documented = declaredProperties(model, contract.type);
    for (const name of Object.keys(contract.ignored)) {
      if (!documented.has(name)) add("info", "coverage", `${collection}.${name}`, "listed as ignored but no longer documented; remove it from the contract");
    }
    const unreviewed = [...documented].filter(name => name !== "id" && !topLevelRead.has(name) && !Object.hasOwn(contract.ignored, name));
    if (unreviewed.length) add("review", "coverage", collection, `${contract.version} ${contract.type} documents properties the contract does not list yet: ${unreviewed.join(", ")}`);
    else pass("coverage", collection, `${documented.size} documented properties: ${topLevelRead.size} read, ${Object.keys(contract.ignored).length} ignored with a reason`);
    for (const [nested, reason] of Object.entries(contract.nested ?? {})) {
      const result = resolveField(model, contract.type, nested);
      if (result.ok) pass("coverage", `${collection}.${nested}`, `ignored: ${reason}`);
    }
    const permissionType = findProperty(model, contract.type, "rolePermissions");
    if (permissionType) {
      const nestedType = unwrap(permissionType.type);
      const known = new Set([...contract.read, ...Object.keys(contract.nested ?? {})].filter(field => field.startsWith("rolePermissions/")).map(field => field.split("/")[1]));
      const unknownNested = [...declaredProperties(model, nestedType)].filter(name => !known.has(name));
      if (unknownNested.length) add("review", "coverage", `${collection}.rolePermissions`, `${nestedType} documents properties the contract does not list yet: ${unknownNested.join(", ")}`);
    }
  }

  // 4. Payloads
  const payloadFiles = new Map();
  const undeclared = new Map();
  const relative = file => path.relative(repoRoot, file).split(path.sep).join("/");
  const checkItems = (file, collection, items) => {
    const contract = GRAPH_COLLECTION_CONTRACT[collection];
    const model = models[contract.version];
    const intentional = INTENTIONALLY_INVALID.test(file);
    const stats = payloadFiles.get(file) ?? { items: 0, problems: 0, intentional };
    payloadFiles.set(file, stats);
    items.forEach((item, index) => {
      stats.items += 1;
      validatePayload(model, contract.type, item, `${collection}[${index}]`, (kind, where, message) => {
        stats.problems += 1;
        if (kind === "undeclared") {
          const key = `${collection}${where.replace(/^[^/]*/u, "").replace(/\[\d+\]/gu, "[]")}`;
          if (!undeclared.has(key)) undeclared.set(key, { files: new Set(), message, version: contract.version });
          undeclared.get(key).files.add(file);
          return;
        }
        const conflictKey = `${collection}/${where.split("/").slice(1).join("/")}`;
        if (Object.hasOwn(KNOWN_DOCUMENTATION_CONFLICTS, conflictKey)) add("doc-conflict", "payloads", `${file} ${where}`, `${message}. ${KNOWN_DOCUMENTATION_CONFLICTS[conflictKey]}`);
        else add(intentional ? "info" : "error", "payloads", `${file} ${where}`, intentional ? `intentionally invalid fixture: ${message}` : message);
      });
    });
  };
  for (const [name, collection] of Object.entries(GRAPH_FIXTURE_COLLECTIONS)) {
    const document = JSON.parse(read(`fixtures/graph/${name}`));
    checkItems(`fixtures/graph/${name}`, collection, Array.isArray(document.value) ? document.value : []);
  }
  for (const directory of ["fixtures/tenant-snapshots", "fixtures/design-partner", "demo-data"]) {
    for (const full of jsonFiles(path.join(repoRoot, directory))) {
      let document;
      try {
        document = JSON.parse(readFileSync(full, "utf8"));
      } catch {
        continue;
      }
      const file = relative(full);
      const data = document?.data && typeof document.data === "object" && !Array.isArray(document.data) ? document.data : null;
      if (data) {
        for (const collection of Object.keys(GRAPH_COLLECTION_CONTRACT)) {
          if (!Array.isArray(data[collection])) continue;
          checkItems(file, collection, data[collection].map(entity => entity?.payload ?? entity).filter(payload => payload && typeof payload === "object"));
        }
      }
      for (const [key, collection] of Object.entries(GRAPH_BUNDLE_COLLECTIONS)) {
        const [group, name] = key.split(".");
        const node = document?.[group]?.[name];
        const items = Array.isArray(node?.value) ? node.value : Array.isArray(node) ? node : null;
        if (items) checkItems(file, collection, items);
      }
    }
  }
  for (const [key, { files, message, version }] of [...undeclared].sort(([left], [right]) => left.localeCompare(right, "en"))) {
    const list = [...files];
    const detail = `${message} (${version}); ${list.length} file(s): ${list.join(", ")}`;
    if (Object.hasOwn(KNOWN_DOCUMENTATION_CONFLICTS, key)) add("doc-conflict", "payloads", key, `${KNOWN_DOCUMENTATION_CONFLICTS[key]} ${detail}`);
    else if (list.every(file => payloadFiles.get(file)?.intentional) || ADDITIVE_TEST_MARKER.test(key.split("/").pop())) add("info", "payloads", key, `intentional test field: ${detail}`);
    else add("warning", "payloads", key, detail);
  }

  return {
    passes,
    findings,
    payloads: {
      files: payloadFiles.size,
      objects: [...payloadFiles.values()].reduce((sum, stats) => sum + stats.items, 0)
    },
    routes: resolved.size
  };
}

function resolveField(model, typeName, fieldPath) {
  let current = typeName;
  const parts = fieldPath.split("/");
  for (const [index, part] of parts.entries()) {
    const cast = `microsoft.graph.${part}`;
    if (index === 0 && parts.length > 1 && model.types.has(cast) && derivesFrom(model, cast, typeName)) {
      current = cast;
      continue;
    }
    if (part === "id" && index === parts.length - 1) return { ok: true, type: "Edm.String" };
    const property = findProperty(model, current, part);
    if (!property) return { ok: false, reason: `${current} declares no property ${part}` };
    if (index === parts.length - 1) return { ok: true, type: property.type };
    current = unwrap(property.type);
  }
  return { ok: true, type: current };
}

/** Plain-text report, grouped by severity. */
export function formatGraphContractReport(result, { verbose = false, metadataSource = "" } = {}) {
  const counts = Object.fromEntries(["error", "warning", "doc-conflict", "review", "info"].map(severity => [severity, result.findings.filter(finding => finding.severity === severity).length]));
  const lines = [
    `Microsoft Graph contract check${metadataSource ? ` against ${metadataSource}` : ""}`,
    `${result.routes} routes, ${result.payloads.objects} payload objects in ${result.payloads.files} files, ${result.passes.length} checks passed.`,
    `Errors ${counts.error}, warnings ${counts.warning}, documentation conflicts ${counts["doc-conflict"]}, to review ${counts.review}, notes ${counts.info}.`
  ];
  if (verbose) {
    lines.push("", "Passed:");
    for (const entry of result.passes) lines.push(`  ok  [${entry.area}] ${entry.subject} — ${entry.message}`);
  }
  const labels = { error: "Errors", warning: "Warnings", "doc-conflict": "Documentation conflicts (tolerated)", review: "To review", info: "Notes" };
  for (const severity of Object.keys(labels)) {
    const list = result.findings.filter(finding => finding.severity === severity);
    if (!list.length || (severity === "info" && !verbose)) continue;
    lines.push("", `${labels[severity]}:`);
    for (const finding of list) lines.push(`  [${finding.area}] ${finding.subject} — ${finding.message}`);
  }
  const failing = result.findings.filter(finding => FAILING_SEVERITIES.includes(finding.severity)).length;
  lines.push("", failing ? `Graph contract check failed with ${failing} finding(s).` : "Graph contract check ok.");
  return lines.join("\n");
}

export const PROJECT_SCENARIO_DIFF_API_VERSION = "1.0.0";

export const PROJECT_SCENARIO_RESOURCE_GROUPS = Object.freeze([
  "principals",
  "roles",
  "assignments",
  "scopes",
  "deviceGroups"
]);

const ROLE_COLLECTIONS = Object.freeze(["roles", "importedEntraRoles"]);
const RESOURCE_ORDER = new Map(PROJECT_SCENARIO_RESOURCE_GROUPS.map((resource, index) => [resource, index]));
const ACTION_ORDER = Object.freeze({ remove: 0, change: 1, add: 2 });
const SEVERITY_ORDER = Object.freeze({ error: 0, warning: 1, info: 2 });
const RISK_ORDER = Object.freeze({ none: 0, low: 1, medium: 2, high: 3, critical: 4 });
const RISK_SCORE = Object.freeze({ none: 0, low: 20, medium: 50, high: 75, critical: 95 });

const SET_ARRAY_PATHS = new Set([
  "/accessGroupIds",
  "/appScopeIds",
  "/cloudScopes",
  "/dataCollections",
  "/dataSources",
  "/deviceScopeRefs",
  "/deviceScopes",
  "/directoryScopeIds",
  "/identityScopes",
  "/principalIds",
  "/rawAppScopeIds",
  "/rules",
  "/rules/*/values",
  "/scopeNotes",
  "/scopeRefs",
  "/unknownResourceActions"
]);

const SCOPE_FIELDS = Object.freeze([
  { field: "dataSources", scopeType: "data-source", many: true },
  { field: "dataCollections", scopeType: "data-collection", many: true },
  { field: "deviceScopes", scopeType: "device", many: true },
  { field: "deviceScopeRefs", scopeType: "device", many: true, dynamic: true },
  { field: "identityScopes", scopeType: "identity", many: true },
  { field: "cloudScopes", scopeType: "cloud", many: true },
  { field: "appScopeIds", scopeType: "app", many: true },
  { field: "rawAppScopeIds", scopeType: "app", many: true },
  { field: "directoryScopeIds", scopeType: "directory", many: true },
  { field: "scopeRefs", scopeType: "scope", many: true, dynamic: true },
  { field: "appScopeId", scopeType: "app", many: false },
  { field: "directoryScopeId", scopeType: "directory", many: false }
]);

const ASSIGNMENT_SCOPE_FIELDS = new Set(SCOPE_FIELDS.map(descriptor => descriptor.field));
const ASSIGNMENT_ACCESS_FIELDS = new Set([
  "externalId",
  "kind",
  "principalIds",
  "dataSources",
  "includeFutureSources",
  "assignmentType",
  "validFrom",
  "validTo",
  "startDateTime",
  "endDateTime",
  ...ASSIGNMENT_SCOPE_FIELDS
]);

const KNOWN_FIELDS = Object.freeze({
  principals: new Set(["id", "externalId", "type", "displayName", "members", "upn", "userPrincipalName", "unresolved", "raw"]),
  roles: new Set(["id", "externalId", "source", "kind", "name", "displayName", "description", "effect", "permissions", "unknownResourceActions", "createdAt", "updatedAt", "copiedFrom", "templateId", "category", "imported", "raw"]),
  assignments: new Set(["id", "externalId", "kind", "name", "principalIds", "dataSources", "includeFutureSources", "dataCollections", "deviceScopes", "deviceScopeRefs", "identityScopes", "cloudScopes", "appScopeIds", "rawAppScopeIds", "directoryScopeIds", "scopeRefs", "appScopeId", "directoryScopeId", "scopeNotes", "assignmentType", "validFrom", "validTo", "startDateTime", "endDateTime", "reviewRequired", "raw"]),
  scopes: new Set(["field", "scopeType", "scopeId", "value", "roleId", "roleCollection", "assignmentId"]),
  deviceGroups: new Set(["id", "externalId", "name", "description", "rank", "remediation", "rules", "accessGroupIds", "deviceCount", "locked", "isDefault", "raw"])
});

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const pointerToken = value => String(value).replaceAll("~", "~0").replaceAll("/", "~1");
const identifier = value => ["string", "number"].includes(typeof value) ? String(value).trim() : "";

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0;
}

function appendPointer(path, token) {
  return `${path}/${pointerToken(token)}`;
}

function lastPathToken(path) {
  const token = path.slice(path.lastIndexOf("/") + 1);
  return token.replaceAll("~1", "/").replaceAll("~0", "~");
}

function normalizedCollectionPath(path) {
  return path.replace(/\/[0-9]+(?=\/|$)/g, "/*");
}

function isKnownSetArray(path) {
  return SET_ARRAY_PATHS.has(normalizedCollectionPath(path));
}

function canonicalValue(value, path = "") {
  if (Array.isArray(value)) {
    const items = value.map(item => canonicalValue(item, appendPointer(path, "*")));
    return isKnownSetArray(path)
      ? items.sort((left, right) => compareText(stableString(left), stableString(right)))
      : items;
  }
  if (asRecord(value)) {
    return Object.fromEntries(Object.keys(value).sort().map(key => [
      key,
      canonicalValue(value[key], appendPointer(path, key))
    ]));
  }
  return value;
}

function stableString(value, path = "") {
  if (value === undefined) return "undefined";
  return JSON.stringify(canonicalValue(value, path));
}

function changedPaths(before, after, path = "") {
  if (stableString(before, path) === stableString(after, path)) return [];
  if (Array.isArray(before) || Array.isArray(after) || !asRecord(before) || !asRecord(after)) {
    return [path || "/"];
  }
  const paths = [];
  const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort(compareText);
  for (const key of keys) {
    paths.push(...changedPaths(before[key], after[key], appendPointer(path, key)));
  }
  return paths;
}

function compareFindings(left, right) {
  return (SEVERITY_ORDER[left.severity] ?? 9) - (SEVERITY_ORDER[right.severity] ?? 9)
    || compareText(left.code, right.code)
    || compareText(left.path, right.path)
    || compareText(left.message, right.message)
    || compareText(stableString(left), stableString(right));
}

function finding(severity, code, path, message, details = undefined) {
  return {
    severity,
    code,
    path,
    message,
    ...(details === undefined ? {} : { details: canonicalValue(details) })
  };
}

function stableEntityId(entity) {
  for (const field of ["id", "externalId", "templateId"]) {
    const value = identifier(entity?.[field]);
    if (value) return { id: value, field };
  }
  return null;
}

function qualifiedCollectionId(collection, id) {
  return `${collection}/${pointerToken(id)}`;
}

function indexTopLevelCollection(project, collection, side, findings) {
  const values = project?.[collection];
  if (values !== undefined && !Array.isArray(values)) {
    findings.push(finding(
      "error",
      "collection-not-array",
      `/${collection}`,
      `${side}.${collection} must be an array.`
    ));
  }

  const list = [];
  const identities = new Map();
  (Array.isArray(values) ? values : []).forEach((value, index) => {
    const sourcePath = `/${collection}/${index}`;
    const entity = asRecord(value);
    if (!entity) {
      const id = `@invalid:${index}`;
      findings.push(finding(
        "error",
        "entity-not-object",
        sourcePath,
        `${side}.${collection}[${index}] is not an object.`,
        { value }
      ));
      list.push({
        group: collection === "deviceGroups" ? "deviceGroups" : collection === "principals" ? "principals" : "roles",
        collection,
        id,
        qualifiedId: qualifiedCollectionId(collection, id),
        path: sourcePath,
        entity: value,
        identityStable: false
      });
      return;
    }

    const identity = stableEntityId(entity);
    const id = identity?.id || `@index:${index}`;
    const baseQualifiedId = qualifiedCollectionId(collection, id);
    const occurrence = identities.get(baseQualifiedId) || 0;
    identities.set(baseQualifiedId, occurrence + 1);
    const qualifiedId = occurrence ? `${baseQualifiedId}#duplicate:${occurrence + 1}` : baseQualifiedId;
    const path = `/${collection}/${pointerToken(id)}`;

    if (!identity) {
      findings.push(finding(
        "error",
        "stable-identity-missing",
        sourcePath,
        `${side}.${collection}[${index}] has no stable ID.`,
        { entity }
      ));
    } else if (occurrence) {
      findings.push(finding(
        "error",
        "duplicate-identity",
        sourcePath,
        `${side}.${collection} contains the ID ${JSON.stringify(id)} more than once.`,
        { id, occurrence: occurrence + 1 }
      ));
    }

    list.push({
      group: collection === "deviceGroups" ? "deviceGroups" : collection === "principals" ? "principals" : "roles",
      collection,
      id,
      qualifiedId,
      path,
      sourcePath,
      entity,
      identityStable: Boolean(identity) && !occurrence
    });
  });

  list.sort((left, right) => compareText(left.qualifiedId, right.qualifiedId));
  return list;
}

function indexAssignments(roles, side, findings) {
  const list = [];
  for (const role of roles) {
    const assignments = role.entity?.assignments;
    if (assignments !== undefined && !Array.isArray(assignments)) {
      findings.push(finding(
        "error",
        "assignments-not-array",
        `${role.sourcePath || role.path}/assignments`,
        `${side}.${role.collection} ${JSON.stringify(role.id)} has no assignment list.`
      ));
      continue;
    }

    const identities = new Map();
    (Array.isArray(assignments) ? assignments : []).forEach((value, index) => {
      const sourcePath = `${role.sourcePath || role.path}/assignments/${index}`;
      const assignment = asRecord(value);
      const identity = assignment ? stableEntityId(assignment) : null;
      const id = identity?.id || (assignment ? `@index:${index}` : `@invalid:${index}`);
      const baseQualifiedId = `${role.qualifiedId}/assignments/${pointerToken(id)}`;
      const occurrence = identities.get(baseQualifiedId) || 0;
      identities.set(baseQualifiedId, occurrence + 1);
      const qualifiedId = occurrence ? `${baseQualifiedId}#duplicate:${occurrence + 1}` : baseQualifiedId;
      const path = `${role.path}/assignments/${pointerToken(id)}`;

      if (!assignment) {
        findings.push(finding(
          "error",
          "assignment-not-object",
          sourcePath,
          `${side}.${role.collection} ${JSON.stringify(role.id)} contains an invalid assignment.`,
          { value }
        ));
      } else if (!identity) {
        findings.push(finding(
          "error",
          "stable-assignment-identity-missing",
          sourcePath,
          `An assignment in ${side}.${role.collection} ${JSON.stringify(role.id)} has no stable ID.`,
          { assignment }
        ));
      } else if (occurrence) {
        findings.push(finding(
          "error",
          "duplicate-assignment-identity",
          sourcePath,
          `${side}.${role.collection} ${JSON.stringify(role.id)} contains the assignment ID ${JSON.stringify(id)} more than once.`,
          { id, occurrence: occurrence + 1 }
        ));
      }

      list.push({
        group: "assignments",
        collection: "assignments",
        id,
        qualifiedId,
        path,
        sourcePath,
        entity: assignment || value,
        roleId: role.id,
        roleCollection: role.collection,
        roleQualifiedId: role.qualifiedId,
        identityStable: Boolean(identity) && !occurrence
      });
    });
  }
  return list.sort((left, right) => compareText(left.qualifiedId, right.qualifiedId));
}

function scopeIdentity(value) {
  if (asRecord(value)) {
    for (const field of ["id", "scopeId", "appScopeId", "directoryScopeId", "refId", "label", "name"]) {
      const id = identifier(value[field]);
      if (id) return id;
    }
    return `content:${stableString(value)}`;
  }
  return identifier(value);
}

function scopeType(descriptor, value) {
  if (!descriptor.dynamic || !asRecord(value)) return descriptor.scopeType;
  return identifier(value.kind ?? value.scopeType ?? value.type) || descriptor.scopeType;
}

function indexScopes(assignments) {
  const list = [];
  for (const assignment of assignments) {
    const entity = asRecord(assignment.entity);
    if (!entity) continue;
    for (const descriptor of SCOPE_FIELDS) {
      const raw = entity[descriptor.field];
      const values = descriptor.many ? (Array.isArray(raw) ? raw : []) : [raw];
      const candidates = values
        .map(value => ({ value, id: scopeIdentity(value) }))
        .filter(candidate => candidate.id)
        .sort((left, right) => compareText(left.id, right.id) || compareText(stableString(left.value), stableString(right.value)));
      const occurrences = new Map();
      for (const candidate of candidates) {
        const baseQualifiedId = `${assignment.qualifiedId}/scopes/${descriptor.field}/${pointerToken(candidate.id)}`;
        const occurrence = occurrences.get(baseQualifiedId) || 0;
        occurrences.set(baseQualifiedId, occurrence + 1);
        const qualifiedId = occurrence ? `${baseQualifiedId}#duplicate:${occurrence + 1}` : baseQualifiedId;
        const type = scopeType(descriptor, candidate.value);
        list.push({
          group: "scopes",
          collection: "scopes",
          id: candidate.id,
          qualifiedId,
          path: `${assignment.path}/${descriptor.field}/${pointerToken(candidate.id)}`,
          entity: {
            field: descriptor.field,
            scopeType: type,
            scopeId: candidate.id,
            value: candidate.value,
            roleId: assignment.roleId,
            roleCollection: assignment.roleCollection,
            assignmentId: assignment.id
          },
          scopeId: candidate.id,
          scopeType: type,
          field: descriptor.field,
          assignmentId: assignment.id,
          assignmentQualifiedId: assignment.qualifiedId,
          roleId: assignment.roleId,
          roleCollection: assignment.roleCollection,
          roleQualifiedId: assignment.roleQualifiedId,
          identityStable: !candidate.id.startsWith("content:")
        });
      }
    }
  }
  return list.sort((left, right) => compareText(left.qualifiedId, right.qualifiedId));
}

function rolePayload(entity) {
  if (!asRecord(entity)) return entity;
  const payload = { ...entity };
  delete payload.assignments;
  return payload;
}

function descriptorPayload(descriptor) {
  return descriptor.group === "roles" ? rolePayload(descriptor.entity) : descriptor.entity;
}

function buildModelIndex(project, side, findings) {
  const principals = indexTopLevelCollection(project, "principals", side, findings);
  const roles = ROLE_COLLECTIONS.flatMap(collection => indexTopLevelCollection(project, collection, side, findings))
    .sort((left, right) => compareText(left.qualifiedId, right.qualifiedId));
  const deviceGroups = indexTopLevelCollection(project, "deviceGroups", side, findings);
  const assignments = indexAssignments(roles, side, findings);
  const scopes = indexScopes(assignments);
  return { principals, roles, assignments, scopes, deviceGroups };
}

function descriptorMetadata(descriptor) {
  const common = { id: descriptor.id, qualifiedId: descriptor.qualifiedId };
  if (descriptor.group === "roles") return { ...common, collection: descriptor.collection };
  if (descriptor.group === "assignments") return {
    ...common,
    roleId: descriptor.roleId,
    roleCollection: descriptor.roleCollection,
    roleQualifiedId: descriptor.roleQualifiedId
  };
  if (descriptor.group === "scopes") return {
    ...common,
    scopeId: descriptor.scopeId,
    scopeType: descriptor.scopeType,
    field: descriptor.field,
    assignmentId: descriptor.assignmentId,
    assignmentQualifiedId: descriptor.assignmentQualifiedId,
    roleId: descriptor.roleId,
    roleCollection: descriptor.roleCollection,
    roleQualifiedId: descriptor.roleQualifiedId
  };
  return common;
}

function compareResourceGroup(group, baseline, scenario) {
  const before = new Map(baseline[group].map(descriptor => [descriptor.qualifiedId, descriptor]));
  const after = new Map(scenario[group].map(descriptor => [descriptor.qualifiedId, descriptor]));
  const ids = [...new Set([...before.keys(), ...after.keys()])].sort(compareText);
  const changes = [];
  for (const qualifiedId of ids) {
    const oldDescriptor = before.get(qualifiedId);
    const newDescriptor = after.get(qualifiedId);
    const oldPayload = oldDescriptor ? descriptorPayload(oldDescriptor) : undefined;
    const newPayload = newDescriptor ? descriptorPayload(newDescriptor) : undefined;
    if (oldDescriptor && newDescriptor && stableString(oldPayload) === stableString(newPayload)) continue;
    const descriptor = newDescriptor || oldDescriptor;
    const action = !oldDescriptor ? "add" : !newDescriptor ? "remove" : "change";
    changes.push({
      resourceGroup: group,
      resourceType: group === "deviceGroups" ? "device-group" : group.slice(0, -1),
      action,
      ...descriptorMetadata(descriptor),
      path: descriptor.path,
      changedPaths: action === "change" ? changedPaths(oldPayload, newPayload) : ["/"],
      before: oldDescriptor ? canonicalValue(oldPayload) : null,
      after: newDescriptor ? canonicalValue(newPayload) : null
    });
  }
  return changes;
}

function topChangedFields(change) {
  return new Set(change.changedPaths
    .filter(path => path && path !== "/")
    .map(path => lastPathToken(path.split("/").slice(0, 2).join("/"))));
}

function stringSet(entity, field) {
  const values = entity?.[field];
  if (!Array.isArray(values)) return [];
  return [...new Set(values.map(value => identifier(value)).filter(Boolean))].sort(compareText);
}

function addedSetValues(before, after, field) {
  const oldValues = new Set(stringSet(before, field));
  return stringSet(after, field).filter(value => !oldValues.has(value));
}

function removedSetValues(before, after, field) {
  const newValues = new Set(stringSet(after, field));
  return stringSet(before, field).filter(value => !newValues.has(value));
}

function scopeFieldIdentities(entity, descriptor) {
  const value = entity?.[descriptor.field];
  const values = descriptor.many ? (Array.isArray(value) ? value : []) : [value];
  return [...new Set(values.map(scopeIdentity).filter(Boolean))].sort(compareText);
}

function hasRemovedScopeBinding(before, after) {
  return SCOPE_FIELDS.some(descriptor => {
    const next = new Set(scopeFieldIdentities(after, descriptor));
    return scopeFieldIdentities(before, descriptor).some(value => !next.has(value));
  });
}

function roleHasManage(role) {
  return Object.values(asRecord(role?.permissions) || {}).some(value => ["manage", "read-manage"].includes(value));
}

function rolePermissionExpansion(before, after) {
  const oldPermissions = asRecord(before?.permissions) || {};
  const newPermissions = asRecord(after?.permissions) || {};
  const weight = value => value === "read" ? 1 : ["manage", "read-manage"].includes(value) ? 2 : 0;
  if (Object.keys(newPermissions).some(key => weight(newPermissions[key]) > weight(oldPermissions[key]))) return true;
  return addedSetValues(before, after, "unknownResourceActions").length > 0;
}

function assignmentIsBroad(assignment) {
  if (!asRecord(assignment)) return false;
  if (assignment.includeFutureSources === true) return true;
  const constrained = [
    "dataCollections",
    "deviceScopes",
    "deviceScopeRefs",
    "identityScopes",
    "cloudScopes",
    "appScopeIds",
    "rawAppScopeIds",
    "directoryScopeIds",
    "scopeRefs"
  ].some(field => Array.isArray(assignment[field]) && assignment[field].length > 0)
    || [assignment.appScopeId, assignment.directoryScopeId].some(value => identifier(value) && identifier(value) !== "/");
  return !constrained;
}

function maxRisk(left, right) {
  return RISK_ORDER[right] > RISK_ORDER[left] ? right : left;
}

function addRiskFactor(factors, level, code, message) {
  factors.push({ level, code, message });
}

const ROLE_LOOKUP = Symbol("roleLookup");

function roleDescriptorFor(index, qualifiedId) {
  // Qualified IDs are unique per model index (duplicates carry a suffix), so a
  // first-wins map is equivalent to the former linear Array.find per change.
  let lookup = index[ROLE_LOOKUP];
  if (!lookup) {
    lookup = new Map();
    for (const role of index.roles) {
      if (!lookup.has(role.qualifiedId)) lookup.set(role.qualifiedId, role);
    }
    index[ROLE_LOOKUP] = lookup;
  }
  return lookup.get(qualifiedId)?.entity || null;
}

function riskForChange(change, baseline, scenario) {
  const factors = [];
  const before = asRecord(change.before);
  const after = asRecord(change.after);
  const fields = topChangedFields(change);

  if (change.resourceGroup === "principals") {
    if (change.action === "remove") {
      addRiskFactor(factors, "high", "principal-removed", "An assignment target is removed; referencing assignments may change their effect.");
    } else if (change.action === "add") {
      addRiskFactor(factors, "low", "principal-added", "An assignment target was initially added as an identity object.");
    } else if (["type", "externalId", "upn", "userPrincipalName", "unresolved"].some(field => fields.has(field))) {
      addRiskFactor(factors, "high", "principal-identity-changed", "The identity or resolution of an assignment target has changed.");
    } else {
      addRiskFactor(factors, "low", "principal-metadata-changed", "The metadata of an assignment target has changed.");
    }
  }

  if (change.resourceGroup === "roles") {
    const fullBefore = roleDescriptorFor(baseline, change.qualifiedId);
    const fullAfter = roleDescriptorFor(scenario, change.qualifiedId);
    const active = [fullBefore, fullAfter].some(role => Array.isArray(role?.assignments) && role.assignments.length > 0);
    if (change.action === "remove") {
      addRiskFactor(factors, "high", "role-removed", "A role is removed; this may revoke access or leave references orphaned.");
    } else if (change.action === "add") {
      addRiskFactor(factors, Object.keys(asRecord(after?.permissions) || {}).length ? "medium" : "low", "role-added", "A new role definition was added.");
    } else if (fields.has("permissions") || fields.has("unknownResourceActions")) {
      const expansion = rolePermissionExpansion(before, after);
      addRiskFactor(
        factors,
        expansion && active ? "critical" : "high",
        expansion ? "role-permissions-expanded" : "role-permissions-changed",
        expansion ? "Role permissions were expanded." : "Role permissions were changed or reduced."
      );
    } else if (["externalId", "templateId", "source", "kind"].some(field => fields.has(field))) {
      addRiskFactor(factors, "high", "role-identity-or-origin-changed", "The source identity or provenance classification of a role was changed.");
    } else {
      addRiskFactor(factors, "low", "role-metadata-changed", "The metadata of a role has changed.");
    }
  }

  if (change.resourceGroup === "assignments") {
    const effectiveRole = roleDescriptorFor(scenario, change.roleQualifiedId)
      || roleDescriptorFor(baseline, change.roleQualifiedId);
    const manages = roleHasManage(effectiveRole);
    const addedPrincipals = addedSetValues(before, after, "principalIds");
    const addedSources = addedSetValues(before, after, "dataSources");
    const removedScopes = hasRemovedScopeBinding(before, after);
    const expansion = addedPrincipals.length > 0
      || addedSources.length > 0
      || after?.includeFutureSources === true && before?.includeFutureSources !== true
      || removedScopes;

    if (change.action === "remove") {
      addRiskFactor(factors, "high", "assignment-removed", "An active or planned assignment is removed.");
    } else if (change.action === "add") {
      addRiskFactor(
        factors,
        manages && assignmentIsBroad(after) ? "critical" : "high",
        "assignment-added",
        "A new assignment of an assignment target to a role can create effective access."
      );
    } else if ([...fields].some(field => ASSIGNMENT_ACCESS_FIELDS.has(field))) {
      addRiskFactor(
        factors,
        expansion && manages ? "critical" : "high",
        expansion ? "assignment-access-expanded" : "assignment-access-changed",
        expansion ? "Bindings of assignment targets, sources, or scopes were potentially expanded." : "Access-relevant assignment fields were changed."
      );
    } else {
      addRiskFactor(factors, "medium", "assignment-metadata-changed", "The metadata of an assignment has changed.");
    }
  }

  if (change.resourceGroup === "scopes") {
    const effectiveRole = roleDescriptorFor(scenario, change.roleQualifiedId)
      || roleDescriptorFor(baseline, change.roleQualifiedId);
    addRiskFactor(
      factors,
      change.action === "remove" && roleHasManage(effectiveRole) ? "critical" : "high",
      `scope-${change.action === "change" ? "changed" : change.action === "add" ? "added" : "removed"}`,
      "A scope binding was changed. Without documented vendor semantics, this is conservatively treated as access-relevant."
    );
  }

  if (change.resourceGroup === "deviceGroups") {
    const addedAccessGroups = addedSetValues(before, after, "accessGroupIds");
    if (change.action === "remove") {
      addRiskFactor(factors, "high", "device-group-removed", "A device scope is removed and may change device assignment or the effect of its access list.");
    } else if (change.action === "add") {
      addRiskFactor(factors, (after?.accessGroupIds?.length || after?.rules?.length) ? "high" : "medium", "device-group-added", "A new device scope affects device assignment and portal access.");
    } else if (fields.has("accessGroupIds")) {
      addRiskFactor(
        factors,
        addedAccessGroups.length && after?.isDefault ? "critical" : "high",
        addedAccessGroups.length ? "device-group-acl-expanded" : "device-group-acl-changed",
        "The Entra access list of a device scope was changed."
      );
    } else if (["rules", "rank", "remediation", "isDefault", "locked"].some(field => fields.has(field))) {
      addRiskFactor(factors, "high", "device-group-boundary-changed", "Rules, rank, or enforcement behavior of a device scope were changed.");
    } else {
      addRiskFactor(factors, "medium", "device-group-metadata-changed", "The metadata of a device scope has changed.");
    }
  }

  if (change.action === "change" && fields.has("raw")) {
    addRiskFactor(
      factors,
      "high",
      "opaque-provider-evidence-changed",
      "A technical vendor record without a functional mapping was changed. Without additional functional classification, the risk must not be rated lower."
    );
  }

  if (change.action === "change") {
    const known = KNOWN_FIELDS[change.resourceGroup];
    const unknownFields = [...fields].filter(field => !known?.has(field)).sort(compareText);
    if (unknownFields.length) {
      addRiskFactor(
        factors,
        "high",
        "unclassified-field-change",
        `Unknown access-relevant fields were changed: ${unknownFields.join(", ")}.`
      );
    }
  }

  if (!factors.length) addRiskFactor(factors, "medium", "unclassified-change", "The change could not be classified more narrowly.");
  const unique = new Map();
  for (const factor of factors) {
    const current = unique.get(factor.code);
    if (!current || RISK_ORDER[factor.level] > RISK_ORDER[current.level]) unique.set(factor.code, factor);
  }
  const sorted = [...unique.values()].sort((left, right) => (
    RISK_ORDER[right.level] - RISK_ORDER[left.level] || compareText(left.code, right.code)
  ));
  const level = sorted.reduce((risk, factor) => maxRisk(risk, factor.level), "none");
  return { level, score: RISK_SCORE[level], factors: sorted };
}

function compareChanges(left, right) {
  return (RESOURCE_ORDER.get(left.resourceGroup) ?? 99) - (RESOURCE_ORDER.get(right.resourceGroup) ?? 99)
    || compareText(left.qualifiedId, right.qualifiedId)
    || (ACTION_ORDER[left.action] ?? 9) - (ACTION_ORDER[right.action] ?? 9);
}

function addGraphNode(graph, group, descriptor) {
  const key = `${group}:${descriptor.qualifiedId}`;
  if (!graph.nodes.has(key)) graph.nodes.set(key, { group, descriptor });
  if (!graph.edges.has(key)) graph.edges.set(key, new Set());
  return key;
}

function connectGraphNodes(graph, left, right) {
  if (!left || !right || left === right) return;
  graph.edges.get(left).add(right);
  graph.edges.get(right).add(left);
}

function resourceUnion(baseline, scenario, group) {
  const result = new Map();
  for (const descriptor of [...baseline[group], ...scenario[group]]) {
    result.set(descriptor.qualifiedId, descriptor);
  }
  return result;
}

function buildRelationshipGraph(baseline, scenario) {
  const graph = { nodes: new Map(), edges: new Map() };
  const unions = Object.fromEntries(PROJECT_SCENARIO_RESOURCE_GROUPS.map(group => [
    group,
    resourceUnion(baseline, scenario, group)
  ]));

  for (const group of PROJECT_SCENARIO_RESOURCE_GROUPS) {
    for (const descriptor of unions[group].values()) addGraphNode(graph, group, descriptor);
  }

  const principalById = new Map();
  for (const descriptor of unions.principals.values()) {
    if (!principalById.has(descriptor.id)) principalById.set(descriptor.id, descriptor);
  }

  const ensurePrincipal = principalId => {
    let descriptor = principalById.get(principalId);
    if (!descriptor) {
      descriptor = {
        id: principalId,
        qualifiedId: qualifiedCollectionId("principals", principalId),
        group: "principals",
        collection: "principals",
        path: `/principals/${pointerToken(principalId)}`,
        entity: null,
        identityStable: true,
        unresolvedReference: true
      };
      principalById.set(principalId, descriptor);
      addGraphNode(graph, "principals", descriptor);
    }
    return descriptor;
  };

  const scopeByAssignment = new Map();
  for (const scope of [...baseline.scopes, ...scenario.scopes]) {
    const entries = scopeByAssignment.get(scope.assignmentQualifiedId) || [];
    entries.push(scope);
    scopeByAssignment.set(scope.assignmentQualifiedId, entries);
  }

  for (const assignment of [...baseline.assignments, ...scenario.assignments]) {
    const assignmentKey = addGraphNode(graph, "assignments", assignment);
    const role = unions.roles.get(assignment.roleQualifiedId);
    if (role) connectGraphNodes(graph, assignmentKey, addGraphNode(graph, "roles", role));
    for (const principalId of stringSet(assignment.entity, "principalIds")) {
      connectGraphNodes(graph, assignmentKey, addGraphNode(graph, "principals", ensurePrincipal(principalId)));
    }
    for (const scope of scopeByAssignment.get(assignment.qualifiedId) || []) {
      connectGraphNodes(graph, assignmentKey, addGraphNode(graph, "scopes", scope));
    }
  }

  for (const deviceGroup of [...baseline.deviceGroups, ...scenario.deviceGroups]) {
    const deviceGroupKey = addGraphNode(graph, "deviceGroups", deviceGroup);
    for (const principalId of stringSet(deviceGroup.entity, "accessGroupIds")) {
      connectGraphNodes(graph, deviceGroupKey, addGraphNode(graph, "principals", ensurePrincipal(principalId)));
    }
  }

  return graph;
}

function affectedDescriptor(group, descriptor, direct) {
  const common = { id: descriptor.id, qualifiedId: descriptor.qualifiedId, direct };
  if (group === "roles") return { ...common, collection: descriptor.collection };
  if (group === "assignments") return {
    ...common,
    roleId: descriptor.roleId,
    roleCollection: descriptor.roleCollection
  };
  if (group === "scopes") return {
    ...common,
    scopeId: descriptor.scopeId,
    scopeType: descriptor.scopeType,
    field: descriptor.field,
    assignmentId: descriptor.assignmentId,
    roleId: descriptor.roleId,
    roleCollection: descriptor.roleCollection
  };
  return {
    ...common,
    ...(descriptor.unresolvedReference ? { unresolvedReference: true } : {})
  };
}

function calculateAffected(changes, baseline, scenario) {
  const graph = buildRelationshipGraph(baseline, scenario);
  const direct = new Set(changes.map(change => `${change.resourceGroup}:${change.qualifiedId}`));
  const visited = new Set();
  // The reachable set does not depend on visiting order and every group is
  // sorted by qualifiedId below, so an index-based queue keeps the traversal
  // linear without changing the result.
  const queue = [...direct];
  for (let head = 0; head < queue.length; head += 1) {
    const key = queue[head];
    if (visited.has(key) || !graph.nodes.has(key)) continue;
    visited.add(key);
    for (const neighbor of graph.edges.get(key) || []) {
      if (!visited.has(neighbor)) queue.push(neighbor);
    }
  }

  const affected = Object.fromEntries(PROJECT_SCENARIO_RESOURCE_GROUPS.map(group => [group, []]));
  for (const key of visited) {
    const node = graph.nodes.get(key);
    affected[node.group].push(affectedDescriptor(node.group, node.descriptor, direct.has(key)));
  }
  for (const group of PROJECT_SCENARIO_RESOURCE_GROUPS) {
    affected[group].sort((left, right) => compareText(left.qualifiedId, right.qualifiedId));
  }
  affected.counts = Object.fromEntries(PROJECT_SCENARIO_RESOURCE_GROUPS.map(group => [group, affected[group].length]));
  return affected;
}

function actionCounts(changes) {
  return changes.reduce((counts, change) => {
    counts[change.action] += 1;
    return counts;
  }, { add: 0, remove: 0, change: 0 });
}

function resourceSummaries(changes) {
  const grouped = new Map(PROJECT_SCENARIO_RESOURCE_GROUPS.map(group => [group, []]));
  for (const change of changes) grouped.get(change.resourceGroup)?.push(change);
  return Object.fromEntries(PROJECT_SCENARIO_RESOURCE_GROUPS.map(group => {
    const items = grouped.get(group);
    return [group, { total: items.length, ...actionCounts(items) }];
  }));
}

function overallRisk(changes) {
  const level = changes.reduce((risk, change) => maxRisk(risk, change.risk.level), "none");
  const factors = new Map();
  const resources = new Map();
  for (const change of changes) {
    for (const factor of change.risk.factors) {
      const existing = factors.get(factor.code);
      if (!existing) {
        factors.set(factor.code, { ...factor, resources: [] });
        resources.set(factor.code, new Set([change.qualifiedId]));
      } else {
        existing.level = maxRisk(existing.level, factor.level);
        resources.get(factor.code).add(change.qualifiedId);
      }
    }
  }
  // Sorting once per factor replaces the former rebuild-and-sort per change,
  // which was quadratic for large drafts (for example 20,000 new principals).
  for (const [code, factor] of factors) factor.resources = [...resources.get(code)].sort(compareText);
  return {
    level,
    score: RISK_SCORE[level],
    factors: [...factors.values()].sort((left, right) => (
      RISK_ORDER[right.level] - RISK_ORDER[left.level] || compareText(left.code, right.code)
    ))
  };
}

/**
 * Compares two canonical project models without mutating either input. Known
 * set-valued arrays are order-independent; unknown fields remain part of the
 * comparison and are copied into `before`/`after` values. Blast radius follows
 * role–assignment–principal–scope and Device-Group ACL relationships in both
 * models. Unknown access semantics are intentionally rated conservatively.
 */
export function compareProjectModels(baselineProject, scenarioProject) {
  const baselineDocument = asRecord(baselineProject);
  const scenarioDocument = asRecord(scenarioProject);
  if (!baselineDocument || !scenarioDocument) {
    throw new TypeError("The baseline and the scenario must be valid project objects.");
  }

  const findings = [];
  const baseline = buildModelIndex(baselineDocument, "baseline", findings);
  const scenario = buildModelIndex(scenarioDocument, "scenario", findings);
  const changes = PROJECT_SCENARIO_RESOURCE_GROUPS
    .flatMap(group => compareResourceGroup(group, baseline, scenario))
    .sort(compareChanges);

  for (const change of changes) change.risk = riskForChange(change, baseline, scenario);
  const affected = calculateAffected(changes, baseline, scenario);
  const sortedFindings = findings.sort(compareFindings);
  const actions = actionCounts(changes);

  return {
    apiVersion: PROJECT_SCENARIO_DIFF_API_VERSION,
    valid: !sortedFindings.some(item => item.severity === "error"),
    hasChanges: changes.length > 0,
    summary: {
      total: changes.length,
      actions,
      resources: resourceSummaries(changes),
      affected: affected.counts
    },
    risk: overallRisk(changes),
    affected,
    changes,
    findings: sortedFindings
  };
}

export function buildScenarioDiff({ baseline, scenario }) {
  return compareProjectModels(baseline, scenario);
}

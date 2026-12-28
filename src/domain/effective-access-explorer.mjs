import { APP_SCOPE_DATA_SOURCES, parseAppScope } from "./app-scope.mjs";
import { objectIdKey } from "./object-id.mjs";
import { entraRoleEffect, hasCloudAppsAccess, includedPermissions } from "./defender-access-rules.mjs";
import { unknownDeviceGroupFields } from "./tenant-snapshot-project-mapping.mjs";

export const EFFECTIVE_ACCESS_API_VERSION = "1.0.0";

export const EFFECTIVE_ACCESS_EFFECTS = Object.freeze([
  "confirmed",
  "modeled",
  "possible",
  "inactive",
  "indeterminate",
  "not-applicable"
]);

export const EFFECTIVE_ACCESS_RELATIONSHIPS = Object.freeze([
  "direct",
  "indirect"
]);

const ROLE_COLLECTIONS = Object.freeze(["roles", "importedEntraRoles"]);
const KNOWN_ACCESS_LEVELS = new Set(["read", "manage", "read-manage"]);
const OBSERVED_PROJECT_MODES = new Set(["actual", "snapshot-readonly", "live-readonly"]);
const DEVICE_DATA_SOURCES = new Set(["endpoint", "vulnerability"]);
const SEVERITY_ORDER = Object.freeze({ error: 0, warning: 1, info: 2 });
const EFFECT_ORDER = Object.freeze({ confirmed: 0, modeled: 1, possible: 2, inactive: 3, indeterminate: 4, "not-applicable": 5 });
const DEFAULT_MAX_MEMBERSHIP_DEPTH = 32;
const MAX_MEMBERSHIP_DEPTH = 100;

const SCOPE_FIELDS = Object.freeze([
  { field: "dataSources", kind: "data-source", many: true },
  { field: "dataCollections", kind: "data-collection", many: true },
  { field: "deviceScopes", kind: "device", many: true },
  { field: "deviceScopeRefs", kind: "device", many: true, dynamic: true },
  { field: "identityScopes", kind: "identity", many: true },
  { field: "cloudScopes", kind: "cloud", many: true },
  { field: "appScopeIds", kind: "app", many: true },
  { field: "rawAppScopeIds", kind: "app", many: true },
  { field: "directoryScopeIds", kind: "directory", many: true },
  { field: "scopeRefs", kind: "scope", many: true, dynamic: true },
  { field: "appScopeId", kind: "app", many: false },
  { field: "directoryScopeId", kind: "directory", many: false }
]);

const EXPLICIT_DEVICE_SCOPE_FIELDS = new Set(["deviceScopes", "deviceScopeRefs"]);

export { APP_SCOPE_DATA_SOURCES };

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const identifier = value => ["string", "number"].includes(typeof value) ? String(value).trim() : "";
const compareText = (left, right) => left < right ? -1 : left > right ? 1 : 0;
const pointerToken = value => String(value).replaceAll("~", "~0").replaceAll("/", "~1");

function cloneValue(value) {
  if (Array.isArray(value)) return value.map(cloneValue);
  if (asRecord(value)) {
    return Object.fromEntries(Object.keys(value).sort(compareText).map(key => [key, cloneValue(value[key])]));
  }
  return value;
}

function stableString(value) {
  if (value === undefined) return "undefined";
  return JSON.stringify(cloneValue(value));
}

function stableId(kind, ...parts) {
  return `effective-access:${kind}:${parts.map(part => encodeURIComponent(String(part))).join(":")}`;
}

function logicalPath(collection, entityId, ...fields) {
  return `/${[collection, entityId, ...fields].map(pointerToken).join("/")}`;
}

function normalizedName(value) {
  return typeof value === "string"
    ? value.normalize("NFKC").trim().replace(/\s+/gu, " ").toLowerCase()
    : "";
}

function uniqueSortedStrings(values) {
  return [...new Set(values.map(identifier).filter(Boolean))].sort(compareText);
}

function provenance(collection, entityId, field = null, source = null) {
  const fieldParts = Array.isArray(field) ? field : field ? [field] : [];
  const path = logicalPath(collection, entityId, ...fieldParts);
  return {
    kind: "project-model",
    collection,
    entityId,
    ...(fieldParts.length ? { field: fieldParts.join("/") } : {}),
    path,
    ...(source ? { source } : {})
  };
}

function compareDiagnostics(left, right) {
  return (SEVERITY_ORDER[left.severity] ?? 9) - (SEVERITY_ORDER[right.severity] ?? 9)
    || compareText(left.path, right.path)
    || compareText(left.code, right.code)
    || compareText(left.message, right.message)
    || compareText(stableString(left.details), stableString(right.details));
}

function finishDiagnostics(values) {
  const unique = new Map();
  for (const diagnostic of values) unique.set(stableString(diagnostic), diagnostic);
  const diagnostics = [...unique.values()].sort(compareDiagnostics);
  const counts = diagnostics.reduce((result, diagnostic) => {
    result[diagnostic.severity] += 1;
    return result;
  }, { error: 0, warning: 0, info: 0 });
  return { diagnostics, counts };
}

function diagnostic(severity, code, path, message, details = undefined) {
  return {
    severity,
    code,
    path,
    message,
    ...(details === undefined ? {} : { details: cloneValue(details) })
  };
}

function indexCollection(project, collection, add) {
  const values = project[collection];
  if (!Array.isArray(values)) {
    add(
      "error",
      "collection-not-array",
      `/${collection}`,
      `The technical source field “${collection}” must contain a list.`
    );
    return new Map();
  }

  const grouped = new Map();
  values.forEach(value => {
    const entity = asRecord(value);
    if (!entity) {
      add(
        "error",
        "entity-not-object",
        `/${collection}/@invalid/${encodeURIComponent(stableString(value))}`,
        `The technical source field “${collection}” contains an entry that is not an object.`
      );
      return;
    }
    const id = identifier(entity.id);
    if (!id) {
      add(
        "error",
        "stable-entity-id-missing",
        `/${collection}/@missing-id/${encodeURIComponent(stableString(entity))}`,
        `An entry in the technical source field “${collection}” has no stable ID.`
      );
      return;
    }
    const entries = grouped.get(id) || [];
    entries.push({ id, entity });
    grouped.set(id, entries);
  });

  const result = new Map();
  for (const id of [...grouped.keys()].sort(compareText)) {
    const entries = grouped.get(id);
    if (entries.length > 1) {
      add(
        "error",
        "duplicate-entity-id",
        logicalPath(collection, id),
        `The technical source field “${collection}” contains the ID ${JSON.stringify(id)} more than once; the derivation skips all ambiguous entries.`,
        { id, occurrences: entries.length }
      );
      continue;
    }
    result.set(id, { ...entries[0], collection, path: logicalPath(collection, id) });
  }
  return result;
}

function indexRoles(project, add) {
  const assignmentCandidates = [];

  for (const collection of ROLE_COLLECTIONS) {
    const roles = indexCollection(project, collection, add);
    for (const role of roles.values()) {
      const assignments = role.entity.assignments;
      if (assignments !== undefined && !Array.isArray(assignments)) {
        add(
          "error",
          "assignments-not-array",
          `${role.path}/assignments`,
          `The technical source field “assignments” of role ${JSON.stringify(role.id)} must contain a list of assignments.`
        );
        continue;
      }
      (Array.isArray(assignments) ? assignments : []).forEach(value => {
        const assignment = asRecord(value);
        if (!assignment) {
          add(
            "error",
            "assignment-not-object",
            `${role.path}/assignments/@invalid/${encodeURIComponent(stableString(value))}`,
            `The technical source field “assignments” of role ${JSON.stringify(role.id)} contains an invalid assignment.`
          );
          return;
        }
        const id = identifier(assignment.id);
        if (!id) {
          add(
            "error",
            "stable-assignment-id-missing",
            `${role.path}/assignments/@missing-id/${encodeURIComponent(stableString(assignment))}`,
            `An assignment in the technical source field “assignments” of role ${JSON.stringify(role.id)} has no stable ID.`
          );
          return;
        }
        assignmentCandidates.push({
          id,
          entity: assignment,
          path: `${role.path}/assignments/${pointerToken(id)}`,
          role
        });
      });
    }
  }

  const groupedAssignments = new Map();
  for (const assignment of assignmentCandidates) {
    const values = groupedAssignments.get(assignment.id) || [];
    values.push(assignment);
    groupedAssignments.set(assignment.id, values);
  }

  const assignments = [];
  for (const id of [...groupedAssignments.keys()].sort(compareText)) {
    const entries = groupedAssignments.get(id);
    if (entries.length > 1) {
      add(
        "error",
        "duplicate-assignment-id",
        `/assignments/${pointerToken(id)}`,
        `The assignment ID ${JSON.stringify(id)} is used more than once; ambiguous paths are not derived.`,
        {
          id,
          occurrences: entries.length,
          roles: entries.map(entry => `${entry.role.collection}/${entry.role.id}`).sort(compareText)
        }
      );
      continue;
    }
    assignments.push(entries[0]);
  }

  return {
    assignments: assignments.sort((left, right) => (
      compareText(left.role.collection, right.role.collection)
      || compareText(left.role.id, right.role.id)
      || compareText(left.id, right.id)
    ))
  };
}

// Directory objects that are neither a user nor a group. An assigned group can
// contain all of them, but the model cannot confirm access for any of them.
const OTHER_DIRECTORY_OBJECTS = Object.freeze([
  { pattern: /serviceprincipal/iu, type: "servicePrincipal", label: "Service identity" },
  { pattern: /directoryobjectpartnerreference/iu, type: "partnerReference", label: "Partner object" },
  { pattern: /orgcontact/iu, type: "orgContact", label: "Organizational contact" },
  { pattern: /graph\.device$/iu, type: "device", label: "Device" }
]);

/**
 * Legacy projects encode only user/group. Returns the provider's more specific
 * type and its label, or null for users, groups and unknown types.
 */
export function otherDirectoryObject(principal) {
  const objectType = String(principal?.objectType ?? principal?.raw?.["@odata.type"] ?? principal?.type);
  return OTHER_DIRECTORY_OBJECTS.find(item => item.pattern.test(objectType)) ?? null;
}

function principalDescriptor(entry) {
  const principal = entry.entity;
  const other = otherDirectoryObject(principal);
  return {
    id: entry.id,
    type: other?.type || identifier(principal.type) || "unknown",
    displayName: identifier(principal.displayName) || entry.id,
    ...(identifier(principal.externalId) ? { externalId: identifier(principal.externalId) } : {}),
    ...(identifier(principal.upn ?? principal.userPrincipalName)
      ? { userPrincipalName: identifier(principal.upn ?? principal.userPrincipalName) }
      : {}),
    unresolved: principal.unresolved === true || other !== null,
    provenance: provenance("principals", entry.id)
  };
}

function roleDescriptor(role) {
  const entity = role.entity;
  const source = identifier(entity.source)
    || (role.collection === "importedEntraRoles" ? "entra" : "project");
  return {
    id: role.id,
    qualifiedId: `${role.collection}/${role.id}`,
    collection: role.collection,
    name: identifier(entity.name ?? entity.displayName) || role.id,
    source,
    ...(identifier(entity.kind ?? entity.category) ? { kind: identifier(entity.kind ?? entity.category) } : {}),
    ...(identifier(entity.externalId ?? entity.templateId)
      ? { externalId: identifier(entity.externalId ?? entity.templateId) }
      : {}),
    provenance: provenance(role.collection, role.id, null, source)
  };
}

function assignmentDescriptor(assignment) {
  const entity = assignment.entity;
  return {
    id: assignment.id,
    name: identifier(entity.name ?? entity.displayName) || assignment.id,
    type: identifier(entity.assignmentType ?? entity.kind) || "unspecified",
    ...(identifier(entity.externalId) ? { externalId: identifier(entity.externalId) } : {}),
    reviewRequired: entity.reviewRequired === true,
    provenance: provenance(assignment.role.collection, assignment.role.id, ["assignments", assignment.id])
  };
}

function normalizeMembershipProvenance(edge) {
  if (typeof edge.provenance === "string" && edge.provenance.trim()) {
    return { source: edge.provenance.trim() };
  }
  if (asRecord(edge.provenance)) return cloneValue(edge.provenance);
  const source = identifier(edge.source ?? edge.sourceId);
  const evidenceId = identifier(edge.evidenceId ?? edge.id);
  if (!source && !evidenceId) return null;
  return {
    ...(source ? { source } : {}),
    ...(evidenceId ? { evidenceId } : {})
  };
}

function normalizeMembershipEdges(query, principals, add) {
  const input = query.membershipEdges ?? [];
  if (!Array.isArray(input)) {
    add(
      "error",
      "membership-edges-not-array",
      "/query/membershipEdges",
      "The technical source field “membershipEdges” must contain a list of memberships."
    );
    return [];
  }

  const grouped = new Map();
  input.forEach(value => {
    const edge = asRecord(value);
    if (!edge) {
      add(
        "error",
        "membership-edge-not-object",
        `/query/membershipEdges/@invalid/${encodeURIComponent(stableString(value))}`,
        "An entry in the membership list must be an object."
      );
      return;
    }
    const memberId = identifier(edge.memberId);
    const groupId = identifier(edge.groupId);
    const relationship = identifier(edge.relationship ?? edge.kind) || "direct";
    const path = `/query/membershipEdges/${pointerToken(memberId || "@missing-member")}/${pointerToken(groupId || "@missing-group")}`;
    if (!memberId || !groupId) {
      add(
        "error",
        "membership-edge-id-missing",
        path,
        "A membership requires values in the technical source fields “memberId” and “groupId”."
      );
      return;
    }
    if (!new Set(["direct", "transitive"]).has(relationship)) {
      add(
        "error",
        "membership-relationship-unsupported",
        path,
        `The value ${JSON.stringify(relationship)} in the technical source field “relationship” does not denote a supported membership type.`
      );
      return;
    }
    if (memberId === groupId) {
      add("error", "membership-self-cycle", path, "A group must not be a member of itself.");
      return;
    }
    const member = principals.get(memberId);
    const group = principals.get(groupId);
    if (!member) {
      add(
        "warning",
        "membership-member-unresolved",
        path,
        `The membership refers to the unknown assignment target ${JSON.stringify(memberId)}.`
      );
      return;
    }
    if (!group) {
      add(
        "warning",
        "membership-group-unresolved",
        path,
        `The membership refers to the unknown group ${JSON.stringify(groupId)}.`
      );
      return;
    }
    if (principalDescriptor(group).type !== "group") {
      add(
        "error",
        "membership-target-not-group",
        path,
        `The membership target ${JSON.stringify(groupId)} is not a group assignment target.`
      );
      return;
    }

    const id = stableId("membership", memberId, groupId, relationship);
    const normalized = grouped.get(id) || {
      id,
      memberId,
      groupId,
      relationship,
      provenance: []
    };
    const origin = normalizeMembershipProvenance(edge);
    if (origin) normalized.provenance.push(origin);
    grouped.set(id, normalized);
  });

  return [...grouped.values()].map(edge => ({
    ...edge,
    provenance: [...new Map(edge.provenance.map(item => [stableString(item), item])).values()]
      .sort((left, right) => compareText(stableString(left), stableString(right)))
  })).sort((left, right) => (
    compareText(left.memberId, right.memberId)
    || compareText(left.groupId, right.groupId)
    || compareText(left.relationship, right.relationship)
  ));
}

function membershipAdjacency(edges) {
  const adjacency = new Map();
  for (const edge of edges) {
    const values = adjacency.get(edge.memberId) || [];
    values.push(edge);
    adjacency.set(edge.memberId, values);
  }
  for (const values of adjacency.values()) {
    values.sort((left, right) => (
      compareText(left.groupId, right.groupId)
      || (left.relationship === "direct" ? 0 : 1) - (right.relationship === "direct" ? 0 : 1)
      || compareText(left.id, right.id)
    ));
  }
  return adjacency;
}

/**
 * Tells whether the data state states all members of a group. `capturedGroupIds`
 * lists the groups whose members were captured, even if there are none. It
 * decides for each group, whatever else is missing in the data state. Without
 * this list, `membershipComplete` answers for every group. A direct membership
 * of a nested group says nothing about the members of that nested group.
 */
function membershipKnowledge(query, principals, edges) {
  const captured = Array.isArray(query.capturedGroupIds) ? new Set(query.capturedGroupIds.map(identifier)) : null;
  if (!captured && query.membershipComplete !== true) return () => false;
  const nested = new Map();
  if (captured) {
    const isGroup = id => principals.get(id)?.entity.type === "group" && principalDescriptor(principals.get(id)).type === "group";
    for (const edge of edges) {
      if (edge.relationship === "direct" && isGroup(edge.memberId)) nested.set(edge.groupId, [...(nested.get(edge.groupId) || []), edge.memberId]);
    }
  }
  const known = (id, visited = new Set()) => {
    if (visited.has(id)) return true;
    visited.add(id);
    const entry = principals.get(id);
    return Boolean(entry) && entry.entity.unresolved !== true && (!captured || captured.has(id)) && (nested.get(id) || []).every(child => known(child, visited));
  };
  const answers = new Map();
  return id => {
    if (!answers.has(id)) answers.set(id, known(id));
    return answers.get(id);
  };
}

function resolveMemberships(selectedId, adjacency, maxDepth, add) {
  const reachable = new Map([[
    selectedId,
    { targetId: selectedId, depth: 0, transitive: false, chain: [], nodeIds: [selectedId], provenanceKnown: true }
  ]]);
  const queue = [selectedId];
  const limited = new Set();

  while (queue.length) {
    const memberId = queue.shift();
    const proof = reachable.get(memberId);
    for (const edge of adjacency.get(memberId) || []) {
      const edgePath = `/query/membershipEdges/${pointerToken(edge.memberId)}/${pointerToken(edge.groupId)}`;
      if (proof.nodeIds.includes(edge.groupId)) {
        add(
          "warning",
          "membership-cycle-detected",
          edgePath,
          `The membership ${JSON.stringify(edge.memberId)} → ${JSON.stringify(edge.groupId)} closes a cycle; the edge is ignored.`
        );
        continue;
      }
      if (proof.depth >= maxDepth) {
        if (!limited.has(edge.id)) {
          limited.add(edge.id);
          add(
            "warning",
            "membership-depth-limit",
            edgePath,
            `Group resolution exceeds the configured depth ${maxDepth}; deeper relationships remain undetermined.`,
            { maxDepth }
          );
        }
        continue;
      }
      const candidate = {
        targetId: edge.groupId,
        depth: proof.depth + 1,
        transitive: proof.transitive || edge.relationship === "transitive" || proof.depth > 0,
        chain: [...proof.chain, edge],
        nodeIds: [...proof.nodeIds, edge.groupId],
        provenanceKnown: proof.provenanceKnown && edge.provenance.length > 0
      };
      const current = reachable.get(edge.groupId);
      const candidateKey = candidate.chain.map(item => item.id).join("|");
      const currentKey = current?.chain.map(item => item.id).join("|") || "";
      if (!current || candidate.depth < current.depth || (candidate.depth === current.depth && candidateKey < currentKey)) {
        reachable.set(edge.groupId, candidate);
        queue.push(edge.groupId);
      }
    }
  }

  const usedEdges = new Map();
  for (const proof of reachable.values()) {
    for (const edge of proof.chain) usedEdges.set(edge.id, edge);
  }
  for (const edge of usedEdges.values()) {
    if (!edge.provenance.length) {
      add(
        "warning",
        "membership-provenance-missing",
        `/query/membershipEdges/${pointerToken(edge.memberId)}/${pointerToken(edge.groupId)}`,
        `The membership ${JSON.stringify(edge.memberId)} → ${JSON.stringify(edge.groupId)} has no provenance information.`
      );
    }
  }

  return reachable;
}

function membershipProof(selected, target, proof) {
  if (selected.id === target.id) {
    return {
      kind: "direct",
      targetPrincipal: target,
      membership: null,
      provenanceKnown: !selected.unresolved && !target.unresolved
    };
  }
  return {
    kind: "indirect",
    targetPrincipal: target,
    membership: {
      id: stableId("membership-proof", selected.id, target.id),
      depth: proof.depth,
      transitive: proof.transitive,
      chain: proof.chain.map(edge => ({
        id: edge.id,
        memberId: edge.memberId,
        groupId: edge.groupId,
        relationship: edge.relationship,
        provenance: edge.provenance.map(cloneValue)
      }))
    },
    provenanceKnown: proof.provenanceKnown && !selected.unresolved && !target.unresolved
  };
}

function normalizeAsOf(query, add) {
  if (query.asOf === undefined || query.asOf === null) return { value: null, timestamp: null };
  if (typeof query.asOf !== "string" || !query.asOf.trim() || Number.isNaN(Date.parse(query.asOf))) {
    add(
      "error",
      "as-of-invalid",
      "/query/asOf",
      "The technical source field “asOf” must contain a valid ISO timestamp."
    );
    return { value: null, timestamp: null };
  }
  const timestamp = Date.parse(query.asOf);
  return { value: new Date(timestamp).toISOString(), timestamp };
}

function temporalValue(assignment, primary, fallback) {
  if (Object.hasOwn(assignment, primary)) return assignment[primary];
  return assignment[fallback];
}

function assignmentActivity(assignment, asOf, path, add) {
  const value = assignment.entity;
  const startValue = temporalValue(value, "validFrom", "startDateTime");
  const endValue = temporalValue(value, "validTo", "endDateTime");
  const parseBound = (field, raw) => {
    if (raw === undefined || raw === null) return null;
    if (typeof raw !== "string" || !raw.trim() || Number.isNaN(Date.parse(raw))) {
      add(
        "error",
        "assignment-time-invalid",
        `${path}/${field}`,
        `The technical source field “${field}” of the assignment must contain a valid timestamp or the value null.`
      );
      return Number.NaN;
    }
    return Date.parse(raw);
  };
  const start = parseBound(Object.hasOwn(value, "validFrom") ? "validFrom" : "startDateTime", startValue);
  const end = parseBound(Object.hasOwn(value, "validTo") ? "validTo" : "endDateTime", endValue);
  if (Number.isNaN(start) || Number.isNaN(end)) {
    return { status: "unknown", reason: "invalid-time-evidence", asOf: asOf.value, validFrom: startValue ?? null, validTo: endValue ?? null };
  }
  if (start !== null && end !== null && start > end) {
    add(
      "error",
      "assignment-time-range-invalid",
      `${path}/validTo`,
      "The time in the technical source field “validFrom” must not be later than the time in the source field “validTo”."
    );
    return { status: "unknown", reason: "invalid-time-range", asOf: asOf.value, validFrom: new Date(start).toISOString(), validTo: new Date(end).toISOString() };
  }

  const assignmentType = String(value.assignmentType ?? value.kind ?? "").trim().toLowerCase();
  if (assignmentType.includes("eligible")) {
    return { status: "inactive", reason: "eligible-not-active", asOf: asOf.value, validFrom: start === null ? null : new Date(start).toISOString(), validTo: end === null ? null : new Date(end).toISOString() };
  }
  if (value.reviewRequired === true) {
    add("warning", "assignment-review-required", path, "The assignment is marked as requiring review; its effectiveness remains undetermined.");
    return { status: "unknown", reason: "review-required", asOf: asOf.value, validFrom: start === null ? null : new Date(start).toISOString(), validTo: end === null ? null : new Date(end).toISOString() };
  }
  if ((start !== null || end !== null) && asOf.timestamp === null) {
    add(
      "warning",
      "assignment-as-of-required",
      path,
      "The assignment has a time limit; without an evaluation time in the technical source field “asOf”, no current effectiveness is asserted."
    );
    return { status: "unknown", reason: "as-of-missing", asOf: null, validFrom: start === null ? null : new Date(start).toISOString(), validTo: end === null ? null : new Date(end).toISOString() };
  }
  if (start !== null && asOf.timestamp < start) {
    return { status: "inactive", reason: "not-yet-valid", asOf: asOf.value, validFrom: new Date(start).toISOString(), validTo: end === null ? null : new Date(end).toISOString() };
  }
  if (end !== null && asOf.timestamp >= end) {
    return { status: "inactive", reason: "expired", asOf: asOf.value, validFrom: start === null ? null : new Date(start).toISOString(), validTo: new Date(end).toISOString() };
  }
  return { status: "active", reason: "within-validity", asOf: asOf.value, validFrom: start === null ? null : new Date(start).toISOString(), validTo: end === null ? null : new Date(end).toISOString() };
}

// Graph and identity views share temporal semantics. This result describes
// assignment validity only, never source completeness or effective access.
export function assessAssignmentActivity(assignment, asOf) {
  const diagnostics = [];
  const add = (severity, code, path, message, details) => diagnostics.push(diagnostic(severity, code, path, message, details));
  const clock = normalizeAsOf({ asOf }, add);
  const activity = assignmentActivity({ entity: asRecord(assignment) || {} }, clock, "/assignment", add);
  return { activity, ...finishDiagnostics(diagnostics) };
}

function assessProjectEvidence(project, asOf, add) {
  const mode = identifier(project.meta?.mode) || "unspecified";
  const syncStatus = identifier(project.sync?.status) || "unspecified";
  const observedMode = OBSERVED_PROJECT_MODES.has(mode);
  let level = "modeled";
  if (observedMode && syncStatus === "complete") level = "observed-complete";
  else if (["partial", "stale", "failed"].includes(syncStatus)) level = "partial";

  if (level === "observed-complete") {
    if (!["schema", "semantics", "completeness"].every(dimension => project.sync?.trust?.[dimension]?.status === "pass")) {
      level = "partial";
      add("warning", "project-validation-unproven", "/sync/trust",
        "The complete status alone does not prove reviewed sources. Schema, semantics, and completeness must be confirmed independently; a signature does not replace these checks.");
    }
    const capturedAt = project.sync?.lastUpdatedAt ?? project.sync?.trust?.freshness?.timestamp;
    const capturedMs = typeof capturedAt === "string" ? Date.parse(capturedAt) : Number.NaN;
    const configuredMaxAge = project.sync?.trust?.freshness?.maxAgeMs;
    const maxAgeMs = configuredMaxAge === undefined ? 24 * 60 * 60 * 1000 : configuredMaxAge;
    const currentEvidence = asOf.timestamp !== null && Number.isFinite(capturedMs)
      && Number.isSafeInteger(maxAgeMs) && maxAgeMs >= 0
      && capturedMs <= asOf.timestamp + 5 * 60 * 1000
      && asOf.timestamp - capturedMs <= maxAgeMs
      && project.sync?.trust?.freshness?.status !== "fail";
    if (!currentEvidence) {
      level = "partial";
      add("warning", "project-freshness-unproven", "/sync/lastUpdatedAt",
        "The capture time is stale, in the future, or insufficiently documented at the evaluation time. Currently confirmed access and the absence of access are not asserted.");
    }
    for (const collection of ["principals", ...ROLE_COLLECTIONS, "deviceGroups"]) {
      for (const entity of Array.isArray(project[collection]) ? project[collection] : []) {
        if (entity?.sourcePresence?.status !== "absent-non-authoritative") continue;
        level = "partial";
        add("warning", "entity-not-observed", logicalPath(collection, entity.id),
          "The retained object was not observed in the latest data state. Its relationships are preserved but not currently confirmed.");
      }
    }
  }

  if (["partial", "stale", "failed"].includes(syncStatus)) {
    add(
      "warning",
      "project-evidence-incomplete",
      "/sync/status",
      `The project data state carries the value ${JSON.stringify(syncStatus)} in the technical source field “sync.status”; missing access paths must not be interpreted as proof of missing access.`
    );
  } else if (level === "modeled") {
    add(
      "info",
      "project-evidence-modeled",
      "/meta/mode",
      "The project state is not a completely observed read-only current data state; paths are reported as model evidence."
    );
  }

  return {
    level,
    mode,
    syncStatus,
    sourceName: identifier(project.sync?.sourceName) || null,
    snapshotId: identifier(project.sync?.snapshotId) || null
  };
}

const isEntraAssignment = assignment => assignment.role.collection === "importedEntraRoles" || assignment.role.entity.source === "entra";

// Whether Unified RBAC is switched on for a data source, as far as the project says so.
function sourceActivation(project, id) {
  const state = project.workloads?.[id];
  if (!state || ["unknown", "unverified"].includes(state.status) || ["assignment-reference", "not-observed"].includes(state.evidence) || typeof state.active !== "boolean") return "unknown";
  return state.active ? "active" : "inactive";
}

// A data source that is switched off takes nothing away from the other ones.
function combineActivation(states) {
  if (!states.length) return "unknown";
  if (states.every(state => state === "inactive")) return "inactive";
  return states.includes("unknown") ? "unknown" : "active";
}

// One statement for a whole way; Entra roles do not depend on the activation.
function wayActivation(assignment, activation) {
  return activation.size ? combineActivation([...activation.values()]) : isEntraAssignment(assignment) ? "not-applicable" : "unknown";
}

function workloadActivity(assignment, project, add) {
  if (isEntraAssignment(assignment)) return new Map();
  const activation = new Map(assignmentDataSources(assignment).map(id => [id, sourceActivation(project, id)]));
  if (!activation.size || [...activation.values()].some(state => state !== "active")) {
    add("warning", "workload-activation-unproven", `${assignment.path}/dataSources`,
      "At least one data source is not demonstrably activated. The Unified RBAC assignment alone does not prove an effect; other permission models may still grant access.");
  }
  return activation;
}

// A role of the catalog without permissions in this project says nothing.
function unmappedEntraEffect(entity) {
  const effect = entraRoleEffect(entity);
  return effect.status === "mapped" ? { status: "unmapped", dataSources: null } : effect;
}

function actionRecords(role, add) {
  const entity = role.entity;
  const rolePath = role.path;
  const grants = [];
  const unknownActions = [];
  const permissions = entity.permissions;

  if (permissions !== undefined && !asRecord(permissions)) {
    add(
      "error",
      "role-permissions-not-object",
      `${rolePath}/permissions`,
      "The technical source field “permissions” of the role must contain an object with permissions."
    );
  } else {
    for (const action of Object.keys(asRecord(permissions) || {}).sort(compareText)) {
      const actionId = identifier(action);
      const level = permissions[action];
      const actionPath = `${rolePath}/permissions/${pointerToken(action)}`;
      if (!actionId) {
        add("error", "permission-action-id-empty", actionPath, "A modeled permission requires a non-empty action identifier.");
        continue;
      }
      if (!KNOWN_ACCESS_LEVELS.has(level)) {
        unknownActions.push({
          id: stableId("unclassified-permission", role.collection, role.id, actionId),
          action: actionId,
          classification: "unclassified-permission",
          level: "unknown",
          rawLevel: cloneValue(level),
          provenance: provenance(role.collection, role.id, ["permissions", actionId])
        });
        add(
          "warning",
          "permission-level-unclassified",
          actionPath,
          `The permission level ${JSON.stringify(level)} for action ${JSON.stringify(actionId)} is unknown and is not evaluated as a broader permission.`,
          { action: actionId, rawLevel: level }
        );
        continue;
      }
      grants.push({
        id: stableId("grant", role.collection, role.id, actionId),
        action: actionId,
        classification: "modeled",
        level,
        provenance: provenance(role.collection, role.id, ["permissions", actionId])
      });
    }
  }

  // Permissions that another one includes keep their origin. An Entra role has
  // its own mapping, which already lists everything it gives.
  if (role.collection !== "importedEntraRoles" && entity.source !== "entra") {
    for (const item of includedPermissions(asRecord(permissions) || {})) {
      grants.push({
        id: stableId("grant", role.collection, role.id, item.permissionId, "included"),
        action: item.permissionId,
        classification: "included",
        level: item.level,
        impliedBy: { ...item.impliedBy },
        onlyDataSources: item.dataSources,
        provenance: provenance(role.collection, role.id, ["permissions", item.impliedBy.permissionId])
      });
    }
  }

  if (entity.unknownResourceActions !== undefined && !Array.isArray(entity.unknownResourceActions)) {
    add(
      "error",
      "unknown-actions-not-array",
      `${rolePath}/unknownResourceActions`,
      "The technical source field “unknownResourceActions” must contain a list."
    );
  } else {
    const values = Array.isArray(entity.unknownResourceActions) ? entity.unknownResourceActions : [];
    const actions = [...new Set(values.filter(value => typeof value === "string" && value.trim()))].sort(compareText);
    for (const action of actions) {
      unknownActions.push({
        id: stableId("unknown-action", role.collection, role.id, action),
        action,
        classification: "unknown-resource-action",
        level: "unknown",
        provenance: provenance(role.collection, role.id, ["unknownResourceActions", action])
      });
      add(
        "warning",
        "unknown-resource-action-preserved",
        `${rolePath}/unknownResourceActions/${pointerToken(action)}`,
        `The data provider action ${JSON.stringify(action)} is preserved unchanged; no permission is derived from its name.`,
        { action }
      );
      if (Object.hasOwn(asRecord(permissions) || {}, action)) {
        add(
          "warning",
          "action-classification-conflict",
          `${rolePath}/unknownResourceActions/${pointerToken(action)}`,
          `The action ${JSON.stringify(action)} is both modeled and marked as unknown; both provenance records are kept separate.`
        );
      }
    }
    values.forEach(value => {
      if (typeof value !== "string" || !value.trim()) {
        add(
          "error",
          "unknown-action-id-invalid",
          `${rolePath}/unknownResourceActions/@invalid/${encodeURIComponent(stableString(value))}`,
          "An entry in the technical source field “unknownResourceActions” must contain a non-empty action identifier."
        );
      }
    });
  }

  const effect = grants.length ? { status: "known", dataSources: null }
    : unknownActions.length ? { status: "unknown-actions", dataSources: null }
      : role.collection === "importedEntraRoles" || entity.source === "entra" ? unmappedEntraEffect(entity)
        : { status: entity.unresolvedDefinition === true ? "unresolved" : "empty", dataSources: null };
  if (!["known", "unknown-actions", "none"].includes(effect.status)) {
    add(
      "warning",
      "role-actions-empty",
      rolePath,
      `The role ${JSON.stringify(role.id)} has neither modeled nor unknown actions.`
    );
  }

  return {
    effect,
    grants: grants.sort((left, right) => compareText(left.action, right.action) || compareText(left.id, right.id)),
    unknownActions: unknownActions.sort((left, right) => compareText(left.id, right.id))
  };
}

function scopeIdentity(value) {
  if (asRecord(value)) {
    for (const field of ["id", "scopeId", "appScopeId", "directoryScopeId", "refId", "name", "label"]) {
      const id = identifier(value[field]);
      if (id) return id;
    }
    return stableString(value);
  }
  return identifier(value);
}

function dynamicScopeKind(descriptor, value) {
  if (!descriptor.dynamic || !asRecord(value)) return descriptor.kind;
  return identifier(value.kind ?? value.scopeType ?? value.type) || descriptor.kind;
}

function deduplicateEquivalentScopes(scopes) {
  const distinct = new Map();
  for (const scope of scopes) {
    const semanticKind = scope.kind === "workload" ? "app" : scope.kind;
    const key = `${semanticKind}\u0000${scopeIdentity(scope.value)}`;
    const existing = distinct.get(key);
    if (!existing) {
      distinct.set(key, scope);
      continue;
    }
    const evidence = existing.equivalentProvenance || [existing.provenance];
    evidence.push(scope.provenance);
    existing.equivalentProvenance = evidence
      .sort((left, right) => compareText(left.path, right.path));
  }
  return [...distinct.values()];
}

function assignmentScopes(assignment, add) {
  const entity = assignment.entity;
  const scopes = [];
  for (const descriptor of SCOPE_FIELDS) {
    const raw = entity[descriptor.field];
    if (descriptor.many && raw !== undefined && !Array.isArray(raw)) {
      add(
        "error",
        "assignment-scope-not-array",
        `${assignment.path}/${descriptor.field}`,
        `The technical source field “${descriptor.field}” of the assignment must contain a list.`
      );
      continue;
    }
    const values = descriptor.many ? (Array.isArray(raw) ? raw : []) : [raw];
    const candidateGroups = new Map();
    for (const value of values) {
      const identity = scopeIdentity(value);
      if (!identity) continue;
      const kind = dynamicScopeKind(descriptor, value);
      const key = `${kind}\u0000${identity}`;
      const candidates = candidateGroups.get(key) || new Map();
      candidates.set(stableString(value), { value, identity, kind });
      candidateGroups.set(key, candidates);
    }
    for (const groupKey of [...candidateGroups.keys()].sort(compareText)) {
      const candidates = [...candidateGroups.get(groupKey).values()]
        .sort((left, right) => compareText(stableString(left.value), stableString(right.value)));
      if (candidates.length > 1) {
        add(
          "warning",
          "scope-identity-ambiguous",
          `${assignment.path}/${descriptor.field}/${pointerToken(candidates[0].identity)}`,
          `The scope key ${JSON.stringify(candidates[0].identity)} occurs with different contents; the content values are preserved separately.`,
          { variants: candidates.length }
        );
      }
      for (const candidate of candidates) {
        const contentDiscriminator = candidates.length > 1 ? stableString(candidate.value) : "";
        scopes.push({
          id: stableId("scope", assignment.role.collection, assignment.role.id, assignment.id, descriptor.field, candidate.identity, contentDiscriminator),
          kind: candidate.kind,
          field: descriptor.field,
          value: cloneValue(candidate.value),
          implicit: false,
          provenance: provenance(assignment.role.collection, assignment.role.id, ["assignments", assignment.id, descriptor.field, candidate.identity])
        });
      }
    }
  }

  if (entity.includeFutureSources === true) {
    scopes.push({
      id: stableId("scope", assignment.role.collection, assignment.role.id, assignment.id, "includeFutureSources", "*"),
      kind: "future-data-source",
      field: "includeFutureSources",
      value: "*",
      implicit: true,
      provenance: provenance(assignment.role.collection, assignment.role.id, ["assignments", assignment.id, "includeFutureSources"])
    });
    add(
      "warning",
      "future-data-sources-open-ended",
      `${assignment.path}/includeFutureSources`,
      "The assignment includes future data sources; their future effect cannot be fully enumerated today."
    );
  }

  const distinctScopes = deduplicateEquivalentScopes(scopes);
  const hasDataSources = distinctScopes.some(scope => scope.field === "dataSources");
  if (!hasDataSources && assignment.role.collection === "roles") {
    add(
      "warning",
      "assignment-data-sources-empty",
      `${assignment.path}/dataSources`,
      "The Unified RBAC assignment has no explicitly named data source; an effect on target systems is not assumed."
    );
  }
  if (!hasDataSources && assignment.role.collection === "importedEntraRoles" && !["mapped", "none"].includes(entraRoleEffect(assignment.role.entity).status)) {
    add(
      "warning",
      "entra-workload-mapping-unresolved",
      assignment.path,
      "The Entra assignment documents role and scope, but no general mapping to Defender target systems."
    );
  }

  return distinctScopes.sort((left, right) => compareText(left.id, right.id));
}

function deviceGroupDescriptor(entry) {
  const group = entry.entity;
  return {
    id: entry.id,
    name: identifier(group.name) || entry.id,
    ...(identifier(group.externalId) ? { externalId: identifier(group.externalId) } : {}),
    rank: Number.isSafeInteger(group.rank) ? group.rank : null,
    isDefault: group.isDefault === true || group.locked === true,
    ...(Number.isSafeInteger(group.deviceCount) ? { deviceCount: group.deviceCount } : {}),
    provenance: provenance("deviceGroups", entry.id)
  };
}

function explicitDeviceGroupMatch(scope, deviceGroups) {
  const value = scope.value;
  const exactIds = new Set();
  const names = new Set();
  // An application scope such as “/DeviceGroups/10” names the device group 10.
  const addId = id => {
    if (!id) return;
    exactIds.add(objectIdKey(id));
    const appScope = parseAppScope(id);
    if (appScope.kind === "device") exactIds.add(objectIdKey(appScope.id));
  };
  if (asRecord(value)) {
    for (const field of ["id", "scopeId", "refId", "appScopeId"]) {
      addId(identifier(value[field]));
    }
    for (const field of ["name", "label"]) {
      const name = normalizedName(value[field]);
      if (name) names.add(name);
    }
  } else {
    addId(identifier(value));
    const name = normalizedName(value);
    if (name) names.add(name);
  }

  const exact = [...deviceGroups.values()].filter(entry => (
    exactIds.has(objectIdKey(entry.id)) || exactIds.has(objectIdKey(entry.entity.externalId))
  ));
  if (exact.length) return { matches: exact, matchedBy: "stable-id" };
  const byName = [...deviceGroups.values()].filter(entry => names.has(normalizedName(entry.entity.name)));
  return { matches: byName, matchedBy: "normalized-name" };
}

// The real scopes behind one recorded value. An application scope such as “Mde”
// stands for several data sources, every other value for one scope.
function scopeSubjects(scope, names, deviceGroups) {
  const raw = scopeIdentity(scope.value);
  if (scope.field === "includeFutureSources") return [{ key: "future-data-source", kind: "future-data-source" }];
  if (scope.field === "dataSources") return [{ key: `data-source\u0000${raw}`, kind: "data-source", id: raw }];
  const appScope = parseAppScope(raw);
  if (appScope.kind === "all") return [{ key: "tenant", kind: "tenant" }];
  if (appScope.kind === "workload" && ["app", "scope", "workload"].includes(scope.kind)) {
    return appScope.dataSources.map(id => ({ key: `data-source\u0000${id}`, kind: "data-source", id }));
  }
  const recordedKind = appScope.id && appScope.kind !== "workload" ? appScope.kind : scope.kind;
  const kind = { sentinel: "data-collection", workload: "app" }[recordedKind] ?? recordedKind;
  const name = names.get(raw) ?? raw;
  if (kind === "device") {
    const { matches } = explicitDeviceGroupMatch({ value: { id: raw, label: name } }, deviceGroups);
    if (matches.length === 1) return [{ key: `device\u0000${matches[0].id}`, kind, id: matches[0].id, name: identifier(matches[0].entity.name) || matches[0].id }];
  }
  return [{ key: `${kind}\u0000${normalizedName(name)}`, kind, name }];
}

/**
 * Lists every real scope of an assignment once. The project keeps the same
 * scope in several fields, for example a device scope as name, as reference and
 * as technical application scope; `recorded` keeps these values as evidence.
 */
function distinctScopes(scopes, deviceGroups) {
  const names = new Map();
  for (const { value } of scopes) {
    const name = identifier(asRecord(value)?.label) || identifier(asRecord(value)?.name);
    if (name) names.set(scopeIdentity(value), name);
  }
  const order = new Map(SCOPE_FIELDS.map(({ field }, index) => [field, index]));
  const distinct = new Map();
  for (const scope of [...scopes].sort((left, right) => (order.get(left.field) ?? 99) - (order.get(right.field) ?? 99))) {
    for (const subject of scopeSubjects(scope, names, deviceGroups)) {
      if (!distinct.has(subject.key)) distinct.set(subject.key, { ...subject, field: scope.field, implicit: scope.implicit === true, recorded: [] });
      const { recorded } = distinct.get(subject.key), raw = scopeIdentity(scope.value);
      if (!recorded.includes(raw)) recorded.push(raw);
    }
  }
  return [...distinct.values()].sort((left, right) => compareText(left.key, right.key));
}

// Device scopes for which the data state does not say who is on the access list,
// or who belongs to the groups in `groupIds` on it. The same for every way.
function unclearDeviceGroups(deviceGroups, membershipKnown) {
  const result = [];
  for (const entry of deviceGroups.values()) {
    const list = deviceAccessList(entry.entity), groupIds = (list || []).filter(id => !membershipKnown(id));
    if (!list || groupIds.length) result.push({ view: { id: entry.id, name: deviceGroupDescriptor(entry).name, reason: list ? "access-members-unknown" : "access-list-unknown" }, groupIds });
  }
  return result.sort((left, right) => left.view.name.localeCompare(right.view.name, "en") || compareText(left.view.id, right.view.id));
}

// Those of them that an assignment without a named device scope may reach.
function undeterminedDeviceGroups(assignment, scopes, unclear, links) {
  if (!unclear.length || isEntraAssignment(assignment) || scopes.some(scope => EXPLICIT_DEVICE_SCOPE_FIELDS.has(scope.field))
      || !assignmentDataSources(assignment).some(id => DEVICE_DATA_SOURCES.has(id))) return [];
  const linked = new Set(links.map(link => link.deviceGroup.id));
  return unclear.filter(({ view }) => view.reason === "access-list-unknown" || !linked.has(view.id));
}

// The groups on the access list of a device scope, or null if the data state does not contain the list.
function deviceAccessList(entity) {
  return Array.isArray(entity.accessGroupIds) && !unknownDeviceGroupFields(entity).includes("accessGroupIds") ? uniqueSortedStrings(entity.accessGroupIds) : null;
}

function pathDeviceGroups({ assignment, scopes, selectedPrincipal, reachable, deviceGroups, pathIdentity, membershipComplete, add }) {
  const links = [];
  const explicitScopes = scopes.filter(scope => EXPLICIT_DEVICE_SCOPE_FIELDS.has(scope.field));
  for (const scope of explicitScopes) {
    const result = explicitDeviceGroupMatch(scope, deviceGroups);
    if (result.matches.length > 1) {
      add(
        "warning",
        "device-scope-match-ambiguous",
        scope.provenance.path,
        `The device scope ${JSON.stringify(scopeIdentity(scope.value))} matches multiple local device scopes; none can be mapped unambiguously.`,
        { deviceGroupIds: result.matches.map(item => item.id).sort(compareText) }
      );
      continue;
    }
    if (!result.matches.length) {
      add(
        "info",
        "device-scope-device-group-unresolved",
        scope.provenance.path,
        `The device scope ${JSON.stringify(scopeIdentity(scope.value))} cannot be mapped unambiguously to a local device scope.`
      );
      continue;
    }
    const entry = result.matches[0];
    links.push({
      id: stableId("device-group-link", pathIdentity, entry.id, "explicit-scope"),
      deviceGroup: deviceGroupDescriptor(entry),
      relationship: "explicit-scope-correlation",
      matchedBy: result.matchedBy,
      principalRelationship: "not-evaluated",
      viaPrincipalIds: [],
      confidence: "correlated",
      provenance: [scope.provenance, provenance("deviceGroups", entry.id)]
    });
  }

  const dataSources = new Set(scopes
    .filter(scope => scope.field === "dataSources")
    .map(scope => identifier(scope.value))
    .filter(Boolean));
  const endpointRelevant = [...dataSources].some(source => DEVICE_DATA_SOURCES.has(source));
  if (!explicitScopes.length && endpointRelevant) {
    const reachableGroups = new Map();
    for (const [principalId, proof] of reachable) {
      if (proof.depth === 0 && selectedPrincipal.type !== "group") continue;
      reachableGroups.set(principalId, proof);
    }

    for (const entry of deviceGroups.values()) {
      const rawAcl = entry.entity.accessGroupIds;
      if (rawAcl === undefined || unknownDeviceGroupFields(entry.entity).includes("accessGroupIds")) {
        add("warning", "device-acl-unavailable", `${entry.path}/accessGroupIds`,
          "The access list of the device scope is missing. Without portal evidence, it must not be interpreted as an open access list.");
        continue;
      }
      if (rawAcl !== undefined && !Array.isArray(rawAcl)) {
        add(
          "error",
          "device-acl-not-array",
          `${entry.path}/accessGroupIds`,
          "The technical source field “accessGroupIds” of the device scope must contain a list."
        );
        continue;
      }
      const acl = uniqueSortedStrings(Array.isArray(rawAcl) ? rawAcl : []);
      const via = acl.filter(id => reachableGroups.has(id));
      if (!acl.length) {
        links.push({
          id: stableId("device-group-link", pathIdentity, entry.id, "open-acl"),
          deviceGroup: deviceGroupDescriptor(entry),
          relationship: "open-acl-correlation",
          matchedBy: "empty-access-group-set",
          principalRelationship: "open",
          viaPrincipalIds: [],
          confidence: "correlated",
          provenance: [provenance("deviceGroups", entry.id, "accessGroupIds")]
        });
      } else if (via.length) {
        links.push({
          id: stableId("device-group-link", pathIdentity, entry.id, "principal-acl"),
          deviceGroup: deviceGroupDescriptor(entry),
          relationship: "principal-acl-correlation",
          matchedBy: "stable-principal-id",
          principalRelationship: via.includes(selectedPrincipal.id) ? "direct" : "indirect",
          viaPrincipalIds: via,
          confidence: "correlated",
          provenance: [
            provenance("deviceGroups", entry.id, "accessGroupIds"),
            ...via.flatMap(id => reachable.get(id)?.chain.flatMap(edge => edge.provenance) || [])
          ].map(cloneValue)
        });
      }
    }

    if (selectedPrincipal.type === "user" && membershipComplete !== true) {
      add(
        "warning",
        "device-group-membership-incomplete",
        assignment.path,
        "The access list of the device scope cannot be conclusively evaluated for a user without complete evidence of group memberships."
      );
    }
  }

  const unique = [...new Map(links.map(link => [link.id, link])).values()]
    .sort((left, right) => compareText(left.id, right.id));
  if (unique.length) {
    add(
      "warning",
      "device-group-correlation-not-effective-proof",
      assignment.path,
      "Relationships to device scopes are derived only from scopes or access lists. Rule rank, device assignment, and effect in the Microsoft portal must be documented separately."
    );
  }
  return unique;
}

// `limited` is true for an Entra role that is assigned for a part of the
// directory only. Microsoft does not document what that means in Defender.
function effectForPath(activity, projectEvidence, relationship, activation, limited = false) {
  if (activity.status === "unknown") return "indeterminate";
  if (activity.status === "inactive") return "inactive";
  if (activation === "inactive") return "inactive";
  if (projectEvidence.level === "partial" || limited) return "possible";
  if (projectEvidence.level === "modeled") return "modeled";
  if (activation === "unknown") return "possible";
  if (!relationship.provenanceKnown) return "possible";
  return "confirmed";
}

// The parts of the directory for which an Entra role is assigned; none means all of it.
function limitedDirectoryScopes(assignment) {
  if (!isEntraAssignment(assignment)) return [];
  const { directoryScopeId, directoryScopeIds, appScopeId } = assignment.entity;
  return uniqueSortedStrings([directoryScopeId, ...(Array.isArray(directoryScopeIds) ? directoryScopeIds : []), appScopeId]).filter(id => id !== "/");
}

// Strongest statement first. "Undetermined" comes before "inactive" because it
// may be access; an inactive way is demonstrably none at the evaluation time.
const ACCESS_STATUSES = Object.freeze(["confirmed", "modeled", "possible", "indeterminate", "inactive", "not-applicable"]);
const ACCESS_STATUS_ORDER = new Map(ACCESS_STATUSES.map((status, index) => [status, index]));
const ACTIVE_ACCESS_STATUSES = new Set(["confirmed", "modeled", "possible"]);

// Entra roles have no list of data sources.
const assignmentDataSources = ({ entity }) => uniqueSortedStrings(Array.isArray(entity.dataSources) ? entity.dataSources : []);

const CLOUD_APPS = "cloudApps";
const LEVEL_PARTS = Object.freeze({ read: ["read"], manage: ["manage"], "read-manage": ["read", "manage"] });
const includesManage = level => level === "manage" || level === "read-manage";

/** Combines access levels: read on one way and manage on another is both. */
export function combineAccessLevels(levels) {
  if (levels.every(level => level === levels[0])) return LEVEL_PARTS[levels[0]] ? levels[0] : null;
  const values = new Set(levels.flatMap(level => LEVEL_PARTS[level] || []));
  if (values.size > 1) return "read-manage";
  return [...values][0] ?? null;
}

/** The catalog of a query: { permissionSources(id): string[]|null, entraMapping(role): { [permissionId]: { [dataSource]: level } }|null } */
function catalogOf(query) {
  if (query.catalog === undefined) return null;
  if (typeof query.catalog?.permissionSources !== "function" || typeof query.catalog?.entraMapping !== "function") throw new TypeError("catalog must have the functions permissionSources and entraMapping.");
  return query.catalog;
}

/**
 * Where a permission of a role really applies for one assignment: the data
 * sources that both the permission and the assignment (or the mapping of the
 * Entra role) name, without those that are switched off. `applies` is "no" if
 * the assignment covers none of them and "unknown" if it does not say so.
 *
 * `onlySources` narrows the question, for example to the data sources with
 * devices, and `level` "manage" leaves out data sources with read access only.
 */
function grantReach(grant, assignment, activation, { catalog = null, onlySources = null, level = "any" } = {}) {
  const wanted = id => (!onlySources || onlySources.has(id)) && (!grant.onlyDataSources || grant.onlyDataSources.includes(id));
  const own = catalog ? catalog.permissionSources(grant.action) : null, applicable = own?.filter(wanted);
  // `available` counts the data sources in which the permission can apply at all.
  const available = own ? own.filter(id => !onlySources || onlySources.has(id)).length : null;
  const result = (applies, sources, { levels = {}, inactiveSources = [], state = "not-applicable" } = {}) => ({
    applies, activation: state, level: combineAccessLevels(Object.values(levels)) ?? grant.level,
    reach: { sources, builtInSources: [], available: applies === "yes" ? available : null, limited: applies === "yes" && sources.length > 0 && sources.length < available, inactiveSources, levels }
  });
  if (own && !applicable.length) return result("no", []);
  if (isEntraAssignment(assignment)) {
    if (!catalog) return result("yes", []);
    const mapping = catalog.entraMapping(assignment.role.entity);
    if (!own || !mapping) return result("unknown", []);
    const levels = mapping[grant.action] || {}, sources = applicable.filter(id => LEVEL_PARTS[levels[id]] && (level !== "manage" || includesManage(levels[id]))).sort(compareText);
    const answer = result(sources.length ? "yes" : "no", sources, { levels: Object.fromEntries(sources.map(id => [id, levels[id]])) });
    // Built-in access that Microsoft documents outside the mapping. It says
    // nothing about this permission, but “only in the mapped ones” would be false.
    if (sources.length && applicable.includes(CLOUD_APPS) && !sources.includes(CLOUD_APPS) && hasCloudAppsAccess(assignment.role.entity, { manage: includesManage(answer.level) })) answer.reach.builtInSources = [CLOUD_APPS];
    return answer;
  }
  const covered = [...activation.keys()], everywhere = combineActivation([...activation.values()]);
  const candidates = covered.filter(id => own ? applicable.includes(id) : wanted(id));
  if (catalog && !own) return result("unknown", [], { state: everywhere });
  if (!candidates.length && (catalog || grant.onlyDataSources)) return result(covered.length && assignment.entity.includeFutureSources !== true ? "no" : "unknown", [], { state: everywhere });
  const sources = candidates.filter(id => activation.get(id) !== "inactive");
  return result("yes", sources, { levels: Object.fromEntries(sources.map(id => [id, grant.level])), inactiveSources: candidates.filter(id => activation.get(id) === "inactive"), state: combineActivation(candidates.map(id => activation.get(id))) });
}

/** All permissions of an assignment with their reach. An inclusion without effect is left out. */
function assignmentGrants(assignment, actions, activation, options) {
  return actions.grants.map(grant => ({ ...grant, ...grantReach(grant, assignment, activation, options) }))
    .filter(grant => !grant.impliedBy || grant.applies !== "no");
}

function accessStatus(effect, applies) {
  if (applies === "no") return "not-applicable";
  return applies === "unknown" && effect === "confirmed" ? "possible" : effect;
}

// Counts every item once, with its strongest status over all paths. The same
// permission or scope from two roles is one, and an eligible or ended assignment
// is no access.
function countByStrongestStatus(entries) {
  const strongest = new Map();
  for (const [key, status] of entries) {
    const known = strongest.get(key);
    if (!known || ACCESS_STATUS_ORDER.get(status) < ACCESS_STATUS_ORDER.get(known)) strongest.set(key, status);
  }
  const count = test => [...strongest.values()].filter(test).length;
  return {
    active: count(status => ACTIVE_ACCESS_STATUSES.has(status)),
    indeterminate: count(status => status === "indeterminate"),
    inactive: count(status => status === "inactive"),
    notApplicable: count(status => status === "not-applicable")
  };
}

const countPermissions = paths => countByStrongestStatus(paths.flatMap(path => path.grants.map(grant => [grant.action, accessStatus(grant.effect, grant.applies)])));

const strongestStatus = statuses => statuses.reduce((best, status) => ACCESS_STATUS_ORDER.get(status) < ACCESS_STATUS_ORDER.get(best) ? status : best, "not-applicable");

function countScopes(paths) {
  const { notApplicable, ...counts } = countByStrongestStatus(paths.flatMap(path => path.distinctScopes.map(scope => [scope.key, scope.status])));
  return counts;
}

function aggregateUnknownActions(paths) {
  const grouped = new Map();
  for (const path of paths) {
    for (const action of path.unknownActions) {
      const key = `${action.classification}\u0000${action.action}\u0000${stableString(action.rawLevel)}`;
      const current = grouped.get(key) || {
        id: stableId("unknown-action-summary", action.classification, action.action, stableString(action.rawLevel)),
        action: action.action,
        classification: action.classification,
        level: "unknown",
        ...(Object.hasOwn(action, "rawLevel") ? { rawLevel: cloneValue(action.rawLevel) } : {}),
        roleIds: new Set(),
        pathIds: new Set(),
        provenance: new Map()
      };
      current.roleIds.add(path.role.qualifiedId);
      current.pathIds.add(path.id);
      current.provenance.set(stableString(action.provenance), action.provenance);
      grouped.set(key, current);
    }
  }
  return [...grouped.values()].map(item => ({
    ...item,
    roleIds: [...item.roleIds].sort(compareText),
    pathIds: [...item.pathIds].sort(compareText),
    provenance: [...item.provenance.values()].map(cloneValue).sort((left, right) => compareText(stableString(left), stableString(right)))
  })).sort((left, right) => compareText(left.id, right.id));
}

function conclusion(paths, evidence, membershipComplete, valid, warnings) {
  if (!valid) return { status: "indeterminate", absenceProven: false };
  if (paths.some(path => path.effect === "confirmed")) return { status: "confirmed", absenceProven: false };
  if (paths.some(path => ["modeled", "possible"].includes(path.effect))) return { status: "possible", absenceProven: false };
  if (paths.some(path => path.effect === "indeterminate")) return { status: "indeterminate", absenceProven: false };
  const membershipsSufficient = membershipComplete === true;
  const absenceProven = evidence.level === "observed-complete" && membershipsSufficient && warnings === 0;
  return { status: absenceProven ? "none" : "indeterminate", absenceProven };
}

/**
 * Derives stable, identity-centric access paths from the canonical project
 * model. The function is read-only and deterministic: current time and group
 * membership evidence must be supplied explicitly through the query.
 *
 * membershipEdges use the normalized shape
 * { memberId, groupId, relationship?: "direct"|"transitive", provenance?: object|string }.
 *
 * `catalog` and `capturedGroupIds` have the same meaning as for
 * `findAccessHolders`, so that both directions count the same as access.
 */
export function exploreEffectiveAccess(project, query = {}) {
  if (!asRecord(project)) throw new TypeError("A project object is required to evaluate effective access.");
  if (!asRecord(query)) throw new TypeError("The effective access evaluation query must be an object.");
  const catalog = catalogOf(query);
  const principalId = identifier(query.principalId);
  if (!principalId) throw new TypeError("The technical source field “principalId” is required to evaluate effective access.");

  const rawDiagnostics = [];
  const add = (severity, code, path, message, details) => rawDiagnostics.push(diagnostic(severity, code, path, message, details));
  const principals = indexCollection(project, "principals", add);
  const { assignments } = indexRoles(project, add);
  const deviceGroups = indexCollection(project, "deviceGroups", add);
  const selectedEntry = principals.get(principalId);
  if (!selectedEntry) {
    add(
      "error",
      "principal-not-found",
      `/query/principalId`,
      `The assignment target ${JSON.stringify(principalId)} is not present in the unambiguous project index.`
    );
  }

  const membershipComplete = query.membershipComplete === true;
  if (query.membershipComplete !== undefined && typeof query.membershipComplete !== "boolean") {
    add(
      "error",
      "membership-completeness-invalid",
      "/query/membershipComplete",
      "The technical source field “membershipComplete” must contain the technical value “true” or “false”."
    );
  }
  const maxMembershipDepth = query.maxMembershipDepth ?? DEFAULT_MAX_MEMBERSHIP_DEPTH;
  const maxDepthValid = Number.isSafeInteger(maxMembershipDepth)
    && maxMembershipDepth >= 1
    && maxMembershipDepth <= MAX_MEMBERSHIP_DEPTH;
  if (!maxDepthValid) {
    add(
      "error",
      "membership-depth-invalid",
      "/query/maxMembershipDepth",
      `The technical source field “maxMembershipDepth” must contain an integer between 1 and ${MAX_MEMBERSHIP_DEPTH}.`
    );
  }
  const effectiveMaxDepth = maxDepthValid ? maxMembershipDepth : DEFAULT_MAX_MEMBERSHIP_DEPTH;
  const asOf = normalizeAsOf(query, add);
  const projectEvidence = assessProjectEvidence(project, asOf, add);
  const membershipEdges = normalizeMembershipEdges(query, principals, add);
  const reachable = selectedEntry
    ? resolveMemberships(principalId, membershipAdjacency(membershipEdges), effectiveMaxDepth, add)
    : new Map();
  const selectedPrincipal = selectedEntry
    ? principalDescriptor(selectedEntry)
    : {
        id: principalId,
        type: "unknown",
        displayName: principalId,
        unresolved: true,
        provenance: null
      };
  if (selectedEntry && selectedPrincipal.unresolved) {
    add(
      "warning",
      "selected-principal-unresolved",
      selectedPrincipal.provenance.path,
      "The selected assignment target is marked as unresolved in the technical source field “unresolved”; confirmed access statements are downgraded as a precaution."
    );
  }
  if (selectedEntry && !new Set(["user", "group"]).has(selectedPrincipal.type)) {
    add(
      "warning",
      "selected-principal-type-unknown",
      `${selectedPrincipal.provenance.path}/type`,
      `The value ${JSON.stringify(selectedPrincipal.type)} in the technical source field “type” of the assignment target is unknown.`
    );
  }

  const groupAssignmentTargets = new Set();
  for (const assignment of assignments) {
    if (!Array.isArray(assignment.entity.principalIds)) {
      add(
        "error",
        "assignment-principal-ids-not-array",
        `${assignment.path}/principalIds`,
        "The technical source field “principalIds” of the assignment must contain a list."
      );
      continue;
    }
    for (const targetId of uniqueSortedStrings(assignment.entity.principalIds)) {
      const target = principals.get(targetId);
      if (!target) {
        add(
          "error",
          "assignment-principal-unresolved",
          `${assignment.path}/principalIds/${pointerToken(targetId)}`,
          `The assignment refers to the unknown assignment target ${JSON.stringify(targetId)}.`
        );
      } else if (principalDescriptor(target).type === "group") {
        groupAssignmentTargets.add(targetId);
      }
    }
  }
  const membershipKnown = membershipKnowledge(query, principals, membershipEdges);
  const namedGroups = ids => [...ids].map(id => ({ id, name: principals.has(id) ? principalDescriptor(principals.get(id)).displayName : id }))
    .sort((left, right) => left.name.localeCompare(right.name, "en") || compareText(left.id, right.id));
  const groupsWithoutMembers = namedGroups([...groupAssignmentTargets].filter(targetId => targetId !== principalId && !membershipKnown(targetId)));
  // Groups on access lists that decide which device scopes this identity reaches.
  const unclear = unclearDeviceGroups(deviceGroups, membershipKnown), reachedUnclear = new Set();
  const membershipSufficient = membershipComplete && !groupsWithoutMembers.length;
  if (selectedEntry && !membershipSufficient
      && [...groupAssignmentTargets].some(targetId => targetId !== principalId)) {
    add(
      "warning",
      "membership-evidence-incomplete",
      "/query/membershipComplete",
      "Group memberships are not confirmed as complete; further indirect access paths may exist."
    );
  }

  // What is unclear about the assignments of other identities says nothing about
  // this one. It stays in the diagnostics, but does not question an absence.
  const elsewhere = new Set();
  const addElsewhere = (...values) => { const item = diagnostic(...values); rawDiagnostics.push(item); elsewhere.add(item); };
  const targetsOf = assignment => Array.isArray(assignment.entity.principalIds) ? uniqueSortedStrings(assignment.entity.principalIds) : [];
  const reaches = assignment => targetsOf(assignment).some(id => reachable.has(id));
  const roleKeyOf = assignment => `${assignment.role.collection}/${assignment.role.id}`;
  const ownRoles = new Set(assignments.filter(reaches).map(roleKeyOf));
  const actionsByRole = new Map();
  const paths = [];
  for (const assignment of assignments) {
    if (!Array.isArray(assignment.entity.principalIds)) continue;
    const roleKey = roleKeyOf(assignment), report = reaches(assignment) ? add : addElsewhere;
    if (!actionsByRole.has(roleKey)) actionsByRole.set(roleKey, actionRecords(assignment.role, ownRoles.has(roleKey) ? add : addElsewhere));
    const actions = actionsByRole.get(roleKey);
    const scopes = assignmentScopes(assignment, report);
    const activity = assignmentActivity(assignment, asOf, assignment.path, report);
    const activation = workloadActivity(assignment, project, report);
    for (const targetId of targetsOf(assignment)) {
      const proof = reachable.get(targetId);
      const targetEntry = principals.get(targetId);
      if (!proof || !targetEntry) continue;
      const targetPrincipal = principalDescriptor(targetEntry);
      if (targetPrincipal.unresolved) {
        add(
          "warning",
          "assignment-target-unresolved",
          targetPrincipal.provenance.path,
          `The assignment target ${JSON.stringify(targetId)} is marked as unresolved in the technical source field “unresolved”.`
        );
      }
      const relationship = membershipProof(selectedPrincipal, targetPrincipal, proof);
      const pathIdentity = [principalId, assignment.role.collection, assignment.role.id, assignment.id, targetId].join("|");
      const id = stableId("path", principalId, assignment.role.collection, assignment.role.id, assignment.id, targetId);
      const deviceGroupLinks = pathDeviceGroups({
        assignment,
        scopes,
        selectedPrincipal,
        reachable,
        deviceGroups,
        pathIdentity,
        membershipComplete,
        add
      });
      const undetermined = undeterminedDeviceGroups(assignment, scopes, unclear, deviceGroupLinks);
      undetermined.forEach(entry => reachedUnclear.add(entry));
      const directoryScopes = limitedDirectoryScopes(assignment);
      const wayEffect = effectForPath(activity, projectEvidence, relationship, wayActivation(assignment, activation), directoryScopes.length > 0);
      const grants = assignmentGrants(assignment, actions, activation, { catalog }).map(({ onlyDataSources, activation: grantActivation, ...grant }) => ({
        ...grant,
        effect: effectForPath(activity, projectEvidence, relationship, grantActivation, directoryScopes.length > 0)
      }));
      const effect = grants.length ? strongestStatus(grants.map(grant => accessStatus(grant.effect, grant.applies)))
        : actions.effect.status === "none" ? "not-applicable" : wayEffect === "inactive" ? "inactive" : "indeterminate";
      const scopeStatus = grants.length ? wayEffect : effect;
      paths.push({
        id,
        principal: selectedPrincipal,
        relationship,
        assignment: assignmentDescriptor(assignment),
        role: roleDescriptor(assignment.role),
        roleEffect: cloneValue(actions.effect),
        dataSources: [...activation.keys()],
        grants,
        unknownActions: actions.unknownActions.map(item => ({ ...item, effect: "indeterminate" })),
        scopes: scopes.map(cloneValue),
        distinctScopes: distinctScopes(scopes, deviceGroups).map(scope => ({ ...cloneValue(scope), status: scope.kind === "data-source" && activation.get(scope.id) === "inactive" && scopeStatus !== "not-applicable" ? "inactive" : scopeStatus })),
        directoryScopes,
        deviceGroups: deviceGroupLinks,
        undeterminedDeviceGroups: undetermined.map(entry => entry.view),
        activity,
        evidence: cloneValue(projectEvidence),
        effect
      });
    }
  }
  paths.sort((left, right) => compareText(left.id, right.id));

  const unknownActions = aggregateUnknownActions(paths);
  const preliminary = finishDiagnostics(rawDiagnostics);
  const valid = preliminary.counts.error === 0;
  if (!valid) {
    const unconfirmed = item => { for (const field of ["effect", "status"]) if (item[field] === "confirmed") item[field] = "indeterminate"; };
    for (const path of paths) [path, ...path.grants, ...path.distinctScopes].forEach(unconfirmed);
  }
  const decision = conclusion(paths, projectEvidence, membershipSufficient, valid, rawDiagnostics.filter(item => item.severity === "warning" && !elsewhere.has(item)).length);
  const summary = {
    pathCount: paths.length,
    directPathCount: paths.filter(path => path.relationship.kind === "direct").length,
    indirectPathCount: paths.filter(path => path.relationship.kind === "indirect").length,
    confirmedPathCount: paths.filter(path => path.effect === "confirmed").length,
    modeledPathCount: paths.filter(path => path.effect === "modeled").length,
    possiblePathCount: paths.filter(path => path.effect === "possible").length,
    inactivePathCount: paths.filter(path => path.effect === "inactive").length,
    indeterminatePathCount: paths.filter(path => path.effect === "indeterminate").length,
    notApplicablePathCount: paths.filter(path => path.effect === "not-applicable").length,
    permissions: countPermissions(paths),
    unknownActionCount: unknownActions.length,
    scopes: countScopes(paths),
    deviceGroupCount: new Set(paths.flatMap(path => path.deviceGroups.map(link => link.deviceGroup.id))).size,
    relationshipTargetCount: new Set(paths.map(path => path.relationship.targetPrincipal.id)).size
  };

  return {
    apiVersion: EFFECTIVE_ACCESS_API_VERSION,
    valid,
    complete: preliminary.counts.error === 0 && preliminary.counts.warning === 0,
    query: {
      principalId,
      asOf: asOf.value,
      membershipComplete,
      maxMembershipDepth: effectiveMaxDepth
    },
    principal: selectedPrincipal,
    evidence: projectEvidence,
    memberships: { complete: membershipSufficient, groupsWithoutMembers, accessGroupsWithoutMembers: namedGroups(new Set([...reachedUnclear].flatMap(entry => entry.groupIds))) },
    decision,
    summary,
    paths,
    unknownActions,
    counts: preliminary.counts,
    diagnostics: preliminary.diagnostics
  };
}

export function compareEffectiveAccessEffects(left, right) {
  return (EFFECT_ORDER[left] ?? 99) - (EFFECT_ORDER[right] ?? 99);
}

/**
 * Evaluates everything that does not depend on one selected identity: the
 * indexes, the evidence level and each assignment once. The reverse question
 * ("who holds this?") and the comparison of two project states build on it, so
 * that they follow the same rules as `exploreEffectiveAccess`.
 *
 * `add` receives diagnostics as (severity, code, path, message, details).
 */
export function prepareAccessModel(project, query, add) {
  if (!asRecord(project)) throw new TypeError("A project object is required to evaluate access.");
  if (!asRecord(query)) throw new TypeError("The access evaluation query must be an object.");
  const principals = indexCollection(project, "principals", add);
  const deviceGroups = indexCollection(project, "deviceGroups", add);
  const { assignments } = indexRoles(project, add);
  const asOf = normalizeAsOf(query, add);
  const evidence = assessProjectEvidence(project, asOf, add);
  const membershipEdges = normalizeMembershipEdges(query, principals, add);
  const actionsByRole = new Map();
  const evaluated = [];
  for (const assignment of assignments) {
    if (!Array.isArray(assignment.entity.principalIds)) {
      add("error", "assignment-principal-ids-not-array", `${assignment.path}/principalIds`,
        "The technical source field “principalIds” of the assignment must contain a list.");
      continue;
    }
    const targets = [];
    for (const targetId of uniqueSortedStrings(assignment.entity.principalIds)) {
      const entry = principals.get(targetId);
      if (entry) targets.push(principalDescriptor(entry));
      else add("error", "assignment-principal-unresolved", `${assignment.path}/principalIds/${pointerToken(targetId)}`,
        `The assignment refers to the unknown assignment target ${JSON.stringify(targetId)}.`);
    }
    const role = roleDescriptor(assignment.role);
    if (!actionsByRole.has(role.qualifiedId)) actionsByRole.set(role.qualifiedId, actionRecords(assignment.role, add));
    evaluated.push({
      source: assignment,
      role,
      roleEntity: assignment.role.entity,
      descriptor: assignmentDescriptor(assignment),
      targets,
      actions: actionsByRole.get(role.qualifiedId),
      scopes: assignmentScopes(assignment, add),
      activity: assignmentActivity(assignment, asOf, assignment.path, add),
      activation: workloadActivity(assignment, project, add)
    });
  }
  return {
    principals,
    deviceGroups,
    assignments: evaluated,
    asOf,
    evidence,
    membershipComplete: query.membershipComplete === true,
    membershipKnown: membershipKnowledge(query, principals, membershipEdges),
    // Whether the data state contains members of groups at all.
    membershipStated: query.membershipComplete === true || (query.capturedGroupIds?.length ?? 0) > 0,
    membershipEdges,
    adjacency: membershipAdjacency(membershipEdges),
    maxDepth: DEFAULT_MAX_MEMBERSHIP_DEPTH
  };
}

// Shared rules for access-holders.mjs and project-change-report.mjs.
export {
  ACCESS_STATUS_ORDER,
  ACCESS_STATUSES,
  accessStatus,
  ACTIVE_ACCESS_STATUSES,
  assignmentDataSources,
  assignmentGrants,
  catalogOf,
  combineActivation,
  compareText,
  DEFAULT_MAX_MEMBERSHIP_DEPTH,
  deviceAccessList,
  diagnostic,
  DEVICE_DATA_SOURCES,
  distinctScopes,
  effectForPath,
  EXPLICIT_DEVICE_SCOPE_FIELDS,
  finishDiagnostics,
  identifier,
  includesManage,
  isEntraAssignment,
  limitedDirectoryScopes,
  membershipKnowledge,
  membershipProof,
  pathDeviceGroups,
  principalDescriptor,
  resolveMemberships,
  scopeIdentity,
  sourceActivation,
  stableId,
  strongestStatus,
  wayActivation
};

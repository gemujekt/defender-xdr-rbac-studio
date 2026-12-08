export const TENANT_SNAPSHOT_PROJECT_MAPPING_API_VERSION = "1.0.0";
export const SNAPSHOT_FEATURE_READINESS_API_VERSION = "1.0.0";

export const DEVICE_EVIDENCE_KINDS = Object.freeze({
  PORTAL: "portal-evidence",
  OBSERVATION: "device-observation",
  MIXED: "mixed"
});

// A device group whose existence is only observed through the machine
// inventory carries no rules, rank, remediation level or access ACL: those
// have no public API path and stay portal evidence.
const OBSERVATION_ONLY_DESCRIPTION =
  "Observed from the device inventory. Rules, rank, remediation level, and access groups have no public API path and must be added as portal evidence.";

const UNASSIGNED_DEVICE_GROUP_ID = "0";
const DEVICE_GROUP_ID_FIELDS = Object.freeze(["rbacGroupId", "machineGroupId", "deviceGroupId"]);

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const asArray = value => Array.isArray(value) ? value : [];
const trimmed = value => typeof value === "string" ? value.trim() : value === null || value === undefined ? "" : String(value).trim();

/** Unwraps a snapshot entity wrapper to its payload without losing provenance. */
function entityPayload(entity) {
  const record = asRecord(entity);
  if (!record) return null;
  return asRecord(record.payload) || asRecord(record.raw) || record;
}

// Accepts both the raw snapshot entity wrapper and an already unwrapped value
// that carries its provenance in a nested `provenance` object.
function entityProvenance(entity, fallbackSourceKind) {
  const record = asRecord(entity) || {};
  const nested = asRecord(record.provenance) || {};
  return {
    sourceId: trimmed(record.sourceId) || trimmed(nested.sourceId) || null,
    sourceKind: trimmed(record.sourceKind) || trimmed(nested.sourceKind) || fallbackSourceKind,
    capturedAt: record.capturedAt ?? nested.capturedAt ?? null
  };
}

function deviceGroupKey(payload) {
  for (const field of DEVICE_GROUP_ID_FIELDS) {
    const candidate = trimmed(payload?.[field]);
    if (candidate && candidate !== UNASSIGNED_DEVICE_GROUP_ID) return candidate;
  }
  return "";
}

function observationKey(payload) {
  const explicit = trimmed(payload?.id) || trimmed(payload?.externalId);
  if (explicit && explicit !== UNASSIGNED_DEVICE_GROUP_ID) return explicit;
  return deviceGroupKey(payload);
}

function observationName(payload, key) {
  const candidates = [payload?.name, payload?.displayName, payload?.rbacGroupName, payload?.groupName, payload?.Name, payload?.["Group name"]];
  for (const candidate of candidates) {
    const label = trimmed(candidate);
    if (label) return label;
  }
  return `Device scope ${key}`;
}

function normalizedRank(value) {
  if (value === null || value === undefined || value === "") return null;
  const rank = Number(value);
  return Number.isSafeInteger(rank) && rank >= 1 && rank <= 2000 ? rank : null;
}

function normalizedRules(value) {
  return asArray(value).filter(rule => asRecord(rule) !== null);
}

function normalizedStringSet(value) {
  const values = asArray(value).map(trimmed).filter(Boolean);
  return [...new Set(values)];
}

/**
 * Indexes machine payloads by their device-group reference. Devices without an
 * assigned group (`rbacGroupId` 0) are counted separately instead of being
 * mapped to a synthetic group.
 */
function indexDevices(devices) {
  const groups = new Map();
  let unassigned = 0;
  for (const entity of asArray(devices)) {
    const payload = entityPayload(entity);
    if (!payload) continue;
    const key = deviceGroupKey(payload);
    if (!key) {
      unassigned += 1;
      continue;
    }
    if (!groups.has(key)) groups.set(key, { deviceIds: new Set(), name: "" });
    const group = groups.get(key);
    const deviceId = trimmed(payload.id);
    if (deviceId) group.deviceIds.add(deviceId);
    if (!group.name) group.name = trimmed(payload.rbacGroupName) || trimmed(payload.machineGroupName);
  }
  return { groups, unassigned };
}

/**
 * Maps the observed device evidence of a tenant snapshot to project device
 * groups. Observations prove that a group exists and which devices reference
 * it; they never prove rules, rank, remediation or ACL. Portal evidence keeps
 * whatever it declares. The result is deterministic and ordered by identity.
 */
export function mapSnapshotDeviceGroups({ deviceGroupObservations = [], devices = [] } = {}) {
  const diagnostics = [];
  const { groups: deviceIndex, unassigned } = indexDevices(devices);
  const mapped = new Map();

  asArray(deviceGroupObservations).forEach((entity, index) => {
    const payload = entityPayload(entity);
    const path = `/data/deviceGroupObservations/${index}`;
    if (!payload) {
      diagnostics.push({ severity: "warning", code: "device-group-observation-invalid", path, message: "Device scope observation without an object shape was skipped." });
      return;
    }
    const key = observationKey(payload);
    if (!key) {
      diagnostics.push({ severity: "warning", code: "device-group-observation-unidentified", path, message: "Device scope observation without a stable identifier was skipped." });
      return;
    }
    const provenance = entityProvenance(entity, "unknown");
    const fromPortal = provenance.sourceKind === "portal-evidence";
    const observedDevices = deviceIndex.get(key);
    const declaredDeviceIds = normalizedStringSet(payload.deviceIds);
    const deviceIds = [...new Set([...declaredDeviceIds, ...(observedDevices ? [...observedDevices.deviceIds] : [])])].sort();
    const declaredCount = Number(payload.deviceCount);
    const rules = normalizedRules(payload.rules);
    const remediation = trimmed(payload.remediation);
    const description = trimmed(payload.description);

    const group = {
      id: key,
      externalId: trimmed(payload.externalId) || trimmed(payload.id) || key,
      name: observationName(payload, key),
      description: description || (fromPortal ? "" : OBSERVATION_ONLY_DESCRIPTION),
      rank: normalizedRank(payload.rank),
      rules,
      accessGroupIds: normalizedStringSet(payload.accessGroupIds),
      deviceCount: Number.isSafeInteger(declaredCount) && declaredCount >= 0 ? declaredCount : deviceIds.length,
      isDefault: payload.isDefault === true,
      locked: payload.isDefault === true,
      deviceIds,
      evidenceKind: fromPortal ? DEVICE_EVIDENCE_KINDS.PORTAL : DEVICE_EVIDENCE_KINDS.OBSERVATION,
      raw: payload,
      provenance
    };
    if (remediation) group.remediation = remediation;
    if (mapped.has(key)) {
      diagnostics.push({ severity: "warning", code: "device-group-observation-duplicate", path, message: `Device scope ${key} occurred more than once; the later observation replaces the earlier one.` });
    }
    mapped.set(key, group);
  });

  // Devices may reference a group that no observation declared. The group then
  // still exists in the tenant, so it must stay visible instead of vanishing.
  for (const [key, observed] of deviceIndex) {
    if (mapped.has(key)) {
      const group = mapped.get(key);
      if (group.evidenceKind === DEVICE_EVIDENCE_KINDS.PORTAL && observed.deviceIds.size) {
        group.evidenceKind = DEVICE_EVIDENCE_KINDS.MIXED;
      }
      continue;
    }
    const deviceIds = [...observed.deviceIds].sort();
    mapped.set(key, {
      id: key,
      externalId: key,
      name: observed.name || `Device scope ${key}`,
      description: OBSERVATION_ONLY_DESCRIPTION,
      rank: null,
      rules: [],
      accessGroupIds: [],
      deviceCount: deviceIds.length,
      isDefault: false,
      locked: false,
      deviceIds,
      evidenceKind: DEVICE_EVIDENCE_KINDS.OBSERVATION,
      raw: { id: key, rbacGroupId: key, rbacGroupName: observed.name || null },
      provenance: { sourceId: key, sourceKind: "mde-machines", capturedAt: null }
    });
    diagnostics.push({ severity: "info", code: "device-group-derived-from-devices", path: "/data/devices", message: `Device scope ${key} was derived only from device references; no observation of its own exists.` });
  }

  if (unassigned > 0) {
    diagnostics.push({ severity: "info", code: "devices-without-device-group", path: "/data/devices", message: `${unassigned} ${unassigned === 1 ? "device is" : "devices are"} not assigned to a device scope.` });
  }

  const deviceGroups = [...mapped.values()].sort((left, right) => left.id.localeCompare(right.id, "en"));
  return { deviceGroups, diagnostics };
}

/**
 * Normalizes snapshot group-membership evidence into flat member→group edges
 * with provenance. Aggregated payloads (`memberIds`, `members`) and single-edge
 * payloads are both supported; the result never claims a relationship the
 * source did not declare.
 */
export function mapSnapshotMembershipEvidence(groupMemberships = [], { sourceName = "" } = {}) {
  const diagnostics = [];
  const edges = [];
  const seen = new Set();

  asArray(groupMemberships).forEach((entity, index) => {
    const payload = entityPayload(entity);
    const path = `/data/groupMemberships/${index}`;
    if (!payload) {
      diagnostics.push({ severity: "warning", code: "membership-evidence-invalid", path, message: "Membership evidence without an object shape was skipped." });
      return;
    }
    const provenance = entityProvenance(entity, "unknown");
    const groupId = trimmed(payload.groupId) || trimmed(payload.group?.id) || trimmed(payload.id);
    if (!groupId) {
      diagnostics.push({ severity: "warning", code: "membership-evidence-group-missing", path, message: "Membership evidence without a group identifier was skipped." });
      return;
    }
    const declared = trimmed(payload.relationship) || trimmed(payload.kind);
    const relationship = declared === "direct" ? "direct" : "transitive";
    const memberIds = [
      ...normalizedStringSet(payload.memberIds),
      ...asArray(payload.members).map(member => trimmed(asRecord(member)?.id ?? member)).filter(Boolean),
      ...[payload.memberId, payload.member?.id, payload.principalId, payload.objectId].map(trimmed).filter(Boolean)
    ];
    if (!memberIds.length) {
      // A successfully collected empty member set is positive evidence that the
      // group currently has no transitive members. It covers the group and is
      // therefore neither an error nor a validation notice.
      return;
    }
    for (const memberId of memberIds) {
      const identity = `${memberId}\u0000${groupId}\u0000${relationship}`;
      if (seen.has(identity)) continue;
      seen.add(identity);
      edges.push({
        memberId,
        groupId,
        relationship,
        provenance: {
          source: sourceName || provenance.sourceKind || "Imported membership evidence",
          evidenceId: provenance.sourceId || `${groupId}-${memberId}`,
          capturedAt: provenance.capturedAt
        }
      });
    }
  });

  edges.sort((left, right) => (
    left.groupId.localeCompare(right.groupId, "en")
    || left.memberId.localeCompare(right.memberId, "en")
    || left.relationship.localeCompare(right.relationship, "en")
  ));
  return { transitiveMemberships: edges, diagnostics };
}

function collectionSourceStatus(snapshot, collection) {
  const sources = asArray(snapshot?.sources).filter(source => asArray(source?.collections).includes(collection));
  if (!sources.length) return "missing";
  return sources.every(source => source?.status === "complete" && asArray(source?.errors).length === 0)
    ? "complete"
    : "partial";
}

// Visible German count phrase with correct singular/plural noun.
function countNoun(count, singular, plural) {
  return `${count} ${count === 1 ? singular : plural}`;
}

const SOURCE_STATUS_TEXT = Object.freeze({
  complete: "complete",
  partial: "incomplete",
  missing: "not delivered"
});

function sourceStatusText(status) {
  return SOURCE_STATUS_TEXT[status] || "unknown";
}

// Names only the limits that actually apply, e.g. "1 delivered action is unknown in the action catalog."
function permissionMatrixLimitDetail(unknownActionCount, rolesWithoutPermissionCount, roleInventoryStatus) {
  const reasons = [];
  if (unknownActionCount) reasons.push(unknownActionCount === 1 ? "1 delivered action is unknown in the action catalog" : `${unknownActionCount} delivered actions are unknown in the action catalog`);
  if (rolesWithoutPermissionCount) reasons.push(rolesWithoutPermissionCount === 1 ? "1 role has no assigned permission" : `${rolesWithoutPermissionCount} roles have no assigned permission`);
  if (roleInventoryStatus !== "ready") reasons.push(roleInventoryStatus === "blocked" ? "the role inventory is unavailable" : "the role inventory is incomplete");
  if (!reasons.length) return "The permission matrix is limited.";
  const text = reasons.length === 1 ? reasons[0] : `${reasons.slice(0, -1).join(", ")} and ${reasons[reasons.length - 1]}`;
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}.`;
}

function identityLimitDetail(unresolvedCount, missingCount, principalSource, principalCount) {
  if (!principalCount) return "No assignment targets were delivered; referenced users and groups cannot be resolved.";
  const reasons = [];
  if (unresolvedCount) reasons.push(unresolvedCount === 1 ? "1 assignment target is marked as unresolved" : `${unresolvedCount} assignment targets are marked as unresolved`);
  if (missingCount) reasons.push(missingCount === 1 ? "1 referenced ID is missing from the delivered assignment targets" : `${missingCount} referenced IDs are missing from the delivered assignment targets`);
  if (principalSource !== "complete") reasons.push(`the source of the assignment targets is ${sourceStatusText(principalSource)}`);
  if (!reasons.length) return "The resolution of assignment targets is limited.";
  const text = reasons.length === 1 ? reasons[0] : `${reasons.slice(0, -1).join(", ")} and ${reasons[reasons.length - 1]}`;
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}.`;
}

function capability(id, status, label, detail, evidence = {}) {
  return { id, status, label, detail, evidence };
}

/**
 * States which application results a concrete snapshot can support. This is a
 * capability assessment, not another trust verdict: a hash-valid snapshot can
 * still be unsuitable for effective-access or device-scope conclusions.
 */
export function evaluateSnapshotFeatureReadiness({
  snapshot,
  roles = [],
  entraRoles = [],
  principals = [],
  deviceGroups = [],
  transitiveMemberships = []
} = {}) {
  const safeRoles = asArray(roles);
  const safeEntraRoles = asArray(entraRoles);
  const allRoles = [...safeRoles, ...safeEntraRoles];
  const assignments = allRoles.flatMap(role => asArray(role?.assignments));
  const rawActions = allRoles.flatMap(role => asArray(role?.rawResourceActions));
  const unknownActions = allRoles.flatMap(role => asArray(role?.unknownResourceActions));
  const unresolvedRoleDefinitions = allRoles.filter(role => role?.unresolvedDefinition === true);
  const rolesWithoutPermissions = allRoles.filter(role => Object.keys(asRecord(role?.permissions) || {}).length === 0);
  const safePrincipals = asArray(principals);
  const unresolvedPrincipals = safePrincipals.filter(principal => principal?.unresolved === true);
  const principalIds = new Set(safePrincipals.map(principal => trimmed(principal?.id)).filter(Boolean));
  const assignedPrincipalIds = new Set(assignments.flatMap(assignment => asArray(assignment?.principalIds)).map(trimmed).filter(Boolean));
  const missingAssignedPrincipalIds = [...assignedPrincipalIds].filter(id => !principalIds.has(id));
  const assignedGroupIds = new Set(assignments.flatMap(assignment => asArray(assignment?.principalIds)).filter(id => {
    const principal = safePrincipals.find(item => item?.id === id);
    return principal?.type === "group";
  }));
  const coveredMembershipGroupIds = new Set(asArray(snapshot?.data?.groupMemberships).map(entity => {
    const payload = entityPayload(entity);
    return trimmed(payload?.groupId) || trimmed(payload?.id) || trimmed(entity?.sourceId);
  }).filter(Boolean));
  const uncoveredAssignedGroupIds = [...assignedGroupIds].filter(id => !coveredMembershipGroupIds.has(id));
  const roleDefinitionsSource = collectionSourceStatus(snapshot, "defenderRoleDefinitions");
  const roleAssignmentsSource = collectionSourceStatus(snapshot, "defenderRoleAssignments");
  const entraRoleDefinitionsSource = collectionSourceStatus(snapshot, "entraRoleDefinitions");
  const entraRoleAssignmentsSource = collectionSourceStatus(snapshot, "entraRoleAssignments");
  const pimActiveSource = collectionSourceStatus(snapshot, "pimActiveInstances");
  const pimEligibleSource = collectionSourceStatus(snapshot, "pimEligibleInstances");
  const principalSource = collectionSourceStatus(snapshot, "principals");
  const membershipSource = collectionSourceStatus(snapshot, "groupMemberships");
  const deviceSource = collectionSourceStatus(snapshot, "deviceGroupObservations");
  const portalDeviceEvidence = asArray(snapshot?.sources).some(source => (
    source?.kind === "portal-evidence"
    && source?.status === "complete"
    && asArray(source?.collections).includes("deviceGroupObservations")
  ));

  const hasEntraEvidence = safeEntraRoles.length > 0 || ["entraRoleDefinitions", "entraRoleAssignments", "pimActiveInstances", "pimEligibleInstances"].some(collection => asArray(snapshot?.data?.[collection]).length > 0);
  const entraRoleSourcesComplete = !hasEntraEvidence || [entraRoleDefinitionsSource, entraRoleAssignmentsSource, pimActiveSource, pimEligibleSource].every(status => status === "complete" || status === "missing");
  const roleSourcesComplete = roleDefinitionsSource === "complete" && roleAssignmentsSource === "complete" && entraRoleSourcesComplete;
  const roleInventoryReady = roleSourcesComplete && unresolvedRoleDefinitions.length === 0;
  const roleInventory = allRoles.length
    ? capability("role-inventory", roleInventoryReady ? "ready" : "limited", "Role inventory", roleInventoryReady
      ? `${countNoun(allRoles.length, "relevant role definition", "relevant role definitions")} and ${countNoun(assignments.length, "assignment", "assignments")} were imported from complete sources.`
      : `${countNoun(allRoles.length, "relevant role definition", "relevant role definitions")} and ${countNoun(assignments.length, "assignment", "assignments")} were imported. ${unresolvedRoleDefinitions.length ? `${unresolvedRoleDefinitions.length === 1 ? "1 referenced role definition is missing" : `${unresolvedRoleDefinitions.length} referenced role definitions are missing`}${roleSourcesComplete ? "." : ", and at least one role source is incomplete."}` : "At least one role source is incomplete."}`, { roleCount: allRoles.length, defenderRoleCount: safeRoles.length, entraRoleCount: safeEntraRoles.length, assignmentCount: assignments.length, unresolvedRoleDefinitionCount: unresolvedRoleDefinitions.length, roleDefinitionsSource, roleAssignmentsSource, entraRoleDefinitionsSource, entraRoleAssignmentsSource, pimActiveSource, pimEligibleSource })
    : capability("role-inventory", "blocked", "Role inventory", "No usable role definition was delivered.", { roleCount: 0, assignmentCount: assignments.length, roleDefinitionsSource, roleAssignmentsSource, entraRoleDefinitionsSource, entraRoleAssignmentsSource });

  const permissionMatrix = !allRoles.length
    ? capability("permission-matrix", "blocked", "Permission matrix", "Without role definitions, no permission matrix can be built.")
    : roleInventory.status !== "ready" || unknownActions.length || rolesWithoutPermissions.length
      ? capability("permission-matrix", "limited", "Permission matrix", permissionMatrixLimitDetail(unknownActions.length, rolesWithoutPermissions.length, roleInventory.status), { rawActionCount: rawActions.length, unknownActionCount: unknownActions.length, rolesWithoutPermissions: rolesWithoutPermissions.length, roleInventory: roleInventory.status })
      : capability("permission-matrix", "ready", "Permission matrix", `${rawActions.length === 1 ? "The delivered action was" : `All ${rawActions.length} delivered actions were`} mapped through the versioned action catalog.`, { rawActionCount: rawActions.length, unknownActionCount: 0, rolesWithoutPermissions: 0 });

  let identityStatus = "ready";
  let identityDetail = "No assignment requires the resolution of assignment targets.";
  if (assignedPrincipalIds.size) {
    if (!safePrincipals.length) identityStatus = "blocked";
    else if (principalSource !== "complete" || unresolvedPrincipals.length || missingAssignedPrincipalIds.length) identityStatus = "limited";
    identityDetail = identityStatus === "ready"
      ? `${assignedPrincipalIds.size === 1 ? "The referenced assignment target is" : `All ${assignedPrincipalIds.size} referenced assignment targets are`} resolved from a complete source.`
      : identityLimitDetail(unresolvedPrincipals.length, missingAssignedPrincipalIds.length, principalSource, safePrincipals.length);
  }
  const identityResolution = capability("identity-resolution", identityStatus, "Assignment targets", identityDetail, {
    principalCount: safePrincipals.length,
    assignedPrincipalCount: assignedPrincipalIds.size,
    unresolvedCount: unresolvedPrincipals.length,
    missingReferencedCount: missingAssignedPrincipalIds.length,
    principalSource
  });

  let effectiveStatus = "ready";
  const effectiveReasons = [];
  if (roleInventory.status === "blocked" || identityResolution.status === "blocked") effectiveStatus = "blocked";
  else if (permissionMatrix.status !== "ready" || identityResolution.status !== "ready") effectiveStatus = "limited";
  if (assignedGroupIds.size && membershipSource !== "complete") {
    if (effectiveStatus === "ready") effectiveStatus = "limited";
    effectiveReasons.push("Transitive group memberships are not completely documented.");
  }
  if (assignedGroupIds.size && uncoveredAssignedGroupIds.length) {
    if (effectiveStatus === "ready") effectiveStatus = "limited";
    effectiveReasons.push(`Complete membership evidence is missing for ${countNoun(uncoveredAssignedGroupIds.length, "assigned group", "assigned groups")}.`);
  }
  if (permissionMatrix.status !== "ready") effectiveReasons.push("Unknown or empty role permissions limit the access statement.");
  if (identityResolution.status !== "ready") effectiveReasons.push("Unresolved assignment targets limit the access statement.");
  const effectiveAccess = capability(
    "effective-access",
    effectiveStatus,
    "Effective access",
    effectiveStatus === "ready" ? "Roles, assignment targets, and required group memberships are available for local derivation." : effectiveReasons.join(" ") || "The required input data is incomplete.",
    { assignedGroupCount: assignedGroupIds.size, coveredGroupCount: coveredMembershipGroupIds.size, uncoveredGroupCount: uncoveredAssignedGroupIds.length, membershipCount: asArray(transitiveMemberships).length, membershipSource }
  );

  const deviceScopes = portalDeviceEvidence
    ? capability("device-scopes", "ready", "Device scopes", `${asArray(deviceGroups).length === 1 ? "1 device scope is" : `${asArray(deviceGroups).length} device scopes are`} documented by a complete portal export.`, { groupCount: asArray(deviceGroups).length, evidence: "portal" })
    : asArray(deviceGroups).length
      ? capability("device-scopes", "limited", "Device scopes", `${asArray(deviceGroups).length === 1 ? "1 device scope was" : `${asArray(deviceGroups).length} device scopes were`} detected. Assignment rules, rank, remediation level, and access groups are not completely documented without a portal export.`, { groupCount: asArray(deviceGroups).length, evidence: deviceSource })
      : capability("device-scopes", "limited", "Device scopes", "No device scopes were delivered. The assignment rules of device scopes cannot be retrieved completely through any public Microsoft interface.", { groupCount: 0, evidence: deviceSource });

  const capabilities = [roleInventory, permissionMatrix, identityResolution, effectiveAccess, deviceScopes];
  const overall = capabilities.some(item => item.status === "blocked")
    ? "blocked"
    : capabilities.some(item => item.status === "limited") ? "limited" : "ready";
  return {
    apiVersion: SNAPSHOT_FEATURE_READINESS_API_VERSION,
    overall,
    capabilities,
    summary: {
      ready: capabilities.filter(item => item.status === "ready").length,
      limited: capabilities.filter(item => item.status === "limited").length,
      blocked: capabilities.filter(item => item.status === "blocked").length
    }
  };
}

/**
 * Activates only data sources actually referenced by imported assignments. The
 * `unknown` status is intentional because the Graph role-assignment contract
 * does not prove the Defender portal's workload activation toggle.
 */
export function inferSnapshotWorkloads(roles = [], workloadCatalog = []) {
  const referenced = new Set(asArray(roles).flatMap(role => asArray(role?.assignments).flatMap(assignment => asArray(assignment?.dataSources))));
  return Object.fromEntries(asArray(workloadCatalog).filter(item => trimmed(item?.id)).map(item => [trimmed(item.id), {
    active: referenced.has(trimmed(item.id)),
    status: referenced.has(trimmed(item.id)) ? "unknown" : "inactive",
    evidence: referenced.has(trimmed(item.id)) ? "assignment-reference" : "not-observed"
  }]));
}

export default {
  mapSnapshotDeviceGroups,
  mapSnapshotMembershipEvidence,
  evaluateSnapshotFeatureReadiness,
  inferSnapshotWorkloads
};

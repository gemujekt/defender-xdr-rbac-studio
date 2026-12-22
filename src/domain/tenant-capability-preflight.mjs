import { DEFENDER_ACTION_DEFINITION_PACK } from "./defender-action-definition-pack.mjs";
import { DEVICE_EVIDENCE_KINDS, joinActiveEntraAssignments, mapSnapshotDeviceGroups } from "./tenant-snapshot-project-mapping.mjs";
import { TENANT_SNAPSHOT_DATA_COLLECTIONS } from "./tenant-snapshot-semantics.mjs";
import {
  TENANT_CLOUD_PROFILES,
  TENANT_CONNECTOR_PROFILES,
  TENANT_SUPPORT_MATRIX
} from "./tenant-support-matrix.mjs";

export {
  TENANT_CLOUD_PROFILES,
  TENANT_CONNECTOR_PROFILES,
  TENANT_SUPPORT_MATRIX
} from "./tenant-support-matrix.mjs";

export const TENANT_CAPABILITY_PREFLIGHT_API_VERSION = "1.0.0";

const ASSIGNMENT_COLLECTIONS = Object.freeze([
  "defenderRoleAssignments",
  "entraRoleAssignments",
  "pimActiveInstances",
  "pimEligibleInstances"
]);
const REQUIRED_CORE_COLLECTIONS = Object.freeze([
  "defenderRoleDefinitions",
  "defenderRoleAssignments",
  "defenderCustomAppScopes",
  "principals"
]);

// Connectors whose endpoints and token audiences are hard-wired to specific
// clouds. The connected Node collector only knows the global Microsoft Graph
// and Defender endpoints; custom app scopes (a required core collection) are
// not available in national clouds according to Microsoft, so such a snapshot
// can never be complete there.
const CONNECTOR_CLOUD_CONSTRAINTS = Object.freeze({
  "connected-node": Object.freeze(["global"])
});
const MATURITY_LABELS = Object.freeze({
  supported: "supported",
  limited: "limited support",
  preview: "preview",
  experimental: "experimental",
  unsupported: "not supported"
});
const TRUST_DIMENSION_LABELS = Object.freeze({
  schema: "Schema",
  semantics: "Semantics",
  integrity: "Integrity"
});

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const maturityLabel = value => MATURITY_LABELS[value] || MATURITY_LABELS.unsupported;
const trustDimensionList = dimensions => dimensions.map(dimension => TRUST_DIMENSION_LABELS[dimension] || dimension).join(", ");
const asArray = value => Array.isArray(value) ? value : [];
const trimmed = value => typeof value === "string" ? value.trim() : "";

function entityPayload(entity) {
  const record = asRecord(entity);
  return asRecord(record?.payload) || asRecord(record?.raw) || record;
}

function collectionItems(snapshot, collection) {
  return asArray(asRecord(snapshot?.data)?.[collection]);
}

function sourceCoverage(snapshot, collection) {
  const sources = asArray(snapshot?.sources).filter(source => asArray(source?.collections).includes(collection));
  if (!sources.length) return { status: "missing", sourceCount: 0, pages: 0, retries: 0, errors: 0 };
  const statuses = new Set(sources.map(source => source?.status || "unknown"));
  let status = "partial";
  if ([...statuses].every(value => value === "complete") && sources.every(source => asArray(source?.errors).length === 0)) status = "complete";
  else if ([...statuses].every(value => value === "forbidden")) status = "forbidden";
  else if ([...statuses].every(value => value === "unavailable")) status = "unavailable";
  else if (statuses.has("failed") && !sources.some(source => Number(source?.pages) > 0)) status = "failed";
  return {
    status,
    sourceCount: sources.length,
    pages: sources.reduce((sum, source) => sum + (Number.isSafeInteger(source?.pages) ? source.pages : 0), 0),
    retries: sources.reduce((sum, source) => sum + (Number.isSafeInteger(source?.retries) ? source.retries : 0), 0),
    errors: sources.reduce((sum, source) => sum + asArray(source?.errors).length, 0)
  };
}

// The action catalog covers Defender roles only. Entra roles are mapped by
// their role template, so their directory actions are not assessed here.
function collectResourceActions(snapshot) {
  const occurrences = [];
  for (const entity of collectionItems(snapshot, "defenderRoleDefinitions")) {
    const payload = entityPayload(entity);
    for (const permission of asArray(payload?.rolePermissions)) {
      for (const value of asArray(asRecord(permission)?.allowedResourceActions)) {
        if (typeof value === "string" && value.trim()) occurrences.push(value.trim());
      }
    }
  }
  const reviewed = new Set(DEFENDER_ACTION_DEFINITION_PACK.actions
    .filter(entry => entry.status === "reviewed")
    .map(entry => entry.action));
  const unique = [...new Set(occurrences)].sort((left, right) => left.localeCompare(right, "en"));
  const known = unique.filter(value => reviewed.has(value.toLowerCase()));
  const unknown = unique.filter(value => !reviewed.has(value.toLowerCase()));
  return { occurrences, unique, known, unknown };
}

function assignmentPrincipalIds(snapshot) {
  const result = new Set();
  for (const collection of ASSIGNMENT_COLLECTIONS) {
    for (const entity of collectionItems(snapshot, collection)) {
      const payload = entityPayload(entity);
      for (const value of asArray(payload?.principalIds)) if (trimmed(value)) result.add(trimmed(value).toLowerCase());
      if (trimmed(payload?.principalId)) result.add(trimmed(payload.principalId).toLowerCase());
    }
  }
  return result;
}

function principalEvidence(snapshot) {
  const resolved = new Set();
  const groups = new Set();
  for (const entity of collectionItems(snapshot, "principals")) {
    const payload = entityPayload(entity);
    const id = trimmed(payload?.id || entity?.sourceId).toLowerCase();
    if (!id) continue;
    resolved.add(id);
    const type = `${payload?.type || ""} ${payload?.["@odata.type"] || ""}`.toLowerCase();
    if (type.includes("group")) groups.add(id);
  }
  return { resolved, groups };
}

function membershipEvidence(snapshot) {
  const coveredGroups = new Set();
  let edgeCount = 0;
  for (const entity of collectionItems(snapshot, "groupMemberships")) {
    const payload = entityPayload(entity);
    const groupId = trimmed(payload?.groupId || payload?.id || entity?.sourceId).toLowerCase();
    if (!groupId) continue;
    coveredGroups.add(groupId);
    edgeCount += new Set([
      ...asArray(payload?.memberIds),
      ...asArray(payload?.members).map(item => asRecord(item)?.id ?? item)
    ].map(trimmed).filter(Boolean)).size;
  }
  return { coveredGroups, edgeCount };
}

const countLabel = (count, singular, plural) => `${count} ${count === 1 ? singular : plural}`;

function actionDetail(actions) {
  const unknown = actions.unknown.length;
  if (unknown === 1) return "1 technical action of the Defender roles is unknown in the reviewed action catalog.";
  if (unknown > 1) return `${unknown} technical actions of the Defender roles are unknown in the reviewed action catalog.`;
  if (actions.unique.length === 0) return "The Defender role definitions contain no technical actions.";
  if (actions.unique.length === 1) return "The only technical action of the Defender roles is contained in the action catalog.";
  return `All ${actions.unique.length} unique technical actions of the Defender roles are contained in the action catalog.`;
}

function identityDetail(missingCount, assignedCount) {
  if (missingCount === 1) return "1 referenced assignment target is unresolved.";
  if (missingCount > 1) return `${missingCount} referenced assignment targets are unresolved.`;
  if (assignedCount === 0) return "No assignment targets are referenced.";
  if (assignedCount === 1) return "The referenced assignment target is resolved.";
  return `All ${assignedCount} referenced assignment targets are resolved.`;
}

function capability(id, status, label, evidence, detail) {
  return { id, status, label, detail, evidence };
}

function worstStatus(capabilities) {
  if (capabilities.some(item => item.status === "blocked")) return "blocked";
  if (capabilities.some(item => item.status === "limited")) return "limited";
  return "ready";
}

function maturityRank(value) {
  return ({ supported: 0, limited: 1, preview: 2, experimental: 3, unsupported: 4 })[value] ?? 4;
}

function combinedMaturity(left, right) {
  return maturityRank(left) >= maturityRank(right) ? left : right;
}

function recommendation(code, severity, title, detail) {
  return { code, severity, title, detail };
}

/**
 * Produces a deterministic, read-only support and capability decision for an
 * already collected snapshot. It is deliberately separate from schema,
 * integrity and authority validation: callers must pass the shared import
 * assessment, and a failed trust dimension always blocks normal analysis.
 */
export function assessTenantCapabilityPreflight({
  snapshot,
  assessment = null,
  cloud = TENANT_SUPPORT_MATRIX.defaults.cloud,
  connector = TENANT_SUPPORT_MATRIX.defaults.connector
} = {}) {
  if (!asRecord(snapshot) || !asRecord(snapshot.data)) throw new TypeError("A snapshot with a data object is required.");
  const cloudProfile = Object.hasOwn(TENANT_CLOUD_PROFILES, cloud) ? TENANT_CLOUD_PROFILES[cloud] : null;
  const connectorProfile = Object.hasOwn(TENANT_CONNECTOR_PROFILES, connector) ? TENANT_CONNECTOR_PROFILES[connector] : null;
  const supportedConnectorClouds = connectorProfile && Object.hasOwn(CONNECTOR_CLOUD_CONSTRAINTS, connector)
    ? CONNECTOR_CLOUD_CONSTRAINTS[connector]
    : null;
  const connectorCloudUnsupported = Boolean(cloudProfile && supportedConnectorClouds && !supportedConnectorClouds.includes(cloud));
  const coverage = Object.fromEntries(TENANT_SNAPSHOT_DATA_COLLECTIONS.map(collection => [collection, sourceCoverage(snapshot, collection)]));
  const actions = collectResourceActions(snapshot);
  const assignedIds = assignmentPrincipalIds(snapshot);
  const principals = principalEvidence(snapshot);
  const memberships = membershipEvidence(snapshot);
  const missingPrincipalIds = [...assignedIds].filter(id => !principals.resolved.has(id));
  const assignedGroupIds = [...assignedIds].filter(id => principals.groups.has(id));
  const groupsWithoutMembershipEvidence = assignedGroupIds.filter(id => !memberships.coveredGroups.has(id));
  const defenderRoleCount = collectionItems(snapshot, "defenderRoleDefinitions").length;
  const entraRoleCount = collectionItems(snapshot, "entraRoleDefinitions").length;
  const roleCount = defenderRoleCount + entraRoleCount;
  const payloads = collection => collectionItems(snapshot, collection).map(entityPayload);
  const assignmentCount = collectionItems(snapshot, "defenderRoleAssignments").length
    + joinActiveEntraAssignments(payloads("entraRoleAssignments"), payloads("pimActiveInstances")).length
    + collectionItems(snapshot, "pimEligibleInstances").length;
  const roleCountLabel = entraRoleCount
    ? `${countLabel(defenderRoleCount, "Defender role", "Defender roles")}, ${countLabel(entraRoleCount, "Entra role definition", "Entra role definitions")}`
    : countLabel(roleCount, "role", "roles");
  const requiredTrustDimensions = ["schema", "semantics", "integrity"];
  const trustFailures = requiredTrustDimensions.filter(dimension => assessment?.trust?.[dimension]?.status === "fail");
  const unverifiedTrustDimensions = requiredTrustDimensions.filter(dimension => assessment?.trust?.[dimension]?.status !== "pass");

  const cloudCapability = capability(
    "cloud-environment",
    !cloudProfile ? "blocked" : cloudProfile.maturity === "supported" ? "ready" : "limited",
    "Cloud environment",
    { cloud, maturity: cloudProfile?.maturity || "unsupported" },
    cloudProfile
      ? `${cloudProfile.label}: ${maturityLabel(cloudProfile.maturity)}.`
      : `The cloud environment “${cloud}” is unknown.`
  );
  const connectorCapability = capability(
    "connector-contract",
    !connectorProfile || connectorCloudUnsupported ? "blocked" : connectorProfile.maturity === "supported" ? "ready" : "limited",
    "Connector",
    {
      connector,
      maturity: connectorProfile?.maturity || "unsupported",
      ...(supportedConnectorClouds ? { supportedClouds: [...supportedConnectorClouds], cloudSupported: !connectorCloudUnsupported } : {})
    },
    !connectorProfile
      ? `The connector “${connector}” is unknown.`
      : connectorCloudUnsupported
        ? `${connectorProfile.label} supports only the Microsoft global cloud, not ${cloudProfile.label}.`
        : `${connectorProfile.label}: ${maturityLabel(connectorProfile.maturity)}.`
  );
  const coreStates = REQUIRED_CORE_COLLECTIONS.map(collection => coverage[collection].status);
  const coreBlocked = coreStates.some(status => ["missing", "failed", "forbidden", "unavailable"].includes(status));
  const coreLimited = !coreBlocked && coreStates.some(status => status !== "complete");
  const sourceCapability = capability(
    "source-coverage",
    coreBlocked ? "blocked" : coreLimited ? "limited" : "ready",
    "Source coverage",
    { requiredCollections: Object.fromEntries(REQUIRED_CORE_COLLECTIONS.map(collection => [collection, coverage[collection].status])) },
    coreBlocked ? "At least one required source is missing or unusable." : coreLimited ? "The required sources are only partially complete." : "All required core sources are complete."
  );
  const rolesCapability = capability(
    "role-inventory",
    roleCount === 0 ? "blocked" : sourceCapability.status === "ready" ? "ready" : "limited",
    "Role inventory",
    { roleCount, defenderRoleCount, entraRoleCount, assignmentCount },
    roleCount === 0
      ? "No role definition was delivered."
      : `${roleCountLabel} and ${countLabel(assignmentCount, "assignment", "assignments")} were observed.`
  );
  const actionCapability = capability(
    "action-compatibility",
    roleCount === 0 ? "blocked" : actions.unknown.length ? "limited" : "ready",
    "Microsoft actions",
    { occurrenceCount: actions.occurrences.length, uniqueCount: actions.unique.length, knownCount: actions.known.length, unknownCount: actions.unknown.length, definitionPackVersion: DEFENDER_ACTION_DEFINITION_PACK.version },
    actionDetail(actions)
  );
  const identityCapability = capability(
    "identity-resolution",
    assignedIds.size === 0 ? "ready" : principals.resolved.size === 0 ? "blocked" : coverage.principals.status !== "complete" || missingPrincipalIds.length ? "limited" : "ready",
    "Assignment targets",
    { assignedPrincipalCount: assignedIds.size, resolvedPrincipalCount: principals.resolved.size, missingReferencedCount: missingPrincipalIds.length, sourceStatus: coverage.principals.status },
    identityDetail(missingPrincipalIds.length, assignedIds.size)
  );
  const membershipCapability = capability(
    "group-membership-evidence",
    assignedGroupIds.length === 0 ? "ready" : coverage.groupMemberships.status === "complete" && groupsWithoutMembershipEvidence.length === 0 ? "ready" : "limited",
    "Group memberships",
    { assignedGroupCount: assignedGroupIds.length, coveredGroupCount: memberships.coveredGroups.size, groupsWithoutEvidence: groupsWithoutMembershipEvidence.length, relationshipCount: memberships.edgeCount, sourceStatus: coverage.groupMemberships.status },
    groupsWithoutMembershipEvidence.length
      ? groupsWithoutMembershipEvidence.length === 1
        ? "Complete membership evidence is missing for 1 assigned group."
        : `Complete membership evidence is missing for ${groupsWithoutMembershipEvidence.length} assigned groups.`
      : "The required group memberships are covered."
  );
  const hasPortalDeviceEvidence = asArray(snapshot.sources).some(source => source?.kind === "portal-evidence" && source?.status === "complete" && asArray(source?.collections).includes("deviceGroupObservations"));
  const deviceGroups = mapSnapshotDeviceGroups({ deviceGroupObservations: collectionItems(snapshot, "deviceGroupObservations"), devices: collectionItems(snapshot, "devices") }).deviceGroups;
  const deviceCount = deviceGroups.length;
  // A portal export may cover only some of the groups that the machines name.
  const observedOnlyCount = deviceGroups.filter(group => group.evidenceKind === DEVICE_EVIDENCE_KINDS.OBSERVATION).length;
  const deviceCapability = capability(
    "device-scope-evidence",
    hasPortalDeviceEvidence && !observedOnlyCount ? "ready" : "limited",
    "Device scopes",
    { observationCount: deviceCount, portalEvidence: hasPortalDeviceEvidence, sourceStatus: coverage.deviceGroupObservations.status },
    hasPortalDeviceEvidence && observedOnlyCount
      ? `The portal source does not contain ${observedOnlyCount} of ${deviceCount} device scopes. Their rules, rank, remediation level, and access list are not documented.`
      : hasPortalDeviceEvidence ? "Device scope values are documented by a complete portal source." : "Rules, rank, remediation level, and access list still require portal or CSV evidence."
  );
  const trustCapability = capability(
    "import-trust",
    trustFailures.length ? "blocked" : unverifiedTrustDimensions.length ? "limited" : "ready",
    "Import check",
    { assessed: Boolean(assessment), failedDimensions: trustFailures, unverifiedDimensions: unverifiedTrustDimensions, authoritative: assessment?.authoritative === true },
    trustFailures.length
      ? `Failed checks: ${trustDimensionList(trustFailures)}.`
      : unverifiedTrustDimensions.length
        ? `Checks not fully verified: ${trustDimensionList(unverifiedTrustDimensions)}.`
        : "Schema, semantics, and integrity were assessed through the shared import check."
  );

  const capabilities = [trustCapability, cloudCapability, connectorCapability, sourceCapability, rolesCapability, actionCapability, identityCapability, membershipCapability, deviceCapability];
  const recommendations = [];
  if (!cloudProfile) recommendations.push(recommendation("cloud.unsupported", "error", "Choose a supported cloud environment", "The cloud environment is unknown; no endpoints or token audiences are derived."));
  else if (cloudProfile.maturity !== "supported") recommendations.push(recommendation("cloud.experimental", "warning", "Accept the cloud environment separately", `${cloudProfile.label} requires its own acceptance run for data format and tenant.`));
  if (!connectorProfile) recommendations.push(recommendation("connector.unsupported", "error", "Use a supported connector", "No support is committed for the specified connector."));
  else if (connectorCloudUnsupported) recommendations.push(recommendation("connector.cloud-unsupported", "error", "Do not use the connector in this cloud environment", `${connectorProfile.label} is hard-wired to the endpoints of the Microsoft global cloud. According to Microsoft, custom app scopes (customAppScopes) are not available in national clouds, so a data state from ${cloudProfile.label} can never be complete. Use the PowerShell collector with -GraphEnvironment and -AllowPartial there; it explicitly produces non-authoritative partial data states.`));
  else if (connectorProfile.maturity !== "supported") recommendations.push(recommendation("connector.preview", "warning", "Observe the connector limits", `${connectorProfile.label} has the maturity level “${maturityLabel(connectorProfile.maturity)}”.`));
  if (trustFailures.length) recommendations.push(recommendation("trust.failed", "error", "Repair or discard the import", "A data state that fails the schema, semantics, or integrity check must not be evaluated as a regular tenant data state."));
  if (sourceCapability.status !== "ready") recommendations.push(recommendation("sources.incomplete", sourceCapability.status === "blocked" ? "error" : "warning", "Check the source status", "Missing, denied, or incomplete sources must not be treated as empty tenant data."));
  if (actions.unknown.length) recommendations.push(recommendation("actions.unknown", "warning", "Export unknown actions as evidence", "Document technical actions and add them to the action catalog only after review."));
  if (missingPrincipalIds.length) recommendations.push(recommendation("principals.unresolved", "warning", "Complete the resolution of assignment targets", "Check permissions, deletion, and object type of the missing IDs; do not guess an identity."));
  if (groupsWithoutMembershipEvidence.length) recommendations.push(recommendation("groups.membership-incomplete", "warning", "Collect group memberships", "The effective access evaluation remains limited without complete membership evidence."));
  if (!hasPortalDeviceEvidence) recommendations.push(recommendation("device-groups.portal-evidence", "info", "Add portal CSV", "Add values of device groups that are visible only in the portal only if the assessment needs them."));

  const profileMaturity = combinedMaturity(cloudProfile?.maturity || "unsupported", connectorProfile?.maturity || "unsupported");
  return {
    apiVersion: TENANT_CAPABILITY_PREFLIGHT_API_VERSION,
    assessedAt: snapshot.capturedAt || snapshot.publishedAt || null,
    tenant: {
      id: trimmed(snapshot.tenant?.id) || null,
      displayName: trimmed(snapshot.tenant?.displayName) || null
    },
    profile: {
      cloud,
      cloudLabel: cloudProfile?.label || "Unknown cloud environment",
      connector,
      connectorLabel: connectorProfile?.label || "Unknown connector",
      maturity: profileMaturity,
      supportMatrixVersion: TENANT_SUPPORT_MATRIX.version,
      definitionPackVersion: DEFENDER_ACTION_DEFINITION_PACK.version
    },
    overall: worstStatus(capabilities),
    safeToAnalyze: unverifiedTrustDimensions.length === 0
      && Boolean(cloudProfile)
      && Boolean(connectorProfile)
      && !connectorCloudUnsupported
      && sourceCapability.status !== "blocked"
      && roleCount > 0,
    safeForAuthoritativeBaseline: assessment?.authoritative === true
      && sourceCapability.status === "ready"
      && profileMaturity === "supported",
    capabilities,
    collectionCounts: Object.fromEntries(TENANT_SNAPSHOT_DATA_COLLECTIONS.map(collection => [collection, collectionItems(snapshot, collection).length])),
    coverage,
    unknownActions: actions.unknown,
    recommendations
  };
}

export default assessTenantCapabilityPreflight;

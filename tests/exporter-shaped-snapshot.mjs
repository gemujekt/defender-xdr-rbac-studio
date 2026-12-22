import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const TENANT_ID = "11111111-1111-4111-8111-111111111111";
const ROLE_ID = "22222222-2222-4222-8222-222222222222";
const objectId = (prefix, index) => `${prefix}0000000-0000-4000-8000-${index.toString(16).padStart(12, "0")}`;

export const exporterGroupId = index => objectId("b", index);
export const exporterUserId = index => objectId("a", index);
export const exporterOrphanId = index => objectId("e", index);

// The default property set Microsoft Graph returns for transitiveMembers.
const user = (index, displayName = `Synthetic User ${index}`) => ({
  "@odata.type": "#microsoft.graph.user",
  id: exporterUserId(index),
  businessPhones: [`+49 69 555 ${100_000 + index}`],
  displayName,
  givenName: "Synthetic",
  jobTitle: "Senior Specialist Operations",
  mail: `synthetic.user.${index}@contoso.example`,
  mobilePhone: null,
  officeLocation: "FFM / Tower 2 / 14",
  preferredLanguage: "de-DE",
  surname: `User ${index}`,
  userPrincipalName: `synthetic.user.${index}@contoso.example`
});

const group = index => ({
  "@odata.type": "#microsoft.graph.group",
  id: exporterGroupId(index),
  displayName: `SG-XDR-Access-${index}`,
  mail: null,
  securityEnabled: true
});

/**
 * Builds a snapshot the way Export-DefenderRbacSnapshot.ps1 writes it: every
 * membership embeds the raw member objects, and every member is additionally
 * listed once as a principal. `orphans` adds assignments to objects the
 * directory did not return, `displayNames` overrides names per user index.
 */
export function exporterShapedSnapshot({
  membershipRows = 8,
  uniqueMembers = Math.ceil(membershipRows / 2),
  groups = Math.max(2, Math.round(membershipRows / 400)),
  orphans = 0,
  directUsers = [],
  displayNames = {},
  capturedAt = new Date().toISOString()
} = {}) {
  const entity = (sourceId, sourceKind, payload) => ({ capturedAt, payload, rawRef: "", sourceId, sourceKind });
  const source = (id, kind, endpoint, collections) => ({
    apiVersion: kind === "graph-defender" ? "beta" : "v1.0",
    collections,
    completedAt: capturedAt,
    endpoint,
    errors: [],
    id,
    kind,
    pages: 1,
    readOnly: true,
    requestIds: [],
    retries: 0,
    startedAt: capturedAt,
    status: "complete"
  });
  const assignment = (index, prefix, principalId) => entity(objectId(prefix, index), "graph-defender", {
    appScopeIds: ["/"],
    displayName: `${prefix === "d" ? "Orphaned" : "Synthetic"} assignment ${index}`,
    id: objectId(prefix, index),
    principalIds: [principalId],
    roleDefinitionId: ROLE_ID
  });

  const principals = new Map();
  const addPrincipal = (value, sourceKind) => {
    if (!principals.has(value.id)) principals.set(value.id, entity(value.id, sourceKind, value));
  };
  const defenderRoleAssignments = [];
  for (let index = 0; index < groups; index += 1) {
    addPrincipal(group(index), "graph-entra");
    defenderRoleAssignments.push(assignment(index, "c", exporterGroupId(index)));
  }
  directUsers.forEach((userIndex, index) => {
    addPrincipal(user(userIndex, displayNames[userIndex]), "graph-entra");
    defenderRoleAssignments.push(assignment(groups + index, "c", exporterUserId(userIndex)));
  });

  const groupMemberships = [];
  const rowsPerGroup = Math.ceil(membershipRows / groups);
  for (let groupIndex = 0, row = 0; groupIndex < groups; groupIndex += 1) {
    const members = [];
    for (; members.length < rowsPerGroup && row < membershipRows; row += 1) {
      const index = row % uniqueMembers;
      members.push(user(index, displayNames[index]));
    }
    members.forEach(member => addPrincipal(member, "graph-groups"));
    const id = exporterGroupId(groupIndex);
    groupMemberships.push(entity(id, "graph-groups", {
      groupId: id,
      id,
      memberIds: members.map(member => member.id).sort(),
      members,
      relationship: "transitive"
    }));
  }
  for (let index = 0; index < orphans; index += 1) {
    defenderRoleAssignments.push(assignment(index, "d", exporterOrphanId(index)));
  }

  const directory = source("entra-directory", "graph-entra", "/directoryObjects/getByIds", ["principals"]);
  if (orphans) {
    directory.status = "partial";
    directory.errors = Array.from({ length: orphans }, (_, index) => ({
      code: "graph.principal-not-found",
      message: `Microsoft Graph returned no directory object for the checked principal ${exporterOrphanId(index)}.`,
      retryable: false
    }));
  }
  return withRecomputedTenantSnapshotContentHash({
    kind: "defender-rbac-tenant-snapshot",
    schemaVersion: "1.0.0",
    snapshotId: "99999999-9999-4999-8999-999999999999",
    capturedAt,
    publishedAt: capturedAt,
    status: orphans ? "partial" : "complete",
    producer: { name: "Export-DefenderRbacSnapshot.ps1", normalizerVersion: "defender-beta@1", release: "0.4.1" },
    requiredCollections: ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes", "principals"],
    tenant: { id: TENANT_ID, displayName: "Offline Contoso", verifiedDomains: ["contoso.example"] },
    sources: [
      source("defender-rbac", "graph-defender", "/roleManagement/defender", ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes"]),
      directory,
      source("entra-groups", "graph-groups", "/groups", ["principals", "groupMemberships"])
    ],
    data: {
      defenderCustomAppScopes: [],
      defenderRoleAssignments,
      defenderRoleDefinitions: [entity(ROLE_ID, "graph-defender", {
        description: "Synthetic role",
        displayName: "SOC Incident Responder",
        id: ROLE_ID,
        isBuiltIn: false,
        rolePermissions: [{ allowedResourceActions: ["microsoft.xdr/secops/securitydata/securitydata-basic/read"] }]
      })],
      deviceGroupObservations: [],
      devices: [],
      entraRoleAssignments: [],
      entraRoleDefinitions: [],
      groupMemberships,
      pimActiveInstances: [],
      pimEligibleInstances: [],
      principals: [...principals.values()]
    }
  });
}

const SECURITY_READER_ID = "5d6b6bb7-de71-4623-b4af-96380a352509";
const SECURITY_ADMINISTRATOR_ID = "194ae4cb-b126-40b2-bd5b-6091b380977d";
export const entraRoleIds = Object.freeze({ securityReader: SECURITY_READER_ID, securityAdministrator: SECURITY_ADMINISTRATOR_ID });

const entraDefinition = (id, displayName, actions) => ({
  id,
  templateId: id,
  displayName,
  description: `${displayName} (built-in)`,
  isBuiltIn: true,
  isEnabled: true,
  rolePermissions: [{ allowedResourceActions: actions }]
});
export const entraRoleDefinitions = Object.freeze([
  entraDefinition(SECURITY_READER_ID, "Security Reader", ["microsoft.directory/auditLogs/allProperties/read"]),
  entraDefinition(SECURITY_ADMINISTRATOR_ID, "Security Administrator", ["microsoft.directory/applications/policies/update"]),
  entraDefinition("fe930be7-5e62-47db-91af-98c3a49a38b1", "User Administrator", ["microsoft.directory/users/create", "microsoft.directory/users/delete"])
]);

/**
 * One active directory role assignment the way Microsoft Graph lists it: as a
 * role assignment and as a PIM schedule instance with the same ID.
 */
export function activeEntraAssignment({ id, principalId, roleDefinitionId, assignmentType = "Assigned", startDateTime = null, endDateTime = null }) {
  const reference = { id, principalId, roleDefinitionId, directoryScopeId: "/", appScopeId: null };
  return {
    assignment: reference,
    instance: { ...reference, assignmentType, memberType: "Direct", startDateTime, endDateTime, roleAssignmentOriginId: id, roleAssignmentScheduleId: id }
  };
}

const EXTRA_SOURCES = Object.freeze({
  entraRoleDefinitions: ["entra-role-definitions", "graph-entra", "/roleManagement/directory/roleDefinitions"],
  entraRoleAssignments: ["entra-role-assignments", "graph-entra", "/roleManagement/directory/roleAssignments"],
  pimActiveInstances: ["pim-active-instances", "graph-pim", "/roleManagement/directory/roleAssignmentScheduleInstances"],
  pimEligibleInstances: ["pim-eligible-instances", "graph-pim", "/roleManagement/directory/roleEligibilityScheduleInstances"],
  devices: ["mde-machines", "mde-machines", "/api/machines"]
});

/**
 * Adds the optional collections of the exporter to a snapshot. A collection
 * that is not passed stays without a source, as with a smaller export profile.
 * `partial` names collections whose source reports an error.
 */
export function extendExporterSnapshot(snapshot, { collections = {}, partial = [], change = () => {} } = {}) {
  const next = structuredClone(snapshot), at = next.capturedAt;
  for (const [collection, payloads] of Object.entries(collections)) {
    const [id, kind, endpoint] = EXTRA_SOURCES[collection];
    const incomplete = partial.includes(collection);
    next.sources.push({
      ...structuredClone(next.sources[0]),
      id,
      kind,
      endpoint,
      apiVersion: kind === "mde-machines" ? "v1" : "v1.0",
      collections: collection === "devices" ? ["devices", "deviceGroupObservations"] : [collection],
      status: incomplete ? "partial" : "complete",
      errors: incomplete ? [{ code: "graph.http-403", message: "Synthetic incomplete source.", retryable: false }] : []
    });
    if (incomplete) next.status = "partial";
    next.data[collection] = payloads.map(payload => ({ capturedAt: at, payload, rawRef: "", sourceId: payload.id, sourceKind: kind }));
  }
  if (collections.devices) {
    const groups = new Map(collections.devices.filter(machine => machine.rbacGroupId).map(machine => [machine.rbacGroupId, machine.rbacGroupName]));
    next.data.deviceGroupObservations = [...groups].map(([id, name]) => ({
      capturedAt: at,
      payload: { id: String(id), rbacGroupId: id, rbacGroupName: name },
      rawRef: "",
      sourceId: String(id),
      sourceKind: "mde-machines"
    }));
  }
  change(next);
  return withRecomputedTenantSnapshotContentHash(next);
}

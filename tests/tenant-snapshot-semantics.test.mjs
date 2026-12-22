import assert from "node:assert/strict";
import {
  TENANT_SNAPSHOT_DATA_COLLECTIONS,
  TENANT_SNAPSHOT_SEMANTICS_API_VERSION,
  TENANT_SNAPSHOT_SOURCE_CONTRACT,
  TENANT_SNAPSHOT_SOURCE_CONTRACT_VERSION,
  validateTenantSnapshotSourceAttestation,
  validateTenantSnapshotSemantics
} from "../src/domain/tenant-snapshot-semantics.mjs";

const tenantId = "00000000-0000-4000-8000-000000000001";
const roleId = "00000000-0000-4000-8000-000000000101";
const assignmentId = "00000000-0000-4000-8000-000000000102";
const principalId = "00000000-0000-4000-8000-000000000201";
const entraRoleId = "00000000-0000-4000-8000-000000000301";
const groupId = "42";
const now = "2026-07-17T12:00:00.000Z";

const wrap = (sourceKind, sourceId, payload) => ({ sourceId, sourceKind, capturedAt: now, rawRef: null, payload });

function completeSnapshot() {
  return {
    kind: "defender-rbac-tenant-snapshot",
    schemaVersion: "1.0.0",
    snapshotId: "00000000-0000-4000-8000-000000000901",
    capturedAt: now,
    publishedAt: now,
    status: "complete",
    contentHash: "sha256:test",
    producer: { name: "Test Collector", release: "1.0.0", normalizerVersion: "defender-beta@1" },
    tenant: { id: tenantId, displayName: "Example", verifiedDomains: ["example.invalid"] },
    requiredCollections: [
      "defenderRoleDefinitions",
      "defenderRoleAssignments",
      "defenderCustomAppScopes",
      "entraRoleDefinitions",
      "entraRoleAssignments",
      "principals",
      "groupMemberships",
      "devices",
      "deviceGroupObservations"
    ],
    sources: [
      { id: "defender", kind: "graph-defender", collections: ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes"], apiVersion: "beta", endpoint: "/roleManagement/defender", readOnly: true, status: "complete", startedAt: now, completedAt: now, pages: 1, retries: 0, requestIds: ["request-defender"], errors: [] },
      { id: "entra-role-definitions", kind: "graph-entra", collections: ["entraRoleDefinitions"], apiVersion: "v1.0", endpoint: "/roleManagement/directory/roleDefinitions", readOnly: true, status: "complete", startedAt: now, completedAt: now, pages: 1, retries: 0, requestIds: ["request-entra-role-definitions"], errors: [] },
      { id: "entra-role-assignments", kind: "graph-entra", collections: ["entraRoleAssignments"], apiVersion: "v1.0", endpoint: "/roleManagement/directory/roleAssignments", readOnly: true, status: "complete", startedAt: now, completedAt: now, pages: 1, retries: 0, requestIds: ["request-entra-role-assignments"], errors: [] },
      { id: "entra-principals", kind: "graph-entra", collections: ["principals"], apiVersion: "v1.0", endpoint: "/directoryObjects/getByIds", readOnly: true, status: "complete", startedAt: now, completedAt: now, pages: 1, retries: 0, requestIds: ["request-entra-principals"], errors: [] },
      { id: "entra-groups", kind: "graph-entra", collections: ["groupMemberships"], apiVersion: "v1.0", endpoint: "/groups", readOnly: true, status: "complete", startedAt: now, completedAt: now, pages: 1, retries: 0, requestIds: ["request-entra-groups"], errors: [] },
      { id: "machines", kind: "mde-machines", collections: ["devices", "deviceGroupObservations"], apiVersion: "v1", endpoint: "/api/machines", readOnly: true, status: "complete", startedAt: now, completedAt: now, pages: 1, retries: 0, requestIds: ["request-machines"], errors: [] }
    ],
    data: {
      defenderRoleDefinitions: [wrap("graph-defender", roleId, {
        id: roleId,
        tenantId,
        displayName: "Analyst",
        rolePermissions: [{ allowedResourceActions: ["microsoft.xdr/read"] }]
      })],
      defenderRoleAssignments: [wrap("graph-defender", assignmentId, {
        id: assignmentId,
        tenantId,
        roleDefinitionId: roleId,
        principalIds: [principalId],
        appScopeIds: ["/"]
      })],
      defenderCustomAppScopes: [],
      entraRoleDefinitions: [wrap("graph-entra", entraRoleId, { id: entraRoleId, tenantId, displayName: "Reader" })],
      entraRoleAssignments: [wrap("graph-entra", "entra-assignment", { id: "entra-assignment", roleDefinitionId: entraRoleId, principalId })],
      pimActiveInstances: [],
      pimEligibleInstances: [],
      principals: [wrap("graph-entra", principalId, { id: principalId, tenantId, displayName: "SOC" })],
      groupMemberships: [],
      devices: [wrap("mde-machines", "device-1", { id: "device-1", rbacGroupId: groupId })],
      deviceGroupObservations: [wrap("mde-machines", groupId, { id: groupId, name: "SOC devices", accessGroupIds: [principalId] })]
    }
  };
}

assert.equal(TENANT_SNAPSHOT_SEMANTICS_API_VERSION, "1.1.0");
assert.equal(TENANT_SNAPSHOT_SOURCE_CONTRACT_VERSION, "1.0.0");
assert.equal(TENANT_SNAPSHOT_SOURCE_CONTRACT.version, TENANT_SNAPSHOT_SOURCE_CONTRACT_VERSION);
assert.equal(TENANT_SNAPSHOT_SOURCE_CONTRACT.evidenceModel, "collector-attestation");
assert.equal(TENANT_SNAPSHOT_SOURCE_CONTRACT.httpMethodEvidence, false);
assert.equal(TENANT_SNAPSHOT_SOURCE_CONTRACT.sources["portal-evidence"].authorityCapable, false);
assert.deepEqual(Object.keys(TENANT_SNAPSHOT_SOURCE_CONTRACT.sources["graph-defender"].collections), [
  "defenderRoleDefinitions",
  "defenderRoleAssignments",
  "defenderCustomAppScopes"
]);
assert.deepEqual(Object.keys(TENANT_SNAPSHOT_SOURCE_CONTRACT.sources["graph-entra"].collections), [
  "entraRoleDefinitions",
  "entraRoleAssignments",
  "pimActiveInstances",
  "pimEligibleInstances",
  "principals",
  "groupMemberships"
]);
assert.ok(Object.isFrozen(TENANT_SNAPSHOT_SOURCE_CONTRACT.sources["graph-defender"].collections.defenderRoleDefinitions));
assert.equal(TENANT_SNAPSHOT_DATA_COLLECTIONS.length, 11);

const validSnapshot = completeSnapshot();
const validResult = validateTenantSnapshotSemantics(validSnapshot);
assert.equal(validResult.sourceContractVersion, TENANT_SNAPSHOT_SOURCE_CONTRACT_VERSION);
assert.equal(validResult.valid, true);
assert.equal(validResult.authoritative, true);
assert.deepEqual(validResult.authoritativeCollections, completeSnapshot().requiredCollections);
assert.deepEqual(validResult.counts, { error: 0, warning: 0, info: 0 });
assert.deepEqual(validResult.diagnostics, []);
assert.deepEqual(validSnapshot, completeSnapshot(), "semantic validation must not mutate the snapshot");

const absoluteDefenderAttestation = validateTenantSnapshotSourceAttestation({
  ...completeSnapshot().sources[0],
  collections: ["defenderRoleDefinitions"],
  endpoint: "https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions/"
});
assert.equal(absoluteDefenderAttestation.valid, true);
assert.deepEqual(absoluteDefenderAttestation.normalizedEndpoint, {
  origin: "https://graph.microsoft.com",
  path: "/rolemanagement/defender/roledefinitions",
  apiVersion: "beta"
});

const versionedRelativeDefenderAttestation = validateTenantSnapshotSourceAttestation({
  ...completeSnapshot().sources[0],
  collections: ["defenderRoleAssignments"],
  endpoint: "/beta/roleManagement/defender/roleAssignments"
});
assert.equal(versionedRelativeDefenderAttestation.valid, true, "versioned relative Microsoft Graph paths are normalized safely");

const absoluteEntraAttestation = validateTenantSnapshotSourceAttestation({
  ...completeSnapshot().sources[1],
  collections: ["entraRoleDefinitions"],
  apiVersion: "beta",
  endpoint: "https://graph.microsoft.com/beta/roleManagement/directory/roleDefinitions"
});
assert.equal(absoluteEntraAttestation.valid, true);

const portalAttestation = validateTenantSnapshotSourceAttestation({
  ...completeSnapshot().sources[0],
  kind: "portal-evidence",
  apiVersion: null,
  endpoint: null
});
assert.equal(portalAttestation.valid, true);
assert.equal(portalAttestation.authorityCapable, false, "portal evidence never gains deletion authority");

const untrustedGraphOrigin = completeSnapshot();
untrustedGraphOrigin.sources[0].endpoint = "https://example.invalid/beta/roleManagement/defender";
const untrustedGraphOriginResult = validateTenantSnapshotSemantics(untrustedGraphOrigin);
assert.equal(untrustedGraphOriginResult.valid, false);
assert.equal(untrustedGraphOriginResult.authoritative, false);
assert.ok(untrustedGraphOriginResult.diagnostics.some(item => item.code === "source-endpoint-untrusted-origin" && item.path === "/sources/0/endpoint"));
assert.ok(untrustedGraphOriginResult.authority.reasonCodes.includes("source-contract-untrusted"));

const unknownGraphEndpoint = completeSnapshot();
unknownGraphEndpoint.sources[0].endpoint = "/totally-unknown";
const unknownGraphEndpointResult = validateTenantSnapshotSemantics(unknownGraphEndpoint);
assert.equal(unknownGraphEndpointResult.authoritative, false);
assert.equal(unknownGraphEndpointResult.diagnostics.filter(item => item.code === "source-endpoint-collection-mismatch").length, 3);

const unknownGraphVersion = completeSnapshot();
unknownGraphVersion.sources[0].apiVersion = "v42.0";
const unknownGraphVersionResult = validateTenantSnapshotSemantics(unknownGraphVersion);
assert.equal(unknownGraphVersionResult.authoritative, false);
assert.ok(unknownGraphVersionResult.diagnostics.some(item => item.code === "source-api-version-unsupported"));

const unknownEndpointVersion = completeSnapshot();
unknownEndpointVersion.sources[0].endpoint = "https://graph.microsoft.com/v42.0/roleManagement/defender";
const unknownEndpointVersionResult = validateTenantSnapshotSemantics(unknownEndpointVersion);
assert.equal(unknownEndpointVersionResult.authoritative, false);
assert.ok(unknownEndpointVersionResult.diagnostics.some(item => item.code === "source-endpoint-api-version-unsupported"));

const endpointVersionMismatch = completeSnapshot();
endpointVersionMismatch.sources[0].endpoint = "https://graph.microsoft.com/v1.0/roleManagement/defender";
const endpointVersionMismatchResult = validateTenantSnapshotSemantics(endpointVersionMismatch);
assert.equal(endpointVersionMismatchResult.authoritative, false);
assert.ok(endpointVersionMismatchResult.diagnostics.some(item => item.code === "source-endpoint-api-version-mismatch"));

const endpointQueryManipulation = completeSnapshot();
endpointQueryManipulation.sources[0].endpoint = "https://graph.microsoft.com/beta/roleManagement/defender?$filter=id";
const endpointQueryManipulationResult = validateTenantSnapshotSemantics(endpointQueryManipulation);
assert.equal(endpointQueryManipulationResult.authoritative, false);
assert.ok(endpointQueryManipulationResult.diagnostics.some(item => item.code === "source-endpoint-query-or-fragment-forbidden"));

const encodedEndpointManipulation = completeSnapshot();
encodedEndpointManipulation.sources[0].endpoint = "/roleManagement/defender%3F$filter=id";
const encodedEndpointManipulationResult = validateTenantSnapshotSemantics(encodedEndpointManipulation);
assert.equal(encodedEndpointManipulationResult.authoritative, false);
assert.ok(encodedEndpointManipulationResult.diagnostics.some(item => item.code === "source-endpoint-encoding-forbidden"));

const collectionEndpointMismatch = completeSnapshot();
collectionEndpointMismatch.sources[0].endpoint = "/roleManagement/defender/roleDefinitions";
const collectionEndpointMismatchResult = validateTenantSnapshotSemantics(collectionEndpointMismatch);
assert.equal(collectionEndpointMismatchResult.authoritative, false);
assert.deepEqual(
  collectionEndpointMismatchResult.diagnostics
    .filter(item => item.code === "source-endpoint-collection-mismatch")
    .map(item => item.details.collection),
  ["defenderRoleAssignments", "defenderCustomAppScopes"]
);

const entraCollectionEndpointMismatch = completeSnapshot();
entraCollectionEndpointMismatch.sources[3].endpoint = "/roleManagement/directory";
const entraCollectionEndpointMismatchResult = validateTenantSnapshotSemantics(entraCollectionEndpointMismatch);
assert.equal(entraCollectionEndpointMismatchResult.authoritative, false);
assert.ok(entraCollectionEndpointMismatchResult.diagnostics.some(item => item.code === "source-endpoint-collection-mismatch" && item.details.collection === "principals"));

const duplicateSnapshot = completeSnapshot();
duplicateSnapshot.sources.push({ ...duplicateSnapshot.sources[0] });
duplicateSnapshot.data.defenderRoleDefinitions.push(structuredClone(duplicateSnapshot.data.defenderRoleDefinitions[0]));
duplicateSnapshot.data.defenderRoleDefinitions[0].payload.rolePermissions[0].allowedResourceActions.push("microsoft.xdr/read");
duplicateSnapshot.tenant.verifiedDomains.push("EXAMPLE.INVALID");
const duplicateResult = validateTenantSnapshotSemantics(duplicateSnapshot);
assert.equal(duplicateResult.valid, false);
assert.equal(duplicateResult.authoritative, false);
assert.ok(duplicateResult.diagnostics.some(item => item.code === "duplicate-source-id" && item.path === "/sources/6/id"));
assert.ok(duplicateResult.diagnostics.some(item => item.code === "duplicate-entity-source-id" && item.path === "/data/defenderRoleDefinitions/1/sourceId"));
assert.ok(duplicateResult.diagnostics.some(item => item.code === "duplicate-set-value" && item.path.endsWith("/allowedResourceActions/1")));
assert.ok(duplicateResult.diagnostics.some(item => item.code === "duplicate-set-value" && item.path === "/tenant/verifiedDomains/1"));

// The machine inventory and the portal may each describe a device group once.
const deviceGroupRecords = completeSnapshot();
const portalRecord = wrap("portal-evidence", groupId, { id: groupId, name: "SOC devices", rank: "" });
deviceGroupRecords.sources.push({ id: "portal", kind: "portal-evidence", collections: ["deviceGroupObservations"], apiVersion: null, endpoint: null, readOnly: true, status: "complete", startedAt: now, completedAt: now, pages: 0, retries: 0, requestIds: [], errors: [] });
deviceGroupRecords.data.deviceGroupObservations.push(portalRecord);
const duplicateRecords = () => validateTenantSnapshotSemantics(deviceGroupRecords).diagnostics.filter(item => item.code === "duplicate-entity-source-id").map(item => [item.path, item.message]);
assert.deepEqual(duplicateRecords(), []);
deviceGroupRecords.data.deviceGroupObservations.push(structuredClone(portalRecord));
assert.deepEqual(duplicateRecords(), [["/data/deviceGroupObservations/2/sourceId", "The stable ID 42 occurs more than once in deviceGroupObservations."]]);
deviceGroupRecords.data.deviceGroupObservations[2] = structuredClone(deviceGroupRecords.data.deviceGroupObservations[0]);
assert.equal(duplicateRecords().length, 1);

const brokenReferences = completeSnapshot();
brokenReferences.data.defenderRoleAssignments[0].payload.roleDefinitionId = "missing-role";
brokenReferences.data.defenderRoleAssignments[0].payload.principalIds = ["missing-principal"];
brokenReferences.data.entraRoleAssignments[0].payload.roleDefinitionId = "missing-entra-role";
brokenReferences.data.devices[0].payload.rbacGroupId = "missing-device-group";
brokenReferences.data.groupMemberships.push(wrap("graph-entra", "membership-1", { groupId: principalId, memberIds: ["missing-member"] }));
const brokenResult = validateTenantSnapshotSemantics(brokenReferences);
assert.equal(brokenResult.valid, false);
assert.equal(brokenResult.diagnostics.filter(item => item.code === "unresolved-reference").length, 5);
assert.deepEqual(
  brokenResult.diagnostics.filter(item => item.code === "unresolved-reference").map(item => item.details.relation).sort(),
  [
    "defenderRoleAssignment.principal",
    "defenderRoleAssignment.roleDefinition",
    "device.rbacGroupId",
    "entraRoleAssignment.roleDefinition",
    "groupMembership.memberIds"
  ]
);
assert.equal(
  brokenResult.diagnostics.filter(item => item.details?.relation?.endsWith(".roleDefinition")).every(item => item.severity === "warning"),
  true,
  "missing role definitions remain importable as review-required placeholder roles"
);

const inconsistentSnapshot = completeSnapshot();
inconsistentSnapshot.data.defenderRoleDefinitions[0].payload.tenantId = "00000000-0000-4000-8000-000000000099";
inconsistentSnapshot.data.defenderRoleDefinitions[0].sourceKind = "graph-entra";
inconsistentSnapshot.data.principals[0].sourceKind = "graph-groups";
const inconsistentResult = validateTenantSnapshotSemantics(inconsistentSnapshot);
assert.equal(inconsistentResult.valid, false);
assert.ok(inconsistentResult.diagnostics.some(item => item.code === "tenant-id-mismatch"));
assert.ok(inconsistentResult.diagnostics.some(item => item.code === "collection-source-kind-mismatch"));
assert.ok(inconsistentResult.diagnostics.some(item => item.code === "undeclared-entity-source-kind" && item.details.sourceKind === "graph-groups"));

const mismatchedIdentity = completeSnapshot();
mismatchedIdentity.data.defenderRoleDefinitions[0].sourceId = "different-role-id";
const mismatchedIdentityResult = validateTenantSnapshotSemantics(mismatchedIdentity);
assert.equal(mismatchedIdentityResult.valid, false);
assert.equal(mismatchedIdentityResult.authoritative, false);
assert.ok(mismatchedIdentityResult.diagnostics.some(item => item.code === "source-id-payload-id-mismatch" && item.severity === "error"));

const entityOutsideSnapshotWindow = completeSnapshot();
entityOutsideSnapshotWindow.data.defenderRoleDefinitions[0].capturedAt = "2030-01-01T00:00:00.000Z";
const entityOutsideSnapshotWindowResult = validateTenantSnapshotSemantics(entityOutsideSnapshotWindow);
assert.equal(entityOutsideSnapshotWindowResult.authoritative, false);
assert.ok(entityOutsideSnapshotWindowResult.diagnostics.some(item => item.code === "entity-captured-after-publication"));

const runtimeUnsupportedTimestamps = completeSnapshot();
runtimeUnsupportedTimestamps.capturedAt = "2016-12-31T23:59:60Z";
runtimeUnsupportedTimestamps.sources[0].startedAt = "2016-12-31T23:59:60Z";
runtimeUnsupportedTimestamps.data.defenderRoleDefinitions[0].capturedAt = "2016-12-31T23:59:60Z";
const runtimeUnsupportedTimestampResult = validateTenantSnapshotSemantics(runtimeUnsupportedTimestamps);
assert.equal(runtimeUnsupportedTimestampResult.valid, false, "schema-valid leap seconds must not bypass runtime ordering checks");
assert.deepEqual(
  runtimeUnsupportedTimestampResult.diagnostics
    .filter(item => item.code === "timestamp-runtime-unsupported")
    .map(item => item.path),
  [
    "/capturedAt",
    "/data/defenderRoleDefinitions/0/capturedAt",
    "/sources/0/startedAt"
  ]
);

const partialSnapshot = completeSnapshot();
partialSnapshot.status = "partial";
partialSnapshot.sources[1].status = "forbidden";
partialSnapshot.sources[1].completedAt = null;
partialSnapshot.data.defenderRoleAssignments[0].payload.principalIds = ["principal-hidden-by-partial-source"];
const partialResult = validateTenantSnapshotSemantics(partialSnapshot);
assert.equal(partialResult.valid, true, "dangling references in an explicitly partial snapshot remain review warnings");
assert.equal(partialResult.authoritative, false);
assert.deepEqual(partialResult.authoritativeCollections, []);
assert.ok(partialResult.diagnostics.some(item => item.code === "snapshot-non-authoritative"));
assert.ok(partialResult.diagnostics.some(item => item.code === "unresolved-reference" && item.severity === "warning"));
assert.deepEqual(partialResult.authority.reasonCodes, ["required-collections-uncovered", "snapshot-not-complete", "sources-incomplete"]);

const unsafeComplete = completeSnapshot();
unsafeComplete.sources[0].status = "failed";
unsafeComplete.sources[0].errors = [{ code: "timeout", message: "timeout" }];
const unsafeResult = validateTenantSnapshotSemantics(unsafeComplete);
assert.equal(unsafeResult.valid, false);
assert.equal(unsafeResult.authoritative, false);
assert.ok(unsafeResult.diagnostics.some(item => item.code === "complete-snapshot-has-incomplete-source"));

const missingCompletion = completeSnapshot();
missingCompletion.sources[0].completedAt = null;
missingCompletion.sources[1].errors = [{ code: "unexpected", message: "unexpected" }];
const missingCompletionResult = validateTenantSnapshotSemantics(missingCompletion);
assert.ok(missingCompletionResult.diagnostics.some(item => item.code === "complete-source-without-completion"));
assert.ok(missingCompletionResult.diagnostics.some(item => item.code === "complete-source-with-errors"));

const invalidRunWindow = completeSnapshot();
invalidRunWindow.sources[0].pages = 0;
invalidRunWindow.sources[1].startedAt = "2026-07-17T12:01:00.000Z";
invalidRunWindow.sources[1].completedAt = "2026-07-17T11:59:00.000Z";
const invalidRunWindowResult = validateTenantSnapshotSemantics(invalidRunWindow);
assert.equal(invalidRunWindowResult.valid, false);
assert.ok(invalidRunWindowResult.diagnostics.some(item => item.code === "complete-source-without-page"));
assert.ok(invalidRunWindowResult.diagnostics.some(item => item.code === "source-completed-before-started"));
assert.ok(invalidRunWindowResult.diagnostics.some(item => item.code === "source-started-after-published"));

const missingApiProvenance = completeSnapshot();
missingApiProvenance.sources[0].apiVersion = null;
missingApiProvenance.sources[0].endpoint = null;
const missingApiProvenanceResult = validateTenantSnapshotSemantics(missingApiProvenance);
assert.equal(missingApiProvenanceResult.authoritative, false);
assert.ok(missingApiProvenanceResult.diagnostics.some(item => item.code === "api-source-version-missing"));
assert.ok(missingApiProvenanceResult.diagnostics.some(item => item.code === "api-source-endpoint-missing"));

const noSources = completeSnapshot();
noSources.sources = [];
const noSourcesResult = validateTenantSnapshotSemantics(noSources);
assert.equal(noSourcesResult.authoritative, false);
assert.ok(noSourcesResult.diagnostics.some(item => item.code === "complete-snapshot-without-sources"));

const unpublishedComplete = completeSnapshot();
unpublishedComplete.publishedAt = null;
const unpublishedCompleteResult = validateTenantSnapshotSemantics(unpublishedComplete);
assert.equal(unpublishedCompleteResult.authoritative, false);
assert.ok(unpublishedCompleteResult.diagnostics.some(item => item.code === "complete-snapshot-without-publication"));

const defenderOnly = completeSnapshot();
defenderOnly.requiredCollections = ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes"];
defenderOnly.sources = [defenderOnly.sources[0]];
defenderOnly.data.defenderRoleDefinitions = [];
defenderOnly.data.defenderRoleAssignments = [];
for (const collection of TENANT_SNAPSHOT_DATA_COLLECTIONS.filter(collection => !collection.startsWith("defender"))) {
  defenderOnly.data[collection] = [];
}
const defenderOnlyResult = validateTenantSnapshotSemantics(defenderOnly);
assert.equal(defenderOnlyResult.authoritative, true);
assert.deepEqual(defenderOnlyResult.authoritativeCollections, defenderOnly.requiredCollections);
assert.equal(defenderOnlyResult.authoritativeCollections.includes("principals"), false);

const explicitlyScopedAuthority = completeSnapshot();
explicitlyScopedAuthority.requiredCollections = ["defenderRoleDefinitions", "defenderRoleAssignments", "defenderCustomAppScopes"];
const explicitlyScopedAuthorityResult = validateTenantSnapshotSemantics(explicitlyScopedAuthority);
assert.equal(explicitlyScopedAuthorityResult.authoritative, true);
assert.deepEqual(explicitlyScopedAuthorityResult.authoritativeCollections, explicitlyScopedAuthority.requiredCollections, "collected but unrequested collections must not gain authority");

const uncoveredRequiredCollection = structuredClone(defenderOnly);
uncoveredRequiredCollection.requiredCollections.push("principals");
const uncoveredRequiredResult = validateTenantSnapshotSemantics(uncoveredRequiredCollection);
assert.equal(uncoveredRequiredResult.authoritative, false);
assert.ok(uncoveredRequiredResult.diagnostics.some(item => item.code === "required-collection-uncovered"));

const portalEvidenceOnly = structuredClone(defenderOnly);
portalEvidenceOnly.sources[0] = {
  ...portalEvidenceOnly.sources[0],
  id: "portal-export",
  kind: "portal-evidence",
  pages: 0
};
const portalEvidenceOnlyResult = validateTenantSnapshotSemantics(portalEvidenceOnly);
assert.equal(portalEvidenceOnlyResult.authoritative, false, "portal evidence alone must never authorize removals");
assert.deepEqual(portalEvidenceOnlyResult.authoritativeCollections, []);
assert.ok(portalEvidenceOnlyResult.diagnostics.some(item => item.code === "required-collection-uncovered"));

const mixedPortalEvidence = completeSnapshot();
mixedPortalEvidence.sources.push({
  id: "portal-principals",
  kind: "portal-evidence",
  collections: ["principals"],
  apiVersion: null,
  endpoint: null,
  readOnly: true,
  status: "complete",
  startedAt: now,
  completedAt: now,
  pages: 0,
  retries: 0,
  requestIds: [],
  errors: []
});
mixedPortalEvidence.data.principals.push(wrap("portal-evidence", "portal-principal", { id: "portal-principal", displayName: "Portal only" }));
const mixedPortalEvidenceResult = validateTenantSnapshotSemantics(mixedPortalEvidence);
assert.equal(mixedPortalEvidenceResult.valid, false);
assert.equal(mixedPortalEvidenceResult.authoritative, false);
assert.deepEqual(mixedPortalEvidenceResult.authoritativeCollections, []);
assert.ok(mixedPortalEvidenceResult.diagnostics.some(item => item.code === "non-authoritative-entity-provenance" && item.severity === "error"));

const unknownScope = completeSnapshot();
unknownScope.data.defenderRoleAssignments[0].payload.appScopeIds = ["MicrosoftAddedWorkload"];
const unknownScopeResult = validateTenantSnapshotSemantics(unknownScope);
assert.equal(unknownScopeResult.valid, true, "new Microsoft app scopes are contract warnings, not destructive blockers");
assert.ok(unknownScopeResult.diagnostics.some(item => item.code === "unknown-app-scope" && item.severity === "warning"));

const additiveNestedFields = completeSnapshot();
additiveNestedFields.data.defenderRoleDefinitions[0].payload.microsoftAdded = {
  tenantId: "00000000-0000-4000-8000-000000000099",
  requestIds: ["same", "same"]
};
const additiveNestedResult = validateTenantSnapshotSemantics(additiveNestedFields);
assert.equal(additiveNestedResult.valid, true, "unknown nested provider fields must not inherit known-field semantic rules");

const blankKnownValues = completeSnapshot();
blankKnownValues.producer = { name: "   ", release: "\t", normalizerVersion: "\n" };
blankKnownValues.data.defenderRoleDefinitions[0].payload.id = "   ";
blankKnownValues.data.defenderRoleDefinitions[0].payload.rolePermissions[0].allowedResourceActions = ["   "];
const blankKnownValuesResult = validateTenantSnapshotSemantics(blankKnownValues);
assert.equal(blankKnownValuesResult.authoritative, false);
assert.equal(blankKnownValuesResult.diagnostics.filter(item => item.code === "producer-provenance-empty").length, 3);
assert.ok(blankKnownValuesResult.diagnostics.some(item => item.code === "empty-payload-id"));
assert.ok(blankKnownValuesResult.diagnostics.some(item => item.code === "empty-set-value"));

const emptyScopes = completeSnapshot();
emptyScopes.data.defenderRoleAssignments[0].payload.appScopeIds = [];
const emptyScopesResult = validateTenantSnapshotSemantics(emptyScopes);
assert.equal(emptyScopesResult.valid, false);
assert.ok(emptyScopesResult.diagnostics.some(item => item.code === "empty-app-scope-set" && item.severity === "error"));

const customScope = completeSnapshot();
customScope.data.defenderCustomAppScopes.push(wrap("graph-defender", "custom-scope-1", { id: "custom-scope-1", displayName: "EU" }));
customScope.data.defenderRoleAssignments[0].payload.appScopeIds = ["custom-scope-1"];
assert.equal(validateTenantSnapshotSemantics(customScope).diagnostics.some(item => item.code === "unknown-app-scope"), false);

const missingStructuredScope = completeSnapshot();
missingStructuredScope.data.defenderRoleAssignments[0].payload.appScopeIds = ["/MicrosoftDefenderForEndpoint/DeviceGroups/missing"];
const missingStructuredScopeResult = validateTenantSnapshotSemantics(missingStructuredScope);
assert.equal(missingStructuredScopeResult.valid, false);
assert.ok(missingStructuredScopeResult.diagnostics.some(item => item.code === "unresolved-reference" && item.details.relation === "defenderRoleAssignment.appScope"));

const deterministicFirst = validateTenantSnapshotSemantics(brokenReferences);
const deterministicSecond = validateTenantSnapshotSemantics(brokenReferences);
assert.deepEqual(deterministicFirst, deterministicSecond, "structured diagnostics must be deterministic");
const compareText = (left, right) => left < right ? -1 : left > right ? 1 : 0;
const severityOrder = { error:0, warning:1, info:2 };
const sortedDiagnostics = [...deterministicFirst.diagnostics].sort((left, right) => severityOrder[left.severity]-severityOrder[right.severity] || compareText(left.path, right.path) || compareText(left.code, right.code));
assert.deepEqual(
  deterministicFirst.diagnostics.map(item => `${item.severity}:${item.path}:${item.code}`),
  sortedDiagnostics.map(item => `${item.severity}:${item.path}:${item.code}`),
  "equal-severity diagnostics should remain path/code sorted"
);

console.log("tenant snapshot semantic validation tests ok");

import assert from "node:assert/strict";
import {
  materializeObservedSnapshot,
  registerTenantSnapshotDrift,
  TENANT_SNAPSHOT_DRIFT_API_VERSION
} from "../src/domain/tenant-snapshot-drift.mjs";
import { TENANT_SNAPSHOT_DATA_COLLECTIONS } from "../src/domain/tenant-snapshot-semantics.mjs";

const tenantId = "00000000-0000-4000-8000-000000000001";
const at1 = "2026-07-18T08:00:00.000Z";
const at2 = "2026-07-18T08:05:00.000Z";

const entity = (sourceId, capturedAt, payload, sourceKind = "graph-defender") => ({
  sourceId,
  sourceKind,
  capturedAt,
  rawRef: null,
  payload
});

function snapshot({ id, at, status = "complete" }) {
  const data = Object.fromEntries(TENANT_SNAPSHOT_DATA_COLLECTIONS.map(collection => [collection, []]));
  data.defenderRoleDefinitions = [entity("role-1", at, {
    id: "role-1",
    displayName: "Analyst",
    rolePermissions: [
      { allowedResourceActions: ["read", "triage"] },
      { allowedResourceActions: ["respond"] }
    ],
    microsoftSequence: ["first", "second"]
  })];
  data.principals = [entity("principal-1", at, { id: "principal-1", displayName: "SOC" }, "graph-entra")];
  return {
    kind: "defender-rbac-tenant-snapshot",
    schemaVersion: "1.0.0",
    snapshotId: id,
    capturedAt: at,
    publishedAt: at,
    status,
    contentHash: `sha256:${"1".repeat(64)}`,
    producer: {
      name: "collector",
      release: "1.0.0",
      normalizerVersion: "normalizer@1",
      contractFingerprint: `sha256:${"a".repeat(64)}`
    },
    tenant: { id: tenantId, displayName: "Example" },
    requiredCollections: ["defenderRoleDefinitions", "principals"],
    sources: [
      { id: "defender", kind: "graph-defender", collections: ["defenderRoleDefinitions", "defenderRoleAssignments"], apiVersion: "beta", endpoint: "/roles" },
      { id: "entra", kind: "graph-entra", collections: ["principals"], apiVersion: "v1.0", endpoint: "/users" }
    ],
    data
  };
}

assert.equal(TENANT_SNAPSHOT_DRIFT_API_VERSION, "1.1.0");

const baseline = snapshot({ id: "snapshot-1", at: at1 });
const first = registerTenantSnapshotDrift({
  previousSnapshot: null,
  currentSnapshot: baseline,
  authoritativeCollections: ["defenderRoleDefinitions", "principals"],
  observedAt: at1
});
assert.equal(first.baseline, true);
assert.equal(first.summary.total, 0, "initial collection establishes a baseline instead of emitting false additions");

const candidate = snapshot({ id: "snapshot-2", at: at2, status: "partial" });
candidate.schemaVersion = "2.0.0";
candidate.producer.release = "2.0.0";
candidate.producer.contractFingerprint = `sha256:${"b".repeat(64)}`;
candidate.sources[0].apiVersion = "beta-2";
candidate.data.defenderRoleDefinitions[0].rawRef = "new-volatile-ref";
candidate.data.defenderRoleDefinitions[0].payload.displayName = "Senior Analyst";
candidate.data.defenderRoleDefinitions[0].payload.rolePermissions.reverse();
candidate.data.defenderRoleDefinitions[0].payload.rolePermissions[1].allowedResourceActions.reverse();
candidate.data.defenderRoleDefinitions[0].payload.microsoftAdded = { enabled: true };
candidate.data.defenderRoleDefinitions.push(entity("role-2", at2, { id: "role-2", displayName: "Responder" }));
candidate.data.principals = [];

const partialDrift = registerTenantSnapshotDrift({
  previousSnapshot: baseline,
  currentSnapshot: candidate,
  authoritativeCollections: ["defenderRoleDefinitions"],
  observedAt: at2
});
assert.equal(partialDrift.baseline, false);
assert.deepEqual(partialDrift.summary.tenant, { added: 1, updated: 1, removed: 0 });
assert.equal(partialDrift.summary.suppressedRemovals, 1);
assert.equal(partialDrift.suppressed[0].entityId, "principal-1");
assert.equal(partialDrift.suppressed[0].reason, "collection-not-authoritative");
assert.equal(partialDrift.categories.tenant.some(change => change.type === "removed"), false);
assert.deepEqual(
  partialDrift.categories.tenant.find(change => change.entityId === "role-1").changedPaths,
  ["/displayName"],
  "capture metadata, reordered known sets and provider-shape additions must not inflate tenant value drift"
);
assert.equal(partialDrift.categories.collector.length, 1);
assert.equal(partialDrift.categories.collector[0].classification, "collector-contract");
assert.equal(partialDrift.categories.api.length, 3);
assert.ok(partialDrift.categories.api.some(change => change.classification === "api-contract"));
assert.deepEqual(
  partialDrift.categories.api.filter(change => change.classification === "provider-shape").map(change => change.type),
  ["shape-added", "shape-added"],
  "an additive provider object and its nested member must be recorded as provider shape drift"
);
assert.equal(partialDrift.categories.schema.length, 2);
assert.ok(partialDrift.categories.schema.every(change => change.classification === "schema-contract"));
assert.equal(partialDrift.hasTenantDrift, true);
assert.equal(partialDrift.hasContractDrift, true);
assert.deepEqual(
  partialDrift,
  registerTenantSnapshotDrift({
    previousSnapshot: baseline,
    currentSnapshot: candidate,
    authoritativeCollections: ["defenderRoleDefinitions"],
    observedAt: at2
  }),
  "the same inputs must yield byte-for-byte stable drift data"
);

const unknownArrayReordered = structuredClone(baseline);
unknownArrayReordered.snapshotId = "snapshot-array-order";
unknownArrayReordered.data.defenderRoleDefinitions[0].capturedAt = at2;
unknownArrayReordered.data.defenderRoleDefinitions[0].payload.microsoftSequence.reverse();
const unknownArrayDrift = registerTenantSnapshotDrift({
  previousSnapshot: baseline,
  currentSnapshot: unknownArrayReordered,
  authoritativeCollections: ["defenderRoleDefinitions", "principals"],
  observedAt: at2
});
assert.deepEqual(unknownArrayDrift.categories.tenant[0].changedPaths, ["/microsoftSequence"]);
assert.equal(unknownArrayDrift.categories.api.length, 0, "array ordering changes values, not provider types");

const knownSetsReordered = structuredClone(baseline);
knownSetsReordered.snapshotId = "snapshot-known-set-order";
knownSetsReordered.requiredCollections.reverse();
knownSetsReordered.sources[0].collections.reverse();
knownSetsReordered.data.defenderRoleDefinitions[0].payload.rolePermissions.reverse();
knownSetsReordered.data.defenderRoleDefinitions[0].payload.rolePermissions[1].allowedResourceActions.reverse();
const knownSetDrift = registerTenantSnapshotDrift({
  previousSnapshot: baseline,
  currentSnapshot: knownSetsReordered,
  authoritativeCollections: ["defenderRoleDefinitions", "principals"],
  observedAt: at2
});
assert.equal(knownSetDrift.summary.total, 0, "known set arrays must remain order-independent across entity, source and envelope contracts");

const providerOnly = structuredClone(baseline);
providerOnly.snapshotId = "snapshot-provider-extension";
providerOnly.data.defenderRoleDefinitions[0].payload.providerExtension = { mode: "preview" };
const providerOnlyDrift = registerTenantSnapshotDrift({
  previousSnapshot: baseline,
  currentSnapshot: providerOnly,
  authoritativeCollections: ["defenderRoleDefinitions", "principals"],
  observedAt: at2
});
assert.equal(providerOnlyDrift.summary.tenant.updated, 0, "a provider shape addition is not double-counted as tenant entity drift");
assert.ok(providerOnlyDrift.categories.api.some(change => change.classification === "provider-shape"));

const nestedProviderOnly = structuredClone(baseline);
nestedProviderOnly.snapshotId = "snapshot-nested-provider-extension";
nestedProviderOnly.data.defenderRoleDefinitions[0].payload.rolePermissions[0].microsoftAdded = { mode: "preview" };
const nestedProviderOnlyDrift = registerTenantSnapshotDrift({
  previousSnapshot: baseline,
  currentSnapshot: nestedProviderOnly,
  authoritativeCollections: ["defenderRoleDefinitions", "principals"],
  observedAt: at2
});
assert.equal(nestedProviderOnlyDrift.summary.tenant.updated, 0, "a nested provider field inside a known object array is contract drift only");
assert.ok(nestedProviderOnlyDrift.categories.api.some(change => change.path.endsWith("/rolePermissions/*/microsoftAdded")));

const providerFieldReordersKnownSet = structuredClone(baseline);
providerFieldReordersKnownSet.snapshotId = "snapshot-provider-field-reorders-known-set";
providerFieldReordersKnownSet.data.defenderRoleDefinitions[0].payload.rolePermissions = [
  { allowedResourceActions: ["z-last"] },
  { allowedResourceActions: ["a-first"] }
];
const providerFieldReordersKnownSetAfter = structuredClone(providerFieldReordersKnownSet);
providerFieldReordersKnownSetAfter.snapshotId = "snapshot-provider-field-reorders-known-set-after";
providerFieldReordersKnownSetAfter.data.defenderRoleDefinitions[0].payload.rolePermissions[0].aaaProviderField = true;
const providerFieldReordersKnownSetDrift = registerTenantSnapshotDrift({
  previousSnapshot: providerFieldReordersKnownSet,
  currentSnapshot: providerFieldReordersKnownSetAfter,
  authoritativeCollections: ["defenderRoleDefinitions"],
  observedAt: at2
});
assert.equal(
  providerFieldReordersKnownSetDrift.summary.tenant.updated,
  0,
  "a shape-only field must not become tenant drift merely because it changes canonical ordering within a known object set"
);
assert.ok(providerFieldReordersKnownSetDrift.categories.api.some(change => change.path.endsWith("/rolePermissions/*/aaaProviderField")));

const nestedProviderAndTenant = structuredClone(nestedProviderOnly);
nestedProviderAndTenant.snapshotId = "snapshot-nested-provider-and-tenant";
nestedProviderAndTenant.data.defenderRoleDefinitions[0].payload.rolePermissions[0].allowedResourceActions[0] = "manage";
const nestedProviderAndTenantDrift = registerTenantSnapshotDrift({
  previousSnapshot: baseline,
  currentSnapshot: nestedProviderAndTenant,
  authoritativeCollections: ["defenderRoleDefinitions", "principals"],
  observedAt: at2
});
assert.equal(nestedProviderAndTenantDrift.summary.tenant.updated, 1, "a real permission value change must remain tenant drift beside the shape change");
assert.deepEqual(
  nestedProviderAndTenantDrift.categories.tenant[0].changedPaths,
  ["/rolePermissions/0/allowedResourceActions/0"]
);
assert.ok(nestedProviderAndTenantDrift.categories.api.some(change => change.path.endsWith("/rolePermissions/*/microsoftAdded")));

const redistributedShapeBefore = structuredClone(baseline);
redistributedShapeBefore.snapshotId = "snapshot-redistributed-shape-before";
redistributedShapeBefore.data.defenderRoleDefinitions = [
  entity("shape-role-a", at1, { id: "shape-role-a", displayName: "A", rolePermissions: [], providerValue: "preview" }),
  entity("shape-role-b", at1, { id: "shape-role-b", displayName: "B", rolePermissions: [], providerValue: 7 }),
  entity("shape-role-c", at1, { id: "shape-role-c", displayName: "C", rolePermissions: [] })
];
const redistributedShapeAfter = structuredClone(redistributedShapeBefore);
redistributedShapeAfter.snapshotId = "snapshot-redistributed-shape-after";
delete redistributedShapeAfter.data.defenderRoleDefinitions[0].payload.providerValue;
redistributedShapeAfter.data.defenderRoleDefinitions[2].payload.providerValue = "preview";
const redistributedShapeDrift = registerTenantSnapshotDrift({
  previousSnapshot: redistributedShapeBefore,
  currentSnapshot: redistributedShapeAfter,
  authoritativeCollections: ["defenderRoleDefinitions"],
  observedAt: at2
});
assert.equal(redistributedShapeDrift.summary.tenant.updated, 0, "field presence drift must not be counted as a business value update");
assert.deepEqual(
  redistributedShapeDrift.categories.api
    .filter(change => change.path.endsWith("/providerValue"))
    .map(change => [change.entityId, change.type]),
  [["shape-role-a", "shape-removed"], ["shape-role-c", "shape-added"]],
  "per-entity evidence must expose a field moving between entities even when the collection-wide shape is unchanged"
);
assert.ok(redistributedShapeDrift.categories.api.every(change => change.evidenceBasis === "matched-stable-entity"));

const mixedTypesAfter = structuredClone(redistributedShapeBefore);
mixedTypesAfter.snapshotId = "snapshot-mixed-types-after";
mixedTypesAfter.data.defenderRoleDefinitions[0].payload.providerValue = 7;
mixedTypesAfter.data.defenderRoleDefinitions[1].payload.providerValue = "preview";
const mixedTypeDrift = registerTenantSnapshotDrift({
  previousSnapshot: redistributedShapeBefore,
  currentSnapshot: mixedTypesAfter,
  authoritativeCollections: ["defenderRoleDefinitions"],
  observedAt: at2
});
assert.equal(mixedTypeDrift.summary.tenant.updated, 0, "provider type transitions are contract drift, not tenant value drift");
assert.deepEqual(
  mixedTypeDrift.categories.api
    .filter(change => change.path.endsWith("/providerValue"))
    .map(change => [change.entityId, change.type, change.beforeValue.types, change.afterValue.types]),
  [
    ["shape-role-a", "shape-type-changed", ["string"], ["number"]],
    ["shape-role-b", "shape-type-changed", ["number"], ["string"]]
  ],
  "mixed collection-wide types must not hide type changes on individual stable entities"
);

const partialNestedFieldBefore = structuredClone(baseline);
partialNestedFieldBefore.snapshotId = "snapshot-partial-nested-field-before";
for (const permission of partialNestedFieldBefore.data.defenderRoleDefinitions[0].payload.rolePermissions) {
  permission.microsoftOptional = true;
}
const partialNestedFieldAfter = structuredClone(partialNestedFieldBefore);
partialNestedFieldAfter.snapshotId = "snapshot-partial-nested-field-after";
delete partialNestedFieldAfter.data.defenderRoleDefinitions[0].payload.rolePermissions[1].microsoftOptional;
const partialNestedFieldDrift = registerTenantSnapshotDrift({
  previousSnapshot: partialNestedFieldBefore,
  currentSnapshot: partialNestedFieldAfter,
  authoritativeCollections: ["defenderRoleDefinitions"],
  observedAt: at2
});
assert.equal(partialNestedFieldDrift.summary.tenant.updated, 0);
const presenceChange = partialNestedFieldDrift.categories.api.find(change => change.path.endsWith("/rolePermissions/*/microsoftOptional"));
assert.equal(presenceChange?.type, "shape-presence-changed", "a field disappearing from only one nested object must remain visible");
assert.equal(presenceChange?.beforeValue.presence.ratio, "1/1");
assert.equal(presenceChange?.afterValue.presence.ratio, "1/2");

const entityTurnoverBefore = structuredClone(baseline);
entityTurnoverBefore.snapshotId = "snapshot-entity-turnover-before";
entityTurnoverBefore.data.defenderRoleDefinitions.push(entity(
  "removed-role",
  at1,
  { id: "removed-role", displayName: "Removed", rolePermissions: [], removedProviderShape: { enabled: true } }
));
const entityTurnoverAfter = structuredClone(baseline);
entityTurnoverAfter.snapshotId = "snapshot-entity-turnover-after";
entityTurnoverAfter.data.defenderRoleDefinitions.push(entity(
  "added-role",
  at2,
  { id: "added-role", displayName: "Added", rolePermissions: [], addedProviderShape: { enabled: true } }
));
const entityTurnoverDrift = registerTenantSnapshotDrift({
  previousSnapshot: entityTurnoverBefore,
  currentSnapshot: entityTurnoverAfter,
  authoritativeCollections: ["defenderRoleDefinitions"],
  observedAt: at2
});
assert.deepEqual(entityTurnoverDrift.summary.tenant, { added: 1, updated: 0, removed: 1 });
assert.equal(entityTurnoverDrift.categories.api.length, 0, "new and removed entities must not manufacture provider-shape events");

const extensionSetLikeNameBefore = structuredClone(baseline);
extensionSetLikeNameBefore.snapshotId = "snapshot-extension-set-like-name-before";
extensionSetLikeNameBefore.data.defenderRoleDefinitions[0].payload.vendorExtension = {
  principalIds: ["vendor-first", "vendor-second"]
};
const extensionSetLikeNameAfter = structuredClone(extensionSetLikeNameBefore);
extensionSetLikeNameAfter.snapshotId = "snapshot-extension-set-like-name-after";
extensionSetLikeNameAfter.data.defenderRoleDefinitions[0].payload.vendorExtension.principalIds.reverse();
const extensionSetLikeNameDrift = registerTenantSnapshotDrift({
  previousSnapshot: extensionSetLikeNameBefore,
  currentSnapshot: extensionSetLikeNameAfter,
  authoritativeCollections: ["defenderRoleDefinitions"],
  observedAt: at2
});
assert.deepEqual(
  extensionSetLikeNameDrift.categories.tenant[0].changedPaths,
  ["/vendorExtension/principalIds"],
  "a known leaf name under an unknown extension remains order-sensitive because its full pointer is not a known set"
);
assert.equal(extensionSetLikeNameDrift.categories.api.length, 0);

const assignmentSetsBefore = structuredClone(baseline);
assignmentSetsBefore.snapshotId = "snapshot-assignment-sets-before";
assignmentSetsBefore.data.defenderRoleAssignments = [entity("assignment-1", at1, {
  id: "assignment-1",
  roleDefinitionId: "role-1",
  principalIds: ["principal-1", "principal-2"],
  appScopeIds: ["/", "Mde"]
})];
const assignmentSetsAfter = structuredClone(assignmentSetsBefore);
assignmentSetsAfter.snapshotId = "snapshot-assignment-sets-after";
assignmentSetsAfter.data.defenderRoleAssignments[0].payload.principalIds.reverse();
assignmentSetsAfter.data.defenderRoleAssignments[0].payload.appScopeIds.reverse();
const assignmentSetDrift = registerTenantSnapshotDrift({
  previousSnapshot: assignmentSetsBefore,
  currentSnapshot: assignmentSetsAfter,
  authoritativeCollections: ["defenderRoleAssignments"],
  observedAt: at2
});
assert.equal(assignmentSetDrift.summary.total, 0, "known assignment sets remain order-independent at their exact collection paths");

const opaqueBefore = structuredClone(baseline);
opaqueBefore.data.defenderRoleDefinitions = [entity(
  "ABCDEFAB-CDEF-0DEF-CDEF-ABCDEFABCDEF",
  at1,
  { id: "ABCDEFAB-CDEF-0DEF-CDEF-ABCDEFABCDEF", displayName: "Opaque" }
)];
const opaqueAfter = structuredClone(opaqueBefore);
opaqueAfter.snapshotId = "snapshot-opaque-case";
opaqueAfter.data.defenderRoleDefinitions[0].sourceId = "abcdefab-cdef-0def-cdef-abcdefabcdef";
opaqueAfter.data.defenderRoleDefinitions[0].payload.id = "abcdefab-cdef-0def-cdef-abcdefabcdef";
const opaqueDrift = registerTenantSnapshotDrift({
  previousSnapshot: opaqueBefore,
  currentSnapshot: opaqueAfter,
  authoritativeCollections: ["defenderRoleDefinitions"],
  observedAt: at2
});
assert.deepEqual(
  opaqueDrift.categories.tenant.filter(change => change.collection === "defenderRoleDefinitions").map(change => change.type).sort(),
  ["added", "removed"],
  "opaque non-UUID identifiers remain case-sensitive"
);

const observedPartial = materializeObservedSnapshot(
  baseline,
  candidate,
  ["defenderRoleDefinitions"]
);
assert.deepEqual(
  observedPartial.data.principals.map(item => item.sourceId),
  ["principal-1"],
  "a partial collection retains entities from the last observed complete state"
);
assert.deepEqual(observedPartial.data.defenderRoleDefinitions.map(item => item.sourceId), ["role-1", "role-2"]);

const recovered = structuredClone(candidate);
recovered.snapshotId = "snapshot-3";
recovered.status = "complete";
const recoveryDrift = registerTenantSnapshotDrift({
  previousSnapshot: observedPartial,
  currentSnapshot: recovered,
  authoritativeCollections: ["defenderRoleDefinitions", "principals"],
  observedAt: "2026-07-18T08:06:00.000Z"
});
assert.deepEqual(recoveryDrift.summary.tenant, { added: 0, updated: 0, removed: 1 });
assert.equal(recoveryDrift.categories.tenant[0].entityId, "principal-1");

console.log("tenant snapshot drift tests ok");

// The machine record and the portal record of one device group share an ID but
// are two records: each is compared with its own predecessor.
{
  const withGroups = (options, rank) => {
    const value = snapshot(options);
    value.data.deviceGroupObservations = [
      entity("7", options.at, { id: "7", rbacGroupName: "Servers" }, "mde-machines"),
      entity("7", options.at, { id: "7", name: "Servers", rank }, "portal-evidence")
    ];
    return value;
  };
  const drift = registerTenantSnapshotDrift({
    previousSnapshot: withGroups({ id: "groups-1", at: at1 }, "1"),
    currentSnapshot: withGroups({ id: "groups-2", at: at2 }, "2"),
    authoritativeCollections: [],
    observedAt: at2
  });
  assert.deepEqual(
    drift.categories.tenant.map(change => [change.type, change.collection, change.entityId, change.changedPaths]),
    [["updated", "deviceGroupObservations", "7", ["/rank"]]]
  );
}

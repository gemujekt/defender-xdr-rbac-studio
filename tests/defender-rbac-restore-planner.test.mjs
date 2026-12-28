import assert from "node:assert/strict";

import {
  DEFENDER_RBAC_RESTORE_AUTHORITY_COLLECTIONS,
  DEFENDER_RBAC_RESTORE_PLANNER_API_VERSION,
  DEFENDER_RBAC_RESTORE_WRITE_CONTRACT,
  DOCUMENTED_DEFENDER_RBAC_API_CAPABILITIES,
  planDefenderRbacRestore
} from "../src/domain/defender-rbac-restore-planner.mjs";
import { validateTenantSnapshotDocument } from "../src/infrastructure/importers/tenant-snapshot-validation.mjs";
import {
  verifyTenantSnapshotContentHash,
  withRecomputedTenantSnapshotContentHash
} from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const tenantId = "11111111-1111-4111-8111-111111111111";
const otherTenantId = "11111111-1111-4111-8111-111111111199";
const roleId = "22222222-2222-4222-8222-222222222222";
const assignmentId = "33333333-3333-4333-8333-333333333333";
const principalId = "44444444-4444-4444-8444-444444444444";
const customScopeId = "/MicrosoftDefenderForEndpoint/DeviceGroups/55555555-5555-4555-8555-555555555555";
const unstructuredScopeId = "custom-scope-alpha";
const capturedAt = "2026-07-18T08:00:00.000Z";
const contractFingerprint = `sha256:${"c".repeat(64)}`;

const wrap = (sourceKind, sourceId, payload) => ({
  sourceId,
  sourceKind,
  capturedAt,
  rawRef: null,
  payload
});

const customRole = (description = "Desired permissions") => wrap("graph-defender", roleId, {
  id: roleId,
  displayName: "SOC Responder",
  description,
  isBuiltIn: false,
  rolePermissions: [{
    allowedResourceActions: [
      "microsoft.xdr/secops/securitydata/alerts/manage",
      "microsoft.xdr/secops/securitydata/securitydata-basic/read"
    ],
    excludedResourceActions: []
  }]
});

const assignment = (appScopeIds = ["/"], principals = [principalId]) => wrap("graph-defender", assignmentId, {
  id: assignmentId,
  displayName: "SOC responders",
  description: "Restore fixture",
  roleDefinitionId: roleId,
  principalIds: principals,
  appScopeIds
});

const customScope = (displayName = "EU devices", id = customScopeId) => wrap("graph-defender", id, {
  id,
  type: "DeviceGroup",
  displayName
});

function snapshot({
  id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
  hashCharacter = "a",
  tenant = tenantId,
  status = "complete",
  defenderSourceStatus = "complete",
  roles = [customRole()],
  assignments = [assignment()],
  scopes = [],
  principals = [wrap("graph-entra", principalId, { id: principalId, displayName: "SG-XDR-SOC" })],
  normalizerVersion = "defender-beta@1",
  producerContractFingerprint = contractFingerprint,
  requiredCollections = [
    "defenderRoleDefinitions",
    "defenderRoleAssignments",
    "defenderCustomAppScopes",
    "principals"
  ]
} = {}) {
  return withRecomputedTenantSnapshotContentHash({
    kind: "defender-rbac-tenant-snapshot",
    schemaVersion: "1.0.0",
    snapshotId: id,
    capturedAt,
    publishedAt: "2026-07-18T08:00:05.000Z",
    status,
    contentHash: `sha256:${hashCharacter.repeat(64)}`,
    producer: {
      name: "Restore planner test collector",
      release: "1.0.0",
      normalizerVersion,
      ...(typeof producerContractFingerprint === "string" ? { contractFingerprint: producerContractFingerprint } : {})
    },
    tenant: {
      id: tenant,
      displayName: "Contoso test tenant",
      verifiedDomains: ["contoso.example"]
    },
    requiredCollections,
    sources: [
      {
        id: "defender-rbac",
        kind: "graph-defender",
        collections: [
          "defenderRoleDefinitions",
          "defenderRoleAssignments",
          "defenderCustomAppScopes"
        ],
        apiVersion: "beta",
        endpoint: "/roleManagement/defender",
        readOnly: true,
        status: defenderSourceStatus,
        startedAt: "2026-07-18T07:59:55.000Z",
        completedAt: "2026-07-18T08:00:04.000Z",
        pages: 1,
        retries: 0,
        requestIds: ["request-defender"],
        errors: []
      },
      {
        id: "entra-principals",
        kind: "graph-entra",
        collections: ["principals"],
        apiVersion: "v1.0",
        endpoint: "/directoryObjects/getByIds",
        readOnly: true,
        status: "complete",
        startedAt: "2026-07-18T07:59:56.000Z",
        completedAt: "2026-07-18T08:00:03.000Z",
        pages: 1,
        retries: 0,
        requestIds: ["request-entra"],
        errors: []
      }
    ],
    data: {
      defenderRoleDefinitions: roles,
      defenderRoleAssignments: assignments,
      defenderCustomAppScopes: scopes,
      entraRoleDefinitions: [],
      entraRoleAssignments: [],
      pimActiveInstances: [],
      pimEligibleInstances: [],
      principals,
      groupMemberships: [],
      devices: [],
      deviceGroupObservations: []
    }
  });
}

function retimeSnapshot(source, { captured, published, started, completed }) {
  const result = structuredClone(source);
  result.capturedAt = captured;
  result.publishedAt = published;
  for (const sourceRun of result.sources) {
    sourceRun.startedAt = started;
    sourceRun.completedAt = completed;
  }
  for (const collection of Object.values(result.data)) {
    if (!Array.isArray(collection)) continue;
    for (const entity of collection) entity.capturedAt = captured;
  }
  return withRecomputedTenantSnapshotContentHash(result);
}

function verifiedPlan(backupSnapshot, currentSnapshot, options = {}) {
  const backupValidation = validateTenantSnapshotDocument(backupSnapshot);
  const currentValidation = validateTenantSnapshotDocument(currentSnapshot);
  const currentHashVerification = verifyTenantSnapshotContentHash(currentSnapshot);
  assert.equal(backupValidation.valid, true, JSON.stringify(backupValidation.diagnostics, null, 2));
  assert.equal(currentValidation.valid, true, JSON.stringify(currentValidation.diagnostics, null, 2));
  return planDefenderRbacRestore({
    backupSnapshot,
    currentSnapshot,
    backupVerification: {
      verified: true,
      valid: true,
      authentic: true,
      trusted: true,
      contentHashValid: true,
      snapshotValid: true,
      authoritative: true,
      method: "detached-jws-test-verifier",
      keyId: "fixture-key-1",
      snapshotId: backupSnapshot.snapshotId,
      contentHash: backupSnapshot.contentHash
    },
    backupValidation,
    currentValidation,
    currentIntegrity: {
      ...currentHashVerification,
      snapshotId: currentSnapshot.snapshotId,
      contentHash: currentSnapshot.contentHash
    },
    expectedContractFingerprint: contractFingerprint,
    ...options
  });
}

assert.equal(DEFENDER_RBAC_RESTORE_PLANNER_API_VERSION, "1.0.0");
assert.deepEqual(DEFENDER_RBAC_RESTORE_AUTHORITY_COLLECTIONS, [
  "defenderRoleDefinitions",
  "defenderRoleAssignments",
  "defenderCustomAppScopes",
  "principals"
]);
assert.equal(DEFENDER_RBAC_RESTORE_WRITE_CONTRACT.version, "1.0.0");
assert.deepEqual(DEFENDER_RBAC_RESTORE_WRITE_CONTRACT.roleDefinition.payloadFields, [
  "id", "displayName", "description", "isBuiltIn", "rolePermissions"
]);
assert.deepEqual(DOCUMENTED_DEFENDER_RBAC_API_CAPABILITIES.roleDefinitions, {
  create: true,
  update: false,
  delete: true
});
assert.deepEqual(DOCUMENTED_DEFENDER_RBAC_API_CAPABILITIES.roleAssignments, {
  create: true,
  update: false,
  delete: true
});
assert.deepEqual(DOCUMENTED_DEFENDER_RBAC_API_CAPABILITIES.customAppScopes, {
  create: false,
  update: false,
  delete: false
});

const backup = snapshot();
const current = snapshot({
  id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2",
  hashCharacter: "b"
});
const backupBefore = structuredClone(backup);
const currentBefore = structuredClone(current);
const noopPlan = verifiedPlan(backup, current);
assert.equal(noopPlan.kind, "defender-rbac-restore-dry-run");
assert.equal(noopPlan.mode, "read-only");
assert.equal(noopPlan.dryRun, true);
assert.equal(noopPlan.writeImplemented, false);
assert.equal(noopPlan.valid, true);
assert.equal(noopPlan.restorable, true);
assert.deepEqual(noopPlan.summary.byAction, { create: 0, delete: 0, recreate: 0, noop: 2 });
assert.equal(noopPlan.approval.status, "not-required");
assert.deepEqual(noopPlan.executionOrder, []);
assert.deepEqual(backup, backupBefore, "the planner must not mutate the trusted backup");
assert.deepEqual(current, currentBefore, "the planner must not mutate current tenant state");

// An unwanted permission change requires assignment removal, role recreation,
// and assignment recreation in a deterministic dependency order.
const driftedCurrent = snapshot({
  id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb3",
  hashCharacter: "c",
  roles: [customRole("Unwanted tenant-side change")]
});
const driftPlan = verifiedPlan(backup, driftedCurrent);
assert.equal(driftPlan.restorable, true);
assert.equal(driftPlan.approval.status, "required");
assert.equal(driftPlan.risk.level, "critical");
assert.deepEqual(driftPlan.summary.byAction, { create: 0, delete: 0, recreate: 2, noop: 0 });
const driftRole = driftPlan.operations.find(operation => operation.resourceType === "role-definition");
const driftAssignment = driftPlan.operations.find(operation => operation.resourceType === "role-assignment");
assert.equal(driftRole.action, "recreate");
assert.equal(driftAssignment.action, "recreate");
assert.equal(driftAssignment.roleDefinitionIdBinding.kind, "planned-result");
assert.equal(
  driftAssignment.roleDefinitionIdBinding.symbolicRef,
  `result:${driftRole.id}:roleDefinitionId`,
  "assignments must bind to the role ID returned by the future create call"
);
assert.deepEqual(driftPlan.executionOrder.map(step => [step.phase, step.resourceType, step.action]), [
  [10, "role-assignment", "delete"],
  [20, "role-definition", "delete"],
  [30, "role-definition", "create"],
  [40, "role-assignment", "create"]
]);
assert.deepEqual(driftPlan.executionOrder[1].dependsOn, [driftPlan.executionOrder[0].id]);
assert.deepEqual(driftPlan.executionOrder[2].dependsOn, [driftPlan.executionOrder[1].id]);
assert.deepEqual(driftPlan.executionOrder[3].dependsOn, [
  driftPlan.executionOrder[0].id,
  driftPlan.executionOrder[2].id
].sort());
assert.deepEqual(verifiedPlan(backup, driftedCurrent), driftPlan, "the same inputs must produce byte-stable plan data");

// Create and delete are explicit plan actions, with assignments ordered around
// their role definitions.
const emptyCurrent = snapshot({
  id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb4",
  hashCharacter: "d",
  roles: [],
  assignments: []
});
const createPlan = verifiedPlan(backup, emptyCurrent);
assert.deepEqual(createPlan.summary.byAction, { create: 2, delete: 0, recreate: 0, noop: 0 });
assert.deepEqual(createPlan.executionOrder.map(step => step.resourceType), ["role-definition", "role-assignment"]);
assert.equal(createPlan.operations.find(operation => operation.resourceType === "role-definition").produces.length, 1);

const emptyBackup = snapshot({ roles: [], assignments: [] });
const deletePlan = verifiedPlan(emptyBackup, current);
assert.deepEqual(deletePlan.summary.byAction, { create: 0, delete: 2, recreate: 0, noop: 0 });
assert.deepEqual(deletePlan.executionOrder.map(step => step.resourceType), ["role-assignment", "role-definition"]);

// Authority failures stop diff calculation entirely.
const partialCurrent = snapshot({
  id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb5",
  hashCharacter: "e",
  status: "partial",
  defenderSourceStatus: "partial"
});
const partialPlan = verifiedPlan(backup, partialCurrent);
assert.equal(partialPlan.valid, false);
assert.equal(partialPlan.restorable, false);
assert.deepEqual(partialPlan.operations, []);
assert.ok(partialPlan.blockers.some(blocker => blocker.code === "current-authority-insufficient"));

const principalAuthorityMissingCurrent = snapshot({
  id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbb105",
  hashCharacter: "7",
  requiredCollections: [
    "defenderRoleDefinitions",
    "defenderRoleAssignments",
    "defenderCustomAppScopes"
  ]
});
const principalAuthorityMissingPlan = verifiedPlan(backup, principalAuthorityMissingCurrent);
assert.equal(principalAuthorityMissingPlan.valid, false);
assert.deepEqual(principalAuthorityMissingPlan.operations, []);
assert.ok(principalAuthorityMissingPlan.blockers.some(blocker => blocker.code === "current-authority-insufficient"));

// Same-tenant is a hard gate even when both snapshots are independently valid.
const otherTenantCurrent = snapshot({
  id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb6",
  hashCharacter: "f",
  tenant: otherTenantId
});
const crossTenantPlan = verifiedPlan(backup, otherTenantCurrent);
assert.equal(crossTenantPlan.valid, false);
assert.equal(crossTenantPlan.restorable, false);
assert.deepEqual(crossTenantPlan.operations, []);
assert.ok(crossTenantPlan.blockers.some(blocker => blocker.code === "cross-tenant-restore-forbidden"));

// A current snapshot older than the backup is not a meaningful restore basis,
// even when both documents are independently complete and authoritative.
const laterBackup = retimeSnapshot(snapshot(), {
  captured: "2026-07-18T09:00:00.000Z",
  published: "2026-07-18T09:00:05.000Z",
  started: "2026-07-18T08:59:55.000Z",
  completed: "2026-07-18T09:00:04.000Z"
});
const predatingCurrentPlan = verifiedPlan(laterBackup, current);
assert.equal(predatingCurrentPlan.valid, false);
assert.deepEqual(predatingCurrentPlan.operations, []);
assert.ok(predatingCurrentPlan.blockers.some(blocker => blocker.code === "current-snapshot-predates-backup"));

const freshCurrentPlan = verifiedPlan(backup, current, {
  now: "2026-07-18T08:00:30.000Z",
  maxCurrentAgeMs: 60_000
});
assert.equal(freshCurrentPlan.restorable, true);
assert.equal(freshCurrentPlan.temporalPolicy.currentAgeMs, 30_000);
const staleCurrentPlan = verifiedPlan(backup, current, {
  now: "2026-07-18T08:10:00.000Z",
  maxCurrentAgeMs: 60_000
});
assert.equal(staleCurrentPlan.valid, false);
assert.deepEqual(staleCurrentPlan.operations, []);
assert.ok(staleCurrentPlan.blockers.some(blocker => blocker.code === "current-snapshot-too-old"));

const normalizerMismatchPlan = verifiedPlan(
  backup,
  snapshot({
    id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb17",
    normalizerVersion: "defender-beta@2"
  })
);
assert.equal(normalizerMismatchPlan.valid, false);
assert.deepEqual(normalizerMismatchPlan.operations, []);
assert.ok(normalizerMismatchPlan.blockers.some(blocker => blocker.code === "producer-normalizer-incompatible"));

const fingerprintMismatchPlan = verifiedPlan(
  backup,
  snapshot({
    id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb18",
    producerContractFingerprint: `sha256:${"d".repeat(64)}`
  })
);
assert.equal(fingerprintMismatchPlan.valid, false);
assert.deepEqual(fingerprintMismatchPlan.operations, []);
assert.ok(fingerprintMismatchPlan.blockers.some(blocker => blocker.code === "producer-contract-fingerprint-unbound"));

const fingerprintMissingPlan = verifiedPlan(
  snapshot({ producerContractFingerprint: null }),
  snapshot({
    id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb19",
    producerContractFingerprint: null
  })
);
assert.equal(fingerprintMissingPlan.valid, false);
assert.ok(fingerprintMissingPlan.blockers.some(blocker => blocker.code === "producer-contract-fingerprint-unbound"));

const falseNullFingerprint = `sha256:${"0".repeat(64)}`;
const sameFalseFingerprintPlan = verifiedPlan(
  snapshot({ producerContractFingerprint: falseNullFingerprint }),
  snapshot({
    id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb22",
    producerContractFingerprint: falseNullFingerprint
  })
);
assert.equal(sameFalseFingerprintPlan.valid, false, "matching attacker-controlled fingerprints are not a trust anchor");
assert.deepEqual(sameFalseFingerprintPlan.operations, []);
assert.equal(sameFalseFingerprintPlan.contractBinding.expectedContractFingerprint, contractFingerprint);
assert.equal(sameFalseFingerprintPlan.contractBinding.bound, false);
assert.ok(sameFalseFingerprintPlan.blockers.some(blocker => blocker.code === "producer-contract-fingerprint-unbound"));

const missingExpectedFingerprintPlan = verifiedPlan(backup, current, {
  expectedContractFingerprint: undefined
});
assert.equal(missingExpectedFingerprintPlan.valid, false);
assert.deepEqual(missingExpectedFingerprintPlan.operations, []);
assert.ok(missingExpectedFingerprintPlan.blockers.some(blocker => blocker.code === "expected-contract-fingerprint-invalid"));

const invalidExpectedFingerprintPlan = verifiedPlan(backup, current, {
  expectedContractFingerprint: "sha256:ABC"
});
assert.equal(invalidExpectedFingerprintPlan.valid, false);
assert.ok(invalidExpectedFingerprintPlan.blockers.some(blocker => blocker.code === "expected-contract-fingerprint-invalid"));

// A custom app scope is a read-only dependency. If it is absent in the current
// tenant, the affected assignment create is reported but blocked.
const scopedBackup = snapshot({
  assignments: [assignment([customScopeId])],
  scopes: [customScope()]
});
const scopedCurrent = snapshot({
  id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb7",
  hashCharacter: "1",
  assignments: [],
  scopes: []
});
const unsupportedScopePlan = verifiedPlan(scopedBackup, scopedCurrent);
const scopedAssignmentOperation = unsupportedScopePlan.operations.find(operation => operation.resourceType === "role-assignment");
assert.equal(unsupportedScopePlan.valid, true);
assert.equal(unsupportedScopePlan.restorable, false);
assert.equal(scopedAssignmentOperation.action, "create");
assert.equal(scopedAssignmentOperation.blocked, true);
assert.ok(unsupportedScopePlan.blockers.some(blocker => blocker.code === "custom-app-scope-create-unsupported"));

// Scope dependencies are checked even when the assignment payload itself is a
// noop: effective access can still drift underneath an unchanged assignment.
const noopMissingScopeBackup = snapshot({
  assignments: [assignment([unstructuredScopeId])],
  scopes: [customScope("Fixture scope", unstructuredScopeId)]
});
const noopMissingScopeCurrent = snapshot({
  id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb10",
  hashCharacter: "4",
  assignments: [assignment([unstructuredScopeId])],
  scopes: []
});
const noopMissingScopePlan = verifiedPlan(noopMissingScopeBackup, noopMissingScopeCurrent);
const noopMissingScopeAssignment = noopMissingScopePlan.operations.find(operation => operation.resourceType === "role-assignment");
assert.equal(noopMissingScopeAssignment.action, "noop");
assert.equal(noopMissingScopeAssignment.blocked, true);
assert.equal(noopMissingScopePlan.restorable, false);
assert.ok(noopMissingScopePlan.blockers.some(blocker => blocker.code === "custom-app-scope-create-unsupported"));

const noopBackupEvidenceMissing = snapshot({
  assignments: [assignment([unstructuredScopeId])],
  scopes: []
});
const noopCurrentEvidencePresent = snapshot({
  id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb13",
  assignments: [assignment([unstructuredScopeId])],
  scopes: [customScope("Current-only scope evidence", unstructuredScopeId)]
});
const backupEvidenceMissingPlan = verifiedPlan(noopBackupEvidenceMissing, noopCurrentEvidencePresent);
const backupEvidenceMissingAssignment = backupEvidenceMissingPlan.operations.find(operation => operation.resourceType === "role-assignment");
assert.equal(backupEvidenceMissingAssignment.action, "noop", "the original bug presented this assignment as a safe noop");
assert.equal(backupEvidenceMissingAssignment.blocked, true);
assert.equal(backupEvidenceMissingPlan.restorable, false);
assert.ok(backupEvidenceMissingPlan.blockers.some(blocker => blocker.code === "custom-app-scope-backup-evidence-missing"));

const noopDriftedScopeBackup = snapshot({
  assignments: [assignment([customScopeId])],
  scopes: [customScope("Desired scope")]
});
const noopDriftedScopeCurrent = snapshot({
  id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb11",
  hashCharacter: "5",
  assignments: [assignment([customScopeId])],
  scopes: [customScope("Unwanted scope change")]
});
const noopDriftedScopePlan = verifiedPlan(noopDriftedScopeBackup, noopDriftedScopeCurrent);
assert.equal(noopDriftedScopePlan.operations.find(operation => operation.resourceType === "role-assignment").action, "noop");
assert.equal(noopDriftedScopePlan.restorable, false);
assert.ok(noopDriftedScopePlan.blockers.some(blocker => blocker.code === "custom-app-scope-update-unsupported"));

const additiveScopeBackup = customScope("Same known scope fields");
additiveScopeBackup.payload.microsoftCondition = { mode: "desired" };
const additiveScopeCurrent = customScope("Same known scope fields");
additiveScopeCurrent.payload.microsoftCondition = { mode: "tenant-drift" };
const additiveScopeDriftPlan = verifiedPlan(
  snapshot({ assignments: [assignment([customScopeId])], scopes: [additiveScopeBackup] }),
  snapshot({
    id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb20",
    assignments: [assignment([customScopeId])],
    scopes: [additiveScopeCurrent]
  })
);
assert.equal(additiveScopeDriftPlan.restorable, false, "additive scope fields are part of evidence equality");
assert.ok(additiveScopeDriftPlan.blockers.some(blocker => blocker.code === "custom-app-scope-update-unsupported"));

// Principals are an authoritative dependency, not a write target. A deleted
// group/user blocks assignment restoration instead of producing a doomed POST.
const principalMissingCurrent = snapshot({
  id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb12",
  hashCharacter: "6",
  assignments: [],
  principals: []
});
const principalMissingPlan = verifiedPlan(backup, principalMissingCurrent);
const principalBlockedAssignment = principalMissingPlan.operations.find(operation => operation.resourceType === "role-assignment");
assert.equal(principalBlockedAssignment.action, "create");
assert.equal(principalBlockedAssignment.blocked, true);
assert.equal(principalMissingPlan.restorable, false);
assert.ok(principalMissingPlan.blockers.some(blocker => blocker.code === "principal-missing-in-current-tenant"));

// Built-ins and role definitions without an explicit isBuiltIn=false never
// become write operations.
const builtInBackupRole = structuredClone(customRole("Built-in desired"));
builtInBackupRole.payload.isBuiltIn = true;
const builtInCurrentRole = structuredClone(customRole("Built-in drift"));
builtInCurrentRole.payload.isBuiltIn = true;
const builtInPlan = verifiedPlan(
  snapshot({ roles: [builtInBackupRole], assignments: [] }),
  snapshot({
    id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb8",
    hashCharacter: "2",
    roles: [builtInCurrentRole],
    assignments: []
  })
);
assert.equal(builtInPlan.operations[0].action, "noop");
assert.equal(builtInPlan.operations[0].managed, false);
assert.ok(builtInPlan.blockers.some(blocker => blocker.code === "built-in-role-write-forbidden"));

const equalBuiltInRole = structuredClone(customRole("Identical built-in payload"));
equalBuiltInRole.payload.isBuiltIn = true;
const equalBuiltInPlan = verifiedPlan(
  snapshot({ roles: [equalBuiltInRole] }),
  snapshot({
    id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb14",
    roles: [structuredClone(equalBuiltInRole)]
  })
);
assert.deepEqual(equalBuiltInPlan.summary.byAction, { create: 0, delete: 0, recreate: 0, noop: 2 });
assert.equal(equalBuiltInPlan.restorable, false, "equal payloads must not hide built-in participation");
assert.ok(equalBuiltInPlan.blockers.some(blocker => blocker.code === "built-in-role-write-forbidden"));
assert.ok(equalBuiltInPlan.blockers.some(blocker => blocker.code === "built-in-role-assignment-write-forbidden"));
assert.ok(equalBuiltInPlan.operations.every(operation => operation.blocked));

const switchedToBuiltIn = structuredClone(customRole("Same payload, changed classification"));
switchedToBuiltIn.payload.isBuiltIn = true;
const classificationSwitchPlan = verifiedPlan(
  snapshot({ roles: [customRole("Same payload, changed classification")] }),
  snapshot({
    id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb15",
    roles: [switchedToBuiltIn]
  })
);
assert.equal(classificationSwitchPlan.restorable, false);
assert.ok(classificationSwitchPlan.blockers.some(blocker => blocker.code === "built-in-role-write-forbidden"));
assert.ok(classificationSwitchPlan.blockers.some(blocker => blocker.code === "built-in-role-assignment-write-forbidden"));

const unknownBackupRole = structuredClone(customRole("Unknown desired"));
delete unknownBackupRole.payload.isBuiltIn;
const unknownCurrentRole = structuredClone(customRole("Unknown current"));
delete unknownCurrentRole.payload.isBuiltIn;
const unknownStatusPlan = verifiedPlan(
  snapshot({ roles: [unknownBackupRole], assignments: [] }),
  snapshot({
    id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb9",
    hashCharacter: "3",
    roles: [unknownCurrentRole],
    assignments: []
  })
);
assert.equal(unknownStatusPlan.operations[0].action, "noop");
assert.ok(unknownStatusPlan.blockers.some(blocker => blocker.code === "role-custom-status-unknown"));

const equalUnknownRole = structuredClone(customRole("Equal unknown classification"));
delete equalUnknownRole.payload.isBuiltIn;
const equalUnknownPlan = verifiedPlan(
  snapshot({ roles: [equalUnknownRole] }),
  snapshot({
    id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb16",
    roles: [structuredClone(equalUnknownRole)]
  })
);
assert.equal(equalUnknownPlan.restorable, false);
assert.ok(equalUnknownPlan.blockers.some(blocker => blocker.code === "role-custom-status-unknown"));
assert.ok(equalUnknownPlan.blockers.some(blocker => blocker.code === "assignment-role-custom-status-unknown"));

// A capability matrix is fail-closed when supplied by the caller.
const missingAssignmentCreatePlan = verifiedPlan(backup, emptyCurrent, {
  apiCapabilities: {
    source: "runtime-probe",
    roleDefinitions: { create: true, update: false, delete: true },
    roleAssignments: { create: false, update: false, delete: true },
    customAppScopes: { create: false, update: false, delete: false }
  }
});
const missingCapabilityBlocker = missingAssignmentCreatePlan.blockers.find(blocker => blocker.code === "api-capability-missing");
assert.equal(missingAssignmentCreatePlan.restorable, false);
assert.equal(missingCapabilityBlocker.capability, "roleAssignments.create");

// Additive provider fields must not disappear behind a projected equality
// comparison. Until the write contract explicitly understands them, both role
// and assignment resources are fail-closed even when both sides match.
const additiveRole = customRole();
additiveRole.payload.authorizationCondition = { version: 2, expression: "security-sensitive" };
additiveRole.payload.rolePermissions[0].condition = "provider-added-condition";
const additiveAssignment = assignment();
additiveAssignment.payload.delegatedScope = { mode: "provider-added" };
const additiveWriteContractPlan = verifiedPlan(
  snapshot({ roles: [additiveRole], assignments: [additiveAssignment] }),
  snapshot({
    id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbb21",
    roles: [structuredClone(additiveRole)],
    assignments: [structuredClone(additiveAssignment)]
  })
);
assert.deepEqual(additiveWriteContractPlan.summary.byAction, { create: 0, delete: 0, recreate: 0, noop: 2 });
assert.equal(additiveWriteContractPlan.restorable, false);
const writeContractBlockers = additiveWriteContractPlan.blockers.filter(blocker => blocker.code === "restore-write-contract-unknown-field");
assert.equal(writeContractBlockers.length, 2);
assert.ok(writeContractBlockers.some(blocker => blocker.unknownFields.includes("backup/payload/authorizationCondition")));
assert.ok(writeContractBlockers.some(blocker => blocker.unknownFields.includes("backup/payload/rolePermissions/0/condition")));
assert.ok(writeContractBlockers.some(blocker => blocker.unknownFields.includes("backup/payload/delegatedScope")));

// Trust evidence must be bound to this exact snapshot, not merely asserted.
const unboundTrustPlan = planDefenderRbacRestore({
  backupSnapshot: backup,
  currentSnapshot: current,
  expectedContractFingerprint: contractFingerprint,
  backupVerification: {
    verified: true,
    valid: true,
    authentic: true,
    trusted: true,
    contentHashValid: true,
    snapshotValid: true,
    authoritative: true,
    method: "detached-jws-test-verifier",
    snapshotId: backup.snapshotId,
    contentHash: current.contentHash
  },
  backupValidation: validateTenantSnapshotDocument(backup),
  currentValidation: validateTenantSnapshotDocument(current),
  currentIntegrity: {
    ...verifyTenantSnapshotContentHash(current),
    snapshotId: current.snapshotId,
    contentHash: current.contentHash
  }
});
assert.equal(unboundTrustPlan.valid, false);
assert.deepEqual(unboundTrustPlan.operations, []);
assert.ok(unboundTrustPlan.blockers.some(blocker => blocker.code === "backup-verification-not-bound"));

// JSON Schema accepts a syntactically valid stale hash; restore planning does
// not. The current hash must be recomputed and bound before any diff is emitted.
const tamperedCurrent = structuredClone(current);
tamperedCurrent.data.defenderRoleDefinitions[0].payload.description = "Tampered without hash recomputation";
const tamperedCurrentPlan = verifiedPlan(backup, tamperedCurrent);
assert.equal(tamperedCurrentPlan.valid, false);
assert.equal(tamperedCurrentPlan.restorable, false);
assert.deepEqual(tamperedCurrentPlan.operations, []);
assert.ok(tamperedCurrentPlan.blockers.some(blocker => blocker.code === "current-content-hash-invalid"));

// Microsoft Graph documents a custom scope by type and ID and names it in the
// assignment with the type in the singular or in the plural.
{
  const documentedScope = () => wrap("graph-defender", "00567", { id: "00567", type: "DeviceGroups", displayName: "TLV1" });
  const plan = (backupSpelling, currentSpelling, currentScopes = [documentedScope()]) => verifiedPlan(
    snapshot({ assignments: [assignment([backupSpelling])], scopes: [documentedScope()] }),
    snapshot({ id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2", assignments: [assignment([currentSpelling])], scopes: currentScopes })
  );
  const actionOf = result => result.operations.find(operation => operation.resourceType === "role-assignment").action;
  for (const spelling of ["/DeviceGroup/00567", "/DeviceGroups/00567", "/Mde/DeviceGroup/00567"]) {
    const sameScope = plan("/DeviceGroup/00567", spelling);
    assert.equal(sameScope.blockers.some(blocker => blocker.code.startsWith("custom-app-scope")), false, spelling);
    assert.equal(actionOf(sameScope), "noop", `${spelling} names the same scope and is no drift`);
  }
  const otherScope = wrap("graph-defender", "00568", { id: "00568", type: "DeviceGroups", displayName: "TLV2" });
  assert.equal(actionOf(plan("/DeviceGroup/00567", "/DeviceGroup/00568", [documentedScope(), otherScope])), "recreate");
}

console.log("Defender RBAC restore planner tests ok");

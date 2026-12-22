import assert from "node:assert/strict";

import {
  PROJECT_SEMANTICS_API_VERSION,
  validateProjectSemantics
} from "../src/domain/project-semantics.mjs";
import { createSignedEvidenceVerificationReceiptId } from "../src/domain/signed-evidence-bundle.mjs";

function validProject() {
  return {
    schemaVersion: "1.1.0",
    meta: { tenantName: "Semantics Test" },
    principals: [
      { id: "group-1", type: "group", displayName: "SOC" },
      { id: "user-1", type: "user", displayName: "Analyst" }
    ],
    roles: [{
      id: "role-1",
      name: "SOC Analyst",
      permissions: { "microsoft.xdr/example/unknown": "read" },
      unknownResourceActions: ["microsoft.xdr/future/action/read"],
      assignments: [{
        id: "assignment-1",
        principalIds: ["group-1", "user-1"],
        validFrom: "2026-07-19T08:00:00.000Z",
        validTo: "2026-07-19T10:00:00.000Z",
        extensionEvidence: { providerField: true }
      }],
      extensions: { communityPolicy: "preserved" }
    }],
    deviceGroups: [
      { id: "device-group-1", name: "Production", rank: 1, accessGroupIds: ["group-1"] },
      { id: "device-group-default-1", name: "Ungrouped devices", rank: null, accessGroupIds: [] },
      { id: "device-group-default-2", name: "Fallback", rank: null, accessGroupIds: [] }
    ],
    importedEntraRoles: [{
      id: "entra-role-1",
      displayName: "Security Reader",
      assignments: [{ id: "entra-assignment-1", principalIds: ["user-1"], validFrom: null, validTo: null }]
    }],
    extensions: { futureProjectField: ["kept"] }
  };
}

function validEvidenceVerificationReceipt() {
  const bundleHash = `sha256:${"a".repeat(64)}`;
  const keyId = `ed25519:${"A".repeat(43)}`;
  return {
    kind: "defender-rbac-signed-evidence-verification",
    schemaVersion: "1.0.0",
    id: createSignedEvidenceVerificationReceiptId(bundleHash, keyId),
    status: "verified",
    verifiedAt: "2026-07-20T10:05:00.000Z",
    tenantId: "tenant-1",
    projectId: "project-1",
    bundleHash,
    signedAt: "2026-07-20T10:00:00.000Z",
    keyId,
    projectHash: `sha256:${"b".repeat(64)}`,
    trustHash: `sha256:${"c".repeat(64)}`,
    reviewStateHash: `sha256:${"d".repeat(64)}`,
    sourceProjectUpdatedAt: "2026-07-20T09:00:00.000Z",
    findingCount: 1,
    reviewedFindingCount: 1,
    evidenceStatus: "healthy"
  };
}

assert.equal(PROJECT_SEMANTICS_API_VERSION, "1.0.0");

const project = validProject();
const before = structuredClone(project);
assert.deepEqual(validateProjectSemantics(project), {
  apiVersion: PROJECT_SEMANTICS_API_VERSION,
  valid: true,
  counts: { error: 0, warning: 0, info: 0 },
  diagnostics: []
});
assert.deepEqual(project, before, "project semantic validation must preserve extensions, unknown actions and the complete input model");

const invalid = validProject();
invalid.principals.push({ id: "group-1", type: "group", displayName: "Duplicate SOC" });
invalid.roles.push({
  id: "role-1",
  name: "  soc   analyst  ",
  assignments: [{ id: "assignment-1", principalIds: ["user-1"] }]
});
invalid.roles[0].assignments[0].principalIds.push("missing-principal");
invalid.roles[0].assignments[0].validFrom = "2026-07-19T11:00:00.000Z";
invalid.deviceGroups[0].accessGroupIds = ["missing-group", "user-1"];
invalid.deviceGroups[1] = { id: "device-group-1", name: "  production ", rank: 1, accessGroupIds: [] };
invalid.importedEntraRoles.push({
  id: "entra-role-1",
  displayName: " security reader ",
  assignments: [{ id: "entra-assignment-2", principalIds: ["group-1"] }]
});

const invalidBefore = structuredClone(invalid);
const invalidResult = validateProjectSemantics(invalid);
assert.equal(invalidResult.valid, false);
assert.deepEqual(invalidResult.counts, { error: 13, warning: 0, info: 0 });
assert.deepEqual(invalidResult.diagnostics, [
  {
    severity: "error",
    code: "device-acl-group-unresolved",
    path: "/deviceGroups/0/accessGroupIds/0",
    message: "The access list of the device scope refers to the unknown group \"missing-group\"."
  },
  {
    severity: "error",
    code: "device-acl-principal-not-group",
    path: "/deviceGroups/0/accessGroupIds/1",
    message: "The identifier \"user-1\" in the access list of the device scope does not refer to a group."
  },
  {
    severity: "error",
    code: "duplicate-entity-id",
    path: "/deviceGroups/1/id",
    message: "deviceGroups contains the ID \"device-group-1\" more than once; first at /deviceGroups/0/id."
  },
  {
    severity: "error",
    code: "duplicate-device-group-name",
    path: "/deviceGroups/1/name",
    message: "The device scope name \"production\" is used more than once; first at /deviceGroups/0/name."
  },
  {
    severity: "error",
    code: "duplicate-device-group-rank",
    path: "/deviceGroups/1/rank",
    message: "The device scope rank 1 is used more than once; first at /deviceGroups/0/rank."
  },
  {
    severity: "error",
    code: "duplicate-role-name",
    path: "/importedEntraRoles/1/displayName",
    message: "The role name \"security reader\" is used more than once; first at /importedEntraRoles/0/displayName."
  },
  {
    severity: "error",
    code: "duplicate-entity-id",
    path: "/importedEntraRoles/1/id",
    message: "importedEntraRoles contains the ID \"entra-role-1\" more than once; first at /importedEntraRoles/0/id."
  },
  {
    severity: "error",
    code: "duplicate-entity-id",
    path: "/principals/2/id",
    message: "principals contains the ID \"group-1\" more than once; first at /principals/0/id."
  },
  {
    severity: "error",
    code: "unresolved-principal-reference",
    path: "/roles/0/assignments/0/principalIds/2",
    message: "The assignment refers to the unknown assignment target \"missing-principal\"."
  },
  {
    severity: "error",
    code: "assignment-time-range-invalid",
    path: "/roles/0/assignments/0/validTo",
    message: "For an assignment, validFrom must not be later than validTo."
  },
  {
    severity: "error",
    code: "duplicate-assignment-id",
    path: "/roles/1/assignments/0/id",
    message: "The assignment ID \"assignment-1\" is used more than once; first at /roles/0/assignments/0/id."
  },
  {
    severity: "error",
    code: "duplicate-entity-id",
    path: "/roles/1/id",
    message: "roles contains the ID \"role-1\" more than once; first at /roles/0/id."
  },
  {
    severity: "error",
    code: "duplicate-role-name",
    path: "/roles/1/name",
    message: "The role name \"soc   analyst\" is used more than once; first at /roles/0/name."
  }
]);
assert.deepEqual(invalid, invalidBefore, "invalid semantic validation must not normalize or discard project data");

// Roles of a tenant are identified by their ID. Equal names are only a warning
// when every role with this name has its own source ID.
const sameNameResult = externalIds => validateProjectSemantics({
  principals: [], deviceGroups: [], importedEntraRoles: [],
  roles: externalIds.map((externalId, index) => ({ id: `role-${index}`, ...(externalId ? { externalId } : {}), name: "SOC", assignments: [] }))
});
assert.deepEqual(sameNameResult(["a", "b"]).diagnostics.map(item => [item.severity, item.code]), [["warning", "duplicate-role-name"]]);
assert.equal(sameNameResult(["a", "b"]).valid, true);
for (const externalIds of [["a", "a"], ["a", null], [null, "b"], ["a", "b", "a"]]) assert.equal(sameNameResult(externalIds).valid, false, JSON.stringify(externalIds));

const reordered = Object.fromEntries(Object.entries(invalid).reverse());
assert.deepEqual(
  validateProjectSemantics(reordered),
  invalidResult,
  "diagnostics must be independent of top-level object insertion order"
);

const invalidTimestamps = validProject();
invalidTimestamps.roles[0].assignments[0].validFrom = "not-a-date";
invalidTimestamps.roles[0].assignments[0].validTo = "";
assert.deepEqual(
  validateProjectSemantics(invalidTimestamps).diagnostics.map(({ code, path }) => ({ code, path })),
  [
    { code: "assignment-time-invalid", path: "/roles/0/assignments/0/validFrom" },
    { code: "assignment-time-invalid", path: "/roles/0/assignments/0/validTo" }
  ]
);

const invalidAssurance = validProject();
invalidAssurance.communityPolicyPacks = [{
  kind: "defender-rbac-community-policy-pack",
  schemaVersion: "1.0.0",
  id: "invalid.pack",
  version: "1.0.0",
  name: "Invalid empty pack",
  rules: []
}];
invalidAssurance.findingReviews = [{}];
const assuranceResult = validateProjectSemantics(invalidAssurance);
assert.equal(assuranceResult.valid, false);
assert.ok(assuranceResult.diagnostics.some(item => item.code === "assurance.policy-rules-invalid" && item.path === "/communityPolicyPacks/0/rules"));
assert.ok(assuranceResult.diagnostics.some(item => item.code === "assurance.finding-review-kind-invalid" && item.path === "/findingReviews/0/kind"));

const receiptProject = validProject();
receiptProject.evidenceVerifications = [validEvidenceVerificationReceipt()];
assert.equal(validateProjectSemantics(receiptProject).valid, true, "a correctly derived Evidence receipt ID must remain valid");

const invalidReceiptProject = structuredClone(receiptProject);
invalidReceiptProject.evidenceVerifications[0].id = "forged-receipt-id";
invalidReceiptProject.evidenceVerifications.push(validEvidenceVerificationReceipt(), validEvidenceVerificationReceipt());
assert.deepEqual(
  validateProjectSemantics(invalidReceiptProject).diagnostics
    .filter(item => item.code.startsWith("evidence-verification"))
    .map(({ code, path }) => ({ code, path })),
  [
    { code: "evidence-verification-id-mismatch", path: "/evidenceVerifications/0/id" },
    { code: "evidence-verification-id-duplicate", path: "/evidenceVerifications/2/id" }
  ],
  "forged and duplicate Evidence receipt identities must fail closed without changing the project"
);

const validGraphProject = validProject();
validGraphProject.graphImports = {
  roleDefinitions: [{ id: "graph-role-1", displayName: "Graph Analyst", futureProviderField: true }],
  roleAssignments: [{ id: "graph-assignment-1", roleDefinitionId: "graph-role-1", principalIds: ["external-principal-1"], futureProviderField: true }],
  importedAt: "2026-07-19T10:00:00.000Z"
};
assert.equal(validateProjectSemantics(validGraphProject).valid, true, "coherent raw Graph evidence must remain semantically portable");

const invalidGraphProject = validProject();
invalidGraphProject.graphImports = {
  roleDefinitions: [
    {},
    { id: "graph-role-1", displayName: "Graph Analyst" },
    { id: "graph-role-1", name: "Duplicate Graph Analyst" }
  ],
  roleAssignments: [
    {},
    { id: "graph-assignment-1", roleDefinitionId: "missing-role", principalIds: ["external-principal-1"] },
    { id: "graph-assignment-1", roleDefinitionId: "graph-role-1", principalIds: [] }
  ]
};
const invalidGraphSemantics = validateProjectSemantics(invalidGraphProject);
assert.equal(invalidGraphSemantics.valid, false);
for (const code of [
  "graph-role-definition-id-missing",
  "graph-role-definition-name-missing",
  "graph-role-definition-id-duplicate",
  "graph-role-assignment-id-missing",
  "graph-role-reference-missing",
  "graph-principal-reference-missing",
  "graph-role-reference-unresolved",
  "graph-role-assignment-id-duplicate"
]) {
  assert.ok(invalidGraphSemantics.diagnostics.some(item => item.code === code), `missing Graph semantic diagnostic ${code}`);
}

console.log("project semantic validation tests ok");

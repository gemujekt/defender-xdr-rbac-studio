import assert from "node:assert/strict";
import {
  buildUnifiedRbacMigrationPlan,
  UNIFIED_RBAC_MIGRATION_GATE_IDS
} from "../src/domain/unified-rbac-migration-plan.mjs";

const trust = Object.fromEntries(["schema", "semantics", "integrity", "completeness", "authority", "freshness"].map(id => [id, { status: "pass" }]));

function project() {
  return {
    meta: { tenantId: "tenant-1" },
    principals: [{ id: "group-1", type: "group", displayName: "SOC" }],
    roles: [],
    importedEntraRoles: [{
      id: "entra-role-1",
      templateId: "template-1",
      displayName: "Security Operator",
      assignments: [{ id: "entra-assignment-1", principalIds: ["group-1"] }],
      unknownResourceActions: []
    }],
    sync: { trust }
  };
}

const unmapped = buildUnifiedRbacMigrationPlan(project(), { generatedAt: "2026-07-19T12:00:00.000Z" });
assert.equal(unmapped.mode, "read-only-plan");
assert.equal(unmapped.generatedAt, "2026-07-19T12:00:00.000Z");
assert.equal(unmapped.tenantWriteAvailable, false);
assert.equal(unmapped.readiness, "mapping-required");
assert.deepEqual(unmapped.summary, {
  candidateCount: 1,
  observedSourceRoleCount: 1,
  mappedCount: 0,
  mappingRequiredCount: 1,
  reviewRequiredCount: 0,
  blockedCount: 0,
  pendingAssignmentReviewCount: 0,
  unknownActionCount: 0,
  unresolvedPrincipalCount: 0,
  diagnosticErrorCount: 0
});
assert.equal(unmapped.candidates[0].id, "unified-rbac-migration:template-1");
assert.equal(unmapped.candidates[0].additive, true);
assert.equal(unmapped.candidates[0].mapping.confidence, "none");
assert.equal(unmapped.candidates[0].gaps[0].code, "target-role-missing");
assert.equal(unmapped.steps[0].action, "create-local-target");
assert.deepEqual(unmapped.gates.map(gate => gate.id), [...UNIFIED_RBAC_MIGRATION_GATE_IDS]);
assert.equal(unmapped.gates.at(-1).status, "manual");
assert.equal(unmapped.gates.find(gate => gate.id === "source-evidence")?.title, "Review source evidence");
assert.equal(unmapped.gates.find(gate => gate.id === "mapping-coverage")?.title, "Map target roles separated by data source");
assert.equal(unmapped.steps.find(step => step.action === "compare-scenario")?.title, "Review effective access and scope of impact");
assert.equal(unmapped.safetyBoundary.sourceRoleRemovalPlanned, false);
assert.equal(unmapped.activationSequence[0].id, "capture-prechange-baseline");
assert.equal(unmapped.activationSequence.at(-1).id, "postchange-verification");
assert.ok(unmapped.activationSequence.every(step => step.executable === false));
assert.equal(unmapped.acceptanceChecklist.length, 8);
assert.equal(
  unmapped.acceptanceChecklist.find(item => item.id === "trust")?.label,
  "Schema, semantics, provenance, completeness, deletion authority, and freshness are reported separately and clearly."
);
assert.equal(unmapped.rollbackPlan.executable, false);
assert.equal(unmapped.rollbackPlan.boundary, "Only an authorized external person can undo changes in the Microsoft tenant.");
assert.equal(
  unmapped.rollbackPlan.steps.at(-1),
  "Document the restore, the executing identity, time, source, and result as evidence on the finding and in the audit log."
);
assert.equal(unmapped.exportContract.containsTenantMutation, false);

const untrustedAuthorityProject = project();
untrustedAuthorityProject.sync.trust.authority = { status: "fail" };
const untrustedAuthority = buildUnifiedRbacMigrationPlan(untrustedAuthorityProject);
assert.equal(untrustedAuthority.gates.find(gate => gate.id === "source-evidence").status, "fail");

const reviewProject = project();
reviewProject.roles.push({
  id: "target-endpoint",
  name: "Security Operator · Endpoint",
  permissions: { "sec.alerts": "manage" },
  assignments: [{
    id: "target-assignment-1",
    principalIds: ["group-1"],
    dataSources: ["endpoint"],
    reviewRequired: true
  }],
  copiedFrom: { id: "template-1", source: "entra", workloadId: "endpoint" }
});
const review = buildUnifiedRbacMigrationPlan(reviewProject);
assert.equal(review.readiness, "review-required");
assert.equal(review.summary.mappedCount, 1);
assert.equal(review.summary.pendingAssignmentReviewCount, 1);
assert.equal(review.candidates[0].targets[0].permissionCount, 1);
assert.equal(review.candidates[0].mapping.confidence, "high");
assert.deepEqual(review.candidates[0].mapping.workloadIds, ["endpoint"]);
assert.equal(
  review.candidates[0].mapping.statement,
  "The mapping is based on the explicitly documented copy provenance in the source field copiedFrom; it does not claim functional equivalence."
);
assert.ok(review.steps.some(step => step.action === "review-target-assignments"));
assert.equal(review.gates.find(gate => gate.id === "assignment-review")?.title, "Confirm assignments and scopes");
assert.match(review.safetyBoundary.statement, /read-only data state/u);

reviewProject.roles[0].assignments[0].reviewRequired = false;
const ready = buildUnifiedRbacMigrationPlan(reviewProject, {
  scenarioValidated: true,
  findingsAttested: true,
  evidenceExported: true
});
assert.equal(ready.readiness, "ready-for-validation");
assert.equal(ready.gates.find(gate => gate.id === "scenario-validation").status, "pass");
assert.equal(ready.gates.find(gate => gate.id === "scenario-validation").title, "Compare effective access and scope of impact");
assert.equal(ready.gates.find(gate => gate.id === "finding-attestation").status, "pass");
assert.equal(ready.gates.find(gate => gate.id === "finding-attestation").title, "Decide on open findings");
assert.equal(ready.gates.find(gate => gate.id === "evidence-export").status, "pass");
assert.equal(ready.gates.find(gate => gate.id === "evidence-export").title, "Generate the evidence bundle and review it externally");
assert.equal(ready.gates.find(gate => gate.id === "external-cutover").status, "manual");

const blockedProject = project();
blockedProject.importedEntraRoles[0].unknownResourceActions = ["microsoft.security/unknown/action"];
blockedProject.importedEntraRoles[0].assignments[0].principalIds = ["missing-principal"];
blockedProject.roles.push({
  id: "target-empty",
  name: "Empty target",
  permissions: {},
  assignments: [{ id: "target-assignment", principalIds: ["missing-principal"], dataSources: [] }],
  copiedFrom: { id: "template-1", source: "entra" }
});
const blocked = buildUnifiedRbacMigrationPlan(blockedProject);
assert.equal(blocked.readiness, "blocked");
assert.equal(blocked.summary.blockedCount, 1);
assert.equal(blocked.summary.unknownActionCount, 1);
assert.equal(blocked.summary.unresolvedPrincipalCount, 1);
assert.equal(blocked.gates.find(gate => gate.id === "principal-resolution").status, "fail");
assert.equal(blocked.gates.find(gate => gate.id === "principal-resolution").title, "Resolve assignment targets completely");
assert.match(blocked.gates.find(gate => gate.id === "principal-resolution").message, /assignment target ID/u);
assert.equal(blocked.gates.find(gate => gate.id === "action-coverage").status, "fail");
assert.equal(blocked.gates.find(gate => gate.id === "action-coverage").message, "1 unknown vendor action prevents a claim of complete coverage.");
assert.ok(blocked.candidates[0].blockers.includes("Unknown vendor actions prevent the statement that all permissions are completely mapped."));
assert.equal(
  blocked.candidates[0].gaps.find(gap => gap.code === "action-coverage-unknown")?.message,
  "At least one vendor action has no confirmed mapping."
);

const provenanceOnly = project();
provenanceOnly.importedEntraRoles = [];
provenanceOnly.roles.push({
  id: "historical-target",
  name: "Historical target",
  permissions: { "sec.data.basic": "read" },
  assignments: [],
  copiedFrom: { id: "historical-entra-role", name: "Historical source", source: "entra" }
});
const historical = buildUnifiedRbacMigrationPlan(provenanceOnly);
assert.equal(historical.summary.candidateCount, 1);
assert.equal(historical.summary.observedSourceRoleCount, 0);
assert.equal(historical.candidates[0].source.origin, "local-copy-provenance");
assert.match(historical.candidates[0].warnings[0], /copy provenance/);

const duplicateSource = project();
duplicateSource.importedEntraRoles.push({
  id: "other-local-id",
  templateId: "template-1",
  displayName: "Ambiguous copy",
  assignments: []
});
const ambiguous = buildUnifiedRbacMigrationPlan(duplicateSource);
assert.equal(ambiguous.readiness, "blocked");
assert.equal(ambiguous.summary.candidateCount, 0);
assert.ok(ambiguous.diagnostics.some(item => item.code === "source-role-id-duplicate"));

console.log("unified RBAC migration plan: ok");

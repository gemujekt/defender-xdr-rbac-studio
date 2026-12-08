import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { recoverTenantSnapshotAssessment } from "../src/application/snapshot-import-recovery.mjs";
import { validateTenantSnapshotSemantics } from "../src/domain/tenant-snapshot-semantics.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const fixture = JSON.parse(readFileSync(join(root, "fixtures/tenant-snapshots/valid/complete-canonical.json"), "utf8"));
const original = structuredClone(fixture);
original.status = "partial";
const role = original.data.defenderRoleDefinitions[0].payload;
const actions = role.rolePermissions[0].allowedResourceActions;
actions.push(actions[0]);
const principalId = original.data.principals[0].payload.id;
original.data.principals = [];
original.data.defenderRoleAssignments[0].payload.principalIds = [principalId];

const semanticResult = validateTenantSnapshotSemantics(original);
assert.equal(semanticResult.valid, false);
assert.ok(semanticResult.diagnostics.some(item => item.code === "duplicate-set-value" && item.severity === "error"));
assert.ok(semanticResult.diagnostics.some(item => item.code === "unresolved-reference" && item.severity === "warning"));

const assessment = {
  contract: "tenant-snapshot",
  valid: false,
  authoritative: false,
  authoritativeCollections: [],
  document: original,
  schema: { valid: true, errors: [] },
  semantics: semanticResult,
  diagnostics: semanticResult.diagnostics.map(item => ({ ...item, phase: "semantics" })),
  trust: {
    schema: { status: "pass", valid: true },
    semantics: { status: "fail", valid: false },
    integrity: { status: "pass", valid: true, contentHash: "pass", authenticity: "unverified" },
    completeness: { status: "fail", complete: false },
    authority: { status: "fail", eligible: false, deletionAuthoritative: false, candidateCollections: [], reasonCodes: ["snapshot-not-complete"] },
    freshness: { status: "pass", fresh: true }
  }
};

const recovered = recoverTenantSnapshotAssessment(assessment);
assert.equal(recovered.importable, true);
assert.equal(recovered.status, "recovered");
assert.equal(recovered.assessment.valid, true);
assert.equal(recovered.assessment.authoritative, false);
assert.equal(recovered.assessment.trust.integrity.scope, "verified-original-document");
assert.equal(recovered.assessment.trust.integrity.workingCopyChanged, true);
assert.equal(recovered.assessment.trust.semantics.recovered, true);
assert.equal(recovered.report.repairs.length, 1);
assert.equal(recovered.report.reviewItems.length, 1);
assert.deepEqual(
  recovered.assessment.document.data.defenderRoleDefinitions[0].payload.rolePermissions[0].allowedResourceActions,
  actions.slice(0, -1)
);
assert.equal(
  original.data.defenderRoleDefinitions[0].payload.rolePermissions[0].allowedResourceActions.length,
  actions.length,
  "recovery must never modify the verified original"
);
assert.ok(recovered.assessment.diagnostics.some(item => item.code === "recovery.duplicate-set-value-removed"));
assert.ok(recovered.assessment.diagnostics.some(item => item.code === "unresolved-reference" && item.severity === "warning"));

const invalidHashAssessment = structuredClone(assessment);
invalidHashAssessment.trust.integrity.status = "fail";
const blockedHash = recoverTenantSnapshotAssessment(invalidHashAssessment);
assert.equal(blockedHash.importable, false, "a failed content hash must never be repaired around");

const unverifiedHashAssessment = structuredClone(assessment);
unverifiedHashAssessment.trust.integrity.status = "unverified";
const blockedUnverifiedHash = recoverTenantSnapshotAssessment(unverifiedHashAssessment);
assert.equal(blockedUnverifiedHash.importable, false, "recovery requires a positively verified original content hash");

const nonRecoverableAssessment = structuredClone(assessment);
nonRecoverableAssessment.diagnostics.push({ severity: "error", phase: "semantics", code: "tenant-id-mismatch", path: "/tenant/id", message: "Mismatch" });
const blockedSemanticError = recoverTenantSnapshotAssessment(nonRecoverableAssessment);
assert.equal(blockedSemanticError.importable, false);
assert.equal(blockedSemanticError.blockedDiagnostics[0].code, "tenant-id-mismatch");

console.log("snapshot import recovery suite ok");

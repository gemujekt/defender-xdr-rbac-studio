import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  EVIDENCE_BUNDLE_API_VERSION,
  EVIDENCE_BUNDLE_KIND,
  EVIDENCE_BUNDLE_PROJECT_HASH_PROFILE,
  EVIDENCE_BUNDLE_SCHEMA_VERSION,
  EVIDENCE_BUNDLE_TRUST_HASH_PROFILE,
  EvidenceBundleError,
  validateEvidenceBundleSemantics
} from "../src/domain/evidence-bundle.mjs";
import {
  computeEvidenceBundleHash,
  computeEvidenceProjectHash,
  computeEvidenceTrustHash,
  createEvidenceBundle,
  validateEvidenceBundleDocument,
  verifyEvidenceBundleBindings
} from "../src/infrastructure/integrity/evidence-bundle.mjs";
import { validateEvidenceBundleSchema } from "../src/infrastructure/integrity/evidence-bundle-schema-validation.mjs";
import {
  buildFixtureEvidenceBundle,
  evidenceBundleInput,
  evidenceProject,
  evidenceTrust
} from "./evidence-bundle-fixture-data.mjs";

const fixture = JSON.parse(readFileSync(
  new URL("../fixtures/evidence-bundles/valid/community-policy-review.json", import.meta.url),
  "utf8"
));

assert.equal(EVIDENCE_BUNDLE_API_VERSION, "1.0.0");
assert.equal(EVIDENCE_BUNDLE_SCHEMA_VERSION, "1.0.0");
assert.equal(EVIDENCE_BUNDLE_KIND, "defender-rbac-evidence-bundle");
assert.equal(EVIDENCE_BUNDLE_PROJECT_HASH_PROFILE, "defender-rbac-evidence-project/v1");
assert.equal(EVIDENCE_BUNDLE_TRUST_HASH_PROFILE, "defender-rbac-evidence-trust/v1");

const inputBeforeBuild = structuredClone(evidenceBundleInput);
const bundle = buildFixtureEvidenceBundle();
assert.deepEqual(evidenceBundleInput, inputBeforeBuild, "builder must not mutate source evidence");
assert.deepEqual(bundle, fixture, "fixture must be the exact deterministic builder result");
assert.equal(validateEvidenceBundleSchema(bundle).valid, true);
assert.equal(validateEvidenceBundleSemantics(bundle).valid, true);
assert.equal(validateEvidenceBundleDocument(bundle).valid, true);

assert.equal(
  computeEvidenceProjectHash(evidenceProject),
  "sha256:853f536d0c747af9c6ad81ba1b4f271a13b225ee9b60192df44aae4fb60aa41f"
);
assert.equal(
  computeEvidenceTrustHash(evidenceTrust),
  "sha256:deba474f0297591f75bfeab6ada117808b40e9642268f2595ef74d08fddb232e"
);
assert.match(computeEvidenceBundleHash(bundle), /^sha256:[a-f0-9]{64}$/u);
assert.equal(Object.hasOwn(bundle, "sourceProject"), false, "sensitive source project is hash-bound, not embedded");
assert.equal(Object.hasOwn(bundle, "trust"), false, "raw trust assessment is hash-bound, not embedded");
assert.equal(bundle.summary.reviewedFindingCount, 1);
assert.equal(bundle.summary.scenarioIncluded, true);
assert.deepEqual(bundle.findings.map(item => item.severity), ["high", "medium"]);
assert.deepEqual(bundle.findings[0].evidence.observations.map(item => item.path), ["/id", "/type"]);
assert.deepEqual(bundle.findings[1].tags, ["response", "scope"]);
assert.equal(bundle.findings[0].origin.kind, "community-policy-pack");
assert.equal(bundle.findings[0].review.status, "triaged");

const reordered = structuredClone(evidenceBundleInput);
reordered.findings.reverse();
reordered.reviews.reverse();
reordered.evidenceHealth.dimensions.reverse();
reordered.evidenceHealth.findings.reverse();
reordered.scenarioDiff.affected.scopes.reverse();
assert.deepEqual(
  createEvidenceBundle(reordered),
  bundle,
  "unordered report collections must normalize to one stable bundle"
);

const withoutScenario = createEvidenceBundle({ ...structuredClone(evidenceBundleInput), scenarioDiff: null });
assert.equal(withoutScenario.scenarioDiff, null);
assert.deepEqual(withoutScenario.summary, {
  evidenceStatus: "healthy",
  findingCount: 2,
  reviewedFindingCount: 1,
  scenarioIncluded: false
});

const bound = verifyEvidenceBundleBindings(bundle, {
  project: evidenceProject,
  trust: evidenceTrust,
  expectedTenantId: bundle.tenant.id,
  expectedProjectId: bundle.project.id
});
assert.equal(bound.valid, true);
assert.equal(bound.projectHashValid, true);
assert.equal(bound.trustHashValid, true);
assert.equal(bound.sourceBindingsVerified, true);
assert.deepEqual(bound.diagnostics, []);

const declarationOnly = verifyEvidenceBundleBindings(bundle);
assert.equal(declarationOnly.valid, true);
assert.equal(declarationOnly.projectHashValid, null);
assert.equal(declarationOnly.trustHashValid, null);
assert.equal(declarationOnly.sourceBindingsVerified, false);

const changedProject = structuredClone(evidenceProject);
changedProject.roles[0].permissions.alerts = "manage";
const projectMismatch = verifyEvidenceBundleBindings(bundle, { project: changedProject, trust: evidenceTrust });
assert.equal(projectMismatch.valid, false);
assert.equal(projectMismatch.projectHashValid, false);
assert.equal(projectMismatch.trustHashValid, true);
assert.ok(projectMismatch.diagnostics.some(item => item.code === "binding.project-hash-mismatch"));

const trustMismatch = verifyEvidenceBundleBindings(bundle, { project: evidenceProject, trust: { ...evidenceTrust, authority: false } });
assert.equal(trustMismatch.valid, false);
assert.equal(trustMismatch.projectHashValid, true);
assert.equal(trustMismatch.trustHashValid, false);
assert.ok(trustMismatch.diagnostics.some(item => item.code === "binding.trust-hash-mismatch"));

const unhashableSources = verifyEvidenceBundleBindings(bundle, { project: undefined, trust: undefined });
assert.equal(unhashableSources.valid, false);
assert.equal(unhashableSources.projectHashValid, false);
assert.equal(unhashableSources.trustHashValid, false);
assert.ok(unhashableSources.diagnostics.some(item => item.code === "binding.project-unhashable"));
assert.ok(unhashableSources.diagnostics.some(item => item.code === "binding.trust-unhashable"));

const summaryTamper = structuredClone(bundle);
summaryTamper.summary.findingCount = 999;
const summaryValidation = validateEvidenceBundleDocument(summaryTamper);
assert.equal(summaryValidation.valid, false);
assert.ok(summaryValidation.diagnostics.some(item => item.code === "evidence-bundle-summary-mismatch"));

const healthTamper = structuredClone(bundle);
healthTamper.evidenceHealth.counts.pass = 5;
healthTamper.evidenceHealth.counts.fail = 1;
const healthValidation = validateEvidenceBundleDocument(healthTamper);
assert.equal(healthValidation.valid, false);
assert.ok(healthValidation.diagnostics.some(item => item.code === "evidence-bundle-health-counts-mismatch"));

const orderTamper = structuredClone(bundle);
orderTamper.findings.reverse();
const orderValidation = validateEvidenceBundleDocument(orderTamper);
assert.equal(orderValidation.valid, false);
assert.ok(orderValidation.diagnostics.some(item => item.code === "evidence-bundle-findings-order-invalid"));

const extraTopLevel = { ...structuredClone(bundle), providerExtension: true };
assert.equal(validateEvidenceBundleSchema(extraTopLevel).valid, false, "versioned top-level contract is closed");

for (const [mutate, code] of [
  [input => input.findings.push(structuredClone(input.findings[0])), "evidence-bundle.finding-duplicate"],
  [input => input.reviews.push({ ...structuredClone(input.reviews[0]), findingId: "missing-finding" }), "evidence-bundle.review-orphaned"],
  [input => { input.findings[0].review = "not-a-review"; }, "evidence-bundle.review-invalid"],
  [input => { input.generatedAt = "2026-07-19T12:05:00Z"; }, "evidence-bundle.invalid"]
]) {
  const invalid = structuredClone(evidenceBundleInput);
  mutate(invalid);
  assert.throws(
    () => createEvidenceBundle(invalid),
    error => error instanceof EvidenceBundleError && error.code === code,
    code
  );
}

const ambiguous = structuredClone(evidenceBundleInput);
ambiguous.findings[1].review = { ...structuredClone(ambiguous.reviews[0]), decision: "Different" };
assert.throws(
  () => createEvidenceBundle(ambiguous),
  error => error instanceof EvidenceBundleError && error.code === "evidence-bundle.review-ambiguous"
);

const sparse = structuredClone(evidenceBundleInput);
sparse.findings = new Array(1);
assert.throws(
  () => createEvidenceBundle(sparse),
  error => error instanceof EvidenceBundleError && error.code === "evidence-bundle.sparse-array"
);

assert.throws(
  () => createEvidenceBundle({ ...structuredClone(evidenceBundleInput), trust: undefined }),
  error => error instanceof EvidenceBundleError && error.code === "evidence-bundle.trust-source-invalid"
);

console.log("evidence bundle domain and integrity tests ok");

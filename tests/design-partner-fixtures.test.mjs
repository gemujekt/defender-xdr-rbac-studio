import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_DESIGN_PARTNER_FIXTURE_DIRECTORY,
  DESIGN_PARTNER_FIXTURE_MANIFEST,
  buildDesignPartnerFixturePackage,
  verifyDesignPartnerFixturePackage
} from "../scripts/build-design-partner-fixtures.mjs";
import {
  DESIGN_PARTNER_FIXTURE_CLASSIFICATION,
  DESIGN_PARTNER_FIXTURE_FILES,
  DESIGN_PARTNER_FIXTURE_FIXED_AT,
  DESIGN_PARTNER_SCALE_COUNTS,
  DESIGN_PARTNER_SCOPE_COLLISION
} from "../src/domain/design-partner-fixtures.mjs";
import { assessImportDocument } from "../src/app/node-import-trust.mjs";
import { evaluateCommunityPolicyPack } from "../src/domain/community-policy-pack.mjs";
import { validateFindingReview } from "../src/domain/finding-review.mjs";
import { validateProjectSemantics } from "../src/domain/project-semantics.mjs";
import { validateTenantSnapshotSemantics } from "../src/domain/tenant-snapshot-semantics.mjs";
import {
  validateProjectEnvelope,
  validateTenantSnapshot
} from "../src/infrastructure/importers/import-schema-validation.mjs";
import { verifyTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const firstRoot = mkdtempSync(join(tmpdir(), "design-partner-fixtures-a-"));
const secondRoot = mkdtempSync(join(tmpdir(), "design-partner-fixtures-b-"));
const firstDirectory = join(firstRoot, "package");
const secondDirectory = join(secondRoot, "package");
const sha256 = bytes => `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
const parse = (directory, fileName) => JSON.parse(readFileSync(join(directory, fileName), "utf8"));

try {
  const first = buildDesignPartnerFixturePackage({ outputDirectory: firstDirectory });
  const second = buildDesignPartnerFixturePackage({ outputDirectory: secondDirectory });
  assert.equal(first.fixtureCount, 7);
  assert.equal(second.fixtureCount, 7);
  assert.equal(first.setSha256, second.setSha256, "repeated builds must have the same set hash");

  const firstFiles = readdirSync(firstDirectory).sort();
  const secondFiles = readdirSync(secondDirectory).sort();
  assert.deepEqual(firstFiles, secondFiles);
  assert.deepEqual(firstFiles, [
    ...Object.values(DESIGN_PARTNER_FIXTURE_FILES),
    DESIGN_PARTNER_FIXTURE_MANIFEST
  ].sort());
  for (const fileName of firstFiles) {
    assert.ok(
      readFileSync(join(firstDirectory, fileName)).equals(readFileSync(join(secondDirectory, fileName))),
      `${fileName} must be byte-identical across two independent generations`
    );
    assert.ok(
      readFileSync(join(firstDirectory, fileName)).equals(
        readFileSync(join(DEFAULT_DESIGN_PARTNER_FIXTURE_DIRECTORY, fileName))
      ),
      `${fileName} must match the checked-in generated package`
    );
  }

  const manifest = parse(firstDirectory, DESIGN_PARTNER_FIXTURE_MANIFEST);
  assert.equal(manifest.fixtureSet.classification, DESIGN_PARTNER_FIXTURE_CLASSIFICATION);
  assert.equal(manifest.fixtureSet.generatedAt, DESIGN_PARTNER_FIXTURE_FIXED_AT);
  assert.equal(manifest.fixtureSet.realTenantData, false);
  assert.equal(manifest.fixtureSet.participantData, false);
  assert.equal(manifest.fixtureSet.recordedOutcomes, false);
  assert.match(manifest.setSha256, /^sha256:[a-f0-9]{64}$/u);
  assert.equal(manifest.validationRunBinding.setSha256, manifest.setSha256);

  for (const setupId of Object.keys(DESIGN_PARTNER_FIXTURE_FILES)) {
    const record = manifest.fixtures[setupId];
    const bytes = readFileSync(join(firstDirectory, record.fileName));
    assert.equal(record.sha256, sha256(bytes), `${setupId} artifact hash must cover exact bytes`);
    assert.equal(record.bytes, bytes.length, `${setupId} byte count must be exact`);
    assert.equal(manifest.validationRunBinding[setupId], record.sha256);
    assert.equal(record.classification, DESIGN_PARTNER_FIXTURE_CLASSIFICATION);
    assert.doesNotMatch(
      bytes.toString("utf8"),
      /"(?:participants|durationSeconds|taskResults|successCount|runId)"/u,
      `${setupId} must not contain fabricated participant outcomes`
    );
  }

  const projectDocuments = ["S1", "S4", "S5", "S7"].map(setupId => ({
    setupId,
    envelope: parse(firstDirectory, DESIGN_PARTNER_FIXTURE_FILES[setupId])
  }));
  for (const { setupId, envelope } of projectDocuments) {
    assert.equal(validateProjectEnvelope(envelope).valid, true, `${setupId} envelope must satisfy JSON Schema`);
    assert.equal(validateProjectSemantics(envelope.project).valid, true, `${setupId} project must satisfy semantic invariants`);
    const assessment = await assessImportDocument(envelope, {
      now: Date.parse(DESIGN_PARTNER_FIXTURE_FIXED_AT),
      maxAgeMs: 7 * 24 * 60 * 60 * 1000,
      externallyTrusted: false,
      allowDeletionAuthority: false
    });
    assert.equal(assessment.valid, true, `${setupId} must pass the shared Browser/CLI import assessment`);
    assert.equal(assessment.trust.schema.status, "pass");
    assert.equal(assessment.trust.semantics.status, "pass");
    assert.equal(envelope.exportedAt, DESIGN_PARTNER_FIXTURE_FIXED_AT);
    assert.equal(envelope.project.studyFixture.setupId, setupId);
    assert.equal(envelope.project.studyFixture.realTenantData, false);
    assert.equal(envelope.project.studyFixture.recordedOutcomes, false);
  }

  const s1 = projectDocuments.find(record => record.setupId === "S1").envelope.project;
  assert.equal(s1.findingReviews.length, 0, "S1 must start without previous reviews");
  const s1Assignment = s1.roles[0].assignments[0];
  assert.ok(
    s1Assignment.principalIds.some(id => s1.principals.find(item => item.id === id)?.type === "user"),
    "S1 must contain an explainable direct-user finding"
  );
  assert.equal(s1Assignment.includeFutureSources, true, "S1 must contain a scope-change finding");
  assert.equal(s1.deviceGroups.some(group => group.accessGroupIds.length === 0), true);
  const s1Community = evaluateCommunityPolicyPack(s1.communityPolicyPacks[0], s1);
  assert.equal(s1Community.evaluated, true);
  assert.equal(s1Community.findings.length, 1, "S1 must contain a deterministic Community finding");
  assert.ok(s1.studyFixture.expectedOpenFindingIds.includes(s1Community.findings[0].id));

  const s2 = parse(firstDirectory, DESIGN_PARTNER_FIXTURE_FILES.S2);
  assert.equal(validateTenantSnapshot(s2).valid, true, "S2 must satisfy tenant-snapshot JSON Schema");
  assert.equal(validateTenantSnapshotSemantics(s2).valid, true, "S2 must satisfy snapshot semantics");
  assert.equal(verifyTenantSnapshotContentHash(s2).valid, true, "S2 contentHash must bind the exact study document");
  assert.equal(s2.status, "partial");
  assert.ok(s2.sources.some(source => source.status === "partial"));
  const s2Assessment = await assessImportDocument(s2, {
    now: Date.parse(DESIGN_PARTNER_FIXTURE_FIXED_AT),
    maxAgeMs: 7 * 24 * 60 * 60 * 1000,
    externallyTrusted: false,
    allowDeletionAuthority: false
  });
  assert.equal(s2Assessment.valid, true, "S2 must pass the shared Browser/CLI import assessment");
  assert.equal(s2Assessment.trust.integrity.status, "pass");
  assert.equal(s2Assessment.trust.completeness.status, "fail");
  assert.equal(s2Assessment.trust.authority.deletionAuthoritative, false);

  for (const setupId of ["S3", "S6"]) {
    const descriptor = parse(firstDirectory, DESIGN_PARTNER_FIXTURE_FILES[setupId]);
    assert.equal(descriptor.kind, "defender-rbac-design-partner-setup-descriptor");
    assert.equal(descriptor.setupId, setupId);
    assert.equal(descriptor.classification, DESIGN_PARTNER_FIXTURE_CLASSIFICATION);
    assert.equal(descriptor.safety.realTenantData, false);
    assert.equal(descriptor.safety.participantData, false);
    assert.equal(descriptor.safety.recordedOutcomes, false);
  }
  const s6 = parse(firstDirectory, DESIGN_PARTNER_FIXTURE_FILES.S6);
  assert.equal(s6.finalRunContract.separatePresetAllowed, false);
  assert.equal(s6.finalRunContract.sameSessionAsS5, true);
  assert.equal(s6.pilotRetestContract.mustNotCountForFifteenMinuteGuardrail, true);

  const s4 = projectDocuments.find(record => record.setupId === "S4").envelope.project;
  assert.equal(s4.importedEntraRoles.length, 1);
  assert.equal(s4.importedEntraRoles[0].sourcePresence.status, "observed");
  assert.equal(
    s4.roles.some(role => role.name === s4.importedEntraRoles[0].displayName),
    false,
    "S4 must not already contain a local target role"
  );
  assert.equal(s4.studyFixture.migrationContract.expectedLocalTargetRoleId, null);
  assert.equal(s4.studyFixture.migrationContract.tenantWriteAvailable, false);

  const s5 = projectDocuments.find(record => record.setupId === "S5").envelope.project;
  assert.equal(s5.findingReviews.length, 2);
  assert.deepEqual(s5.findingReviews.map(review => review.status), ["open", "open"]);
  assert.deepEqual(
    s5.findingReviews.map(review => review.findingId),
    s5.studyFixture.expectedOpenFindingIds,
    "S5 open review records must bind to the declared stable finding IDs"
  );
  for (const review of s5.findingReviews) {
    assert.equal(validateFindingReview(review).valid, true);
    assert.deepEqual(review.attestations, []);
    assert.deepEqual(review.audit, []);
  }
  const s5Community = evaluateCommunityPolicyPack(s5.communityPolicyPacks[0], s5);
  assert.equal(s5Community.evaluated, true);
  assert.equal(s5Community.findings.length, 1);
  assert.ok(s5.findingReviews.some(review => review.findingId === s5Community.findings[0].id));
  assert.ok(s5.findingReviews.some(review => review.finding.origin?.kind === "built-in-analysis"));

  const s7 = projectDocuments.find(record => record.setupId === "S7").envelope.project;
  assert.equal(s7.principals.length, DESIGN_PARTNER_SCALE_COUNTS.principals);
  assert.equal(s7.deviceGroups.length, DESIGN_PARTNER_SCALE_COUNTS.deviceGroups);
  assert.equal(new Set(s7.principals.map(principal => principal.id)).size, DESIGN_PARTNER_SCALE_COUNTS.principals);
  assert.equal(new Set(s7.deviceGroups.map(group => group.id)).size, DESIGN_PARTNER_SCALE_COUNTS.deviceGroups);
  assert.equal(new Set(s7.deviceGroups.map(group => group.rank)).size, DESIGN_PARTNER_SCALE_COUNTS.deviceGroups);
  const s7Assignment = s7.roles[0].assignments[0];
  assert.equal(s7Assignment.principalIds.length, DESIGN_PARTNER_SCALE_COUNTS.principals);
  assert.equal(s7.deviceGroups[0].accessGroupIds.length, DESIGN_PARTNER_SCALE_COUNTS.principals);
  assert.equal(s7.deviceGroups[0].id, DESIGN_PARTNER_SCOPE_COLLISION.groupId);
  assert.equal(s7.deviceGroups[0].name, DESIGN_PARTNER_SCOPE_COLLISION.exactScope);
  assert.equal(s7.deviceGroups[0].externalId, DESIGN_PARTNER_SCOPE_COLLISION.exactScope);
  assert.ok(s7Assignment.deviceScopes.includes(DESIGN_PARTNER_SCOPE_COLLISION.exactScope));
  assert.equal(s7.studyFixture.scaleContract.collision.groupOptionKey, DESIGN_PARTNER_SCOPE_COLLISION.groupOptionKey);
  assert.equal(s7.studyFixture.scaleContract.collision.exactOptionKey, DESIGN_PARTNER_SCOPE_COLLISION.exactOptionKey);
  assert.notEqual(
    s7.studyFixture.scaleContract.collision.groupOptionKey,
    s7.studyFixture.scaleContract.collision.exactOptionKey
  );
  assert.equal(s7Assignment.deviceScopeRefs.length, 1);
  assert.equal(s7Assignment.scopeRefs.length, 1);
  assert.equal(s7Assignment.scopeRefs[0].kind, "device");
  assert.equal(s7Assignment.rawAppScopeIds.length, 1);
  assert.deepEqual(
    s7.studyFixture.scaleContract.preservedScopeFields,
    ["deviceScopes", "deviceScopeRefs", "scopeRefs", "rawAppScopeIds"]
  );

  const checkedInVerification = verifyDesignPartnerFixturePackage({
    directory: join(projectRoot, "fixtures", "design-partner", "generated")
  });
  assert.equal(checkedInVerification.setSha256, first.setSha256);
} finally {
  rmSync(firstRoot, { recursive: true, force: true });
  rmSync(secondRoot, { recursive: true, force: true });
}

console.log("design-partner synthetic fixture package tests ok");

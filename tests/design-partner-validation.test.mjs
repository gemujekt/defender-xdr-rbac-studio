import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

import { evaluateDesignPartnerValidationRun } from "../src/domain/design-partner-validation.mjs";

const sha256 = label => `sha256:${createHash("sha256").update(label).digest("hex")}`;
const candidateSha256 = sha256("frozen-candidate");
const fixtureSha256 = sha256("scale-fixture-s7");
const fixtureSetSha256 = sha256("frozen-fixture-set");
const candidateCommit = createHash("sha1").update("frozen-candidate-commit").digest("hex");
const runId = "DP-2026-07-20-01";
const evidence = label => [`private://${runId}/${label}`];
const accessibilityMatrix = {
  A01: { os: "macOS 15.5", browser: "Safari 18.5", assistiveTechnology: "VoiceOver 15.5", viewport: "1440x900", scale: "100%", profiles: ["B0"], scopes: ["C1", "C2", "C6"] },
  A02: { os: "macOS 15.5", browser: "Safari 18.5", assistiveTechnology: "VoiceOver 15.5", viewport: "320x800", scale: "100%", profiles: ["B1"], scopes: ["C3", "C4", "reflow", "overlay-focus"] },
  A03: { os: "iOS 19.0", browser: "Safari 19.0", assistiveTechnology: "VoiceOver 19.0 + Touch", viewport: "390x844", scale: "dynamic-type-200%", profiles: ["B2"], scopes: ["C1", "C5", "mobile-navigation", "semantic-matrix", "semantic-graph", "semantic-scopes"] },
  A04: { os: "Windows 11 24H2", browser: "Firefox 140.0", assistiveTechnology: "NVDA 2026.1", viewport: "1366x768", scale: "100%", profiles: ["B0"], scopes: ["C1", "C2", "C3"] },
  A05: { os: "Windows 11 24H2", browser: "Chromium 140.0", assistiveTechnology: "NVDA 2026.1", viewport: "320x800", scale: "100%", profiles: ["B1"], scopes: ["C4", "C5", "C6", "scale-summary", "scale-overflow", "scale-detail-handoff", "scale-scope-picker"] },
  A06: { os: "Windows 11 24H2", browser: "Edge 140.0", assistiveTechnology: "NVDA 2026.1", viewport: "1440x900", scale: "zoom-200%", profiles: ["B2", "B3"], scopes: ["drawer", "dirty-guard", "inline-errors", "branding-save", "branding-block"] },
  A07: { os: "Windows 11 24H2", browser: "Edge 140.0", assistiveTechnology: "JAWS 2026.0", viewport: "1366x768", scale: "100%", profiles: ["B0"], scopes: ["C1", "C2", "C3"] },
  A08: { os: "Windows 11 24H2", browser: "Chromium 140.0", assistiveTechnology: "JAWS 2026.0", viewport: "320x800", scale: "100%", profiles: ["B1", "B2"], scopes: ["C4", "C5", "C6"] },
  A09: { os: "Windows 11 24H2", browser: "Edge 140.0", assistiveTechnology: "JAWS 2026.0", viewport: "1440x900", scale: "zoom-200%", profiles: ["B2", "B3"], scopes: ["recovery-confirmation", "error-status", "drawer", "branding"] },
  A10: { os: "macOS 15.5", browser: "Safari 18.5", assistiveTechnology: "keine – nur Tastatur", viewport: "1440x900", scale: "100%", profiles: ["B0", "B1"], scopes: ["C1", "C2", "C3", "C4", "C5", "C6"] },
  A11: { os: "Windows 11 24H2", browser: "Firefox 140.0", assistiveTechnology: "keine – nur Tastatur", viewport: "320x800", scale: "100%", profiles: ["B1", "B2"], scopes: ["mobile-core-actions", "overlays"] },
  A12: { os: "Windows 11 24H2", browser: "Chromium 140.0", assistiveTechnology: "keine – visuell, Tastatur und Zeigegerät", viewport: "1440x900+320x800", scale: "zoom-200%", profiles: ["B0", "B1", "B2", "B3"], scopes: ["contrast", "text-spacing", "focus-not-obscured", "reduced-motion", "target-size", "drag-alternative"] }
};

function passingRun() {
  return {
    contractVersion: "1.0.0",
    runId,
    runStartedAt: "2026-07-20T09:00:00+02:00",
    candidate: { packageVersion: "0.3.0", commit: candidateCommit, artifactSha256: candidateSha256 },
    fixtures: {
      setSha256: fixtureSetSha256,
      S1: sha256("fixture-s1"),
      S2: sha256("fixture-s2"),
      S3: sha256("fixture-s3"),
      S4: sha256("fixture-s4"),
      S5: sha256("fixture-s5"),
      S6: sha256("fixture-s6"),
      S7: fixtureSha256
    },
    participants: [120, 180, 240, 280, 300].map((ttfi, index) => {
      const id = `DP-${String(index + 1).padStart(2, "0")}`;
      return {
        id,
        independent: true,
        independenceEvidence: evidence(`${id}/independence`),
        candidateSha256,
        fixtureSetSha256,
        tasks: Object.fromEntries(["C1", "C2", "C3", "C4", "C5", "C6"].map(taskId => [taskId, {
          score: 2,
          durationSeconds: taskId === "C1" ? ttfi : 120,
          censored: false,
          evidence: evidence(`${id}/${taskId}`)
        }])),
        northStar: {
          durationSeconds: 600 + index * 10,
          censored: false,
          noSolutionHint: true,
          noPreparedIntermediate: true,
          sameProfile: true,
          zipDownloaded: true,
          evidence: evidence(`${id}/north-star`)
        }
      };
    }),
    preflight: {
      verify: true,
      reproducible: true,
      e2e: true,
      a11y: true,
      candidateSha256,
      evidence: evidence("preflight")
    },
    scale: { passed: true, candidateSha256, fixtureSha256, evidence: evidence("scale") },
    accessibility: Array.from({ length: 12 }, (_, index) => {
      const id = `A${String(index + 1).padStart(2, "0")}`;
      const matrix = accessibilityMatrix[id];
      return {
        id,
        candidateSha256,
        complete: true,
        openP0P1: 0,
        realDevice: id === "A03",
        environment: {
          os: matrix.os,
          browser: matrix.browser,
          assistiveTechnology: matrix.assistiveTechnology
        },
        configuration: { viewport: matrix.viewport, scale: matrix.scale, profiles: matrix.profiles },
        coverage: matrix.scopes,
        scopeEvidence: Object.fromEntries(matrix.scopes.map(scope => [scope, evidence(`accessibility/${id}/scope/${scope}`)])),
        evidence: evidence(`accessibility/${id}`)
      };
    }),
    triage: { openP0: 0, openP1: 0, deferredFindings: [], evidence: evidence("triage") },
    signoffs: ["validation-owner", "accessibility-lead", "triage-1", "triage-2", "privacy-review"].map(role => ({
      role,
      owner: `owner-${role}`,
      approved: true,
      signedAt: "2026-07-20T12:00:00+02:00",
      evidence: evidence(`signoff/${role}`)
    }))
  };
}

const passing = evaluateDesignPartnerValidationRun(passingRun());
assert.equal(passing.passed, true, JSON.stringify(passing.diagnostics, null, 2));
assert.equal(passing.metrics.ttfi.medianSeconds, 240);
assert.equal(passing.metrics.ttfi.underTenMinutes, 5);
assert.equal(passing.metrics.northStar.passedUnderFifteenMinutes, 5);
assert.equal(passing.metrics.accessibility.completedRows, 12);
assert.equal(passing.metrics.triage.deferredFindings, 0);

const ttfiLimit = passingRun();
ttfiLimit.participants[4].tasks.C1.durationSeconds = 600;
let result = evaluateDesignPartnerValidationRun(ttfiLimit);
assert.equal(result.passed, false);
assert.ok(result.diagnostics.some(item => item.code === "gate.ttfi.all-under-10"));

const slowMedian = passingRun();
slowMedian.participants.forEach((participant, index) => { participant.tasks.C1.durationSeconds = 301 + index; });
result = evaluateDesignPartnerValidationRun(slowMedian);
assert.ok(result.diagnostics.some(item => item.code === "gate.ttfi.median"));

const northStarLimit = passingRun();
northStarLimit.participants[0].northStar.durationSeconds = 900;
result = evaluateDesignPartnerValidationRun(northStarLimit);
assert.ok(result.diagnostics.some(item => item.code === "gate.north-star.all-under-15"));

const preparedIntermediate = passingRun();
preparedIntermediate.participants[0].northStar.noPreparedIntermediate = false;
result = evaluateDesignPartnerValidationRun(preparedIntermediate);
assert.ok(result.diagnostics.some(item => item.code === "gate.north-star.all-under-15"));

const wrongCandidate = passingRun();
wrongCandidate.participants[2].candidateSha256 = sha256("wrong-participant-candidate");
result = evaluateDesignPartnerValidationRun(wrongCandidate);
assert.ok(result.diagnostics.some(item => item.code === "gate.candidate-hash"));

const emulatedTouch = passingRun();
emulatedTouch.accessibility.find(row => row.id === "A03").realDevice = false;
result = evaluateDesignPartnerValidationRun(emulatedTouch);
assert.ok(result.diagnostics.some(item => item.code === "gate.accessibility.real-touch"));

const staleAccessibility = passingRun();
staleAccessibility.accessibility[0].candidateSha256 = sha256("stale-accessibility-candidate");
result = evaluateDesignPartnerValidationRun(staleAccessibility);
assert.ok(result.diagnostics.some(item => item.code === "gate.candidate-hash"));

const genericVersion = passingRun();
genericVersion.accessibility[0].environment.browser = "latest";
result = evaluateDesignPartnerValidationRun(genericVersion);
assert.ok(result.diagnostics.some(item => item.code === "contract.exact-version"));

const missingNumericVersion = passingRun();
missingNumericVersion.accessibility[0].environment.browser = "Safari";
result = evaluateDesignPartnerValidationRun(missingNumericVersion);
assert.ok(result.diagnostics.some(item => item.code === "contract.exact-version"));

const openP1 = passingRun();
openP1.triage.openP1 = 1;
result = evaluateDesignPartnerValidationRun(openP1);
assert.ok(result.diagnostics.some(item => item.code === "gate.triage"));

const missingDeferredFindings = passingRun();
delete missingDeferredFindings.triage.deferredFindings;
result = evaluateDesignPartnerValidationRun(missingDeferredFindings);
assert.ok(result.diagnostics.some(item => item.path === "/triage/deferredFindings" && item.code === "contract.array"));

const validDeferredFinding = passingRun();
validDeferredFinding.triage.deferredFindings = [{
  id: "UX-P2-001",
  priority: "P2",
  publicScope: "Inventory filter result announcement",
  ownerRole: "frontend-maintainers",
  targetDate: "2026-08-15",
  evidence: evidence("triage/deferred/UX-P2-001")
}];
result = evaluateDesignPartnerValidationRun(validDeferredFinding);
assert.equal(result.passed, true, JSON.stringify(result.diagnostics, null, 2));
assert.equal(result.metrics.triage.deferredFindings, 1);

const unownedDeferredFinding = passingRun();
unownedDeferredFinding.triage.deferredFindings = [{
  id: "UX-P2-002",
  priority: "P2",
  publicScope: "TBD",
  ownerRole: "TBD",
  targetDate: "2026-01-01",
  evidence: evidence("triage/deferred/UX-P2-002")
}];
result = evaluateDesignPartnerValidationRun(unownedDeferredFinding);
assert.ok(result.diagnostics.some(item => item.code === "contract.placeholder"));
assert.ok(result.diagnostics.some(item => item.code === "gate.triage.target-date"));

const placeholderEvidence = passingRun();
placeholderEvidence.participants[0].tasks.C2.evidence = ["TBD"];
result = evaluateDesignPartnerValidationRun(placeholderEvidence);
assert.ok(result.diagnostics.some(item => item.code === "contract.evidence-reference"));
assert.equal(result.metrics.taskSuccessCounts.C2, 4, "invalid task evidence must not count as a complete success");

const reusedEvidence = passingRun();
reusedEvidence.participants[0].tasks.C2.evidence = reusedEvidence.participants[0].tasks.C1.evidence;
result = evaluateDesignPartnerValidationRun(reusedEvidence);
assert.ok(result.diagnostics.some(item => item.code === "contract.evidence-reuse"));

const placeholderManifest = passingRun();
placeholderManifest.runId = "TBD";
placeholderManifest.candidate.packageVersion = "TBD";
placeholderManifest.candidate.commit = "TBD";
result = evaluateDesignPartnerValidationRun(placeholderManifest);
assert.ok(result.diagnostics.some(item => item.code === "contract.run-id"));
assert.ok(result.diagnostics.some(item => item.code === "contract.semver"));
assert.ok(result.diagnostics.some(item => item.code === "contract.git-oid"));

const obviousDigestPlaceholders = passingRun();
obviousDigestPlaceholders.candidate.commit = "0".repeat(40);
obviousDigestPlaceholders.candidate.artifactSha256 = `sha256:${"a".repeat(64)}`;
obviousDigestPlaceholders.fixtures.S1 = `sha256:${"1".repeat(64)}`;
result = evaluateDesignPartnerValidationRun(obviousDigestPlaceholders);
assert.ok(result.diagnostics.some(item => item.code === "contract.git-oid-placeholder"));
assert.ok(result.diagnostics.filter(item => item.code === "contract.sha256-placeholder").length >= 2);

const wrongFixtureSet = passingRun();
wrongFixtureSet.participants[0].fixtureSetSha256 = sha256("wrong-fixture-set");
result = evaluateDesignPartnerValidationRun(wrongFixtureSet);
assert.ok(result.diagnostics.some(item => item.code === "gate.fixture-set-hash"));

const wrongAccessibilityMatrix = passingRun();
wrongAccessibilityMatrix.accessibility.find(row => row.id === "A03").environment.os = "Windows 11 24H2";
result = evaluateDesignPartnerValidationRun(wrongAccessibilityMatrix);
assert.ok(result.diagnostics.some(item => item.code === "gate.accessibility.matrix"));

const approvedAccessibilityDeviation = passingRun();
const deviatedRow = approvedAccessibilityDeviation.accessibility.find(row => row.id === "A04");
deviatedRow.environment = { os: "Ubuntu 26.04", browser: "Firefox 140.0", assistiveTechnology: "Orca 49.0" };
deviatedRow.deviation = {
  replaces: ["os", "assistiveTechnology"],
  approvedBeforeRun: true,
  reason: "Documented manufacturer support replacement",
  approvedBy: "accessibility-owner",
  approvedAt: "2026-07-19T12:00:00+02:00",
  evidence: evidence("accessibility/A04/deviation")
};
result = evaluateDesignPartnerValidationRun(approvedAccessibilityDeviation);
assert.equal(result.passed, true, JSON.stringify(result.diagnostics, null, 2));

const deviatedAccessibilityConfiguration = passingRun();
const deviatedConfigurationRow = deviatedAccessibilityConfiguration.accessibility.find(row => row.id === "A04");
deviatedConfigurationRow.environment = { os: "Ubuntu 26.04", browser: "Firefox 140.0", assistiveTechnology: "Orca 49.0" };
deviatedConfigurationRow.configuration.scale = "zoom-200%";
deviatedConfigurationRow.deviation = {
  replaces: ["os", "assistiveTechnology"],
  approvedBeforeRun: true,
  reason: "Documented manufacturer support replacement",
  approvedBy: "accessibility-owner",
  approvedAt: "2026-07-19T12:00:00+02:00",
  evidence: evidence("accessibility/A04/deviation")
};
result = evaluateDesignPartnerValidationRun(deviatedAccessibilityConfiguration);
assert.ok(result.diagnostics.some(item => item.code === "gate.accessibility.matrix"));

const protectedTouchPlatform = passingRun();
const protectedTouchRow = protectedTouchPlatform.accessibility.find(row => row.id === "A03");
protectedTouchRow.environment = { os: "Windows 11 24H2", browser: "Edge 140.0", assistiveTechnology: "JAWS 2026.0" };
protectedTouchRow.deviation = {
  replaces: ["os", "browser", "assistiveTechnology"],
  approvedBeforeRun: true,
  reason: "Invalid attempt to replace the mandatory real-touch platform",
  approvedBy: "accessibility-owner",
  approvedAt: "2026-07-19T12:00:00+02:00",
  evidence: evidence("accessibility/A03/deviation")
};
result = evaluateDesignPartnerValidationRun(protectedTouchPlatform);
assert.ok(result.diagnostics.some(item => item.code === "contract.deviation-field"));
assert.ok(result.diagnostics.some(item => item.path === "/accessibility/A03/environment/os"));

const lateAccessibilityDeviation = passingRun();
const lateDeviationRow = lateAccessibilityDeviation.accessibility.find(row => row.id === "A04");
lateDeviationRow.environment.assistiveTechnology = "Orca 49.0";
lateDeviationRow.deviation = {
  replaces: ["assistiveTechnology"],
  approvedBeforeRun: true,
  reason: "Approval was recorded after the run started",
  approvedBy: "accessibility-owner",
  approvedAt: "2099-07-19T12:00:00+02:00",
  evidence: evidence("accessibility/A04/late-deviation")
};
result = evaluateDesignPartnerValidationRun(lateAccessibilityDeviation);
assert.ok(result.diagnostics.some(item => item.code === "contract.deviation-time"));

const simultaneousAccessibilityDeviation = passingRun();
const simultaneousDeviationRow = simultaneousAccessibilityDeviation.accessibility.find(row => row.id === "A04");
simultaneousDeviationRow.deviation = {
  replaces: ["assistiveTechnology"],
  approvedBeforeRun: true,
  reason: "Approval was recorded exactly when the run started",
  approvedBy: "accessibility-owner",
  approvedAt: simultaneousAccessibilityDeviation.runStartedAt,
  evidence: evidence("accessibility/A04/simultaneous-deviation")
};
result = evaluateDesignPartnerValidationRun(simultaneousAccessibilityDeviation);
assert.ok(result.diagnostics.some(item => item.code === "contract.deviation-time"));

const prefixedMatrixProducts = passingRun();
const prefixedMatrixRow = prefixedMatrixProducts.accessibility.find(row => row.id === "A04");
prefixedMatrixRow.environment = {
  os: "not Windows 11 24H2",
  browser: "not Firefox 140.0",
  assistiveTechnology: "not NVDA 2026.1"
};
result = evaluateDesignPartnerValidationRun(prefixedMatrixProducts);
assert.equal(result.diagnostics.filter(item => item.code === "gate.accessibility.matrix").length, 3);

const fragmentEvidenceBypass = passingRun();
fragmentEvidenceBypass.participants[0].tasks.C2.evidence = [`private://DP-2026-07-19-99/C2#${runId}`];
result = evaluateDesignPartnerValidationRun(fragmentEvidenceBypass);
assert.ok(result.diagnostics.some(item => item.code === "contract.evidence-reference"));

const queryEvidenceBypass = passingRun();
queryEvidenceBypass.participants[0].tasks.C2.evidence = [`private://DP-2026-07-19-99/C2?run=${runId}`];
result = evaluateDesignPartnerValidationRun(queryEvidenceBypass);
assert.ok(result.diagnostics.some(item => item.code === "contract.evidence-reference"));

const otherRunEvidence = passingRun();
otherRunEvidence.participants[0].tasks.C2.evidence = ["private://DP-2026-07-19-99/C2"];
result = evaluateDesignPartnerValidationRun(otherRunEvidence);
assert.ok(result.diagnostics.some(item => item.code === "contract.evidence-run"));

const encodedPlaceholderEvidence = passingRun();
encodedPlaceholderEvidence.participants[0].tasks.C2.evidence = [`private://${runId}/%54%42%44`];
result = evaluateDesignPartnerValidationRun(encodedPlaceholderEvidence);
assert.ok(result.diagnostics.some(item => item.code === "contract.evidence-reference"));

const privateInvalidRunId = passingRun();
privateInvalidRunId.runId = "ContosoTenant42";
result = evaluateDesignPartnerValidationRun(privateInvalidRunId);
assert.ok(result.diagnostics.some(item => item.code === "contract.run-id"));
assert.doesNotMatch(JSON.stringify(result), /ContosoTenant42/u);

const malformedSignoffOwner = passingRun();
malformedSignoffOwner.signoffs.find(item => item.role === "triage-1").owner = { trim: 1 };
result = evaluateDesignPartnerValidationRun(malformedSignoffOwner);
assert.ok(result.diagnostics.some(item => item.path === "/signoffs/triage-1/owner" && item.code === "contract.string"));

for (const invalidSemver of ["1.0.0-..", "1.0.0-01", "1.0.0+a..b", "1.0.0-alpha..1"]) {
  const invalidPackageVersion = passingRun();
  invalidPackageVersion.candidate.packageVersion = invalidSemver;
  result = evaluateDesignPartnerValidationRun(invalidPackageVersion);
  assert.ok(result.diagnostics.some(item => item.code === "contract.semver"), `${invalidSemver} must be rejected`);
}

for (const validSemver of ["1.0.0-alpha.1+build.01", "1.0.0-0a", "1.0.0-01a", "1.0.0--", "1.0.0-x-y-z.--", "1.0.0-rc.1", "10.20.30"]) {
  const completeSemver = passingRun();
  completeSemver.candidate.packageVersion = validSemver;
  result = evaluateDesignPartnerValidationRun(completeSemver);
  assert.equal(result.passed, true, `${validSemver}: ${JSON.stringify(result.diagnostics, null, 2)}`);
}

// A crafted pre-release must be rejected in linear time, not by exponential
// backtracking over ambiguous identifier matches.
const backtrackingSemver = passingRun();
backtrackingSemver.candidate.packageVersion = `0.0.0-0.${"--.".repeat(4000)}!`;
const backtrackingStarted = process.hrtime.bigint();
result = evaluateDesignPartnerValidationRun(backtrackingSemver);
const backtrackingMilliseconds = Number(process.hrtime.bigint() - backtrackingStarted) / 1e6;
assert.ok(result.diagnostics.some(item => item.code === "contract.semver"));
assert.ok(backtrackingMilliseconds < 1000, `semver validation took ${backtrackingMilliseconds} ms`);

const incompleteAccessibilityCoverage = passingRun();
incompleteAccessibilityCoverage.accessibility[0].coverage = ["C1"];
result = evaluateDesignPartnerValidationRun(incompleteAccessibilityCoverage);
assert.ok(result.diagnostics.some(item => item.code === "contract.exact-set"));

const missingScaleAccessibilityScope = passingRun();
const scaleAccessibilityRow = missingScaleAccessibilityScope.accessibility.find(row => row.id === "A05");
scaleAccessibilityRow.coverage = scaleAccessibilityRow.coverage.filter(scope => scope !== "scale-scope-picker");
delete scaleAccessibilityRow.scopeEvidence["scale-scope-picker"];
result = evaluateDesignPartnerValidationRun(missingScaleAccessibilityScope);
assert.ok(result.diagnostics.some(item => item.path === "/accessibility/A05/coverage" && item.code === "contract.exact-set"));

const weakDateTime = passingRun();
weakDateTime.signoffs[0].signedAt = "2026";
result = evaluateDesignPartnerValidationRun(weakDateTime);
assert.ok(result.diagnostics.some(item => item.code === "contract.date-time"));

const prematureSignoff = passingRun();
prematureSignoff.signoffs[0].signedAt = "2026-07-20T08:59:59+02:00";
result = evaluateDesignPartnerValidationRun(prematureSignoff);
assert.ok(result.diagnostics.some(item => item.code === "gate.signoff.time"));

const duplicateTriage = passingRun();
duplicateTriage.signoffs.find(item => item.role === "triage-2").owner = "owner-triage-1";
result = evaluateDesignPartnerValidationRun(duplicateTriage);
assert.ok(result.diagnostics.some(item => item.code === "gate.signoff.distinct-triage"));

const temporaryDirectory = mkdtempSync(join(tmpdir(), "defender-rbac-validation-"));
try {
  const passingPath = join(temporaryDirectory, "passing.json");
  writeFileSync(passingPath, JSON.stringify(passingRun()));
  const cli = spawnSync(process.execPath, ["scripts/validate-design-partner-run.mjs", passingPath, "--json"], {
    encoding: "utf8"
  });
  assert.equal(cli.status, 0, cli.stderr || cli.stdout);
  const cliResult = JSON.parse(cli.stdout);
  assert.equal(cliResult.passed, true);
  assert.equal(Object.hasOwn(cliResult, "file"), false, "JSON output must not disclose the input path");

  const duplicatePath = join(temporaryDirectory, "duplicate.json");
  writeFileSync(duplicatePath, '{"contractVersion":"1.0.0","contractVersion":"1.0.0"}');
  const duplicateCli = spawnSync(process.execPath, ["scripts/validate-design-partner-run.mjs", duplicatePath, "--json"], {
    encoding: "utf8"
  });
  assert.equal(duplicateCli.status, 1);
  assert.equal(JSON.parse(duplicateCli.stdout).diagnostics[0].code, "json.duplicate-key");
  assert.doesNotMatch(duplicateCli.stdout, /contractVersion/u, "duplicate-key output must not echo private input keys");

  const privateRunIdPath = join(temporaryDirectory, "private-run-id.json");
  const privateRunIdDocument = passingRun();
  privateRunIdDocument.runId = "ContosoTenant42";
  writeFileSync(privateRunIdPath, JSON.stringify(privateRunIdDocument));
  const privateRunIdCli = spawnSync(process.execPath, ["scripts/validate-design-partner-run.mjs", privateRunIdPath, "--json"], {
    encoding: "utf8"
  });
  assert.equal(privateRunIdCli.status, 1);
  assert.doesNotMatch(privateRunIdCli.stdout, /ContosoTenant42|defender-rbac-validation-/u, "validation diagnostics must not echo invalid run IDs or paths");

  const privateParsePath = join(temporaryDirectory, "private-parse.json");
  writeFileSync(privateParsePath, "ContosoTenant42");
  const privateParseCli = spawnSync(process.execPath, ["scripts/validate-design-partner-run.mjs", privateParsePath, "--json"], {
    encoding: "utf8"
  });
  assert.equal(privateParseCli.status, 1);
  assert.doesNotMatch(privateParseCli.stdout, /ContosoTenant42|defender-rbac-validation-/u, "parse diagnostics must not echo input fragments or paths");
} finally {
  rmSync(temporaryDirectory, { recursive: true, force: true });
}

console.log("design partner validation gate tests ok");

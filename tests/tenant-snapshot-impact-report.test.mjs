import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { assessImportDocument } from "../src/app/node-import-trust.mjs";
import { createTenantSnapshotImpactReport } from "../src/domain/tenant-snapshot-impact-report.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const repoRoot = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const fixture = JSON.parse(readFileSync(join(repoRoot, "fixtures/tenant-snapshots/valid/complete-canonical.json"), "utf8"));
const before = withRecomputedTenantSnapshotContentHash(fixture);

function laterSnapshot(mutate) {
  const snapshot = structuredClone(before);
  snapshot.snapshotId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0002";
  snapshot.capturedAt = "2026-07-18T10:00:00.000Z";
  snapshot.publishedAt = "2026-07-18T10:01:00.000Z";
  for (const source of snapshot.sources) {
    source.startedAt = "2026-07-18T09:59:00.000Z";
    source.completedAt = "2026-07-18T10:00:30.000Z";
  }
  for (const entities of Object.values(snapshot.data)) {
    for (const entity of entities) entity.capturedAt = "2026-07-18T10:00:00.000Z";
  }
  mutate?.(snapshot);
  return withRecomputedTenantSnapshotContentHash(snapshot);
}

async function assess(snapshot) {
  return assessImportDocument(snapshot, {
    maxAgeMs: 365 * 24 * 60 * 60 * 1000,
    externallyTrusted: false,
    allowDeletionAuthority: false
  });
}

const beforeAssessment = await assess(before);

// A time-only successor has no semantic impact and stays deterministic.
{
  const after = laterSnapshot();
  const afterAssessment = await assess(after);
  const report = createTenantSnapshotImpactReport({ before, after, beforeAssessment, afterAssessment });
  assert.equal(report.decision.status, "no-change");
  assert.equal(report.risk, "none");
  assert.equal(report.changeSummary.added, 0);
  assert.equal(report.changeSummary.removed, 0);
  assert.equal(report.changeSummary.changed, 0);
  assert.ok(report.capabilityTransitions.every(item => item.direction === "unchanged"));
  assert.deepEqual(
    createTenantSnapshotImpactReport({ before, after, beforeAssessment, afterAssessment }),
    report,
    "impact report must be deterministic"
  );
}

// Unknown provider actions and incomplete-source removals require review, but
// an absent entity is explicitly not promoted to a deletion claim.
const changed = laterSnapshot(snapshot => {
  snapshot.status = "partial";
  snapshot.publishedAt = null;
  snapshot.data.defenderRoleAssignments = [];
  snapshot.data.defenderRoleDefinitions[0].payload.rolePermissions[0].allowedResourceActions.push(
    "microsoft.xdr/future/provider/action/read"
  );
  snapshot.sources[0].status = "partial";
  snapshot.sources[0].errors = [{ code: "graph.page-failed", message: "Synthetic page failure", retryable: true }];
});
const changedAssessment = await assess(changed);
assert.equal(changedAssessment.trust.schema.status, "pass");
assert.equal(changedAssessment.trust.semantics.status, "pass");
assert.equal(changedAssessment.trust.integrity.status, "pass");
const changedReport = createTenantSnapshotImpactReport({
  before,
  after: changed,
  beforeAssessment,
  afterAssessment: changedAssessment
});
assert.equal(changedReport.decision.status, "review-required");
assert.equal(changedReport.risk, "high");
assert.deepEqual(changedReport.actions.introducedUnknown, ["microsoft.xdr/future/provider/action/read"]);
assert.equal(changedReport.inventory.delta.assignments, -1);
const assignmentsImpact = changedReport.collections.find(item => item.collection === "defenderRoleAssignments");
assert.equal(assignmentsImpact.counts.removed, 1);
assert.equal(assignmentsImpact.removalEvidence, "unconfirmed");
assert.ok(changedReport.decision.reasons.includes("impact.removal-unconfirmed"));
assert.ok(changedReport.diagnostics.some(item => item.code === "timeline-diff.removal-not-authoritative"));

await assert.rejects(
  async () => createTenantSnapshotImpactReport({
    before,
    after: changed,
    beforeAssessment,
    afterAssessment: { ...changedAssessment, trust: { ...changedAssessment.trust, integrity: { status: "fail" } } }
  }),
  error => error.code === "impact.untrusted-input"
);
await assert.rejects(
  async () => {
    const mismatched = structuredClone(changed);
    mismatched.status = "failed";
    return createTenantSnapshotImpactReport({
      before,
      after: mismatched,
      beforeAssessment,
      afterAssessment: changedAssessment
    });
  },
  error => error.code === "impact.assessment-mismatch"
);

// CLI supports human review, JSON automation and owner-only report files.
const workDirectory = mkdtempSync(join(tmpdir(), "tenant-impact-"));
const beforePath = join(workDirectory, "before.json");
const afterPath = join(workDirectory, "after.json");
const outputPath = join(workDirectory, "impact.json");
writeFileSync(beforePath, `${JSON.stringify(before, null, 2)}\n`);
writeFileSync(afterPath, `${JSON.stringify(changed, null, 2)}\n`);
const cli = join(repoRoot, "scripts/report-tenant-snapshot-impact.mjs");

const human = spawnSync(process.execPath, [cli, "--before", beforePath, "--after", afterPath], { encoding: "utf8" });
assert.equal(human.status, 0, human.stderr);
assert.match(human.stdout, /review-required/u);
assert.match(human.stdout, /Removal NOT confirmed/u);
assert.match(human.stdout, /microsoft\.xdr\/future\/provider\/action\/read/u);

const json = spawnSync(process.execPath, [cli, "--before", beforePath, "--after", afterPath, "--json"], { encoding: "utf8" });
assert.equal(json.status, 0, json.stderr);
assert.equal(JSON.parse(json.stdout).risk, "high");

const output = spawnSync(process.execPath, [cli, "--before", beforePath, "--after", afterPath, "--output", outputPath], { encoding: "utf8" });
assert.equal(output.status, 0, output.stderr);
assert.equal(JSON.parse(readFileSync(outputPath, "utf8")).decision.status, "review-required");
assert.equal(statSync(outputPath).mode & 0o777, 0o600);

const corrupt = structuredClone(changed);
corrupt.contentHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const corruptPath = join(workDirectory, "corrupt.json");
writeFileSync(corruptPath, JSON.stringify(corrupt));
const rejected = spawnSync(process.execPath, [cli, "--before", beforePath, "--after", corruptPath], { encoding: "utf8" });
assert.equal(rejected.status, 1);
assert.match(rejected.stderr, /integrity/u);

console.log("tenant snapshot impact report tests ok");

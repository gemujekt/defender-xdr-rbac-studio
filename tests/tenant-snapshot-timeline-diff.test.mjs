import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { diffTenantSnapshots } from "../src/domain/tenant-snapshot-timeline-diff.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const repoRoot = join(fileURLToPath(new URL(".", import.meta.url)), "..");
const canonicalFixture = JSON.parse(readFileSync(join(repoRoot, "fixtures/tenant-snapshots/valid/complete-canonical.json"), "utf8"));

const clone = value => structuredClone(value);

function laterSnapshot(mutate) {
  const snapshot = clone(canonicalFixture);
  snapshot.snapshotId = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeee0002";
  snapshot.capturedAt = "2026-07-18T10:00:00.000Z";
  snapshot.publishedAt = "2026-07-18T10:01:00.000Z";
  for (const source of snapshot.sources) {
    source.startedAt = "2026-07-18T09:59:55.000Z";
    source.completedAt = "2026-07-18T10:00:04.000Z";
  }
  for (const collection of Object.keys(snapshot.data)) {
    for (const entity of snapshot.data[collection]) entity.capturedAt = "2026-07-18T10:00:30.000Z";
  }
  mutate?.(snapshot);
  return withRecomputedTenantSnapshotContentHash(snapshot);
}

// Unchanged tenant → deterministic empty diff.
{
  const result = diffTenantSnapshots({ before: canonicalFixture, after: laterSnapshot() });
  assert.equal(result.meta.hasDifferences, false);
  assert.deepEqual(result.summary, { added: 0, removed: 0, changed: 0, unchanged: result.summary.unchanged });
  assert.ok(result.summary.unchanged > 0);
  assert.deepEqual(result.diagnostics, []);
  const rerun = diffTenantSnapshots({ before: canonicalFixture, after: laterSnapshot() });
  assert.equal(JSON.stringify(result), JSON.stringify(rerun), "diff must be deterministic");
}

// Added, removed, and changed entities are classified with enrichment.
{
  const after = laterSnapshot(snapshot => {
    const definitions = snapshot.data.defenderRoleDefinitions;
    definitions[0].payload.rolePermissions[0].allowedResourceActions = [
      ...definitions[0].payload.rolePermissions[0].allowedResourceActions,
      "microsoft.xdr/secops/securitydata/response/manage"
    ];
    definitions.push({
      sourceId: "99999999-9999-4999-8999-999999999999",
      sourceKind: "graph-defender",
      capturedAt: "2026-07-18T10:00:30.000Z",
      rawRef: null,
      payload: {
        id: "99999999-9999-4999-8999-999999999999",
        displayName: "Timeline Neu",
        isBuiltIn: false,
        rolePermissions: [{ allowedResourceActions: ["microsoft.xdr/configuration/security/read"] }]
      }
    });
    snapshot.data.defenderRoleAssignments = [];
  });
  const result = diffTenantSnapshots({ before: canonicalFixture, after });
  assert.equal(result.meta.hasDifferences, true);
  assert.equal(result.summary.added, 1);
  assert.equal(result.summary.changed, 1);
  assert.ok(result.summary.removed >= 1);

  const definitions = result.collections.find(entry => entry.collection === "defenderRoleDefinitions");
  const changed = definitions.entries.find(entry => entry.change === "changed");
  assert.deepEqual(changed.changedKeys, ["rolePermissions"]);
  assert.deepEqual(changed.allowedResourceActionsAdded, ["microsoft.xdr/secops/securitydata/response/manage"]);
  assert.equal(changed.allowedResourceActionsRemoved, undefined);
  const added = definitions.entries.find(entry => entry.change === "added");
  assert.equal(added.label, "Timeline Neu");

  const assignments = result.collections.find(entry => entry.collection === "defenderRoleAssignments");
  assert.ok(assignments.counts.removed >= 1);
  assert.equal(assignments.coverage.after, "complete");
  assert.deepEqual(result.diagnostics, [], "complete coverage must not warn about removals");
}

// The machine record and the portal record of a device group share an ID. Each
// is compared with its own predecessor.
{
  const withGroups = (snapshot, rank) => {
    snapshot.data.deviceGroupObservations = [["mde-machines", { rbacGroupName: "Servers" }], ["portal-evidence", { name: "Servers", rank }]]
      .map(([sourceKind, payload]) => ({ sourceId: "7", sourceKind, capturedAt: snapshot.capturedAt, rawRef: null, payload: { id: "7", ...payload } }));
  };
  const before = structuredClone(canonicalFixture);
  withGroups(before, "1");
  const result = diffTenantSnapshots({ before, after: laterSnapshot(snapshot => withGroups(snapshot, "2")) });
  const groups = result.collections.find(entry => entry.collection === "deviceGroupObservations");
  assert.deepEqual(groups.entries.map(entry => [entry.sourceId, entry.change, entry.changedKeys]), [["7", "changed", ["rank"]]]);
  assert.equal(groups.counts.unchanged, 1);
  assert.equal(result.diagnostics.some(item => item.code === "timeline-diff.duplicate-source-id"), false);
}

// Removals from an incompletely covered collection warn instead of claiming deletion.
{
  const after = laterSnapshot(snapshot => {
    snapshot.data.defenderRoleAssignments = [];
    const defenderSource = snapshot.sources.find(source => source.collections.includes("defenderRoleAssignments"));
    defenderSource.status = "partial";
    defenderSource.errors = [{ code: "graph.collection-failed", message: "Test partial outage", retryable: true }];
  });
  const result = diffTenantSnapshots({ before: canonicalFixture, after });
  const warning = result.diagnostics.find(diagnostic => diagnostic.code === "timeline-diff.removal-not-authoritative");
  assert.ok(warning, "expected non-authoritative removal warning");
  assert.match(warning.message, /not proof of deletion/u);
}

// Contract guards: tenant mismatch, order, identical snapshot, wrong kind.
{
  const foreign = laterSnapshot(snapshot => { snapshot.tenant.id = "00000000-0000-4000-8000-00000000ffff"; });
  assert.throws(() => diffTenantSnapshots({ before: canonicalFixture, after: foreign }), error => error.code === "timeline-diff.tenant-mismatch");
  assert.throws(() => diffTenantSnapshots({ before: laterSnapshot(), after: canonicalFixture }), error => error.code === "timeline-diff.not-chronological");
  assert.throws(() => diffTenantSnapshots({ before: canonicalFixture, after: canonicalFixture }), error => error.code === "timeline-diff.same-snapshot");
  assert.throws(() => diffTenantSnapshots({ before: { kind: "other" }, after: laterSnapshot() }), error => error.code === "timeline-diff.not-a-tenant-snapshot");
}

// CLI: JSON output, human output, and fail-closed validation path.
{
  const workDirectory = mkdtempSync(join(tmpdir(), "snapshot-timeline-diff-"));
  const beforePath = join(workDirectory, "before.json");
  const afterPath = join(workDirectory, "after.json");
  // The checked-in canonical fixture intentionally carries a placeholder
  // contentHash; the CLI enforces integrity, so both files need real hashes.
  writeFileSync(beforePath, `${JSON.stringify(withRecomputedTenantSnapshotContentHash(canonicalFixture), null, 2)}\n`);
  writeFileSync(afterPath, `${JSON.stringify(laterSnapshot(snapshot => {
    snapshot.data.defenderCustomAppScopes.push({
      sourceId: "88888888-8888-4888-8888-888888888888",
      sourceKind: "graph-defender",
      capturedAt: "2026-07-18T10:00:30.000Z",
      rawRef: null,
      payload: { id: "88888888-8888-4888-8888-888888888888", displayName: "Timeline Scope", type: "DeviceGroup" }
    });
  }), null, 2)}\n`);

  const cli = join(repoRoot, "scripts/diff-tenant-snapshots.mjs");
  const jsonRun = spawnSync(process.execPath, [cli, "--before", beforePath, "--after", afterPath, "--json"], { encoding: "utf8" });
  assert.equal(jsonRun.status, 0, jsonRun.stderr);
  const parsed = JSON.parse(jsonRun.stdout);
  assert.equal(parsed.summary.added, 1);
  assert.equal(parsed.meta.hasDifferences, true);

  const humanRun = spawnSync(process.execPath, [cli, beforePath, afterPath], { encoding: "utf8" });
  assert.equal(humanRun.status, 0, humanRun.stderr);
  assert.match(humanRun.stdout, /defenderCustomAppScopes/u);
  assert.match(humanRun.stdout, /ADDED 88888888-8888-4888-8888-888888888888/u);

  const corruptPath = join(workDirectory, "corrupt.json");
  const corrupt = laterSnapshot();
  corrupt.contentHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
  writeFileSync(corruptPath, `${JSON.stringify(corrupt, null, 2)}\n`);
  const corruptRun = spawnSync(process.execPath, [cli, "--before", beforePath, "--after", corruptPath], { encoding: "utf8" });
  assert.equal(corruptRun.status, 1, "tampered content hash must fail closed");
  assert.match(corruptRun.stderr, /integrity/u);

  const usageRun = spawnSync(process.execPath, [cli, "--before", beforePath], { encoding: "utf8" });
  assert.equal(usageRun.status, 2);
  assert.match(usageRun.stderr, /Required option missing: --after/u);

  // The tenant check fails closed. A missing or empty value (for
  // example an empty shell variable in CI) is an invocation error, never a
  // silently skipped check; typos and stray arguments are rejected as well.
  const run = arguments_ => spawnSync(process.execPath, [cli, ...arguments_], { encoding: "utf8" });
  const tenantId = String(canonicalFixture.tenant.id);
  const failClosed = [
    [["--before", beforePath, "--after", afterPath, "--expected-tenant-id"], /Missing value for --expected-tenant-id/u],
    [["--before", beforePath, "--after", afterPath, "--expected-tenant-id", ""], /An empty value for --expected-tenant-id/u],
    [["--before", beforePath, "--after", afterPath, "--expected-tenant-id", "   "], /An empty value for --expected-tenant-id/u],
    [["--before", beforePath, "--after", afterPath, "--expected-tenant-id", "not-a-guid"], /GUID format/u],
    [["--before", beforePath, "--after", afterPath, "--jsn"], /Unknown option: --jsn\. Did you mean --json\?/u],
    [["--before", beforePath, "--after", afterPath, "--bogus"], /Unknown option: --bogus/u],
    [["--before", "--after", afterPath], /Missing value for --before/u],
    [["--before", beforePath, afterPath], /Unexpected argument/u],
    [["--before", beforePath, "--after", afterPath, "--json", "--json"], /Option specified more than once: --json/u]
  ];
  for (const [arguments_, message] of failClosed) {
    const execution = run(arguments_);
    assert.equal(execution.status, 2, `${arguments_.join(" ")} must be an invocation error: ${execution.stderr}`);
    assert.match(execution.stderr, message);
    assert.equal(execution.stdout, "", "no diff may be printed for a rejected invocation");
  }
  const wrongTenant = run(["--before", beforePath, "--after", afterPath, "--expected-tenant-id", "00000000-0000-4000-8000-000000000000"]);
  assert.equal(wrongTenant.status, 1);
  assert.match(wrongTenant.stderr, /Tenant ID differs from --expected-tenant-id/u);
  const matchingTenant = run(["--before", beforePath, "--after", afterPath, "--expected-tenant-id", tenantId.toUpperCase(), "--json"]);
  assert.equal(matchingTenant.status, 0, matchingTenant.stderr);
  assert.equal(JSON.parse(matchingTenant.stdout).summary.added, 1);
  const inlineValue = run([`--before=${beforePath}`, `--after=${afterPath}`, `--expected-tenant-id=${tenantId}`, "--json"]);
  assert.equal(inlineValue.status, 0, inlineValue.stderr);

  const help = run(["--help"]);
  assert.equal(help.status, 0);
  assert.equal(help.stderr, "");
  assert.match(help.stdout, /^Compare two reviewed tenant snapshots of the same tenant/u);
  assert.match(help.stdout, /--expected-tenant-id <guid>/u);
  assert.match(help.stdout, /Exit codes:/u);

  const missingFile = run(["--before", join(workDirectory, "missing.json"), "--after", afterPath]);
  assert.equal(missingFile.status, 1);
  assert.match(missingFile.stderr, /Before state: Input file not found: .*missing\.json \(--before\)/u);
  assert.doesNotMatch(missingFile.stderr, /ENOENT/u);
}

console.log("tenant snapshot timeline diff tests ok");

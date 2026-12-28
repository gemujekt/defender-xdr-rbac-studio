import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";

import { assessImportText } from "../src/app/node-import-trust.mjs";
import { IMPORT_FILE_MAX_BYTES } from "../src/application/import-text-assessment.mjs";
import { buildImportPlan } from "../src/domain/import-review.mjs";
import { exporterShapedSnapshot } from "./exporter-shaped-snapshot.mjs";

const PRINCIPAL_LIMIT = 20_000;
const DEVICE_GROUP_LIMIT = 2_000;
const SAMPLE_COUNT = 5;
const P95_BUDGET_MS = 5_000;
const assessmentOptions = {
  now: Date.parse("2026-07-19T12:01:00.000Z"),
  maxAgeMs: 5 * 60 * 1000
};

const principals = Array.from({ length: PRINCIPAL_LIMIT }, (_, index) => ({
  id: `principal-${index}`,
  type: index % 4 === 0 ? "user" : "group",
  displayName: `Principal ${index}`
}));

const deviceGroups = Array.from({ length: DEVICE_GROUP_LIMIT }, (_, index) => {
  const fallback = index === DEVICE_GROUP_LIMIT - 1;
  return {
    id: `device-group-${index}`,
    name: fallback ? "Ungrouped devices" : `Device Group ${index}`,
    rank: fallback ? null : index + 1,
    rules: fallback ? [] : [{
      property: "tag",
      operator: "contains",
      values: [`performance-${index}`]
    }],
    accessGroupIds: [`principal-${index * 4 + 1}`],
    deviceCount: index,
    isDefault: fallback,
    locked: fallback
  };
});

const fixtureText = JSON.stringify({
  schemaVersion: "1.1.0",
  meta: {
    tenantName: "Performance Budget Fixture",
    updatedAt: "2026-07-19T12:00:00.000Z"
  },
  principals,
  roles: [],
  deviceGroups,
  importedEntraRoles: []
});

assert.ok(fixtureText.length > 1_500_000, "large fixture must remain representative");

const samples = [];
for (let index = 0; index < SAMPLE_COUNT; index += 1) {
  const startedAt = performance.now();
  const result = await assessImportText(fixtureText, assessmentOptions);
  samples.push(performance.now() - startedAt);

  assert.equal(result.valid, true, `large import sample ${index + 1} must remain valid`);
  assert.equal(result.trust.schema.status, "pass");
  assert.equal(result.trust.semantics.status, "pass");
  assert.equal(result.trust.freshness.status, "unverified", "a local project states no capture time");
  assert.equal(result.authoritative, false, "a local file must not gain deletion authority");
}

samples.sort((left, right) => left - right);
const p95Index = Math.max(0, Math.ceil(samples.length * 0.95) - 1);
const p95Ms = samples[p95Index];
assert.ok(
  p95Ms < P95_BUDGET_MS,
  `large import P95 ${p95Ms.toFixed(1)} ms exceeds ${P95_BUDGET_MS} ms budget`
);

console.log(
  `large import performance ok: ${(fixtureText.length / 1_000_000).toFixed(2)} MB · `
  + `${PRINCIPAL_LIMIT} principals · ${DEVICE_GROUP_LIMIT} device groups · `
  + `P95 ${p95Ms.toFixed(1)} ms / ${P95_BUDGET_MS} ms`
);

// Re-importing into a populated project exercises matching, not just parsing.
const current = { principals, deviceGroups };
const incoming = structuredClone(current);
const reviewSamples = [];
for (let index = 0; index < SAMPLE_COUNT; index += 1) {
  const startedAt = performance.now();
  const plan = buildImportPlan({ current, incoming });
  reviewSamples.push(performance.now() - startedAt);
  assert.equal(plan.counts.unchanged, PRINCIPAL_LIMIT + DEVICE_GROUP_LIMIT);
  assert.equal(plan.entries.length, PRINCIPAL_LIMIT + DEVICE_GROUP_LIMIT);
  assert.deepEqual(plan.issues, []);
}
const reviewP95Ms = reviewSamples.sort((left, right) => left - right)[p95Index];
assert.ok(reviewP95Ms < P95_BUDGET_MS, `populated import review P95 ${reviewP95Ms.toFixed(1)} ms exceeds ${P95_BUDGET_MS} ms budget`);
assert.deepEqual(current, incoming, "review must leave both projects unchanged");
console.log(`populated import review performance ok: ${PRINCIPAL_LIMIT + DEVICE_GROUP_LIMIT} entities · P95 ${reviewP95Ms.toFixed(1)} ms / ${P95_BUDGET_MS} ms`);

// A snapshot as the exporter writes it, group members included, close to the
// limits of the browser import. CPU time, because a single sample would follow
// the load of the machine.
const membershipRows = 30_000;
const SNAPSHOT_BUDGET_MS = 10_000;
const snapshotText = JSON.stringify(exporterShapedSnapshot({ membershipRows, uniqueMembers: 19_000, capturedAt: "2026-07-19T12:00:00.000Z" }));
const snapshotCpuStart = process.cpuUsage();
const snapshotResult = await assessImportText(snapshotText, assessmentOptions);
const snapshotCpu = process.cpuUsage(snapshotCpuStart);
const snapshotMs = (snapshotCpu.user + snapshotCpu.system) / 1000;
assert.deepEqual(snapshotResult.diagnostics, []);
assert.equal(snapshotResult.valid, true);
assert.ok(Buffer.byteLength(snapshotText) < IMPORT_FILE_MAX_BYTES);
assert.ok(snapshotMs < SNAPSHOT_BUDGET_MS, `exporter-shaped import ${snapshotMs.toFixed(1)} ms CPU exceeds ${SNAPSHOT_BUDGET_MS} ms budget`);
console.log(`exporter-shaped import performance ok: ${(Buffer.byteLength(snapshotText) / 1024 / 1024).toFixed(1)} MB · ${membershipRows} membership rows · ${snapshotMs.toFixed(1)} ms CPU / ${SNAPSHOT_BUDGET_MS} ms`);

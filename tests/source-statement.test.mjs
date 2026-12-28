import assert from "node:assert/strict";

import { hasSourceStatement, joinSourceIssues, mergeSourceStatement, sourceCaptureTime } from "../src/domain/source-statement.mjs";

const captured = "2026-07-20T09:30:00.000Z", exported = "2026-12-28T10:31:00.000Z";
const snapshotTrust = {
  schema: { status: "pass", valid: true },
  integrity: { status: "pass", valid: true, trusted: false, authenticity: "unverified" },
  completeness: { status: "pass", complete: true, declaredStatus: "complete" },
  freshness: { status: "fail", timestamp: "2026-07-20T09:31:00.000Z", maxAgeMs: 86_400_000 }
};
const snapshotSync = { mode: "file", status: "stale", lastUpdatedAt: captured, sourceName: "tenant.json", trust: snapshotTrust, issues: [{ severity: "warning", code: "source-partial", message: "PIM: partial" }] };
const unknownTrust = { integrity: { status: "not-applicable" }, completeness: { status: "unverified" }, freshness: { status: "unverified", timestamp: null } };

// A model that nobody captured has no capture time, whatever date it carries.
assert.equal(hasSourceStatement({ mode: "local", lastUpdatedAt: exported }), false);
assert.equal(sourceCaptureTime({ mode: "local", lastUpdatedAt: exported }), null);
assert.equal(sourceCaptureTime(undefined), null);

assert.equal(sourceCaptureTime(snapshotSync), captured);
assert.equal(sourceCaptureTime({ ...snapshotSync, mode: "scenario" }), captured, "a scenario keeps the capture time of its source");
assert.equal(sourceCaptureTime({ mode: "file", lastUpdatedAt: captured, trust: { freshness: { status: "pass", maxAgeMs: 1 } } }), captured, "records without a stated time keep the stored one");
assert.equal(sourceCaptureTime({ mode: "file", lastUpdatedAt: "no date" }), null);

// lastUpdatedAt must stay a date for older versions; the trust record says that it is no capture time.
assert.equal(sourceCaptureTime({ mode: "file", lastUpdatedAt: exported, trust: unknownTrust }), null);
assert.equal(sourceCaptureTime({ mode: "local", lastUpdatedAt: exported, trust: { ...snapshotTrust, freshness: { timestamp: "yesterday" } } }), null);

// Version 0.5.0 stored the export time of a project file as if it were the capture time.
const legacyProjectTrust = { integrity: { status: "not-applicable" }, completeness: { status: "pass", requiredCollections: ["roles"] }, freshness: { status: "pass", timestamp: exported } };
assert.equal(sourceCaptureTime({ mode: "local", lastUpdatedAt: exported, trust: legacyProjectTrust }), null);
assert.equal(sourceCaptureTime({ mode: "local", lastUpdatedAt: captured, trust: { ...legacyProjectTrust, freshness: { ...legacyProjectTrust.freshness, timestamp: captured, basis: "source-statement" } } }), captured);

{
  const incoming = { mode: "local", status: "partial", lastUpdatedAt: exported, sourceName: "mini.csv", trust: unknownTrust, issues: [{ severity: "warning", code: "csv", message: "Row 2" }] };
  const before = structuredClone(snapshotSync), merged = mergeSourceStatement(snapshotSync, incoming, { fileName: "mini.csv" });
  assert.equal(sourceCaptureTime(merged), captured, "a file without a capture time must not make the data look younger");
  assert.equal(merged.sourceName, "tenant.json");
  assert.equal(merged.status, "stale");
  assert.deepEqual(merged.trust, snapshotTrust);
  assert.deepEqual(merged.issues.map(issue => issue.code), ["file-added", "source-partial", "csv"]);
  assert.match(merged.issues[0].message, /mini\.csv was added.*capture time is not in the file/u);
  assert.deepEqual(snapshotSync, before);
}

{
  const newer = { ...snapshotSync, status: "complete", lastUpdatedAt: exported, trust: { ...snapshotTrust, freshness: { status: "pass", timestamp: exported } } };
  assert.equal(sourceCaptureTime(mergeSourceStatement(snapshotSync, newer)), captured);
  assert.equal(mergeSourceStatement(snapshotSync, newer).trust.freshness.status, "fail");
  const older = mergeSourceStatement(newer, snapshotSync, { fileName: "old.json" });
  assert.equal(sourceCaptureTime(older), captured, "the older capture time applies in both directions");
  assert.equal(older.trust.freshness.status, "fail");
  assert.equal(older.status, "stale");
  assert.match(older.issues[0].message, new RegExp(`The older capture time applies: ${captured}`, "u"));
}

{
  const failed = { ...snapshotSync, trust: { ...snapshotTrust, schema: { status: "fail", valid: false } } };
  assert.equal(mergeSourceStatement(snapshotSync, failed).trust.schema.status, "fail", "a failed check of the added file stays visible");
  const unknown = { mode: "local", status: "partial", lastUpdatedAt: exported, trust: unknownTrust, issues: [] };
  assert.equal(sourceCaptureTime(mergeSourceStatement(unknown, snapshotSync)), null, "data of unknown age do not get the time of the added file");
}

{
  const local = { mode: "local", status: "complete", lastUpdatedAt: exported, sourceName: "Local project", snapshotId: null, issues: [] };
  const merged = mergeSourceStatement(local, { ...snapshotSync, mode: "local" });
  assert.equal(sourceCaptureTime(merged), captured, "a purely local model takes over the statement of the file");
  assert.equal(merged.sourceName, "tenant.json");
  assert.equal(merged.snapshotId, null);
}

assert.deepEqual(joinSourceIssues([{ code: "a", message: "1" }], undefined, [{ code: "a", message: "1" }, "text"]), [{ code: "a", message: "1" }, "text"]);
assert.equal(joinSourceIssues(Array.from({ length: 150 }, (_, index) => ({ code: "n", message: String(index) }))).length, 100);

console.log("source statement contract ok: capture time, unknown time, merge keeps the older statement");

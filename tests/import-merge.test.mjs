import assert from "node:assert/strict";

import { joinAuditLogs, joinEvidenceVerifications, mergeFindingReviews, mergeImportEvidence, mergePolicyPacks } from "../src/application/import-merge.mjs";

{
  const event = (id, at) => ({ id, at, title: id });
  const current = [event("c", "2026-12-03T00:00:00.000Z"), event("a", "2026-12-01T00:00:00.000Z")], incoming = [event("b", "2026-12-02T00:00:00.000Z"), { ...event("a", "2026-12-01T00:00:00.000Z"), title: "file" }];
  assert.deepEqual(joinAuditLogs(current, incoming).map(item => [item.id, item.title]), [["c", "c"], ["b", "b"], ["a", "a"]]);
  assert.deepEqual(joinAuditLogs([], incoming).map(item => item.id), ["b", "a"]);
  assert.deepEqual(joinAuditLogs(current, undefined), current);
  assert.equal(joinAuditLogs(Array.from({ length: 150 }, (_, index) => event(`x${index}`, "2026-12-01T00:00:00.000Z")), current).length, 150);
  assert.equal(joinEvidenceVerifications(Array.from({ length: 25 }, (_, index) => ({ id: `r${index}`, verifiedAt: "2026-12-01T00:00:00.000Z" })), [{ id: "n", verifiedAt: "2026-12-05T00:00:00.000Z" }])[0].id, "n");
  assert.equal(joinEvidenceVerifications(Array.from({ length: 30 }, (_, index) => ({ id: `r${index}` })), []).length, 25);
}

{
  const review = (findingId, at, decision) => ({ findingId, status: at ? "triaged" : "open", attestations: at ? [{ at, decision }] : [] });
  const current = [review("a", "2026-12-01T00:00:00.000Z", "project"), review("b", "2026-12-02T00:00:00.000Z", "project"), review("c", "2026-12-01T00:00:00.000Z", "project"), review("d", null), review("e", "2026-12-01T00:00:00.000Z", "same")];
  const before = structuredClone(current);
  const incoming = [review("b", "2026-12-01T00:00:00.000Z", "file"), review("c", "2026-12-03T00:00:00.000Z", "file"), review("d", "2026-12-03T00:00:00.000Z", "file"), review("a", null), { attestations: [{ decision: "same", at: "2026-12-01T00:00:00.000Z" }], status: "triaged", findingId: "e" }, review("f", "2026-12-03T00:00:00.000Z", "file")];
  const { reviews, differing } = mergeFindingReviews(current, incoming);
  assert.deepEqual(reviews.map(item => [item.findingId, item.attestations.at(-1)?.decision]), [["a", "project"], ["b", "project"], ["c", "file"], ["d", "file"], ["e", "same"], ["f", "file"]]);
  assert.deepEqual(differing.map(({ findingId, kept, decidedAt }) => [findingId, kept, decidedAt]), [["b", "project", "2026-12-02T00:00:00.000Z"], ["c", "file", "2026-12-03T00:00:00.000Z"]]);
  assert.deepEqual(current, before);
  assert.deepEqual(mergeFindingReviews(current, []).reviews, current, "a file without decisions removes none");
  assert.deepEqual(mergeFindingReviews(current, undefined), { reviews: current, differing: [] });
  // The same time and another content: the decision of the project stays.
  assert.equal(mergeFindingReviews([current[0]], [review("a", "2026-12-01T00:00:00.000Z", "file")]).differing[0].kept, "project");
}

{
  const pack = (id, version, source) => ({ id, version, source });
  assert.deepEqual(mergePolicyPacks([pack("x", "1.0.0", "project")], [pack("x", "1.0.0", "file"), pack("x", "2.0.0", "file"), pack("y", "1.0.0", "file")]), [pack("x", "1.0.0", "project"), pack("x", "2.0.0", "file"), pack("y", "1.0.0", "file")]);
  assert.deepEqual(mergePolicyPacks([pack("x", "1.0.0", "project")], []), [pack("x", "1.0.0", "project")]);
}

{
  const stored = { transitiveMemberships: [{ memberId: "a", groupId: "g" }], snapshot: { sources: [] }, customAppScopes: [{ id: "1" }] };
  assert.deepEqual(mergeImportEvidence(stored, { transitiveMemberships: [], customAppScopes: [{ id: "2" }], bundleCounts: { roles: 1 } }), { ...stored, customAppScopes: [{ id: "2" }], bundleCounts: { roles: 1 } }, "a file without memberships removes none");
  assert.deepEqual(mergeImportEvidence(stored, { transitiveMemberships: [{ memberId: "b", groupId: "g" }] }).transitiveMemberships, [{ memberId: "b", groupId: "g" }]);
  assert.deepEqual(mergeImportEvidence(undefined, { transitiveMemberships: [] }), { transitiveMemberships: [] }, "a new project takes over the evidence unchanged");
}

console.log("import merge contract ok");

import assert from "node:assert/strict";
import { assessSchemaCompatibility, buildImportPlan, IMPORT_REVIEW_API_VERSION } from "../src/domain/import-review.mjs";

assert.equal(IMPORT_REVIEW_API_VERSION, "1.0.0");
assert.deepEqual(
  assessSchemaCompatibility("1.0.0", "1.1.0"),
  {
    level: "upgrade",
    compatible: true,
    requiresConfirmation: false,
    message: "An older compatible data state is migrated to the current version on import."
  }
);
assert.equal(
  assessSchemaCompatibility("1.3.0", "1.1.0").message,
  "The data state comes from a newer compatible intermediate version; unknown fields are preserved as evidence."
);
assert.equal(assessSchemaCompatibility("2.0.0", "1.1.0").requiresConfirmation, true);
assert.equal(
  assessSchemaCompatibility(undefined, "1.1.0").message,
  "The data state contains no schema version and is treated as an older file format."
);

const current = {
  principals: [{ id: "p1", externalId: "entra-p1", displayName: "SOC Tier 1", type: "group" }],
  roles: [
    { id: "r1", externalId: "graph-r1", name: "SOC Analyst", permissions: { read: "read" } },
    { id: "r2", externalId: "graph-r2", name: "Responder", permissions: { response: "manage" } }
  ],
  deviceGroups: [],
  importedEntraRoles: []
};

const incoming = {
  principals: [{ id: "new-local", externalId: "entra-p1", displayName: "SOC Tier 1", type: "group" }],
  roles: [
    { id: "other", externalId: "graph-r1", name: "SOC Analyst", permissions: { read: "read", response: "manage" } },
    { id: "new", externalId: "graph-r3", name: "Hunter", permissions: { read: "read" } },
    { id: "collision", externalId: "different-source", name: "Responder", permissions: {} },
    null
  ],
  deviceGroups: [],
  importedEntraRoles: []
};

const plan = buildImportPlan({ current, incoming });
assert.equal(plan.counts.updated, 1);
assert.equal(plan.counts.added, 2, "roles with the same name but different source IDs are different roles");
assert.equal(plan.counts.conflict, 0);
assert.equal(plan.counts.rejected, 1);
assert.equal(plan.entries.find(entry => entry.collection === "principals")?.status, "unchanged");
assert.ok(plan.issues.some(issue => issue.code === "name-with-different-id"));
assert.ok(plan.issues.some(issue => issue.code === "invalid-entity"));

const duplicates = buildImportPlan({
  current: { roles: [] },
  incoming: { roles: [
    { id: "x", name: "First" },
    { id: "x", name: "First again" }
  ] },
  collections: ["roles"]
});
assert.equal(duplicates.counts.added, 1);
assert.equal(duplicates.counts.rejected, 1);
assert.ok(duplicates.issues.some(issue => issue.code === "duplicate-incoming"));

const aliasConflict = buildImportPlan({
  current: { importedEntraRoles: [
    { id: "name-only", displayName: "Über SOC" },
    null,
    { id: "template-local", templateId: "template-X", displayName: "Template" },
    { id: "external-local", externalId: "external-X", displayName: "External" },
    { id: "external-X", externalId: "external-X", displayName: "Duplicate alias" }
  ] },
  incoming: { importedEntraRoles: [
    { id: "incoming-local", externalId: "external-X", templateId: "template-X", displayName: " uber   soc " }
  ] },
  collections: ["importedEntraRoles"]
});
assert.deepEqual(aliasConflict.entries[0].matchIndexes, [2, 3, 4], "all ID aliases must match once in source order; the name counts only without an ID match");
assert.equal(aliasConflict.entries[0].status, "conflict", "an ID that matches several records still needs a decision");
assert.equal(aliasConflict.counts.retained, 2, "ambiguous matches must be protected from absence handling");

const namesakes = {
  principals: [
    { id: "object-1", externalId: "object-1", displayName: "Anna Berger", upn: "anna@contoso.example", type: "user" },
    { id: "object-2", externalId: "object-2", displayName: "Anna Berger", upn: "adm-anna@contoso.example", type: "user" }
  ]
};
const namesakeRefresh = buildImportPlan({ current: namesakes, incoming: structuredClone(namesakes), collections: ["principals"] });
assert.deepEqual(namesakeRefresh.entries.map(entry => [entry.currentIndex, entry.status]), [[0, "unchanged"], [1, "unchanged"]], "different directory object IDs rule out a match by display name");
const newNamesake = buildImportPlan({ current: { principals: [namesakes.principals[0]] }, incoming: structuredClone(namesakes), collections: ["principals"] });
assert.deepEqual(newNamesake.entries.map(entry => entry.status), ["unchanged", "added"], "an admin account must never replace the regular account of the same name");
const localNameMatch = buildImportPlan({ current: { principals: [{ id: "local", displayName: "Anna Berger" }] }, incoming: { principals: [namesakes.principals[0]] }, collections: ["principals"] });
assert.equal(localNameMatch.entries[0].reason, "name-with-different-id", "a local record without an object ID still needs a decision");

const sameRoleNames = { roles: [{ id: "a", externalId: "a", name: "SOC" }, { id: "b", externalId: "b", name: "SOC" }] };
const sameRoleNamesRefresh = buildImportPlan({ current: sameRoleNames, incoming: structuredClone(sameRoleNames), collections: ["roles"] });
assert.deepEqual(sameRoleNamesRefresh.entries.map(entry => [entry.currentIndex, entry.status]), [[0, "unchanged"], [1, "unchanged"]], "an exact ID match wins over an equal role name");
assert.deepEqual(sameRoleNamesRefresh.issues, []);

// A retained device group gives up a name or a rank that the source gives to another group.
const releasedGroups = buildImportPlan({
  current: { deviceGroups: [{ id: "7", externalId: "7", name: "Servers", rank: 1 }, { id: "8", externalId: "8", name: "Lab", rank: 2 }, { id: "9", externalId: "9", name: "Clients", rank: 3 }] },
  incoming: { deviceGroups: [{ id: "8", externalId: "8", name: " servers", rank: 1 }] },
  collections: ["deviceGroups"]
});
assert.deepEqual(releasedGroups.entries.map(entry => [entry.displayName, entry.status, entry.released]), [
  [" servers", "updated", undefined], ["Servers", "retained", { name: "Servers (ID 7)", rank: null }], ["Clients", "retained", undefined]
]);
assert.deepEqual(releasedGroups.issues.filter(issue => issue.severity === "warning").map(issue => issue.message), [
  "The retained device scope “Servers” (ID 7) is not in this data state, but another device scope now has its name and rank. It is kept as “Servers (ID 7)” without a rank."
]);
const releasedRank = buildImportPlan({ current: { deviceGroups: [{ id: "7", name: "Servers", rank: 1 }] }, incoming: { deviceGroups: [{ id: "8", name: "Lab", rank: 1 }] }, collections: ["deviceGroups"] });
assert.equal(releasedRank.issues[0].message, "The retained device scope “Servers” (ID 7) is not in this data state, but another device scope now has its rank 1. It is kept without a rank.");

const specialIds = buildImportPlan({
  current: { deviceGroups: [
    { id: 0, name: "Zero" },
    { id: "__proto__", name: "Prototype" },
    { id: "constructor", name: "Constructor" }
  ] },
  incoming: { deviceGroups: [
    { id: "constructor", name: "Constructor" },
    { id: " 0 ", name: "Zero" },
    { id: "__proto__", name: "Prototype" }
  ] },
  collections: ["deviceGroups"]
});
assert.deepEqual(specialIds.entries.map(entry => [entry.currentIndex, entry.status]), [[2, "unchanged"], [0, "unchanged"], [1, "unchanged"]]);

const authoritative = buildImportPlan({
  current: { roles: [{ id: "kept", name: "Kept" }, { id: "gone", name: "Gone" }] },
  incoming: { roles: [{ id: "kept", name: "Kept" }] },
  collections: ["roles"],
  authoritativeCollections: ["roles"]
});
assert.equal(authoritative.counts.unchanged, 1);
assert.equal(authoritative.counts.removed, 1);
assert.equal(authoritative.entries.find(entry => entry.status === "removed")?.defaultResolution, "incoming");

const nonAuthoritativeAbsence = buildImportPlan({
  current: {
    principals: [
      { id: "principal-present", displayName: "Present Principal" },
      { id: "principal-retained", displayName: "Retained Principal" }
    ],
    roles: [
      { id: "role-present", name: "Present Role" },
      { id: "role-retained", name: "Retained Role" }
    ],
    deviceGroups: [
      { id: "scope-present", name: "Present Scope" },
      { id: "scope-retained", name: "Retained Scope" }
    ]
  },
  incoming: {
    principals: [{ id: "principal-present", displayName: "Present Principal" }],
    roles: [{ id: "role-present", name: "Present Role" }],
    deviceGroups: [{ id: "scope-present", name: "Present Scope" }]
  },
  collections: ["principals", "roles", "deviceGroups"],
  authoritativeCollections: []
});
assert.equal(nonAuthoritativeAbsence.counts.retained, 3);
assert.equal(nonAuthoritativeAbsence.counts.removed, 0);
assert.deepEqual(
  nonAuthoritativeAbsence.entries
    .filter(entry => entry.status === "retained")
    .map(entry => ({
      collection: entry.collection,
      displayName: entry.displayName,
      incomingIndex: entry.incomingIndex,
      defaultResolution: entry.defaultResolution,
      reason: entry.reason,
      deletionAuthoritative: entry.deletionAuthoritative
    })),
  [
    { collection: "principals", displayName: "Retained Principal", incomingIndex: null, defaultResolution: "existing", reason: "absent-non-authoritative", deletionAuthoritative: false },
    { collection: "roles", displayName: "Retained Role", incomingIndex: null, defaultResolution: "existing", reason: "absent-non-authoritative", deletionAuthoritative: false },
    { collection: "deviceGroups", displayName: "Retained Scope", incomingIndex: null, defaultResolution: "existing", reason: "absent-non-authoritative", deletionAuthoritative: false }
  ]
);
assert.deepEqual(
  nonAuthoritativeAbsence.issues
    .filter(issue => issue.code === "absent-non-authoritative")
    .map(issue => [issue.collection, issue.count]),
  [["principals", 1], ["roles", 1], ["deviceGroups", 1]]
);
assert.equal(
  nonAuthoritativeAbsence.issues.find(issue => issue.collection === "roles")?.message,
  "1 existing record in roles is missing from the source without deletion authority and is safely retained."
);

const mixedCollectionAuthority = buildImportPlan({
  current: {
    principals: [{ id: "principal-retained", displayName: "Retained Principal" }],
    roles: [{ id: "role-removed", name: "Removed Role" }],
    deviceGroups: [{ id: "scope-retained", name: "Retained Scope" }]
  },
  incoming: { principals: [], roles: [], deviceGroups: [] },
  collections: ["principals", "roles", "deviceGroups"],
  authoritativeCollections: ["roles"]
});
assert.deepEqual(mixedCollectionAuthority.counts, {
  added: 0,
  updated: 0,
  unchanged: 0,
  retained: 2,
  removed: 1,
  conflict: 0,
  rejected: 0
});
assert.equal(mixedCollectionAuthority.entries.find(entry => entry.collection === "roles")?.status, "removed");
assert.equal(mixedCollectionAuthority.entries.find(entry => entry.collection === "principals")?.status, "retained");
assert.equal(mixedCollectionAuthority.entries.find(entry => entry.collection === "deviceGroups")?.status, "retained");

const evidenceBaseline = {
  id: "evidence-role",
  externalId: "graph-evidence-role",
  name: "Evidence Role",
  permissions: { read: "read" },
  raw: { value: "before", createdAt: "2026-01-01T00:00:00.000Z" },
  rawRef: "capture://before/role",
  capturedAt: "2026-01-01T00:00:00.000Z",
  provenance: {
    sourceKind: "graph",
    rawRef: "capture://before/provenance",
    capturedAt: "2026-01-01T00:00:00.000Z"
  },
  createdAt: "2026-01-01T00:00:00.000Z",
  updatedAt: "2026-01-01T00:00:00.000Z"
};

const sourcePresenceOnly = buildImportPlan({
  current: {
    roles: [{
      ...evidenceBaseline,
      sourcePresence: {
        status: "absent-non-authoritative",
        observedAt: "2026-07-20T10:00:00.000Z",
        sourceRevision: 7
      }
    }]
  },
  incoming: {
    roles: [{
      ...evidenceBaseline,
      sourcePresence: {
        status: "observed",
        observedAt: "2026-07-20T11:00:00.000Z",
        sourceRevision: 8
      }
    }]
  },
  collections: ["roles"]
});
assert.equal(sourcePresenceOnly.entries.length, 1);
assert.equal(sourcePresenceOnly.entries[0].status, "unchanged", "local source-presence metadata must not create a semantically changed entity");

function evidenceStatus(overrides) {
  const comparison = buildImportPlan({
    current: { roles: [evidenceBaseline] },
    incoming: { roles: [{ ...evidenceBaseline, ...overrides }] },
    collections: ["roles"]
  });
  assert.equal(comparison.entries.length, 1);
  return comparison.entries[0].status;
}

assert.equal(evidenceStatus({ raw: { ...evidenceBaseline.raw, value: "after" } }), "updated");
assert.equal(evidenceStatus({ rawRef: "capture://after/role" }), "unchanged");
assert.equal(evidenceStatus({ capturedAt: "2026-02-01T00:00:00.000Z" }), "unchanged");
assert.equal(evidenceStatus({
  provenance: { ...evidenceBaseline.provenance, sourceKind: "tenant-snapshot" }
}), "updated");
assert.equal(evidenceStatus({
  provenance: { ...evidenceBaseline.provenance, rawRef: "capture://after/provenance" }
}), "unchanged", "the reference of a capture is no change of the object");
assert.equal(evidenceStatus({
  provenance: { ...evidenceBaseline.provenance, capturedAt: "2026-02-01T00:00:00.000Z" }
}), "unchanged", "every export has a new capture time");

assert.equal(evidenceStatus({
  createdAt: "2026-03-01T00:00:00.000Z",
  updatedAt: "2026-03-02T00:00:00.000Z",
  raw: {
    ...evidenceBaseline.raw,
    createdAt: "2026-03-01T00:00:00.000Z",
    updatedAt: "2026-03-02T00:00:00.000Z"
  }
}), "unchanged");

console.log("import review domain tests ok");

import assert from "node:assert/strict";

import {
  assessAssignmentActivity,
  compareEffectiveAccessEffects,
  EFFECTIVE_ACCESS_API_VERSION,
  EFFECTIVE_ACCESS_EFFECTS,
  EFFECTIVE_ACCESS_RELATIONSHIPS,
  exploreEffectiveAccess
} from "../src/domain/effective-access-explorer.mjs";

assert.equal(EFFECTIVE_ACCESS_API_VERSION, "1.0.0");
assert.deepEqual(EFFECTIVE_ACCESS_EFFECTS, [
  "confirmed",
  "modeled",
  "possible",
  "inactive",
  "indeterminate",
  "not-applicable"
]);
assert.deepEqual(EFFECTIVE_ACCESS_RELATIONSHIPS, ["direct", "indirect"]);
assert.ok(compareEffectiveAccessEffects("confirmed", "possible") < 0);
assert.ok(compareEffectiveAccessEffects("indeterminate", "inactive") > 0);

function assignment(id, principalIds, overrides = {}) {
  return {
    id,
    name: `Assignment ${id}`,
    principalIds,
    dataSources: ["office"],
    includeFutureSources: false,
    dataCollections: [],
    deviceScopes: [],
    identityScopes: [],
    cloudScopes: [],
    validFrom: null,
    validTo: null,
    reviewRequired: false,
    ...overrides
  };
}

function observedProject() {
  return {
    schemaVersion: "1.1.0",
    meta: { tenantName: "Effective Access Test", mode: "live-readonly" },
    sync: {
      mode: "bff",
      status: "complete",
      sourceName: "Read-only collector",
      snapshotId: "snapshot-effective-access",
      lastUpdatedAt: "2026-07-19T12:00:00.000Z",
      trust: { schema: { status: "pass" }, semantics: { status: "pass" }, completeness: { status: "pass" } }
    },
    workloads: { office: { active: true, status: "active" }, endpoint: { active: true, status: "active" } },
    principals: [
      { id: "user-analyst", type: "user", displayName: "Ada Analyst", userPrincipalName: "ada@example.invalid" },
      { id: "group-soc", type: "group", displayName: "SOC" },
      { id: "group-response", type: "group", displayName: "Nested Response" },
      { id: "group-unrelated", type: "group", displayName: "Unrelated" }
    ],
    roles: [
      {
        id: "role-direct",
        source: "unified",
        kind: "custom",
        name: "Direct Investigator",
        permissions: {
          "sec.response": "manage",
          "sec.alerts": "read"
        },
        assignments: [assignment("assignment-direct", ["user-analyst"], {
          dataSources: ["office"],
          cloudScopes: ["/subscriptions/security"]
        })],
        unknownResourceActions: []
      },
      {
        id: "role-nested",
        source: "unified",
        kind: "custom",
        name: "Nested Endpoint Responder",
        permissions: { "sec.endpoint.response": "manage" },
        assignments: [
          assignment("assignment-soc", ["group-soc"], { dataSources: ["endpoint"] }),
          assignment("assignment-response", ["group-response"], { dataSources: ["endpoint"] })
        ],
        unknownResourceActions: [
          " microsoft.xdr/future/action/read ",
          "microsoft.xdr/provider/opaque"
        ]
      }
    ],
    importedEntraRoles: [{
      id: "entra-security-reader",
      displayName: "Security Reader",
      permissions: { "entra.security.read": "read" },
      assignments: [{
        id: "entra-assignment-direct",
        name: "Direct directory assignment",
        kind: "direct",
        principalIds: ["user-analyst"],
        directoryScopeId: "/",
        appScopeId: null,
        startDateTime: null,
        endDateTime: null
      }],
      unknownResourceActions: []
    }],
    deviceGroups: [
      {
        id: "device-eu",
        name: "EU Workstations",
        rank: 1,
        rules: [{ property: "tag", operator: "equals", values: ["EU"] }],
        accessGroupIds: ["group-response"],
        deviceCount: 200
      },
      {
        id: "device-open",
        name: "Ungrouped devices",
        rank: null,
        rules: [],
        accessGroupIds: [],
        isDefault: true
      },
      {
        id: "device-unrelated",
        name: "Unrelated devices",
        rank: 2,
        rules: [],
        accessGroupIds: ["group-unrelated"]
      }
    ]
  };
}

const membershipEdges = [
  {
    memberId: "user-analyst",
    groupId: "group-soc",
    relationship: "direct",
    provenance: { source: "graph-entra", evidenceId: "membership-user-soc" }
  },
  {
    memberId: "group-soc",
    groupId: "group-response",
    relationship: "direct",
    provenance: { source: "graph-groups", evidenceId: "membership-soc-response" }
  }
];

const project = observedProject();
const projectBefore = structuredClone(project);
const query = {
  principalId: "user-analyst",
  asOf: "2026-07-19T12:00:00.000Z",
  membershipEdges,
  membershipComplete: true
};
const result = exploreEffectiveAccess(project, query);

assert.equal(result.valid, true);
assert.equal(result.complete, false, "unknown actions and Device-Group correlations must keep the result conservative");
assert.equal(result.apiVersion, EFFECTIVE_ACCESS_API_VERSION);
assert.deepEqual(result.query, {
  principalId: "user-analyst",
  asOf: "2026-07-19T12:00:00.000Z",
  membershipComplete: true,
  maxMembershipDepth: 32
});
assert.equal(result.evidence.level, "observed-complete");
assert.equal(result.evidence.sourceName, "Read-only collector");
assert.deepEqual(result.decision, { status: "confirmed", absenceProven: false });
assert.equal(result.summary.pathCount, 4);
assert.equal(result.summary.directPathCount, 2);
assert.equal(result.summary.indirectPathCount, 2);
assert.equal(result.summary.confirmedPathCount, 4);
assert.deepEqual(result.summary.permissions, { active: 4, indeterminate: 0, inactive: 0, notApplicable: 0 });
assert.equal(result.summary.unknownActionCount, 2);
assert.equal(result.summary.relationshipTargetCount, 3);
assert.deepEqual(project, projectBefore, "effective access exploration must not mutate the project");

const directPath = result.paths.find(path => path.assignment.id === "assignment-direct");
assert.equal(directPath.relationship.kind, "direct");
assert.equal(directPath.relationship.membership, null);
assert.equal(directPath.effect, "confirmed");
assert.deepEqual(directPath.grants.map(grant => [grant.action, grant.level]), [
  ["sec.alerts", "read"],
  ["sec.response", "manage"]
]);
assert.match(directPath.id, /^effective-access:path:/);
assert.equal(directPath.assignment.provenance.path, "/roles/role-direct/assignments/assignment-direct");
assert.equal(directPath.grants[0].provenance.path, "/roles/role-direct/permissions/sec.alerts");

const equivalentScopeProject = structuredClone(project);
const equivalentScopeAssignment = equivalentScopeProject.roles
  .find(role => role.id === "role-direct").assignments[0];
equivalentScopeAssignment.rawAppScopeIds = ["Mde"];
equivalentScopeAssignment.scopeRefs = [{ id: "Mde", label: "Defender for Endpoint", kind: "workload" }];
const equivalentScopeResult = exploreEffectiveAccess(equivalentScopeProject, query);
const equivalentScopePath = equivalentScopeResult.paths
  .find(path => path.assignment.id === "assignment-direct");
const equivalentAppScopes = equivalentScopePath.scopes
  .filter(scope => scope.kind === "app" && (
    scope.value === "Mde" || scope.value?.id === "Mde"
  ));
assert.equal(equivalentAppScopes.length, 1, "equivalent raw and structured app scopes must appear only once");
assert.deepEqual(
  equivalentAppScopes[0].equivalentProvenance.map(item => item.field),
  ["assignments/assignment-direct/rawAppScopeIds/Mde", "assignments/assignment-direct/scopeRefs/Mde"],
  "the derived scope must retain both source paths as evidence"
);

const oneHopPath = result.paths.find(path => path.assignment.id === "assignment-soc");
assert.equal(oneHopPath.relationship.kind, "indirect");
assert.equal(oneHopPath.relationship.membership.depth, 1);
assert.equal(oneHopPath.relationship.membership.transitive, false);
assert.equal(oneHopPath.relationship.provenanceKnown, true);

const nestedPath = result.paths.find(path => path.assignment.id === "assignment-response");
assert.equal(nestedPath.relationship.kind, "indirect");
assert.equal(nestedPath.relationship.membership.depth, 2);
assert.equal(nestedPath.relationship.membership.transitive, true);
assert.deepEqual(nestedPath.relationship.membership.chain.map(edge => [edge.memberId, edge.groupId]), [
  ["user-analyst", "group-soc"],
  ["group-soc", "group-response"]
]);
assert.deepEqual(nestedPath.deviceGroups.map(link => link.deviceGroup.id), ["device-eu", "device-open"]);
assert.equal(nestedPath.deviceGroups.find(link => link.deviceGroup.id === "device-eu").principalRelationship, "indirect");
assert.ok(!nestedPath.deviceGroups.some(link => link.deviceGroup.id === "device-unrelated"), "unrelated ACLs must never fan out into a path");

assert.deepEqual(result.unknownActions.map(action => action.action), [
  " microsoft.xdr/future/action/read ",
  "microsoft.xdr/provider/opaque"
]);
assert.ok(result.unknownActions.every(action => action.level === "unknown"));
assert.ok(
  result.unknownActions.some(action => action.action.endsWith("/read ") && action.level === "unknown"),
  "an unknown action name ending in /read must not be interpreted as a read grant"
);
assert.ok(result.diagnostics.some(item => item.code === "unknown-resource-action-preserved"));
assert.ok(result.diagnostics.some(item => item.code === "device-group-correlation-not-effective-proof"));
assert.equal(
  result.diagnostics.find(item => item.code === "unknown-resource-action-preserved")?.message,
  "The data provider action \" microsoft.xdr/future/action/read \" is preserved unchanged; no permission is derived from its name."
);
assert.equal(
  result.diagnostics.find(item => item.code === "device-group-correlation-not-effective-proof")?.message,
  "Relationships to device scopes are derived only from scopes or access lists. Rule rank, device assignment, and effect in the Microsoft portal must be documented separately."
);

const entraPath = result.paths.find(path => path.assignment.id === "entra-assignment-direct");
assert.equal(entraPath.role.collection, "importedEntraRoles");
assert.ok(entraPath.scopes.some(scope => scope.kind === "directory" && scope.value === "/"));
assert.ok(result.diagnostics.some(item => item.code === "entra-workload-mapping-unresolved"));

const reordered = structuredClone(project);
reordered.principals.reverse();
reordered.roles.reverse();
reordered.roles.forEach(role => role.assignments.reverse());
reordered.deviceGroups.reverse();
reordered.roles.find(role => role.id === "role-direct").permissions = {
  "sec.alerts": "read",
  "sec.response": "manage"
};
reordered.roles.find(role => role.id === "role-nested").unknownResourceActions.reverse();
const reorderedQuery = {
  ...query,
  membershipEdges: [...membershipEdges].reverse().map(edge => ({
    ...edge,
    provenance: Object.fromEntries(Object.entries(edge.provenance).reverse())
  }))
};
assert.deepEqual(
  exploreEffectiveAccess(reordered, reorderedQuery),
  result,
  "collection, assignment, action, membership, and provenance key ordering must not affect output"
);

const relabeled = structuredClone(project);
relabeled.principals.find(principal => principal.id === "user-analyst").displayName = "Renamed Analyst";
relabeled.roles.find(role => role.id === "role-direct").name = "Renamed Role";
relabeled.roles.find(role => role.id === "role-direct").assignments[0].name = "Renamed Assignment";
relabeled.deviceGroups.find(group => group.id === "device-eu").name = "Renamed Device Group";
const relabeledResult = exploreEffectiveAccess(relabeled, query);
assert.deepEqual(
  relabeledResult.paths.map(path => path.id),
  result.paths.map(path => path.id),
  "path IDs must depend on stable entity IDs, never display labels"
);
assert.deepEqual(
  relabeledResult.paths.flatMap(path => path.grants.map(grant => grant.id)),
  result.paths.flatMap(path => path.grants.map(grant => grant.id)),
  "grant IDs must remain stable when labels change"
);
assert.deepEqual(
  relabeledResult.paths.flatMap(path => path.deviceGroups.map(link => link.id)),
  result.paths.flatMap(path => path.deviceGroups.map(link => link.id)),
  "ACL-correlated Device-Group link IDs must remain stable when labels change"
);
assert.equal(new Set(result.paths.map(path => path.id)).size, result.paths.length);

const noMembershipProvenance = exploreEffectiveAccess(project, {
  ...query,
  membershipEdges: membershipEdges.map(({ memberId, groupId, relationship }) => ({ memberId, groupId, relationship }))
});
assert.equal(noMembershipProvenance.paths.find(path => path.assignment.id === "assignment-direct").effect, "confirmed");
assert.equal(noMembershipProvenance.paths.find(path => path.assignment.id === "assignment-response").effect, "possible");
assert.ok(noMembershipProvenance.diagnostics.some(item => item.code === "membership-provenance-missing"));

const modeledProject = structuredClone(project);
modeledProject.meta.mode = "simulation";
modeledProject.sync.status = "complete";
const modeled = exploreEffectiveAccess(modeledProject, query);
assert.equal(modeled.evidence.level, "modeled");
assert.ok(modeled.paths.every(path => path.effect === "modeled"));
assert.deepEqual(modeled.decision, { status: "possible", absenceProven: false });

const partialProject = structuredClone(project);
partialProject.sync.status = "partial";
const partial = exploreEffectiveAccess(partialProject, query);
assert.equal(partial.evidence.level, "partial");
assert.ok(partial.paths.every(path => path.effect === "possible"));
assert.ok(partial.diagnostics.some(item => item.code === "project-evidence-incomplete"));
assert.equal(
  partial.diagnostics.find(item => item.code === "project-evidence-incomplete")?.message,
  "The project data state carries the value \"partial\" in the technical source field “sync.status”; missing access paths must not be interpreted as proof of missing access."
);

function temporalProject() {
  return {
    schemaVersion: "1.1.0",
    meta: { tenantName: "Temporal", mode: "snapshot-readonly" },
    sync: { status: "complete", sourceName: "Snapshot", lastUpdatedAt: "2026-07-19T12:00:00.000Z", trust: { schema: { status: "pass" }, semantics: { status: "pass" }, completeness: { status: "pass" } } },
    workloads: { office: { active: true, status: "active" } },
    principals: [{ id: "group-time", type: "group", displayName: "Time Group" }],
    roles: [{
      id: "role-time",
      name: "Temporal Role",
      permissions: { alerts: "read" },
      assignments: [
        assignment("active", ["group-time"], { validFrom: "2026-07-19T10:00:00.000Z", validTo: "2026-07-19T14:00:00.000Z" }),
        assignment("future", ["group-time"], { validFrom: "2026-07-19T13:00:00.001Z", validTo: null }),
        assignment("expired", ["group-time"], { validFrom: null, validTo: "2026-07-19T11:59:59.999Z" }),
        assignment("eligible", ["group-time"], { assignmentType: "pim-eligible" }),
        assignment("review", ["group-time"], { reviewRequired: true })
      ],
      unknownResourceActions: []
    }],
    importedEntraRoles: [],
    deviceGroups: []
  };
}

const temporal = exploreEffectiveAccess(temporalProject(), {
  principalId: "group-time",
  asOf: "2026-07-19T12:00:00+00:00",
  membershipComplete: true
});
assert.equal(temporal.query.asOf, "2026-07-19T12:00:00.000Z");
assert.deepEqual(
  Object.fromEntries(temporal.paths.map(path => [path.assignment.id, [path.activity.status, path.activity.reason, path.effect]])),
  {
    active: ["active", "within-validity", "confirmed"],
    eligible: ["inactive", "eligible-not-active", "inactive"],
    expired: ["inactive", "expired", "inactive"],
    future: ["inactive", "not-yet-valid", "inactive"],
    review: ["unknown", "review-required", "indeterminate"]
  }
);

const noAsOf = exploreEffectiveAccess(temporalProject(), {
  principalId: "group-time",
  membershipComplete: true
});
assert.equal(noAsOf.paths.find(path => path.assignment.id === "active").effect, "indeterminate");
assert.ok(noAsOf.diagnostics.some(item => item.code === "assignment-as-of-required"));
assert.equal(
  noAsOf.diagnostics.find(item => item.code === "assignment-as-of-required")?.message,
  "The assignment has a time limit; without an evaluation time in the technical source field “asOf”, no current effectiveness is asserted."
);

const invalidTimeProject = temporalProject();
invalidTimeProject.roles[0].assignments = [assignment("invalid-time", ["group-time"], { validFrom: "not-a-date" })];
const invalidTime = exploreEffectiveAccess(invalidTimeProject, {
  principalId: "group-time",
  asOf: "2026-07-19T12:00:00.000Z",
  membershipComplete: true
});
assert.equal(invalidTime.valid, false);
assert.equal(invalidTime.paths[0].effect, "indeterminate");
assert.ok(invalidTime.diagnostics.some(item => item.code === "assignment-time-invalid"));
assert.equal(
  invalidTime.diagnostics.find(item => item.code === "assignment-time-invalid")?.message,
  "The technical source field “validFrom” of the assignment must contain a valid timestamp or the value null."
);

const emptyObserved = observedProject();
emptyObserved.roles = [];
emptyObserved.importedEntraRoles = [];
assert.deepEqual(
  exploreEffectiveAccess(emptyObserved, { ...query, principalId: "user-analyst", membershipComplete: true }).decision,
  { status: "none", absenceProven: true }
);
assert.deepEqual(
  exploreEffectiveAccess(emptyObserved, { principalId: "user-analyst" }).decision,
  { status: "indeterminate", absenceProven: false }
);

const missingPrincipal = exploreEffectiveAccess(project, {
  principalId: "does-not-exist",
  membershipComplete: true
});
assert.equal(missingPrincipal.valid, false);
assert.equal(missingPrincipal.paths.length, 0);
assert.equal(
  missingPrincipal.diagnostics.find(item => item.code === "principal-not-found")?.message,
  "The assignment target \"does-not-exist\" is not present in the unambiguous project index."
);

const membershipCycleProject = observedProject();
membershipCycleProject.roles = [{
  id: "role-cycle",
  name: "Cycle",
  permissions: { alerts: "read" },
  assignments: [assignment("assignment-cycle", ["group-response"])],
  unknownResourceActions: []
}];
membershipCycleProject.importedEntraRoles = [];
const cycle = exploreEffectiveAccess(membershipCycleProject, {
  principalId: "user-analyst",
  membershipComplete: false,
  membershipEdges: [
    ...membershipEdges,
    { memberId: "group-response", groupId: "group-soc", provenance: "cycle-test" }
  ]
});
assert.equal(cycle.paths.length, 1);
assert.ok(cycle.diagnostics.some(item => item.code === "membership-cycle-detected"));

const depthLimited = exploreEffectiveAccess(membershipCycleProject, {
  principalId: "user-analyst",
  membershipComplete: false,
  maxMembershipDepth: 1,
  membershipEdges
});
assert.equal(depthLimited.paths.length, 0);
assert.ok(depthLimited.diagnostics.some(item => item.code === "membership-depth-limit"));

// A caller's completeness assertion cannot override a truncated traversal.
const truncatedButDeclaredComplete = exploreEffectiveAccess(membershipCycleProject, {
  ...query, maxMembershipDepth: 1
});
assert.deepEqual(truncatedButDeclaredComplete.decision, { status: "indeterminate", absenceProven: false });

for (const capturedAt of [undefined, "invalid", "2026-07-17T12:00:00.000Z", "2026-07-20T12:00:00.000Z"]) {
  const uncertain = observedProject();
  uncertain.sync.lastUpdatedAt = capturedAt;
  const report = exploreEffectiveAccess(uncertain, query);
  assert.equal(report.summary.confirmedPathCount, 0, `unproven capture time ${capturedAt}`);
  assert.ok(report.diagnostics.some(item => item.code === "project-freshness-unproven"));
  uncertain.roles = [];
  uncertain.importedEntraRoles = [];
  assert.equal(exploreEffectiveAccess(uncertain, query).decision.absenceProven, false);
}
const expiredStoredFreshness = observedProject();
expiredStoredFreshness.sync.trust.freshness = { status: "pass", maxAgeMs: 60_000 };
assert.equal(exploreEffectiveAccess(expiredStoredFreshness, { ...query, asOf: "2026-07-19T12:01:00.001Z" }).summary.confirmedPathCount, 0,
  "a persisted freshness pass expires against the current query clock");
assert.equal(exploreEffectiveAccess(expiredStoredFreshness, { ...query, asOf: "2026-07-19T12:01:00.000Z" }).summary.confirmedPathCount, 4);
const signedButUnvalidated = observedProject();
signedButUnvalidated.sync.trust = { integrity: { status: "pass", signatureVerified: true } };
assert.equal(exploreEffectiveAccess(signedButUnvalidated, query).summary.confirmedPathCount, 0, "integrity is not semantic validation or completeness");

for (const collection of ["principals", "roles", "importedEntraRoles", "deviceGroups"]) {
  const retained = observedProject();
  retained[collection][0].sourcePresence = { status: "absent-non-authoritative" };
  const report = exploreEffectiveAccess(retained, query);
  assert.equal(report.summary.confirmedPathCount, 0, `retained ${collection} cannot certify the present state`);
  assert.ok(report.paths.length > 0, "observation gaps must preserve possible paths");
  assert.ok(report.diagnostics.some(item => item.code === "entity-not-observed"));
}

for (const state of [undefined, { active: true, status: "unknown", evidence: "assignment-reference" }, { active: false, status: "inactive", evidence: "not-observed" }]) {
  const activationUnknown = observedProject();
  activationUnknown.workloads.office = state;
  const report = exploreEffectiveAccess(activationUnknown, query);
  assert.equal(report.paths.find(path => path.assignment.id === "assignment-direct").effect, "possible");
  assert.equal(report.paths.find(path => path.assignment.id === "entra-assignment-direct").effect, "confirmed", "Defender activation must not disable an Entra directory role");
}
const disabledWorkload = observedProject();
disabledWorkload.roles = [disabledWorkload.roles[0]];
disabledWorkload.importedEntraRoles = [];
disabledWorkload.workloads.office = { active: false, status: "inactive" };
const disabledReport = exploreEffectiveAccess(disabledWorkload, query);
assert.equal(disabledReport.paths[0].effect, "inactive");
assert.equal(disabledReport.decision.absenceProven, false, "inactive Unified RBAC does not exclude legacy RBAC access");

const missingAcl = observedProject();
delete missingAcl.deviceGroups.find(group => group.id === "device-open").accessGroupIds;
const aclReport = exploreEffectiveAccess(missingAcl, query);
assert.ok(aclReport.diagnostics.some(item => item.code === "device-acl-unavailable"));
assert.ok(!aclReport.paths.some(path => path.deviceGroups.some(link => link.deviceGroup.id === "device-open")));
assert.ok(result.paths.some(path => path.deviceGroups.some(link => link.deviceGroup.id === "device-open")), "explicit empty ACL remains an open correlation");

const observedOnly = observedProject();
observedOnly.deviceGroups.find(group => group.id === "device-open").evidenceKind = "device-observation";
const observedOnlyReport = exploreEffectiveAccess(observedOnly, query);
assert.ok(observedOnlyReport.diagnostics.some(item => item.code === "device-acl-unavailable"));
assert.ok(!observedOnlyReport.paths.some(path => path.deviceGroups.some(link => link.deviceGroup.id === "device-open")), "the machine inventory does not state an open ACL");

const exactEnd = temporalProject();
const endingReport = exploreEffectiveAccess(exactEnd, { principalId: "group-time", asOf: "2026-07-19T14:00:00.000Z", membershipComplete: true });
assert.equal(endingReport.paths.find(path => path.assignment.id === "active").activity.status, "inactive", "validity uses [start, end), without a final instant of phantom access");
for (const asOf of [undefined, "invalid", "2026-07-19T09:00:00.000Z", "2026-07-19T12:00:00.000Z", "2026-07-19T14:00:00.000Z"]) {
  const report = exploreEffectiveAccess(exactEnd, { principalId: "group-time", asOf, membershipComplete: true });
  for (const path of report.paths) {
    const value = exactEnd.roles[0].assignments.find(item => item.id === path.assignment.id);
    assert.deepEqual(assessAssignmentActivity(value, asOf).activity, path.activity,
      "graph and identity views must use identical temporal semantics");
  }
}

const serviceIdentity = observedProject();
serviceIdentity.principals[0].type = "group";
serviceIdentity.principals[0].raw = { "@odata.type": "#microsoft.graph.servicePrincipal" };
const serviceReport = exploreEffectiveAccess(serviceIdentity, query);
assert.equal(serviceReport.principal.type, "servicePrincipal");
assert.equal(serviceReport.summary.confirmedPathCount, 0, "legacy group encoding must not certify a service identity");
assert.ok(serviceReport.paths.every(path => path.effect === "possible"));

for (const [objectType, type] of [["directoryObjectPartnerReference", "partnerReference"], ["orgContact", "orgContact"], ["device", "device"]]) {
  const project = observedProject();
  project.principals[0].type = "group";
  project.principals[0].objectType = `#microsoft.graph.${objectType}`;
  const report = exploreEffectiveAccess(project, query);
  assert.equal(report.principal.type, type);
  assert.equal(report.summary.confirmedPathCount, 0, `legacy group encoding must not certify an object of type ${objectType}`);
}

const unresolvedNoAccess = observedProject();
unresolvedNoAccess.principals[0].unresolved = true;
unresolvedNoAccess.roles = [];
unresolvedNoAccess.importedEntraRoles = [];
assert.equal(exploreEffectiveAccess(unresolvedNoAccess, query).decision.absenceProven, false);

const malformedMembership = exploreEffectiveAccess(project, {
  principalId: "user-analyst",
  membershipComplete: "yes",
  maxMembershipDepth: 0,
  membershipEdges: [
    { memberId: "user-analyst", groupId: "does-not-exist" },
    { memberId: "user-analyst", groupId: "user-analyst" },
    { memberId: "group-soc", groupId: "user-analyst" },
    { memberId: "user-analyst", groupId: "group-soc", relationship: "invented" }
  ]
});
assert.equal(malformedMembership.valid, false);
for (const code of [
  "membership-completeness-invalid",
  "membership-depth-invalid",
  "membership-group-unresolved",
  "membership-self-cycle",
  "membership-target-not-group",
  "membership-relationship-unsupported"
]) {
  assert.ok(malformedMembership.diagnostics.some(item => item.code === code), `missing conservative diagnostic ${code}`);
}
assert.equal(
  malformedMembership.diagnostics.find(item => item.code === "membership-completeness-invalid")?.message,
  "The technical source field “membershipComplete” must contain the technical value “true” or “false”."
);
assert.equal(
  malformedMembership.diagnostics.find(item => item.code === "membership-relationship-unsupported")?.message,
  "The value \"invented\" in the technical source field “relationship” does not denote a supported membership type."
);

const duplicateAssignmentProject = observedProject();
duplicateAssignmentProject.roles[1].assignments[0].id = "assignment-direct";
const duplicateAssignment = exploreEffectiveAccess(duplicateAssignmentProject, query);
assert.equal(duplicateAssignment.valid, false);
assert.match(
  duplicateAssignment.diagnostics.find(item => item.code === "duplicate-assignment-id")?.message || "",
  /^The assignment ID /u
);
assert.ok(!duplicateAssignment.paths.some(path => path.assignment.id === "assignment-direct"));

const unclassifiedLevelProject = observedProject();
unclassifiedLevelProject.roles = [{
  id: "role-unclassified",
  name: "Unclassified",
  permissions: { "provider/action": "owner" },
  assignments: [assignment("assignment-unclassified", ["user-analyst"])],
  unknownResourceActions: []
}];
unclassifiedLevelProject.importedEntraRoles = [];
const unclassifiedLevel = exploreEffectiveAccess(unclassifiedLevelProject, {
  ...query,
  principalId: "user-analyst",
  membershipComplete: true
});
assert.equal(unclassifiedLevel.valid, true);
assert.equal(unclassifiedLevel.paths[0].grants.length, 0);
assert.deepEqual(unclassifiedLevel.paths[0].unknownActions.map(action => [action.action, action.level, action.rawLevel]), [
  ["provider/action", "unknown", "owner"]
]);
assert.equal(unclassifiedLevel.paths[0].effect, "indeterminate", "an assignment without a classified grant must not certify effective access");
assert.equal(unclassifiedLevel.paths[0].unknownActions[0].effect, "indeterminate");

const explicitScopeProject = observedProject();
explicitScopeProject.roles = [{
  id: "role-explicit-device",
  name: "Explicit Device Scope",
  permissions: { alerts: "read" },
  assignments: [assignment("assignment-explicit-device", ["user-analyst"], {
    dataSources: ["endpoint"],
    deviceScopes: ["  eu   workstations  "]
  })],
  unknownResourceActions: []
}];
explicitScopeProject.importedEntraRoles = [];
const explicitScope = exploreEffectiveAccess(explicitScopeProject, {
  principalId: "user-analyst",
  membershipComplete: true
});
assert.deepEqual(explicitScope.paths[0].deviceGroups.map(link => [link.deviceGroup.id, link.matchedBy]), [
  ["device-eu", "normalized-name"]
]);

const futureSourceProject = observedProject();
futureSourceProject.roles = [{
  id: "role-future-source",
  name: "Future source",
  permissions: { alerts: "read" },
  assignments: [assignment("assignment-future-source", ["user-analyst"], {
    includeFutureSources: true
  })],
  unknownResourceActions: []
}];
futureSourceProject.importedEntraRoles = [];
const futureSource = exploreEffectiveAccess(futureSourceProject, {
  principalId: "user-analyst",
  membershipComplete: true
});
assert.ok(futureSource.paths[0].scopes.some(scope => (
  scope.kind === "future-data-source" && scope.value === "*" && scope.implicit === true
)));
assert.ok(futureSource.diagnostics.some(item => item.code === "future-data-sources-open-ended"));

// The number of permissions counts each permission once, with its strongest
// status, and never presents an eligible or ended assignment as access.
const countedRole = (id, permissions, assignmentOverrides) => ({
  id, name: id, permissions, unknownResourceActions: [],
  assignments: [assignment(`assignment-${id}`, ["user-analyst"], assignmentOverrides)]
});
const countPermissions = (roles, overrides = {}) => exploreEffectiveAccess(
  { ...observedProject(), roles, importedEntraRoles: [] },
  { ...query, ...overrides }
).summary.permissions;
const activeRole = countedRole("role-active", { "sec.alerts": "read", "sec.response": "manage" });
const secondActiveRole = countedRole("role-active-second", { "sec.alerts": "manage" });
const eligibleRole = countedRole("role-eligible", { "sec.alerts": "manage", "sec.live.basic": "manage", "sec.live.advanced": "manage" }, { assignmentType: "pim-eligible" });
const endedRole = countedRole("role-ended", { "sec.live.basic": "manage", "sec.file.collection": "manage" }, { validTo: "2026-07-01T00:00:00.000Z" });
const unreadableRole = countedRole("role-unreadable", { "sec.file.collection": "manage", "sec.playbooks": "read" }, { validTo: "not a date" });
assert.deepEqual(countPermissions([activeRole, secondActiveRole]), { active: 2, indeterminate: 0, inactive: 0, notApplicable: 0 }, "a permission from two roles is one permission");
assert.deepEqual(countPermissions([eligibleRole]), { active: 0, indeterminate: 0, inactive: 3, notApplicable: 0 }, "an eligible assignment that is not activated is no access");
assert.deepEqual(countPermissions([activeRole, eligibleRole, endedRole]), { active: 2, indeterminate: 0, inactive: 3, notApplicable: 0 }, "an active way outweighs an inactive one");
{
  const withUnreadable = countPermissions([endedRole, unreadableRole]);
  assert.equal(withUnreadable.active, 0);
  assert.deepEqual([withUnreadable.indeterminate, withUnreadable.inactive], [2, 1], "a way that cannot be judged outweighs an inactive one");
}
assert.deepEqual(countPermissions([]), { active: 0, indeterminate: 0, inactive: 0, notApplicable: 0 });
const catalog = { permissionSources: id => ({ "sec.alerts": ["office"], "sec.response": ["endpoint"] })[id] ?? null, entraMapping: () => null };
assert.deepEqual(countPermissions([activeRole], { catalog }), { active: 1, indeterminate: 0, inactive: 0, notApplicable: 1 }, "a permission without a matching data source is no access");
assert.throws(() => countPermissions([activeRole], { catalog: {} }), /catalog/u);
assert.throws(() => countPermissions([activeRole], { catalog: "yes" }), /catalog/u);

// A role without any permission in its data source is no access path.
{
  const report = exploreEffectiveAccess({ ...observedProject(), roles: [countedRole("role-elsewhere", { "sec.response": "manage" })], importedEntraRoles: [] }, { ...query, catalog });
  assert.deepEqual([report.paths[0].effect, report.decision.status, report.summary.notApplicablePathCount], ["not-applicable", "none", 1]);
}

// Only what concerns this identity can question that it has no access.
{
  const others = observedProject();
  others.principals.push({ id: "user-idle", type: "user", displayName: "Ida Idle" });
  assert.ok(exploreEffectiveAccess(others, { ...query, principalId: "user-idle" }).diagnostics.some(item => item.severity === "warning"));
  assert.deepEqual(exploreEffectiveAccess(others, { ...query, principalId: "user-idle" }).decision, { status: "none", absenceProven: true });
  assert.equal(exploreEffectiveAccess(others, { ...query, principalId: "user-idle", capturedGroupIds: ["group-soc"] }).decision.status, "indeterminate", "an assigned group with unknown members may contain the person");
  assert.equal(exploreEffectiveAccess(others, { ...query, principalId: "user-idle", capturedGroupIds: ["group-soc", "group-response"] }).decision.status, "none");
}

// The number of scopes counts every real scope once. An import records the same
// device scope as name, as reference and as technical application scope.
const importedScopes = {
  dataSources: ["endpoint", "vulnerability"],
  deviceScopes: ["EU Workstations"],
  deviceScopeRefs: [{ id: "/DeviceGroup/device-eu", kind: "device", label: "EU Workstations" }],
  scopeRefs: [{ id: "/DeviceGroup/device-eu", kind: "device", label: "EU Workstations" }],
  rawAppScopeIds: ["/DeviceGroup/device-eu"]
};
const scopeReport = roles => exploreEffectiveAccess({ ...observedProject(), roles, importedEntraRoles: [] }, query);
const scopeNames = path => path.distinctScopes.map(scope => [scope.kind, scope.id ?? scope.name ?? null]);
{
  const once = scopeReport([countedRole("role-scoped", { alerts: "read" }, importedScopes)]);
  assert.deepEqual(scopeNames(once.paths[0]), [["data-source", "endpoint"], ["data-source", "vulnerability"], ["device", "device-eu"]]);
  assert.equal(once.paths[0].distinctScopes[2].name, "EU Workstations");
  assert.deepEqual(once.paths[0].distinctScopes[2].recorded, ["EU Workstations", "/DeviceGroup/device-eu"], "the recorded values stay available as evidence");
  assert.deepEqual(once.summary.scopes, { active: 3, indeterminate: 0, inactive: 0 });
  const twice = scopeReport([countedRole("role-scoped", { alerts: "read" }, importedScopes), countedRole("role-scoped-second", { alerts: "read" }, importedScopes)]);
  assert.deepEqual(twice.summary.scopes, { active: 3, indeterminate: 0, inactive: 0 }, "two assignments with the same scopes have three scopes, not six");
}
{
  // Without a matching device scope in the inventory, the reference still names the technical ID.
  const unknown = scopeReport([countedRole("role-unknown-scope", { alerts: "read" }, {
    dataSources: ["endpoint"], deviceScopes: ["Kiosk"], deviceScopeRefs: [{ id: "/DeviceGroup/77", kind: "device", label: "Kiosk" }], rawAppScopeIds: ["/DeviceGroup/77"],
    identityScopes: ["corp.example"], scopeRefs: [{ id: "/DeviceGroup/77", kind: "device", label: "Kiosk" }, { id: "/AdDomain/9", kind: "identity", label: "corp.example" }]
  })]);
  assert.deepEqual(scopeNames(unknown.paths[0]), [["data-source", "endpoint"], ["device", "Kiosk"], ["identity", "corp.example"]]);
}
{
  // Application scopes of the whole tenant and of a workload are not counted next to their data sources.
  const workload = scopeReport([countedRole("role-workload", { alerts: "read" }, { dataSources: ["endpoint", "vulnerability", "office"], rawAppScopeIds: ["Mde", "Mdo"], scopeRefs: [{ id: "Mde", kind: "workload", label: "Mde" }, { id: "Mdo", kind: "workload", label: "Mdo" }] })]);
  assert.deepEqual(scopeNames(workload.paths[0]).map(([, id]) => id), ["endpoint", "vulnerability", "office"].sort());
  const tenant = scopeReport([countedRole("role-tenant", { alerts: "read" }, { dataSources: ["endpoint"], includeFutureSources: true, rawAppScopeIds: ["/"], scopeRefs: [{ id: "/", kind: "all", label: "/" }] })]);
  assert.deepEqual(scopeNames(tenant.paths[0]), [["data-source", "endpoint"], ["future-data-source", null], ["tenant", null]]);
}
{
  const eligible = countedRole("role-eligible-scope", { alerts: "read" }, { dataSources: ["office", "identity"], assignmentType: "pim-eligible" });
  const active = countedRole("role-active-scope", { alerts: "read" }, { dataSources: ["office"] });
  assert.deepEqual(scopeReport([eligible]).summary.scopes, { active: 0, indeterminate: 0, inactive: 2 });
  assert.deepEqual(scopeReport([eligible, active]).summary.scopes, { active: 1, indeterminate: 0, inactive: 1 }, "scopes of an eligible assignment are no active scopes");
}

assert.throws(
  () => exploreEffectiveAccess(null, { principalId: "p" }),
  { name: "TypeError", message: "A project object is required to evaluate effective access." }
);
assert.throws(
  () => exploreEffectiveAccess(project, null),
  { name: "TypeError", message: "The effective access evaluation query must be an object." }
);
assert.throws(
  () => exploreEffectiveAccess(project, {}),
  { name: "TypeError", message: "The technical source field “principalId” is required to evaluate effective access." }
);

console.log("effective access explorer domain tests ok");

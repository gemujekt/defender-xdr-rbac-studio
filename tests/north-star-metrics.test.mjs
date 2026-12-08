import assert from "node:assert/strict";

import {
  NORTH_STAR_METRIC_ID,
  NORTH_STAR_METRICS_API_VERSION,
  NORTH_STAR_TERMINAL_REVIEW_STATUSES,
  evaluateNorthStarMetrics
} from "../src/domain/north-star-metrics.mjs";
import {
  applyFindingReviewAction,
  createFindingReview,
  validateFindingReview
} from "../src/domain/finding-review.mjs";

const actor = { id: "person-secret-reviewer", displayName: "Private Reviewer" };
const owner = { id: "person-secret-owner", displayName: "Private Owner" };

function completedReview({
  findingId,
  triageAt,
  completedAt,
  action,
  evidence = [{ type: "ticket", reference: "SECRET-EVIDENCE-REFERENCE" }]
}) {
  const triaged = applyFindingReviewAction(createFindingReview(findingId), {
    action: "triage",
    at: triageAt,
    actor,
    owner,
    decision: "Private triage decision"
  });
  const command = {
    action,
    at: completedAt,
    actor,
    decision: "Private terminal decision",
    evidence
  };
  if (action === "accept-risk") {
    command.reReviewAt = "2027-01-01T00:00:00.000Z";
  }
  if (action === "grant-exception") {
    command.reReviewAt = "2026-12-01T00:00:00.000Z";
    command.exceptionReason = "Private exception reason";
    command.exceptionExpiresAt = "2027-01-01T00:00:00.000Z";
  }
  return applyFindingReviewAction(triaged, command);
}

function projectEntry(localProjectKey, activeAt, findingReviews = []) {
  return {
    localProjectKey,
    activeAt,
    project: {
      schemaVersion: "1.1.0",
      meta: {
        tenantId: `tenant-secret-${localProjectKey}`,
        tenantName: `Tenant Secret ${localProjectKey}`
      },
      principals: [{ id: `person-secret-${localProjectKey}`, displayName: "Private Person" }],
      roles: [],
      deviceGroups: [],
      importedEntraRoles: [],
      findingReviews
    }
  };
}

function singleReviewInput(review, overrides = {}) {
  return {
    fromMonth: "2026-07",
    throughMonth: "2026-07",
    projects: [projectEntry("local-secret-project", [], [review])],
    ...overrides
  };
}

assert.equal(NORTH_STAR_METRICS_API_VERSION, "1.0.0");
assert.equal(NORTH_STAR_METRIC_ID, "completed-evidence-based-rbac-reviews-per-active-project-month");
assert.deepEqual(NORTH_STAR_TERMINAL_REVIEW_STATUSES, ["accepted-risk", "remediated", "exception"]);
assert.equal(Object.isFrozen(NORTH_STAR_TERMINAL_REVIEW_STATUSES), true);

const accepted = completedReview({
  findingId: "secret-finding-accepted",
  triageAt: "2026-07-01T08:00:00.000Z",
  completedAt: "2026-07-31T23:59:59.999Z",
  action: "accept-risk"
});
const remediated = completedReview({
  findingId: "secret-finding-remediated",
  triageAt: "2026-07-15T08:00:00.000Z",
  completedAt: "2026-08-01T00:00:00.000Z",
  action: "remediate"
});
const exception = completedReview({
  findingId: "secret-finding-exception",
  triageAt: "2026-08-05T08:00:00.000Z",
  completedAt: "2026-09-01T00:00:00.000Z",
  action: "grant-exception"
});

const input = {
  fromMonth: "2026-07",
  throughMonth: "2026-09",
  projects: [
    projectEntry("project-secret-a", [
      "2026-07-02T09:00:00.000Z",
      "2026-07-02T09:00:00.000Z"
    ], [accepted]),
    projectEntry("project-secret-b", [
      "2026-07-20T09:00:00.000Z",
      "2026-08-20T09:00:00.000Z"
    ], [remediated]),
    projectEntry("project-secret-c", ["2026-08-20T09:00:00.000Z"], [exception])
  ]
};
const inputBefore = structuredClone(input);
const result = evaluateNorthStarMetrics(input);

assert.deepEqual(input, inputBefore, "metric evaluation must not mutate project or review data");
assert.equal(result.valid, true);
assert.deepEqual(result.counts, { error: 0, warning: 0, info: 0 });
assert.deepEqual(result.period, {
  fromMonth: "2026-07",
  throughMonth: "2026-09",
  timeZone: "UTC"
});
assert.deepEqual(result.metrics, {
  months: [
    {
      month: "2026-07",
      completedReviewCount: 1,
      activeProjectCount: 2,
      completedReviewsPerActiveProject: 0.5
    },
    {
      month: "2026-08",
      completedReviewCount: 1,
      activeProjectCount: 2,
      completedReviewsPerActiveProject: 0.5
    },
    {
      month: "2026-09",
      completedReviewCount: 1,
      activeProjectCount: 1,
      completedReviewsPerActiveProject: 1
    }
  ],
  totals: {
    completedReviewCount: 3,
    activeProjectCount: 3,
    activeProjectMonthCount: 5,
    completedReviewsPerActiveProjectMonth: 0.6
  }
});

const serializedResult = JSON.stringify(result);
for (const secret of [
  "project-secret",
  "tenant-secret",
  "Tenant Secret",
  "person-secret",
  "Private Person",
  "Private Owner",
  "Private Reviewer",
  "Private terminal decision",
  "SECRET-EVIDENCE-REFERENCE",
  "secret-finding"
]) {
  assert.equal(serializedResult.includes(secret), false, `aggregate output must not expose ${secret}`);
}

const reorderedInput = structuredClone(input);
reorderedInput.projects.reverse();
for (const entry of reorderedInput.projects) {
  entry.activeAt.reverse();
  entry.project.findingReviews.reverse();
}
assert.deepEqual(
  evaluateNorthStarMetrics(reorderedInput),
  result,
  "valid aggregate output must not depend on project, activity, or review ordering"
);

// Terminal completion timestamps are UTC month boundaries, not host-local
// calendar values. A completion at the last millisecond of July remains July,
// while midnight Z belongs to August.
assert.equal(result.metrics.months[0].completedReviewCount, 1);
assert.equal(result.metrics.months[1].completedReviewCount, 1);

// Every completed cycle remains an immutable historic event. Re-reviewing makes
// the project active but does not erase the previous completion, and closing a
// second cycle creates a second completion.
let recurring = completedReview({
  findingId: "secret-recurring-finding",
  triageAt: "2026-07-01T00:00:00.000Z",
  completedAt: "2026-07-02T00:00:00.000Z",
  action: "accept-risk"
});
recurring = applyFindingReviewAction(recurring, {
  action: "re-review",
  at: "2026-08-01T00:00:00.000Z",
  actor,
  decision: "Private reopened decision",
  evidence: [{ type: "freshness-check" }]
});
const reopenedMetrics = evaluateNorthStarMetrics({
  fromMonth: "2026-07",
  throughMonth: "2026-08",
  projects: [projectEntry("project-secret-recurring", [], [recurring])]
});
assert.equal(reopenedMetrics.valid, true);
assert.deepEqual(reopenedMetrics.metrics.months.map(month => ({
  completed: month.completedReviewCount,
  active: month.activeProjectCount
})), [
  { completed: 1, active: 1 },
  { completed: 0, active: 1 }
]);

recurring = applyFindingReviewAction(recurring, {
  action: "accept-risk",
  at: "2026-09-01T00:00:00.000Z",
  actor,
  decision: "Private second terminal decision",
  evidence: [{ type: "second-ticket" }],
  reReviewAt: "2027-02-01T00:00:00.000Z"
});
const recurringMetrics = evaluateNorthStarMetrics({
  fromMonth: "2026-07",
  throughMonth: "2026-09",
  projects: [projectEntry("project-secret-recurring", [], [recurring])]
});
assert.deepEqual(recurringMetrics.metrics.totals, {
  completedReviewCount: 2,
  activeProjectCount: 1,
  activeProjectMonthCount: 3,
  completedReviewsPerActiveProjectMonth: 2 / 3
});

// Triage is meaningful project activity, but is intentionally not completion.
const triaged = applyFindingReviewAction(createFindingReview("secret-triaged-finding"), {
  action: "triage",
  at: "2026-07-10T00:00:00.000Z",
  actor,
  owner,
  decision: "Private triage only",
  evidence: [{ type: "triage-note" }]
});
const triagedMetrics = evaluateNorthStarMetrics(singleReviewInput(triaged));
assert.equal(triagedMetrics.valid, true);
assert.deepEqual(triagedMetrics.metrics.months[0], {
  month: "2026-07",
  completedReviewCount: 0,
  activeProjectCount: 1,
  completedReviewsPerActiveProject: 0
});

// Explicit local activity can make a project active without a review. Duplicate
// events in one month count the project once; a zero denominator stays null.
const activityOnly = evaluateNorthStarMetrics({
  fromMonth: "2026-07",
  throughMonth: "2026-08",
  projects: [projectEntry("project-secret-activity", [
    "2026-07-01T00:00:00.000Z",
    "2026-07-31T23:59:59.999Z"
  ])]
});
assert.deepEqual(activityOnly.metrics.months, [
  {
    month: "2026-07",
    completedReviewCount: 0,
    activeProjectCount: 1,
    completedReviewsPerActiveProject: 0
  },
  {
    month: "2026-08",
    completedReviewCount: 0,
    activeProjectCount: 0,
    completedReviewsPerActiveProject: null
  }
]);
assert.deepEqual(evaluateNorthStarMetrics({
  fromMonth: "2026-12",
  throughMonth: "2027-01",
  projects: []
}).metrics.months.map(month => month.month), ["2026-12", "2027-01"]);
assert.equal(evaluateNorthStarMetrics({
  fromMonth: "2026-12",
  throughMonth: "2027-01",
  projects: []
}).metrics.totals.completedReviewsPerActiveProjectMonth, null);

// A completion is itself activity, so the numerator can never exist without
// the same project contributing to that month's denominator.
const implicitActivity = evaluateNorthStarMetrics(singleReviewInput(accepted));
assert.equal(implicitActivity.metrics.months[0].completedReviewCount, 1);
assert.equal(implicitActivity.metrics.months[0].activeProjectCount, 1);

// The completion contract is fail-closed. The full Finding Review validator is
// authoritative, and the North Star adds a substantive-evidence requirement.
const missingOwner = structuredClone(accepted);
missingOwner.owner = null;
missingOwner.attestations.at(-1).owner = null;

const missingDecision = structuredClone(accepted);
missingDecision.decision = " ";
missingDecision.attestations.at(-1).decision = " ";

const missingEvidence = structuredClone(accepted);
missingEvidence.evidence = [];
missingEvidence.attestations.at(-1).evidence = [];

const invalidTimestamp = structuredClone(accepted);
invalidTimestamp.attestations.at(-1).at = "2026-08-01T01:59:59.999+02:00";
invalidTimestamp.attestations.at(-1).reReview.lastReviewedAt = "2026-08-01T01:59:59.999+02:00";
invalidTimestamp.audit.at(-1).at = "2026-08-01T01:59:59.999+02:00";
invalidTimestamp.reReview.lastReviewedAt = "2026-08-01T01:59:59.999+02:00";

for (const malformedReview of [missingOwner, missingDecision, missingEvidence, invalidTimestamp]) {
  const malformedResult = evaluateNorthStarMetrics(singleReviewInput(malformedReview));
  assert.equal(malformedResult.valid, false);
  assert.equal(malformedResult.metrics, null);
  assert.ok(malformedResult.diagnostics.some(item => item.code === "north-star.review.invalid"));
}

const structurallyEmptyEvidence = completedReview({
  findingId: "secret-empty-evidence",
  triageAt: "2026-07-01T00:00:00.000Z",
  completedAt: "2026-07-02T00:00:00.000Z",
  action: "remediate",
  evidence: [{}]
});
assert.equal(validateFindingReview(structurallyEmptyEvidence).valid, true, "the base review contract permits extensible evidence objects");
const emptyEvidenceResult = evaluateNorthStarMetrics(singleReviewInput(structurallyEmptyEvidence));
assert.equal(emptyEvidenceResult.valid, false);
assert.equal(emptyEvidenceResult.metrics, null);
assert.ok(emptyEvidenceResult.diagnostics.some(item => item.code === "north-star.completion.evidence-missing"));

// Any malformed input that could distort either numerator or denominator
// suppresses the complete metric instead of returning a plausible partial rate.
const invalidCases = [
  null,
  { fromMonth: "2026-7", throughMonth: "2026-07", projects: [] },
  { fromMonth: "2026-08", throughMonth: "2026-07", projects: [] },
  { fromMonth: "0000-01", throughMonth: "0100-01", projects: [] },
  { fromMonth: "2026-07", throughMonth: "2026-07", projects: {} },
  {
    fromMonth: "2026-07",
    throughMonth: "2026-07",
    projects: [{ localProjectKey: "project-secret", project: { findingReviews: [] } }]
  },
  {
    fromMonth: "2026-07",
    throughMonth: "2026-07",
    projects: [projectEntry("project-secret", ["2026-08-01T01:30:00.000+02:00"])]
  },
  {
    fromMonth: "2026-07",
    throughMonth: "2026-07",
    projects: [
      projectEntry("project-secret", []),
      projectEntry(" project-secret ", [])
    ]
  },
  {
    fromMonth: "2026-07",
    throughMonth: "2026-07",
    projects: [projectEntry("project-secret", [], [accepted, structuredClone(accepted)])]
  },
  {
    fromMonth: "2026-07",
    throughMonth: "2026-07",
    projects: new Array(1)
  },
  {
    fromMonth: "2026-07",
    throughMonth: "2026-07",
    projects: [{
      localProjectKey: "project-secret",
      activeAt: new Array(1),
      project: { findingReviews: [] }
    }]
  },
  {
    fromMonth: "2026-07",
    throughMonth: "2026-07",
    projects: [{
      localProjectKey: "project-secret",
      activeAt: [],
      project: { findingReviews: new Array(1) }
    }]
  }
];
for (const invalidCase of invalidCases) {
  const invalidResult = evaluateNorthStarMetrics(invalidCase);
  assert.equal(invalidResult.valid, false);
  assert.equal(invalidResult.metrics, null);
  assert.ok(invalidResult.counts.error > 0);
}

// Invalid records outside the requested month are still rejected: silently
// ignoring them would make historic project-month coverage unverifiable.
const invalidOutsidePeriod = structuredClone(accepted);
invalidOutsidePeriod.owner = null;
invalidOutsidePeriod.attestations.at(-1).owner = null;
const outsideResult = evaluateNorthStarMetrics({
  fromMonth: "2027-02",
  throughMonth: "2027-02",
  projects: [projectEntry("project-secret", ["2027-02-01T00:00:00.000Z"], [invalidOutsidePeriod])]
});
assert.equal(outsideResult.valid, false);
assert.equal(outsideResult.metrics, null);

// Even diagnostics for adversarial values expose only static codes/messages and
// numeric paths, not keys, tenant/person values, evidence, or malformed input.
const privacyFailure = evaluateNorthStarMetrics({
  fromMonth: "TENANT-SECRET-MONTH",
  throughMonth: "PERSON-SECRET-MONTH",
  projects: [
    {
      localProjectKey: "RAW-SECRET-PROJECT-KEY",
      activeAt: ["RAW-SECRET-ACTIVITY"],
      project: {
        meta: { tenantName: "RAW-SECRET-TENANT" },
        findingReviews: ["RAW-SECRET-REVIEW"]
      }
    }
  ]
});
const serializedPrivacyFailure = JSON.stringify(privacyFailure);
for (const secret of ["TENANT-SECRET-MONTH", "PERSON-SECRET-MONTH", "RAW-SECRET"]) {
  assert.equal(serializedPrivacyFailure.includes(secret), false);
}
assert.equal(privacyFailure.period, null);
assert.equal(privacyFailure.metrics, null);

console.log("north star metrics tests ok");

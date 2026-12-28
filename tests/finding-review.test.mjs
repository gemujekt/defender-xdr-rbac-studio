import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import {
  FINDING_REVIEW_API_VERSION,
  FINDING_REVIEW_KIND,
  FINDING_REVIEW_SCHEMA_VERSION,
  FindingReviewTransitionError,
  applyFindingReviewAction,
  assessFindingReReview,
  createFindingReview,
  findingDecisionState,
  validateFindingReview
} from "../src/domain/finding-review.mjs";

const schema = JSON.parse(readFileSync(new URL("../schemas/finding-review.schema.json", import.meta.url), "utf8"));
const ajv = new Ajv2020({ allErrors: true, strict: true });
addFormats(ajv);
const validateSchema = ajv.compile(schema);

const findingId = "community-policy/community.baseline@1.2.3/rule/principals/user-1";
const owner = {
  id: "owner-soc",
  displayName: "SOC Lead",
  providerIdentity: { objectId: "future-owner-field" }
};
const actor = { id: "reviewer-1", displayName: "Reviewer" };
const evidence = [{
  type: "ticket",
  reference: "INC-1001",
  capturedAt: "2026-07-19T10:45:00.000Z",
  providerPayload: { retained: true }
}];

assert.equal(FINDING_REVIEW_API_VERSION, "1.0.0");
assert.equal(FINDING_REVIEW_KIND, "defender-rbac-finding-review");
assert.equal(FINDING_REVIEW_SCHEMA_VERSION, "1.0.0");

const open = createFindingReview({
  findingId,
  finding: { title: "Enabled user principal", futureFindingField: true },
  providerExtension: { workflow: "community" }
});
assert.equal(open.status, "open");
assert.deepEqual(open.owner, null);
assert.deepEqual(open.providerExtension, { workflow: "community" });
assert.equal(open.finding.futureFindingField, true);
assert.equal(validateSchema(open), true, JSON.stringify(validateSchema.errors));
assert.equal(validateFindingReview(open).valid, true);

const tamperedOpen = structuredClone(open);
tamperedOpen.owner = owner;
tamperedOpen.decision = "Premature decision";
assert.equal(validateSchema(tamperedOpen), false);
assert.equal(validateFindingReview(tamperedOpen).valid, false, "open state must remain canonical until triage");

assert.throws(
  () => applyFindingReviewAction(open, {
    action: "accept-risk",
    at: "2026-07-19T11:00:00.000Z",
    actor,
    owner,
    decision: "Accept",
    evidence,
    reReviewAt: "2026-08-19T11:00:00.000Z"
  }),
  error => error instanceof FindingReviewTransitionError && error.code === "finding-review-transition-invalid",
  "a finding must be triaged before a terminal decision"
);

const openBeforeTriage = structuredClone(open);
const triageCommand = {
  action: "triage",
  at: "2026-07-19T10:00:00.000Z",
  actor,
  owner,
  decision: "Assigned for analysis"
};
const triaged = applyFindingReviewAction(open, triageCommand);
assert.deepEqual(open, openBeforeTriage, "transition must not mutate its input review");
assert.equal(triaged.status, "triaged");
assert.deepEqual(triaged.owner, owner);
assert.equal(triaged.decision, "Assigned for analysis");
assert.deepEqual(triaged.evidence, []);
assert.deepEqual(triaged.reReview, { lastReviewedAt: triageCommand.at, dueAt: null });
assert.equal(triaged.attestations[0].id, "finding-review/community-policy%2Fcommunity.baseline%401.2.3%2Frule%2Fprincipals%2Fuser-1/attestation/000001");
assert.equal(triaged.audit[0].id, "finding-review/community-policy%2Fcommunity.baseline%401.2.3%2Frule%2Fprincipals%2Fuser-1/audit/000001");
assert.equal(triaged.audit[0].attestationId, triaged.attestations[0].id);
assert.equal(validateSchema(triaged), true, JSON.stringify(validateSchema.errors));
assert.equal(validateFindingReview(triaged).valid, true);
assert.deepEqual(triaged.providerExtension, open.providerExtension, "unknown state fields must survive transitions");
assert.deepEqual(triaged.owner.providerIdentity, owner.providerIdentity, "unknown owner fields must survive transitions");
assert.throws(
  () => applyFindingReviewAction(open, { ...triageCommand, reReviewAt: "2026-08-19T10:00:00.000Z" }),
  error => error instanceof FindingReviewTransitionError && error.code === "finding-review-command-invalid",
  "triage must not silently schedule a terminal re-review"
);

const triagedWithScheduleExtension = structuredClone(triaged);
triagedWithScheduleExtension.reReview.providerSchedule = { policy: "future-policy" };
triagedWithScheduleExtension.attestations[0].reReview.providerSchedule = { policy: "future-policy" };
assert.equal(validateFindingReview(triagedWithScheduleExtension).valid, true);

const acceptCommand = {
  action: "accept-risk",
  at: "2026-07-19T11:00:00.000Z",
  actor,
  decision: "Compensating controls reduce the risk",
  evidence,
  reReviewAt: "2026-08-19T11:00:00.000Z"
};
const triagedBeforeAccept = structuredClone(triaged);
const accepted = applyFindingReviewAction(triaged, acceptCommand);
const acceptedWithScheduleExtension = applyFindingReviewAction(triagedWithScheduleExtension, acceptCommand);
assert.deepEqual(
  acceptedWithScheduleExtension.reReview.providerSchedule,
  { policy: "future-policy" },
  "unknown nested reReview fields must survive transitions"
);
assert.deepEqual(
  accepted,
  applyFindingReviewAction(triaged, structuredClone(acceptCommand)),
  "the same state and command must produce byte-equivalent domain data"
);
assert.deepEqual(triaged, triagedBeforeAccept);
assert.equal(accepted.status, "accepted-risk");
assert.deepEqual(accepted.evidence, evidence);
assert.deepEqual(accepted.evidence[0].providerPayload, { retained: true });
assert.deepEqual(accepted.reReview, {
  lastReviewedAt: "2026-07-19T11:00:00.000Z",
  dueAt: "2026-08-19T11:00:00.000Z"
});
assert.equal(accepted.attestations[1].sequence, 2);
assert.equal(accepted.audit[1].sequence, 2);
assert.equal(validateSchema(accepted), true, JSON.stringify(validateSchema.errors));
assert.equal(validateFindingReview(accepted).valid, true);
assert.deepEqual(assessFindingReReview(accepted, { asOf: "2026-07-20T00:00:00.000Z" }), {
  apiVersion: FINDING_REVIEW_API_VERSION,
  findingId,
  reviewStatus: "accepted-risk",
  status: "scheduled",
  requiresReview: false,
  asOf: "2026-07-20T00:00:00.000Z",
  dueAt: "2026-08-19T11:00:00.000Z",
  expiresAt: null
});
assert.equal(assessFindingReReview(accepted, { asOf: "2026-08-19T11:00:00.000Z" }).status, "due");

for (const command of [
  { ...acceptCommand, evidence: [] },
  { ...acceptCommand, reReviewAt: null },
  { ...acceptCommand, reReviewAt: acceptCommand.at },
  { ...acceptCommand, at: triageCommand.at }
]) {
  assert.throws(
    () => applyFindingReviewAction(triaged, command),
    error => error instanceof FindingReviewTransitionError && error.code === "finding-review-command-invalid"
  );
}

const exceptionTriage = applyFindingReviewAction(createFindingReview(findingId), {
  ...triageCommand,
  at: "2026-07-19T12:00:00.000Z"
});
const exceptionCommand = {
  action: "grant-exception",
  at: "2026-07-19T13:00:00.000Z",
  actor,
  decision: "Temporary migration exception",
  evidence: [{ type: "change", reference: "CHG-42" }],
  exceptionReason: "Legacy migration is in progress",
  exceptionExpiresAt: "2026-10-01T00:00:00.000Z",
  reReviewAt: "2026-09-01T00:00:00.000Z"
};
const exception = applyFindingReviewAction(exceptionTriage, exceptionCommand);
assert.equal(exception.status, "exception");
assert.deepEqual(exception.exception, {
  reason: "Legacy migration is in progress",
  expiresAt: "2026-10-01T00:00:00.000Z"
});
assert.equal(validateSchema(exception), true, JSON.stringify(validateSchema.errors));
assert.equal(validateFindingReview(exception).valid, true);
assert.equal(assessFindingReReview(exception, { asOf: "2026-09-01T00:00:00.000Z" }).status, "due");
assert.deepEqual(
  assessFindingReReview(exception, { asOf: "2026-10-01T00:00:00.000Z" }),
  {
    apiVersion: FINDING_REVIEW_API_VERSION,
    findingId,
    reviewStatus: "exception",
    status: "expired",
    requiresReview: true,
    asOf: "2026-10-01T00:00:00.000Z",
    dueAt: "2026-09-01T00:00:00.000Z",
    expiresAt: "2026-10-01T00:00:00.000Z"
  }
);

assert.throws(
  () => applyFindingReviewAction(exceptionTriage, { ...exceptionCommand, exceptionReason: " " }),
  error => error instanceof FindingReviewTransitionError && error.code === "finding-review-command-invalid"
);
assert.throws(
  () => applyFindingReviewAction(exceptionTriage, { ...exceptionCommand, exceptionExpiresAt: exceptionCommand.at }),
  error => error instanceof FindingReviewTransitionError && error.code === "finding-review-command-invalid"
);
assert.throws(
  () => applyFindingReviewAction(exceptionTriage, { ...exceptionCommand, reReviewAt: "2026-11-01T00:00:00.000Z" }),
  error => error instanceof FindingReviewTransitionError && error.code === "finding-review-command-invalid"
);

assert.throws(
  () => applyFindingReviewAction(exception, {
    action: "re-review",
    at: "2026-10-01T00:00:00.000Z",
    actor,
    decision: "Re-opened",
    evidence: []
  }),
  error => error instanceof FindingReviewTransitionError && error.code === "finding-review-command-invalid",
  "re-review requires fresh evidence"
);
assert.throws(
  () => applyFindingReviewAction(exception, {
    action: "re-review",
    at: "2026-10-01T00:00:00.000Z",
    actor,
    decision: "Re-opened",
    evidence: [{ type: "expiry-check" }],
    reReviewAt: "2026-11-01T00:00:00.000Z"
  }),
  error => error instanceof FindingReviewTransitionError && error.code === "finding-review-command-invalid",
  "re-review must reject rather than ignore an unexpected due date"
);
const rereviewed = applyFindingReviewAction(exception, {
  action: "re-review",
  at: "2026-10-01T00:00:00.000Z",
  actor,
  decision: "Exception expired; reassess the finding",
  evidence: [{ type: "expiry-check", reference: "EX-42" }]
});
assert.equal(rereviewed.status, "triaged");
assert.equal(rereviewed.exception, null);
assert.deepEqual(rereviewed.reReview, {
  lastReviewedAt: "2026-10-01T00:00:00.000Z",
  dueAt: null
});
assert.equal(rereviewed.attestations[2].action, "re-review");
assert.equal(validateSchema(rereviewed), true, JSON.stringify(validateSchema.errors));
assert.equal(validateFindingReview(rereviewed).valid, true);
assert.equal(assessFindingReReview(rereviewed, { asOf: "2026-10-02T00:00:00.000Z" }).status, "not-scheduled");

const remediationTriage = applyFindingReviewAction(createFindingReview("finding-remediate"), {
  ...triageCommand,
  at: "2026-07-20T10:00:00.000Z"
});
const remediated = applyFindingReviewAction(remediationTriage, {
  action: "remediate",
  at: "2026-07-20T11:00:00.000Z",
  actor,
  decision: "Direct assignment removed",
  evidence: [{ type: "snapshot", contentHash: "sha256:example" }]
});
assert.equal(remediated.status, "remediated");
assert.equal(remediated.reReview.dueAt, null);
assert.equal(validateSchema(remediated), true, JSON.stringify(validateSchema.errors));
assert.equal(validateFindingReview(remediated).valid, true);

assert.throws(
  () => applyFindingReviewAction(remediated, {
    action: "remediate",
    at: "2026-07-20T12:00:00.000Z",
    actor,
    decision: "Again",
    evidence
  }),
  error => error instanceof FindingReviewTransitionError && error.code === "finding-review-transition-invalid"
);

const tampered = structuredClone(accepted);
tampered.audit[1].sequence = 99;
tampered.audit[1].toStatus = "remediated";
const tamperedValidation = validateFindingReview(tampered);
assert.equal(tamperedValidation.valid, false);
assert.deepEqual(tamperedValidation.diagnostics.map(({ code, path }) => ({ code, path })), [
  { code: "finding-review-audit-sequence-invalid", path: "/audit/1/sequence" },
  { code: "finding-review-audit-attestation-mismatch", path: "/audit/1/toStatus" }
]);

const tamperedReviewClock = structuredClone(accepted);
tamperedReviewClock.attestations[1].reReview.lastReviewedAt = "2026-07-19T10:30:00.000Z";
tamperedReviewClock.reReview.lastReviewedAt = "2026-07-19T10:30:00.000Z";
assert.equal(validateFindingReview(tamperedReviewClock).valid, false, "lastReviewedAt must be bound to its attestation time");

const reversedTampered = Object.fromEntries(Object.entries(tampered).reverse());
assert.deepEqual(
  validateFindingReview(reversedTampered),
  tamperedValidation,
  "review validation must be independent of top-level object insertion order"
);

assert.throws(
  () => assessFindingReReview(accepted, { asOf: "2026-08-19T11:00:00Z" }),
  error => error instanceof FindingReviewTransitionError && error.code === "finding-review-command-invalid",
  "assessment time must be explicitly injected in canonical form"
);

// One rule for open and decided. A decision counts only while it is valid.
const instant = value => Date.parse(value);
const reviewOf = (status, dueAt = null, expiresAt = null) => ({ status, reReview: { dueAt }, exception: expiresAt ? { expiresAt } : null });
const notDecided = { decided: false, lapsed: null }, isDecided = { decided: true, lapsed: null };
for (const value of [null, undefined, reviewOf("open"), reviewOf("triaged", "2027-01-01T00:00:00.000Z")]) assert.deepEqual(findingDecisionState(value, instant("2026-12-01T00:00:00.000Z")), notDecided);
assert.deepEqual(findingDecisionState(reviewOf("remediated"), instant("2026-12-01T00:00:00.000Z")), isDecided, "a remediated finding needs no further review");
const granted = reviewOf("exception", "2026-12-10T00:00:00.000Z", "2026-12-20T00:00:00.000Z");
assert.deepEqual(findingDecisionState(granted, instant("2026-12-09T23:59:59.000Z")), isDecided);
assert.deepEqual(findingDecisionState(granted, instant("2026-12-10T00:00:00.000Z")), { decided: false, lapsed: "review-overdue" });
assert.deepEqual(findingDecisionState(granted, instant("2026-12-20T00:00:00.000Z")), { decided: false, lapsed: "exception-expired" });
assert.deepEqual(findingDecisionState(reviewOf("accepted-risk", "2026-12-10T00:00:00.000Z"), instant("2026-12-11T00:00:00.000Z")), { decided: false, lapsed: "review-overdue" });
assert.deepEqual(findingDecisionState(reviewOf("accepted-risk"), instant("2026-12-11T00:00:00.000Z")), { decided: false, lapsed: "review-overdue" }, "a decision without a review date is not valid without end");

console.log("finding review and attestation tests ok");

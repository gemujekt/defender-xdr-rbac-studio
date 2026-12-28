export const FINDING_REVIEW_API_VERSION = "1.0.0";
export const FINDING_REVIEW_SCHEMA_VERSION = "1.0.0";
export const FINDING_REVIEW_KIND = "defender-rbac-finding-review";

export const FINDING_REVIEW_STATUSES = Object.freeze([
  "open",
  "triaged",
  "accepted-risk",
  "remediated",
  "exception"
]);

export const FINDING_REVIEW_ACTIONS = Object.freeze([
  "triage",
  "accept-risk",
  "remediate",
  "grant-exception",
  "re-review"
]);

const STATUS_SET = new Set(FINDING_REVIEW_STATUSES);
const ACTION_SET = new Set(FINDING_REVIEW_ACTIONS);
const SEVERITY_ORDER = Object.freeze({ error: 0, warning: 1, info: 2 });
const TRANSITIONS = Object.freeze({
  open: Object.freeze({ triage: "triaged" }),
  triaged: Object.freeze({
    "accept-risk": "accepted-risk",
    remediate: "remediated",
    "grant-exception": "exception"
  }),
  "accepted-risk": Object.freeze({ "re-review": "triaged" }),
  remediated: Object.freeze({ "re-review": "triaged" }),
  exception: Object.freeze({ "re-review": "triaged" })
});
const EVIDENCE_REQUIRED_ACTIONS = new Set([
  "accept-risk",
  "remediate",
  "grant-exception",
  "re-review"
]);
const CANONICAL_TIMESTAMP_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/u;
const MAX_FINDING_ID_LENGTH = 4000;

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const compareText = (left, right) => left < right ? -1 : left > right ? 1 : 0;
const nonBlank = value => typeof value === "string" && value.trim().length > 0;
const boundedNonBlank = (value, maxLength = 8000) => nonBlank(value) && value.length <= maxLength;

function cloneValue(value) {
  if (Array.isArray(value)) return value.map(cloneValue);
  if (asRecord(value)) {
    return Object.fromEntries(Object.keys(value).sort(compareText).map(key => [key, cloneValue(value[key])]));
  }
  return value;
}

function stableString(value) {
  if (value === undefined) return "undefined";
  return JSON.stringify(cloneValue(value));
}

function diagnostic(severity, code, path, message) {
  return { severity, code, path, message };
}

function compareDiagnostics(left, right) {
  return (SEVERITY_ORDER[left.severity] ?? 9) - (SEVERITY_ORDER[right.severity] ?? 9)
    || compareText(left.path, right.path)
    || compareText(left.code, right.code)
    || compareText(left.message, right.message);
}

function strictTimestamp(value) {
  if (typeof value !== "string" || !CANONICAL_TIMESTAMP_PATTERN.test(value)) return false;
  const milliseconds = Date.parse(value);
  return Number.isFinite(milliseconds) && new Date(milliseconds).toISOString() === value;
}

function validParty(value) {
  return Boolean(
    asRecord(value)
      && boundedNonBlank(value.id)
      && (value.displayName === undefined
        || (typeof value.displayName === "string" && value.displayName.length <= 4000))
  );
}

function validEvidence(value) {
  return Array.isArray(value) && value.length <= 1000 && value.every(item => Boolean(asRecord(item)));
}

function expectedTransition(fromStatus, action) {
  return TRANSITIONS[fromStatus]?.[action] ?? null;
}

function encodedFindingId(findingId) {
  return encodeURIComponent(findingId);
}

function sequenceToken(sequence) {
  return String(sequence).padStart(6, "0");
}

function attestationId(findingId, sequence) {
  return `finding-review/${encodedFindingId(findingId)}/attestation/${sequenceToken(sequence)}`;
}

function auditId(findingId, sequence) {
  return `finding-review/${encodedFindingId(findingId)}/audit/${sequenceToken(sequence)}`;
}

function validateException(value, path, add) {
  const exception = asRecord(value);
  if (!exception) {
    add("error", "finding-review-exception-invalid", path, "Exception details must be an object.");
    return false;
  }
  let valid = true;
  if (!boundedNonBlank(exception.reason)) {
    add("error", "finding-review-exception-reason-missing", `${path}/reason`, "Exception reason must be non-blank and at most 8000 characters.");
    valid = false;
  }
  if (!strictTimestamp(exception.expiresAt)) {
    add("error", "finding-review-exception-expiry-invalid", `${path}/expiresAt`, "Exception expiry must be a canonical UTC timestamp.");
    valid = false;
  }
  return valid;
}

function validateReReview(value, path, add) {
  const reReview = asRecord(value);
  if (!reReview) {
    add("error", "finding-review-rereview-invalid", path, "reReview must be an object.");
    return false;
  }
  let valid = true;
  for (const field of ["lastReviewedAt", "dueAt"]) {
    if (reReview[field] !== null && !strictTimestamp(reReview[field])) {
      add("error", "finding-review-rereview-time-invalid", `${path}/${field}`, `${field} must be null or a canonical UTC timestamp.`);
      valid = false;
    }
  }
  return valid;
}

function validateAttestation(value, index, findingId, previousStatus, previousAt, add) {
  const path = `/attestations/${index}`;
  const attestation = asRecord(value);
  if (!attestation) {
    add("error", "finding-review-attestation-invalid", path, "Attestation must be an object.");
    return { status: previousStatus, at: previousAt, value: null };
  }
  const sequence = index + 1;
  const nextStatus = expectedTransition(previousStatus, attestation.action);
  if (attestation.sequence !== sequence) {
    add("error", "finding-review-attestation-sequence-invalid", `${path}/sequence`, `Attestation sequence must be ${sequence}.`);
  }
  if (attestation.id !== attestationId(findingId, sequence)) {
    add("error", "finding-review-attestation-id-invalid", `${path}/id`, "Attestation id does not match finding id and sequence.");
  }
  if (attestation.type !== "finding-review-attestation") {
    add("error", "finding-review-attestation-type-invalid", `${path}/type`, "Attestation type is unsupported.");
  }
  if (attestation.findingId !== findingId) {
    add("error", "finding-review-attestation-finding-invalid", `${path}/findingId`, "Attestation findingId does not match the review.");
  }
  if (!ACTION_SET.has(attestation.action)) {
    add("error", "finding-review-attestation-action-invalid", `${path}/action`, "Attestation action is unsupported.");
  } else if (!nextStatus) {
    add("error", "finding-review-attestation-transition-invalid", `${path}/action`, `Action ${JSON.stringify(attestation.action)} is not allowed from ${JSON.stringify(previousStatus)}.`);
  }
  if (attestation.fromStatus !== previousStatus) {
    add("error", "finding-review-attestation-from-status-invalid", `${path}/fromStatus`, `Attestation must start from ${JSON.stringify(previousStatus)}.`);
  }
  if (nextStatus && attestation.toStatus !== nextStatus) {
    add("error", "finding-review-attestation-to-status-invalid", `${path}/toStatus`, `Attestation must end in ${JSON.stringify(nextStatus)}.`);
  }
  if (!strictTimestamp(attestation.at)) {
    add("error", "finding-review-attestation-time-invalid", `${path}/at`, "Attestation time must be a canonical UTC timestamp.");
  } else if (previousAt && attestation.at <= previousAt) {
    add("error", "finding-review-attestation-time-order-invalid", `${path}/at`, "Attestation times must be strictly increasing.");
  }
  if (!validParty(attestation.actor)) {
    add("error", "finding-review-attestation-actor-invalid", `${path}/actor`, "Attestation actor requires a non-blank id.");
  }
  if (!validParty(attestation.owner)) {
    add("error", "finding-review-attestation-owner-invalid", `${path}/owner`, "Attestation owner requires a non-blank id.");
  }
  if (!boundedNonBlank(attestation.decision)) {
    add("error", "finding-review-attestation-decision-missing", `${path}/decision`, "Attestation decision must be non-blank and at most 8000 characters.");
  }
  if (!validEvidence(attestation.evidence)) {
    add("error", "finding-review-attestation-evidence-invalid", `${path}/evidence`, "Attestation evidence must be an array of objects.");
  } else if (EVIDENCE_REQUIRED_ACTIONS.has(attestation.action) && attestation.evidence.length === 0) {
    add("error", "finding-review-attestation-evidence-missing", `${path}/evidence`, `Action ${JSON.stringify(attestation.action)} requires evidence.`);
  }
  validateReReview(attestation.reReview, `${path}/reReview`, add);
  if (strictTimestamp(attestation.at) && attestation.reReview?.lastReviewedAt !== attestation.at) {
    add("error", "finding-review-rereview-last-reviewed-mismatch", `${path}/reReview/lastReviewedAt`, "lastReviewedAt must equal the attestation time.");
  }
  if (["triage", "re-review"].includes(attestation.action) && attestation.reReview?.dueAt !== null) {
    add("error", "finding-review-rereview-due-unexpected", `${path}/reReview/dueAt`, `Action ${JSON.stringify(attestation.action)} must return to triage without a scheduled due date.`);
  }

  if (attestation.action === "grant-exception") {
    if (validateException(attestation.exception, `${path}/exception`, add) && strictTimestamp(attestation.at)) {
      if (attestation.exception.expiresAt <= attestation.at) {
        add("error", "finding-review-exception-expiry-not-future", `${path}/exception/expiresAt`, "Exception expiry must be later than the attestation time.");
      }
      if (strictTimestamp(attestation.reReview?.dueAt) && attestation.reReview.dueAt > attestation.exception.expiresAt) {
        add("error", "finding-review-rereview-after-expiry", `${path}/reReview/dueAt`, "Exception re-review must not be later than the exception expiry.");
      }
    }
  } else if (attestation.exception !== null) {
    add("error", "finding-review-attestation-exception-unexpected", `${path}/exception`, "Only grant-exception attestations may contain exception details.");
  }

  if (["accept-risk", "grant-exception"].includes(attestation.action)) {
    if (!strictTimestamp(attestation.reReview?.dueAt)) {
      add("error", "finding-review-rereview-due-missing", `${path}/reReview/dueAt`, `Action ${JSON.stringify(attestation.action)} requires a re-review due date.`);
    } else if (strictTimestamp(attestation.at) && attestation.reReview.dueAt <= attestation.at) {
      add("error", "finding-review-rereview-due-not-future", `${path}/reReview/dueAt`, "Re-review due date must be later than the attestation time.");
    }
  }
  if (attestation.action === "remediate" && attestation.reReview?.dueAt !== null
      && strictTimestamp(attestation.reReview?.dueAt) && strictTimestamp(attestation.at)
      && attestation.reReview.dueAt <= attestation.at) {
    add("error", "finding-review-rereview-due-not-future", `${path}/reReview/dueAt`, "Re-review due date must be later than the attestation time.");
  }

  return {
    status: nextStatus || previousStatus,
    at: strictTimestamp(attestation.at) ? attestation.at : previousAt,
    value: attestation
  };
}

function validateAudit(value, index, findingId, attestation, add) {
  const path = `/audit/${index}`;
  const event = asRecord(value);
  if (!event) {
    add("error", "finding-review-audit-invalid", path, "Audit event must be an object.");
    return;
  }
  const sequence = index + 1;
  if (event.sequence !== sequence) add("error", "finding-review-audit-sequence-invalid", `${path}/sequence`, `Audit sequence must be ${sequence}.`);
  if (event.id !== auditId(findingId, sequence)) add("error", "finding-review-audit-id-invalid", `${path}/id`, "Audit id does not match finding id and sequence.");
  if (event.type !== "finding-review.transition") add("error", "finding-review-audit-type-invalid", `${path}/type`, "Audit event type is unsupported.");
  if (event.findingId !== findingId) add("error", "finding-review-audit-finding-invalid", `${path}/findingId`, "Audit findingId does not match the review.");
  if (!attestation) return;
  const expected = {
    at: attestation.at,
    actorId: attestation.actor?.id,
    action: attestation.action,
    fromStatus: attestation.fromStatus,
    toStatus: attestation.toStatus,
    attestationId: attestation.id
  };
  Object.entries(expected).forEach(([field, expectedValue]) => {
    if (event[field] !== expectedValue) {
      add("error", "finding-review-audit-attestation-mismatch", `${path}/${field}`, `Audit ${field} must match its attestation.`);
    }
  });
}

export function validateFindingReview(value) {
  const diagnostics = [];
  const add = (severity, code, path, message) => diagnostics.push(diagnostic(severity, code, path, message));
  const review = asRecord(value);
  if (!review) {
    add("error", "finding-review-not-object", "", "Finding review must be a JSON object.");
  } else {
    if (review.kind !== FINDING_REVIEW_KIND) add("error", "finding-review-kind-invalid", "/kind", `Finding review kind must be ${JSON.stringify(FINDING_REVIEW_KIND)}.`);
    if (review.schemaVersion !== FINDING_REVIEW_SCHEMA_VERSION) add("error", "finding-review-schema-invalid", "/schemaVersion", `Finding review schemaVersion must be ${FINDING_REVIEW_SCHEMA_VERSION}.`);
    if (!boundedNonBlank(review.findingId, MAX_FINDING_ID_LENGTH)) add("error", "finding-review-finding-id-missing", "/findingId", `Finding review requires a non-blank findingId of at most ${MAX_FINDING_ID_LENGTH} characters.`);
    if (!STATUS_SET.has(review.status)) add("error", "finding-review-status-invalid", "/status", "Finding review status is unsupported.");
    if (review.owner !== null && !validParty(review.owner)) add("error", "finding-review-owner-invalid", "/owner", "Owner must be null or contain a non-blank id.");
    if (review.decision !== null && !boundedNonBlank(review.decision)) add("error", "finding-review-decision-invalid", "/decision", "Decision must be null or a non-blank string of at most 8000 characters.");
    if (!validEvidence(review.evidence)) add("error", "finding-review-evidence-invalid", "/evidence", "Evidence must be an array of objects.");
    validateReReview(review.reReview, "/reReview", add);
    if (!Array.isArray(review.attestations) || review.attestations.length > 10000) add("error", "finding-review-attestations-invalid", "/attestations", "Attestations must be an array with at most 10000 entries.");
    if (!Array.isArray(review.audit) || review.audit.length > 10000) add("error", "finding-review-audit-log-invalid", "/audit", "Audit must be an array with at most 10000 entries.");

    if (review.status === "open") {
      if (review.owner !== null) add("error", "finding-review-open-owner-unexpected", "/owner", "Open finding reviews must not have an owner before triage.");
      if (review.decision !== null) add("error", "finding-review-open-decision-unexpected", "/decision", "Open finding reviews must not have a decision before triage.");
      if (validEvidence(review.evidence) && review.evidence.length > 0) add("error", "finding-review-open-evidence-unexpected", "/evidence", "Open finding reviews must not have decision evidence before triage.");
      if (asRecord(review.reReview)
          && (review.reReview.lastReviewedAt !== null || review.reReview.dueAt !== null)) {
        add("error", "finding-review-open-rereview-unexpected", "/reReview", "Open finding reviews must not have re-review dates before triage.");
      }
    } else {
      if (!validParty(review.owner)) add("error", "finding-review-owner-required", "/owner", "A non-open finding review requires an owner.");
      if (!boundedNonBlank(review.decision)) add("error", "finding-review-decision-required", "/decision", "A non-open finding review requires a non-blank decision of at most 8000 characters.");
    }
    if (["accepted-risk", "remediated", "exception"].includes(review.status)
        && validEvidence(review.evidence) && review.evidence.length === 0) {
      add("error", "finding-review-evidence-required", "/evidence", `Status ${JSON.stringify(review.status)} requires evidence.`);
    }
    if (review.status === "exception") validateException(review.exception, "/exception", add);
    else if (review.exception !== null) add("error", "finding-review-exception-unexpected", "/exception", "Only exception status may contain exception details.");
    if (["accepted-risk", "exception"].includes(review.status) && !strictTimestamp(review.reReview?.dueAt)) {
      add("error", "finding-review-rereview-required", "/reReview/dueAt", `Status ${JSON.stringify(review.status)} requires a re-review due date.`);
    }

    if (Array.isArray(review.attestations)) {
      let derivedStatus = "open";
      let previousAt = null;
      let latest = null;
      review.attestations.forEach((attestation, index) => {
        const result = validateAttestation(attestation, index, review.findingId, derivedStatus, previousAt, add);
        derivedStatus = result.status;
        previousAt = result.at;
        latest = result.value || latest;
      });
      if (STATUS_SET.has(review.status) && derivedStatus !== review.status) {
        add("error", "finding-review-derived-status-mismatch", "/status", `Review status must match attestation history status ${JSON.stringify(derivedStatus)}.`);
      }
      if (latest) {
        for (const field of ["owner", "decision", "evidence", "exception", "reReview"]) {
          if (stableString(review[field]) !== stableString(latest[field])) {
            add("error", "finding-review-current-state-mismatch", `/${field}`, `Current ${field} must match the latest attestation.`);
          }
        }
      }
    }
    if (Array.isArray(review.audit)) {
      if (Array.isArray(review.attestations) && review.audit.length !== review.attestations.length) {
        add("error", "finding-review-audit-count-mismatch", "/audit", "Every attestation requires exactly one audit event.");
      }
      review.audit.forEach((event, index) => validateAudit(event, index, review.findingId, review.attestations?.[index], add));
    }
  }

  diagnostics.sort(compareDiagnostics);
  const counts = diagnostics.reduce((result, item) => {
    result[item.severity] = (result[item.severity] || 0) + 1;
    return result;
  }, { error: 0, warning: 0, info: 0 });
  return {
    apiVersion: FINDING_REVIEW_API_VERSION,
    schemaVersion: FINDING_REVIEW_SCHEMA_VERSION,
    valid: counts.error === 0,
    counts,
    diagnostics,
    document: review ? cloneValue(review) : null
  };
}

export class FindingReviewTransitionError extends Error {
  constructor(code, message, diagnostics = []) {
    super(message);
    this.name = "FindingReviewTransitionError";
    this.code = code;
    this.diagnostics = diagnostics.map(cloneValue);
  }
}

function failCommand(code, path, message) {
  throw new FindingReviewTransitionError(
    "finding-review-command-invalid",
    message,
    [diagnostic("error", code, path, message)]
  );
}

function requireParty(value, path, label) {
  if (!validParty(value)) failCommand("finding-review-party-required", path, `${label} requires a non-blank id and valid displayName.`);
  return cloneValue(value);
}

function commandEvidence(value, action) {
  if (value === undefined && action === "triage") return [];
  if (!validEvidence(value)) failCommand("finding-review-command-evidence-invalid", "/evidence", "Command evidence must be an array of objects.");
  if (EVIDENCE_REQUIRED_ACTIONS.has(action) && value.length === 0) {
    failCommand("finding-review-command-evidence-required", "/evidence", `Action ${JSON.stringify(action)} requires evidence.`);
  }
  return cloneValue(value);
}

function commandReReviewAt(value, action, at) {
  const required = ["accept-risk", "grant-exception"].includes(action);
  const allowed = ["accept-risk", "grant-exception", "remediate"].includes(action);
  if (value === undefined || value === null) {
    if (required) failCommand("finding-review-command-rereview-required", "/reReviewAt", "A date for the next review is required for this decision.");
    return null;
  }
  if (!allowed) failCommand("finding-review-command-rereview-unexpected", "/reReviewAt", `Action ${JSON.stringify(action)} does not accept reReviewAt.`);
  if (!strictTimestamp(value)) failCommand("finding-review-command-rereview-invalid", "/reReviewAt", "Enter a valid date for the next review.");
  if (value <= at) failCommand("finding-review-command-rereview-not-future", "/reReviewAt", "reReviewAt must be later than the action time.");
  return value;
}

export function createFindingReview(input) {
  const source = typeof input === "string" ? { findingId: input } : asRecord(input);
  if (!source || !boundedNonBlank(source.findingId, MAX_FINDING_ID_LENGTH)) {
    throw new FindingReviewTransitionError(
      "finding-review-create-invalid",
      `createFindingReview requires a non-blank findingId of at most ${MAX_FINDING_ID_LENGTH} characters.`,
      [diagnostic("error", "finding-review-finding-id-missing", "/findingId", `Finding review requires a non-blank findingId of at most ${MAX_FINDING_ID_LENGTH} characters.`)]
    );
  }
  return {
    ...cloneValue(source),
    kind: FINDING_REVIEW_KIND,
    schemaVersion: FINDING_REVIEW_SCHEMA_VERSION,
    findingId: source.findingId.trim(),
    status: "open",
    owner: null,
    decision: null,
    evidence: [],
    exception: null,
    reReview: { lastReviewedAt: null, dueAt: null },
    attestations: [],
    audit: []
  };
}

export function applyFindingReviewAction(value, commandValue) {
  const validation = validateFindingReview(value);
  if (!validation.valid) {
    throw new FindingReviewTransitionError(
      "finding-review-invalid",
      "Cannot transition an invalid finding review.",
      validation.diagnostics
    );
  }
  const command = asRecord(commandValue);
  if (!command) failCommand("finding-review-command-not-object", "", "Finding review command must be an object.");
  if (!ACTION_SET.has(command.action)) failCommand("finding-review-command-action-invalid", "/action", "Finding review action is unsupported.");
  const toStatus = expectedTransition(value.status, command.action);
  if (!toStatus) {
    throw new FindingReviewTransitionError(
      "finding-review-transition-invalid",
      `Action ${JSON.stringify(command.action)} is not allowed from ${JSON.stringify(value.status)}.`,
      [diagnostic("error", "finding-review-transition-invalid", "/action", `Action ${JSON.stringify(command.action)} is not allowed from ${JSON.stringify(value.status)}.`)]
    );
  }
  if (!strictTimestamp(command.at)) failCommand("finding-review-command-time-invalid", "/at", "Command at must be a canonical UTC timestamp.");
  const latestAt = value.attestations.at(-1)?.at;
  if (latestAt && command.at <= latestAt) {
    failCommand("finding-review-command-time-order-invalid", "/at", "Command at must be later than the previous attestation.");
  }
  const actor = requireParty(command.actor, "/actor", "Command actor");
  const owner = command.owner === undefined
    ? (validParty(value.owner) ? cloneValue(value.owner) : null)
    : requireParty(command.owner, "/owner", "Finding owner");
  if (!owner) failCommand("finding-review-command-owner-required", "/owner", `Action ${JSON.stringify(command.action)} requires an owner.`);
  if (!boundedNonBlank(command.decision)) failCommand("finding-review-command-decision-required", "/decision", `Action ${JSON.stringify(command.action)} requires a non-blank decision of at most 8000 characters.`);
  const decision = command.decision.trim();
  const evidence = commandEvidence(command.evidence, command.action);
  const dueAt = commandReReviewAt(command.reReviewAt, command.action, command.at);

  let exception = null;
  if (command.action === "grant-exception") {
    if (!boundedNonBlank(command.exceptionReason)) failCommand("finding-review-command-exception-reason-required", "/exceptionReason", "A reason for the exception is required for a time-limited exception.");
    if (!strictTimestamp(command.exceptionExpiresAt)) failCommand("finding-review-command-exception-expiry-invalid", "/exceptionExpiresAt", "Enter a valid expiry date for the exception.");
    if (command.exceptionExpiresAt <= command.at) failCommand("finding-review-command-exception-expiry-not-future", "/exceptionExpiresAt", "exceptionExpiresAt must be later than the action time.");
    if (dueAt > command.exceptionExpiresAt) failCommand("finding-review-command-rereview-after-expiry", "/reReviewAt", "The date of the next review must not be later than the expiry date of the exception.");
    exception = {
      reason: command.exceptionReason.trim(),
      expiresAt: command.exceptionExpiresAt
    };
  } else if (command.exceptionReason !== undefined || command.exceptionExpiresAt !== undefined) {
    failCommand("finding-review-command-exception-unexpected", "/exceptionReason", "Exception details are only allowed for grant-exception.");
  }

  const reReview = {
    ...cloneValue(value.reReview),
    lastReviewedAt: command.at,
    dueAt
  };
  const sequence = value.attestations.length + 1;
  const attestation = {
    id: attestationId(value.findingId, sequence),
    sequence,
    type: "finding-review-attestation",
    findingId: value.findingId,
    action: command.action,
    fromStatus: value.status,
    toStatus,
    at: command.at,
    actor,
    owner,
    decision,
    evidence,
    exception,
    reReview
  };
  const auditEvent = {
    id: auditId(value.findingId, sequence),
    sequence,
    type: "finding-review.transition",
    findingId: value.findingId,
    at: command.at,
    actorId: actor.id,
    action: command.action,
    fromStatus: value.status,
    toStatus,
    attestationId: attestation.id
  };
  return {
    ...cloneValue(value),
    status: toStatus,
    owner: cloneValue(owner),
    decision,
    evidence: cloneValue(evidence),
    exception: cloneValue(exception),
    reReview: cloneValue(reReview),
    attestations: [...value.attestations.map(cloneValue), attestation],
    audit: [...value.audit.map(cloneValue), auditEvent]
  };
}

/**
 * The one rule for open and decided findings, for the worklist, the overview,
 * the work steps and every report. A decision counts only while it is valid:
 * after the end of an exception ("exception-expired") or a missed review date
 * ("review-overdue") the finding is open again.
 */
export function findingDecisionState(review, now = Date.now()) {
  const isFuture = value => Date.parse(value ?? "") > now;
  if (!review || !["accepted-risk", "exception", "remediated"].includes(review.status)) return { decided: false, lapsed: null };
  if (review.status === "exception" && !isFuture(review.exception?.expiresAt)) return { decided: false, lapsed: "exception-expired" };
  if (review.status !== "remediated" && !isFuture(review.reReview?.dueAt)) return { decided: false, lapsed: "review-overdue" };
  return { decided: true, lapsed: null };
}

export function assessFindingReReview(value, options = {}) {
  const validation = validateFindingReview(value);
  if (!validation.valid) {
    throw new FindingReviewTransitionError(
      "finding-review-invalid",
      "Cannot assess re-review timing for an invalid finding review.",
      validation.diagnostics
    );
  }
  if (!strictTimestamp(options.asOf)) failCommand("finding-review-assessment-time-invalid", "/asOf", "asOf must be a canonical UTC timestamp.");
  const dueAt = value.reReview.dueAt;
  const expiresAt = value.exception?.expiresAt ?? null;
  let status = "not-scheduled";
  if (expiresAt && options.asOf >= expiresAt) status = "expired";
  else if (dueAt && options.asOf >= dueAt) status = "due";
  else if (dueAt) status = "scheduled";
  return {
    apiVersion: FINDING_REVIEW_API_VERSION,
    findingId: value.findingId,
    reviewStatus: value.status,
    status,
    requiresReview: ["due", "expired"].includes(status),
    asOf: options.asOf,
    dueAt,
    expiresAt
  };
}

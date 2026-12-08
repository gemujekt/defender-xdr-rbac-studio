import { validateFindingReview } from "./finding-review.mjs";

export const NORTH_STAR_METRICS_API_VERSION = "1.0.0";
export const NORTH_STAR_METRIC_ID = "completed-evidence-based-rbac-reviews-per-active-project-month";
export const NORTH_STAR_TERMINAL_REVIEW_STATUSES = Object.freeze([
  "accepted-risk",
  "remediated",
  "exception"
]);

const TERMINAL_TRANSITIONS = Object.freeze({
  "accept-risk": "accepted-risk",
  remediate: "remediated",
  "grant-exception": "exception"
});
const CANONICAL_TIMESTAMP_PATTERN = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/u;
const MONTH_PATTERN = /^[0-9]{4}-(?:0[1-9]|1[0-2])$/u;
const MAX_PROJECTS = 10_000;
const MAX_ACTIVITY_TIMESTAMPS = 10_000;
const MAX_FINDING_REVIEWS = 5_000;
const MAX_MONTHS = 1_200;
const MAX_LOCAL_PROJECT_KEY_LENGTH = 4_000;

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const compareText = (left, right) => left < right ? -1 : left > right ? 1 : 0;
const nonBlank = (value, maxLength) => (
  typeof value === "string"
  && value.length <= maxLength
  && value.trim().length > 0
);

function strictTimestamp(value) {
  if (typeof value !== "string" || !CANONICAL_TIMESTAMP_PATTERN.test(value)) return false;
  const milliseconds = Date.parse(value);
  return Number.isFinite(milliseconds) && new Date(milliseconds).toISOString() === value;
}

function monthIndex(month) {
  if (typeof month !== "string" || !MONTH_PATTERN.test(month)) return null;
  return (Number(month.slice(0, 4)) * 12) + Number(month.slice(5, 7)) - 1;
}

function monthFromIndex(index) {
  const year = Math.floor(index / 12);
  const month = (index % 12) + 1;
  return `${String(year).padStart(4, "0")}-${String(month).padStart(2, "0")}`;
}

function diagnostic(code, path, message) {
  return { severity: "error", code, path, message };
}

function denseArray(value) {
  if (!Array.isArray(value)) return false;
  for (let index = 0; index < value.length; index += 1) {
    if (!Object.hasOwn(value, index)) return false;
  }
  return true;
}

function compareDiagnostics(left, right) {
  return compareText(left.path, right.path)
    || compareText(left.code, right.code)
    || compareText(left.message, right.message);
}

function usableEvidence(value) {
  return Array.isArray(value) && value.some(item => {
    const record = asRecord(item);
    return record !== null && Object.keys(record).length > 0;
  });
}

function validOwner(value) {
  return Boolean(asRecord(value) && nonBlank(value.id, 8_000));
}

function terminalCompletion(attestation) {
  const expectedStatus = TERMINAL_TRANSITIONS[attestation?.action];
  return expectedStatus && attestation.toStatus === expectedStatus ? expectedStatus : null;
}

function increment(map, key) {
  map.set(key, (map.get(key) || 0) + 1);
}

function addActiveMonth(map, month, projectIndex) {
  if (!map.has(month)) map.set(month, new Set());
  map.get(month).add(projectIndex);
}

/**
 * Calculates the local, privacy-safe product North Star from canonical project
 * models. Each projects[] entry has this contract:
 *
 *   {
 *     localProjectKey: string, // stable local deduplication key; never emitted
 *     activeAt: string[],      // explicit substantive local activity, UTC
 *     project: { findingReviews?: FindingReview[] }
 *   }
 *
 * A project is active in a UTC calendar month when it has an explicit activeAt
 * timestamp or any valid Finding Review attestation in that month. A completed
 * review is a valid terminal attestation (accept-risk, remediate, or
 * grant-exception) with an owner, a decision, substantive evidence, and a
 * canonical UTC timestamp. A later re-review does not erase the historic
 * completion; completing the next cycle creates a new completion event.
 *
 * The function is pure and fail-closed: malformed projects, activity records,
 * reviews, periods, or duplicate identities make metrics null. Returned data
 * contains aggregate counts only, never project keys, tenant data, finding IDs,
 * owners, actors, decisions, evidence, or input fragments.
 */
export function evaluateNorthStarMetrics(input) {
  const diagnostics = [];
  const add = (code, path, message) => diagnostics.push(diagnostic(code, path, message));
  const source = asRecord(input);

  if (!source) {
    add("north-star.input.invalid", "", "The input for the north-star metric must be an object.");
  }

  const fromMonth = source?.fromMonth;
  const throughMonth = source?.throughMonth;
  const fromIndex = monthIndex(fromMonth);
  const throughIndex = monthIndex(throughMonth);
  let periodValid = true;

  if (fromIndex === null) {
    add("north-star.period.from-invalid", "/fromMonth", "The technical field “fromMonth” must use the unambiguous format YYYY-MM.");
    periodValid = false;
  }
  if (throughIndex === null) {
    add("north-star.period.through-invalid", "/throughMonth", "The technical field “throughMonth” must use the unambiguous format YYYY-MM.");
    periodValid = false;
  }
  if (fromIndex !== null && throughIndex !== null) {
    const monthCount = throughIndex - fromIndex + 1;
    if (monthCount < 1) {
      add("north-star.period.order-invalid", "/throughMonth", "The last measurement month must not be before the first measurement month.");
      periodValid = false;
    } else if (monthCount > MAX_MONTHS) {
      add("north-star.period.limit", "/throughMonth", `The measurement period must not span more than ${MAX_MONTHS} months.`);
      periodValid = false;
    }
  }

  const projects = source?.projects;
  if (!denseArray(projects) || projects.length > MAX_PROJECTS) {
    add("north-star.projects.invalid", "/projects", `The technical field “projects” must be a gap-free array with at most ${MAX_PROJECTS} entries.`);
  }

  const activeProjectsByMonth = new Map();
  const completedReviewsByMonth = new Map();
  const projectKeys = new Set();

  if (denseArray(projects) && projects.length <= MAX_PROJECTS) {
    projects.forEach((entryValue, projectIndex) => {
      const entryPath = `/projects/${projectIndex}`;
      const entry = asRecord(entryValue);
      if (!entry) {
        add("north-star.project-entry.invalid", entryPath, "Each project entry must be an object.");
        return;
      }

      const projectKey = entry.localProjectKey;
      if (!nonBlank(projectKey, MAX_LOCAL_PROJECT_KEY_LENGTH)) {
        add("north-star.project-key.invalid", `${entryPath}/localProjectKey`, "The technical field “localProjectKey” must be a bounded, non-empty string.");
      } else {
        const normalizedKey = projectKey.trim();
        if (projectKeys.has(normalizedKey)) {
          add("north-star.project-key.duplicate", `${entryPath}/localProjectKey`, "The local project key must be unique within a measurement.");
        } else {
          projectKeys.add(normalizedKey);
        }
      }

      if (!denseArray(entry.activeAt) || entry.activeAt.length > MAX_ACTIVITY_TIMESTAMPS) {
        add("north-star.activity.invalid", `${entryPath}/activeAt`, `The technical field “activeAt” must be a gap-free array with at most ${MAX_ACTIVITY_TIMESTAMPS} unique UTC timestamps.`);
      } else {
        entry.activeAt.forEach((timestamp, activityIndex) => {
          if (!strictTimestamp(timestamp)) {
            add("north-star.activity.timestamp-invalid", `${entryPath}/activeAt/${activityIndex}`, "Activity times must be unique UTC timestamps.");
            return;
          }
          addActiveMonth(activeProjectsByMonth, timestamp.slice(0, 7), projectIndex);
        });
      }

      const project = asRecord(entry.project);
      if (!project) {
        add("north-star.project.invalid", `${entryPath}/project`, "The technical field “project” must be a fully normalized project object.");
        return;
      }

      const findingReviews = project.findingReviews === undefined ? [] : project.findingReviews;
      if (!denseArray(findingReviews) || findingReviews.length > MAX_FINDING_REVIEWS) {
        add("north-star.reviews.invalid", `${entryPath}/project/findingReviews`, `The technical field “findingReviews” must be a gap-free array with at most ${MAX_FINDING_REVIEWS} entries.`);
        return;
      }

      const findingIds = new Set();
      findingReviews.forEach((reviewValue, reviewIndex) => {
        const reviewPath = `${entryPath}/project/findingReviews/${reviewIndex}`;
        let validation;
        try {
          validation = validateFindingReview(reviewValue);
        } catch {
          add("north-star.review.invalid", reviewPath, "A review decision does not satisfy its complete contract.");
          return;
        }
        if (!validation.valid || !validation.document) {
          add("north-star.review.invalid", reviewPath, "A review decision does not satisfy its complete contract.");
          return;
        }

        const review = validation.document;
        if (!denseArray(review.attestations) || !denseArray(review.audit)) {
          add("north-star.review.invalid", reviewPath, "A review decision does not satisfy its complete contract.");
          return;
        }
        if (findingIds.has(review.findingId)) {
          add("north-star.review.duplicate", reviewPath, "A project may contain at most one review decision per finding.");
          return;
        }
        findingIds.add(review.findingId);

        review.attestations.forEach((attestation, attestationIndex) => {
          const attestationPath = `${reviewPath}/attestations/${attestationIndex}`;
          if (!strictTimestamp(attestation.at)) {
            add("north-star.completion.timestamp-invalid", `${attestationPath}/at`, "Review confirmations require a unique UTC timestamp.");
            return;
          }

          const month = attestation.at.slice(0, 7);
          addActiveMonth(activeProjectsByMonth, month, projectIndex);
          if (!terminalCompletion(attestation)) return;

          if (!validOwner(attestation.owner)) {
            add("north-star.completion.owner-missing", `${attestationPath}/owner`, "Final review confirmations require an owner.");
            return;
          }
          if (!nonBlank(attestation.decision, 8_000)) {
            add("north-star.completion.decision-missing", `${attestationPath}/decision`, "Final review confirmations require a decision.");
            return;
          }
          if (!usableEvidence(attestation.evidence)) {
            add("north-star.completion.evidence-missing", `${attestationPath}/evidence`, "Final review confirmations require at least one meaningful evidence entry.");
            return;
          }
          increment(completedReviewsByMonth, month);
        });
      });
    });
  }

  diagnostics.sort(compareDiagnostics);
  const counts = { error: diagnostics.length, warning: 0, info: 0 };
  const valid = diagnostics.length === 0;
  const period = periodValid
    ? { fromMonth, throughMonth, timeZone: "UTC" }
    : null;

  let metrics = null;
  if (valid && periodValid) {
    const months = [];
    const activeProjectIndexes = new Set();
    let completedReviewCount = 0;
    let activeProjectMonthCount = 0;

    for (let index = fromIndex; index <= throughIndex; index += 1) {
      const month = monthFromIndex(index);
      const activeProjects = activeProjectsByMonth.get(month) || new Set();
      const monthlyCompletedReviews = completedReviewsByMonth.get(month) || 0;
      activeProjects.forEach(projectIndex => activeProjectIndexes.add(projectIndex));
      completedReviewCount += monthlyCompletedReviews;
      activeProjectMonthCount += activeProjects.size;
      months.push({
        month,
        completedReviewCount: monthlyCompletedReviews,
        activeProjectCount: activeProjects.size,
        completedReviewsPerActiveProject: activeProjects.size === 0
          ? null
          : monthlyCompletedReviews / activeProjects.size
      });
    }

    metrics = {
      months,
      totals: {
        completedReviewCount,
        activeProjectCount: activeProjectIndexes.size,
        activeProjectMonthCount,
        completedReviewsPerActiveProjectMonth: activeProjectMonthCount === 0
          ? null
          : completedReviewCount / activeProjectMonthCount
      }
    };
  }

  return {
    apiVersion: NORTH_STAR_METRICS_API_VERSION,
    metricId: NORTH_STAR_METRIC_ID,
    definition: {
      completion: "valid-terminal-evidence-attestation",
      activeProjectMonth: "explicit-local-activity-or-valid-review-attestation",
      aggregation: "utc-calendar-month"
    },
    period,
    valid,
    counts,
    diagnostics,
    metrics
  };
}

// What the source of a data state said about it: when the tenant data were
// captured, and the trust record of its check. `sync.lastUpdatedAt` always holds
// a date because older versions need one. Whether that date is a capture time is
// decided only here.

export const SOURCE_STATEMENT_BASIS = "source-statement";

const STATUS_ORDER = Object.freeze(["complete", "partial", "stale", "failed"]);
const SOURCE_MODES = Object.freeze(["file", "bff", "scenario"]);
const MAX_ISSUES = 100;

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const timeOf = value => typeof value === "string" && !Number.isNaN(Date.parse(value)) ? Date.parse(value) : null;

/** False for a project that was only modeled locally: nobody captured its data. */
export function hasSourceStatement(sync) {
  return SOURCE_MODES.includes(sync?.mode) || Boolean(asRecord(sync?.trust));
}

// Up to version 0.5.0 a project file and a CSV were stored with the time at
// which the file was saved or read. That is no statement about the data.
export function statesOnlySaveTime(trust) {
  return trust?.integrity?.status === "not-applicable"
    && Array.isArray(trust.completeness?.requiredCollections)
    && trust.freshness?.basis !== SOURCE_STATEMENT_BASIS;
}

/** Capture time of the data as ISO text, or null if it is unknown or there is none. */
export function sourceCaptureTime(sync) {
  if (!hasSourceStatement(sync) || statesOnlySaveTime(sync.trust)) return null;
  const freshness = asRecord(sync.trust?.freshness);
  const stated = freshness && Object.hasOwn(freshness, "timestamp") ? timeOf(freshness.timestamp) : undefined;
  if (stated === null) return null;
  const times = [timeOf(sync.lastUpdatedAt), stated].filter(Number.isFinite);
  return times.length ? new Date(Math.min(...times)).toISOString() : null;
}

function worseStatus(left, right) {
  return STATUS_ORDER[Math.max(STATUS_ORDER.indexOf(left), STATUS_ORDER.indexOf(right))] ?? "partial";
}

/** Joins two lists of source notices without duplicates; the first list comes first. */
export function joinSourceIssues(...lists) {
  const seen = new Set();
  return lists.flatMap(list => Array.isArray(list) ? list : []).filter(issue => {
    const key = JSON.stringify([issue?.code ?? "", issue?.message ?? issue]);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).slice(0, MAX_ISSUES);
}

/**
 * Adds a file to a data state. The statement of the existing state stays: the
 * older capture time applies, and a check that failed for the file is not hidden.
 * The result never looks younger or more trustworthy than before. A state without
 * a source statement takes over the one of the file.
 */
export function mergeSourceStatement(current, incoming, { fileName = "The file", formatTime = value => value } = {}) {
  if (!hasSourceStatement(current)) return { ...current, ...incoming };
  const existingTime = sourceCaptureTime(current);
  const fileTime = sourceCaptureTime(incoming);
  const fileIsOlder = existingTime !== null && fileTime !== null && Date.parse(fileTime) < Date.parse(existingTime);
  const trust = structuredClone(asRecord(current.trust));
  for (const [dimension, result] of Object.entries(trust ? asRecord(incoming?.trust) || {} : {})) {
    if (dimension !== "freshness" && result?.status === "fail") trust[dimension] = structuredClone(result);
  }
  if (trust && fileIsOlder) trust.freshness = structuredClone(incoming.trust?.freshness ?? { timestamp: fileTime });
  const time = fileTime === null
    ? "Its capture time is not in the file."
    : `Its data were captured on ${formatTime(fileTime)}. ${existingTime === null
      ? "The capture time of the other data is not known."
      : `The older capture time applies: ${formatTime(fileIsOlder ? fileTime : existingTime)}.`}`;
  return {
    ...current,
    status: worseStatus(current.status, incoming?.status),
    ...(fileIsOlder ? { lastUpdatedAt: fileTime } : {}),
    ...(trust ? { trust } : {}),
    issues: joinSourceIssues(
      [{ severity: "info", code: "file-added", message: `${fileName} was added to this data state. ${time}` }],
      current.issues,
      incoming?.issues
    )
  };
}

// Joins the records of a project file that are no model objects with those of
// the current project. Nothing that only the current project has is removed.

const MAX_AUDIT_EVENTS = 150;
const MAX_VERIFICATIONS = 25;

const MAX_REVIEWS = 5000;
const MAX_POLICY_PACKS = 50;

const asArray = value => Array.isArray(value) ? value : [];
const timeOf = value => { const time = Date.parse(value); return Number.isNaN(time) ? 0 : time; };

function joinById(current, incoming, timeField, limit) {
  const records = new Map();
  for (const record of [...asArray(incoming), ...asArray(current)]) records.set(String(record?.id), record);
  return [...records.values()].sort((left, right) => timeOf(right?.[timeField]) - timeOf(left?.[timeField])).slice(0, limit);
}

/** Audit log of both projects, newest event first. */
export const joinAuditLogs = (current, incoming) => joinById(current, incoming, "at", MAX_AUDIT_EVENTS);

/** Receipts of verified signatures of both projects, newest first. */
export const joinEvidenceVerifications = (current, incoming) => joinById(current, incoming, "verifiedAt", MAX_VERIFICATIONS);

const decidedAt = review => timeOf(asArray(review?.attestations).at(-1)?.at);
const comparable = value => Array.isArray(value) ? value.map(comparable)
  : value && typeof value === "object" ? Object.fromEntries(Object.keys(value).sort().map(key => [key, comparable(value[key])]))
    : value;
const sameContent = (left, right) => JSON.stringify(comparable(left)) === JSON.stringify(comparable(right));

/**
 * Joins review decisions by finding. A decision that only one side has is kept.
 * If both decided differently, the newer decision wins; `differing` names these
 * findings, so that nobody overlooks which decision stays.
 */
export function mergeFindingReviews(current, incoming) {
  const reviews = new Map(asArray(current).map(review => [review?.findingId, review])), differing = [];
  for (const review of asArray(incoming)) {
    const existing = reviews.get(review?.findingId);
    if (existing && (!decidedAt(review) || sameContent(existing, review))) continue;
    const fromFile = !existing || decidedAt(review) > decidedAt(existing);
    if (existing && decidedAt(existing)) differing.push({ findingId: review.findingId, title: review.finding?.title || existing.finding?.title || "", kept: fromFile ? "file" : "project", decidedAt: new Date(Math.max(decidedAt(review), decidedAt(existing))).toISOString() });
    if (fromFile) reviews.set(review?.findingId, review);
  }
  return { reviews: [...reviews.values()].slice(0, MAX_REVIEWS), differing };
}

/**
 * Evidence of a project file or a loose Graph bundle, added to the stored one.
 * A list that the file leaves empty is not stated by it and removes nothing.
 */
export function mergeImportEvidence(stored, incoming) {
  return { ...stored, ...Object.fromEntries(Object.entries(incoming || {}).filter(([key, value]) => !Array.isArray(value) || value.length || !asArray(stored?.[key]).length)) };
}

/** Joins policy packs by ID and version; an installed version is never exchanged. */
export function mergePolicyPacks(current, incoming) {
  const key = pack => `${pack?.id}@${pack?.version}`, installed = new Set(asArray(current).map(key));
  return [...asArray(current), ...asArray(incoming).filter(pack => !installed.has(key(pack)))].slice(0, MAX_POLICY_PACKS);
}

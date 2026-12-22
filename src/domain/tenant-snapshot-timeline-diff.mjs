import { canonicalizeJson } from "../infrastructure/integrity/canonical-json.mjs";
import { TENANT_SNAPSHOT_DATA_COLLECTIONS, snapshotRecordId, snapshotRecordKey } from "./tenant-snapshot-semantics.mjs";

export const TENANT_SNAPSHOT_TIMELINE_DIFF_API_VERSION = "1.0.0";

const ROLE_DEFINITION_COLLECTIONS = new Set(["defenderRoleDefinitions", "entraRoleDefinitions"]);
const ASSIGNMENT_COLLECTIONS = new Set([
  "defenderRoleAssignments",
  "entraRoleAssignments",
  "pimActiveInstances",
  "pimEligibleInstances"
]);

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const normalizedId = value => String(value ?? "").trim().toLowerCase();

function timelineError(code, message) {
  return Object.assign(new Error(message), { code });
}

function canonicalOrNull(value) {
  try {
    return canonicalizeJson(value === undefined ? null : value);
  } catch {
    return null;
  }
}

function parseInstant(value, code, message) {
  const milliseconds = Date.parse(String(value ?? ""));
  if (!Number.isFinite(milliseconds)) throw timelineError(code, message);
  return milliseconds;
}

function requireSnapshot(candidate, role) {
  const snapshot = asRecord(candidate);
  if (!snapshot || snapshot.kind !== "defender-rbac-tenant-snapshot") {
    throw timelineError("timeline-diff.not-a-tenant-snapshot", `The ${role} document is not a tenant snapshot (kind defender-rbac-tenant-snapshot).`);
  }
  if (!normalizedId(asRecord(snapshot.tenant)?.id)) {
    throw timelineError("timeline-diff.tenant-missing", `The ${role} document does not name a tenant ID.`);
  }
  return snapshot;
}

function indexEntities(snapshot, collection, role, diagnostics) {
  const entities = Array.isArray(asRecord(snapshot.data)?.[collection]) ? snapshot.data[collection] : [];
  const index = new Map();
  entities.forEach((entity, position) => {
    const record = asRecord(entity);
    const sourceId = typeof record?.sourceId === "string" ? record.sourceId.trim() : "";
    if (!record || !sourceId) {
      diagnostics.push({
        severity: "warning",
        code: "timeline-diff.entity-skipped",
        path: `/${role}/data/${collection}/${position}`,
        message: "Entry without an object shape or without a sourceId was excluded from the timeline comparison."
      });
      return;
    }
    const key = snapshotRecordKey(collection, record, sourceId);
    if (index.has(key)) {
      diagnostics.push({
        severity: "warning",
        code: "timeline-diff.duplicate-source-id",
        path: `/${role}/data/${collection}/${position}`,
        message: `Duplicate sourceId "${sourceId}"; the later entry replaces the earlier one in the comparison.`
      });
    }
    index.set(key, asRecord(record.payload) || {});
  });
  return index;
}

function changedTopLevelKeys(beforePayload, afterPayload) {
  const keys = new Set([...Object.keys(beforePayload), ...Object.keys(afterPayload)]);
  const changed = [];
  for (const key of keys) {
    if (canonicalOrNull(beforePayload[key]) !== canonicalOrNull(afterPayload[key])) changed.push(key);
  }
  return changed.sort();
}

function collectResourceActions(payload) {
  const rolePermissions = Array.isArray(payload?.rolePermissions) ? payload.rolePermissions : [];
  const actions = new Set();
  for (const permission of rolePermissions) {
    const allowed = Array.isArray(asRecord(permission)?.allowedResourceActions) ? permission.allowedResourceActions : [];
    for (const action of allowed) if (typeof action === "string" && action.trim()) actions.add(action.trim());
  }
  return actions;
}

function collectStringSet(payload, arrayKey, singleKey) {
  const values = new Set();
  const list = Array.isArray(payload?.[arrayKey]) ? payload[arrayKey] : [];
  for (const value of list) if (typeof value === "string" && value.trim()) values.add(value.trim());
  const single = payload?.[singleKey];
  if (typeof single === "string" && single.trim()) values.add(single.trim());
  return values;
}

function sortedSetDifference(left, right) {
  return [...left].filter(value => !right.has(value)).sort();
}

function displayLabel(payload) {
  const label = payload?.displayName ?? payload?.name ?? null;
  return typeof label === "string" && label.trim() ? label.trim() : null;
}

function collectionCoverage(snapshot, collection) {
  const sources = Array.isArray(snapshot.sources) ? snapshot.sources : [];
  let seen = false;
  for (const candidate of sources) {
    const source = asRecord(candidate);
    if (!source || !Array.isArray(source.collections) || !source.collections.includes(collection)) continue;
    seen = true;
    if (source.status === "complete" && source.readOnly === true) return "complete";
  }
  return seen ? "partial" : "uncovered";
}

function enrichChange(collection, beforePayload, afterPayload) {
  const details = {};
  if (ROLE_DEFINITION_COLLECTIONS.has(collection)) {
    const beforeActions = collectResourceActions(beforePayload);
    const afterActions = collectResourceActions(afterPayload);
    const actionsAdded = sortedSetDifference(afterActions, beforeActions);
    const actionsRemoved = sortedSetDifference(beforeActions, afterActions);
    if (actionsAdded.length) details.allowedResourceActionsAdded = actionsAdded;
    if (actionsRemoved.length) details.allowedResourceActionsRemoved = actionsRemoved;
  }
  if (ASSIGNMENT_COLLECTIONS.has(collection)) {
    for (const [detailKey, arrayKey, singleKey] of [
      ["principalIds", "principalIds", "principalId"],
      ["appScopeIds", "appScopeIds", "appScopeId"],
      ["directoryScopeIds", "directoryScopeIds", "directoryScopeId"]
    ]) {
      const beforeValues = collectStringSet(beforePayload, arrayKey, singleKey);
      const afterValues = collectStringSet(afterPayload, arrayKey, singleKey);
      const added = sortedSetDifference(afterValues, beforeValues);
      const removed = sortedSetDifference(beforeValues, afterValues);
      if (added.length) details[`${detailKey}Added`] = added;
      if (removed.length) details[`${detailKey}Removed`] = removed;
    }
  }
  return details;
}

/**
 * Deterministic read-only comparison of two validated tenant snapshots of the
 * SAME tenant over time. The function assumes both documents already passed
 * schema and semantic assessment; it re-checks only the timeline contract
 * (kind, tenant identity, capturedAt order) and never mutates its inputs.
 */
export function diffTenantSnapshots({ before, after }) {
  const beforeSnapshot = requireSnapshot(before, "before");
  const afterSnapshot = requireSnapshot(after, "after");

  const beforeTenant = normalizedId(beforeSnapshot.tenant.id);
  const afterTenant = normalizedId(afterSnapshot.tenant.id);
  if (beforeTenant !== afterTenant) {
    throw timelineError(
      "timeline-diff.tenant-mismatch",
      `The snapshots belong to different tenants (${beforeSnapshot.tenant.id} vs. ${afterSnapshot.tenant.id}); a timeline comparison is not permitted.`
    );
  }

  const beforeCapturedMs = parseInstant(beforeSnapshot.capturedAt, "timeline-diff.captured-at-invalid", "The before document has no readable capturedAt time.");
  const afterCapturedMs = parseInstant(afterSnapshot.capturedAt, "timeline-diff.captured-at-invalid", "The after document has no readable capturedAt time.");
  if (afterCapturedMs < beforeCapturedMs) {
    throw timelineError(
      "timeline-diff.not-chronological",
      `The after snapshot (${afterSnapshot.capturedAt}) was captured before the before snapshot (${beforeSnapshot.capturedAt}); swap the order.`
    );
  }
  if (normalizedId(beforeSnapshot.snapshotId) && normalizedId(beforeSnapshot.snapshotId) === normalizedId(afterSnapshot.snapshotId)) {
    throw timelineError("timeline-diff.same-snapshot", "Both documents carry the same snapshotId; there is no time span to compare.");
  }

  const diagnostics = [];
  const collections = [];
  const totals = { added: 0, removed: 0, changed: 0, unchanged: 0 };

  for (const collection of TENANT_SNAPSHOT_DATA_COLLECTIONS) {
    const beforeIndex = indexEntities(beforeSnapshot, collection, "before", diagnostics);
    const afterIndex = indexEntities(afterSnapshot, collection, "after", diagnostics);
    const entries = [];

    const allKeys = [...new Set([...beforeIndex.keys(), ...afterIndex.keys()])].sort();
    for (const key of allKeys) {
      const sourceId = snapshotRecordId(key);
      const beforePayload = beforeIndex.get(key);
      const afterPayload = afterIndex.get(key);
      if (beforePayload === undefined) {
        entries.push({ sourceId, change: "added", label: displayLabel(afterPayload) });
        continue;
      }
      if (afterPayload === undefined) {
        entries.push({ sourceId, change: "removed", label: displayLabel(beforePayload) });
        continue;
      }
      if (canonicalOrNull(beforePayload) === canonicalOrNull(afterPayload)) continue;
      entries.push({
        sourceId,
        change: "changed",
        label: displayLabel(afterPayload) ?? displayLabel(beforePayload),
        changedKeys: changedTopLevelKeys(beforePayload, afterPayload),
        ...enrichChange(collection, beforePayload, afterPayload)
      });
    }

    const counts = {
      added: entries.filter(entry => entry.change === "added").length,
      removed: entries.filter(entry => entry.change === "removed").length,
      changed: entries.filter(entry => entry.change === "changed").length,
      unchanged: allKeys.length - entries.length
    };
    totals.added += counts.added;
    totals.removed += counts.removed;
    totals.changed += counts.changed;
    totals.unchanged += counts.unchanged;

    const coverage = {
      before: collectionCoverage(beforeSnapshot, collection),
      after: collectionCoverage(afterSnapshot, collection)
    };
    // Absence in an incompletely covered collection proves observation gaps,
    // never deletion; the caller must not read such removals as tenant change.
    if (counts.removed > 0 && coverage.after !== "complete") {
      diagnostics.push({
        severity: "warning",
        code: "timeline-diff.removal-not-authoritative",
        path: `/after/data/${collection}`,
        message: `${collection}: ${counts.removed} ${counts.removed === 1 ? "object is" : "objects are"} missing from the after snapshot, whose source for this collection is not complete (${coverage.after}). Absence is not proof of deletion here.`
      });
    }
    if (counts.added > 0 && coverage.before !== "complete") {
      diagnostics.push({
        severity: "info",
        code: "timeline-diff.addition-baseline-incomplete",
        path: `/before/data/${collection}`,
        message: `${collection}: ${counts.added} new ${counts.added === 1 ? "object" : "objects"}, but the before source was not complete for this collection (${coverage.before}); the addition may also close an observation gap.`
      });
    }
    collections.push({ collection, coverage, counts, entries });
  }

  return {
    apiVersion: TENANT_SNAPSHOT_TIMELINE_DIFF_API_VERSION,
    meta: {
      tenantId: beforeTenant,
      tenantDisplayName: afterSnapshot.tenant.displayName ?? beforeSnapshot.tenant.displayName ?? null,
      before: {
        snapshotId: beforeSnapshot.snapshotId ?? null,
        capturedAt: beforeSnapshot.capturedAt,
        status: beforeSnapshot.status ?? null
      },
      after: {
        snapshotId: afterSnapshot.snapshotId ?? null,
        capturedAt: afterSnapshot.capturedAt,
        status: afterSnapshot.status ?? null
      },
      elapsedMs: afterCapturedMs - beforeCapturedMs,
      hasDifferences: totals.added + totals.removed + totals.changed > 0
    },
    summary: totals,
    collections,
    diagnostics
  };
}

export default diffTenantSnapshots;

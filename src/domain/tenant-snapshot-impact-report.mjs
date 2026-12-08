import { canonicalizeJson } from "../infrastructure/integrity/canonical-json.mjs";
import { TENANT_SNAPSHOT_DATA_COLLECTIONS } from "./tenant-snapshot-semantics.mjs";
import { diffTenantSnapshots } from "./tenant-snapshot-timeline-diff.mjs";
import { assessTenantCapabilityPreflight } from "./tenant-capability-preflight.mjs";

export const TENANT_SNAPSHOT_IMPACT_REPORT_API_VERSION = "1.0.0";

const asArray = value => Array.isArray(value) ? value : [];
const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const STATUS_RANK = Object.freeze({ ready: 0, limited: 1, blocked: 2 });
const COVERAGE_RANK = Object.freeze({ complete: 0, partial: 1, missing: 2, forbidden: 2, unavailable: 2, failed: 2 });

export class TenantSnapshotImpactError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "TenantSnapshotImpactError";
    this.code = code;
  }
}

function assertAssessment(label, snapshot, assessment) {
  if (!asRecord(assessment) || assessment.contract !== "tenant-snapshot") {
    throw new TenantSnapshotImpactError("impact.assessment-required", `The shared tenant snapshot import assessment is missing for ${label}.`);
  }
  for (const dimension of ["schema", "semantics", "integrity"]) {
    if (assessment.trust?.[dimension]?.status !== "pass") {
      throw new TenantSnapshotImpactError("impact.untrusted-input", `${label}: ${dimension} is not demonstrated.`);
    }
  }
  if (!asRecord(assessment.document)
      || canonicalizeJson(assessment.document, { maxDepth: 256, maxNodes: 1_000_000 })
        !== canonicalizeJson(snapshot, { maxDepth: 256, maxNodes: 1_000_000 })) {
    throw new TenantSnapshotImpactError("impact.assessment-mismatch", `${label}: the import assessment and the snapshot do not match.`);
  }
}

function payload(entity) {
  const record = asRecord(entity);
  return asRecord(record?.payload) || asRecord(record?.raw) || record;
}

function inventory(snapshot, preflight) {
  const data = asRecord(snapshot.data) || {};
  const principals = asArray(data.principals);
  const typeCount = type => principals.filter(entity => {
    const item = payload(entity);
    return `${item?.type || ""} ${item?.["@odata.type"] || ""}`.toLowerCase().includes(type);
  }).length;
  const actionEvidence = preflight.capabilities.find(item => item.id === "action-compatibility")?.evidence || {};
  return {
    roles: asArray(data.defenderRoleDefinitions).length + asArray(data.entraRoleDefinitions).length,
    assignments: asArray(data.defenderRoleAssignments).length
      + asArray(data.entraRoleAssignments).length
      + asArray(data.pimActiveInstances).length
      + asArray(data.pimEligibleInstances).length,
    customAppScopes: asArray(data.defenderCustomAppScopes).length,
    principals: principals.length,
    groups: typeCount("group"),
    users: typeCount("user"),
    servicePrincipals: typeCount("serviceprincipal"),
    membershipRecords: asArray(data.groupMemberships).length,
    devices: asArray(data.devices).length,
    deviceGroupObservations: asArray(data.deviceGroupObservations).length,
    uniqueActions: Number.isSafeInteger(actionEvidence.uniqueCount) ? actionEvidence.uniqueCount : 0,
    knownActions: Number.isSafeInteger(actionEvidence.knownCount) ? actionEvidence.knownCount : 0,
    unknownActions: Number.isSafeInteger(actionEvidence.unknownCount) ? actionEvidence.unknownCount : 0
  };
}

function inventoryDelta(before, after) {
  return Object.fromEntries(Object.keys(before).map(key => [key, after[key] - before[key]]));
}

function direction(before, after, rank) {
  const left = rank[before] ?? Number.POSITIVE_INFINITY;
  const right = rank[after] ?? Number.POSITIVE_INFINITY;
  if (right < left) return "improved";
  if (right > left) return "regressed";
  return "unchanged";
}

function capabilityTransitions(before, after) {
  const beforeById = new Map(asArray(before.capabilities).map(item => [item.id, item]));
  const afterById = new Map(asArray(after.capabilities).map(item => [item.id, item]));
  return [...new Set([...beforeById.keys(), ...afterById.keys()])]
    .sort((left, right) => left.localeCompare(right, "en"))
    .map(id => {
      const beforeStatus = beforeById.get(id)?.status || "blocked";
      const afterStatus = afterById.get(id)?.status || "blocked";
      return { id, before: beforeStatus, after: afterStatus, direction: direction(beforeStatus, afterStatus, STATUS_RANK) };
    });
}

function coverageTransitions(before, after) {
  return Object.fromEntries(TENANT_SNAPSHOT_DATA_COLLECTIONS.map(collection => {
    const beforeStatus = before.coverage?.[collection]?.status || "missing";
    const afterStatus = after.coverage?.[collection]?.status || "missing";
    return [collection, {
      before: beforeStatus,
      after: afterStatus,
      direction: direction(beforeStatus, afterStatus, COVERAGE_RANK)
    }];
  }));
}

function actionChanges(before, after) {
  const left = new Set(asArray(before.unknownActions));
  const right = new Set(asArray(after.unknownActions));
  return {
    introducedUnknown: [...right].filter(value => !left.has(value)).sort((a, b) => a.localeCompare(b, "en")),
    resolvedUnknown: [...left].filter(value => !right.has(value)).sort((a, b) => a.localeCompare(b, "en")),
    beforeUnknown: [...left].sort((a, b) => a.localeCompare(b, "en")),
    afterUnknown: [...right].sort((a, b) => a.localeCompare(b, "en"))
  };
}

function collectionImpacts(timeline) {
  return timeline.collections.map(collection => ({
    collection: collection.collection,
    coverageBefore: collection.coverage.before,
    coverageAfter: collection.coverage.after,
    counts: collection.counts,
    removalEvidence: collection.counts.removed === 0
      ? "not-applicable"
      : collection.coverage.after === "complete" ? "confirmed" : "unconfirmed"
  }));
}

function impactRisk({ timeline, transitions, actions, collections, afterPreflight }) {
  if (!afterPreflight.safeToAnalyze || transitions.some(item => item.after === "blocked" && item.direction === "regressed")) return "critical";
  if (actions.introducedUnknown.length
      || transitions.some(item => item.direction === "regressed")
      || collections.some(item => item.counts.removed > 0)) return "high";
  if (timeline.summary.changed > 0) return "medium";
  if (timeline.summary.added > 0) return "low";
  return "none";
}

function decision({ timeline, transitions, actions, collections, afterPreflight }) {
  const reasons = [];
  if (!afterPreflight.safeToAnalyze) reasons.push("impact.analysis-blocked");
  if (transitions.some(item => item.direction === "regressed")) reasons.push("impact.capability-regressed");
  if (actions.introducedUnknown.length) reasons.push("impact.unknown-actions-introduced");
  if (collections.some(item => item.removalEvidence === "unconfirmed")) reasons.push("impact.removal-unconfirmed");
  if (timeline.meta.hasDifferences) reasons.push("impact.semantic-changes");
  if (!timeline.meta.hasDifferences) reasons.push("impact.no-change");

  let status = "no-change";
  if (!afterPreflight.safeToAnalyze || transitions.some(item => item.after === "blocked" && item.direction === "regressed")) status = "blocked";
  else if (timeline.meta.hasDifferences || transitions.some(item => item.direction !== "unchanged")) status = "review-required";
  return { status, reasons };
}

/**
 * Converts the low-level timeline diff and both capability profiles into one
 * deterministic, machine-readable release impact decision. Missing data after
 * partial collection remains an unconfirmed removal, never a deletion claim.
 */
export function createTenantSnapshotImpactReport({
  before,
  after,
  beforeAssessment,
  afterAssessment,
  cloud = "global",
  connector = "file-snapshot"
} = {}) {
  assertAssessment("before", before, beforeAssessment);
  assertAssessment("after", after, afterAssessment);
  const timeline = diffTenantSnapshots({ before, after });
  const beforePreflight = assessTenantCapabilityPreflight({ snapshot: before, assessment: beforeAssessment, cloud, connector });
  const afterPreflight = assessTenantCapabilityPreflight({ snapshot: after, assessment: afterAssessment, cloud, connector });
  const beforeInventory = inventory(before, beforePreflight);
  const afterInventory = inventory(after, afterPreflight);
  const transitions = capabilityTransitions(beforePreflight, afterPreflight);
  const actions = actionChanges(beforePreflight, afterPreflight);
  const collections = collectionImpacts(timeline);
  const context = { timeline, transitions, actions, collections, afterPreflight };

  return {
    kind: "defender-rbac-tenant-snapshot-impact-report",
    apiVersion: TENANT_SNAPSHOT_IMPACT_REPORT_API_VERSION,
    assessedAt: after.capturedAt,
    tenant: { id: after.tenant.id, displayName: after.tenant.displayName },
    profile: {
      cloud,
      connector,
      definitionPackVersion: afterPreflight.profile.definitionPackVersion
    },
    snapshots: {
      before: { snapshotId: before.snapshotId, capturedAt: before.capturedAt, status: before.status },
      after: { snapshotId: after.snapshotId, capturedAt: after.capturedAt, status: after.status }
    },
    decision: decision(context),
    risk: impactRisk(context),
    inventory: {
      before: beforeInventory,
      after: afterInventory,
      delta: inventoryDelta(beforeInventory, afterInventory)
    },
    authority: {
      before: beforeAssessment.authoritative === true,
      after: afterAssessment.authoritative === true,
      changed: (beforeAssessment.authoritative === true) !== (afterAssessment.authoritative === true)
    },
    readiness: {
      before: beforePreflight.overall,
      after: afterPreflight.overall,
      safeToAnalyzeBefore: beforePreflight.safeToAnalyze,
      safeToAnalyzeAfter: afterPreflight.safeToAnalyze,
      safeForAuthoritativeBaselineBefore: beforePreflight.safeForAuthoritativeBaseline,
      safeForAuthoritativeBaselineAfter: afterPreflight.safeForAuthoritativeBaseline
    },
    capabilityTransitions: transitions,
    coverageTransitions: coverageTransitions(beforePreflight, afterPreflight),
    actions,
    changeSummary: timeline.summary,
    collections,
    diagnostics: timeline.diagnostics.map(item => ({
      code: item.code,
      severity: item.severity,
      collection: item.collection || null,
      message: item.message
    }))
  };
}

export default createTenantSnapshotImpactReport;

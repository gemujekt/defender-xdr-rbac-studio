export const UNIFIED_RBAC_MIGRATION_PLAN_API_VERSION = "1.0.0";

export const UNIFIED_RBAC_MIGRATION_GATE_IDS = Object.freeze([
  "source-evidence",
  "mapping-coverage",
  "assignment-review",
  "principal-resolution",
  "action-coverage",
  "scenario-validation",
  "finding-attestation",
  "evidence-export",
  "external-cutover"
]);

const STATUS_ORDER = Object.freeze({ fail: 0, warning: 1, pending: 2, pass: 3, manual: 4 });
const READINESS_ORDER = Object.freeze({ blocked: 0, "mapping-required": 1, "review-required": 2, "ready-for-validation": 3 });

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const asArray = value => Array.isArray(value) ? value : [];
const identifier = value => ["string", "number"].includes(typeof value) ? String(value).trim() : "";
const compareText = (left, right) => left < right ? -1 : left > right ? 1 : 0;

function uniqueSorted(values) {
  return [...new Set(values.map(identifier).filter(Boolean))].sort(compareText);
}

function stableSourceId(role) {
  return identifier(role?.externalId) || identifier(role?.templateId) || identifier(role?.id);
}

function sourceAliases(role) {
  return uniqueSorted([role?.id, role?.externalId, role?.templateId]);
}

function localRoleId(role) {
  return identifier(role?.id) || identifier(role?.externalId);
}

function roleName(role, fallback) {
  return identifier(role?.displayName) || identifier(role?.name) || fallback;
}

function diagnostic(severity, code, path, message, details = undefined) {
  return { severity, code, path, message, ...(details === undefined ? {} : { details }) };
}

function normalizedEvidenceStatus(sync) {
  const trust = asRecord(sync?.trust);
  if (!trust) return {
    status: "warning",
    reasons: ["No separate trust dimensions are available for the source data state."]
  };

  const reasons = [];
  const dimensionFailed = dimension => dimension?.status === "fail"
    || dimension?.valid === false
    || dimension?.verified === false;
  const dimensionUnknown = dimension => !dimension || !["pass", "warning", "fail"].includes(dimension.status);
  const required = [
    ["Schema", trust.schema],
    ["Semantics", trust.semantics],
    ["Integrity and provenance", trust.integrity],
    ["Completeness", trust.completeness],
    ["Authority", trust.authority],
    ["Freshness", trust.freshness]
  ];
  for (const [label, dimension] of required) {
    if (dimensionFailed(dimension)) reasons.push(`${label} is not met.`);
    else if (dimensionUnknown(dimension) || dimension.status === "warning") reasons.push(`${label} is not fully confirmed.`);
  }
  if (required.some(([, dimension]) => dimensionFailed(dimension))) return { status: "fail", reasons };
  if (reasons.length) return { status: "warning", reasons };
  return { status: "pass", reasons: [] };
}

function indexPrincipals(project, diagnostics) {
  const ids = new Set();
  asArray(project?.principals).forEach((value, index) => {
    const principal = asRecord(value), id = identifier(principal?.id);
    if (!principal || !id) {
      diagnostics.push(diagnostic("error", "principal-id-missing", `/principals/${index}`, "An assignment target without a stable ID cannot be referenced in the migration plan."));
      return;
    }
    if (ids.has(id)) diagnostics.push(diagnostic("error", "principal-id-duplicate", `/principals/${index}`, `The assignment target ID ${JSON.stringify(id)} occurs more than once.`));
    ids.add(id);
  });
  return ids;
}

function indexLocalRoles(project, diagnostics) {
  const roles = [];
  const ids = new Set();
  asArray(project?.roles).forEach((value, index) => {
    const role = asRecord(value), id = localRoleId(role);
    if (!role || !id) {
      diagnostics.push(diagnostic("error", "target-role-id-missing", `/roles/${index}`, "A local target role without a stable ID is not used as a migration target."));
      return;
    }
    if (ids.has(id)) {
      diagnostics.push(diagnostic("error", "target-role-id-duplicate", `/roles/${index}`, `The local role ID ${JSON.stringify(id)} occurs more than once.`));
      return;
    }
    ids.add(id);
    roles.push({ role, id, index });
  });
  return roles;
}

function sourceRecords(project, localRoles, diagnostics) {
  const candidates = [];
  asArray(project?.importedEntraRoles).forEach((value, index) => {
    const role = asRecord(value), id = stableSourceId(role);
    if (!role || !id) {
      diagnostics.push(diagnostic("error", "source-role-id-missing", `/importedEntraRoles/${index}`, "An observed Entra role without a stable ID cannot be migrated safely."));
      return;
    }
    candidates.push({ role, id, index, observed: true, origin: "imported-entra-role" });
  });

  const knownAliases = new Set(candidates.flatMap(candidate => sourceAliases(candidate.role)));
  for (const target of localRoles) {
    const copiedFrom = asRecord(target.role.copiedFrom);
    if (identifier(copiedFrom?.source).toLowerCase() !== "entra") continue;
    const id = identifier(copiedFrom?.id);
    if (!id || knownAliases.has(id)) continue;
    candidates.push({
      role: {
        id,
        displayName: roleName(copiedFrom, id),
        assignments: [],
        copiedFromOnly: true
      },
      id,
      index: null,
      observed: false,
      origin: "local-copy-provenance"
    });
    knownAliases.add(id);
  }

  const grouped = new Map();
  for (const candidate of candidates) {
    const values = grouped.get(candidate.id) || [];
    values.push(candidate);
    grouped.set(candidate.id, values);
  }
  const result = [];
  for (const id of [...grouped.keys()].sort(compareText)) {
    const entries = grouped.get(id);
    if (entries.length > 1) {
      diagnostics.push(diagnostic(
        "error",
        "source-role-id-duplicate",
        `/migrationSources/${encodeURIComponent(id)}`,
        `The Entra source role ID ${JSON.stringify(id)} occurs more than once; an automatic mapping would be ambiguous.`,
        { occurrences: entries.length }
      ));
      continue;
    }
    result.push(entries[0]);
  }
  return result;
}

function targetSummary(target, principalIds) {
  const role = target.role;
  const assignments = asArray(role.assignments);
  const unresolvedPrincipalIds = uniqueSorted(assignments.flatMap(assignment => (
    asRecord(assignment) ? asArray(assignment.principalIds).filter(id => !principalIds.has(identifier(id))) : []
  )));
  const invalidAssignmentCount = assignments.filter(assignment => !asRecord(assignment) || !identifier(assignment.id)).length;
  const reviewRequiredCount = assignments.filter(assignment => asRecord(assignment)?.reviewRequired === true).length;
  const assignmentWithoutSourceCount = assignments.filter(assignment => {
    const value = asRecord(assignment);
    if (!value) return true;
    return asArray(value.dataSources).length === 0 && !identifier(value.directoryScopeId) && !identifier(value.appScopeId);
  }).length;
  const permissionCount = Object.entries(asRecord(role.permissions) || {}).filter(([, level]) => ["read", "manage", "read-manage"].includes(level)).length;
  const unknownActions = uniqueSorted(asArray(role.unknownResourceActions));
  return {
    id: target.id,
    name: roleName(role, target.id),
    permissionCount,
    assignmentCount: assignments.length,
    reviewRequiredCount,
    assignmentWithoutSourceCount,
    invalidAssignmentCount,
    unresolvedPrincipalIds,
    unknownActions,
    copiedFrom: asRecord(role.copiedFrom) ? {
      id: identifier(role.copiedFrom.id),
      source: identifier(role.copiedFrom.source),
      workloadId: identifier(role.copiedFrom.workloadId) || null,
      copiedAt: identifier(role.copiedFrom.copiedAt) || null
    } : null
  };
}

function candidateFor(source, localRoles, principalIds) {
  const aliases = new Set(sourceAliases(source.role));
  aliases.add(source.id);
  const targets = localRoles.filter(target => {
    const copiedFrom = asRecord(target.role.copiedFrom);
    return identifier(copiedFrom?.source).toLowerCase() === "entra" && aliases.has(identifier(copiedFrom?.id));
  }).map(target => targetSummary(target, principalIds)).sort((left, right) => compareText(left.id, right.id));

  const sourceAssignments = asArray(source.role.assignments).filter(asRecord);
  const sourceUnknownActions = uniqueSorted(asArray(source.role.unknownResourceActions));
  const sourceUnresolvedPrincipalIds = uniqueSorted(sourceAssignments.flatMap(assignment => (
    asArray(assignment.principalIds).filter(id => !principalIds.has(identifier(id)))
  )));
  const pendingReviews = targets.reduce((sum, target) => sum + target.reviewRequiredCount, 0);
  const assignmentsWithoutSource = targets.reduce((sum, target) => sum + target.assignmentWithoutSourceCount, 0);
  const targetUnknownActions = uniqueSorted(targets.flatMap(target => target.unknownActions));
  const unresolvedPrincipalIds = uniqueSorted([
    ...sourceUnresolvedPrincipalIds,
    ...targets.flatMap(target => target.unresolvedPrincipalIds)
  ]);
  const mappedPermissionCount = targets.reduce((sum, target) => sum + target.permissionCount, 0);
  const workloadIds = uniqueSorted(targets.map(target => target.copiedFrom?.workloadId));

  let status = "ready-for-validation";
  const blockers = [];
  const warnings = [];
  if (!source.observed) warnings.push("The source role is known only from its locally documented copy provenance; the current Entra state was not observed.");
  if (!targets.length) {
    status = "mapping-required";
    warnings.push("No explicitly mapped local Unified RBAC target role exists yet for this additionally effective Entra source role.");
  } else if (!mappedPermissionCount) {
    status = "blocked";
    blockers.push("No permissions are assigned to the mapped local target role.");
  }
  if (pendingReviews || assignmentsWithoutSource) {
    if (READINESS_ORDER[status] > READINESS_ORDER["review-required"]) status = "review-required";
    warnings.push(`${pendingReviews} open assignment review${pendingReviews === 1 ? "" : "s"}; ${assignmentsWithoutSource} target assignment${assignmentsWithoutSource === 1 ? "" : "s"} without an explicit data source.`);
  }
  if (unresolvedPrincipalIds.length) {
    status = "blocked";
    blockers.push(`${unresolvedPrincipalIds.length} assignment target reference${unresolvedPrincipalIds.length === 1 ? " is" : "s are"} not resolvable in the project.`);
  }
  if (sourceUnknownActions.length || targetUnknownActions.length) {
    status = "blocked";
    blockers.push("Unknown vendor actions prevent the statement that all permissions are completely mapped.");
  }
  if (targets.some(target => target.invalidAssignmentCount > 0)) {
    status = "blocked";
    blockers.push("At least one target assignment has no stable identity.");
  }

  return {
    id: `unified-rbac-migration:${encodeURIComponent(source.id)}`,
    source: {
      id: source.id,
      name: roleName(source.role, source.id),
      observed: source.observed,
      origin: source.origin,
      assignmentCount: sourceAssignments.length,
      unknownActions: sourceUnknownActions
    },
    status,
    additive: true,
    mapping: {
      confidence: !targets.length ? "none" : source.observed ? "high" : "medium",
      method: targets.length ? "explicit-copy-provenance" : "unmapped",
      sourceAliases: [...aliases].sort(compareText),
      workloadIds,
      statement: targets.length
        ? "The mapping is based on the explicitly documented copy provenance in the source field copiedFrom; it does not claim functional equivalence."
        : "No local target role with explicitly documented copy provenance in the source field copiedFrom was found."
    },
    targets,
    blockers,
    warnings,
    unresolvedPrincipalIds,
    metrics: {
      targetRoleCount: targets.length,
      mappedPermissionCount,
      targetAssignmentCount: targets.reduce((sum, target) => sum + target.assignmentCount, 0),
      pendingReviewCount: pendingReviews,
      assignmentWithoutSourceCount: assignmentsWithoutSource,
      unknownActionCount: uniqueSorted([...sourceUnknownActions, ...targetUnknownActions]).length
    },
    gaps: [
      ...(!targets.length ? [{ code: "target-role-missing", severity: "warning", message: "The local Unified RBAC target role is missing." }] : []),
      ...(!mappedPermissionCount && targets.length ? [{ code: "mapped-permissions-empty", severity: "error", message: "No permissions are assigned to the target role." }] : []),
      ...(pendingReviews ? [{ code: "assignment-review-open", severity: "warning", message: `${pendingReviews} assignment review${pendingReviews === 1 ? " is" : "s are"} open.` }] : []),
      ...(assignmentsWithoutSource ? [{ code: "assignment-source-missing", severity: "warning", message: `${assignmentsWithoutSource} target assignment${assignmentsWithoutSource === 1 ? " has" : "s have"} no explicit data source.` }] : []),
      ...(unresolvedPrincipalIds.length ? [{ code: "principal-unresolved", severity: "error", message: `${unresolvedPrincipalIds.length} assignment target reference${unresolvedPrincipalIds.length === 1 ? " is" : "s are"} unresolved.` }] : []),
      ...(sourceUnknownActions.length || targetUnknownActions.length ? [{ code: "action-coverage-unknown", severity: "error", message: "At least one vendor action has no confirmed mapping." }] : [])
    ]
  };
}

function gate(id, status, title, message, metrics = {}) {
  return { id, status, title, message, metrics };
}

function makeGates({ evidence, candidates, diagnostics, scenarioValidated, findingsAttested, evidenceExported }) {
  const errorCount = diagnostics.filter(item => item.severity === "error").length;
  const sourceObserved = candidates.filter(candidate => candidate.source.observed).length;
  const unmapped = candidates.filter(candidate => candidate.status === "mapping-required").length;
  const pendingReviews = candidates.reduce((sum, candidate) => sum + candidate.metrics.pendingReviewCount + candidate.metrics.assignmentWithoutSourceCount, 0);
  const unresolved = uniqueSorted(candidates.flatMap(candidate => candidate.unresolvedPrincipalIds));
  const unknownActionCount = candidates.reduce((sum, candidate) => sum + candidate.metrics.unknownActionCount, 0);
  const mappingBlocked = candidates.some(candidate => candidate.status === "blocked");
  const readyForValidation = candidates.length > 0 && !errorCount && !unmapped && !pendingReviews && !mappingBlocked;

  return [
    gate(
      "source-evidence",
      errorCount || evidence.status === "fail" ? "fail" : evidence.status,
      "Review source evidence",
      evidence.status === "pass" && sourceObserved === candidates.length
        ? "The observed source data state shows the required trust attributes."
        : "Schema, semantics, provenance, completeness, deletion authority, and freshness must be traceable before an external cutover.",
      { sourceRoleCount: candidates.length, observedSourceRoleCount: sourceObserved, diagnosticErrorCount: errorCount }
    ),
    gate(
      "mapping-coverage",
      !candidates.length ? "pending" : mappingBlocked ? "fail" : unmapped ? "warning" : "pass",
      "Map target roles separated by data source",
      !candidates.length
        ? "No Entra source roles were found that are observed or known through copy provenance."
        : unmapped
          ? `${unmapped} additive Entra source role${unmapped === 1 ? " still needs" : "s still need"} an explicit local target mapping.`
          : "Every known Entra source role has at least one explicitly mapped local target role.",
      { candidateCount: candidates.length, unmappedCount: unmapped }
    ),
    gate(
      "assignment-review",
      !candidates.length || unmapped ? "pending" : pendingReviews ? "warning" : "pass",
      "Confirm assignments and scopes",
      pendingReviews
        ? `${pendingReviews} ${pendingReviews === 1 ? "decision on an assignment or scope is" : "decisions on assignments or scopes are"} still open.`
        : "All mapped target assignments have explicitly defined data sources and no open data import review.",
      { pendingCount: pendingReviews }
    ),
    gate(
      "principal-resolution",
      unresolved.length ? "fail" : candidates.length ? "pass" : "pending",
      "Resolve assignment targets completely",
      unresolved.length
        ? `${unresolved.length} referenced assignment target ID${unresolved.length === 1 ? " is" : "s are"} not unambiguously present in the project.`
        : "All assignment targets referenced in the migration path can be resolved in the project.",
      { unresolvedCount: unresolved.length }
    ),
    gate(
      "action-coverage",
      unknownActionCount ? "fail" : candidates.length ? "pass" : "pending",
      "Document the permission mapping",
      unknownActionCount
        ? `${unknownActionCount} unknown vendor action${unknownActionCount === 1 ? " prevents" : "s prevent"} a claim of complete coverage.`
        : "The known migration path contains no unknown vendor actions.",
      { unknownActionCount }
    ),
    gate(
      "scenario-validation",
      scenarioValidated ? "pass" : readyForValidation ? "pending" : "pending",
      "Compare effective access and scope of impact",
      scenarioValidated
        ? "An explicit scenario comparison was submitted as completed for this plan."
        : "Before the external cutover, effective access and the scope of impact must be compared with a saved baseline.",
      { ready: readyForValidation, validated: scenarioValidated }
    ),
    gate(
      "finding-attestation",
      findingsAttested ? "pass" : "pending",
      "Decide on open findings",
      findingsAttested
        ? "The findings related to the plan were submitted as traceably confirmed."
        : "Relevant findings require an owner, a decision, evidence, and, where applicable, an expiry date.",
      { attested: findingsAttested }
    ),
    gate(
      "evidence-export",
      evidenceExported ? "pass" : "pending",
      "Generate the evidence bundle and review it externally",
      evidenceExported
        ? "The output of an evidence bundle was submitted as completed for this plan."
        : "The local plan must be exported with exactly bound project and trust sources and reviewed outside the browser.",
      { exported: evidenceExported }
    ),
    gate(
      "external-cutover",
      "manual",
      "End the additive Entra effect externally",
      "This product has no technical write capability in the Microsoft tenant. Entra roles remain additionally effective until an authorized person performs the external change and a new read-only data state confirms it.",
      { tenantWriteAvailable: false, externalConfirmationRequired: true }
    )
  ];
}

function makeSteps(candidates, gates) {
  const gateById = new Map(gates.map(value => [value.id, value]));
  const mappingSteps = candidates.filter(candidate => candidate.status === "mapping-required").map(candidate => ({
    id: `map:${encodeURIComponent(candidate.source.id)}`,
    phase: "mapping-coverage",
    status: "pending",
    action: "create-local-target",
    subject: { type: "source-role", id: candidate.source.id, name: candidate.source.name },
    title: `Plan a local target role for ${candidate.source.name}`,
    detail: "Derive permissions separated by data source, disclose assumptions about scopes, and review imported assignments individually."
  }));
  const reviewSteps = candidates.filter(candidate => candidate.metrics.pendingReviewCount || candidate.metrics.assignmentWithoutSourceCount).map(candidate => ({
    id: `review:${encodeURIComponent(candidate.source.id)}`,
    phase: "assignment-review",
    status: "pending",
    action: "review-target-assignments",
    subject: { type: "source-role", id: candidate.source.id, name: candidate.source.name },
    title: `Review assignments and scopes for ${candidate.source.name}`,
    detail: `${candidate.metrics.pendingReviewCount} open assignment review${candidate.metrics.pendingReviewCount === 1 ? "" : "s"}; ${candidate.metrics.assignmentWithoutSourceCount} assignment${candidate.metrics.assignmentWithoutSourceCount === 1 ? "" : "s"} without an explicit data source.`
  }));
  const fixed = [
    ["scenario-validation", "compare-scenario", "Review effective access and scope of impact"],
    ["finding-attestation", "attest-findings", "Decide on findings with evidence"],
    ["evidence-export", "export-evidence", "Export the evidence bundle and review it externally"],
    ["external-cutover", "external-cutover", "Perform the external cutover and import the new data state"]
  ].map(([phase, action, title]) => ({
    id: phase,
    phase,
    status: gateById.get(phase)?.status || "pending",
    action,
    subject: null,
    title,
    detail: gateById.get(phase)?.message || ""
  }));
  return [...mappingSteps, ...reviewSteps, ...fixed];
}

function activationSequence(candidates) {
  const targetSteps = candidates.flatMap(candidate => candidate.targets.map(target => ({ candidate, target })))
    .sort((left, right) => compareText(left.candidate.source.id, right.candidate.source.id) || compareText(left.target.id, right.target.id))
    .map(({ candidate, target }, index) => ({
      order: index + 2,
      id: `validate-target:${encodeURIComponent(target.id)}`,
      kind: "local-validation",
      executable: false,
      sourceRoleId: candidate.source.id,
      targetRoleId: target.id,
      workloadId: target.copiedFrom?.workloadId || null,
      title: `Review ${target.name} in the local scenario`,
      acceptance: "Effective access, explicitly defined scopes, unknown actions, and the scope of impact are traceable; open assignment reviews are completed."
    }));
  return [
    {
      order: 1,
      id: "capture-prechange-baseline",
      kind: "evidence",
      executable: false,
      title: "Bind the baseline and the trust source",
      acceptance: "An externally verifiable read-only data state or an evidence bundle binds the tenant, time basis, project, and trust source."
    },
    ...targetSteps,
    {
      order: targetSteps.length + 2,
      id: "parallel-observation",
      kind: "external-manual",
      executable: false,
      title: "Observe parallel operation in a controlled way",
      acceptance: "Unified RBAC targets are activated externally while the additional Entra effect is still retained as a recovery path; real access paths are captured again in read-only mode."
    },
    {
      order: targetSteps.length + 3,
      id: "external-source-deassignment",
      kind: "external-manual",
      executable: false,
      title: "End the Entra source effect externally and with authorization",
      acceptance: "Four-eyes approval, current preconditions, and a documented restore plan are in place. This application does not perform the change."
    },
    {
      order: targetSteps.length + 4,
      id: "postchange-verification",
      kind: "evidence",
      executable: false,
      title: "Re-import the new state and confirm it traceably",
      acceptance: "A new read-only data state confirms the expected access paths, the end of the source effect, and no unexplained degradation."
    }
  ];
}

function acceptanceChecklist() {
  return [
    { id: "trust", required: true, label: "Schema, semantics, provenance, completeness, deletion authority, and freshness are reported separately and clearly." },
    { id: "mapping", required: true, label: "Every source role has a target mapping explicitly separated by data source, with documented provenance and open gaps." },
    { id: "assignments", required: true, label: "Assignment targets, data sources, scopes, validity, and open data import reviews are decided." },
    { id: "effective-access", required: true, label: "Effective access was compared for representative assignment targets in the baseline and in the scenario." },
    { id: "blast-radius", required: true, label: "The scenario comparison and the scope of impact show no unresolved critical or high deviation." },
    { id: "findings", required: true, label: "Relevant findings have an owner, a decision, evidence, and, where applicable, an exception expiry date." },
    { id: "rollback", required: true, label: "The restore trigger, the authorized executing person, and the recovery path were approved outside this application." },
    { id: "post-snapshot", required: true, label: "A new read-only data state confirms the actual new state; missing data is not silently treated as removed." }
  ];
}

function rollbackPlan() {
  return {
    executable: false,
    boundary: "Only an authorized external person can undo changes in the Microsoft tenant.",
    triggers: [
      "An expected assignment target loses a documented access path.",
      "An unexpected path with management permission or an unexplained large scope of impact appears.",
      "The new state is incomplete, stale, not schema-conformant, or cannot be attributed to the expected source.",
      "Unknown actions or unresolved assignment targets prevent a reliable assessment."
    ],
    steps: [
      "Stop further external removals of assignments immediately.",
      "Open the baseline evidence, the approval, and the affected stable identifiers; do not reconstruct them from memory.",
      "Have an authorized person restore the previously documented Entra source assignment externally.",
      "Capture a new read-only data state and compare effective access and the scope of impact again.",
      "Document the restore, the executing identity, time, source, and result as evidence on the finding and in the audit log."
    ]
  };
}

export function buildUnifiedRbacMigrationPlan(project, options = {}) {
  if (!asRecord(project)) throw new TypeError("project must be an object");
  const diagnostics = [];
  const principalIds = indexPrincipals(project, diagnostics);
  const localRoles = indexLocalRoles(project, diagnostics);
  const sources = sourceRecords(project, localRoles, diagnostics);
  const candidates = sources.map(source => candidateFor(source, localRoles, principalIds));
  const evidence = normalizedEvidenceStatus(project.sync);
  const gates = makeGates({
    evidence,
    candidates,
    diagnostics,
    scenarioValidated: options.scenarioValidated === true,
    findingsAttested: options.findingsAttested === true,
    evidenceExported: options.evidenceExported === true
  });
  const errorCount = diagnostics.filter(item => item.severity === "error").length;
  const blockedCount = candidates.filter(candidate => candidate.status === "blocked").length;
  const mappingRequiredCount = candidates.filter(candidate => candidate.status === "mapping-required").length;
  const reviewRequiredCount = candidates.filter(candidate => candidate.status === "review-required").length;
  const readiness = errorCount || blockedCount
    ? "blocked"
    : mappingRequiredCount
      ? "mapping-required"
      : reviewRequiredCount
        ? "review-required"
        : candidates.length
          ? "ready-for-validation"
          : "mapping-required";
  diagnostics.sort((left, right) => compareText(left.path, right.path) || compareText(left.code, right.code));
  gates.sort((left, right) => UNIFIED_RBAC_MIGRATION_GATE_IDS.indexOf(left.id) - UNIFIED_RBAC_MIGRATION_GATE_IDS.indexOf(right.id) || STATUS_ORDER[left.status] - STATUS_ORDER[right.status]);
  return {
    apiVersion: UNIFIED_RBAC_MIGRATION_PLAN_API_VERSION,
    kind: "unified-rbac-migration-plan",
    mode: "read-only-plan",
    generatedAt: identifier(options.generatedAt) || null,
    tenantWriteAvailable: false,
    readiness,
    summary: {
      candidateCount: candidates.length,
      observedSourceRoleCount: candidates.filter(candidate => candidate.source.observed).length,
      mappedCount: candidates.filter(candidate => candidate.targets.length > 0).length,
      mappingRequiredCount,
      reviewRequiredCount,
      blockedCount,
      pendingAssignmentReviewCount: candidates.reduce((sum, candidate) => sum + candidate.metrics.pendingReviewCount, 0),
      unknownActionCount: candidates.reduce((sum, candidate) => sum + candidate.metrics.unknownActionCount, 0),
      unresolvedPrincipalCount: uniqueSorted(candidates.flatMap(candidate => candidate.unresolvedPrincipalIds)).length,
      diagnosticErrorCount: errorCount
    },
    candidates,
    gates,
    steps: makeSteps(candidates, gates),
    activationSequence: activationSequence(candidates),
    acceptanceChecklist: acceptanceChecklist(),
    rollbackPlan: rollbackPlan(),
    diagnostics,
    exportContract: {
      mediaType: "application/vnd.defender-rbac.unified-migration-plan+json",
      containsTenantMutation: false,
      containsCredentials: false,
      requiresExternalVerification: true
    },
    safetyBoundary: {
      additiveEntraEffect: true,
      tenantWriteAvailable: false,
      sourceRoleRemovalPlanned: false,
      externalOperatorRequired: true,
      postChangeReadOnlySnapshotRequired: true,
      statement: "The plan does not change the Microsoft tenant. Entra roles remain additionally effective until an externally authorized change is confirmed by a new read-only data state."
    }
  };
}

export default buildUnifiedRbacMigrationPlan;

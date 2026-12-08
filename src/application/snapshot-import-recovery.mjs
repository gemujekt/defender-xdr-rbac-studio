import { validateTenantSnapshotSemantics } from "../domain/tenant-snapshot-semantics.mjs";

export const SNAPSHOT_IMPORT_RECOVERY_API_VERSION = "1.0.0";

const RECOVERABLE_ERROR_CODES = new Set([
  "duplicate-set-value",
  "unresolved-reference"
]);

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const clone = value => typeof structuredClone === "function"
  ? structuredClone(value)
  : JSON.parse(JSON.stringify(value));

function decodePointerToken(token) {
  return token.replaceAll("~1", "/").replaceAll("~0", "~");
}

function pointerParts(pointer) {
  if (typeof pointer !== "string" || !pointer.startsWith("/")) return null;
  return pointer.slice(1).split("/").map(decodePointerToken);
}

function resolvePointerParent(document, pointer) {
  const parts = pointerParts(pointer);
  if (!parts?.length) return null;
  let parent = document;
  for (const part of parts.slice(0, -1)) {
    if (parent === null || typeof parent !== "object" || !Object.hasOwn(parent, part)) return null;
    parent = parent[part];
  }
  return { parent, key: parts.at(-1) };
}

function diagnosticPhase(diagnostic) {
  return String(diagnostic?.phase || "").toLowerCase();
}

function isSemanticDiagnostic(diagnostic) {
  return diagnosticPhase(diagnostic) === "semantic" || diagnosticPhase(diagnostic) === "semantics";
}

function recoveryWarning({ code, path, message, details }) {
  return {
    severity: "warning",
    phase: "normalization",
    code,
    path,
    message,
    ...(details === undefined ? {} : { details })
  };
}

function removeDuplicateSetValues(document, diagnostics) {
  const candidates = diagnostics
    .filter(item => item?.severity === "error" && item?.code === "duplicate-set-value")
    .map(item => ({ diagnostic: item, location: resolvePointerParent(document, item.path) }));

  if (candidates.some(item => !Array.isArray(item.location?.parent) || !/^\d+$/u.test(item.location?.key || ""))) {
    return {
      valid: false,
      repairs: [],
      diagnostic: {
        severity: "error",
        phase: "normalization",
        code: "recovery.pointer-invalid",
        path: candidates.find(item => !Array.isArray(item.location?.parent))?.diagnostic?.path || "",
        message: "A duplicate set value could not be located unambiguously in the checked working copy."
      }
    };
  }

  candidates.sort((left, right) => {
    if (left.location.parent === right.location.parent) return Number(right.location.key) - Number(left.location.key);
    return right.diagnostic.path.localeCompare(left.diagnostic.path, "en");
  });

  const repairs = [];
  for (const candidate of candidates) {
    const index = Number(candidate.location.key);
    if (index < 0 || index >= candidate.location.parent.length) {
      return {
        valid: false,
        repairs,
        diagnostic: {
          severity: "error",
          phase: "normalization",
          code: "recovery.index-invalid",
          path: candidate.diagnostic.path,
          message: "A duplicate set value lies outside the checked array and was not changed."
        }
      };
    }
    const [removedValue] = candidate.location.parent.splice(index, 1);
    repairs.push({
      code: "duplicate-set-value-removed",
      sourceCode: candidate.diagnostic.code,
      path: candidate.diagnostic.path,
      action: "remove-duplicate",
      removedValue,
      message: "The repeated set value was removed only from the derived working copy."
    });
  }
  return { valid: true, repairs };
}

function recoveredTrust(assessment, document, semantics, repairs, downgradedToPartial) {
  const complete = document.status === "complete";
  const originalAuthority = asRecord(assessment.trust?.authority) || {};
  return {
    ...clone(assessment.trust || {}),
    semantics: {
      status: "pass",
      valid: true,
      recovered: true,
      repairCount: repairs.length
    },
    integrity: {
      ...clone(assessment.trust?.integrity || {}),
      scope: "verified-original-document",
      workingCopy: "deterministically-derived",
      workingCopyChanged: repairs.length > 0 || downgradedToPartial
    },
    completeness: {
      status: complete ? "pass" : "fail",
      complete,
      declaredStatus: document.status,
      ...(downgradedToPartial ? { reasonCodes: ["recovery-unresolved-reference"] } : {})
    },
    authority: {
      ...clone(originalAuthority),
      status: "fail",
      eligible: false,
      deletionAuthoritative: false,
      candidateCollections: [],
      reasonCodes: [...new Set([...(originalAuthority.reasonCodes || []), "recovered-working-copy", "local-replacement-is-not-source-authority"])]
    }
  };
}

function blocked(assessment, diagnostics) {
  return {
    apiVersion: SNAPSHOT_IMPORT_RECOVERY_API_VERSION,
    status: "blocked",
    importable: false,
    assessment,
    report: null,
    blockedDiagnostics: diagnostics
  };
}

/**
 * Produces a deterministic, reviewable working copy for narrowly defined
 * snapshot defects. The original document is never changed and its verified
 * content hash remains the integrity evidence. Recovery cannot grant deletion
 * authority.
 */
export function recoverTenantSnapshotAssessment(assessment) {
  if (!asRecord(assessment) || assessment.contract !== "tenant-snapshot") {
    return blocked(assessment, [{
      severity: "error",
      phase: "normalization",
      code: "recovery.contract-unsupported",
      path: "",
      message: "Automatic recovery is available only for tenant data states."
    }]);
  }
  if (assessment.valid === true) {
    return {
      apiVersion: SNAPSHOT_IMPORT_RECOVERY_API_VERSION,
      status: "ready",
      importable: true,
      assessment,
      report: {
        apiVersion: SNAPSHOT_IMPORT_RECOVERY_API_VERSION,
        originalContentHash: assessment.document?.contentHash || null,
        workingCopyChanged: false,
        repairs: [],
        reviewItems: [],
        originalErrorCount: 0
      },
      blockedDiagnostics: []
    };
  }
  if (!asRecord(assessment.document)
      || assessment.trust?.schema?.status !== "pass"
      || assessment.trust?.integrity?.status !== "pass") {
    return blocked(assessment, (assessment.diagnostics || []).filter(item => item.severity === "error"));
  }

  const originalErrors = (assessment.diagnostics || []).filter(item => item.severity === "error");
  const nonRecoverable = originalErrors.filter(item => !RECOVERABLE_ERROR_CODES.has(item.code));
  if (nonRecoverable.length) return blocked(assessment, nonRecoverable);

  const document = clone(assessment.document);
  const duplicateRecovery = removeDuplicateSetValues(document, originalErrors);
  if (!duplicateRecovery.valid) return blocked(assessment, [duplicateRecovery.diagnostic]);

  const unresolved = (assessment.diagnostics || []).filter(item => item.code === "unresolved-reference");
  const downgradedToPartial = unresolved.length > 0 && document.status === "complete";
  const repairs = [...duplicateRecovery.repairs];
  if (downgradedToPartial) {
    document.status = "partial";
    repairs.push({
      code: "snapshot-status-downgraded",
      sourceCode: "unresolved-reference",
      path: "/status",
      action: "restrict-authority",
      previousValue: "complete",
      value: "partial",
      message: "The working copy was limited to partial because of unresolvable references."
    });
  }

  const semantics = validateTenantSnapshotSemantics(document);
  if (semantics.valid !== true) {
    return blocked(assessment, semantics.diagnostics.filter(item => item.severity === "error"));
  }

  const repairDiagnostics = repairs.map(repair => recoveryWarning({
    code: `recovery.${repair.code}`,
    path: repair.path,
    message: repair.message,
    details: { action: repair.action, sourceCode: repair.sourceCode }
  }));
  const retainedDiagnostics = (assessment.diagnostics || []).filter(item => !isSemanticDiagnostic(item));
  const semanticDiagnostics = semantics.diagnostics.map(item => ({ ...item, phase: "semantics" }));
  const diagnostics = [...retainedDiagnostics, ...semanticDiagnostics, ...repairDiagnostics];
  const report = {
    apiVersion: SNAPSHOT_IMPORT_RECOVERY_API_VERSION,
    originalContentHash: assessment.document.contentHash || null,
    workingCopyChanged: repairs.length > 0,
    repairs,
    reviewItems: unresolved.map(item => ({
      code: item.code,
      path: item.path,
      referencedId: item.details?.referencedId || null,
      message: item.message
    })),
    originalErrorCount: originalErrors.length,
    originalStatus: assessment.document.status,
    workingStatus: document.status
  };
  const trust = recoveredTrust(assessment, document, semantics, repairs, downgradedToPartial);
  return {
    apiVersion: SNAPSHOT_IMPORT_RECOVERY_API_VERSION,
    status: "recovered",
    importable: true,
    assessment: {
      ...assessment,
      valid: true,
      authoritative: false,
      authoritativeCollections: [],
      document,
      semantics,
      diagnostics,
      trust,
      recovery: report
    },
    report,
    blockedDiagnostics: []
  };
}

export default recoverTenantSnapshotAssessment;

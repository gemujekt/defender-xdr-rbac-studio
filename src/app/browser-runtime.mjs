import browserImportTrust from "./browser-import-trust.mjs";
import { IMPORT_FILE_MAX_BYTES } from "../application/import-text-assessment.mjs";
import { applyImportPlan } from "../application/apply-import-plan.mjs";
import { recoverTenantSnapshotAssessment } from "../application/snapshot-import-recovery.mjs";
import {
  browserRecoveryActionAllowed,
  classifyBrowserStorageFailure,
  createBrowserRecoveryMode
} from "../application/browser-recovery-mode.mjs";
import { CONTEXTUAL_HELP_TOPICS, contextualHelpById } from "../application/contextual-help.mjs";
import { applyEditHistoryPatch, createEditHistoryPatch, editHistoryPatchIsEmpty } from "./edit-history.mjs";
import {
  UI_LABELS,
  auditEventPresentation,
  deviceRemediationPresentation,
  deviceRuleOperatorPresentation,
  deviceRulePropertyPresentation,
  importContractPresentation,
  importDiagnosticPresentation,
  isUnsupportedImportDocument
} from "../application/ui-labels.mjs";
import {
  MANUAL_GUIDE_SECTIONS,
  MANUAL_ROUTE_TARGETS,
  manualGuideSectionById
} from "../application/manual-guide.mjs";
import { createReadOnlyBffBrowserClient } from "../application/read-only-bff-browser-client.mjs";
import { assessSchemaCompatibility, buildImportPlan } from "../domain/import-review.mjs";
import { buildGraphIndex, graphRelations, graphRoleIntersections, normalizeSearchText } from "../domain/graph-index.mjs";
import { DEFENDER_GRAPH_ACTION_MAPPING, mapGraphActions } from "../domain/graph-action-mapping.mjs";
import { evaluateEvidenceHealth } from "../domain/evidence-health.mjs";
import { evaluateNorthStarMetrics } from "../domain/north-star-metrics.mjs";
import { validateEvidenceBundleSemantics } from "../domain/evidence-bundle.mjs";
import {
  createSignedEvidenceVerificationReceiptId,
  signedEvidenceVerificationReceiptFingerprint
} from "../domain/signed-evidence-bundle.mjs";
import { APP_SCOPE_DATA_SOURCES, assessAssignmentActivity, exploreEffectiveAccess, otherDirectoryObject } from "../domain/effective-access-explorer.mjs";
import { findAccessHolders, roleReferences } from "../domain/access-holders.mjs";
import { buildProjectChangeReport } from "../domain/project-change-report.mjs";
import { buildScenarioDiff, compareProjectModels } from "../domain/project-scenario-diff.mjs";
import { buildUnifiedRbacMigrationPlan } from "../domain/unified-rbac-migration-plan.mjs";
import { validateProjectSemantics } from "../domain/project-semantics.mjs";
import {
  evaluateSnapshotFeatureReadiness,
  inferSnapshotWorkloads,
  joinActiveEntraAssignments,
  makeAssignmentIdsUnique,
  mapSnapshotDeviceGroups,
  mapSnapshotMembershipEvidence,
  reducedEvidenceCollections,
  snapshotStatesAllEntraAssignments,
  unknownDeviceGroupFields
} from "../domain/tenant-snapshot-project-mapping.mjs";
import { assessTenantCapabilityPreflight } from "../domain/tenant-capability-preflight.mjs";
import { TENANT_SUPPORT_MATRIX } from "../domain/tenant-support-matrix.mjs";
import { evaluateCommunityPolicyPack, validateCommunityPolicyPack } from "../domain/community-policy-pack.mjs";
import {
  assessCommunityPolicyPackUpgrade,
  validateCommunityPolicyPackPublication
} from "../domain/community-policy-pack-compatibility.mjs";
import {
  applyFindingReviewAction,
  assessFindingReReview,
  createFindingReview,
  FindingReviewTransitionError,
  validateFindingReview
} from "../domain/finding-review.mjs";
import { parseJsonRejectingDuplicateKeys } from "../infrastructure/importers/strict-json.mjs";
import evidenceBundleWebCrypto, { createEvidenceBundleWebCrypto } from "../infrastructure/integrity/evidence-bundle-webcrypto.mjs";
import { validateSignedEvidenceBundleEnvelopeSchemaBrowser } from "../infrastructure/integrity/evidence-bundle-schema-validation-browser.mjs";
import {
  computeEvidenceReviewStateHashWebCrypto,
  createSignedEvidenceBundleWebCryptoVerifier,
  evidenceReviewStateProjection
} from "../infrastructure/integrity/signed-evidence-bundle-webcrypto.mjs";
import { validateProject } from "../infrastructure/importers/import-schema-validation-browser.mjs";
import {
  BrowserProjectRepositoryError,
  BrowserProjectRecoveryRequiredError,
  createBrowserProjectRepository
} from "../infrastructure/persistence/browser-project-repository.mjs";
import {
  IndexedDbStringStorage,
  openBrowserProjectRepository,
  openIndexedDbStringStorage
} from "../infrastructure/persistence/indexeddb-project-storage.mjs";
import {
  BrowserVersionRepository,
  BrowserVersionRepositoryError,
  openBrowserVersionRepository as openBrowserVersionRepositoryInfrastructure,
  validateBrowserVersionStoreDocument as validateBrowserVersionStoreDocumentInfrastructure
} from "../infrastructure/persistence/browser-version-repository.mjs";

const validateVersionSnapshotData = project => {
  const schema = validateProject(project);
  const semantics = validateProjectSemantics(project);
  return {
    valid: schema.valid === true && semantics.valid === true,
    diagnostics: [
      ...(schema.errors || []).map(item => ({ ...item, severity: "error" })),
      ...(semantics.diagnostics || [])
    ]
  };
};

const openBrowserVersionRepository = (options = {}) => (
  openBrowserVersionRepositoryInfrastructure({
    ...options,
    validateSnapshotData: validateVersionSnapshotData
  })
);

const validateBrowserVersionStoreDocument = (document, options = {}) => (
  validateBrowserVersionStoreDocumentInfrastructure(document, {
    ...options,
    validateSnapshotData: validateVersionSnapshotData
  })
);

const verifySignedEvidenceBundle = createSignedEvidenceBundleWebCryptoVerifier({
  validateEnvelopeSchema: validateSignedEvidenceBundleEnvelopeSchemaBrowser
});

// Keep the browser trust implementation non-overridable at the composed app
// boundary. Callers may inject transport/test options, never a weaker snapshot
// assessor.
const createReadOnlyBffClient = (options = {}) => createReadOnlyBffBrowserClient({
  ...options,
  assessImportDocument: browserImportTrust.assessImportDocument
});

export const browserRuntime = Object.freeze({
  apiVersion: "1.0.0",
  importTrust: browserImportTrust,
  importFileMaxBytes: IMPORT_FILE_MAX_BYTES,
  applyImportPlan,
  recoverTenantSnapshotAssessment,
  browserRecoveryActionAllowed,
  classifyBrowserStorageFailure,
  createBrowserRecoveryMode,
  createEditHistoryPatch,
  applyEditHistoryPatch,
  editHistoryPatchIsEmpty,
  contextualHelpTopics: CONTEXTUAL_HELP_TOPICS,
  contextualHelpById,
  uiLabels: UI_LABELS,
  auditEventPresentation,
  deviceRemediationPresentation,
  deviceRuleOperatorPresentation,
  deviceRulePropertyPresentation,
  importContractPresentation,
  importDiagnosticPresentation,
  isUnsupportedImportDocument,
  manualGuideSections: MANUAL_GUIDE_SECTIONS,
  manualRouteTargets: MANUAL_ROUTE_TARGETS,
  manualGuideSectionById,
  assessSchemaCompatibility,
  buildImportPlan,
  buildGraphIndex,
  graphRelations,
  graphRoleIntersections,
  graphActionMapping: DEFENDER_GRAPH_ACTION_MAPPING,
  mapGraphActions,
  normalizeSearchText,
  evaluateEvidenceHealth,
  evaluateNorthStarMetrics,
  createEvidenceBundle: createEvidenceBundleWebCrypto,
  verifySignedEvidenceBundle,
  computeEvidenceReviewStateHash: computeEvidenceReviewStateHashWebCrypto,
  evidenceReviewStateProjection,
  createSignedEvidenceVerificationReceiptId,
  signedEvidenceVerificationReceiptFingerprint,
  validateEvidenceBundleSemantics,
  evidenceBundle: evidenceBundleWebCrypto,
  APP_SCOPE_DATA_SOURCES,
  exploreEffectiveAccess,
  findAccessHolders,
  roleReferences,
  buildProjectChangeReport,
  otherDirectoryObject,
  assessAssignmentActivity,
  buildScenarioDiff,
  compareProjectModels,
  buildUnifiedRbacMigrationPlan,
  evaluateSnapshotFeatureReadiness,
  inferSnapshotWorkloads,
  joinActiveEntraAssignments,
  makeAssignmentIdsUnique,
  mapSnapshotDeviceGroups,
  mapSnapshotMembershipEvidence,
  reducedEvidenceCollections,
  snapshotStatesAllEntraAssignments,
  unknownDeviceGroupFields,
  assessTenantCapabilityPreflight,
  tenantSupportMatrix: TENANT_SUPPORT_MATRIX,
  validateProject,
  validateProjectSemantics,
  validateVersionSnapshotData,
  evaluateCommunityPolicyPack,
  validateCommunityPolicyPack,
  assessCommunityPolicyPackUpgrade,
  validateCommunityPolicyPackPublication,
  createFindingReview,
  validateFindingReview,
  applyFindingReviewAction,
  assessFindingReReview,
  FindingReviewTransitionError,
  parseJsonRejectingDuplicateKeys,
  createReadOnlyBffClient,
  createBrowserProjectRepository,
  openBrowserProjectRepository,
  openBrowserVersionRepository,
  validateBrowserVersionStoreDocument,
  openIndexedDbStringStorage,
  IndexedDbStringStorage,
  BrowserVersionRepository,
  BrowserVersionRepositoryError,
  BrowserProjectRepositoryError,
  BrowserProjectRecoveryRequiredError
});

if (typeof globalThis === "object") {
  Object.defineProperty(globalThis, "DefenderRbacRuntime", {
    value: browserRuntime,
    configurable: true,
    enumerable: false,
    writable: false
  });
}

export default browserRuntime;

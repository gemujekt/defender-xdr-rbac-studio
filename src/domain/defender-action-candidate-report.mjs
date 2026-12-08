import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

import rawCandidateReportSchema from "../../schemas/defender-action-candidate-report.schema.json" with { type: "json" };
import rawSupportBundleSchema from "../../schemas/tenant-support-bundle.schema.json" with { type: "json" };
import { canonicalizeJson } from "../infrastructure/integrity/canonical-json.mjs";
import { DEFENDER_ACTION_DEFINITION_PACK } from "./defender-action-definition-pack.mjs";
import { TENANT_CLOUD_PROFILES, TENANT_CONNECTOR_PROFILES } from "./tenant-support-matrix.mjs";

export const DEFENDER_ACTION_CANDIDATE_REPORT_SCHEMA_VERSION = "1.2.0";
export const DEFENDER_ACTION_CANDIDATE_REPORT_API_VERSION = "1.2.0";

const MAX_SOURCES = 1_000;
const MAX_EXPOSED_ACTIONS_PER_BUNDLE = 10_000;
const MAX_OBSERVATIONS_PER_DOCUMENT = 10_000;
const MAX_TOTAL_ACTION_OBSERVATIONS = 200_000;
const MAX_UNIQUE_CANDIDATES = 50_000;
const MAX_RAW_ACTION_VARIANTS_PER_CANDIDATE = 10_000;
const ACTION_PATTERN = /^microsoft\.xdr\/(?:\*|[a-z0-9._-]+)(?:\/(?:\*|[a-z0-9._-]+))+$/u;
const UUID_PATTERN = /(?:^|\/)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:\/|$)/u;
const IPV4_SEGMENT_PATTERN = /(?:^|\/)(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})){3}(?:\/|$)/u;
const SEMVER_PATTERN = /^[0-9]+\.[0-9]+\.[0-9]+$/u;
const DIGEST_PATTERN = /^sha256:[a-f0-9]{64}$/u;
const DOCUMENT_ID_PATTERN = /^word:[a-f0-9]{24}$/u;
const DIAGNOSTIC_CODE_PATTERN = /^[a-z][a-z0-9.-]{2,127}$/u;
const WORD_OBSERVATION_DIAGNOSTICS = new Set([
  "word.action-case-normalized-for-index",
  "word.action-format-review-required",
  "word.action-privacy-review-required",
  "word.action-terminal-punctuation-review-required"
]);
const WORD_SOURCE_DIAGNOSTICS = Object.freeze({
  "word.macro-parts-ignored": {
    severity: "warning",
    message: "Macro parts were not executed or evaluated."
  },
  "word.embedded-parts-ignored": {
    severity: "warning",
    message: "Embedded or active content was not executed or evaluated."
  },
  "word.external-relationships-ignored": {
    severity: "warning",
    message: "External relationship targets were not resolved."
  }
});

const supportAjv = new Ajv2020({ allErrors: true, strict: true });
addFormats(supportAjv, { mode: "full" });
const validateSupportBundleSchema = supportAjv.compile(rawSupportBundleSchema);

const reportAjv = new Ajv2020({ allErrors: true, strict: true });
addFormats(reportAjv, { mode: "full" });
const validateCandidateReportSchema = reportAjv.compile(rawCandidateReportSchema);

const compareAscii = (left, right) => left < right ? -1 : left > right ? 1 : 0;
const isSafeIntegerBetween = (value, minimum, maximum) => Number.isSafeInteger(value) && value >= minimum && value <= maximum;

export class DefenderActionCandidateReportError extends Error {
  constructor(code, message, diagnostics = []) {
    super(message);
    this.name = "DefenderActionCandidateReportError";
    this.code = code;
    this.diagnostics = diagnostics;
  }
}

function fail(code, message) {
  throw new DefenderActionCandidateReportError(code, message);
}

function schemaDiagnostics(validator, prefix) {
  return (validator.errors || []).slice(0, 50).map(error => ({
    severity: "error",
    code: `${prefix}.schema.${error.keyword}`,
    path: error.instancePath || "/",
    message: "The document does not conform to the published JSON schema."
  }));
}

function assertSha256(sha256) {
  if (typeof sha256 !== "function") fail("candidate-report.sha256-required", "A local SHA-256 function is required.");
}

async function sha256Canonical(value, sha256, options = {}) {
  const raw = await sha256(canonicalizeJson(value, options));
  const digest = typeof raw === "string" ? raw.trim().toLowerCase().replace(/^sha256:/u, "") : "";
  if (!/^[a-f0-9]{64}$/u.test(digest)) fail("candidate-report.sha256-invalid", "The SHA-256 function did not return a valid hex digest.");
  return `sha256:${digest}`;
}

function canonicalTimestamp(value) {
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds)) fail("candidate-support-bundle.timestamp-invalid", "The support bundle does not contain a valid observation time.");
  return new Date(milliseconds).toISOString();
}

// This is a syntax and obvious-identifier boundary, not a PII classifier.
// Canonical segments can still contain customer-specific slugs, so every
// report that carries exact action text is marked privacy "not-assessed".
function isReviewableAction(action) {
  return typeof action === "string"
    && action.length <= 512
    && ACTION_PATTERN.test(action)
    && action === action.toLowerCase()
    && !UUID_PATTERN.test(action)
    && !IPV4_SEGMENT_PATTERN.test(action);
}

function safeCloud(value) {
  return Object.hasOwn(TENANT_CLOUD_PROFILES, value) ? value : "other";
}

function safeConnector(value) {
  return Object.hasOwn(TENANT_CONNECTOR_PROFILES, value) ? value : "other";
}

function supportBundleBase(bundle) {
  const { bundleId: _bundleId, integrity: _integrity, ...base } = bundle;
  return base;
}

async function validateSupportBundleForReview(value, sha256) {
  let bundle;
  try { bundle = structuredClone(value); }
  catch { fail("candidate-support-bundle.clone-invalid", "A support bundle cannot be copied as a JSON document."); }
  if (!validateSupportBundleSchema(bundle)) {
    throw new DefenderActionCandidateReportError(
      "candidate-support-bundle.schema-invalid",
      "An input support bundle is not schema-valid.",
      schemaDiagnostics(validateSupportBundleSchema, "candidate-support-bundle")
    );
  }
  for (const dimension of ["schema", "semantics", "integrity"]) {
    if (bundle.trust?.dimensions?.[dimension]?.status !== "pass") {
      fail("candidate-support-bundle.trust-invalid", `The trust dimension ${dimension} of the support bundle is not demonstrated.`);
    }
  }
  const privacy = bundle.privacy;
  const sanitized = privacy?.classification === "sanitized-support-metadata"
    && privacy?.directTenantIdentifiersIncluded === false
    && privacy?.entityValuesIncluded === false
    && privacy?.rawActionTextIncluded === false;
  const unassessedActionText = privacy?.classification === "untrusted-self-attested-action-metadata"
    && privacy?.directTenantIdentifiersIncluded === "not-assessed"
    && privacy?.entityValuesIncluded === true
    && privacy?.rawActionTextIncluded === true;
  if ((!sanitized && !unassessedActionText)
      || bundle.privacy?.requestIdsIncluded !== false
      || bundle.privacy?.rawErrorsIncluded !== false) {
    fail("candidate-support-bundle.privacy-invalid", "The support bundle has no consistent privacy classification for action text.");
  }

  const exposed = bundle.unknownActions?.exposed;
  const count = bundle.unknownActions?.count;
  const redactedCount = bundle.unknownActions?.redactedCount;
  if (!Array.isArray(exposed) || exposed.length > MAX_EXPOSED_ACTIONS_PER_BUNDLE
      || !Number.isSafeInteger(count) || !Number.isSafeInteger(redactedCount)
      || count !== exposed.length + redactedCount) {
    fail("candidate-support-bundle.action-count-invalid", "The counts of unknown actions are inconsistent or exceed the safety limit.");
  }
  if (sanitized && exposed.length !== 0) {
    fail("candidate-support-bundle.privacy-invalid", "A support bundle classified as sanitized must not contain exact action text.");
  }
  if (exposed.some(action => !isReviewableAction(action))) {
    fail("candidate-support-bundle.action-invalid", "An action key is not canonical or contains an obviously direct identifier.");
  }

  const expectedDigest = await sha256Canonical(supportBundleBase(bundle), sha256, { maxDepth: 64, maxNodes: 250_000 });
  const expectedBundleId = `support:${expectedDigest.slice("sha256:".length, "sha256:".length + 24)}`;
  if (bundle.integrity?.digest !== expectedDigest || bundle.bundleId !== expectedBundleId) {
    fail("candidate-support-bundle.integrity-invalid", "The integrity binding of the support bundle is invalid.");
  }
  return {
    document: bundle,
    digest: expectedDigest,
    observedAt: canonicalTimestamp(bundle.createdAt),
    cloud: safeCloud(bundle.profile.cloud),
    connector: safeConnector(bundle.profile.connector),
    supportMatrixVersion: bundle.profile.supportMatrixVersion,
    definitionPackVersion: SEMVER_PATTERN.test(bundle.profile.definitionPackVersion || "")
      ? bundle.profile.definitionPackVersion
      : null
  };
}

function assertExactKeys(value, keys, code) {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail(code, "An extracted Word structure is invalid.");
  const actual = Object.keys(value).sort(compareAscii);
  const expected = [...keys].sort(compareAscii);
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    fail(code, "An extracted Word structure contains missing or unexpected fields.");
  }
}

function validateWordObservation(observation, knownActions) {
  assertExactKeys(observation, ["rawAction", "normalizedAction", "classification", "location", "diagnosticCodes"], "candidate-word-source.observation-shape-invalid");
  if (typeof observation.rawAction !== "string" || observation.rawAction.length < 1 || observation.rawAction.length > 512) {
    fail("candidate-word-source.raw-action-invalid", "A raw Word action is empty or exceeds the safety limit.");
  }
  if (!["candidate", "known", "rejected"].includes(observation.classification)) {
    fail("candidate-word-source.classification-invalid", "A Word observation has no valid review classification.");
  }
  if (!Array.isArray(observation.diagnosticCodes) || observation.diagnosticCodes.length > 16
      || new Set(observation.diagnosticCodes).size !== observation.diagnosticCodes.length
      || observation.diagnosticCodes.some(code => !WORD_OBSERVATION_DIAGNOSTICS.has(code))) {
    fail("candidate-word-source.diagnostics-invalid", "A Word observation has unknown or duplicate diagnostic codes.");
  }

  assertExactKeys(observation.location, ["part", "kind", "blockIndex", "tableIndex", "cellIndex"], "candidate-word-source.location-invalid");
  const location = observation.location;
  if (location.part !== "word/document.xml"
      || !["paragraph", "table-cell"].includes(location.kind)
      || !isSafeIntegerBetween(location.blockIndex, 0, 49_999)) {
    fail("candidate-word-source.location-invalid", "The Word location is not bounded or does not refer to the main content.");
  }
  if (location.kind === "paragraph") {
    if (location.tableIndex !== null || location.cellIndex !== null) fail("candidate-word-source.location-invalid", "A paragraph must not claim a table location.");
  } else if (!isSafeIntegerBetween(location.tableIndex, 0, 49_999) || !isSafeIntegerBetween(location.cellIndex, 0, 49_999)) {
    fail("candidate-word-source.location-invalid", "A table location requires bounded table and cell indexes.");
  }

  if (observation.classification === "rejected") {
    if (observation.normalizedAction !== null || observation.diagnosticCodes.length === 0) {
      fail("candidate-word-source.rejection-invalid", "A rejected Word match must remain unnormalized and justified.");
    }
    return;
  }
  if (!isReviewableAction(observation.normalizedAction)
      || observation.normalizedAction !== observation.rawAction.toLowerCase()) {
    fail("candidate-word-source.normalization-invalid", "A Word action was not normalized transparently or in a data-minimizing way.");
  }
  const caseChanged = observation.rawAction !== observation.normalizedAction;
  const hasCaseDiagnostic = observation.diagnosticCodes.includes("word.action-case-normalized-for-index");
  if (caseChanged !== hasCaseDiagnostic) {
    fail("candidate-word-source.normalization-diagnostic-invalid", "A case normalization is not unambiguously diagnosed.");
  }
  if (observation.diagnosticCodes.some(code => code !== "word.action-case-normalized-for-index")) {
    fail("candidate-word-source.classification-diagnostic-invalid", "An accepted Word match contains a contradictory rejection reason.");
  }
  if ((observation.classification === "known") !== knownActions.has(observation.normalizedAction)) {
    fail("candidate-word-source.known-classification-invalid", "The known/candidate classification does not match the bound definition pack.");
  }
}

function validateWordSourceForReview(value) {
  let source;
  try { source = structuredClone(value); }
  catch { fail("candidate-word-source.clone-invalid", "A Word source cannot be copied as a JSON structure."); }
  assertExactKeys(source, [
    "kind", "apiVersion", "documentId", "digest", "format", "authenticity",
    "extraction", "observations", "diagnostics", "safety"
  ], "candidate-word-source.shape-invalid");
  if (source.kind !== "defender-action-word-source" || source.apiVersion !== "1.0.0" || source.format !== "docx") {
    fail("candidate-word-source.contract-invalid", "The extracted Word source does not use a supported local contract.");
  }
  if (!DIGEST_PATTERN.test(source.digest) || !DOCUMENT_ID_PATTERN.test(source.documentId)
      || source.documentId !== `word:${source.digest.slice("sha256:".length, "sha256:".length + 24)}`) {
    fail("candidate-word-source.identity-invalid", "The Word document ID and byte digest are not consistently bound.");
  }
  assertExactKeys(source.authenticity, ["classification", "verified"], "candidate-word-source.authenticity-invalid");
  if (source.authenticity.classification !== "self-attested" || source.authenticity.verified !== false) {
    fail("candidate-word-source.authenticity-invalid", "Word sources must not be presented as externally authenticated.");
  }

  assertExactKeys(source.extraction, [
    "archiveEntryCount", "declaredUncompressedBytes", "paragraphCount", "tableCellCount", "blockCount", "actionObservationCount"
  ], "candidate-word-source.extraction-invalid");
  const extraction = source.extraction;
  if (!isSafeIntegerBetween(extraction.archiveEntryCount, 1, 512)
      || !isSafeIntegerBetween(extraction.declaredUncompressedBytes, 1, 64 * 1024 * 1024)
      || !isSafeIntegerBetween(extraction.paragraphCount, 0, 50_000)
      || !isSafeIntegerBetween(extraction.tableCellCount, 0, 50_000)
      || !isSafeIntegerBetween(extraction.blockCount, 0, 50_000)
      || extraction.blockCount !== extraction.paragraphCount + extraction.tableCellCount
      || !isSafeIntegerBetween(extraction.actionObservationCount, 0, MAX_OBSERVATIONS_PER_DOCUMENT)) {
    fail("candidate-word-source.extraction-invalid", "The bounded DOCX extraction counters are inconsistent.");
  }
  if (!Array.isArray(source.observations) || source.observations.length !== extraction.actionObservationCount) {
    fail("candidate-word-source.observation-count-invalid", "The DOCX observation count does not match the extraction.");
  }
  const knownActions = new Set(DEFENDER_ACTION_DEFINITION_PACK.actions.map(entry => entry.action));
  source.observations.forEach(observation => validateWordObservation(observation, knownActions));
  if (source.observations.some(observation =>
    observation.location.blockIndex >= extraction.blockCount
    || (observation.location.kind === "table-cell" && observation.location.cellIndex >= extraction.tableCellCount))) {
    fail("candidate-word-source.location-invalid", "A Word location lies outside the bound extraction counters.");
  }

  if (!Array.isArray(source.diagnostics) || source.diagnostics.length > 1_000) {
    fail("candidate-word-source.diagnostics-invalid", "The DOCX diagnostics list exceeds its contract.");
  }
  const seenDiagnostics = new Set();
  for (const item of source.diagnostics) {
    const allowedKeys = Object.hasOwn(item || {}, "count") ? ["code", "severity", "message", "count"] : ["code", "severity", "message"];
    assertExactKeys(item, allowedKeys, "candidate-word-source.diagnostics-invalid");
    const expected = WORD_SOURCE_DIAGNOSTICS[item.code];
    if (!expected || item.severity !== expected.severity || item.message !== expected.message
        || seenDiagnostics.has(item.code)
        || (Object.hasOwn(item, "count") && !isSafeIntegerBetween(item.count, 1, 10_000_000))) {
      fail("candidate-word-source.diagnostics-invalid", "A DOCX source diagnostic is unknown, duplicate, or non-deterministic.");
    }
    seenDiagnostics.add(item.code);
  }

  const safetyKeys = [
    "officeExecuted", "macrosExecuted", "externalRelationshipsResolved", "embeddedObjectsExecuted",
    "networkRequestsPerformed", "archiveMembersWrittenToDisk"
  ];
  assertExactKeys(source.safety, safetyKeys, "candidate-word-source.safety-invalid");
  if (safetyKeys.some(key => source.safety[key] !== false)) {
    fail("candidate-word-source.safety-invalid", "A Word source claims executed or resolved active content.");
  }

  source.observations.sort((left, right) =>
    left.location.blockIndex - right.location.blockIndex
    || compareAscii(left.rawAction, right.rawAction)
    || compareAscii(left.classification, right.classification));
  source.diagnostics.sort((left, right) => compareAscii(left.code, right.code));
  return source;
}

function reportBase(report) {
  const { reportId: _reportId, integrity: _integrity, ...base } = report;
  return base;
}

function expectedWorkflowSource(bundleCount, documentCount, hasUnassessedBundleText) {
  if (bundleCount && documentCount) {
    return hasUnassessedBundleText
      ? "unassessed-action-support-bundles-and-microsoft-word-documents"
      : "sanitized-support-bundles-and-microsoft-word-documents";
  }
  if (documentCount) return "microsoft-word-documents";
  return hasUnassessedBundleText ? "unassessed-action-support-bundles" : "sanitized-support-bundles";
}

function expectedPrivacy(hasRawActionText) {
  return hasRawActionText
    ? {
        classification: "untrusted-self-attested-action-metadata",
        directTenantIdentifiersIncluded: "not-assessed",
        entityValuesIncluded: true,
        requestIdsIncluded: false,
        rawErrorsIncluded: false,
        inputPathsIncluded: false,
        rawActionTextIncluded: true
      }
    : {
        classification: "sanitized-action-contract-metadata",
        directTenantIdentifiersIncluded: false,
        entityValuesIncluded: false,
        requestIdsIncluded: false,
        rawErrorsIncluded: false,
        inputPathsIncluded: false,
        rawActionTextIncluded: false
      };
}

function reportSemanticDiagnostics(report, expectedDefinitionPackDigest) {
  const diagnostics = [];
  const add = (code, path) => diagnostics.push({
    severity: "error",
    code,
    path,
    message: "The candidate report violates a deterministic review invariant."
  });
  const expectedPack = {
    id: DEFENDER_ACTION_DEFINITION_PACK.id,
    version: DEFENDER_ACTION_DEFINITION_PACK.version,
    actionCount: DEFENDER_ACTION_DEFINITION_PACK.actions.length,
    digest: expectedDefinitionPackDigest
  };
  if (canonicalizeJson(report.definitionPack) !== canonicalizeJson(expectedPack)) add("candidate-report.definition-pack-binding-invalid", "/definitionPack");

  const sourceById = new Map();
  for (const [index, source] of report.sourceBundles.entries()) {
    if (index > 0 && compareAscii(report.sourceBundles[index - 1].bundleId, source.bundleId) >= 0) add("candidate-report.source-bundle-order-invalid", `/sourceBundles/${index}`);
    if (sourceById.has(source.bundleId)) add("candidate-report.source-bundle-duplicate", `/sourceBundles/${index}/bundleId`);
    sourceById.set(source.bundleId, source);
    if (source.cloud !== "other" && !Object.hasOwn(TENANT_CLOUD_PROFILES, source.cloud)) add("candidate-report.source-cloud-invalid", `/sourceBundles/${index}/cloud`);
    if (source.connector !== "other" && !Object.hasOwn(TENANT_CONNECTOR_PROFILES, source.connector)) add("candidate-report.source-connector-invalid", `/sourceBundles/${index}/connector`);
  }

  const documentById = new Map();
  const expectedDocumentCandidates = new Map();
  let wordRawObservationCount = 0;
  let wordCandidateObservationCount = 0;
  let wordKnownObservationCount = 0;
  let wordRejectedObservationCount = 0;
  for (const [index, source] of report.sourceDocuments.entries()) {
    if (index > 0 && compareAscii(report.sourceDocuments[index - 1].documentId, source.documentId) >= 0) add("candidate-report.source-document-order-invalid", `/sourceDocuments/${index}`);
    if (documentById.has(source.documentId)) add("candidate-report.source-document-duplicate", `/sourceDocuments/${index}/documentId`);
    documentById.set(source.documentId, source);
    try {
      const normalizedSource = validateWordSourceForReview(source);
      if (canonicalizeJson(normalizedSource) !== canonicalizeJson(source)) add("candidate-report.source-document-order-invalid", `/sourceDocuments/${index}`);
    } catch {
      add("candidate-report.source-document-invalid", `/sourceDocuments/${index}`);
    }
    for (const observation of source.observations) {
      wordRawObservationCount += 1;
      if (observation.classification === "candidate") {
        wordCandidateObservationCount += 1;
        const expected = expectedDocumentCandidates.get(observation.normalizedAction) || { documentIds: new Set(), rawActions: new Set() };
        expected.documentIds.add(source.documentId);
        expected.rawActions.add(observation.rawAction);
        expectedDocumentCandidates.set(observation.normalizedAction, expected);
      } else if (observation.classification === "known") wordKnownObservationCount += 1;
      else wordRejectedObservationCount += 1;
    }
  }

  if (report.inputs.validatedBundleCount !== report.inputs.providedBundleCount
      || report.inputs.uniqueBundleCount !== sourceById.size
      || report.inputs.duplicateBundleCount !== report.inputs.validatedBundleCount - sourceById.size
      || report.inputs.validatedDocumentCount !== report.inputs.providedDocumentCount
      || report.inputs.uniqueDocumentCount !== documentById.size
      || report.inputs.duplicateDocumentCount !== report.inputs.validatedDocumentCount - documentById.size) {
    add("candidate-report.input-counts-invalid", "/inputs");
  }

  const observed = report.sourceBundles.map(source => Date.parse(source.observedAt));
  const expectedWindow = observed.length
    ? { first: new Date(Math.min(...observed)).toISOString(), last: new Date(Math.max(...observed)).toISOString() }
    : { first: null, last: null };
  if (canonicalizeJson(report.observationWindow) !== canonicalizeJson(expectedWindow)) add("candidate-report.observation-window-invalid", "/observationWindow");

  const knownActions = new Set(DEFENDER_ACTION_DEFINITION_PACK.actions.map(entry => entry.action));
  const seenActions = new Set();
  let candidateBundleObservations = 0;
  for (const [index, candidate] of report.candidates.entries()) {
    const path = `/candidates/${index}`;
    if (!isReviewableAction(candidate.action)) add("candidate-report.action-format-invalid", `${path}/action`);
    if (knownActions.has(candidate.action)) add("candidate-report.known-action-included", `${path}/action`);
    if (seenActions.has(candidate.action)) add("candidate-report.candidate-duplicate", `${path}/action`);
    seenActions.add(candidate.action);
    if (candidate.evidenceBundleCount !== candidate.sourceBundleIds.length
        || candidate.selfAttestedEvidenceBundleCount !== candidate.evidenceBundleCount
        || candidate.authenticatedEvidenceBundleCount !== 0) {
      add("candidate-report.bundle-evidence-count-invalid", `${path}/evidenceBundleCount`);
    }
    if (candidate.evidenceDocumentCount !== candidate.sourceDocumentIds.length
        || candidate.selfAttestedEvidenceDocumentCount !== candidate.evidenceDocumentCount) {
      add("candidate-report.document-evidence-count-invalid", `${path}/evidenceDocumentCount`);
    }
    if (candidate.sourceBundleIds.length + candidate.sourceDocumentIds.length === 0) add("candidate-report.evidence-missing", path);
    if (canonicalizeJson(candidate.sourceBundleIds) !== canonicalizeJson([...candidate.sourceBundleIds].sort(compareAscii))) {
      add("candidate-report.bundle-evidence-order-invalid", `${path}/sourceBundleIds`);
    }
    candidateBundleObservations += candidate.sourceBundleIds.length;

    const expectedProfiles = new Map();
    for (const [sourceIndex, bundleId] of candidate.sourceBundleIds.entries()) {
      const source = sourceById.get(bundleId);
      if (!source) {
        add("candidate-report.source-reference-unresolved", `${path}/sourceBundleIds/${sourceIndex}`);
        continue;
      }
      const key = `${source.cloud}\u0000${source.connector}`;
      const entry = expectedProfiles.get(key) || { cloud: source.cloud, connector: source.connector, bundleCount: 0 };
      entry.bundleCount += 1;
      expectedProfiles.set(key, entry);
    }
    const expectedProfileList = [...expectedProfiles.values()].sort((left, right) => compareAscii(`${left.cloud}/${left.connector}`, `${right.cloud}/${right.connector}`));
    if (canonicalizeJson(candidate.profiles) !== canonicalizeJson(expectedProfileList)) add("candidate-report.profile-evidence-invalid", `${path}/profiles`);

    const expectedDocumentEvidence = expectedDocumentCandidates.get(candidate.action) || { documentIds: new Set(), rawActions: new Set() };
    const expectedDocumentIds = [...expectedDocumentEvidence.documentIds].sort(compareAscii);
    if (canonicalizeJson(candidate.sourceDocumentIds) !== canonicalizeJson(expectedDocumentIds)) add("candidate-report.document-evidence-invalid", `${path}/sourceDocumentIds`);
    const expectedRawActions = new Set(expectedDocumentEvidence.rawActions);
    if (candidate.sourceBundleIds.length) expectedRawActions.add(candidate.action);
    if (canonicalizeJson(candidate.rawActions) !== canonicalizeJson([...expectedRawActions].sort(compareAscii))) add("candidate-report.raw-action-evidence-invalid", `${path}/rawActions`);
  }
  for (const action of expectedDocumentCandidates.keys()) {
    if (!seenActions.has(action)) add("candidate-report.word-candidate-missing", "/candidates");
  }
  const expectedOrder = [...report.candidates].sort((left, right) =>
    (right.evidenceBundleCount + right.evidenceDocumentCount) - (left.evidenceBundleCount + left.evidenceDocumentCount)
    || compareAscii(left.action, right.action));
  if (canonicalizeJson(report.candidates) !== canonicalizeJson(expectedOrder)) add("candidate-report.candidate-order-invalid", "/candidates");

  const exposedActionObservations = report.sourceBundles.reduce((sum, source) => sum + source.exposedUnknownActionCount, 0);
  const redactedActionObservations = report.sourceBundles.reduce((sum, source) => sum + source.redactedUnknownActionCount, 0);
  const expectedSummary = {
    unknownActionObservations: exposedActionObservations + redactedActionObservations,
    exposedActionObservations,
    redactedActionObservations,
    knownActionObservationsExcluded: exposedActionObservations - candidateBundleObservations,
    candidateActionObservations: candidateBundleObservations,
    candidateCount: report.candidates.length,
    authenticatedBundleCount: 0,
    selfAttestedBundleCount: sourceById.size,
    selfAttestedDocumentCount: documentById.size,
    wordRawObservationCount,
    wordCandidateObservationCount,
    wordKnownObservationCount,
    wordRejectedObservationCount
  };
  if (expectedSummary.knownActionObservationsExcluded < 0 || canonicalizeJson(report.summary) !== canonicalizeJson(expectedSummary)) add("candidate-report.summary-invalid", "/summary");

  const hasUnassessedBundleText = report.sourceBundles.some(source => source.exposedUnknownActionCount > 0);
  const hasRawActionText = documentById.size > 0 || report.candidates.some(candidate => candidate.rawActions.length > 0);
  const expectedSource = expectedWorkflowSource(sourceById.size, documentById.size, hasUnassessedBundleText);
  if (report.workflow.source !== expectedSource) add("candidate-report.workflow-source-invalid", "/workflow/source");
  if (canonicalizeJson(report.privacy) !== canonicalizeJson(expectedPrivacy(hasRawActionText))) add("candidate-report.privacy-claim-invalid", "/privacy");
  return diagnostics;
}

/** Verifies schema, deterministic semantics and RFC8785/SHA-256 integrity. */
export async function verifyDefenderActionCandidateReportIntegrity(report, { sha256 } = {}) {
  try {
    assertSha256(sha256);
    const document = structuredClone(report);
    if (!validateCandidateReportSchema(document)) {
      return { valid: false, diagnostics: schemaDiagnostics(validateCandidateReportSchema, "candidate-report") };
    }
    const expectedDigest = await sha256Canonical(reportBase(document), sha256, { maxDepth: 64, maxNodes: 5_000_000 });
    const expectedReportId = `candidate-report:${expectedDigest.slice("sha256:".length, "sha256:".length + 24)}`;
    if (document.integrity.digest !== expectedDigest || document.reportId !== expectedReportId) {
      return {
        valid: false,
        diagnostics: [{
          severity: "error",
          code: "candidate-report.integrity-invalid",
          path: "/integrity/digest",
          message: "The integrity binding of the candidate report is invalid."
        }]
      };
    }
    const definitionPackDigest = await sha256Canonical(DEFENDER_ACTION_DEFINITION_PACK, sha256, { maxDepth: 64, maxNodes: 100_000 });
    const semanticDiagnostics = reportSemanticDiagnostics(document, definitionPackDigest);
    return semanticDiagnostics.length ? { valid: false, diagnostics: semanticDiagnostics } : { valid: true, diagnostics: [] };
  } catch (error) {
    return {
      valid: false,
      diagnostics: [{
        severity: "error",
        code: error?.code || "candidate-report.verification-failed",
        path: error?.path || "/",
        message: error?.message || "The candidate report could not be verified."
      }]
    };
  }
}

/**
 * Aggregates support bundles and locally extracted, untrusted Word
 * observations. Exact action text is always marked privacy-not-assessed. It
 * creates review evidence only and never mutates the pack.
 */
export async function createDefenderActionCandidateReport({ bundles = [], wordSources = [], sha256 } = {}) {
  assertSha256(sha256);
  if (!Array.isArray(bundles) || bundles.length > MAX_SOURCES) fail("candidate-report.bundles-invalid", `At most ${MAX_SOURCES} support bundles are allowed.`);
  if (!Array.isArray(wordSources) || wordSources.length > MAX_SOURCES) fail("candidate-report.word-sources-invalid", `At most ${MAX_SOURCES} Word sources are allowed.`);
  if (bundles.length + wordSources.length > MAX_SOURCES) fail("candidate-report.sources-invalid", `At most ${MAX_SOURCES} support bundles and Word sources combined are allowed.`);
  if (bundles.length + wordSources.length === 0) fail("candidate-report.sources-required", "At least one support bundle or Word document is required.");

  const validatedBundles = [];
  let totalActionObservations = 0;
  for (const bundle of bundles) {
    const result = await validateSupportBundleForReview(bundle, sha256);
    totalActionObservations += result.document.unknownActions.exposed.length;
    if (totalActionObservations > MAX_TOTAL_ACTION_OBSERVATIONS) fail("candidate-report.action-limit", `The inputs exceed the limit of ${MAX_TOTAL_ACTION_OBSERVATIONS} action observations.`);
    validatedBundles.push(result);
  }
  const validatedDocuments = wordSources.map(source => {
    const validated = validateWordSourceForReview(source);
    totalActionObservations += validated.observations.length;
    if (totalActionObservations > MAX_TOTAL_ACTION_OBSERVATIONS) fail("candidate-report.action-limit", `The inputs exceed the limit of ${MAX_TOTAL_ACTION_OBSERVATIONS} action observations.`);
    return validated;
  });

  const uniqueBundlesByDigest = new Map();
  const bundleIdDigests = new Map();
  for (const item of validatedBundles) {
    const existingDigest = bundleIdDigests.get(item.document.bundleId);
    if (existingDigest && existingDigest !== item.digest) fail("candidate-report.bundle-id-collision", "Multiple support bundles use the same bundle ID with different integrity.");
    bundleIdDigests.set(item.document.bundleId, item.digest);
    if (!uniqueBundlesByDigest.has(item.digest)) uniqueBundlesByDigest.set(item.digest, item);
  }
  const uniqueBundles = [...uniqueBundlesByDigest.values()].sort((left, right) => compareAscii(left.document.bundleId, right.document.bundleId));

  const uniqueDocumentsByDigest = new Map();
  const documentIdDigests = new Map();
  for (const source of validatedDocuments) {
    const existingDigest = documentIdDigests.get(source.documentId);
    if (existingDigest && existingDigest !== source.digest) fail("candidate-report.document-id-collision", "Multiple Word sources use the same document ID with different digests.");
    documentIdDigests.set(source.documentId, source.digest);
    const existing = uniqueDocumentsByDigest.get(source.digest);
    if (existing && canonicalizeJson(existing) !== canonicalizeJson(source)) fail("candidate-report.document-digest-collision", "Multiple Word sources claim the same byte digest with different extractions.");
    if (!existing) uniqueDocumentsByDigest.set(source.digest, source);
  }
  const uniqueDocuments = [...uniqueDocumentsByDigest.values()].sort((left, right) => compareAscii(left.documentId, right.documentId));

  const definitionPackDigest = await sha256Canonical(DEFENDER_ACTION_DEFINITION_PACK, sha256, { maxDepth: 64, maxNodes: 100_000 });
  const knownActions = new Set(DEFENDER_ACTION_DEFINITION_PACK.actions.map(entry => entry.action));
  const candidates = new Map();
  const candidateFor = action => {
    const candidate = candidates.get(action) || {
      action,
      bundleIds: new Set(),
      documentIds: new Set(),
      profiles: new Map(),
      rawActions: new Set()
    };
    candidates.set(action, candidate);
    return candidate;
  };

  let unknownActionObservations = 0;
  let exposedActionObservations = 0;
  let redactedActionObservations = 0;
  let knownActionObservationsExcluded = 0;
  for (const item of uniqueBundles) {
    const bundle = item.document;
    unknownActionObservations += bundle.unknownActions.count;
    exposedActionObservations += bundle.unknownActions.exposed.length;
    redactedActionObservations += bundle.unknownActions.redactedCount;
    for (const action of bundle.unknownActions.exposed) {
      if (knownActions.has(action)) {
        knownActionObservationsExcluded += 1;
        continue;
      }
      const candidate = candidateFor(action);
      candidate.bundleIds.add(bundle.bundleId);
      candidate.rawActions.add(action);
      const profileKey = `${item.cloud}\u0000${item.connector}`;
      const profile = candidate.profiles.get(profileKey) || { cloud: item.cloud, connector: item.connector, bundleCount: 0 };
      profile.bundleCount += 1;
      candidate.profiles.set(profileKey, profile);
    }
  }

  let wordRawObservationCount = 0;
  let wordCandidateObservationCount = 0;
  let wordKnownObservationCount = 0;
  let wordRejectedObservationCount = 0;
  for (const source of uniqueDocuments) {
    for (const observation of source.observations) {
      wordRawObservationCount += 1;
      if (observation.classification === "candidate") {
        wordCandidateObservationCount += 1;
        const candidate = candidateFor(observation.normalizedAction);
        candidate.documentIds.add(source.documentId);
        candidate.rawActions.add(observation.rawAction);
      } else if (observation.classification === "known") wordKnownObservationCount += 1;
      else wordRejectedObservationCount += 1;
    }
  }
  if (candidates.size > MAX_UNIQUE_CANDIDATES) fail("candidate-report.candidate-limit", `The report exceeds the limit of ${MAX_UNIQUE_CANDIDATES} unique candidates.`);
  if ([...candidates.values()].some(candidate => candidate.rawActions.size > MAX_RAW_ACTION_VARIANTS_PER_CANDIDATE)) {
    fail("candidate-report.raw-action-variant-limit", `A candidate exceeds the limit of ${MAX_RAW_ACTION_VARIANTS_PER_CANDIDATE} raw spelling variants.`);
  }

  const candidateList = [...candidates.values()].map(candidate => ({
    action: candidate.action,
    evidenceBundleCount: candidate.bundleIds.size,
    authenticatedEvidenceBundleCount: 0,
    selfAttestedEvidenceBundleCount: candidate.bundleIds.size,
    evidenceDocumentCount: candidate.documentIds.size,
    selfAttestedEvidenceDocumentCount: candidate.documentIds.size,
    sourceBundleIds: [...candidate.bundleIds].sort(compareAscii),
    sourceDocumentIds: [...candidate.documentIds].sort(compareAscii),
    profiles: [...candidate.profiles.values()].sort((left, right) => compareAscii(`${left.cloud}/${left.connector}`, `${right.cloud}/${right.connector}`)),
    rawActions: [...candidate.rawActions].sort(compareAscii),
    reviewState: "manual-review-required"
  })).sort((left, right) =>
    (right.evidenceBundleCount + right.evidenceDocumentCount) - (left.evidenceBundleCount + left.evidenceDocumentCount)
    || compareAscii(left.action, right.action));

  const observedMilliseconds = uniqueBundles.map(item => Date.parse(item.observedAt));
  const base = {
    kind: "defender-action-candidate-report",
    schemaVersion: DEFENDER_ACTION_CANDIDATE_REPORT_SCHEMA_VERSION,
    definitionPack: {
      id: DEFENDER_ACTION_DEFINITION_PACK.id,
      version: DEFENDER_ACTION_DEFINITION_PACK.version,
      actionCount: DEFENDER_ACTION_DEFINITION_PACK.actions.length,
      digest: definitionPackDigest
    },
    inputs: {
      providedBundleCount: bundles.length,
      validatedBundleCount: validatedBundles.length,
      uniqueBundleCount: uniqueBundles.length,
      duplicateBundleCount: validatedBundles.length - uniqueBundles.length,
      providedDocumentCount: wordSources.length,
      validatedDocumentCount: validatedDocuments.length,
      uniqueDocumentCount: uniqueDocuments.length,
      duplicateDocumentCount: validatedDocuments.length - uniqueDocuments.length
    },
    observationWindow: observedMilliseconds.length
      ? {
          first: new Date(Math.min(...observedMilliseconds)).toISOString(),
          last: new Date(Math.max(...observedMilliseconds)).toISOString()
        }
      : { first: null, last: null },
    sourceBundles: uniqueBundles.map(item => ({
      bundleId: item.document.bundleId,
      digest: item.digest,
      observedAt: item.observedAt,
      cloud: item.cloud,
      connector: item.connector,
      maturity: item.document.profile.maturity,
      supportMatrixVersion: item.supportMatrixVersion,
      definitionPackVersion: item.definitionPackVersion,
      authenticity: { classification: "self-attested", verified: false },
      exposedUnknownActionCount: item.document.unknownActions.exposed.length,
      redactedUnknownActionCount: item.document.unknownActions.redactedCount
    })),
    sourceDocuments: uniqueDocuments,
    summary: {
      unknownActionObservations,
      exposedActionObservations,
      redactedActionObservations,
      knownActionObservationsExcluded,
      candidateActionObservations: exposedActionObservations - knownActionObservationsExcluded,
      candidateCount: candidateList.length,
      authenticatedBundleCount: 0,
      selfAttestedBundleCount: uniqueBundles.length,
      selfAttestedDocumentCount: uniqueDocuments.length,
      wordRawObservationCount,
      wordCandidateObservationCount,
      wordKnownObservationCount,
      wordRejectedObservationCount
    },
    candidates: candidateList,
    workflow: {
      mode: "read-only-candidate-review",
      source: expectedWorkflowSource(
        uniqueBundles.length,
        uniqueDocuments.length,
        uniqueBundles.some(item => item.document.unknownActions.exposed.length > 0)
      ),
      inputAuthenticity: "self-attested-not-verified",
      evidenceCountsAreTrustScores: false,
      reviewDecision: "manual-primary-source-review-required",
      grantsInferred: false,
      definitionPackMutationPerformed: false,
      tenantConnectionUsed: false,
      networkRequestsPerformed: false
    },
    privacy: expectedPrivacy(uniqueDocuments.length > 0 || candidateList.some(candidate => candidate.rawActions.length > 0))
  };

  const digest = await sha256Canonical(base, sha256, { maxDepth: 64, maxNodes: 5_000_000 });
  const report = {
    ...base,
    reportId: `candidate-report:${digest.slice("sha256:".length, "sha256:".length + 24)}`,
    integrity: {
      algorithm: "SHA-256",
      canonicalization: "RFC8785",
      profile: "defender-action-candidate-report-base-v2",
      digest
    }
  };
  if (!validateCandidateReportSchema(report)) {
    throw new DefenderActionCandidateReportError(
      "candidate-report.internal-schema-invalid",
      "The generated candidate report violates its own contract.",
      schemaDiagnostics(validateCandidateReportSchema, "candidate-report")
    );
  }
  const semanticDiagnostics = reportSemanticDiagnostics(report, definitionPackDigest);
  if (semanticDiagnostics.length) {
    throw new DefenderActionCandidateReportError(
      "candidate-report.internal-semantics-invalid",
      "The generated candidate report violates its review invariants.",
      semanticDiagnostics
    );
  }
  return report;
}

export default createDefenderActionCandidateReport;

import { validateProjectSemantics as defaultValidateProjectSemantics } from "../domain/project-semantics.mjs";
import { hasSourceStatement, sourceCaptureTime, SOURCE_STATEMENT_BASIS, statesOnlySaveTime } from "../domain/source-statement.mjs";
import { validateTenantSnapshotSemantics as defaultValidateTenantSnapshotSemantics } from "../domain/tenant-snapshot-semantics.mjs";
import {
  classifyImportDocument as defaultClassifyImportDocument,
  IMPORT_DOCUMENT_CONTRACTS,
  PROJECT_IMPORT_KIND
} from "../infrastructure/importers/import-classification.mjs";
import { parseJsonRejectingDuplicateKeys as defaultParseJson } from "../infrastructure/importers/strict-json.mjs";

export const IMPORT_TEXT_ASSESSMENT_API_VERSION = "1.0.0";

// Largest file the browser import reads. Every project the local storage can
// hold must stay readable as an exported file, and the version storage, the
// read-only service client and the evidence check stop at 32 MB as well.
export const IMPORT_FILE_MAX_BYTES = 32 * 1024 * 1024;

// The checksum and the project storage process at most this many JSON values.
// Checking while parsing rejects larger files before they fill the memory.
export const IMPORT_MAX_VALUES = 1_000_000;

export const IMPORT_TRUST_DIMENSIONS = Object.freeze([
  "schema",
  "semantics",
  "integrity",
  "completeness",
  "authority",
  "freshness"
]);

export const IMPORT_TRUST_STATUS = Object.freeze({
  PASS: "pass",
  FAIL: "fail",
  UNVERIFIED: "unverified",
  NOT_APPLICABLE: "not-applicable"
});

const PROJECT_COLLECTIONS = Object.freeze([
  "principals",
  "roles",
  "deviceGroups",
  "importedEntraRoles"
]);
const SEVERITY_ORDER = Object.freeze({ error: 0, warning: 1, info: 2 });
const DEFAULT_MAX_FUTURE_SKEW_MS = 5 * 60 * 1000;

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const compareText = (left, right) => left < right ? -1 : left > right ? 1 : 0;

function compareDiagnostics(left, right) {
  return (SEVERITY_ORDER[left.severity] ?? 9) - (SEVERITY_ORDER[right.severity] ?? 9)
    || compareText(left.phase || "", right.phase || "")
    || compareText(left.path || "", right.path || "")
    || compareText(left.code || "", right.code || "")
    || compareText(left.message || "", right.message || "");
}

function normalizeDiagnostic(diagnostic, fallbackPhase, fallbackCode = "validation.failed") {
  const value = asRecord(diagnostic) || {};
  const normalized = {
    severity: ["error", "warning", "info"].includes(value.severity) ? value.severity : "error",
    phase: typeof value.phase === "string" && value.phase ? value.phase : fallbackPhase,
    code: typeof value.code === "string" && value.code ? value.code : fallbackCode,
    path: typeof value.path === "string" ? value.path : typeof value.instancePath === "string" ? value.instancePath : "",
    message: typeof value.message === "string" && value.message ? value.message : "The trust check of the data import failed."
  };
  if (value.details !== undefined) normalized.details = value.details;
  else if (value.params !== undefined) normalized.details = value.params;
  return normalized;
}

function normalizeDiagnostics(values, phase, fallbackCode) {
  return Array.isArray(values)
    ? values.map(value => normalizeDiagnostic(value, phase, fallbackCode))
    : [];
}

function schemaTrust(schema) {
  if (schema?.valid === true) return { status: IMPORT_TRUST_STATUS.PASS, valid: true };
  if (schema?.valid === false) return { status: IMPORT_TRUST_STATUS.FAIL, valid: false };
  return { status: IMPORT_TRUST_STATUS.UNVERIFIED, valid: null };
}

function semanticsTrust(semantics) {
  if (semantics?.valid === true) return { status: IMPORT_TRUST_STATUS.PASS, valid: true };
  if (semantics?.valid === false) return { status: IMPORT_TRUST_STATUS.FAIL, valid: false };
  return { status: IMPORT_TRUST_STATUS.UNVERIFIED, valid: null };
}

function emptyTrust(reasonCode = "not-assessed") {
  return {
    schema: { status: IMPORT_TRUST_STATUS.UNVERIFIED, valid: null },
    semantics: { status: IMPORT_TRUST_STATUS.UNVERIFIED, valid: null },
    integrity: {
      status: IMPORT_TRUST_STATUS.UNVERIFIED,
      valid: null,
      contentHash: IMPORT_TRUST_STATUS.UNVERIFIED,
      authenticity: IMPORT_TRUST_STATUS.UNVERIFIED,
      trusted: false
    },
    completeness: { status: IMPORT_TRUST_STATUS.UNVERIFIED, complete: null },
    authority: {
      status: IMPORT_TRUST_STATUS.FAIL,
      eligible: false,
      externallyTrusted: false,
      deletionAuthoritative: false,
      candidateCollections: [],
      reasonCodes: [reasonCode]
    },
    freshness: {
      status: IMPORT_TRUST_STATUS.UNVERIFIED,
      fresh: null,
      timestamp: null,
      ageMs: null,
      maxAgeMs: null,
      reasonCodes: [reasonCode]
    }
  };
}

function createResult({
  contract,
  valid,
  diagnostics,
  document,
  schema,
  semantics,
  trust,
  authoritative = false,
  authoritativeCollections = []
}) {
  return {
    apiVersion: IMPORT_TEXT_ASSESSMENT_API_VERSION,
    contract,
    valid: valid === true,
    authoritative: authoritative === true,
    authoritativeCollections: authoritative === true ? [...authoritativeCollections] : [],
    diagnostics: [...diagnostics].sort(compareDiagnostics),
    document,
    schema: schema ?? null,
    semantics: semantics ?? null,
    trust
  };
}

function parseFailure(error) {
  return createResult({
    contract: "unclassified",
    valid: false,
    authoritative: false,
    authoritativeCollections: [],
    diagnostics: [{
      severity: "error",
      phase: "parse",
      code: error?.code || "json.parse",
      path: typeof error?.path === "string" ? error.path : "",
      message: error?.message || "The JSON structure could not be read safely."
    }],
    document: null,
    schema: null,
    semantics: null,
    trust: emptyTrust("parse-failed")
  });
}

function assessmentFailure(contract, document, error) {
  return createResult({
    contract,
    valid: false,
    authoritative: false,
    authoritativeCollections: [],
    diagnostics: [{
      severity: "error",
      phase: "assessment",
      code: error?.code || "assessment.failed",
      path: "",
      message: error?.message || "The assessment of the data import failed."
    }],
    document,
    schema: null,
    semantics: null,
    trust: emptyTrust("assessment-failed")
  });
}

function resolveNow(options, clock) {
  const candidate = options.now === undefined ? clock() : options.now;
  const value = candidate instanceof Date ? candidate.getTime() : Number(candidate);
  if (!Number.isFinite(value)) throw new TypeError("The review time of the data import must be a date or a finite time value in milliseconds.");
  return value;
}

function assessFreshness(timestampValue, options, diagnostics, path, declaredStale = false) {
  const timestamp = typeof timestampValue === "string" ? timestampValue : null;
  const parsedTimestamp = timestamp === null ? Number.NaN : Date.parse(timestamp);
  const maxAgeMs = options.maxAgeMs;
  const maxFutureSkewMs = options.maxFutureSkewMs ?? DEFAULT_MAX_FUTURE_SKEW_MS;
  const reasonCodes = [];

  if (declaredStale) reasonCodes.push("document-declared-stale");
  if (timestamp === null) reasonCodes.push("timestamp-unavailable");
  else if (!Number.isFinite(parsedTimestamp)) reasonCodes.push("timestamp-invalid");
  if (!Number.isSafeInteger(maxFutureSkewMs) || maxFutureSkewMs < 0) reasonCodes.push("invalid-future-skew-policy");
  if (maxAgeMs !== undefined && (!Number.isSafeInteger(maxAgeMs) || maxAgeMs < 0)) reasonCodes.push("invalid-max-age-policy");

  if (reasonCodes.includes("timestamp-invalid")) {
    diagnostics.push({
      severity: "warning",
      phase: "freshness",
      code: "freshness.invalid-timestamp",
      path,
      message: "The import timestamp cannot be evaluated by the verification clock"
    });
  }
  if (reasonCodes.includes("invalid-future-skew-policy") || reasonCodes.includes("invalid-max-age-policy")) {
    diagnostics.push({
      severity: "error",
      phase: "freshness",
      code: "freshness.invalid-policy",
      path: "",
      message: "The timeliness limits must be non-negative integers that can be represented safely."
    });
  }

  let ageMs = null;
  if (Number.isFinite(parsedTimestamp)) ageMs = options.nowMs - parsedTimestamp;
  if (Number.isFinite(parsedTimestamp)
      && Number.isSafeInteger(maxFutureSkewMs)
      && maxFutureSkewMs >= 0
      && parsedTimestamp > options.nowMs + maxFutureSkewMs) {
    reasonCodes.push("timestamp-in-future");
  }
  if (Number.isFinite(parsedTimestamp)
      && Number.isSafeInteger(maxAgeMs)
      && maxAgeMs >= 0
      && ageMs > maxAgeMs) {
    reasonCodes.push("maximum-age-exceeded");
  }
  if (maxAgeMs === undefined) reasonCodes.push("maximum-age-not-configured");

  const failed = reasonCodes.some(code => [
    "document-declared-stale",
    "timestamp-invalid",
    "invalid-future-skew-policy",
    "invalid-max-age-policy",
    "timestamp-in-future",
    "maximum-age-exceeded"
  ].includes(code));
  const passed = !failed && timestamp !== null && maxAgeMs !== undefined;
  return {
    status: failed ? IMPORT_TRUST_STATUS.FAIL : passed ? IMPORT_TRUST_STATUS.PASS : IMPORT_TRUST_STATUS.UNVERIFIED,
    fresh: failed ? false : passed ? true : null,
    timestamp,
    ageMs,
    maxAgeMs: Number.isSafeInteger(maxAgeMs) && maxAgeMs >= 0 ? maxAgeMs : null,
    reasonCodes: [...new Set(reasonCodes)].sort()
  };
}

function projectCompleteness(project) {
  const complete = Boolean(asRecord(project) && PROJECT_COLLECTIONS.every(collection => Array.isArray(project[collection])));
  return {
    status: complete ? IMPORT_TRUST_STATUS.PASS : IMPORT_TRUST_STATUS.FAIL,
    complete,
    requiredCollections: [...PROJECT_COLLECTIONS],
    presentCollections: asRecord(project)
      ? PROJECT_COLLECTIONS.filter(collection => Array.isArray(project[collection]))
      : []
  };
}

// A CSV names no source, and data that came from a tenant are only as complete
// as their source said. The file itself proves neither.
function importedProjectCompleteness(project, isCsv) {
  const contents = projectCompleteness(project);
  if (contents.complete !== true || !isCsv && !hasSourceStatement(project.sync)) return contents;
  const stated = isCsv || statesOnlySaveTime(project.sync.trust) ? null : asRecord(project.sync.trust?.completeness);
  if (Object.values(IMPORT_TRUST_STATUS).includes(stated?.status)) return structuredClone(stated);
  return {
    status: IMPORT_TRUST_STATUS.UNVERIFIED,
    complete: null,
    presentCollections: contents.presentCollections,
    reasonCodes: ["source-states-no-completeness"]
  };
}

function snapshotCompleteness(snapshot) {
  const status = typeof snapshot?.status === "string" ? snapshot.status : null;
  if (status === "complete") {
    return { status: IMPORT_TRUST_STATUS.PASS, complete: true, declaredStatus: status };
  }
  if (status !== null) {
    return { status: IMPORT_TRUST_STATUS.FAIL, complete: false, declaredStatus: status };
  }
  return { status: IMPORT_TRUST_STATUS.UNVERIFIED, complete: null, declaredStatus: null };
}

function createAuthorityTrust({ eligible, candidateCollections, externallyTrusted, requested, semanticReasonCodes = [] }) {
  const deletionAuthoritative = eligible === true && externallyTrusted === true && requested === true;
  const reasonCodes = [...semanticReasonCodes];
  if (!eligible) reasonCodes.push("semantic-authority-ineligible");
  if (!externallyTrusted) reasonCodes.push("external-trust-required");
  if (!requested) reasonCodes.push("deletion-authority-not-requested");
  return {
    status: deletionAuthoritative ? IMPORT_TRUST_STATUS.PASS : IMPORT_TRUST_STATUS.FAIL,
    eligible: eligible === true,
    externallyTrusted: externallyTrusted === true,
    deletionAuthoritative,
    candidateCollections: eligible ? [...candidateCollections] : [],
    reasonCodes: [...new Set(reasonCodes)].sort()
  };
}

function notApplicableIntegrity() {
  return {
    status: IMPORT_TRUST_STATUS.NOT_APPLICABLE,
    valid: null,
    contentHash: IMPORT_TRUST_STATUS.NOT_APPLICABLE,
    authenticity: IMPORT_TRUST_STATUS.NOT_APPLICABLE,
    trusted: false
  };
}

function unverifiedSnapshotIntegrity(reasonCode) {
  return {
    status: IMPORT_TRUST_STATUS.UNVERIFIED,
    valid: null,
    contentHash: IMPORT_TRUST_STATUS.UNVERIFIED,
    authenticity: IMPORT_TRUST_STATUS.UNVERIFIED,
    trusted: false,
    reasonCodes: [reasonCode]
  };
}

function addSchemaDiagnostics(diagnostics, schema) {
  // One entry per invalid record: too many for the arguments of a single push.
  for (const item of normalizeDiagnostics(schema?.errors, "schema", "schema.invalid")) diagnostics.push(item);
}

function addSemanticDiagnostics(diagnostics, semantics) {
  for (const item of normalizeDiagnostics(semantics?.diagnostics, "semantics", "semantics.invalid")) diagnostics.push(item);
}

function assertSchemaValidation(schemaValidation) {
  const required = ["validateProject", "validateProjectDocument", "validateTenantSnapshot"];
  if (!asRecord(schemaValidation) || required.some(name => typeof schemaValidation[name] !== "function")) {
    throw new TypeError(`Ajv schema validation injection must provide ${required.join(", ")}`);
  }
}

/**
 * Builds a runtime-neutral import assessment boundary. Ajv, migration, hashing,
 * signature trust and the clock are ports so browser and Node compositions can
 * share one deterministic policy without importing environment-specific code.
 */
export function createImportTextAssessment(configuration = {}) {
  const schemaValidation = configuration.schemaValidation;
  assertSchemaValidation(schemaValidation);
  const parseJson = configuration.parseJson ?? defaultParseJson;
  const classifyImportDocument = configuration.classifyImportDocument ?? defaultClassifyImportDocument;
  const migrateTenantSnapshotDocument = configuration.migrateTenantSnapshotDocument
    ?? (document => ({ migrated: false, document, migrations: [], diagnostics: [] }));
  const validateProjectSemantics = configuration.validateProjectSemantics ?? defaultValidateProjectSemantics;
  const validateTenantSnapshotSemantics = configuration.validateTenantSnapshotSemantics ?? defaultValidateTenantSnapshotSemantics;
  const verifyTenantSnapshotContentHash = configuration.verifyTenantSnapshotContentHash
    ?? configuration.contentHash?.verifyTenantSnapshotContentHash
    ?? null;
  const verifySignedTenantSnapshotEnvelope = configuration.verifySignedTenantSnapshotEnvelope ?? null;
  const clock = configuration.clock ?? Date.now;

  if (typeof parseJson !== "function"
      || typeof classifyImportDocument !== "function"
      || typeof migrateTenantSnapshotDocument !== "function"
      || typeof validateProjectSemantics !== "function"
      || typeof validateTenantSnapshotSemantics !== "function"
      || (verifyTenantSnapshotContentHash !== null && typeof verifyTenantSnapshotContentHash !== "function")
      || (verifySignedTenantSnapshotEnvelope !== null && typeof verifySignedTenantSnapshotEnvelope !== "function")
      || typeof clock !== "function") {
    throw new TypeError("The dependencies of the data import must be callable functions.");
  }

  async function assessProject(document, contract, options) {
    const diagnostics = [];
    const project = contract === IMPORT_DOCUMENT_CONTRACTS.APP_SEED
      ? document?.model
      : document?.kind === PROJECT_IMPORT_KIND
        ? document?.project
        : document;
    const schema = contract === IMPORT_DOCUMENT_CONTRACTS.APP_SEED
      ? schemaValidation.validateProject(project)
      : schemaValidation.validateProjectDocument(document);
    const semantics = validateProjectSemantics(project);
    addSchemaDiagnostics(diagnostics, schema);
    addSemanticDiagnostics(diagnostics, semantics);

    const authority = createAuthorityTrust({
      eligible: false,
      candidateCollections: [],
      externallyTrusted: false,
      requested: options.allowDeletionAuthority === true,
      semanticReasonCodes: ["project-contract-has-no-deletion-authority"]
    });
    // `exportedAt` says when the file was saved, not when the tenant data were
    // captured. Only the source statement in the project knows the latter.
    const isCsv = document?.sourceFormat === "text/csv";
    const captureTime = isCsv ? null : sourceCaptureTime(project?.sync);
    const freshness = assessFreshness(captureTime, options, diagnostics, "/project/sync/lastUpdatedAt",
      captureTime !== null && ["stale", "failed"].includes(project.sync.status));
    const trust = {
      schema: schemaTrust(schema),
      semantics: semanticsTrust(semantics),
      integrity: notApplicableIntegrity(),
      completeness: importedProjectCompleteness(project, isCsv),
      authority,
      freshness: { ...freshness, basis: SOURCE_STATEMENT_BASIS }
    };
    return createResult({
      contract,
      valid: schema.valid === true && semantics.valid === true,
      authoritative: false,
      authoritativeCollections: [],
      diagnostics,
      document,
      schema,
      semantics,
      trust
    });
  }

  async function assessTenantSnapshot(inputDocument, options) {
    const diagnostics = [];
    const migration = await migrateTenantSnapshotDocument(inputDocument);
    if (!asRecord(migration) || !Object.hasOwn(migration, "document")) {
      throw new TypeError("Converting an older tenant data state must return an object with the technical source field “document”.");
    }
    const document = migration.document;
    diagnostics.push(...normalizeDiagnostics(migration.diagnostics, "migration", "migration.failed"));

    const schema = schemaValidation.validateTenantSnapshot(document);
    addSchemaDiagnostics(diagnostics, schema);
    const semantics = schema.valid === true ? validateTenantSnapshotSemantics(document) : null;
    addSemanticDiagnostics(diagnostics, semantics);

    let integrity = unverifiedSnapshotIntegrity(
      migration.migrated === true ? "migrated-review-only" : "content-hash-verifier-unavailable"
    );
    if (migration.migrated !== true && verifyTenantSnapshotContentHash) {
      let hashValidation;
      try {
        hashValidation = await verifyTenantSnapshotContentHash(document);
      } catch (error) {
        hashValidation = {
          valid: false,
          diagnostics: [{
            severity: "error",
            code: error?.code || "content-hash.verification-failed",
            path: "/contentHash",
            message: error?.message || "The content checksum verification failed."
          }]
        };
      }
      diagnostics.push(...normalizeDiagnostics(hashValidation?.diagnostics, "integrity", "content-hash.invalid"));
      integrity = {
        status: hashValidation?.valid === true ? IMPORT_TRUST_STATUS.PASS : IMPORT_TRUST_STATUS.FAIL,
        valid: hashValidation?.valid === true,
        contentHash: hashValidation?.valid === true ? IMPORT_TRUST_STATUS.PASS : IMPORT_TRUST_STATUS.FAIL,
        authenticity: IMPORT_TRUST_STATUS.UNVERIFIED,
        trusted: false,
        actualHash: hashValidation?.actualHash ?? null,
        expectedHash: hashValidation?.expectedHash ?? null,
        reasonCodes: ["unsigned-document"]
      };
    }

    const eligible = schema.valid === true
      && semantics?.authoritative === true
      && integrity.status !== IMPORT_TRUST_STATUS.FAIL;
    const candidateCollections = eligible ? semantics.authoritativeCollections || [] : [];
    const authority = createAuthorityTrust({
      eligible,
      candidateCollections,
      externallyTrusted: options.externallyTrusted === true,
      requested: options.allowDeletionAuthority === true,
      semanticReasonCodes: semantics?.authority?.reasonCodes || []
    });
    const timestamp = document?.publishedAt ?? document?.capturedAt;
    const trust = {
      schema: schemaTrust(schema),
      semantics: semanticsTrust(semantics),
      integrity,
      completeness: snapshotCompleteness(document),
      authority,
      freshness: assessFreshness(
        timestamp,
        options,
        diagnostics,
        document?.publishedAt !== null && document?.publishedAt !== undefined ? "/publishedAt" : "/capturedAt",
        ["stale", "failed"].includes(document?.status)
      )
    };
    const valid = schema.valid === true
      && semantics?.valid === true
      && integrity.status !== IMPORT_TRUST_STATUS.FAIL;
    return createResult({
      contract: IMPORT_DOCUMENT_CONTRACTS.TENANT_SNAPSHOT,
      valid,
      authoritative: authority.deletionAuthoritative,
      authoritativeCollections: authority.candidateCollections,
      diagnostics,
      document,
      schema,
      semantics,
      trust
    });
  }

  async function assessGraphBundle(document, options) {
    const diagnostics = [{
      severity: "warning",
      phase: "classification",
      code: "graph-bundle.review-only",
      path: "",
      message: "Unchanged Microsoft Graph data is accepted for normalization and review but never establishes deletion authority."
    }];
    const trust = {
      schema: { status: IMPORT_TRUST_STATUS.NOT_APPLICABLE, valid: null },
      semantics: { status: IMPORT_TRUST_STATUS.NOT_APPLICABLE, valid: null },
      integrity: notApplicableIntegrity(),
      completeness: {
        status: IMPORT_TRUST_STATUS.UNVERIFIED,
        complete: null,
        reasonCodes: ["raw-provider-bundle"]
      },
      authority: createAuthorityTrust({
        eligible: false,
        candidateCollections: [],
        externallyTrusted: false,
        requested: options.allowDeletionAuthority === true,
        semanticReasonCodes: ["graph-bundle-review-only"]
      }),
      freshness: assessFreshness(document?.capturedAt, options, diagnostics, "/capturedAt")
    };
    return createResult({
      contract: IMPORT_DOCUMENT_CONTRACTS.GRAPH_BUNDLE,
      valid: true,
      authoritative: false,
      authoritativeCollections: [],
      diagnostics,
      document,
      schema: null,
      semantics: null,
      trust
    });
  }

  async function assessSignedSnapshot(document, options) {
    const diagnostics = [];
    if (!verifySignedTenantSnapshotEnvelope) {
      diagnostics.push({
        severity: "error",
        phase: "authenticity",
        code: "signed-snapshot.external-trust-required",
        path: "/signature/keyId",
        message: "A signed tenant data state must be verified with a public key that has been confirmed as trustworthy externally."
      });
      const trust = emptyTrust("external-signature-verifier-required");
      trust.integrity = {
        status: IMPORT_TRUST_STATUS.FAIL,
        valid: false,
        contentHash: IMPORT_TRUST_STATUS.UNVERIFIED,
        authenticity: IMPORT_TRUST_STATUS.FAIL,
        trusted: false,
        reasonCodes: ["external-signature-verifier-required"]
      };
      trust.completeness = snapshotCompleteness(document?.snapshot);
      trust.freshness = assessFreshness(document?.signedAt, options, diagnostics, "/signedAt");
      return createResult({
        contract: IMPORT_DOCUMENT_CONTRACTS.SIGNED_SNAPSHOT,
        valid: false,
        authoritative: false,
        authoritativeCollections: [],
        diagnostics,
        document,
        schema: null,
        semantics: null,
        trust
      });
    }

    const verificationOptions = {
      ...(asRecord(options.signedVerificationOptions) || {}),
      now: options.nowMs
    };
    if (options.maxAgeMs !== undefined) verificationOptions.maxAgeMs = options.maxAgeMs;
    if (options.maxFutureSkewMs !== undefined) verificationOptions.maxFutureSkewMs = options.maxFutureSkewMs;
    let verification;
    try {
      verification = await verifySignedTenantSnapshotEnvelope(document, verificationOptions);
    } catch (error) {
      verification = {
        valid: false,
        authentic: false,
        trusted: false,
        contentHashValid: false,
        authoritative: false,
        authoritativeCollections: [],
        diagnostics: [{
          severity: "error",
          phase: "authenticity",
          code: error?.code || "signed-snapshot.verification-failed",
          path: "",
          message: error?.message || "The signature verification of the tenant data state failed."
        }]
      };
    }
    diagnostics.push(...normalizeDiagnostics(verification?.diagnostics, "authenticity", "signed-snapshot.invalid"));
    if (verification?.valid !== true && diagnostics.length === 0) {
      diagnostics.push({
        severity: "error",
        phase: "authenticity",
        code: "signed-snapshot.invalid",
        path: "",
        message: "Signed snapshot verification did not establish trust"
      });
    }
    const schema = verification?.schema ?? verification?.snapshotValidation?.schema ?? null;
    const semantics = verification?.snapshotValidation?.semantics ?? null;
    const integrityPassed = verification?.valid === true
      && verification?.authentic === true
      && verification?.trusted === true
      && verification?.contentHashValid === true;
    const integrity = {
      status: integrityPassed ? IMPORT_TRUST_STATUS.PASS : IMPORT_TRUST_STATUS.FAIL,
      valid: integrityPassed,
      contentHash: verification?.contentHashValid === true ? IMPORT_TRUST_STATUS.PASS : IMPORT_TRUST_STATUS.FAIL,
      authenticity: verification?.authentic === true ? IMPORT_TRUST_STATUS.PASS : IMPORT_TRUST_STATUS.FAIL,
      trusted: verification?.trusted === true,
      reasonCodes: integrityPassed ? [] : ["signature-or-trust-verification-failed"]
    };
    const externallyTrusted = verification?.authentic === true && verification?.trusted === true;
    const authority = createAuthorityTrust({
      eligible: verification?.valid === true && verification?.authoritative === true,
      candidateCollections: verification?.authoritativeCollections || [],
      externallyTrusted,
      requested: options.allowDeletionAuthority === true,
      semanticReasonCodes: verification?.snapshotValidation?.semantics?.authority?.reasonCodes || []
    });
    const trust = {
      schema: schemaTrust(schema),
      semantics: semanticsTrust(semantics),
      integrity,
      completeness: snapshotCompleteness(document?.snapshot),
      authority,
      freshness: assessFreshness(document?.signedAt, options, diagnostics, "/signedAt")
    };
    return createResult({
      contract: IMPORT_DOCUMENT_CONTRACTS.SIGNED_SNAPSHOT,
      valid: integrityPassed,
      authoritative: authority.deletionAuthoritative,
      authoritativeCollections: authority.candidateCollections,
      diagnostics,
      document,
      schema,
      semantics,
      trust
    });
  }

  async function assessImportDocument(document, assessmentOptions = {}) {
    let contract = "unclassified";
    try {
      contract = classifyImportDocument(document);
      const nowMs = resolveNow(assessmentOptions, clock);
      const options = { ...assessmentOptions, nowMs };
      if (contract === IMPORT_DOCUMENT_CONTRACTS.TENANT_SNAPSHOT) {
        return await assessTenantSnapshot(document, options);
      }
      if (contract === IMPORT_DOCUMENT_CONTRACTS.GRAPH_BUNDLE) {
        return await assessGraphBundle(document, options);
      }
      if (contract === IMPORT_DOCUMENT_CONTRACTS.SIGNED_SNAPSHOT) {
        return await assessSignedSnapshot(document, options);
      }
      if ([IMPORT_DOCUMENT_CONTRACTS.PROJECT, IMPORT_DOCUMENT_CONTRACTS.APP_SEED].includes(contract)) {
        return await assessProject(document, contract, options);
      }
      throw new TypeError(`Unsupported import contract ${String(contract)}`);
    } catch (error) {
      return assessmentFailure(contract, document, error);
    }
  }

  async function assessImportText(text, assessmentOptions = {}) {
    let document;
    try {
      document = parseJson(text, { maxValues: IMPORT_MAX_VALUES });
    } catch (error) {
      return parseFailure(error);
    }
    return assessImportDocument(document, assessmentOptions);
  }

  return Object.freeze({ assessImportText, assessImportDocument });
}

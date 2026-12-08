import {
  READ_ONLY_BFF_API_VERSION,
  READ_ONLY_BFF_TRUST_DIMENSIONS
} from "./read-only-bff-query-service.mjs";
import { containsSensitiveMaterial } from "../domain/sensitive-material.mjs";
import { parseJsonRejectingDuplicateKeys } from "../infrastructure/importers/strict-json.mjs";
import { canonicalizeJson } from "../infrastructure/integrity/canonical-json.mjs";

export const READ_ONLY_BFF_BROWSER_CLIENT_API_VERSION = "1.0.0";
export const DEFAULT_READ_ONLY_BFF_BROWSER_MAX_RESPONSE_BYTES = 32 * 1024 * 1024;
export const DEFAULT_READ_ONLY_BFF_BROWSER_TIMEOUT_MS = 15_000;
export const READ_ONLY_BFF_BROWSER_LOCAL_ERROR_CODES = Object.freeze([
  "api-version-unsupported",
  "assessment-parity-mismatch",
  "cache-policy-invalid",
  "content-length-invalid",
  "content-type-invalid",
  "cross-origin-response-rejected",
  "duplicate-json-key",
  "local-assessment-failed",
  "local-assessment-invalid",
  "network-failed",
  "read-only-mode-missing",
  "read-only-service-missing",
  "read-only-service-unavailable",
  "redirect-rejected",
  "request-timeout",
  "response-body-invalid",
  "response-body-too-large",
  "response-contract-invalid",
  "response-headers-invalid",
  "response-invalid",
  "response-json-invalid",
  "response-sensitive-material",
  "snapshot-id-mismatch",
  "snapshot-tenant-mismatch",
  "tenant-mismatch"
]);

const API_PREFIX = "/api/v1";
const CLIENT_OPTION_KEYS = new Set([
  "assessImportDocument",
  "fetchImpl",
  "origin",
  "maxResponseBodyBytes",
  "timeoutMs"
]);
const UUID_PATTERN = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iu;
const CONTENT_HASH_PATTERN = /^sha256:[a-f0-9]{64}$/u;
const REQUEST_ID_PATTERN = /^[a-zA-Z0-9._:-]{1,128}$/u;
const ERROR_CODE_PATTERN = /^[a-z0-9][a-z0-9.-]{0,127}$/u;
const TRUST_STATUS_VALUES = new Set(["pass", "fail", "unverified", "not-applicable"]);
const SNAPSHOT_STATUS_VALUES = new Set(["complete", "partial", "stale", "failed"]);
const SYNC_OUTCOME_VALUES = new Set(["idle", "complete", "partial", "unchanged", "failure"]);
const SYNC_FRESHNESS_VALUES = new Set(["unknown", "fresh", "stale"]);

const encoder = new TextEncoder();
const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;

export class ReadOnlyBffBrowserClientError extends Error {
  constructor(code, message, { status = null, requestId = null } = {}) {
    super(message);
    this.name = "ReadOnlyBffBrowserClientError";
    this.code = code;
    this.status = Number.isSafeInteger(status) ? status : null;
    Object.defineProperty(this, "requestId", {
      value: typeof requestId === "string" && REQUEST_ID_PATTERN.test(requestId) ? requestId : null,
      configurable: false,
      enumerable: true,
      writable: false
    });
  }
}

function fail(code, message, options) {
  throw new ReadOnlyBffBrowserClientError(code, message, options);
}

function assertRecordKeys(value, requiredKeys, path, allowedKeys = requiredKeys) {
  const record = asRecord(value);
  if (!record) fail("response-contract-invalid", `${path} must be an object`);
  const keys = Object.keys(record);
  const allowed = new Set(allowedKeys);
  if (requiredKeys.some(key => !Object.hasOwn(record, key)) || keys.some(key => !allowed.has(key))) {
    fail("response-contract-invalid", `${path} does not match the read-only response contract`);
  }
  return record;
}

function assertString(value, path, { maxLength = 2_048, nullable = false, pattern = null } = {}) {
  if (nullable && value === null) return null;
  if (typeof value !== "string"
      || value.length < 1
      || value.length > maxLength
      || /[\u0000-\u001f\u007f]/u.test(value)
      || (pattern && !pattern.test(value))) {
    fail("response-contract-invalid", `${path} must be a safe string`);
  }
  return value;
}

function assertBoolean(value, path) {
  if (typeof value !== "boolean") fail("response-contract-invalid", `${path} must be a boolean`);
  return value;
}

function assertNullableIso(value, path, { canonical = false, nullable = true } = {}) {
  if (value === null && nullable) return null;
  assertString(value, path, { maxLength: 64 });
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds)
      || (canonical && new Date(milliseconds).toISOString() !== value)) {
    fail("response-contract-invalid", `${path} must be a valid ISO timestamp`);
  }
  return value;
}

function assertNonNegativeInteger(value, path, { nullable = false } = {}) {
  if (nullable && value === null) return null;
  if (!Number.isSafeInteger(value) || value < 0) {
    fail("response-contract-invalid", `${path} must be a non-negative safe integer`);
  }
  return value;
}

function assertStringArray(value, path, { maxItems = 1_000, maxLength = 256 } = {}) {
  if (!Array.isArray(value) || value.length > maxItems) {
    fail("response-contract-invalid", `${path} must be a bounded string array`);
  }
  return value.map((item, index) => assertString(item, `${path}/${index}`, { maxLength }));
}

function normalizeUuid(value, label) {
  if (typeof value !== "string" || value !== value.trim() || !UUID_PATTERN.test(value)) {
    throw new TypeError(`${label} must be a UUID`);
  }
  return value.toLowerCase();
}

function assertUuid(value, path) {
  if (typeof value !== "string" || !UUID_PATTERN.test(value) || value !== value.toLowerCase()) {
    fail("response-contract-invalid", `${path} must be a normalized UUID`);
  }
  return value;
}

function assertStatus(value, path) {
  if (!TRUST_STATUS_VALUES.has(value)) fail("response-contract-invalid", `${path} has an unsupported trust status`);
  return value;
}

function assertReasonCodes(value, path) {
  return assertStringArray(value, path, { maxItems: 1_000, maxLength: 256 });
}

function validateTrust(value, path = "/assessment/trust") {
  const trust = assertRecordKeys(value, READ_ONLY_BFF_TRUST_DIMENSIONS, path);

  const schema = assertRecordKeys(trust.schema, ["status", "valid"], `${path}/schema`);
  assertStatus(schema.status, `${path}/schema/status`);
  if (typeof schema.valid !== "boolean" && schema.valid !== null) {
    fail("response-contract-invalid", `${path}/schema/valid must be boolean or null`);
  }

  const semantics = assertRecordKeys(trust.semantics, ["status", "valid"], `${path}/semantics`);
  assertStatus(semantics.status, `${path}/semantics/status`);
  if (typeof semantics.valid !== "boolean" && semantics.valid !== null) {
    fail("response-contract-invalid", `${path}/semantics/valid must be boolean or null`);
  }

  const integrityRequired = ["status", "valid", "contentHash", "authenticity", "trusted"];
  const integrityAllowed = [...integrityRequired, "actualHash", "expectedHash", "reasonCodes"];
  const integrity = assertRecordKeys(trust.integrity, integrityRequired, `${path}/integrity`, integrityAllowed);
  assertStatus(integrity.status, `${path}/integrity/status`);
  for (const field of ["contentHash", "authenticity"]) assertStatus(integrity[field], `${path}/integrity/${field}`);
  if (typeof integrity.valid !== "boolean" && integrity.valid !== null) {
    fail("response-contract-invalid", `${path}/integrity/valid must be boolean or null`);
  }
  assertBoolean(integrity.trusted, `${path}/integrity/trusted`);
  for (const field of ["actualHash", "expectedHash"]) {
    if (Object.hasOwn(integrity, field) && integrity[field] !== null) {
      assertString(integrity[field], `${path}/integrity/${field}`, { maxLength: 80, pattern: CONTENT_HASH_PATTERN });
    }
  }
  if (Object.hasOwn(integrity, "reasonCodes")) assertReasonCodes(integrity.reasonCodes, `${path}/integrity/reasonCodes`);

  const completeness = assertRecordKeys(
    trust.completeness,
    ["status", "complete", "declaredStatus"],
    `${path}/completeness`
  );
  assertStatus(completeness.status, `${path}/completeness/status`);
  if (typeof completeness.complete !== "boolean" && completeness.complete !== null) {
    fail("response-contract-invalid", `${path}/completeness/complete must be boolean or null`);
  }
  if (completeness.declaredStatus !== null && !SNAPSHOT_STATUS_VALUES.has(completeness.declaredStatus)) {
    fail("response-contract-invalid", `${path}/completeness/declaredStatus is invalid`);
  }

  const authority = assertRecordKeys(
    trust.authority,
    ["status", "eligible", "externallyTrusted", "deletionAuthoritative", "candidateCollections", "reasonCodes"],
    `${path}/authority`
  );
  assertStatus(authority.status, `${path}/authority/status`);
  assertBoolean(authority.eligible, `${path}/authority/eligible`);
  assertBoolean(authority.externallyTrusted, `${path}/authority/externallyTrusted`);
  assertBoolean(authority.deletionAuthoritative, `${path}/authority/deletionAuthoritative`);
  if (authority.externallyTrusted || authority.deletionAuthoritative) {
    fail("response-contract-invalid", "Read-only BFF evidence must never grant external trust or deletion authority");
  }
  assertStringArray(authority.candidateCollections, `${path}/authority/candidateCollections`, {
    maxItems: 128,
    maxLength: 128
  });
  assertReasonCodes(authority.reasonCodes, `${path}/authority/reasonCodes`);

  const freshness = assertRecordKeys(
    trust.freshness,
    ["status", "fresh", "timestamp", "ageMs", "maxAgeMs", "reasonCodes"],
    `${path}/freshness`
  );
  assertStatus(freshness.status, `${path}/freshness/status`);
  if (typeof freshness.fresh !== "boolean" && freshness.fresh !== null) {
    fail("response-contract-invalid", `${path}/freshness/fresh must be boolean or null`);
  }
  assertNullableIso(freshness.timestamp, `${path}/freshness/timestamp`);
  if (freshness.ageMs !== null && !Number.isFinite(freshness.ageMs)) {
    fail("response-contract-invalid", `${path}/freshness/ageMs must be finite or null`);
  }
  assertNonNegativeInteger(freshness.maxAgeMs, `${path}/freshness/maxAgeMs`, { nullable: true });
  assertReasonCodes(freshness.reasonCodes, `${path}/freshness/reasonCodes`);
  return trust;
}

function validateDiagnostic(value, path) {
  const diagnostic = assertRecordKeys(value, ["severity", "phase", "code", "path", "message"], path);
  if (!["error", "warning", "info"].includes(diagnostic.severity)) {
    fail("response-contract-invalid", `${path}/severity is invalid`);
  }
  assertString(diagnostic.phase, `${path}/phase`, { maxLength: 128 });
  assertString(diagnostic.code, `${path}/code`, { maxLength: 256 });
  if (typeof diagnostic.path !== "string" || diagnostic.path.length > 1_024 || /[\u0000-\u001f\u007f]/u.test(diagnostic.path)) {
    fail("response-contract-invalid", `${path}/path is invalid`);
  }
  assertString(diagnostic.message, `${path}/message`, { maxLength: 2_048 });
}

function validatePolicy(value) {
  const policy = assertRecordKeys(
    value,
    ["maxAgeMs", "assessedAt", "externallyTrusted", "allowDeletionAuthority"],
    "/assessment/policy"
  );
  assertNonNegativeInteger(policy.maxAgeMs, "/assessment/policy/maxAgeMs");
  assertNullableIso(policy.assessedAt, "/assessment/policy/assessedAt", { canonical: true, nullable: false });
  if (policy.externallyTrusted !== false || policy.allowDeletionAuthority !== false) {
    fail("response-contract-invalid", "Read-only BFF assessment policy must disable external trust and deletion authority");
  }
  return policy;
}

function validateAssessment(value) {
  const assessment = assertRecordKeys(value, [
    "apiVersion",
    "contract",
    "valid",
    "authoritative",
    "authoritativeCollections",
    "diagnostics",
    "trust",
    "policy"
  ], "/assessment");
  assertString(assessment.apiVersion, "/assessment/apiVersion", { maxLength: 64 });
  if (assessment.contract !== "tenant-snapshot" || assessment.valid !== true || assessment.authoritative !== false) {
    fail("response-contract-invalid", "BFF snapshot assessment is not a valid non-authoritative tenant snapshot");
  }
  if (!Array.isArray(assessment.authoritativeCollections) || assessment.authoritativeCollections.length !== 0) {
    fail("response-contract-invalid", "Read-only BFF assessment cannot expose authoritative deletion collections");
  }
  if (!Array.isArray(assessment.diagnostics) || assessment.diagnostics.length > 1_000) {
    fail("response-contract-invalid", "/assessment/diagnostics must be a bounded array");
  }
  assessment.diagnostics.forEach((diagnostic, index) => validateDiagnostic(diagnostic, `/assessment/diagnostics/${index}`));
  validateTrust(assessment.trust);
  validatePolicy(assessment.policy);
  return assessment;
}

function validateCapabilities(value, { microsoftMethods = false } = {}) {
  const keys = microsoftMethods ? ["tenantWrite", "microsoftMethods"] : ["tenantWrite"];
  const capabilities = assertRecordKeys(value, keys, "/capabilities");
  if (capabilities.tenantWrite !== false) fail("response-contract-invalid", "tenantWrite must remain false");
  if (microsoftMethods
      && (!Array.isArray(capabilities.microsoftMethods)
        || capabilities.microsoftMethods.length !== 1
        || capabilities.microsoftMethods[0] !== "GET")) {
    fail("response-contract-invalid", "The BFF Microsoft method allowlist must contain GET only");
  }
  return capabilities;
}

function validateTenantAccess(value, path = "/tenant") {
  const tenant = assertRecordKeys(value, ["tenantId", "displayName", "roles"], path);
  assertUuid(tenant.tenantId, `${path}/tenantId`);
  if (tenant.displayName !== null) assertString(tenant.displayName, `${path}/displayName`, { maxLength: 256 });
  const roles = assertStringArray(tenant.roles, `${path}/roles`, { maxItems: 256, maxLength: 128 });
  if (new Set(roles).size !== roles.length || roles.some((role, index) => index > 0 && roles[index - 1] > role)) {
    fail("response-contract-invalid", `${path}/roles must be unique and sorted`);
  }
  return tenant;
}

function validateSync(value, path = "/sync") {
  if (value === null) return null;
  const sync = assertRecordKeys(value, [
    "apiVersion",
    "lastOutcome",
    "freshness",
    "consecutiveFailures",
    "lastAttemptAt",
    "lastSuccessfulCollectionAt",
    "lastCompleteAt",
    "freshUntil",
    "nextAttemptAt",
    "lastError"
  ], path);
  if (sync.apiVersion !== null) assertString(sync.apiVersion, `${path}/apiVersion`, { maxLength: 64 });
  if (!SYNC_OUTCOME_VALUES.has(sync.lastOutcome) || !SYNC_FRESHNESS_VALUES.has(sync.freshness)) {
    fail("response-contract-invalid", `${path} contains an unsupported sync state`);
  }
  assertNonNegativeInteger(sync.consecutiveFailures, `${path}/consecutiveFailures`);
  for (const field of ["lastAttemptAt", "lastSuccessfulCollectionAt", "lastCompleteAt", "freshUntil", "nextAttemptAt"]) {
    assertNullableIso(sync[field], `${path}/${field}`);
  }
  if (sync.lastError !== null) {
    const error = assertRecordKeys(sync.lastError, ["code"], `${path}/lastError`);
    assertString(error.code, `${path}/lastError/code`, { maxLength: 256 });
  }
  return sync;
}

function validateSnapshotSummary(value, path) {
  if (value === null) return null;
  const snapshot = assertRecordKeys(
    value,
    ["snapshotId", "capturedAt", "publishedAt", "status", "contentHash", "trust"],
    path
  );
  assertUuid(snapshot.snapshotId, `${path}/snapshotId`);
  assertNullableIso(snapshot.capturedAt, `${path}/capturedAt`, { nullable: false });
  assertNullableIso(snapshot.publishedAt, `${path}/publishedAt`);
  if (!SNAPSHOT_STATUS_VALUES.has(snapshot.status)) fail("response-contract-invalid", `${path}/status is invalid`);
  assertString(snapshot.contentHash, `${path}/contentHash`, { maxLength: 80, pattern: CONTENT_HASH_PATTERN });
  validateTrust(snapshot.trust, `${path}/trust`);
  return snapshot;
}

function validateCommonEnvelope(body) {
  if (body.apiVersion !== READ_ONLY_BFF_API_VERSION) {
    fail("api-version-unsupported", "The read-only BFF API version is not supported");
  }
  assertString(body.requestId, "/requestId", { maxLength: 128, pattern: REQUEST_ID_PATTERN });
}

function safeText(value, maxLength = 256) {
  if (typeof value !== "string") return null;
  const normalized = value.replace(/[\u0000-\u001f\u007f]/gu, " ").trim();
  return normalized ? normalized.slice(0, maxLength) : null;
}

function projectedDiagnostics(diagnostics) {
  if (!Array.isArray(diagnostics)) return [];
  return diagnostics.slice(0, 1_000).map(candidate => {
    const diagnostic = asRecord(candidate) || {};
    return {
      severity: ["error", "warning", "info"].includes(diagnostic.severity) ? diagnostic.severity : "error",
      phase: safeText(diagnostic.phase, 128) || "assessment",
      code: safeText(diagnostic.code, 256) || "assessment.failed",
      path: safeText(diagnostic.path, 1_024) || "",
      message: safeText(diagnostic.message, 2_048) || "Stored evidence assessment failed"
    };
  });
}

function projectLocalAssessment(assessment, policy) {
  return {
    apiVersion: safeText(assessment?.apiVersion, 64),
    contract: safeText(assessment?.contract, 64),
    valid: assessment?.valid === true,
    authoritative: assessment?.authoritative === true,
    authoritativeCollections: Array.isArray(assessment?.authoritativeCollections)
      ? assessment.authoritativeCollections.map(value => safeText(value, 128)).filter(Boolean)
      : [],
    diagnostics: projectedDiagnostics(assessment?.diagnostics),
    trust: structuredClone(assessment?.trust),
    policy: structuredClone(policy)
  };
}

function canonicalEquals(left, right) {
  try {
    return canonicalizeJson(left) === canonicalizeJson(right);
  } catch {
    return false;
  }
}

async function addLocalSnapshotAssessment(body, { assessImportDocument, expectedTenantId, expectedSnapshotId = null }) {
  const assessment = validateAssessment(body.assessment);
  const snapshot = asRecord(body.snapshot);
  if (!snapshot) fail("response-contract-invalid", "/snapshot must be an object");
  let localAssessment;
  try {
    localAssessment = await assessImportDocument(snapshot, {
      maxAgeMs: assessment.policy.maxAgeMs,
      now: Date.parse(assessment.policy.assessedAt),
      externallyTrusted: false,
      allowDeletionAuthority: false
    });
  } catch {
    fail("local-assessment-failed", "The browser could not assess the BFF snapshot safely");
  }
  if (!asRecord(localAssessment)
      || localAssessment.valid !== true
      || localAssessment.contract !== "tenant-snapshot"
      || localAssessment.authoritative !== false
      || !asRecord(localAssessment.document)
      || !canonicalEquals(localAssessment.document, snapshot)
      || containsSensitiveMaterial(localAssessment)) {
    fail("local-assessment-invalid", "The browser rejected the BFF snapshot assessment");
  }
  if (String(localAssessment.document.tenant?.id || "").toLowerCase() !== expectedTenantId) {
    fail("snapshot-tenant-mismatch", "The BFF snapshot belongs to a different tenant");
  }
  if (expectedSnapshotId !== null
      && String(localAssessment.document.snapshotId || "").toLowerCase() !== expectedSnapshotId) {
    fail("snapshot-id-mismatch", "The BFF returned a different snapshot than requested");
  }
  const localProjection = projectLocalAssessment(localAssessment, assessment.policy);
  validateAssessment(localProjection);
  if (!canonicalEquals(localProjection, assessment)) {
    fail("assessment-parity-mismatch", "Browser and BFF assessment results do not match");
  }
  return {
    ...structuredClone(body),
    localAssessment: structuredClone(localAssessment)
  };
}

function validateHealth(body) {
  assertRecordKeys(body, ["apiVersion", "status", "mode", "checkedAt", "capabilities", "requestId"], "/");
  validateCommonEnvelope(body);
  if (body.status !== "ok" || body.mode !== "read-only") fail("response-contract-invalid", "BFF health mode is not read-only");
  assertNullableIso(body.checkedAt, "/checkedAt", { canonical: true, nullable: false });
  validateCapabilities(body.capabilities, { microsoftMethods: true });
  return structuredClone(body);
}

function validateSession(body) {
  assertRecordKeys(body, ["apiVersion", "actor", "tenantAccess", "capabilities", "requestId"], "/");
  validateCommonEnvelope(body);
  const actor = assertRecordKeys(body.actor, ["id", "displayName"], "/actor");
  assertString(actor.id, "/actor/id", { maxLength: 256 });
  if (actor.displayName !== null) assertString(actor.displayName, "/actor/displayName", { maxLength: 256 });
  validateTenantList(body.tenantAccess, "/tenantAccess");
  validateCapabilities(body.capabilities);
  return structuredClone(body);
}

function validateTenantList(value, path) {
  if (!Array.isArray(value) || value.length > 10_000) fail("response-contract-invalid", `${path} must be a bounded array`);
  const tenants = value.map((tenant, index) => validateTenantAccess(tenant, `${path}/${index}`));
  if (new Set(tenants.map(tenant => tenant.tenantId)).size !== tenants.length) {
    fail("response-contract-invalid", `${path} contains duplicate tenants`);
  }
  return tenants;
}

function validateTenants(body) {
  assertRecordKeys(body, ["apiVersion", "tenants", "capabilities", "requestId"], "/");
  validateCommonEnvelope(body);
  validateTenantList(body.tenants, "/tenants");
  validateCapabilities(body.capabilities);
  return structuredClone(body);
}

function validateTenant(body, expectedTenantId) {
  assertRecordKeys(body, ["apiVersion", "tenant", "recordRevision", "snapshots", "sync", "requestId"], "/");
  validateCommonEnvelope(body);
  const tenant = validateTenantAccess(body.tenant);
  if (tenant.tenantId !== expectedTenantId) fail("tenant-mismatch", "The BFF returned a different tenant than requested");
  assertNonNegativeInteger(body.recordRevision, "/recordRevision", { nullable: true });
  const snapshots = assertRecordKeys(body.snapshots, ["latest", "lastComplete"], "/snapshots");
  validateSnapshotSummary(snapshots.latest, "/snapshots/latest");
  validateSnapshotSummary(snapshots.lastComplete, "/snapshots/lastComplete");
  validateSync(body.sync);
  return structuredClone(body);
}

function validateSyncStatus(body, expectedTenantId) {
  assertRecordKeys(body, ["apiVersion", "tenant", "recordRevision", "sync", "evidence", "requestId"], "/");
  validateCommonEnvelope(body);
  const tenant = validateTenantAccess(body.tenant);
  if (tenant.tenantId !== expectedTenantId) fail("tenant-mismatch", "The BFF returned a different tenant than requested");
  assertNonNegativeInteger(body.recordRevision, "/recordRevision", { nullable: true });
  validateSync(body.sync);
  const evidence = assertRecordKeys(
    body.evidence,
    ["latestAvailable", "lastCompleteAvailable", "quarantinePresent"],
    "/evidence"
  );
  for (const field of ["latestAvailable", "lastCompleteAvailable", "quarantinePresent"]) {
    assertBoolean(evidence[field], `/evidence/${field}`);
  }
  return structuredClone(body);
}

async function validateSnapshot(body, { expectedTenantId, expectedSnapshotId = null, expectedSelection = null, assessImportDocument }) {
  assertRecordKeys(body, [
    "apiVersion",
    "tenant",
    "recordRevision",
    "selection",
    "snapshot",
    "assessment",
    "publication",
    "requestId"
  ], "/");
  validateCommonEnvelope(body);
  const tenant = validateTenantAccess(body.tenant);
  if (tenant.tenantId !== expectedTenantId) fail("tenant-mismatch", "The BFF returned a different tenant than requested");
  assertNonNegativeInteger(body.recordRevision, "/recordRevision");
  if (!["latest", "last-complete"].includes(body.selection)
      || (expectedSelection !== null && body.selection !== expectedSelection)) {
    fail("response-contract-invalid", "The BFF snapshot selection does not match the requested endpoint");
  }
  const publication = assertRecordKeys(body.publication, ["available", "bindingMatches", "authenticity"], "/publication");
  assertBoolean(publication.available, "/publication/available");
  if (typeof publication.bindingMatches !== "boolean" && publication.bindingMatches !== null) {
    fail("response-contract-invalid", "/publication/bindingMatches must be boolean or null");
  }
  if (publication.authenticity !== "unverified"
      || (publication.available && publication.bindingMatches !== true)
      || (!publication.available && publication.bindingMatches !== null)) {
    fail("response-contract-invalid", "Publication metadata does not satisfy the read-only contract");
  }
  return addLocalSnapshotAssessment(body, { assessImportDocument, expectedTenantId, expectedSnapshotId });
}

function validateErrorEnvelope(body, status) {
  assertRecordKeys(body, ["apiVersion", "error", "requestId"], "/");
  validateCommonEnvelope(body);
  const error = assertRecordKeys(body.error, ["code", "message"], "/error");
  assertString(error.code, "/error/code", { maxLength: 128, pattern: ERROR_CODE_PATTERN });
  assertString(error.message, "/error/message", { maxLength: 2_048 });
  fail(error.code, `Read-only BFF request failed (${error.code})`, { status, requestId: body.requestId });
}

function header(response, name) {
  try {
    return response.headers.get(name);
  } catch {
    fail("response-headers-invalid", "The read-only BFF response headers are unavailable");
  }
}

function validateResponseBoundary(response, requestedUrl, maxResponseBodyBytes) {
  if (!response || typeof response !== "object" || !response.headers || !Number.isSafeInteger(response.status)) {
    fail("response-invalid", "The read-only BFF returned an invalid response");
  }
  if (response.redirected !== false) fail("redirect-rejected", "Read-only BFF redirects are not allowed");
  if (typeof response.url !== "string" || response.url !== requestedUrl) {
    fail("cross-origin-response-rejected", "The read-only BFF response did not come from the requested same-origin URL");
  }
  const contentType = header(response, "Content-Type");
  if (typeof contentType !== "string" || contentType.split(";", 1)[0].trim().toLowerCase() !== "application/json") {
    // A non-JSON error page is not a BFF answer at all: either no read-only
    // service is deployed at this origin (plain static hosting answers 404)
    // or a gateway in front of it failed. Both are named precisely so the UI
    // can explain the cause instead of reporting a contract violation.
    if ([404, 405, 501].includes(response.status)) {
      fail("read-only-service-missing", "No read-only BFF answers at this origin", { status: response.status });
    }
    if (response.status >= 500) {
      fail("read-only-service-unavailable", "The read-only BFF gateway did not answer", { status: response.status });
    }
    fail("content-type-invalid", "The read-only BFF response must be JSON");
  }
  const cacheControl = header(response, "Cache-Control");
  if (typeof cacheControl !== "string"
      || !cacheControl.split(",").some(directive => directive.trim().toLowerCase() === "no-store")) {
    fail("cache-policy-invalid", "The read-only BFF response must be marked no-store");
  }
  const mode = header(response, "X-Defender-RBAC-Mode");
  if (typeof mode !== "string" || mode.trim().toLowerCase() !== "read-only") {
    fail("read-only-mode-missing", "The BFF did not attest read-only mode");
  }
  const contentLength = header(response, "Content-Length");
  if (contentLength !== null) {
    if (!/^\d+$/u.test(contentLength.trim())) fail("content-length-invalid", "The BFF Content-Length is invalid");
    const declaredBytes = Number(contentLength);
    if (!Number.isSafeInteger(declaredBytes) || declaredBytes > maxResponseBodyBytes) {
      fail("response-body-too-large", "The BFF response exceeds the browser disclosure limit");
    }
  }
}

async function readResponseText(response, maxResponseBodyBytes) {
  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let bytes = 0;
    let text = "";
    try {
      while (true) {
        const chunk = await reader.read();
        if (chunk.done) break;
        if (!(chunk.value instanceof Uint8Array)) fail("response-body-invalid", "The BFF response stream is invalid");
        bytes += chunk.value.byteLength;
        if (bytes > maxResponseBodyBytes) {
          try { await reader.cancel(); } catch {}
          fail("response-body-too-large", "The BFF response exceeds the browser disclosure limit");
        }
        text += decoder.decode(chunk.value, { stream: true });
      }
      text += decoder.decode();
      return text;
    } catch (error) {
      if (error instanceof ReadOnlyBffBrowserClientError) throw error;
      fail("response-body-invalid", "The BFF response body could not be decoded safely");
    } finally {
      try { reader.releaseLock(); } catch {}
    }
  }
  if (typeof response.text !== "function") fail("response-body-invalid", "The BFF response body is unavailable");
  let text;
  try {
    text = await response.text();
  } catch {
    fail("response-body-invalid", "The BFF response body could not be read safely");
  }
  if (typeof text !== "string" || encoder.encode(text).byteLength > maxResponseBodyBytes) {
    fail("response-body-too-large", "The BFF response exceeds the browser disclosure limit");
  }
  return text;
}

function normalizeOrigin(value) {
  const pageOrigin = typeof globalThis.location?.origin === "string" ? globalThis.location.origin : null;
  if (pageOrigin === "null") {
    throw new TypeError("Read-only BFF browser client is unavailable from an opaque or file origin");
  }
  const candidate = value ?? pageOrigin;
  if (typeof candidate !== "string" || !candidate || candidate === "null") {
    throw new TypeError("Read-only BFF browser client requires an HTTP(S) same-origin page");
  }
  let url;
  try {
    url = new URL(candidate);
  } catch {
    throw new TypeError("Read-only BFF browser client origin must be an absolute HTTP(S) origin");
  }
  if (!["http:", "https:"].includes(url.protocol)
      || url.username
      || url.password
      || url.pathname !== "/"
      || url.search
      || url.hash
      || url.origin === "null") {
    throw new TypeError("Read-only BFF browser client origin must be a credential-free HTTP(S) origin");
  }
  if (pageOrigin !== null) {
    let normalizedPageOrigin;
    try {
      normalizedPageOrigin = new URL(pageOrigin).origin;
    } catch {
      throw new TypeError("Read-only BFF browser client requires a valid HTTP(S) page origin");
    }
    if (url.origin !== normalizedPageOrigin) {
      throw new TypeError("Read-only BFF browser client origin must match the current page origin");
    }
  }
  return url.origin;
}

function validateClientOptions(options) {
  const record = asRecord(options);
  if (!record) throw new TypeError("Read-only BFF browser client options must be an object");
  const keys = Reflect.ownKeys(record);
  const unsupported = keys.find(key => typeof key !== "string" || !CLIENT_OPTION_KEYS.has(key));
  if (unsupported !== undefined) {
    throw new TypeError(`Read-only BFF browser client received unsupported option ${String(unsupported)}`);
  }
}

/**
 * Same-origin browser adapter for the fixed read-only BFF query contract. It
 * deliberately has no generic request method, endpoint option, token option or
 * mutation capability. Authentication remains in same-origin HTTP-only session
 * state managed by the hosting application.
 */
export function createReadOnlyBffBrowserClient(options) {
  validateClientOptions(options);
  const assessImportDocument = options.assessImportDocument;
  if (typeof assessImportDocument !== "function") {
    throw new TypeError("Read-only BFF browser client assessImportDocument is required");
  }
  const origin = normalizeOrigin(options.origin);
  const fetchImpl = options.fetchImpl ?? globalThis.fetch?.bind(globalThis);
  if (typeof fetchImpl !== "function") throw new TypeError("Read-only BFF browser client fetch is unavailable");
  const maxResponseBodyBytes = options.maxResponseBodyBytes ?? DEFAULT_READ_ONLY_BFF_BROWSER_MAX_RESPONSE_BYTES;
  if (!Number.isSafeInteger(maxResponseBodyBytes)
      || maxResponseBodyBytes < 1_024
      || maxResponseBodyBytes > DEFAULT_READ_ONLY_BFF_BROWSER_MAX_RESPONSE_BYTES) {
    throw new RangeError("Read-only BFF browser maxResponseBodyBytes must be between 1024 and 33554432");
  }
  const timeoutMs = options.timeoutMs ?? DEFAULT_READ_ONLY_BFF_BROWSER_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1_000 || timeoutMs > 120_000) {
    throw new RangeError("Read-only BFF browser timeoutMs must be between 1000 and 120000");
  }

  async function get(path, validator) {
    const requestedUrl = `${origin}${path}`;
    const abortController = new AbortController();
    let timedOut = false;
    let timeout;
    const deadline = new Promise((_resolve, reject) => {
      timeout = setTimeout(() => {
        timedOut = true;
        abortController.abort();
        reject(new Error("read-only-bff-timeout"));
      }, timeoutMs);
    });
    const operation = async () => {
      let response;
      try {
        response = await fetchImpl(requestedUrl, {
          method: "GET",
          credentials: "same-origin",
          cache: "no-store",
          redirect: "error",
          referrerPolicy: "no-referrer",
          signal: abortController.signal,
          headers: { Accept: "application/json" }
        });
      } catch {
        if (timedOut) fail("request-timeout", "The same-origin read-only BFF request timed out");
        fail("network-failed", "The same-origin read-only BFF request failed");
      }
      validateResponseBoundary(response, requestedUrl, maxResponseBodyBytes);
      const text = await readResponseText(response, maxResponseBodyBytes);
      let body;
      try {
        body = parseJsonRejectingDuplicateKeys(text);
      } catch (error) {
        fail(
          error?.code === "json.duplicate-key" ? "duplicate-json-key" : "response-json-invalid",
          "The read-only BFF response is not safe JSON"
        );
      }
      if (!asRecord(body)) fail("response-contract-invalid", "The read-only BFF response must be a JSON object");
      if (containsSensitiveMaterial(body)) fail("response-sensitive-material", "The BFF response contains sensitive material");
      if (response.status !== 200) validateErrorEnvelope(body, response.status);
      return validator(body);
    };
    try {
      return await Promise.race([operation(), deadline]);
    } catch (error) {
      if (timedOut) fail("request-timeout", "The same-origin read-only BFF request timed out");
      if (error instanceof ReadOnlyBffBrowserClientError) throw error;
      fail("response-invalid", "The read-only BFF response could not be processed safely");
    } finally {
      clearTimeout(timeout);
    }
  }

  const capabilities = Object.freeze({ tenantWrite: false });
  return Object.freeze({
    apiVersion: READ_ONLY_BFF_BROWSER_CLIENT_API_VERSION,
    bffApiVersion: READ_ONLY_BFF_API_VERSION,
    mode: "read-only",
    origin,
    capabilities,
    health: () => get(`${API_PREFIX}/health`, validateHealth),
    session: () => get(`${API_PREFIX}/session`, validateSession),
    tenants: () => get(`${API_PREFIX}/tenants`, validateTenants),
    tenant: tenantId => {
      const normalizedTenantId = normalizeUuid(tenantId, "tenantId");
      return get(`${API_PREFIX}/tenants/${normalizedTenantId}`, body => validateTenant(body, normalizedTenantId));
    },
    syncStatus: tenantId => {
      const normalizedTenantId = normalizeUuid(tenantId, "tenantId");
      return get(
        `${API_PREFIX}/tenants/${normalizedTenantId}/sync/status`,
        body => validateSyncStatus(body, normalizedTenantId)
      );
    },
    latestSnapshot: tenantId => {
      const normalizedTenantId = normalizeUuid(tenantId, "tenantId");
      return get(
        `${API_PREFIX}/tenants/${normalizedTenantId}/snapshots/latest`,
        body => validateSnapshot(body, {
          expectedTenantId: normalizedTenantId,
          expectedSelection: "latest",
          assessImportDocument
        })
      );
    },
    lastCompleteSnapshot: tenantId => {
      const normalizedTenantId = normalizeUuid(tenantId, "tenantId");
      return get(
        `${API_PREFIX}/tenants/${normalizedTenantId}/snapshots/last-complete`,
        body => validateSnapshot(body, {
          expectedTenantId: normalizedTenantId,
          expectedSelection: "last-complete",
          assessImportDocument
        })
      );
    },
    snapshot: (tenantId, snapshotId) => {
      const normalizedTenantId = normalizeUuid(tenantId, "tenantId");
      const normalizedSnapshotId = normalizeUuid(snapshotId, "snapshotId");
      return get(
        `${API_PREFIX}/tenants/${normalizedTenantId}/snapshots/${normalizedSnapshotId}`,
        body => validateSnapshot(body, {
          expectedTenantId: normalizedTenantId,
          expectedSnapshotId: normalizedSnapshotId,
          assessImportDocument
        })
      );
    }
  });
}

export default createReadOnlyBffBrowserClient;

import { containsSensitiveMaterial } from "../domain/sensitive-material.mjs";

export const READ_ONLY_BFF_API_VERSION = "1.0.0";
export const READ_ONLY_BFF_DEFAULT_MAX_AGE_MS = 24 * 60 * 60 * 1_000;

export const READ_ONLY_BFF_TRUST_DIMENSIONS = Object.freeze([
  "schema",
  "semantics",
  "integrity",
  "completeness",
  "authority",
  "freshness"
]);

// Keep the routing contract aligned with the Ajv `uuid` format used by the
// persisted snapshot schema, including provider-issued GUIDs without RFC 4122
// version/variant bits.
const UUID_PATTERN = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/iu;
const SAFE_SYNC_OUTCOMES = new Set(["idle", "complete", "partial", "unchanged", "failure"]);
const SAFE_FRESHNESS_VALUES = new Set(["unknown", "fresh", "stale"]);
const ASSESSMENT_OPTION_KEYS = new Set(["maxAgeMs"]);

// A repository port may signal one of these typed, non-transient failures by
// throwing an error whose `code` is listed here. Every other repository
// exception remains the generic, retryable `repository-unavailable`.
export const READ_ONLY_BFF_REPOSITORY_FAILURES = Object.freeze({
  "stored-record-invalid": "Stored tenant evidence failed its record contract"
});

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;
const normalizedId = value => String(value ?? "").trim().toLowerCase();
const SAFE_IDENTIFIER_PATTERN = /^[a-z0-9][a-z0-9._:-]{0,127}$/iu;
const safeIdentifier = value => typeof value === "string" && SAFE_IDENTIFIER_PATTERN.test(value) ? value : null;

function errorResponse(status, code, message) {
  return {
    status,
    body: {
      apiVersion: READ_ONLY_BFF_API_VERSION,
      error: { code, message }
    }
  };
}

/**
 * Attaches server-side diagnostics to a result without changing its HTTP
 * contract. The property is non-enumerable, so JSON serialization,
 * structuredClone and object spread never disclose it; only the transport
 * adapter reads it for operator logging.
 */
function withInternalDetail(response, detail) {
  const existing = asRecord(response.internal) || {};
  Object.defineProperty(response, "internal", {
    value: Object.freeze({ ...existing, ...detail }),
    enumerable: false,
    configurable: true
  });
  return response;
}

function errorDiagnosticSummary(diagnostics) {
  if (!Array.isArray(diagnostics)) return [];
  const summary = [];
  for (const candidate of diagnostics) {
    const diagnostic = asRecord(candidate);
    if (!diagnostic || (diagnostic.severity !== undefined && diagnostic.severity !== "error")) continue;
    summary.push({
      phase: safeIdentifier(diagnostic.phase) || "assessment",
      code: safeIdentifier(diagnostic.code) || "assessment.failed",
      path: safeText(diagnostic.path, 256) || ""
    });
    if (summary.length >= 5) break;
  }
  return summary;
}

function describedValidationFailure(selection, diagnostics) {
  const reasons = [...new Set(diagnostics.map(diagnostic => `${diagnostic.phase}/${diagnostic.code}`))].slice(0, 3);
  const subject = selection === "last-complete" ? "The stored last-complete snapshot" : "The stored latest snapshot";
  return reasons.length > 0 ? `${subject} failed validation (${reasons.join(", ")})` : `${subject} failed validation`;
}

function successResponse(body) {
  if (containsSensitiveMaterial(body)) {
    return errorResponse(503, "response-not-safe", "The requested read-only response cannot be disclosed safely");
  }
  return {
    status: 200,
    body: { apiVersion: READ_ONLY_BFF_API_VERSION, ...body }
  };
}

function resolveNow(clock) {
  const candidate = typeof clock === "function" ? clock() : clock.now();
  const milliseconds = candidate instanceof Date ? candidate.getTime() : Number(candidate);
  if (!Number.isFinite(milliseconds)) throw new TypeError("Read-only BFF clock must return a Date or finite epoch milliseconds");
  return milliseconds;
}

function decodePathSegment(value) {
  let decoded;
  try {
    decoded = decodeURIComponent(value);
  } catch {
    return null;
  }
  if (!decoded || decoded === "." || decoded === ".." || /[\\/\u0000-\u001f\u007f]/u.test(decoded)) return null;
  return decoded;
}

function parseRoute(rawPath) {
  if (typeof rawPath !== "string" || !rawPath.startsWith("/") || rawPath.startsWith("//")) {
    return { error: errorResponse(400, "request-path-invalid", "The request path is invalid") };
  }
  let url;
  try {
    url = new URL(rawPath, "https://read-only-bff.invalid");
  } catch {
    return { error: errorResponse(400, "request-path-invalid", "The request path is invalid") };
  }
  if (url.search || url.hash) {
    return { error: errorResponse(400, "query-not-supported", "This endpoint does not accept query parameters or fragments") };
  }

  const segments = url.pathname.split("/");
  if (segments[0] !== "" || segments[1] !== "api" || segments[2] !== "v1") return { kind: "not-found" };
  if (segments.length === 4 && segments[3] === "health") return { kind: "health", public: true };
  if (segments.length === 4 && segments[3] === "session") return { kind: "session" };
  if (segments.length === 4 && segments[3] === "tenants") return { kind: "tenants" };
  if (segments[3] !== "tenants" || segments.length < 5) return { kind: "not-found" };

  const tenantSegment = decodePathSegment(segments[4]);
  if (!tenantSegment || !UUID_PATTERN.test(tenantSegment)) return { kind: "not-found" };
  const tenantId = normalizedId(tenantSegment);
  if (segments.length === 5) return { kind: "tenant", tenantId };
  if (segments.length === 7 && segments[5] === "sync" && segments[6] === "status") {
    return { kind: "sync-status", tenantId };
  }
  if (segments.length !== 7 || segments[5] !== "snapshots") return { kind: "not-found" };
  if (segments[6] === "latest") return { kind: "latest", tenantId };
  if (segments[6] === "last-complete") return { kind: "last-complete", tenantId };
  const snapshotSegment = decodePathSegment(segments[6]);
  if (!snapshotSegment || !UUID_PATTERN.test(snapshotSegment)) return { kind: "not-found" };
  return { kind: "snapshot-by-id", tenantId, snapshotId: normalizedId(snapshotSegment) };
}

function safeText(value, maxLength = 256) {
  if (typeof value !== "string") return null;
  const normalized = value.replace(/[\u0000-\u001f\u007f]/gu, " ").trim();
  return normalized ? normalized.slice(0, maxLength) : null;
}

function normalizeActor(actor) {
  const record = asRecord(actor);
  const id = safeText(record?.id, 256);
  if (!record || !id || !Array.isArray(record.tenantAccess)) return null;
  const seen = new Set();
  const tenantAccess = [];
  for (const candidate of record.tenantAccess) {
    const access = asRecord(candidate);
    const tenantId = normalizedId(access?.tenantId);
    if (!UUID_PATTERN.test(tenantId) || seen.has(tenantId)) continue;
    seen.add(tenantId);
    tenantAccess.push({
      tenantId,
      displayName: safeText(access.displayName, 256),
      roles: [...new Set((Array.isArray(access.roles) ? access.roles : [])
        .map(role => safeText(role, 128))
        .filter(Boolean))].sort()
    });
  }
  tenantAccess.sort((left, right) => left.tenantId.localeCompare(right.tenantId));
  return {
    id,
    displayName: safeText(record.displayName, 256),
    tenantAccess
  };
}

function pickTrust(trust) {
  const record = asRecord(trust);
  if (!record || READ_ONLY_BFF_TRUST_DIMENSIONS.some(dimension => !asRecord(record[dimension]))) return null;
  return Object.fromEntries(READ_ONLY_BFF_TRUST_DIMENSIONS.map(dimension => [
    dimension,
    structuredClone(record[dimension])
  ]));
}

function safeDiagnostics(diagnostics) {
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

function assessmentProjection(assessment, trust, policy) {
  return {
    apiVersion: safeText(assessment.apiVersion, 64),
    contract: safeText(assessment.contract, 64),
    valid: assessment.valid === true,
    authoritative: assessment.authoritative === true,
    authoritativeCollections: Array.isArray(assessment.authoritativeCollections)
      ? assessment.authoritativeCollections.map(value => safeText(value, 128)).filter(Boolean)
      : [],
    diagnostics: safeDiagnostics(assessment.diagnostics),
    trust,
    policy
  };
}

function normalizeAssessmentPolicy(options) {
  const unknownKeys = Object.keys(options).filter(key => !ASSESSMENT_OPTION_KEYS.has(key));
  if (unknownKeys.length > 0) {
    throw new TypeError(`Read-only BFF assessmentOptions contains unsupported option ${unknownKeys[0]}`);
  }
  const maxAgeMs = options.maxAgeMs ?? READ_ONLY_BFF_DEFAULT_MAX_AGE_MS;
  if (!Number.isSafeInteger(maxAgeMs) || maxAgeMs < 0) {
    throw new RangeError("Read-only BFF assessmentOptions.maxAgeMs must be a non-negative safe integer");
  }
  return Object.freeze({
    maxAgeMs,
    externallyTrusted: false,
    allowDeletionAuthority: false
  });
}

function safeIso(value) {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value))) return null;
  return value;
}

function sanitizeSyncState(value) {
  const state = asRecord(value);
  if (!state) return null;
  const failures = Number.isSafeInteger(state.consecutiveFailures) && state.consecutiveFailures >= 0
    ? state.consecutiveFailures
    : 0;
  return {
    apiVersion: safeText(state.apiVersion, 64),
    lastOutcome: SAFE_SYNC_OUTCOMES.has(state.lastOutcome) ? state.lastOutcome : "idle",
    freshness: SAFE_FRESHNESS_VALUES.has(state.freshness) ? state.freshness : "unknown",
    consecutiveFailures: failures,
    lastAttemptAt: safeIso(state.lastAttemptAt),
    lastSuccessfulCollectionAt: safeIso(state.lastSuccessfulCollectionAt),
    lastCompleteAt: safeIso(state.lastCompleteAt),
    freshUntil: safeIso(state.freshUntil),
    nextAttemptAt: safeIso(state.nextAttemptAt),
    lastError: asRecord(state.lastError)
      ? { code: safeText(state.lastError.code, 256) || "collection-failed" }
      : null
  };
}

function publicationMetadata(artifact, snapshot) {
  if (artifact == null) return { available: false, bindingMatches: null, authenticity: "unverified" };
  const candidate = asRecord(artifact);
  const bindingMatches = Boolean(candidate
    && candidate.tenantId === snapshot?.tenant?.id
    && candidate.snapshotId === snapshot?.snapshotId
    && candidate.contentHash === snapshot?.contentHash);
  return { available: true, bindingMatches, authenticity: "unverified" };
}

function summarizeSnapshot(snapshot, assessment) {
  return {
    snapshotId: snapshot.snapshotId,
    capturedAt: snapshot.capturedAt,
    publishedAt: snapshot.publishedAt ?? null,
    status: snapshot.status,
    contentHash: snapshot.contentHash,
    trust: assessment.trust
  };
}

/**
 * Creates the application boundary for the read-only BFF. Authentication is a
 * transport concern, but every protected query requires the transport to pass
 * a deliberately narrow actor contract. This service has no mutation method,
 * no Microsoft URL input and no generic proxy escape hatch.
 */
export function createReadOnlyBffQueryService({
  repository,
  assessImportDocument,
  assessmentOptions = {},
  clock = Date.now
}) {
  if (typeof repository?.read !== "function") throw new TypeError("Read-only BFF repository.read is required");
  if (typeof assessImportDocument !== "function") throw new TypeError("Read-only BFF assessImportDocument is required");
  if (!asRecord(assessmentOptions)) throw new TypeError("Read-only BFF assessmentOptions must be an object");
  if (typeof clock !== "function" && typeof clock?.now !== "function") throw new TypeError("Read-only BFF clock is required");
  const assessmentPolicy = normalizeAssessmentPolicy(assessmentOptions);

  async function readRecord(tenantId) {
    let record;
    try {
      record = await repository.read(tenantId);
    } catch (error) {
      const repositoryErrorCode = safeIdentifier(error?.code);
      if (repositoryErrorCode && Object.hasOwn(READ_ONLY_BFF_REPOSITORY_FAILURES, repositoryErrorCode)) {
        return {
          error: withInternalDetail(
            errorResponse(503, repositoryErrorCode, READ_ONLY_BFF_REPOSITORY_FAILURES[repositoryErrorCode]),
            { tenantId, repositoryErrorCode: safeIdentifier(error?.cause?.code) || repositoryErrorCode }
          )
        };
      }
      return {
        error: withInternalDetail(
          errorResponse(503, "repository-unavailable", "Tenant evidence is temporarily unavailable"),
          { tenantId, repositoryErrorCode: repositoryErrorCode || safeIdentifier(error?.name) || "unknown" }
        )
      };
    }
    if (record === null || record === undefined) return { record: null };
    if (!asRecord(record) || !Number.isSafeInteger(record.revision) || record.revision < 0) {
      return {
        error: withInternalDetail(
          errorResponse(503, "stored-record-invalid", "Stored tenant evidence failed its record contract"),
          { tenantId, repositoryErrorCode: "record-contract-invalid" }
        )
      };
    }
    return { record };
  }

  async function assessStoredSnapshot(snapshot, tenantId, now, selection) {
    if (!asRecord(snapshot)) return { missing: true };
    const detail = {
      tenantId,
      selection,
      snapshotId: safeIdentifier(snapshot.snapshotId),
      contentHash: safeIdentifier(snapshot.contentHash)
    };
    let assessment;
    try {
      assessment = await assessImportDocument(snapshot, {
        maxAgeMs: assessmentPolicy.maxAgeMs,
        now,
        externallyTrusted: assessmentPolicy.externallyTrusted,
        allowDeletionAuthority: assessmentPolicy.allowDeletionAuthority
      });
    } catch (error) {
      return {
        error: withInternalDetail(
          errorResponse(503, "stored-evidence-assessment-failed", "Stored tenant evidence could not be assessed"),
          { ...detail, assessmentErrorCode: safeIdentifier(error?.code) || safeIdentifier(error?.name) || "unknown" }
        )
      };
    }
    const trust = pickTrust(assessment?.trust);
    const document = asRecord(assessment?.document);
    if (assessment?.valid !== true || assessment?.contract !== "tenant-snapshot" || !trust || !document) {
      const diagnostics = errorDiagnosticSummary(assessment?.diagnostics);
      if (assessment?.contract !== undefined && assessment?.contract !== "tenant-snapshot") {
        diagnostics.unshift({ phase: "contract", code: safeIdentifier(assessment.contract) || "unknown", path: "" });
      }
      return {
        error: withInternalDetail(
          errorResponse(503, "stored-evidence-invalid", describedValidationFailure(selection, diagnostics)),
          { ...detail, diagnostics }
        )
      };
    }
    if (normalizedId(document.tenant?.id) !== tenantId) {
      return {
        error: withInternalDetail(
          errorResponse(503, "stored-evidence-tenant-mismatch", "Stored tenant evidence does not belong to the requested tenant"),
          detail
        )
      };
    }
    if (containsSensitiveMaterial(document)) {
      return {
        error: withInternalDetail(
          errorResponse(503, "stored-evidence-sensitive", "Stored tenant evidence contains material that cannot be disclosed"),
          detail
        )
      };
    }
    const projectedAssessment = assessmentProjection(assessment, trust, {
      maxAgeMs: assessmentPolicy.maxAgeMs,
      assessedAt: new Date(now).toISOString(),
      externallyTrusted: assessmentPolicy.externallyTrusted,
      allowDeletionAuthority: assessmentPolicy.allowDeletionAuthority
    });
    return {
      snapshot: structuredClone(document),
      assessment: projectedAssessment
    };
  }

  function authorizedTenant(actor, tenantId) {
    return actor.tenantAccess.find(candidate => candidate.tenantId === tenantId) || null;
  }

  async function execute({ method = "GET", path, actor = null } = {}) {
    if (method !== "GET") return errorResponse(405, "method-not-allowed", "Only GET is allowed");
    const route = parseRoute(path);
    if (route.error) return route.error;
    if (route.kind === "not-found") return errorResponse(404, "not-found", "The requested read-only resource was not found");

    let now;
    try {
      now = resolveNow(clock);
    } catch {
      return errorResponse(503, "clock-unavailable", "The verification clock is unavailable");
    }
    if (route.public === true) {
      return successResponse({
        status: "ok",
        mode: "read-only",
        checkedAt: new Date(now).toISOString(),
        capabilities: { tenantWrite: false, microsoftMethods: ["GET"] }
      });
    }

    const normalizedActor = normalizeActor(actor);
    if (!normalizedActor) return errorResponse(401, "unauthenticated", "Authentication is required");
    if (route.kind === "session") {
      return successResponse({
        actor: { id: normalizedActor.id, displayName: normalizedActor.displayName },
        tenantAccess: structuredClone(normalizedActor.tenantAccess),
        capabilities: { tenantWrite: false }
      });
    }
    if (route.kind === "tenants") {
      return successResponse({
        tenants: structuredClone(normalizedActor.tenantAccess),
        capabilities: { tenantWrite: false }
      });
    }

    const access = authorizedTenant(normalizedActor, route.tenantId);
    // Deliberately return 404 and do not touch the repository. This prevents a
    // tenant identifier from becoming an existence oracle (IDOR).
    if (!access) return errorResponse(404, "not-found", "The requested read-only resource was not found");
    const read = await readRecord(route.tenantId);
    if (read.error) return read.error;
    const record = read.record;
    const tenant = structuredClone(access);

    if (route.kind === "sync-status") {
      return successResponse({
        tenant,
        recordRevision: record?.revision ?? null,
        sync: sanitizeSyncState(record?.syncState),
        evidence: {
          latestAvailable: asRecord(record?.latestSnapshot) !== null,
          lastCompleteAvailable: asRecord(record?.lastCompleteSnapshot) !== null,
          quarantinePresent: asRecord(record?.quarantine) !== null
        }
      });
    }

    if (route.kind === "tenant") {
      if (!record) {
        return successResponse({
          tenant,
          recordRevision: null,
          snapshots: { latest: null, lastComplete: null },
          sync: null
        });
      }
      const latest = await assessStoredSnapshot(record.latestSnapshot, route.tenantId, now, "latest");
      if (latest.error) return latest.error;
      const lastComplete = record.lastCompleteSnapshot === record.latestSnapshot
        ? latest
        : await assessStoredSnapshot(record.lastCompleteSnapshot, route.tenantId, now, "last-complete");
      if (lastComplete.error) return lastComplete.error;
      return successResponse({
        tenant,
        recordRevision: record.revision,
        snapshots: {
          latest: latest.missing ? null : summarizeSnapshot(latest.snapshot, latest.assessment),
          lastComplete: lastComplete.missing ? null : summarizeSnapshot(lastComplete.snapshot, lastComplete.assessment)
        },
        sync: sanitizeSyncState(record.syncState)
      });
    }

    if (!record) return errorResponse(404, "snapshot-not-found", "The requested snapshot was not found");
    let selection;
    let snapshot;
    let artifact;
    if (route.kind === "latest") {
      selection = "latest";
      snapshot = record.latestSnapshot;
      artifact = record.artifact;
    } else if (route.kind === "last-complete") {
      selection = "last-complete";
      snapshot = record.lastCompleteSnapshot;
      artifact = record.lastCompleteArtifact;
    } else {
      const latestId = normalizedId(record.latestSnapshot?.snapshotId);
      const lastCompleteId = normalizedId(record.lastCompleteSnapshot?.snapshotId);
      if (route.snapshotId === latestId) {
        selection = "latest";
        snapshot = record.latestSnapshot;
        artifact = record.artifact;
      } else if (route.snapshotId === lastCompleteId) {
        selection = "last-complete";
        snapshot = record.lastCompleteSnapshot;
        artifact = record.lastCompleteArtifact;
      }
    }
    if (!snapshot) return errorResponse(404, "snapshot-not-found", "The requested snapshot was not found");
    const assessed = await assessStoredSnapshot(snapshot, route.tenantId, now, selection);
    if (assessed.error) return assessed.error;
    const publication = publicationMetadata(artifact, assessed.snapshot);
    if (publication.available && !publication.bindingMatches) {
      return withInternalDetail(
        errorResponse(503, "publication-binding-invalid", "Stored publication metadata is not bound to the requested snapshot"),
        { tenantId: route.tenantId, selection, snapshotId: safeIdentifier(assessed.snapshot.snapshotId) }
      );
    }
    return successResponse({
      tenant,
      recordRevision: record.revision,
      selection,
      snapshot: assessed.snapshot,
      assessment: assessed.assessment,
      publication
    });
  }

  return Object.freeze({
    apiVersion: READ_ONLY_BFF_API_VERSION,
    execute
  });
}

export default createReadOnlyBffQueryService;

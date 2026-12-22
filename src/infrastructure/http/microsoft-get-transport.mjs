import { parseJsonRejectingDuplicateKeys } from "../importers/strict-json.mjs";

export const MICROSOFT_GET_TRANSPORT_API_VERSION = "1.2.0";

const MIB = 1024 * 1024;

/**
 * timeoutMs bounds one HTTP request (one page or one retry attempt).
 * maxCallDurationMs bounds one getJsonPages/getDirectoryObjectsByIds call
 * including every page, retry and Retry-After wait; a caller deadline
 * (request option deadlineAt) can shorten it further.
 */
export const DEFAULT_MICROSOFT_GET_TRANSPORT_LIMITS = Object.freeze({
  timeoutMs: 30_000,
  maxCallDurationMs: 30 * 60 * 1000,
  maxUrlBytes: 16 * 1024,
  maxRequestBodyBytes: 64 * 1024,
  maxResponseBodyBytes: 8 * MIB,
  maxTotalResponseBodyBytes: 64 * MIB,
  maxPages: 1_000
});

/**
 * Transient failures are retried per request, so a multi-page collection
 * resumes at the failed page instead of restarting at page one. Retry-After
 * is honoured exactly; without it the delay grows exponentially with jitter.
 */
export const DEFAULT_MICROSOFT_GET_TRANSPORT_RETRY = Object.freeze({
  maxAttempts: 4,
  baseDelayMs: 1_000,
  maxDelayMs: 60_000
});

export const MICROSOFT_GET_RETRYABLE_STATUSES = Object.freeze([429, 503, 504]);

const deepFreeze = value => {
  if (!value || typeof value !== "object" || Object.isFrozen(value)) return value;
  Object.freeze(value);
  for (const nested of Object.values(value)) deepFreeze(nested);
  return value;
};

/**
 * This allowlist is deliberately a GET collection allowlist, not a general
 * Microsoft Graph proxy. The one supported semantic read POST is defined by
 * its own fixed request contract below and can never be selected by URL.
 *
 * pageBodyBytesFloor raises the per-page body limit for endpoints whose
 * documented page size exceeds the default: /api/machines returns up to
 * 10,000 devices per page (Microsoft Learn, List machines API).
 */
export const MICROSOFT_GET_ENDPOINT_ALLOWLIST = deepFreeze([
  {
    id: "graph-defender-role-definitions",
    origin: "https://graph.microsoft.com",
    pathPrefix: "/beta/roleManagement/defender/roleDefinitions",
    match: "exact"
  },
  {
    id: "graph-defender-role-assignments",
    origin: "https://graph.microsoft.com",
    pathPrefix: "/beta/roleManagement/defender/roleAssignments",
    match: "exact"
  },
  {
    id: "graph-defender-custom-app-scopes",
    origin: "https://graph.microsoft.com",
    pathPrefix: "/beta/roleManagement/defender/customAppScopes",
    match: "exact"
  },
  {
    id: "graph-entra-role-definitions",
    origin: "https://graph.microsoft.com",
    pathPrefix: "/v1.0/roleManagement/directory/roleDefinitions",
    match: "exact"
  },
  {
    id: "graph-entra-role-assignments",
    origin: "https://graph.microsoft.com",
    pathPrefix: "/v1.0/roleManagement/directory/roleAssignments",
    match: "exact"
  },
  {
    id: "graph-pim-active-instances",
    origin: "https://graph.microsoft.com",
    pathPrefix: "/v1.0/roleManagement/directory/roleAssignmentScheduleInstances",
    match: "exact"
  },
  {
    id: "graph-pim-eligible-instances",
    origin: "https://graph.microsoft.com",
    pathPrefix: "/v1.0/roleManagement/directory/roleEligibilityScheduleInstances",
    match: "exact"
  },
  {
    id: "graph-organization",
    origin: "https://graph.microsoft.com",
    pathPrefix: "/v1.0/organization",
    match: "exact"
  },
  {
    id: "graph-group-transitive-members",
    origin: "https://graph.microsoft.com",
    pathPrefix: "/v1.0/groups/",
    match: "group-transitive-members"
  },
  {
    id: "defender-machines",
    origin: "https://api.security.microsoft.com",
    pathPrefix: "/api/machines",
    match: "exact",
    pageBodyBytesFloor: 48 * MIB
  }
]);

export const MICROSOFT_DIRECTORY_OBJECTS_BY_IDS_ENDPOINT = deepFreeze({
  id: "graph-directory-objects-by-ids",
  origin: "https://graph.microsoft.com",
  url: "https://graph.microsoft.com/v1.0/directoryObjects/getByIds",
  method: "POST",
  maxIds: 1_000,
  allowedTypes: ["user", "group", "servicePrincipal", "directoryObjectPartnerReference"]
});

const ERROR_MESSAGES = Object.freeze({
  "request-contract-invalid": "The Microsoft read request contract is invalid",
  "tenant-context-invalid": "The Microsoft read tenant context is invalid",
  "target-not-allowed": "The Microsoft read target is not allowlisted",
  "request-body-too-large": "The Microsoft semantic read request exceeds the configured disclosure limit",
  "request-aborted": "The Microsoft read request was aborted",
  "request-timeout": "The Microsoft read request exceeded its deadline",
  "deadline-exceeded": "The Microsoft read call exceeded the caller deadline",
  "authorization-failed": "Authorization for the Microsoft read request failed",
  "authorization-invalid": "Authorization for the Microsoft read request is invalid",
  "network-failed": "The Microsoft read request failed",
  "redirect-rejected": "A redirect from the Microsoft read target was rejected",
  "response-contract-invalid": "The Microsoft read response contract is invalid",
  "response-body-too-large": "The Microsoft read response exceeds the configured disclosure limit",
  "response-read-failed": "The Microsoft read response could not be read",
  "content-type-invalid": "The Microsoft read response is not JSON",
  "http-error": "The Microsoft read target returned an unsuccessful status",
  "response-json-invalid": "The Microsoft read response contains invalid JSON",
  "semantic-response-invalid": "The Microsoft semantic read response violates its schema",
  "pagination-link-invalid": "The Microsoft pagination link violates the request boundary",
  "pagination-cycle": "The Microsoft pagination chain contains a cycle",
  "pagination-limit": "The Microsoft pagination chain exceeds a configured limit"
});

export const MICROSOFT_GET_TRANSPORT_ERROR_CODES = Object.freeze(Object.keys(ERROR_MESSAGES));

/** Token provider codes that may cross the transport boundary verbatim. */
const UPSTREAM_AUTHORIZATION_CODES = new Set([
  "token-request-rejected",
  "token-request-failed",
  "token-request-timeout",
  "token-request-aborted",
  "token-response-invalid",
  "token-tenant-mismatch",
  "token-resource-not-allowed"
]);

const SERVICE_CODE = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/u;
const REQUEST_ID = /^[A-Za-z0-9][A-Za-z0-9-]{7,63}$/u;
const OAUTH_ERROR = /^[a-z_]{1,64}$/u;
const AADSTS_CODE = /^AADSTS\d{1,10}$/u;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const MAX_ERROR_BODY_BYTES = 64 * 1024;
const MAX_RETRY_AFTER_MS = 60 * 60 * 1000;
const MAX_REPORTED_REQUEST_IDS = 10;

function sanitizedUpstream(value) {
  if (!value || typeof value !== "object") return null;
  const upstream = {};
  if (typeof value.code === "string" && UPSTREAM_AUTHORIZATION_CODES.has(value.code)) upstream.code = value.code;
  if (Number.isSafeInteger(value.status) && value.status >= 100 && value.status <= 599) upstream.status = value.status;
  if (typeof value.oauthError === "string" && OAUTH_ERROR.test(value.oauthError)) upstream.oauthError = value.oauthError;
  if (typeof value.aadstsCode === "string" && AADSTS_CODE.test(value.aadstsCode)) upstream.aadstsCode = value.aadstsCode;
  if (typeof value.correlationId === "string" && GUID.test(value.correlationId)) {
    upstream.correlationId = value.correlationId.toLowerCase();
  }
  return Object.keys(upstream).length ? Object.freeze(upstream) : null;
}

/**
 * Sanitized transport error. Besides the stable code it may carry only
 * allowlisted, secret-free diagnostics: the HTTP status, the Graph/MDE
 * error.code of the response body, the request-id headers, the parsed
 * Retry-After delay, the number of pages read before the failure, the number
 * of retries performed and, for token failures, the provider's stable code and
 * AADSTS number. Response bodies, messages and tokens never cross it.
 */
export class MicrosoftGetTransportError extends Error {
  constructor(code, {
    status,
    serviceCode,
    requestId,
    clientRequestId,
    retryAfterMs,
    pagesRead,
    retries,
    upstream
  } = {}) {
    super(ERROR_MESSAGES[code] || "The Microsoft read request failed");
    this.name = "MicrosoftGetTransportError";
    this.code = Object.hasOwn(ERROR_MESSAGES, code) ? code : "network-failed";
    if (Number.isSafeInteger(status) && status >= 100 && status <= 599) this.status = status;
    if (typeof serviceCode === "string" && SERVICE_CODE.test(serviceCode)) this.serviceCode = serviceCode;
    if (typeof requestId === "string" && REQUEST_ID.test(requestId)) this.requestId = requestId.toLowerCase();
    if (typeof clientRequestId === "string" && REQUEST_ID.test(clientRequestId)) {
      this.clientRequestId = clientRequestId.toLowerCase();
    }
    if (Number.isSafeInteger(retryAfterMs) && retryAfterMs >= 0) this.retryAfterMs = retryAfterMs;
    if (Number.isSafeInteger(pagesRead) && pagesRead >= 0) this.pagesRead = pagesRead;
    if (Number.isSafeInteger(retries) && retries >= 0) this.retries = retries;
    const safeUpstream = sanitizedUpstream(upstream);
    if (safeUpstream) this.upstream = safeUpstream;
  }

  toJSON() {
    const result = { name: this.name, code: this.code, message: this.message };
    for (const field of ["status", "serviceCode", "requestId", "clientRequestId", "retryAfterMs", "pagesRead", "retries", "upstream"]) {
      if (this[field] !== undefined) result[field] = this[field];
    }
    return result;
  }
}

const encoder = new TextEncoder();
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const DIRECTORY_OBJECT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const DIRECTORY_OBJECT_TYPE = /^#microsoft\.graph\.[a-z][a-z0-9]*$/iu;
const GROUP_TRANSITIVE_MEMBERS = /^\/v1\.0\/groups\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/transitiveMembers\/?$/iu;
const JSON_CONTENT_TYPE = /^application\/(?:json|[a-z0-9!#$&^_.+-]+\+json)(?:\s*;|$)/iu;
const CONTROL_CHARACTERS = /[\x00-\x1f\x7f]/u;
const TOKEN_FORBIDDEN_CHARACTERS = /[\x00-\x20\x7f]/u;
const RAW_PATH_TRAVERSAL = /\/(?:\.{1,2})(?:\/|$)/u;
const TENANT_QUERY_NAMES = new Set(["tenant", "tenantid", "tenantcontext", "directorytenant", "organizationid", "tid"]);
const PAGINATION_QUERY_NAMES = new Set(["$skip", "$skiptoken", "$top", "skip", "skiptoken"]);
const FACTORY_OPTIONS = new Set([
  "fetchImpl",
  "acquireAccessToken",
  "timeoutMs",
  "maxCallDurationMs",
  "maxUrlBytes",
  "maxRequestBodyBytes",
  "maxResponseBodyBytes",
  "maxTotalResponseBodyBytes",
  "maxPages",
  "retry",
  "sleep",
  "random"
]);
const RETRY_OPTIONS = new Set(["maxAttempts", "baseDelayMs", "maxDelayMs"]);
const REQUEST_OPTIONS = new Set(["url", "tenantId", "signal", "deadlineAt"]);
const DIRECTORY_OBJECT_REQUEST_OPTIONS = new Set(["ids", "types", "tenantId", "signal", "deadlineAt"]);

function transportError(code, options) {
  return new MicrosoftGetTransportError(code, options);
}

function withCallContext(error, context) {
  if (!(error instanceof MicrosoftGetTransportError)) return error;
  if (error.pagesRead === undefined && Number.isSafeInteger(context.pagesRead)) error.pagesRead = context.pagesRead;
  if (error.retries === undefined && Number.isSafeInteger(context.retries)) error.retries = context.retries;
  return error;
}

function asRecord(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : null;
}

function assertOnlyKnownOptions(value, known, label) {
  const record = asRecord(value);
  if (!record) throw new TypeError(`${label} must be an object`);
  for (const key of Object.keys(record)) {
    if (!known.has(key)) throw new TypeError(`${label} contains an unsupported option`);
  }
  return record;
}

function integerOption(value, fallback, name, minimum, maximum) {
  const normalized = value ?? fallback;
  if (!Number.isSafeInteger(normalized) || normalized < minimum || normalized > maximum) {
    throw new RangeError(`${name} must be a safe integer between ${minimum} and ${maximum}`);
  }
  return normalized;
}

function validateLimits(options) {
  const limits = {
    timeoutMs: integerOption(options.timeoutMs, DEFAULT_MICROSOFT_GET_TRANSPORT_LIMITS.timeoutMs, "timeoutMs", 25, 120_000),
    maxCallDurationMs: integerOption(
      options.maxCallDurationMs,
      DEFAULT_MICROSOFT_GET_TRANSPORT_LIMITS.maxCallDurationMs,
      "maxCallDurationMs",
      25,
      2 * 60 * 60 * 1000
    ),
    maxUrlBytes: integerOption(options.maxUrlBytes, DEFAULT_MICROSOFT_GET_TRANSPORT_LIMITS.maxUrlBytes, "maxUrlBytes", 256, 64 * 1024),
    maxRequestBodyBytes: integerOption(
      options.maxRequestBodyBytes,
      DEFAULT_MICROSOFT_GET_TRANSPORT_LIMITS.maxRequestBodyBytes,
      "maxRequestBodyBytes",
      256,
      1024 * 1024
    ),
    maxResponseBodyBytes: integerOption(
      options.maxResponseBodyBytes,
      DEFAULT_MICROSOFT_GET_TRANSPORT_LIMITS.maxResponseBodyBytes,
      "maxResponseBodyBytes",
      256,
      128 * MIB
    ),
    maxTotalResponseBodyBytes: integerOption(
      options.maxTotalResponseBodyBytes,
      DEFAULT_MICROSOFT_GET_TRANSPORT_LIMITS.maxTotalResponseBodyBytes,
      "maxTotalResponseBodyBytes",
      256,
      512 * MIB
    ),
    maxPages: integerOption(options.maxPages, DEFAULT_MICROSOFT_GET_TRANSPORT_LIMITS.maxPages, "maxPages", 1, 10_000)
  };
  if (limits.maxTotalResponseBodyBytes < limits.maxResponseBodyBytes) {
    throw new RangeError("maxTotalResponseBodyBytes must be at least maxResponseBodyBytes");
  }
  return Object.freeze(limits);
}

function validateRetryPolicy(value) {
  const record = value === undefined ? {} : assertOnlyKnownOptions(value, RETRY_OPTIONS, "Microsoft GET transport retry");
  const policy = {
    maxAttempts: integerOption(record.maxAttempts, DEFAULT_MICROSOFT_GET_TRANSPORT_RETRY.maxAttempts, "retry.maxAttempts", 1, 10),
    baseDelayMs: integerOption(record.baseDelayMs, DEFAULT_MICROSOFT_GET_TRANSPORT_RETRY.baseDelayMs, "retry.baseDelayMs", 0, 60_000),
    maxDelayMs: integerOption(record.maxDelayMs, DEFAULT_MICROSOFT_GET_TRANSPORT_RETRY.maxDelayMs, "retry.maxDelayMs", 0, 10 * 60 * 1000)
  };
  if (policy.maxDelayMs < policy.baseDelayMs) throw new RangeError("retry.maxDelayMs must be at least retry.baseDelayMs");
  return Object.freeze(policy);
}

function rawPathFromAbsoluteUrl(raw) {
  const scheme = raw.indexOf("://");
  if (scheme < 0) return "";
  const pathStart = raw.indexOf("/", scheme + 3);
  if (pathStart < 0) return "";
  const queryStart = raw.search(/[?#]/u);
  return raw.slice(pathStart, queryStart >= pathStart ? queryStart : raw.length);
}

function canonicalPath(pathname) {
  return pathname.length > 1 && pathname.endsWith("/") ? pathname.slice(0, -1) : pathname;
}

function matchedEndpoint(url) {
  const path = canonicalPath(url.pathname);
  for (const endpoint of MICROSOFT_GET_ENDPOINT_ALLOWLIST) {
    if (url.origin !== endpoint.origin) continue;
    if (endpoint.match === "exact" && path === endpoint.pathPrefix) return endpoint;
    if (endpoint.match === "group-transitive-members" && GROUP_TRANSITIVE_MEMBERS.test(url.pathname)) return endpoint;
  }
  return null;
}

function normalizedQueryName(name) {
  return name.toLowerCase().replaceAll(/[$@._-]/gu, "");
}

function queryEntries(url, errorCode) {
  const seen = new Set();
  const entries = [];
  for (const [name, value] of url.searchParams) {
    const folded = name.toLowerCase();
    if (!name || CONTROL_CHARACTERS.test(name) || CONTROL_CHARACTERS.test(value) || seen.has(folded)) {
      throw transportError(errorCode);
    }
    seen.add(folded);
    if (TENANT_QUERY_NAMES.has(normalizedQueryName(name))) throw transportError(errorCode);
    entries.push([folded, value]);
  }
  return entries;
}

function validateTarget(rawValue, limits, errorCode) {
  if (typeof rawValue !== "string" || !rawValue || CONTROL_CHARACTERS.test(rawValue)) {
    throw transportError(errorCode);
  }
  if (encoder.encode(rawValue).byteLength > limits.maxUrlBytes) throw transportError(errorCode);
  const rawPath = rawPathFromAbsoluteUrl(rawValue);
  if (!rawPath || rawPath.includes("%") || rawPath.includes("\\") || RAW_PATH_TRAVERSAL.test(rawPath)) {
    throw transportError(errorCode);
  }
  let url;
  try {
    url = new URL(rawValue);
  } catch {
    throw transportError(errorCode);
  }
  if (url.protocol !== "https:" || url.username || url.password || url.port || url.hash || url.pathname.includes("//")) {
    throw transportError(errorCode);
  }
  const endpoint = matchedEndpoint(url);
  if (!endpoint) throw transportError(errorCode);
  const entries = queryEntries(url, errorCode);
  return { url, endpoint, entries, canonicalPath: canonicalPath(url.pathname) };
}

function stableQuery(entries) {
  const stable = new Map();
  for (const [name, value] of entries) {
    if (!PAGINATION_QUERY_NAMES.has(name)) stable.set(name, value);
  }
  return stable;
}

/**
 * A nextLink may drop stable query options (services sometimes encode them
 * into $skiptoken) but can never add or change one: that could only narrow
 * or widen the collection behind the caller's back.
 */
function stableQueryWithinInitial(initial, entries) {
  const next = stableQuery(entries);
  for (const [name, value] of next) {
    if (!initial.has(name) || initial.get(name) !== value) return false;
  }
  return true;
}

function validateNextLink(nextLink, initial, limits) {
  if (typeof nextLink !== "string" || !nextLink) throw transportError("pagination-link-invalid");
  const next = validateTarget(nextLink, limits, "pagination-link-invalid");
  if (
    next.url.origin !== initial.url.origin
    || next.endpoint.id !== initial.endpoint.id
    || next.canonicalPath !== initial.canonicalPath
    || !stableQueryWithinInitial(initial.stableQuery, next.entries)
  ) {
    throw transportError("pagination-link-invalid");
  }
  return next;
}

function normalizeTenantId(value) {
  if (typeof value !== "string" || !UUID.test(value)) throw transportError("tenant-context-invalid");
  return value.toLowerCase();
}

function validateSignal(signal) {
  if (signal === undefined) return null;
  if (
    !signal
    || typeof signal.aborted !== "boolean"
    || typeof signal.addEventListener !== "function"
    || typeof signal.removeEventListener !== "function"
  ) {
    throw transportError("request-contract-invalid");
  }
  return signal;
}

function validateDeadlineAt(value) {
  if (value === undefined || value === null) return Number.POSITIVE_INFINITY;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) throw transportError("request-contract-invalid");
  return value;
}

function normalizeDirectoryObjectIds(value) {
  if (
    !Array.isArray(value)
    || value.length < 1
    || value.length > MICROSOFT_DIRECTORY_OBJECTS_BY_IDS_ENDPOINT.maxIds
  ) {
    throw transportError("request-contract-invalid");
  }
  const ids = [];
  const seen = new Set();
  for (const candidate of value) {
    if (typeof candidate !== "string" || !DIRECTORY_OBJECT_ID.test(candidate)) {
      throw transportError("request-contract-invalid");
    }
    const id = candidate.toLowerCase();
    if (seen.has(id)) throw transportError("request-contract-invalid");
    seen.add(id);
    ids.push(id);
  }
  return Object.freeze(ids);
}

function normalizeDirectoryObjectTypes(value) {
  if (value === undefined) return null;
  if (!Array.isArray(value) || value.length < 1) throw transportError("request-contract-invalid");
  const allowed = new Set(MICROSOFT_DIRECTORY_OBJECTS_BY_IDS_ENDPOINT.allowedTypes);
  const types = [];
  const seen = new Set();
  for (const type of value) {
    if (typeof type !== "string" || !allowed.has(type) || seen.has(type)) {
      throw transportError("request-contract-invalid");
    }
    seen.add(type);
    types.push(type);
  }
  return Object.freeze(types);
}

function validateDirectoryObjectsResponse(document, requestedIds) {
  if (Object.hasOwn(document, "@odata.nextLink")) throw transportError("pagination-link-invalid");
  if (!Array.isArray(document.value) || document.value.length > requestedIds.size) {
    throw transportError("semantic-response-invalid");
  }
  const items = [];
  const returnedIds = new Set();
  for (const value of document.value) {
    const item = asRecord(value);
    const id = typeof item?.id === "string" ? item.id.toLowerCase() : "";
    const odataType = item?.["@odata.type"];
    if (
      !item
      || !DIRECTORY_OBJECT_ID.test(id)
      || !requestedIds.has(id)
      || returnedIds.has(id)
      || typeof odataType !== "string"
      || !DIRECTORY_OBJECT_TYPE.test(odataType)
    ) {
      throw transportError("semantic-response-invalid");
    }
    returnedIds.add(id);
    items.push(item);
  }
  return Object.freeze(items);
}

function header(response, name) {
  try {
    return response?.headers?.get?.(name) ?? null;
  } catch {
    throw transportError("response-contract-invalid");
  }
}

function optionalHeader(response, name) {
  try {
    const value = response?.headers?.get?.(name);
    return typeof value === "string" ? value.trim() : null;
  } catch {
    return null;
  }
}

/** Retry-After as delta-seconds or HTTP-date (RFC 9110 section 10.2.3). */
export function parseRetryAfterMs(value, nowMs = Date.now()) {
  if (typeof value !== "string") return null;
  const raw = value.trim();
  if (!raw) return null;
  if (/^\d{1,10}$/u.test(raw)) return Math.min(Number(raw) * 1000, MAX_RETRY_AFTER_MS);
  if (!/^[A-Za-z]{3}, \d{2} [A-Za-z]{3} \d{4} \d{2}:\d{2}:\d{2} GMT$/u.test(raw)) return null;
  const at = Date.parse(raw);
  if (!Number.isFinite(at)) return null;
  return Math.min(Math.max(0, at - nowMs), MAX_RETRY_AFTER_MS);
}

function responseDiagnostics(response) {
  return {
    requestId: optionalHeader(response, "request-id") ?? optionalHeader(response, "x-ms-request-id"),
    clientRequestId: optionalHeader(response, "client-request-id")
  };
}

async function cancelBody(response) {
  try {
    await response?.body?.cancel?.();
  } catch {
    // Cancellation is best-effort; the public error remains sanitized.
  }
}

function validateResponseBoundary(response, requested) {
  let status;
  let redirected;
  let responseUrl;
  let type;
  try {
    status = response?.status;
    redirected = response?.redirected;
    responseUrl = response?.url;
    type = response?.type;
  } catch {
    throw transportError("response-contract-invalid");
  }
  if (!Number.isSafeInteger(status) || status < 100 || status > 599) {
    throw transportError("response-contract-invalid");
  }
  if (redirected !== false || type === "opaqueredirect" || (status >= 300 && status < 400)) {
    throw transportError("redirect-rejected");
  }
  if (typeof responseUrl === "string" && responseUrl && responseUrl !== requested.href) {
    throw transportError("redirect-rejected");
  }
  return status;
}

function declaredLength(response, maxResponseBodyBytes) {
  const value = header(response, "content-length");
  if (value === null || value === "") return null;
  if (!/^\d+$/u.test(value.trim())) throw transportError("response-contract-invalid");
  const length = Number(value);
  if (!Number.isSafeInteger(length)) throw transportError("response-contract-invalid");
  if (length > maxResponseBodyBytes) throw transportError("response-body-too-large");
  return length;
}

async function readBoundedJson(response, maxResponseBodyBytes) {
  const contentType = header(response, "content-type");
  if (typeof contentType !== "string" || !JSON_CONTENT_TYPE.test(contentType.trim())) {
    await cancelBody(response);
    throw transportError("content-type-invalid");
  }
  declaredLength(response, maxResponseBodyBytes);
  let reader;
  try {
    reader = response?.body?.getReader?.();
  } catch {
    throw transportError("response-contract-invalid");
  }
  if (!reader || typeof reader.read !== "function") throw transportError("response-contract-invalid");
  const chunks = [];
  let byteLength = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!(value instanceof Uint8Array)) throw transportError("response-contract-invalid");
      byteLength += value.byteLength;
      if (byteLength > maxResponseBodyBytes) {
        try { await reader.cancel(); } catch { /* best effort */ }
        throw transportError("response-body-too-large");
      }
      chunks.push(value);
    }
  } catch (error) {
    if (error instanceof MicrosoftGetTransportError) throw error;
    throw transportError("response-read-failed");
  }
  const bytes = new Uint8Array(byteLength);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    throw transportError("response-json-invalid");
  }
  try {
    const document = parseJsonRejectingDuplicateKeys(text);
    if (!asRecord(document)) throw transportError("response-json-invalid");
    return { document, byteLength };
  } catch (error) {
    if (error instanceof MicrosoftGetTransportError) throw error;
    throw transportError("response-json-invalid");
  }
}

/**
 * Extracts only the machine-readable error.code of a Graph/MDE error body.
 * Messages, targets and inner errors are discarded: they can echo tenant data.
 */
async function serviceErrorCode(response) {
  try {
    const parsed = await readBoundedJson(response, MAX_ERROR_BODY_BYTES);
    const code = parsed.document?.error?.code;
    return typeof code === "string" && SERVICE_CODE.test(code) ? code : null;
  } catch {
    await cancelBody(response);
    return null;
  }
}

async function httpFailure(response, status) {
  const diagnostics = responseDiagnostics(response);
  const retryAfterMs = parseRetryAfterMs(optionalHeader(response, "retry-after"));
  const serviceCode = await serviceErrorCode(response);
  return transportError("http-error", {
    status,
    serviceCode,
    requestId: diagnostics.requestId,
    clientRequestId: diagnostics.clientRequestId,
    retryAfterMs: retryAfterMs ?? undefined
  });
}

function isRetryable(error) {
  if (!(error instanceof MicrosoftGetTransportError)) return false;
  if (error.code === "http-error") return MICROSOFT_GET_RETRYABLE_STATUSES.includes(error.status);
  return ["network-failed", "request-timeout", "response-read-failed"].includes(error.code);
}

function retryDelayMs(error, attempt, retryPolicy, random) {
  if (Number.isSafeInteger(error.retryAfterMs)) return error.retryAfterMs;
  const exponential = Math.min(retryPolicy.maxDelayMs, retryPolicy.baseDelayMs * (2 ** Math.min(attempt - 1, 20)));
  const value = random();
  const jitter = typeof value === "number" && value >= 0 && value < 1 ? value : 0.5;
  // Equal jitter keeps at least half of the backoff while spreading retries.
  return Math.round(exponential / 2 + (exponential / 2) * jitter);
}

const defaultSleep = (ms, signal) => new Promise((resolve, reject) => {
  const onAbort = () => {
    clearTimeout(timer);
    reject(transportError("request-aborted"));
  };
  const timer = setTimeout(() => {
    signal?.removeEventListener?.("abort", onAbort);
    resolve();
  }, ms);
  if (signal) {
    if (signal.aborted) onAbort();
    else signal.addEventListener("abort", onAbort, { once: true });
  }
});

/**
 * Runs one bounded operation (token acquisition or one HTTP attempt). The
 * per-attempt timeout is clipped to the call deadline; which of both fired
 * decides between request-timeout (retryable) and deadline-exceeded (final).
 * A signal-ignoring operation is still bounded by the race.
 */
async function runAttempt(operation, { timeoutMs, callDeadlineMs, externalSignal }) {
  if (externalSignal?.aborted) throw transportError("request-aborted");
  const remainingMs = callDeadlineMs - Date.now();
  if (remainingMs <= 0) throw transportError("deadline-exceeded");
  const clipped = remainingMs < timeoutMs;
  const controller = new AbortController();
  let rejectAttempt;
  const bound = new Promise((resolve, reject) => { rejectAttempt = reject; });
  const abort = code => {
    if (controller.signal.aborted) return;
    rejectAttempt(transportError(code));
    controller.abort(code);
  };
  const onExternalAbort = () => abort("request-aborted");
  const timer = setTimeout(() => abort(clipped ? "deadline-exceeded" : "request-timeout"), Math.max(1, Math.min(timeoutMs, remainingMs)));
  if (externalSignal) externalSignal.addEventListener("abort", onExternalAbort, { once: true });
  try {
    return await Promise.race([Promise.resolve().then(() => operation(controller.signal)), bound]);
  } finally {
    clearTimeout(timer);
    if (externalSignal) externalSignal.removeEventListener("abort", onExternalAbort);
    if (!controller.signal.aborted) controller.abort();
  }
}

async function acquireToken(acquireAccessToken, context, bounds) {
  let token;
  try {
    token = await runAttempt(
      signal => acquireAccessToken(Object.freeze({ ...context, signal })),
      bounds
    );
  } catch (error) {
    if (error instanceof MicrosoftGetTransportError
      && ["request-aborted", "request-timeout", "deadline-exceeded"].includes(error.code)) {
      throw error;
    }
    throw transportError("authorization-failed", { upstream: error });
  }
  if (
    typeof token !== "string"
    || token.length < 1
    || token.length > 32 * 1024
    || TOKEN_FORBIDDEN_CHARACTERS.test(token)
  ) {
    throw transportError("authorization-invalid");
  }
  return token;
}

/**
 * Executes one logical request with bounded, deadline-aware retries of
 * transient failures (HTTP 429/503/504, network errors, per-request timeouts
 * and interrupted bodies). stats collects the retry count and the request ids
 * of retried attempts for operator diagnostics.
 */
async function requestWithRetry(attemptOnce, { bounds, retryPolicy, sleep, random, stats }) {
  for (let attempt = 1; ; attempt += 1) {
    try {
      return await runAttempt(attemptOnce, bounds);
    } catch (error) {
      if (!isRetryable(error) || attempt >= retryPolicy.maxAttempts || bounds.externalSignal?.aborted) throw error;
      const delay = retryDelayMs(error, attempt, retryPolicy, random);
      if (Date.now() + delay >= bounds.callDeadlineMs) throw error;
      stats.retries += 1;
      if (error.requestId && stats.requestIds.length < MAX_REPORTED_REQUEST_IDS && !stats.requestIds.includes(error.requestId)) {
        stats.requestIds.push(error.requestId);
      }
      try {
        await sleep(delay, bounds.externalSignal ?? undefined);
      } catch {
        throw transportError("request-aborted");
      }
      if (bounds.externalSignal?.aborted) throw transportError("request-aborted");
    }
  }
}

function effectivePageLimit(endpoint, limits) {
  const floor = Number.isSafeInteger(endpoint?.pageBodyBytesFloor) ? endpoint.pageBodyBytesFloor : 0;
  return Math.min(limits.maxTotalResponseBodyBytes, Math.max(limits.maxResponseBodyBytes, floor));
}

async function executePages({
  initial,
  tenantId,
  bounds,
  fetchImpl,
  acquireAccessToken,
  limits,
  retryPolicy,
  sleep,
  random
}) {
  const stats = { retries: 0, requestIds: [] };
  const pages = [];
  let token = null;
  try {
    const seen = new Set();
    const pageLimit = effectivePageLimit(initial.endpoint, limits);
    let current = initial;
    let totalResponseBodyBytes = 0;
    while (true) {
      if (bounds.externalSignal?.aborted) throw transportError("request-aborted");
      if (pages.length >= limits.maxPages) throw transportError("pagination-limit");
      if (seen.has(current.url.href)) throw transportError("pagination-cycle");
      seen.add(current.url.href);
      // The token is requested per page: a long collection may outlive the
      // token it started with, and the provider serves it from its cache
      // until shortly before expiry.
      token = await acquireToken(acquireAccessToken, { tenantId, resourceOrigin: initial.url.origin }, bounds);
      const target = current;
      const bearer = token;
      const page = await requestWithRetry(async signal => {
        let response;
        try {
          response = await fetchImpl(target.url.href, {
            method: "GET",
            headers: Object.freeze({
              Accept: "application/json",
              Authorization: `Bearer ${bearer}`
            }),
            redirect: "error",
            cache: "no-store",
            credentials: "omit",
            referrerPolicy: "no-referrer",
            signal
          });
        } catch {
          if (signal.aborted) throw transportError("request-aborted");
          throw transportError("network-failed");
        }
        let status;
        try {
          status = validateResponseBoundary(response, target.url);
        } catch (error) {
          await cancelBody(response);
          throw error;
        }
        if (status < 200 || status >= 300) throw await httpFailure(response, status);
        return readBoundedJson(response, pageLimit);
      }, { bounds, retryPolicy, sleep, random, stats });
      totalResponseBodyBytes += page.byteLength;
      if (totalResponseBodyBytes > limits.maxTotalResponseBodyBytes) {
        throw transportError("response-body-too-large");
      }
      pages.push(page.document);
      const nextLink = page.document["@odata.nextLink"];
      if (nextLink === undefined || nextLink === null) {
        return Object.freeze({
          pages: Object.freeze(pages),
          pageCount: pages.length,
          responseBodyBytes: totalResponseBodyBytes,
          tenantId,
          endpointId: initial.endpoint.id,
          retries: stats.retries,
          requestIds: Object.freeze([...stats.requestIds])
        });
      }
      current = validateNextLink(nextLink, initial, limits);
    }
  } catch (error) {
    throw withCallContext(error, { pagesRead: pages.length, retries: stats.retries });
  } finally {
    token = null;
  }
}

async function executeDirectoryObjectsByIds({
  ids,
  types,
  tenantId,
  bounds,
  fetchImpl,
  acquireAccessToken,
  limits,
  retryPolicy,
  sleep,
  random
}) {
  const endpoint = MICROSOFT_DIRECTORY_OBJECTS_BY_IDS_ENDPOINT;
  const target = new URL(endpoint.url);
  const body = JSON.stringify(types ? { ids, types } : { ids });
  if (encoder.encode(body).byteLength > limits.maxRequestBodyBytes) {
    throw transportError("request-body-too-large");
  }
  const stats = { retries: 0, requestIds: [] };
  let token = null;
  try {
    token = await acquireToken(acquireAccessToken, { tenantId, resourceOrigin: endpoint.origin }, bounds);
    const bearer = token;
    const parsed = await requestWithRetry(async signal => {
      let response;
      try {
        response = await fetchImpl(endpoint.url, {
          method: endpoint.method,
          headers: Object.freeze({
            Accept: "application/json",
            Authorization: `Bearer ${bearer}`,
            "Content-Type": "application/json"
          }),
          body,
          redirect: "error",
          cache: "no-store",
          credentials: "omit",
          referrerPolicy: "no-referrer",
          signal
        });
      } catch {
        if (signal.aborted) throw transportError("request-aborted");
        throw transportError("network-failed");
      }
      let status;
      try {
        status = validateResponseBoundary(response, target);
      } catch (error) {
        await cancelBody(response);
        throw error;
      }
      if (status < 200 || status >= 300) throw await httpFailure(response, status);
      return readBoundedJson(response, limits.maxResponseBodyBytes);
    }, { bounds, retryPolicy, sleep, random, stats });
    const requestedIds = new Set(ids);
    const items = validateDirectoryObjectsResponse(parsed.document, requestedIds);
    return Object.freeze({
      items,
      itemCount: items.length,
      responseBodyBytes: parsed.byteLength,
      tenantId,
      endpointId: endpoint.id,
      retries: stats.retries,
      requestIds: Object.freeze([...stats.requestIds])
    });
  } catch (error) {
    throw withCallContext(error, { pagesRead: 0, retries: stats.retries });
  } finally {
    token = null;
  }
}

/**
 * Creates a credential-provider-neutral Microsoft collection transport.
 * The returned surface has no method, body, header, token or generic proxy
 * escape hatch: every request is a bounded GET to the fixed allowlist above,
 * plus the one fixed semantic read POST. capabilities.transientRetries tells
 * callers that transient failures are already retried per page here.
 */
export function createMicrosoftGetTransport(options = {}) {
  const value = assertOnlyKnownOptions(options, FACTORY_OPTIONS, "Microsoft GET transport options");
  const fetchImpl = value.fetchImpl ?? globalThis.fetch?.bind(globalThis);
  if (typeof fetchImpl !== "function") throw new TypeError("Microsoft GET transport fetchImpl is required");
  if (typeof value.acquireAccessToken !== "function") {
    throw new TypeError("Microsoft GET transport acquireAccessToken port is required");
  }
  if (value.sleep !== undefined && typeof value.sleep !== "function") {
    throw new TypeError("Microsoft GET transport sleep must be a function");
  }
  if (value.random !== undefined && typeof value.random !== "function") {
    throw new TypeError("Microsoft GET transport random must be a function");
  }
  const limits = validateLimits(value);
  const retryPolicy = validateRetryPolicy(value.retry);
  const sleep = value.sleep ?? defaultSleep;
  const random = value.random ?? Math.random;

  const callBounds = (externalSignal, deadlineAt) => Object.freeze({
    timeoutMs: limits.timeoutMs,
    callDeadlineMs: Math.min(Date.now() + limits.maxCallDurationMs, deadlineAt),
    externalSignal
  });

  const getJsonPages = async request => {
    const input = assertOnlyKnownOptions(request, REQUEST_OPTIONS, "Microsoft GET request");
    const tenantId = normalizeTenantId(input.tenantId);
    const externalSignal = validateSignal(input.signal);
    const deadlineAt = validateDeadlineAt(input.deadlineAt);
    if (externalSignal?.aborted) throw transportError("request-aborted");
    const target = validateTarget(input.url, limits, "target-not-allowed");
    const initial = Object.freeze({ ...target, stableQuery: stableQuery(target.entries) });
    return executePages({
      initial,
      tenantId,
      bounds: callBounds(externalSignal, deadlineAt),
      fetchImpl,
      acquireAccessToken: value.acquireAccessToken,
      limits,
      retryPolicy,
      sleep,
      random
    });
  };

  const getDirectoryObjectsByIds = async request => {
    const input = assertOnlyKnownOptions(
      request,
      DIRECTORY_OBJECT_REQUEST_OPTIONS,
      "Microsoft directoryObjects/getByIds request"
    );
    const tenantId = normalizeTenantId(input.tenantId);
    const ids = normalizeDirectoryObjectIds(input.ids);
    const types = normalizeDirectoryObjectTypes(input.types);
    const externalSignal = validateSignal(input.signal);
    const deadlineAt = validateDeadlineAt(input.deadlineAt);
    if (externalSignal?.aborted) throw transportError("request-aborted");
    return executeDirectoryObjectsByIds({
      ids,
      types,
      tenantId,
      bounds: callBounds(externalSignal, deadlineAt),
      fetchImpl,
      acquireAccessToken: value.acquireAccessToken,
      limits,
      retryPolicy,
      sleep,
      random
    });
  };

  return Object.freeze({
    apiVersion: MICROSOFT_GET_TRANSPORT_API_VERSION,
    mode: "read-only",
    capabilities: Object.freeze({ microsoftWrite: false, directoryObjectsByIds: true, transientRetries: true }),
    limits,
    retry: retryPolicy,
    getJsonPages,
    getDirectoryObjectsByIds
  });
}

export default createMicrosoftGetTransport;

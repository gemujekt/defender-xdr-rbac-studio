import { createServer as createNodeHttpServer } from "node:http";
import { randomUUID } from "node:crypto";

export const READ_ONLY_BFF_HTTP_API_VERSION = "1.0.0";
export const DEFAULT_READ_ONLY_BFF_HTTP_LIMITS = Object.freeze({
  maxUrlBytes: 8 * 1024,
  maxRequestBodyBytes: 0,
  maxResponseBodyBytes: 32 * 1024 * 1024
});

export const READ_ONLY_BFF_SECURITY_HEADERS = Object.freeze({
  "Cache-Control": "no-store, max-age=0",
  Pragma: "no-cache",
  "Surrogate-Control": "no-store",
  "Content-Type": "application/json; charset=utf-8",
  "Content-Security-Policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
  "Referrer-Policy": "no-referrer",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "X-Defender-RBAC-Mode": "read-only",
  Vary: "Authorization"
});

const encoder = new TextEncoder();
const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;

function byteLength(value) {
  return encoder.encode(String(value)).byteLength;
}

function header(request, name) {
  const headers = request?.headers;
  if (!headers) return null;
  if (typeof headers.get === "function") return headers.get(name);
  const value = headers[String(name).toLowerCase()] ?? headers[name];
  return Array.isArray(value) ? value.join(",") : value == null ? null : String(value);
}

function baseError(code, message) {
  return { apiVersion: READ_ONLY_BFF_HTTP_API_VERSION, error: { code, message } };
}

function validateLimits(limits) {
  const value = { ...DEFAULT_READ_ONLY_BFF_HTTP_LIMITS, ...(asRecord(limits) || {}) };
  if (!Number.isSafeInteger(value.maxUrlBytes) || value.maxUrlBytes < 256) {
    throw new RangeError("Read-only BFF maxUrlBytes must be a safe integer of at least 256");
  }
  if (value.maxRequestBodyBytes !== 0) {
    throw new RangeError("Read-only BFF GET endpoints require maxRequestBodyBytes to remain zero");
  }
  if (!Number.isSafeInteger(value.maxResponseBodyBytes) || value.maxResponseBodyBytes < 1_024) {
    throw new RangeError("Read-only BFF maxResponseBodyBytes must be a safe integer of at least 1024");
  }
  return Object.freeze(value);
}

function isPublicHealthPath(rawUrl) {
  if (typeof rawUrl !== "string") return false;
  try {
    const url = new URL(rawUrl, "https://read-only-bff.invalid");
    return rawUrl.startsWith("/")
      && !rawUrl.startsWith("//")
      && !url.search
      && !url.hash
      && url.pathname === "/api/v1/health";
  } catch {
    return false;
  }
}

function declaredRequestBodySize(request) {
  const transferEncoding = header(request, "transfer-encoding");
  if (transferEncoding) return Number.POSITIVE_INFINITY;
  const contentLength = header(request, "content-length");
  if (contentLength === null || contentLength === "") return 0;
  if (!/^\d+$/u.test(contentLength.trim())) return Number.NaN;
  const bytes = Number(contentLength);
  return Number.isSafeInteger(bytes) ? bytes : Number.NaN;
}

function responseStatus(value) {
  return Number.isSafeInteger(value) && value >= 100 && value <= 599 ? value : 500;
}

function normalizedResult(result) {
  const candidate = asRecord(result);
  if (!candidate || !asRecord(candidate.body)) {
    return { status: 500, body: baseError("invalid-service-response", "The read-only service returned an invalid response") };
  }
  return { status: responseStatus(candidate.status), body: candidate.body };
}

function bodyErrorCode(body) {
  const code = asRecord(asRecord(body)?.error)?.code;
  return typeof code === "string" && /^[a-z0-9][a-z0-9.-]{0,127}$/u.test(code) ? code : null;
}

function serializeWithinLimit(result, requestId, maxResponseBodyBytes) {
  const body = { ...result.body, requestId };
  let serialized;
  try {
    serialized = JSON.stringify(body);
  } catch {
    serialized = JSON.stringify({
      ...baseError("response-serialization-failed", "The read-only response could not be serialized"),
      requestId
    });
    return { status: 500, serialized, code: "response-serialization-failed" };
  }
  if (byteLength(serialized) <= maxResponseBodyBytes) {
    return { status: result.status, serialized, code: bodyErrorCode(result.body) };
  }
  serialized = JSON.stringify({
    ...baseError("response-body-too-large", "The read-only response exceeds the configured disclosure limit"),
    requestId
  });
  return { status: 503, serialized, code: "response-body-too-large" };
}

function writeJson(response, { status, body }, requestId, limits, extraHeaders = {}) {
  const serialized = serializeWithinLimit({ status, body }, requestId, limits.maxResponseBodyBytes);
  response.statusCode = serialized.status;
  for (const [name, value] of Object.entries({ ...READ_ONLY_BFF_SECURITY_HEADERS, ...extraHeaders })) {
    response.setHeader(name, value);
  }
  response.setHeader("X-Request-Id", requestId);
  response.setHeader("Content-Length", byteLength(serialized.serialized));
  response.end(serialized.serialized);
  return { status: serialized.status, code: serialized.code };
}

// Operator logs must never become an injection channel: control characters
// are replaced and the request target is bounded before it reaches a logger.
function loggablePath(rawUrl) {
  if (typeof rawUrl !== "string") return "";
  const normalized = rawUrl.replace(/[\u0000-\u001f\u007f-\u009f]/gu, "?");
  return normalized.length > 512 ? `${normalized.slice(0, 512)}…` : normalized;
}

function elapsedMs(startedAt) {
  return Math.max(0, Math.round(performance.now() - startedAt));
}

/**
 * Node HTTP adapter for the read-only query service. The adapter requires an
 * authentication port at construction time. It rejects every non-GET method
 * and every request body before authentication or application dispatch.
 *
 * The optional `onResult` observer receives one frozen event per request
 * (request ID, method, bounded path, status, error code, duration and the
 * service's non-enumerable server-side detail). It exists so an operator can
 * find the request ID shown to a user in the server log; nothing it receives
 * is ever added to the HTTP response, and observer failures are ignored.
 */
export function createReadOnlyBffHttpHandler({
  queryService,
  authenticate,
  requestIdFactory = randomUUID,
  limits,
  onResult = null
}) {
  if (typeof queryService?.execute !== "function") throw new TypeError("Read-only BFF queryService.execute is required");
  if (typeof authenticate !== "function") throw new TypeError("Read-only BFF authenticate port is required");
  if (typeof requestIdFactory !== "function") throw new TypeError("Read-only BFF requestIdFactory is required");
  if (onResult !== null && typeof onResult !== "function") throw new TypeError("Read-only BFF onResult must be a function");
  const normalizedLimits = validateLimits(limits);

  function report(event) {
    if (!onResult) return;
    try {
      const outcome = onResult(Object.freeze(event));
      if (typeof outcome?.catch === "function") outcome.catch(() => {});
    } catch {
      // Logging is best effort and must never alter the read-only response.
    }
  }

  async function handle(request, response, requestId, startedAt) {
    const method = typeof request?.method === "string" ? request.method.toUpperCase() : "";
    const rawUrl = request?.url;
    const finish = (written, { detail = null, error = null } = {}) => report({
      requestId,
      method: method.slice(0, 16),
      path: loggablePath(rawUrl),
      status: written.status,
      code: written.code,
      durationMs: elapsedMs(startedAt),
      detail,
      error
    });

    if (method !== "GET") {
      finish(writeJson(response, {
        status: 405,
        body: baseError("method-not-allowed", "Only GET is allowed")
      }, requestId, normalizedLimits, { Allow: "GET" }));
      return;
    }

    if (typeof rawUrl !== "string" || byteLength(rawUrl) > normalizedLimits.maxUrlBytes) {
      finish(writeJson(response, {
        status: 414,
        body: baseError("request-url-too-long", "The request URL exceeds the configured limit")
      }, requestId, normalizedLimits));
      return;
    }
    const requestBodySize = declaredRequestBodySize(request);
    if (!Number.isFinite(requestBodySize)) {
      finish(writeJson(response, {
        status: Number.isNaN(requestBodySize) ? 400 : 413,
        body: baseError(
          Number.isNaN(requestBodySize) ? "content-length-invalid" : "request-body-not-allowed",
          Number.isNaN(requestBodySize) ? "Content-Length is invalid" : "Read-only GET endpoints do not accept a request body"
        )
      }, requestId, normalizedLimits));
      return;
    }
    if (requestBodySize > normalizedLimits.maxRequestBodyBytes) {
      finish(writeJson(response, {
        status: 413,
        body: baseError("request-body-not-allowed", "Read-only GET endpoints do not accept a request body")
      }, requestId, normalizedLimits));
      return;
    }

    let actor = null;
    let authenticationError = null;
    if (!isPublicHealthPath(rawUrl)) {
      try {
        actor = await authenticate(request, { requestId });
      } catch (error) {
        actor = null;
        authenticationError = error;
      }
      if (!actor) {
        finish(writeJson(response, {
          status: 401,
          body: baseError("unauthenticated", "Authentication is required")
        }, requestId, normalizedLimits, { "WWW-Authenticate": "Bearer" }), { error: authenticationError });
        return;
      }
    }

    let result;
    let detail = null;
    let serviceError = null;
    try {
      const serviceResult = await queryService.execute({ method, path: rawUrl, actor });
      detail = asRecord(serviceResult?.internal);
      result = normalizedResult(serviceResult);
    } catch (error) {
      serviceError = error;
      result = {
        status: 500,
        body: baseError("internal-read-failed", "The read-only request could not be completed")
      };
    }
    const extraHeaders = result.status === 405 ? { Allow: "GET" } : {};
    if (result.status === 401) extraHeaders["WWW-Authenticate"] = "Bearer";
    finish(writeJson(response, result, requestId, normalizedLimits, extraHeaders), { detail, error: serviceError });
  }

  return async function readOnlyBffHttpHandler(request, response) {
    const startedAt = performance.now();
    let requestId;
    try {
      requestId = String(requestIdFactory()).replace(/[^a-zA-Z0-9._:-]/gu, "").slice(0, 128) || randomUUID();
    } catch {
      requestId = randomUUID();
    }
    try {
      await handle(request, response, requestId, startedAt);
    } catch (error) {
      // A transport-level failure (for example a socket closed while headers
      // were written) must neither reject into the caller's event loop nor
      // leave the client waiting.
      if (!response.headersSent && !response.writableEnded) {
        try {
          const written = writeJson(response, {
            status: 500,
            body: baseError("internal-read-failed", "The read-only request could not be completed")
          }, requestId, normalizedLimits);
          report({
            requestId,
            method: typeof request?.method === "string" ? request.method.toUpperCase().slice(0, 16) : "",
            path: loggablePath(request?.url),
            status: written.status,
            code: written.code,
            durationMs: elapsedMs(startedAt),
            detail: null,
            error
          });
          return;
        } catch {
          // Fall through to destroying the response.
        }
      }
      if (typeof response.destroy === "function") response.destroy();
    }
  };
}

export function createReadOnlyBffHttpServer(options) {
  return createNodeHttpServer(createReadOnlyBffHttpHandler(options));
}

export default createReadOnlyBffHttpServer;

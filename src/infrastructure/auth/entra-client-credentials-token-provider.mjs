import { constants as cryptoConstants, createHash, createPrivateKey, randomUUID, sign as signPayload, X509Certificate } from "node:crypto";

export const ENTRA_TOKEN_PROVIDER_API_VERSION = "1.1.0";

/**
 * Resource origins the provider will ever request tokens for. The list is a
 * deliberate allowlist that mirrors the Microsoft GET transport allowlist:
 * Graph for Defender/Entra/PIM collections and the MDE machines API, which
 * requires its own token audience.
 */
export const ENTRA_TOKEN_RESOURCE_ORIGINS = Object.freeze([
  "https://graph.microsoft.com",
  "https://api.security.microsoft.com"
]);

/**
 * Fixed mapping from the called API origin to the requested token scope.
 * Microsoft Learn (Defender for Endpoint, "Create an app to access Microsoft
 * Defender for Endpoint without a user") requires tokens for the legacy
 * resource https://api.securitycenter.microsoft.com even when the API is called
 * at https://api.security.microsoft.com; any other audience yields 403.
 */
export const ENTRA_TOKEN_RESOURCE_SCOPES = Object.freeze({
  "https://graph.microsoft.com": "https://graph.microsoft.com/.default",
  "https://api.security.microsoft.com": "https://api.securitycenter.microsoft.com/.default"
});

export const DEFAULT_ENTRA_TOKEN_PROVIDER_LIMITS = Object.freeze({
  timeoutMs: 15_000,
  refreshSkewMs: 2 * 60 * 1000,
  assertionLifetimeMs: 10 * 60 * 1000
});

export const ENTRA_TOKEN_PROVIDER_ERROR_CODES = Object.freeze([
  "token-request-rejected",
  "token-request-failed",
  "token-request-timeout",
  "token-request-aborted",
  "token-response-invalid",
  "token-tenant-mismatch",
  "token-resource-not-allowed"
]);

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu;
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const CERTIFICATE_BLOCKS = /-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----/gu;
const OAUTH_ERROR = /^[a-z_]{1,64}$/u;
const FACTORY_OPTIONS = new Set([
  "tenantId",
  "clientId",
  "certificatePem",
  "clientSecret",
  "authorityHost",
  "fetchImpl",
  "clock",
  "timeoutMs",
  "refreshSkewMs"
]);

/**
 * Operator guidance for the AADSTS codes a client-credentials collector
 * realistically meets. The codes come from the token endpoint's error_codes
 * array; only the number is used, never the free-text error_description.
 */
const AADSTS_GUIDANCE = Object.freeze({
  7000215: "The client secret is invalid. Provide the secret value (not the secret ID).",
  7000222: "The client secret has expired. Create a new secret in the app registration.",
  700016: "The application (client ID) is unknown in this tenant. Check the client ID and tenant ID.",
  90002: "The tenant was not found. Check the tenant ID.",
  900023: "The tenant ID is invalid. Check the tenant ID.",
  700027: "The client assertion signature is invalid or the certificate is not registered in the app registration.",
  700024: "The client assertion is outside its validity period. Check the system clock of the host running the collector.",
  7000112: "The application is disabled in the tenant.",
  500011: "The requested resource is not provisioned in the tenant. --include-mde-machines requires Defender for Endpoint (WindowsDefenderATP) to be active in the tenant.",
  53003: "A Conditional Access policy blocks the sign-in of the service identity.",
  70011: "The requested scope is invalid.",
  1002012: "The requested scope is invalid.",
  65001: "Admin consent is missing for the application."
});

class EntraTokenProviderError extends Error {
  constructor(code, message, { status, oauthError, aadstsCode, correlationId } = {}) {
    super(message);
    this.name = "EntraTokenProviderError";
    this.code = code;
    if (Number.isSafeInteger(status) && status >= 100 && status <= 599) this.status = status;
    if (typeof oauthError === "string" && OAUTH_ERROR.test(oauthError)) this.oauthError = oauthError;
    if (typeof aadstsCode === "string" && /^AADSTS\d{1,10}$/u.test(aadstsCode)) this.aadstsCode = aadstsCode;
    if (typeof correlationId === "string" && GUID.test(correlationId)) this.correlationId = correlationId.toLowerCase();
  }

  toJSON() {
    const result = { name: this.name, code: this.code, message: this.message };
    for (const field of ["status", "oauthError", "aadstsCode", "correlationId"]) {
      if (this[field] !== undefined) result[field] = this[field];
    }
    return result;
  }
}

const providerError = (code, message, options) => new EntraTokenProviderError(code, message, options);

function normalizeUuid(value, label) {
  if (typeof value !== "string" || !UUID.test(value.trim())) {
    throw new TypeError(`${label} must be a GUID in the format xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx.`);
  }
  return value.trim().toLowerCase();
}

function nowMsFrom(clock) {
  const value = typeof clock === "function" ? clock() : clock.now();
  const milliseconds = value instanceof Date ? value.getTime() : typeof value === "number" ? value : Date.parse(value);
  if (!Number.isFinite(milliseconds)) throw new TypeError("The injected clock returned no valid point in time.");
  return milliseconds;
}

const base64Url = buffer => Buffer.from(buffer).toString("base64url");

/**
 * Selects the certificate that belongs to the private key. A PEM file may
 * carry a chain; the leaf is whichever certificate matches the key. A
 * mismatched pair would otherwise surface only at runtime as invalid_client.
 */
function certificateForPrivateKey(certificatePem, privateKey, nowMs) {
  const blocks = certificatePem.match(CERTIFICATE_BLOCKS) ?? [];
  if (!blocks.length) {
    throw new TypeError("certificatePem must contain a CERTIFICATE block (public certificate) in addition to the private key.");
  }
  let parsedAny = false;
  for (const block of blocks) {
    let certificate;
    try {
      certificate = new X509Certificate(block);
    } catch {
      continue;
    }
    parsedAny = true;
    let matches = false;
    try {
      matches = certificate.checkPrivateKey(privateKey);
    } catch {
      matches = false;
    }
    if (!matches) continue;
    const validFrom = Date.parse(certificate.validFrom);
    const validTo = Date.parse(certificate.validTo);
    if (Number.isFinite(validTo) && validTo <= nowMs) {
      throw new TypeError(`The certificate expired on ${new Date(validTo).toISOString()}. Create a new certificate and register it in the app registration and in the PEM file.`);
    }
    if (Number.isFinite(validFrom) && validFrom > nowMs) {
      throw new TypeError(`The certificate is only valid from ${new Date(validFrom).toISOString()}. Check the system clock or use a certificate that is already valid.`);
    }
    return { x5tS256: base64Url(createHash("sha256").update(certificate.raw).digest()) };
  }
  if (!parsedAny) throw new TypeError("certificatePem contains no readable X.509 certificate.");
  throw new TypeError("The certificate and private key in certificatePem do not belong together.");
}

function buildClientAssertion({ clientId, tokenEndpoint, privateKey, thumbprints, nowMs }) {
  // Microsoft Learn (certificate credentials): alg PS256 with PSS padding and
  // the SHA-256 certificate thumbprint in x5t#S256.
  const header = {
    alg: "PS256",
    typ: "JWT",
    "x5t#S256": thumbprints.x5tS256
  };
  const issuedAt = Math.floor(nowMs / 1000);
  const claims = {
    aud: tokenEndpoint,
    iss: clientId,
    sub: clientId,
    jti: randomUUID(),
    nbf: issuedAt,
    iat: issuedAt,
    exp: issuedAt + Math.floor(DEFAULT_ENTRA_TOKEN_PROVIDER_LIMITS.assertionLifetimeMs / 1000)
  };
  const signingInput = `${base64Url(JSON.stringify(header))}.${base64Url(JSON.stringify(claims))}`;
  const signature = signPayload("sha256", Buffer.from(signingInput), {
    key: privateKey,
    padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
    saltLength: cryptoConstants.RSA_PSS_SALTLEN_DIGEST
  });
  return `${signingInput}.${base64Url(signature)}`;
}

function validateTokenResponse(payload) {
  const accessToken = payload?.access_token;
  const expiresIn = payload?.expires_in;
  const tokenType = payload?.token_type;
  if (
    typeof accessToken !== "string"
    || accessToken.length < 1
    || accessToken.length > 32 * 1024
    || /[\u0000-\u0020\u007f]/u.test(accessToken)
    || String(tokenType ?? "").toLowerCase() !== "bearer"
  ) {
    throw providerError("token-response-invalid", "The Entra token endpoint response contains no usable access token.");
  }
  const lifetimeSeconds = Number(expiresIn);
  if (!Number.isFinite(lifetimeSeconds) || lifetimeSeconds < 60) {
    throw providerError("token-response-invalid", "The Entra token endpoint response states no reliable validity period.");
  }
  return { accessToken, lifetimeMs: Math.floor(lifetimeSeconds * 1000) };
}

function rejectionDetails(payload) {
  const oauthError = typeof payload?.error === "string" && OAUTH_ERROR.test(payload.error) ? payload.error : null;
  const firstCode = Array.isArray(payload?.error_codes) ? payload.error_codes[0] : null;
  const aadstsNumber = Number.isSafeInteger(firstCode) && firstCode > 0 ? firstCode : null;
  const correlationId = [payload?.correlation_id, payload?.trace_id]
    .find(value => typeof value === "string" && GUID.test(value)) ?? null;
  return {
    oauthError,
    aadstsCode: aadstsNumber ? `AADSTS${aadstsNumber}` : null,
    correlationId: correlationId ? correlationId.toLowerCase() : null
  };
}

function rejectionMessage({ status, oauthError, aadstsCode, correlationId }, credentialKind) {
  const labels = [oauthError, aadstsCode].filter(Boolean);
  const statusText = Number.isSafeInteger(status) ? `HTTP ${status}` : "";
  const detail = [statusText, ...labels].filter(Boolean).join(", ");
  const head = `The Entra token endpoint rejected the sign-in of the service identity${detail ? ` (${detail})` : ""}.`;
  const aadstsNumber = typeof aadstsCode === "string" && /^AADSTS\d{1,10}$/u.test(aadstsCode)
    ? Number(aadstsCode.slice(6))
    : null;
  let guidance = aadstsNumber ? AADSTS_GUIDANCE[aadstsNumber] : null;
  if (!guidance && oauthError === "invalid_client") {
    guidance = credentialKind === "certificate"
      ? "Check that the certificate is registered in the app registration and is still valid."
      : credentialKind === "client-secret"
        ? "Check the value and expiration date of the client secret."
        : "Check the certificate or client secret of the app registration.";
  }
  guidance ??= "Details are in the Entra sign-in log under “Service principal sign-ins”.";
  const correlation = typeof correlationId === "string" && GUID.test(correlationId)
    ? ` Correlation ID: ${correlationId.toLowerCase()}.`
    : "";
  return `${head} ${guidance}${correlation}`;
}

/**
 * Renders operator guidance for a sanitized token failure. Callers on the far
 * side of the Microsoft GET transport receive only allowlisted fields
 * (code, status, oauthError, aadstsCode, correlationId) and use this function
 * instead of the provider's own message.
 */
export function describeEntraTokenFailure(details = {}, { credentialKind } = {}) {
  const code = typeof details?.code === "string" ? details.code : "";
  switch (code) {
    case "token-request-rejected":
      return rejectionMessage(details, credentialKind);
    case "token-request-timeout":
      return "The Entra token endpoint did not respond in time. Check the network, proxy, and firewall to login.microsoftonline.com.";
    case "token-request-failed":
      return "The Entra token endpoint is unreachable. Check DNS, proxy, firewall, and TLS inspection for login.microsoftonline.com.";
    case "token-request-aborted":
      return "The token request was aborted.";
    case "token-response-invalid":
      return "The Entra token endpoint response contains no usable access token.";
    case "token-tenant-mismatch":
      return "The token provider is bound to a different tenant.";
    case "token-resource-not-allowed":
      return "The token provider does not issue tokens for this resource.";
    default:
      return "The access token could not be obtained.";
  }
}

/**
 * App-only OAuth 2.0 client-credentials token provider for the Microsoft GET
 * transport port `acquireAccessToken({ tenantId, resourceOrigin, signal })`.
 *
 * - Certificate credential (PEM with private key + certificate) is the
 *   recommended form and produces a PS256-signed JWT client assertion; a
 *   client secret is accepted as an explicitly discouraged fallback. The
 *   certificate must match the private key and be valid at construction time.
 * - The requested scope follows ENTRA_TOKEN_RESOURCE_SCOPES, so the MDE API
 *   receives a token for its legacy audience.
 * - Tokens are cached per resource origin until shortly before expiry and
 *   never written anywhere; errors are sanitized and carry no secret material:
 *   only the OAuth error, the numeric AADSTS code and the correlation id of a
 *   rejection are surfaced, never the free-text error description.
 * - The provider is bound to exactly one tenant: a request for a different
 *   tenant fails closed instead of silently acquiring a foreign token.
 */
export function createEntraClientCredentialsTokenProvider(options = {}) {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("Token provider options must be an object.");
  }
  for (const key of Object.keys(options)) {
    if (!FACTORY_OPTIONS.has(key)) throw new TypeError(`Unbekannte Token-Provider-Option: ${key}`);
  }
  const tenantId = normalizeUuid(options.tenantId, "tenantId");
  const clientId = normalizeUuid(options.clientId, "clientId");
  const fetchImpl = options.fetchImpl ?? globalThis.fetch?.bind(globalThis);
  if (typeof fetchImpl !== "function") throw new TypeError("fetchImpl is required.");
  const clock = options.clock ?? (() => new Date());
  const timeoutMs = options.timeoutMs ?? DEFAULT_ENTRA_TOKEN_PROVIDER_LIMITS.timeoutMs;
  const refreshSkewMs = options.refreshSkewMs ?? DEFAULT_ENTRA_TOKEN_PROVIDER_LIMITS.refreshSkewMs;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 25 || timeoutMs > 120_000) {
    throw new RangeError("timeoutMs must be between 25 and 120000.");
  }
  if (!Number.isSafeInteger(refreshSkewMs) || refreshSkewMs < 0 || refreshSkewMs > 30 * 60 * 1000) {
    throw new RangeError("refreshSkewMs must be between 0 and 1800000.");
  }
  const authorityHost = options.authorityHost ?? "https://login.microsoftonline.com";
  let authorityUrl;
  try {
    authorityUrl = new URL(authorityHost);
  } catch {
    throw new TypeError("authorityHost must be a valid URL.");
  }
  if (authorityUrl.protocol !== "https:" || authorityUrl.pathname !== "/" || authorityUrl.search || authorityUrl.hash) {
    throw new TypeError("authorityHost must be a plain https origin without a path.");
  }
  const tokenEndpoint = `${authorityUrl.origin}/${tenantId}/oauth2/v2.0/token`;

  const hasCertificate = typeof options.certificatePem === "string" && options.certificatePem.length > 0;
  const hasSecret = typeof options.clientSecret === "string" && options.clientSecret.length > 0;
  if (hasCertificate === hasSecret) {
    throw new TypeError("Exactly one credential type is required: certificatePem (recommended) or clientSecret.");
  }
  let privateKey = null;
  let thumbprints = null;
  if (hasCertificate) {
    try {
      privateKey = createPrivateKey(options.certificatePem);
    } catch {
      throw new TypeError("certificatePem contains no readable, unencrypted private key (PEM).");
    }
    if (privateKey.asymmetricKeyType !== "rsa") {
      throw new TypeError("The private key must be an RSA key; Microsoft Entra ID accepts only RSA certificates for client assertions.");
    }
    thumbprints = certificateForPrivateKey(options.certificatePem, privateKey, nowMsFrom(clock));
  }
  const credentialKind = privateKey ? "certificate" : "client-secret";

  const cache = new Map();
  const inFlight = new Map();

  async function requestToken(resourceOrigin, signal) {
    const nowMs = nowMsFrom(clock);
    const body = new URLSearchParams();
    body.set("client_id", clientId);
    body.set("grant_type", "client_credentials");
    body.set("scope", ENTRA_TOKEN_RESOURCE_SCOPES[resourceOrigin]);
    if (privateKey) {
      body.set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
      body.set("client_assertion", buildClientAssertion({
        clientId,
        tokenEndpoint,
        privateKey,
        thumbprints,
        nowMs
      }));
    } else {
      body.set("client_secret", options.clientSecret);
    }

    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    const onExternalAbort = () => controller.abort();
    if (signal) {
      if (signal.aborted) controller.abort();
      else signal.addEventListener("abort", onExternalAbort, { once: true });
    }
    let response;
    try {
      response = await fetchImpl(tokenEndpoint, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
        body: body.toString(),
        redirect: "error",
        cache: "no-store",
        credentials: "omit",
        referrerPolicy: "no-referrer",
        signal: controller.signal
      });
    } catch {
      if (timedOut) {
        throw providerError(
          "token-request-timeout",
          `The Entra token endpoint did not respond within ${timeoutMs} ms. Check the network, proxy, and firewall to ${authorityUrl.host}.`
        );
      }
      if (signal?.aborted || controller.signal.aborted) {
        throw providerError("token-request-aborted", "The token request was aborted.");
      }
      throw providerError(
        "token-request-failed",
        `The Entra token endpoint ${authorityUrl.host} is unreachable. Check DNS, proxy, firewall, and TLS inspection.`
      );
    } finally {
      clearTimeout(timer);
      if (signal) signal.removeEventListener("abort", onExternalAbort);
    }

    let payload = null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }
    if (!response.ok) {
      const details = rejectionDetails(payload);
      throw providerError(
        "token-request-rejected",
        rejectionMessage({ status: response.status, ...details }, credentialKind),
        {
          status: response.status,
          oauthError: details.oauthError,
          aadstsCode: details.aadstsCode,
          correlationId: details.correlationId
        }
      );
    }
    const { accessToken, lifetimeMs } = validateTokenResponse(payload);
    return { accessToken, expiresAtMs: nowMs + lifetimeMs - refreshSkewMs };
  }

  async function acquireAccessToken(context = {}) {
    const requestedTenant = normalizeUuid(context.tenantId, "tenantId");
    if (requestedTenant !== tenantId) {
      throw providerError("token-tenant-mismatch", "The token provider is bound to a different tenant.");
    }
    const resourceOrigin = String(context.resourceOrigin ?? "");
    if (!ENTRA_TOKEN_RESOURCE_ORIGINS.includes(resourceOrigin)) {
      throw providerError("token-resource-not-allowed", "The token provider does not issue tokens for this resource.");
    }
    const cached = cache.get(resourceOrigin);
    if (cached && nowMsFrom(clock) < cached.expiresAtMs) return cached.accessToken;
    let pending = inFlight.get(resourceOrigin);
    if (!pending) {
      pending = requestToken(resourceOrigin, context.signal ?? undefined)
        .then(result => {
          cache.set(resourceOrigin, result);
          return result;
        })
        .finally(() => inFlight.delete(resourceOrigin));
      inFlight.set(resourceOrigin, pending);
    }
    const result = await pending;
    return result.accessToken;
  }

  return Object.freeze({
    apiVersion: ENTRA_TOKEN_PROVIDER_API_VERSION,
    tenantId,
    clientId,
    credentialKind,
    acquireAccessToken
  });
}

export default createEntraClientCredentialsTokenProvider;

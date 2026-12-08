import assert from "node:assert/strict";
import { constants as cryptoConstants, createHash, generateKeyPairSync, sign, verify } from "node:crypto";

import {
  createEntraClientCredentialsTokenProvider,
  describeEntraTokenFailure,
  ENTRA_TOKEN_PROVIDER_API_VERSION,
  ENTRA_TOKEN_RESOURCE_SCOPES
} from "../src/infrastructure/auth/entra-client-credentials-token-provider.mjs";

const TENANT_ID = "10000000-0000-4000-8000-00000000dd01";
const CLIENT_ID = "20000000-0000-4000-8000-00000000dd01";
const GRAPH_ORIGIN = "https://graph.microsoft.com";
const MDE_ORIGIN = "https://api.security.microsoft.com";
const CLIENT_SECRET = "never expose this client secret";
const DAY = 24 * 60 * 60 * 1000;

assert.equal(ENTRA_TOKEN_PROVIDER_API_VERSION, "1.1.0");
assert.deepEqual(ENTRA_TOKEN_RESOURCE_SCOPES, {
  "https://graph.microsoft.com": "https://graph.microsoft.com/.default",
  "https://api.security.microsoft.com": "https://api.securitycenter.microsoft.com/.default"
});

// --- Minimal DER encoder for a self-signed test certificate (no tooling). ---
function derLength(length) {
  if (length < 0x80) return Buffer.from([length]);
  const bytes = [];
  for (let value = length; value > 0; value >>= 8) bytes.unshift(value & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
const der = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
};
const sequence = (...parts) => der(0x30, ...parts);
const set = (...parts) => der(0x31, ...parts);
const integer = bytes => der(0x02, bytes[0] & 0x80 ? Buffer.concat([Buffer.from([0]), bytes]) : bytes);
const SHA256_WITH_RSA = sequence(Buffer.from("06092a864886f70d01010b", "hex"), Buffer.from("0500", "hex"));
const COMMON_NAME = Buffer.from("0603550403", "hex");
const utcTime = date => {
  const iso = new Date(date).toISOString();
  return der(0x17, Buffer.from(`${iso.slice(2, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}${iso.slice(11, 13)}${iso.slice(14, 16)}${iso.slice(17, 19)}Z`, "ascii"));
};
const name = commonName => sequence(set(sequence(COMMON_NAME, der(0x0c, Buffer.from(commonName, "utf8")))));

function selfSignedCertificatePem({ privateKey, publicKey, notBefore, notAfter, commonName = "defender-rbac-sammeldienst" }) {
  const tbs = sequence(
    der(0xa0, integer(Buffer.from([2]))),
    integer(Buffer.from("0123456789abcdef", "hex")),
    SHA256_WITH_RSA,
    name(commonName),
    sequence(utcTime(notBefore), utcTime(notAfter)),
    name(commonName),
    publicKey.export({ type: "spki", format: "der" })
  );
  const signature = sign("sha256", tbs, privateKey);
  const certificate = sequence(tbs, SHA256_WITH_RSA, der(0x03, Buffer.concat([Buffer.from([0]), signature])));
  const body = certificate.toString("base64").match(/.{1,64}/gu).join("\n");
  return { pem: `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----\n`, der: certificate };
}

const keyPair = generateKeyPairSync("rsa", { modulusLength: 2048 });
const otherKeyPair = generateKeyPairSync("rsa", { modulusLength: 2048 });
const privateKeyPem = keyPair.privateKey.export({ type: "pkcs8", format: "pem" });
const now = Date.now();
const certificate = selfSignedCertificatePem({ ...keyPair, notBefore: now - DAY, notAfter: now + 365 * DAY });
const certificatePem = `${privateKeyPem}${certificate.pem}`;

function fakeFetch({ status = 200, payload }) {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return new Response(JSON.stringify(payload), {
      status,
      headers: { "Content-Type": "application/json" }
    });
  };
  return { calls, fetchImpl };
}

const tokenPayload = { token_type: "Bearer", expires_in: 3600, access_token: "graph-access-token" };

// Certificate credential: PS256-signed JWT client assertion (Microsoft Learn,
// certificate credentials), correct endpoint, cache.
{
  const { calls, fetchImpl } = fakeFetch({ payload: tokenPayload });
  const provider = createEntraClientCredentialsTokenProvider({
    tenantId: TENANT_ID,
    clientId: CLIENT_ID,
    certificatePem,
    fetchImpl
  });
  assert.equal(provider.credentialKind, "certificate");

  const token = await provider.acquireAccessToken({ tenantId: TENANT_ID, resourceOrigin: GRAPH_ORIGIN });
  assert.equal(token, "graph-access-token");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/token`);

  const body = new URLSearchParams(calls[0].init.body);
  assert.equal(body.get("grant_type"), "client_credentials");
  assert.equal(body.get("client_id"), CLIENT_ID);
  assert.equal(body.get("scope"), `${GRAPH_ORIGIN}/.default`);
  assert.equal(body.get("client_assertion_type"), "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
  const assertion = body.get("client_assertion");
  const [headerPart, claimsPart, signaturePart] = assertion.split(".");
  const header = JSON.parse(Buffer.from(headerPart, "base64url").toString("utf8"));
  const claims = JSON.parse(Buffer.from(claimsPart, "base64url").toString("utf8"));
  assert.deepEqual(Object.keys(header).sort(), ["alg", "typ", "x5t#S256"]);
  assert.equal(header.alg, "PS256");
  assert.equal(header.typ, "JWT");
  assert.equal(header["x5t#S256"], createHash("sha256").update(certificate.der).digest("base64url"), "thumbprint of the certificate DER");
  assert.equal(claims.iss, CLIENT_ID);
  assert.equal(claims.sub, CLIENT_ID);
  assert.equal(claims.aud, calls[0].url);
  assert.ok(claims.exp > claims.iat, "the assertion must expire after issuance");
  assert.ok(claims.exp - claims.nbf <= 600, "the assertion lives at most ten minutes");
  assert.equal(
    verify("sha256", Buffer.from(`${headerPart}.${claimsPart}`), {
      key: keyPair.publicKey,
      padding: cryptoConstants.RSA_PKCS1_PSS_PADDING,
      saltLength: cryptoConstants.RSA_PSS_SALTLEN_DIGEST
    }, Buffer.from(signaturePart, "base64url")),
    true,
    "the assertion is RSASSA-PSS signed with the certificate key"
  );

  // A second request for the same resource is served from the cache.
  assert.equal(await provider.acquireAccessToken({ tenantId: TENANT_ID, resourceOrigin: GRAPH_ORIGIN }), "graph-access-token");
  assert.equal(calls.length, 1, "a fresh cached token must not trigger a second request");

  // The MDE API needs a token for its legacy audience (Microsoft Learn,
  // Defender for Endpoint app without a user): otherwise HTTP 403.
  await provider.acquireAccessToken({ tenantId: TENANT_ID, resourceOrigin: MDE_ORIGIN });
  assert.equal(calls.length, 2);
  assert.equal(new URLSearchParams(calls[1].init.body).get("scope"), "https://api.securitycenter.microsoft.com/.default");
}

// A certificate chain may list further certificates; the one matching the key is used.
{
  const unrelated = selfSignedCertificatePem({ ...otherKeyPair, notBefore: now - DAY, notAfter: now + DAY, commonName: "zwischenzertifikat" });
  const { calls, fetchImpl } = fakeFetch({ payload: tokenPayload });
  const provider = createEntraClientCredentialsTokenProvider({
    tenantId: TENANT_ID,
    clientId: CLIENT_ID,
    certificatePem: `${privateKeyPem}${unrelated.pem}${certificate.pem}`,
    fetchImpl
  });
  await provider.acquireAccessToken({ tenantId: TENANT_ID, resourceOrigin: GRAPH_ORIGIN });
  const header = JSON.parse(Buffer.from(new URLSearchParams(calls[0].init.body).get("client_assertion").split(".")[0], "base64url"));
  assert.equal(header["x5t#S256"], createHash("sha256").update(certificate.der).digest("base64url"));
}

// Misconfigured credentials fail at start with actionable German messages.
{
  const base = { tenantId: TENANT_ID, clientId: CLIENT_ID, fetchImpl: async () => new Response("{}") };
  const otherCertificate = selfSignedCertificatePem({ ...otherKeyPair, notBefore: now - DAY, notAfter: now + DAY });
  assert.throws(
    () => createEntraClientCredentialsTokenProvider({ ...base, certificatePem: `${privateKeyPem}${otherCertificate.pem}` }),
    /do not belong together/u
  );
  const expired = selfSignedCertificatePem({ ...keyPair, notBefore: now - 30 * DAY, notAfter: now - DAY });
  assert.throws(
    () => createEntraClientCredentialsTokenProvider({ ...base, certificatePem: `${privateKeyPem}${expired.pem}` }),
    /expired/u
  );
  const future = selfSignedCertificatePem({ ...keyPair, notBefore: now + DAY, notAfter: now + 30 * DAY });
  assert.throws(
    () => createEntraClientCredentialsTokenProvider({ ...base, certificatePem: `${privateKeyPem}${future.pem}` }),
    /only valid from/u
  );
  assert.throws(
    () => createEntraClientCredentialsTokenProvider({ ...base, certificatePem: `${privateKeyPem}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n` }),
    /no readable X\.509 certificate/u
  );
  assert.throws(
    () => createEntraClientCredentialsTokenProvider({ ...base, certificatePem: privateKeyPem }),
    /CERTIFICATE block/u
  );
  const ecKey = generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" });
  assert.throws(
    () => createEntraClientCredentialsTokenProvider({ ...base, certificatePem: `${ecKey}${certificate.pem}` }),
    /RSA key/u
  );
  assert.throws(
    () => createEntraClientCredentialsTokenProvider({ ...base, certificatePem: certificate.pem }),
    /private key/u
  );
  assert.throws(
    () => createEntraClientCredentialsTokenProvider({ ...base, tenantId: "nope", clientSecret: CLIENT_SECRET }),
    /tenantId must be a GUID/u
  );
}

// A rejection surfaces the AADSTS number, operator guidance and the
// correlation id, but never the free-text description or the secret.
{
  const { calls, fetchImpl } = fakeFetch({
    status: 401,
    payload: {
      error: "invalid_client",
      error_description: `AADSTS7000215: Invalid client secret provided. ${CLIENT_SECRET} Trace ID: x`,
      error_codes: [7000215],
      trace_id: "e0000000-0000-4000-8000-000000000001",
      correlation_id: "f0000000-0000-4000-8000-000000000001"
    }
  });
  const provider = createEntraClientCredentialsTokenProvider({
    tenantId: TENANT_ID,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    fetchImpl
  });
  assert.equal(provider.credentialKind, "client-secret");
  await assert.rejects(
    provider.acquireAccessToken({ tenantId: TENANT_ID, resourceOrigin: GRAPH_ORIGIN }),
    error => {
      assert.equal(error.code, "token-request-rejected");
      assert.equal(error.status, 401);
      assert.equal(error.oauthError, "invalid_client");
      assert.equal(error.aadstsCode, "AADSTS7000215");
      assert.equal(error.correlationId, "f0000000-0000-4000-8000-000000000001");
      assert.match(error.message, /AADSTS7000215/u);
      assert.match(error.message, /client secret is invalid/u);
      assert.match(error.message, /Correlation ID: f0000000-0000-4000-8000-000000000001/u);
      assert.doesNotMatch(`${error.message}\n${JSON.stringify(error)}`, /never expose|Invalid client secret provided/u);
      return true;
    }
  );
  assert.equal(new URLSearchParams(calls[0].init.body).get("client_secret"), CLIENT_SECRET);
}

// Hostile or unknown rejection details are ignored.
{
  const { fetchImpl } = fakeFetch({ status: 400, payload: { error: "Weird Error <script>", error_codes: ["7000215"], correlation_id: "nope" } });
  const provider = createEntraClientCredentialsTokenProvider({ tenantId: TENANT_ID, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, fetchImpl });
  await assert.rejects(
    provider.acquireAccessToken({ tenantId: TENANT_ID, resourceOrigin: GRAPH_ORIGIN }),
    error => error.code === "token-request-rejected"
      && error.oauthError === undefined
      && error.aadstsCode === undefined
      && error.correlationId === undefined
      && !error.message.includes("<script>")
      && error.message.includes("Service principal sign-ins")
  );
}

// Transport failures distinguish timeout, abort and unreachable endpoints.
{
  const hanging = createEntraClientCredentialsTokenProvider({
    tenantId: TENANT_ID,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    timeoutMs: 25,
    fetchImpl: (url, init) => new Promise((resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
    })
  });
  await assert.rejects(
    hanging.acquireAccessToken({ tenantId: TENANT_ID, resourceOrigin: GRAPH_ORIGIN }),
    error => error.code === "token-request-timeout" && /login\.microsoftonline\.com/u.test(error.message)
  );

  const controller = new AbortController();
  controller.abort();
  const aborted = createEntraClientCredentialsTokenProvider({
    tenantId: TENANT_ID,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    fetchImpl: (url, init) => init.signal.aborted ? Promise.reject(new Error("aborted")) : Promise.resolve(new Response("{}"))
  });
  await assert.rejects(
    aborted.acquireAccessToken({ tenantId: TENANT_ID, resourceOrigin: GRAPH_ORIGIN, signal: controller.signal }),
    error => error.code === "token-request-aborted"
  );

  const unreachable = createEntraClientCredentialsTokenProvider({
    tenantId: TENANT_ID,
    clientId: CLIENT_ID,
    clientSecret: CLIENT_SECRET,
    fetchImpl: async () => { throw new Error(`getaddrinfo ENOTFOUND ${CLIENT_SECRET}`); }
  });
  await assert.rejects(
    unreachable.acquireAccessToken({ tenantId: TENANT_ID, resourceOrigin: GRAPH_ORIGIN }),
    error => error.code === "token-request-failed" && !error.message.includes(CLIENT_SECRET)
  );
}

// The shared description helper renders sanitized details for the collector.
{
  assert.match(
    describeEntraTokenFailure({ code: "token-request-rejected", status: 400, oauthError: "invalid_resource", aadstsCode: "AADSTS500011" }),
    /WindowsDefenderATP/u
  );
  assert.match(
    describeEntraTokenFailure({ code: "token-request-rejected", status: 401, oauthError: "invalid_client" }, { credentialKind: "certificate" }),
    /certificate is registered in the app registration/u
  );
  assert.match(describeEntraTokenFailure({ code: "token-request-timeout" }), /did not respond in time/u);
  assert.match(describeEntraTokenFailure({ code: "something-else" }), /access token could not be obtained/u);
  assert.doesNotMatch(
    describeEntraTokenFailure({ code: "token-request-rejected", correlationId: "not-a-guid <b>" }),
    /not-a-guid/u
  );
}

// The provider is tenant-bound and resource-allowlisted.
{
  const { fetchImpl } = fakeFetch({ payload: tokenPayload });
  const provider = createEntraClientCredentialsTokenProvider({
    tenantId: TENANT_ID,
    clientId: CLIENT_ID,
    certificatePem,
    fetchImpl
  });
  await assert.rejects(
    provider.acquireAccessToken({ tenantId: "30000000-0000-4000-8000-00000000dd99", resourceOrigin: GRAPH_ORIGIN }),
    error => error.code === "token-tenant-mismatch"
  );
  await assert.rejects(
    provider.acquireAccessToken({ tenantId: TENANT_ID, resourceOrigin: "https://example.com" }),
    error => error.code === "token-resource-not-allowed"
  );
  await assert.rejects(
    provider.acquireAccessToken({ tenantId: TENANT_ID, resourceOrigin: "https://api.securitycenter.microsoft.com" }),
    error => error.code === "token-resource-not-allowed",
    "the legacy audience is a token scope, never a callable origin"
  );
}

// An expired cache entry is refreshed instead of reused.
{
  const { calls, fetchImpl } = fakeFetch({ payload: { ...tokenPayload, expires_in: 120 } });
  let nowMs = Date.now();
  const provider = createEntraClientCredentialsTokenProvider({
    tenantId: TENANT_ID,
    clientId: CLIENT_ID,
    certificatePem,
    fetchImpl,
    clock: () => nowMs,
    refreshSkewMs: 60_000
  });
  await provider.acquireAccessToken({ tenantId: TENANT_ID, resourceOrigin: GRAPH_ORIGIN });
  nowMs += 61_000; // Past expires_in minus refresh skew.
  await provider.acquireAccessToken({ tenantId: TENANT_ID, resourceOrigin: GRAPH_ORIGIN });
  assert.equal(calls.length, 2, "a token inside the refresh skew must be renewed");
}

// Exactly one credential form is accepted.
assert.throws(() => createEntraClientCredentialsTokenProvider({
  tenantId: TENANT_ID,
  clientId: CLIENT_ID,
  fetchImpl: async () => new Response("{}")
}), TypeError);
assert.throws(() => createEntraClientCredentialsTokenProvider({
  tenantId: TENANT_ID,
  clientId: CLIENT_ID,
  certificatePem,
  clientSecret: CLIENT_SECRET,
  fetchImpl: async () => new Response("{}")
}), TypeError);

console.log("entra client credentials token provider tests ok");

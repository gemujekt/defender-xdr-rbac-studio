import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  createReadOnlyBffBrowserClient,
  DEFAULT_READ_ONLY_BFF_BROWSER_MAX_RESPONSE_BYTES,
  DEFAULT_READ_ONLY_BFF_BROWSER_TIMEOUT_MS,
  READ_ONLY_BFF_BROWSER_LOCAL_ERROR_CODES,
  ReadOnlyBffBrowserClientError
} from "../src/application/read-only-bff-browser-client.mjs";
import { createReadOnlyBffQueryService } from "../src/application/read-only-bff-query-service.mjs";
import { nodeImportTrust } from "../src/app/node-import-trust.mjs";
import { containsSensitiveMaterial } from "../src/domain/sensitive-material.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const origin = "https://rbac.example.test";
const tenantId = "11111111-1111-4111-8111-111111111111";
const inaccessibleTenantId = "22222222-2222-4222-8222-222222222222";
const now = Date.parse("2026-07-17T11:00:00.000Z");
const maxAgeMs = 60 * 60 * 1_000;

function fixture(path) {
  return withRecomputedTenantSnapshotContentHash(JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8")));
}

const completeSnapshot = fixture("../fixtures/tenant-snapshots/valid/complete-empty-collections.json");
const partialSnapshot = fixture("../fixtures/tenant-snapshots/valid/partial-next-link-failure.json");

const actor = {
  id: "analyst-1",
  displayName: "Alex Analyst",
  accessToken: "transport-only-secret",
  tenantAccess: [{
    tenantId,
    displayName: "Contoso Security Lab",
    roles: ["Reader", "Evidence Reviewer"],
    clientSecret: "adapter-only-secret"
  }]
};

const record = {
  revision: 7,
  latestSnapshot: partialSnapshot,
  lastCompleteSnapshot: completeSnapshot,
  artifact: null,
  lastCompleteArtifact: null,
  quarantine: null,
  syncState: {
    apiVersion: "1.1.0",
    lastOutcome: "partial",
    freshness: "fresh",
    consecutiveFailures: 0,
    lastAttemptAt: "2026-07-17T10:45:05.000Z",
    lastSuccessfulCollectionAt: "2026-07-17T10:45:05.000Z",
    lastCompleteAt: completeSnapshot.capturedAt,
    freshUntil: "2026-07-17T11:15:00.000Z",
    nextAttemptAt: "2026-07-17T10:46:05.000Z",
    lastError: { code: "partial-snapshot", message: "Bearer never-disclose-this" }
  }
};

const queryService = createReadOnlyBffQueryService({
  repository: { read: async () => structuredClone(record) },
  assessImportDocument: nodeImportTrust.assessImportDocument,
  assessmentOptions: { maxAgeMs },
  clock: () => now
});

function secureHeaders(text, overrides = {}) {
  const headers = new Headers({
    "Cache-Control": "no-store, max-age=0",
    "Content-Length": String(new TextEncoder().encode(text).byteLength),
    "Content-Type": "application/json; charset=utf-8",
    "X-Defender-RBAC-Mode": "read-only"
  });
  for (const [name, value] of Object.entries(overrides)) {
    if (value === null) headers.delete(name);
    else headers.set(name, value);
  }
  return headers;
}

function fakeResponse(requestedUrl, body, {
  status = 200,
  redirected = false,
  responseUrl = requestedUrl,
  rawText = null,
  headerOverrides = {}
} = {}) {
  const text = rawText ?? JSON.stringify(body);
  return {
    status,
    redirected,
    url: responseUrl,
    headers: secureHeaders(text, headerOverrides),
    text: async () => text
  };
}

async function queryEnvelope(url) {
  const parsed = new URL(url);
  const result = await queryService.execute({ method: "GET", path: parsed.pathname, actor });
  return {
    status: result.status,
    body: { ...result.body, requestId: "browser-client-test" }
  };
}

const requests = [];
const assessmentCalls = [];
const fetchImpl = async (url, init) => {
  requests.push({ url, init });
  const result = await queryEnvelope(url);
  return fakeResponse(url, result.body, { status: result.status });
};
const assessImportDocument = async (document, options) => {
  assessmentCalls.push(structuredClone(options));
  return nodeImportTrust.assessImportDocument(document, options);
};
const client = createReadOnlyBffBrowserClient({ origin, fetchImpl, assessImportDocument });

assert.equal(client.apiVersion, "1.0.0");
assert.equal(client.bffApiVersion, "1.0.0");
assert.equal(client.mode, "read-only");
assert.deepEqual(client.capabilities, { tenantWrite: false });
assert.equal(Object.hasOwn(client, "request"), false, "the browser client must not expose a generic request escape hatch");
assert.equal(Object.hasOwn(client, "token"), false);
assert.equal(DEFAULT_READ_ONLY_BFF_BROWSER_MAX_RESPONSE_BYTES, 32 * 1024 * 1024);
assert.equal(DEFAULT_READ_ONLY_BFF_BROWSER_TIMEOUT_MS, 15_000);
assert.equal(READ_ONLY_BFF_BROWSER_LOCAL_ERROR_CODES.includes("assessment-parity-mismatch"), true);
assert.equal(READ_ONLY_BFF_BROWSER_LOCAL_ERROR_CODES.includes("request-timeout"), true);

const health = await client.health();
assert.equal(health.mode, "read-only");
const session = await client.session();
assert.deepEqual(session.actor, { id: "analyst-1", displayName: "Alex Analyst" });
assert.doesNotMatch(JSON.stringify(session), /transport-only|adapter-only|accessToken|clientSecret/iu);
const tenants = await client.tenants();
assert.deepEqual(tenants.tenants.map(tenant => tenant.tenantId), [tenantId]);
assert.deepEqual(tenants.tenants[0].roles, ["Evidence Reviewer", "Reader"]);
const tenant = await client.tenant(tenantId.toUpperCase());
assert.equal(tenant.tenant.tenantId, tenantId);
assert.equal(tenant.snapshots.latest.snapshotId, partialSnapshot.snapshotId);
const sync = await client.syncStatus(tenantId);
assert.equal(sync.sync.lastOutcome, "partial");
assert.deepEqual(sync.sync.lastError, { code: "partial-snapshot" });

const latest = await client.latestSnapshot(tenantId);
assert.equal(latest.selection, "latest");
assert.equal(latest.localAssessment.document.snapshotId, partialSnapshot.snapshotId);
assert.equal(latest.localAssessment.authoritative, false);
assert.equal(latest.assessment.policy.maxAgeMs, maxAgeMs);
assert.equal(latest.assessment.policy.assessedAt, new Date(now).toISOString());
assert.equal(latest.assessment.trust.authority.deletionAuthoritative, false);
const lastComplete = await client.lastCompleteSnapshot(tenantId);
assert.equal(lastComplete.selection, "last-complete");
assert.equal(lastComplete.localAssessment.document.snapshotId, completeSnapshot.snapshotId);
const byId = await client.snapshot(tenantId, partialSnapshot.snapshotId.toUpperCase());
assert.equal(byId.localAssessment.document.snapshotId, partialSnapshot.snapshotId);

assert.equal(requests.length, 8);
for (const request of requests) {
  assert.equal(new URL(request.url).origin, origin);
  assert.match(new URL(request.url).pathname, /^\/api\/v1(?:\/|$)/u);
  assert.equal(new URL(request.url).search, "");
  assert.equal(request.init.method, "GET");
  assert.equal(request.init.credentials, "same-origin");
  assert.equal(request.init.cache, "no-store");
  assert.equal(request.init.redirect, "error");
  assert.equal(request.init.referrerPolicy, "no-referrer");
  assert.deepEqual(request.init.headers, { Accept: "application/json" });
  assert.equal(request.init.signal instanceof AbortSignal, true);
  assert.equal(Object.hasOwn(request.init, "body"), false);
}
assert.equal(assessmentCalls.length, 3);
for (const options of assessmentCalls) {
  assert.deepEqual(options, {
    maxAgeMs,
    now,
    externallyTrusted: false,
    allowDeletionAuthority: false
  });
}

assert.throws(
  () => createReadOnlyBffBrowserClient({ origin: "null", fetchImpl, assessImportDocument }),
  /same-origin page/
);
assert.throws(
  () => createReadOnlyBffBrowserClient({ origin: "file:///tmp/app.html", fetchImpl, assessImportDocument }),
  /credential-free HTTP\(S\) origin/
);
assert.throws(
  () => createReadOnlyBffBrowserClient({ origin: "https://user:password@example.test", fetchImpl, assessImportDocument }),
  /credential-free HTTP\(S\) origin/
);
{
  const locationDescriptor = Object.getOwnPropertyDescriptor(globalThis, "location");
  try {
    Object.defineProperty(globalThis, "location", { configurable: true, value: { origin: "null" } });
    assert.throws(
      () => createReadOnlyBffBrowserClient({ origin, fetchImpl, assessImportDocument }),
      /unavailable from an opaque or file origin/
    );
    Object.defineProperty(globalThis, "location", { configurable: true, value: { origin } });
    assert.throws(
      () => createReadOnlyBffBrowserClient({ origin: "https://other.example.test", fetchImpl, assessImportDocument }),
      /must match the current page origin/
    );
    assert.equal(createReadOnlyBffBrowserClient({ fetchImpl, assessImportDocument }).origin, origin);
  } finally {
    if (locationDescriptor) Object.defineProperty(globalThis, "location", locationDescriptor);
    else delete globalThis.location;
  }
}
assert.throws(
  () => createReadOnlyBffBrowserClient({ origin, fetchImpl, assessImportDocument, accessToken: "never" }),
  /unsupported option accessToken/
);
assert.throws(
  () => createReadOnlyBffBrowserClient({ origin, fetchImpl, assessImportDocument, timeoutMs: 999 }),
  /between 1000 and 120000/
);
assert.throws(() => client.tenant("../proxy"), /tenantId must be a UUID/);
assert.throws(() => client.snapshot(tenantId, "latest?token=x"), /snapshotId must be a UUID/);

async function latestEnvelope() {
  return (await queryEnvelope(`${origin}/api/v1/tenants/${tenantId}/snapshots/latest`)).body;
}

async function expectClientFailure({
  code,
  body,
  rawText = null,
  status = 200,
  response = {},
  assessor = nodeImportTrust.assessImportDocument,
  maxResponseBodyBytes,
  method = "latestSnapshot"
}) {
  const localClient = createReadOnlyBffBrowserClient({
    origin,
    assessImportDocument: assessor,
    maxResponseBodyBytes,
    fetchImpl: async url => fakeResponse(url, body, { status, rawText, ...response })
  });
  await assert.rejects(
    () => method === "health" ? localClient.health() : localClient.latestSnapshot(tenantId),
    error => error instanceof ReadOnlyBffBrowserClientError && error.code === code
  );
}

{
  const body = await latestEnvelope();
  const duplicate = JSON.stringify(body).replace(
    /^\{/u,
    `{"apiVersion":"1.0.0",`
  );
  await expectClientFailure({ code: "duplicate-json-key", body, rawText: duplicate });
}

{
  const body = await latestEnvelope();
  for (const [code, response] of [
    ["content-type-invalid", { headerOverrides: { "Content-Type": "text/html" } }],
    ["cache-policy-invalid", { headerOverrides: { "Cache-Control": "private" } }],
    ["read-only-mode-missing", { headerOverrides: { "X-Defender-RBAC-Mode": null } }],
    ["redirect-rejected", { redirected: true }],
    ["cross-origin-response-rejected", { responseUrl: "https://evil.example/api/v1/health" }]
  ]) {
    await expectClientFailure({ code, body, response });
  }
}

{
  // Plain static hosting answers the fixed read paths with a non-JSON 404;
  // a failing gateway with a non-JSON 5xx page. Both must be named as a
  // missing or unavailable service, not as a contract violation, and a
  // non-JSON 200 stays a contract violation.
  const staticNotFound = { headerOverrides: { "Content-Type": "text/plain; charset=utf-8", "X-Defender-RBAC-Mode": null, "Cache-Control": null } };
  for (const [status, code] of [[404, "read-only-service-missing"], [405, "read-only-service-missing"], [501, "read-only-service-missing"], [502, "read-only-service-unavailable"], [503, "read-only-service-unavailable"], [504, "read-only-service-unavailable"]]) {
    await expectClientFailure({ code, body: null, rawText: "Not found", status, response: staticNotFound, method: "health" });
  }
  await expectClientFailure({ code: "content-type-invalid", body: null, rawText: "<html></html>", status: 200, response: staticNotFound, method: "health" });
  const missing = await createReadOnlyBffBrowserClient({
    origin,
    assessImportDocument,
    fetchImpl: async url => fakeResponse(url, null, { status: 404, rawText: "Not found", ...staticNotFound })
  }).health().catch(error => error);
  assert.equal(missing.status, 404, "the HTTP status stays available for the technical details");
  assert.equal(READ_ONLY_BFF_BROWSER_LOCAL_ERROR_CODES.includes("read-only-service-missing"), true);
  assert.equal(READ_ONLY_BFF_BROWSER_LOCAL_ERROR_CODES.includes("read-only-service-unavailable"), true);
}

{
  const body = await latestEnvelope();
  const mismatched = structuredClone(body);
  mismatched.assessment.trust.freshness.ageMs += 1;
  await expectClientFailure({ code: "assessment-parity-mismatch", body: mismatched });

  const unsafePolicy = structuredClone(body);
  unsafePolicy.assessment.policy.allowDeletionAuthority = true;
  await expectClientFailure({ code: "response-contract-invalid", body: unsafePolicy });

  const wrongTenant = structuredClone(body);
  wrongTenant.tenant.tenantId = inaccessibleTenantId;
  await expectClientFailure({ code: "tenant-mismatch", body: wrongTenant });
}

{
  const body = await latestEnvelope();
  await expectClientFailure({
    code: "local-assessment-failed",
    body,
    assessor: async () => { throw new Error("local secret must not escape"); }
  });
  await expectClientFailure({
    code: "local-assessment-invalid",
    body,
    assessor: async (document, options) => {
      const assessment = await nodeImportTrust.assessImportDocument(document, options);
      return { ...assessment, document: { ...assessment.document, snapshotId: completeSnapshot.snapshotId } };
    }
  });
}

{
  const body = await latestEnvelope();
  const sensitive = structuredClone(body);
  sensitive.accessToken = "secret-value";
  await expectClientFailure({ code: "response-sensitive-material", body: sensitive });

  const extra = structuredClone(health);
  extra.unexpected = true;
  await expectClientFailure({ code: "response-contract-invalid", body: extra, method: "health" });

  const writable = structuredClone(health);
  writable.capabilities.tenantWrite = true;
  await expectClientFailure({ code: "response-contract-invalid", body: writable, method: "health" });
}

{
  const errorBody = {
    apiVersion: "1.0.0",
    error: { code: "unauthenticated", message: "Authentication is required" },
    requestId: "browser-client-error"
  };
  const errorClient = createReadOnlyBffBrowserClient({
    origin,
    assessImportDocument,
    fetchImpl: async url => fakeResponse(url, errorBody, { status: 401 })
  });
  let receivedError;
  try {
    await errorClient.session();
    assert.fail("an authenticated session error was expected");
  } catch (error) {
    receivedError = error;
  }
  assert.equal(receivedError instanceof ReadOnlyBffBrowserClientError, true);
  assert.equal(receivedError.code, "unauthenticated");
  assert.equal(receivedError.status, 401);
  assert.equal(receivedError.requestId, "browser-client-error");
  assert.equal(receivedError.message.includes(errorBody.error.message), false);
  assert.throws(() => { receivedError.requestId = "changed"; }, TypeError);
  assert.equal(receivedError.requestId, "browser-client-error");
}

{
  const oversized = JSON.stringify({ payload: "x".repeat(2_000) });
  await expectClientFailure({
    code: "response-body-too-large",
    body: {},
    rawText: oversized,
    maxResponseBodyBytes: 1_024,
    method: "health"
  });
}

{
  let observedSignal = null;
  const timeoutClient = createReadOnlyBffBrowserClient({
    origin,
    assessImportDocument,
    timeoutMs: 1_000,
    fetchImpl: async (url, init) => {
      observedSignal = init.signal;
      return new Promise(() => {});
    }
  });
  await assert.rejects(
    () => timeoutClient.health(),
    error => error instanceof ReadOnlyBffBrowserClientError && error.code === "request-timeout"
  );
  assert.equal(observedSignal.aborted, true);
}

{
  let observedSignal = null;
  const timeoutClient = createReadOnlyBffBrowserClient({
    origin,
    assessImportDocument,
    timeoutMs: 1_000,
    fetchImpl: async (url, init) => {
      observedSignal = init.signal;
      return {
        status: 200,
        redirected: false,
        url,
        headers: secureHeaders("", { "Content-Length": null }),
        body: {
          getReader: () => ({
            read: () => new Promise(() => {}),
            cancel: async () => {},
            releaseLock: () => {}
          })
        }
      };
    }
  });
  await assert.rejects(
    () => timeoutClient.health(),
    error => error instanceof ReadOnlyBffBrowserClientError && error.code === "request-timeout"
  );
  assert.equal(observedSignal.aborted, true, "timeout must abort a response whose body never completes");
}

assert.equal(containsSensitiveMaterial({ safe: ["evidence", { value: 1 }] }), false);
assert.equal(containsSensitiveMaterial({ client_secret: "hidden" }), true);
assert.equal(containsSensitiveMaterial("Bearer abcdefghijklmnop"), true);
// Microsoft Graph returns both credential lists of a service principal without
// any key or password. Files that already contain them must stay readable.
{
  const password = { customKeyIdentifier: null, displayName: "ci", endDateTime: "2027-01-01T00:00:00Z", hint: "q8X", keyId: "f0b0b335-1d71-4883-8f98-567911bfdca6", secretText: null, startDateTime: "2026-01-01T00:00:00Z" };
  const key = { customKeyIdentifier: "52ED9B5038A47B9E2E2190715CC238359D4F8F73", displayName: "CN=app", endDateTime: "2027-01-01T00:00:00Z", key: null, keyId: "f0b0b335-1d71-4883-8f98-567911bfdca6", startDateTime: "2026-01-01T00:00:00Z", type: "AsymmetricX509Cert", usage: "Verify" };
  const sensitive = value => containsSensitiveMaterial({ principals: [{ payload: { id: "sp-1", ...value } }] });
  assert.equal(sensitive({ keyCredentials: [], passwordCredentials: [] }), false);
  assert.equal(sensitive({ keyCredentials: [key], passwordCredentials: [password] }), false);
  const { secretText, ...withoutSecret } = password;
  assert.equal(sensitive({ passwordCredentials: [withoutSecret, { ...password, secretText: "" }] }), false);
  // Every real value still blocks, and so does every other credential field.
  assert.equal(sensitive({ passwordCredentials: [{ ...password, secretText: "q8X~real" }] }), true);
  assert.equal(sensitive({ passwordCredentials: [password, { ...password, SecretText: "q8X~real" }] }), true);
  assert.equal(sensitive({ keyCredentials: [{ ...key, key: "MIIDADCCAeigAwIBAgIQ" }] }), true);
  assert.equal(sensitive({ keyCredentials: ["MIIDADCCAeigAwIBAgIQ"] }), true);
  // Only the fields that Microsoft Graph documents are known to carry no credential.
  assert.equal(sensitive({ passwordCredentials: [{ ...password, value: "8Q~abcdefghijklmnop" }] }), true);
  assert.equal(sensitive({ keyCredentials: [{ ...key, data: { key: "MIIDADCCAeigAwIBAgIQ" } }] }), true);
  assert.equal(sensitive({ passwordCredentials: [{ ...password, displayName: { text: "8Q~abcdefghijklmnop" } }] }), true);
  assert.equal(sensitive({ passwordCredentials: "q8X~real" }), true);
  assert.equal(sensitive({ passwordCredentials: { value: [] } }), true);
  assert.equal(sensitive({ passwordCredentials: [{ ...password, password: "" }] }), true, "the key rule keeps running inside an entry");
  assert.equal(sensitive({ passwordCredentials: [{ ...password, displayName: "Bearer abcdefghijklmnop" }] }), true, "the value patterns keep running inside an entry");
  assert.equal(sensitive({ credentials: [] }), true);
  assert.equal(sensitive({ PasswordCredentials: [] }), true);
  assert.equal(sensitive({ federatedIdentityCredentials: [] }), true);
  const hidden = { ...password };
  Object.defineProperty(hidden, "secretText", { enumerable: true, get: () => null });
  assert.equal(sensitive({ passwordCredentials: [hidden] }), true, "an accessor is never evaluated");
}
const accessor = {};
Object.defineProperty(accessor, "value", { enumerable: true, get: () => "do-not-evaluate" });
assert.equal(containsSensitiveMaterial(accessor), true);
const cyclic = { evidence: true };
cyclic.self = cyclic;
assert.equal(containsSensitiveMaterial(cyclic), false);

console.log("read-only BFF browser client tests ok");

import assert from "node:assert/strict";

import { createReadOnlyBffQueryService } from "../src/application/read-only-bff-query-service.mjs";
import {
  createReadOnlyBffHttpHandler,
  createReadOnlyBffHttpServer,
  READ_ONLY_BFF_SECURITY_HEADERS
} from "../src/infrastructure/http/read-only-bff-http-server.mjs";

const tenantId = "11111111-1111-4111-8111-111111111111";
const authenticatedActor = {
  id: "reader-1",
  displayName: "Read-only User",
  accessToken: "adapter-only-secret",
  tenantAccess: [{ tenantId, displayName: "Contoso", roles: ["Reader"] }]
};

class FakeResponse {
  constructor() {
    this.statusCode = null;
    this.headers = new Map();
    this.body = null;
  }

  setHeader(name, value) {
    this.headers.set(String(name).toLowerCase(), String(value));
  }

  getHeader(name) {
    return this.headers.get(String(name).toLowerCase());
  }

  end(body = "") {
    this.body = String(body);
  }

  json() {
    return JSON.parse(this.body);
  }
}

async function dispatch(handler, { method = "GET", url = "/api/v1/health", headers = {} } = {}) {
  const response = new FakeResponse();
  await handler({ method, url, headers }, response);
  return response;
}

function fakeQueryService(result = { status: 200, body: { ok: true } }) {
  let calls = 0;
  const requests = [];
  return {
    get calls() { return calls; },
    requests,
    execute: async request => {
      calls += 1;
      requests.push(request);
      return structuredClone(result);
    }
  };
}

assert.throws(
  () => createReadOnlyBffHttpHandler({ queryService: fakeQueryService() }),
  /authenticate port/
);
assert.throws(
  () => createReadOnlyBffHttpHandler({ authenticate: async () => authenticatedActor }),
  /queryService\.execute/
);
assert.throws(
  () => createReadOnlyBffHttpHandler({
    queryService: fakeQueryService(),
    authenticate: async () => authenticatedActor,
    limits: { maxRequestBodyBytes: 1 }
  }),
  /remain zero/
);

{
  let authCalls = 0;
  const queryService = fakeQueryService();
  const handler = createReadOnlyBffHttpHandler({
    queryService,
    authenticate: async () => { authCalls += 1; return authenticatedActor; },
    requestIdFactory: () => "request-method"
  });
  for (const method of ["HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]) {
    const response = await dispatch(handler, {
      method,
      url: `/api/v1/tenants/${tenantId}`,
      headers: { authorization: "Bearer never-read" }
    });
    assert.equal(response.statusCode, 405);
    assert.equal(response.getHeader("allow"), "GET");
    assert.equal(response.json().error.code, "method-not-allowed");
  }
  assert.equal(authCalls, 0, "non-GET methods must be rejected before authentication");
  assert.equal(queryService.calls, 0, "non-GET methods must be rejected before application dispatch");
}

{
  let authCalls = 0;
  const queryService = fakeQueryService({ status: 200, body: { status: "ok" } });
  const handler = createReadOnlyBffHttpHandler({
    queryService,
    authenticate: async () => { authCalls += 1; return authenticatedActor; },
    requestIdFactory: () => "request-health"
  });
  const response = await dispatch(handler);
  assert.equal(response.statusCode, 200);
  assert.equal(authCalls, 0, "health must not require a user session");
  assert.equal(queryService.calls, 1);
  assert.equal(queryService.requests[0].actor, null);
  assert.equal(response.getHeader("x-request-id"), "request-health");
}

{
  let authCalls = 0;
  const queryService = fakeQueryService();
  const handler = createReadOnlyBffHttpHandler({
    queryService,
    authenticate: async () => { authCalls += 1; return authenticatedActor; },
    requestIdFactory: () => "request-url",
    limits: { maxUrlBytes: 256 }
  });
  const response = await dispatch(handler, { url: `/${"a".repeat(300)}` });
  assert.equal(response.statusCode, 414);
  assert.equal(response.json().error.code, "request-url-too-long");
  assert.equal(authCalls, 0);
  assert.equal(queryService.calls, 0);
}

{
  let authCalls = 0;
  const queryService = fakeQueryService();
  const handler = createReadOnlyBffHttpHandler({
    queryService,
    authenticate: async () => { authCalls += 1; return authenticatedActor; },
    requestIdFactory: () => "request-body"
  });
  const contentLength = await dispatch(handler, {
    url: "/api/v1/session",
    headers: { "content-length": "1" }
  });
  assert.equal(contentLength.statusCode, 413);
  assert.equal(contentLength.json().error.code, "request-body-not-allowed");
  const chunked = await dispatch(handler, {
    url: "/api/v1/session",
    headers: { "transfer-encoding": "chunked" }
  });
  assert.equal(chunked.statusCode, 413);
  const invalidLength = await dispatch(handler, {
    url: "/api/v1/session",
    headers: { "content-length": "not-a-number" }
  });
  assert.equal(invalidLength.statusCode, 400);
  assert.equal(authCalls, 0, "body validation must happen before authentication");
  assert.equal(queryService.calls, 0);
}

{
  const queryService = fakeQueryService();
  const handler = createReadOnlyBffHttpHandler({
    queryService,
    authenticate: async () => { throw new Error("Bearer authentication-secret"); },
    requestIdFactory: () => "request-auth"
  });
  const response = await dispatch(handler, {
    url: "/api/v1/session",
    headers: { authorization: "Bearer inbound-secret" }
  });
  assert.equal(response.statusCode, 401);
  assert.equal(response.getHeader("www-authenticate"), "Bearer");
  assert.equal(queryService.calls, 0);
  assert.doesNotMatch(response.body, /inbound-secret|authentication-secret/);
}

{
  const store = { readCalls: 0, read: async () => { store.readCalls += 1; return null; } };
  const queryService = createReadOnlyBffQueryService({
    repository: store,
    assessImportDocument: async () => { throw new Error("not reached"); },
    clock: () => Date.parse("2026-07-17T11:00:00.000Z")
  });
  let authCalls = 0;
  const handler = createReadOnlyBffHttpHandler({
    queryService,
    authenticate: async request => {
      authCalls += 1;
      assert.equal(request.headers.authorization, "Bearer inbound-secret");
      return authenticatedActor;
    },
    requestIdFactory: () => "request-session"
  });
  const response = await dispatch(handler, {
    url: "/api/v1/session",
    headers: { authorization: "Bearer inbound-secret", cookie: "session=private" }
  });
  assert.equal(response.statusCode, 200);
  assert.equal(authCalls, 1);
  assert.equal(store.readCalls, 0);
  assert.equal(response.json().actor.id, "reader-1");
  assert.equal(response.json().requestId, "request-session");
  assert.doesNotMatch(response.body, /inbound-secret|adapter-only-secret|session=private/);
  for (const [name, value] of Object.entries(READ_ONLY_BFF_SECURITY_HEADERS)) {
    assert.equal(response.getHeader(name), value, `security header ${name} must be present`);
  }
  assert.equal(response.getHeader("access-control-allow-origin"), undefined, "CORS must remain closed by default");
  assert.equal(Number(response.getHeader("content-length")), new TextEncoder().encode(response.body).byteLength);
}

{
  const queryService = fakeQueryService({ status: 200, body: { payload: "x".repeat(2_000) } });
  const handler = createReadOnlyBffHttpHandler({
    queryService,
    authenticate: async () => authenticatedActor,
    requestIdFactory: () => "request-response-limit",
    limits: { maxResponseBodyBytes: 1_024 }
  });
  const response = await dispatch(handler, { url: "/api/v1/session" });
  assert.equal(response.statusCode, 503);
  assert.equal(response.json().error.code, "response-body-too-large");
  assert.doesNotMatch(response.body, /x{100}/u);
}

{
  const handler = createReadOnlyBffHttpHandler({
    queryService: { execute: async () => { throw new Error("Bearer internal-secret"); } },
    authenticate: async () => authenticatedActor,
    requestIdFactory: () => "request-internal"
  });
  const response = await dispatch(handler, { url: "/api/v1/session" });
  assert.equal(response.statusCode, 500);
  assert.equal(response.json().error.code, "internal-read-failed");
  assert.doesNotMatch(response.body, /internal-secret/);
}

{
  // onResult lets an operator find the request ID shown in the UI: one frozen
  // event per request with status, code and the service's server-side detail.
  const events = [];
  const serviceResult = {
    status: 503,
    body: { apiVersion: "1.0.0", error: { code: "stored-evidence-invalid", message: "The stored latest snapshot failed validation" } }
  };
  Object.defineProperty(serviceResult, "internal", {
    value: { selection: "latest", diagnostics: [{ phase: "integrity", code: "content-hash.mismatch", path: "/contentHash" }] },
    enumerable: false
  });
  const handler = createReadOnlyBffHttpHandler({
    queryService: { execute: async () => serviceResult },
    authenticate: async () => authenticatedActor,
    requestIdFactory: () => "request-observed",
    onResult: event => events.push(event)
  });
  const response = await dispatch(handler, { url: `/api/v1/tenants/${tenantId}/snapshots/latest\r\nforged-log-line` });
  assert.equal(response.statusCode, 503);
  assert.deepEqual(Object.keys(response.json()), ["apiVersion", "error", "requestId"], "the response contract must stay unchanged");
  assert.doesNotMatch(response.body, /content-hash\.mismatch|selection/u, "server-side detail must never reach the response");
  assert.equal(events.length, 1);
  const [event] = events;
  assert.ok(Object.isFrozen(event));
  assert.equal(event.requestId, "request-observed");
  assert.equal(event.method, "GET");
  assert.equal(event.status, 503);
  assert.equal(event.code, "stored-evidence-invalid");
  assert.equal(event.detail.selection, "latest");
  assert.equal(event.error, null);
  assert.ok(Number.isInteger(event.durationMs) && event.durationMs >= 0);
  assert.doesNotMatch(event.path, /[\r\n]/u, "control characters must not reach operator logs");

  const rejected = await dispatch(handler, { method: "DELETE", url: "/api/v1/session" });
  assert.equal(rejected.statusCode, 405);
  assert.equal(events[1].code, "method-not-allowed");
  assert.equal(events[1].status, 405);
}

{
  // Internal failures are reported to the observer with the thrown error,
  // but the response only carries the generic contract code.
  const events = [];
  const handler = createReadOnlyBffHttpHandler({
    queryService: { execute: async () => { throw new TypeError("Bearer internal-secret"); } },
    authenticate: async () => authenticatedActor,
    requestIdFactory: () => "request-observed-500",
    onResult: event => { events.push(event); throw new Error("observer failure must be ignored"); }
  });
  const response = await dispatch(handler, { url: "/api/v1/session" });
  assert.equal(response.statusCode, 500);
  assert.equal(response.json().error.code, "internal-read-failed");
  assert.doesNotMatch(response.body, /internal-secret/u);
  assert.equal(events[0].code, "internal-read-failed");
  assert.ok(events[0].error instanceof TypeError);
  assert.throws(
    () => createReadOnlyBffHttpHandler({ queryService: fakeQueryService(), authenticate: async () => authenticatedActor, onResult: "log" }),
    /onResult must be a function/u
  );
}

{
  // A transport failure while writing must neither reject into the caller's
  // event loop nor leave the client hanging.
  const handler = createReadOnlyBffHttpHandler({
    queryService: fakeQueryService(),
    authenticate: async () => authenticatedActor,
    requestIdFactory: () => "request-transport"
  });
  let destroyed = false;
  const brokenResponse = {
    headersSent: true,
    writableEnded: false,
    set statusCode(value) { this._status = value; },
    setHeader() { throw new Error("socket already closed"); },
    end() {},
    destroy() { destroyed = true; }
  };
  await handler({ method: "GET", url: "/api/v1/session", headers: {} }, brokenResponse);
  assert.equal(destroyed, true, "a response that cannot be written must be destroyed");
}

{
  const server = createReadOnlyBffHttpServer({
    queryService: fakeQueryService(),
    authenticate: async () => authenticatedActor
  });
  assert.equal(typeof server.listen, "function");
  assert.equal(typeof server.close, "function");
}

console.log("read-only BFF HTTP server tests ok");

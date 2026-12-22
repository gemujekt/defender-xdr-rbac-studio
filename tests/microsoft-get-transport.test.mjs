import assert from "node:assert/strict";

import {
  createMicrosoftGetTransport,
  DEFAULT_MICROSOFT_GET_TRANSPORT_LIMITS,
  MICROSOFT_DIRECTORY_OBJECTS_BY_IDS_ENDPOINT,
  MICROSOFT_GET_ENDPOINT_ALLOWLIST,
  MICROSOFT_GET_TRANSPORT_API_VERSION,
  MICROSOFT_GET_TRANSPORT_ERROR_CODES,
  MicrosoftGetTransportError,
  DEFAULT_MICROSOFT_GET_TRANSPORT_RETRY,
  parseRetryAfterMs
} from "../src/infrastructure/http/microsoft-get-transport.mjs";

const tenantId = "11111111-1111-4111-8111-111111111111";
const graphRoleDefinitions = "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions";
const graphRoleAssignments = "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments";
const defenderRoles = "https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions";
const mdeMachines = "https://api.security.microsoft.com/api/machines";
const directoryObjectsByIds = "https://graph.microsoft.com/v1.0/directoryObjects/getByIds";
const accessToken = "opaque-test-token-never-disclose";
const responseSecret = "provider-body-never-disclose";

function jsonResponse(document, {
  status = 200,
  rawText,
  headers = {},
  redirected,
  url,
  type
} = {}) {
  const text = rawText ?? JSON.stringify(document);
  const response = new Response(text, {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Length": String(new TextEncoder().encode(text).byteLength),
      ...headers
    }
  });
  if (redirected !== undefined) Object.defineProperty(response, "redirected", { value: redirected });
  if (url !== undefined) Object.defineProperty(response, "url", { value: url });
  if (type !== undefined) Object.defineProperty(response, "type", { value: type });
  return response;
}

function transportFor(fetchImpl, options = {}, tokenCalls = []) {
  return createMicrosoftGetTransport({
    fetchImpl,
    acquireAccessToken: async context => {
      tokenCalls.push(context);
      return accessToken;
    },
    sleep: async () => {},
    ...options
  });
}

async function expectCode(operation, code) {
  let captured;
  await assert.rejects(operation, error => {
    captured = error;
    return error instanceof MicrosoftGetTransportError && error.code === code;
  });
  assert.equal(captured.message, captured.toJSON().message);
  assert.equal(MICROSOFT_GET_TRANSPORT_ERROR_CODES.includes(code), true);
  return captured;
}

assert.equal(MICROSOFT_GET_TRANSPORT_API_VERSION, "1.2.0");
assert.equal(Object.isFrozen(DEFAULT_MICROSOFT_GET_TRANSPORT_LIMITS), true);
assert.equal(Object.isFrozen(MICROSOFT_GET_ENDPOINT_ALLOWLIST), true);
assert.equal(Object.isFrozen(MICROSOFT_GET_ENDPOINT_ALLOWLIST[0]), true);
assert.equal(Object.isFrozen(MICROSOFT_DIRECTORY_OBJECTS_BY_IDS_ENDPOINT), true);
assert.equal(MICROSOFT_DIRECTORY_OBJECTS_BY_IDS_ENDPOINT.url, directoryObjectsByIds);
assert.deepEqual(
  [...new Set(MICROSOFT_GET_ENDPOINT_ALLOWLIST.map(endpoint => endpoint.origin))].sort(),
  ["https://api.security.microsoft.com", "https://graph.microsoft.com"]
);
assert.equal(
  MICROSOFT_GET_ENDPOINT_ALLOWLIST.some(endpoint => endpoint.pathPrefix.toLowerCase().includes("getbyids")),
  false,
  "semantic POST endpoints must remain outside the caller-selectable GET allowlist"
);

assert.throws(() => createMicrosoftGetTransport(), /acquireAccessToken port/);
assert.throws(
  () => createMicrosoftGetTransport({ fetchImpl: async () => {}, acquireAccessToken: async () => accessToken, method: "GET" }),
  /unsupported option/
);
assert.throws(
  () => createMicrosoftGetTransport({
    fetchImpl: async () => {},
    acquireAccessToken: async () => accessToken,
    [accessToken]: true
  }),
  error => !String(error).includes(accessToken)
);
assert.throws(
  () => createMicrosoftGetTransport({ fetchImpl: async () => {}, acquireAccessToken: async () => accessToken, timeoutMs: 24 }),
  /between 25 and 120000/
);
assert.throws(
  () => createMicrosoftGetTransport({
    fetchImpl: async () => {},
    acquireAccessToken: async () => accessToken,
    maxResponseBodyBytes: 1_024,
    maxTotalResponseBodyBytes: 512
  }),
  /at least maxResponseBodyBytes/
);

{
  const requests = [];
  const tokenCalls = [];
  const firstUrl = `${graphRoleDefinitions}?%24select=id%2CdisplayName&%24top=1`;
  const nextUrl = `${graphRoleDefinitions}?%24select=id%2CdisplayName&%24top=1&%24skiptoken=page-2`;
  const client = transportFor(async (url, init) => {
    requests.push({ url, init });
    if (url === firstUrl) {
      return jsonResponse({ value: [{ id: "role-1" }], "@odata.nextLink": nextUrl });
    }
    assert.equal(url, nextUrl);
    return jsonResponse({ value: [{ id: "role-2" }] });
  }, {}, tokenCalls);

  assert.equal(client.apiVersion, "1.2.0");
  assert.equal(client.mode, "read-only");
  assert.deepEqual(client.capabilities, { microsoftWrite: false, directoryObjectsByIds: true, transientRetries: true });
  assert.equal(Object.hasOwn(client, "request"), false);
  assert.equal(Object.hasOwn(client, "get"), false);
  assert.equal(Object.hasOwn(client, "accessToken"), false);
  const result = await client.getJsonPages({ url: firstUrl, tenantId: tenantId.toUpperCase() });
  assert.equal(result.pageCount, 2);
  assert.equal(result.retries, 0);
  assert.deepEqual(result.requestIds, []);
  assert.equal(result.endpointId, "graph-entra-role-definitions");
  assert.equal(result.tenantId, tenantId);
  assert.deepEqual(result.pages.flatMap(page => page.value.map(item => item.id)), ["role-1", "role-2"]);
  assert.equal(result.responseBodyBytes > 0, true);
  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(result.pages), true);
  // The token is requested per page (the provider caches it), so a long
  // collection never continues with an expired token; every request stays
  // bound to the same tenant and resource.
  assert.equal(tokenCalls.length, 2, "every page requests its tenant-bound token");
  for (const call of tokenCalls) {
    assert.equal(call.tenantId, tenantId);
    assert.equal(call.resourceOrigin, "https://graph.microsoft.com");
    assert.equal(call.signal instanceof AbortSignal, true);
  }
  assert.equal(requests.length, 2);
  for (const request of requests) {
    assert.equal(request.init.method, "GET");
    assert.equal(Object.hasOwn(request.init, "body"), false);
    assert.equal(request.init.redirect, "error");
    assert.equal(request.init.cache, "no-store");
    assert.equal(request.init.credentials, "omit");
    assert.equal(request.init.referrerPolicy, "no-referrer");
    assert.equal(request.init.headers.Accept, "application/json");
    assert.equal(request.init.headers.Authorization, `Bearer ${accessToken}`);
    assert.equal(Object.isFrozen(request.init.headers), true);
    assert.equal(request.init.signal instanceof AbortSignal, true);
  }
  assert.doesNotMatch(JSON.stringify(result), /opaque-test-token/iu);
}

{
  const origins = [];
  const client = createMicrosoftGetTransport({
    fetchImpl: async url => jsonResponse({ value: [{ id: "machine-1" }] }),
    acquireAccessToken: async context => {
      origins.push(context.resourceOrigin);
      return accessToken;
    }
  });
  const result = await client.getJsonPages({ url: mdeMachines, tenantId });
  assert.equal(result.endpointId, "defender-machines");
  assert.deepEqual(origins, ["https://api.security.microsoft.com"]);
}

{
  let authorizationCalls = 0;
  let fetchCalls = 0;
  const client = createMicrosoftGetTransport({
    fetchImpl: async () => { fetchCalls += 1; return jsonResponse({ value: [] }); },
    acquireAccessToken: async () => { authorizationCalls += 1; return accessToken; }
  });
  const rejectedTargets = [
    "http://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions",
    "https://user:password@graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions",
    "https://graph.microsoft.com.evil.test/v1.0/roleManagement/directory/roleDefinitions",
    "https://graph.microsoft.com:444/v1.0/roleManagement/directory/roleDefinitions",
    "https://graph.microsoft.com/v1.0/applications",
    "https://graph.microsoft.com/v1.0/users",
    "https://graph.microsoft.com/v1.0/groups",
    "https://graph.microsoft.com/v1.0/servicePrincipals",
    directoryObjectsByIds,
    "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions/item-1",
    "https://graph.microsoft.com/v1.0/roleManagement/directory/%72oleDefinitions",
    "https://graph.microsoft.com/v1.0/roleManagement/other/../directory/roleDefinitions",
    `${graphRoleDefinitions}#fragment`,
    `${graphRoleDefinitions}?tenantId=${tenantId}`,
    `${graphRoleDefinitions}?tid=${tenantId}`,
    `${graphRoleDefinitions}?%24select=id&%24SELECT=displayName`,
    `//graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions`
  ];
  for (const url of rejectedTargets) {
    await expectCode(() => client.getJsonPages({ url, tenantId }), "target-not-allowed");
  }
  await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId: "common" }), "tenant-context-invalid");
  await assert.rejects(
    () => client.getJsonPages({ url: graphRoleDefinitions, tenantId, method: "POST" }),
    /unsupported option/
  );
  await assert.rejects(
    () => client.getJsonPages({ url: graphRoleDefinitions, tenantId, body: "{}" }),
    /unsupported option/
  );
  await assert.rejects(
    () => client.getJsonPages({ url: graphRoleDefinitions, tenantId, headers: { Authorization: "Bearer attacker" } }),
    /unsupported option/
  );
  assert.equal(authorizationCalls, 0, "invalid targets must be rejected before authorization");
  assert.equal(fetchCalls, 0, "invalid targets must be rejected before network dispatch");
}

{
  const maliciousNextLinks = [
    "https://evil.example/v1.0/roleManagement/directory/roleDefinitions?$skiptoken=2",
    `${mdeMachines}?$skip=100`,
    `${graphRoleAssignments}?$skiptoken=2`,
    `${graphRoleDefinitions}/item?$skiptoken=2`,
    `${graphRoleDefinitions}?tenant=${tenantId}&$skiptoken=2`,
    `${graphRoleDefinitions}?$filter=displayName%20ne%20null&$skiptoken=2`,
    `${graphRoleDefinitions}?$select=id%2Cdescription&$skiptoken=2`,
    "/v1.0/roleManagement/directory/roleDefinitions?$skiptoken=2",
    "https://graph.microsoft.com/v1.0/roleManagement/directory/%72oleDefinitions?$skiptoken=2"
  ];
  for (const nextLink of maliciousNextLinks) {
    let calls = 0;
    const client = transportFor(async () => {
      calls += 1;
      return jsonResponse({ value: [], "@odata.nextLink": nextLink });
    });
    await expectCode(
      () => client.getJsonPages({ url: `${graphRoleDefinitions}?$select=id`, tenantId }),
      "pagination-link-invalid"
    );
    assert.equal(calls, 1, "an invalid nextLink must never be dispatched");
  }
}

{
  const groupId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const otherGroupId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const initial = `https://graph.microsoft.com/v1.0/groups/${groupId}/transitiveMembers`;
  const client = transportFor(async () => jsonResponse({
    value: [],
    "@odata.nextLink": `https://graph.microsoft.com/v1.0/groups/${otherGroupId}/transitiveMembers?$skiptoken=2`
  }));
  await expectCode(() => client.getJsonPages({ url: initial, tenantId }), "pagination-link-invalid");
}

{
  let calls = 0;
  const client = transportFor(async url => {
    calls += 1;
    return jsonResponse({ value: [], "@odata.nextLink": url });
  });
  await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "pagination-cycle");
  assert.equal(calls, 1);
}

{
  let calls = 0;
  const client = transportFor(async url => {
    calls += 1;
    return jsonResponse({
      value: [],
      "@odata.nextLink": `${graphRoleDefinitions}?$skip=${calls}`
    });
  }, { maxPages: 2 });
  await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "pagination-limit");
  assert.equal(calls, 2);
}

for (const responseFactory of [
  () => jsonResponse({ value: [] }, { redirected: true }),
  () => jsonResponse({ value: [] }, { status: 302 }),
  () => jsonResponse({ value: [] }, { type: "opaqueredirect" }),
  () => jsonResponse({ value: [] }, { url: "https://evil.example/intercepted" })
]) {
  const client = transportFor(async () => responseFactory());
  await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "redirect-rejected");
}

{
  const client = transportFor(async () => jsonResponse(
    { value: ["x".repeat(400)] },
    { headers: { "Content-Length": "600" } }
  ), { maxResponseBodyBytes: 256, maxTotalResponseBodyBytes: 512 });
  await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "response-body-too-large");
}

{
  const client = transportFor(async () => jsonResponse(
    { value: ["x".repeat(400)] },
    { headers: { "Content-Length": "1" } }
  ), { maxResponseBodyBytes: 256, maxTotalResponseBodyBytes: 512 });
  await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "response-body-too-large");
}

{
  const first = `${graphRoleDefinitions}?$skip=0`;
  const second = `${graphRoleDefinitions}?$skip=1`;
  const client = transportFor(async url => jsonResponse({
    value: ["x".repeat(240)],
    ...(url === first ? { "@odata.nextLink": second } : {})
  }), { maxResponseBodyBytes: 512, maxTotalResponseBodyBytes: 600 });
  await expectCode(() => client.getJsonPages({ url: first, tenantId }), "response-body-too-large");
}

for (const [code, responseFactory] of [
  ["response-contract-invalid", () => jsonResponse({ value: [] }, { headers: { "Content-Length": "1, 2" } })],
  ["content-type-invalid", () => jsonResponse({ value: [] }, { headers: { "Content-Type": "text/html" } })],
  ["response-json-invalid", () => jsonResponse(null, { rawText: "[1,2,3]" })],
  ["response-json-invalid", () => jsonResponse(null, { rawText: "{\"value\":[],\"value\":[1]}" })],
  ["response-json-invalid", () => jsonResponse(null, { rawText: "{not-json}" })],
  ["pagination-link-invalid", () => jsonResponse({ value: [], "@odata.nextLink": 42 })]
]) {
  const client = transportFor(async () => responseFactory());
  await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), code);
}

{
  const invalidUtf8 = new Response(new Uint8Array([0xff]), {
    status: 200,
    headers: { "Content-Type": "application/json", "Content-Length": "1" }
  });
  const client = transportFor(async () => invalidUtf8);
  await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "response-json-invalid");
}

{
  const failingStream = new ReadableStream({
    pull() {
      throw new Error(`${accessToken} ${responseSecret}`);
    }
  });
  const client = transportFor(async () => new Response(failingStream, {
    status: 200,
    headers: { "Content-Type": "application/json" }
  }), { retry: { maxAttempts: 1 } });
  const error = await expectCode(
    () => client.getJsonPages({ url: graphRoleDefinitions, tenantId }),
    "response-read-failed"
  );
  assert.doesNotMatch(`${error.message}\n${error.stack}\n${JSON.stringify(error)}`, /opaque-test-token|provider-body/iu);
}

{
  const client = createMicrosoftGetTransport({
    fetchImpl: async () => { throw new Error(`${accessToken} ${responseSecret}`); },
    acquireAccessToken: async () => accessToken,
    retry: { maxAttempts: 1 }
  });
  const error = await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "network-failed");
  assert.doesNotMatch(`${error.message}\n${error.stack}\n${JSON.stringify(error)}`, /opaque-test-token|provider-body/iu);
}

{
  const client = createMicrosoftGetTransport({
    fetchImpl: async () => { throw new Error("not reached"); },
    acquireAccessToken: async () => { throw new Error(`${accessToken} ${responseSecret}`); }
  });
  const error = await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "authorization-failed");
  assert.doesNotMatch(`${error.message}\n${error.stack}\n${JSON.stringify(error)}`, /opaque-test-token|provider-body/iu);
}

{
  const client = createMicrosoftGetTransport({
    fetchImpl: async () => { throw new Error("not reached"); },
    acquireAccessToken: async () => `${accessToken}\r\nX-Leak: yes`
  });
  const error = await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "authorization-invalid");
  assert.doesNotMatch(`${error.message}\n${error.stack}\n${JSON.stringify(error)}`, /opaque-test-token|X-Leak/iu);
}

{
  const client = transportFor(async () => jsonResponse(
    { error: { message: `${accessToken} ${responseSecret}` } },
    { status: 401 }
  ));
  const error = await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "http-error");
  assert.equal(error.status, 401);
  assert.doesNotMatch(`${error.message}\n${error.stack}\n${JSON.stringify(error)}`, /opaque-test-token|provider-body/iu);
}

{
  const client = transportFor(async () => jsonResponse(null, {
    rawText: `{\"value\":[\"${responseSecret}\"],broken}`
  }));
  const error = await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "response-json-invalid");
  assert.doesNotMatch(`${error.message}\n${error.stack}\n${JSON.stringify(error)}`, /provider-body/iu);
}

{
  let fetchCalls = 0;
  let tokenCalls = 0;
  const controller = new AbortController();
  controller.abort(new Error(`${accessToken} ${responseSecret}`));
  const client = createMicrosoftGetTransport({
    fetchImpl: async () => { fetchCalls += 1; return jsonResponse({ value: [] }); },
    acquireAccessToken: async () => { tokenCalls += 1; return accessToken; }
  });
  const error = await expectCode(
    () => client.getJsonPages({ url: graphRoleDefinitions, tenantId, signal: controller.signal }),
    "request-aborted"
  );
  assert.equal(fetchCalls, 0);
  assert.equal(tokenCalls, 0);
  assert.doesNotMatch(`${error.message}\n${error.stack}\n${JSON.stringify(error)}`, /opaque-test-token|provider-body/iu);
}

{
  const client = transportFor(async () => new Promise(() => {}), { timeoutMs: 25, retry: { maxAttempts: 1 } });
  const startedAt = Date.now();
  await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "request-timeout");
  assert.equal(Date.now() - startedAt < 1_000, true, "a signal-ignoring fetch must still be deadline-bounded");
}

{
  const client = transportFor(async (url, { signal }) => new Promise((resolve, reject) => {
    signal.addEventListener("abort", () => reject(new Error(`${accessToken} ${responseSecret}`)), { once: true });
  }), { timeoutMs: 25, retry: { maxAttempts: 1 } });
  const error = await expectCode(
    () => client.getJsonPages({ url: graphRoleDefinitions, tenantId }),
    "request-timeout"
  );
  assert.doesNotMatch(`${error.message}\n${error.stack}\n${JSON.stringify(error)}`, /opaque-test-token|provider-body/iu);
}

{
  const controller = new AbortController();
  const client = transportFor(async (url, { signal }) => new Promise((resolve, reject) => {
    signal.addEventListener("abort", () => reject(new Error(`${accessToken} ${responseSecret}`)), { once: true });
  }));
  const pending = client.getJsonPages({ url: defenderRoles, tenantId, signal: controller.signal });
  controller.abort(new Error(`${accessToken} ${responseSecret}`));
  const error = await expectCode(() => pending, "request-aborted");
  assert.doesNotMatch(`${error.message}\n${error.stack}\n${JSON.stringify(error)}`, /opaque-test-token|provider-body/iu);
}

// The only semantic POST is fixed to directoryObjects/getByIds. Callers can
// provide ids and documented types, but never a URL, method, headers or body.
{
  const userId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const groupId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const requests = [];
  const tokenCalls = [];
  const client = transportFor(async (url, init) => {
    requests.push({ url, init });
    const request = JSON.parse(init.body);
    return jsonResponse({
      "@odata.context": "https://graph.microsoft.com/v1.0/$metadata#directoryObjects",
      value: request.ids.map(id => ({
        "@odata.type": id === groupId ? "#microsoft.graph.group" : "#microsoft.graph.user",
        id,
        displayName: id === groupId ? "SOC" : "Ute"
      }))
    });
  }, {}, tokenCalls);

  const result = await client.getDirectoryObjectsByIds({
    ids: [userId.toUpperCase(), groupId],
    types: ["user", "group", "servicePrincipal"],
    tenantId: tenantId.toUpperCase()
  });
  assert.equal(result.endpointId, "graph-directory-objects-by-ids");
  assert.equal(result.tenantId, tenantId);
  assert.equal(result.itemCount, 2);
  assert.deepEqual(result.items.map(item => item.id), [userId, groupId]);
  assert.equal(Object.isFrozen(result), true);
  assert.equal(Object.isFrozen(result.items), true);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, directoryObjectsByIds);
  assert.equal(requests[0].init.method, "POST");
  assert.deepEqual(JSON.parse(requests[0].init.body), {
    ids: [userId, groupId],
    types: ["user", "group", "servicePrincipal"]
  });
  assert.equal(requests[0].init.redirect, "error");
  assert.equal(requests[0].init.cache, "no-store");
  assert.equal(requests[0].init.credentials, "omit");
  assert.equal(requests[0].init.referrerPolicy, "no-referrer");
  assert.equal(requests[0].init.headers.Accept, "application/json");
  assert.equal(requests[0].init.headers["Content-Type"], "application/json");
  assert.equal(requests[0].init.headers.Authorization, `Bearer ${accessToken}`);
  assert.equal(Object.isFrozen(requests[0].init.headers), true);
  assert.equal(tokenCalls.length, 1);
  assert.equal(tokenCalls[0].tenantId, tenantId);
  assert.equal(tokenCalls[0].resourceOrigin, "https://graph.microsoft.com");
  assert.doesNotMatch(JSON.stringify(result), /opaque-test-token/iu);
  await client.getDirectoryObjectsByIds({ ids: [userId], types: ["directoryObjectPartnerReference"], tenantId });
  assert.deepEqual(JSON.parse(requests[1].init.body), { ids: [userId], types: ["directoryObjectPartnerReference"] });
  assert.equal(Object.hasOwn(client, "post"), false);
  assert.equal(Object.hasOwn(client, "request"), false);
}

{
  let authorizationCalls = 0;
  let fetchCalls = 0;
  const client = createMicrosoftGetTransport({
    fetchImpl: async () => { fetchCalls += 1; return jsonResponse({ value: [] }); },
    acquireAccessToken: async () => { authorizationCalls += 1; return accessToken; }
  });
  const validId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const invalidRequests = [
    {},
    { ids: [] },
    { ids: ["not-a-guid"] },
    { ids: [validId, validId.toUpperCase()] },
    { ids: Array.from({ length: 1001 }, (_, index) => `00000000-0000-0000-0000-${index.toString(16).padStart(12, "0")}`) },
    { ids: [validId], types: [] },
    { ids: [validId], types: ["application"] },
    { ids: [validId], types: ["user", "user"] }
  ];
  for (const request of invalidRequests) {
    await expectCode(
      () => client.getDirectoryObjectsByIds({ ...request, tenantId }),
      "request-contract-invalid"
    );
  }
  await expectCode(
    () => client.getDirectoryObjectsByIds({ ids: [validId], tenantId: "common" }),
    "tenant-context-invalid"
  );
  for (const escape of [
    { url: "https://evil.example" },
    { method: "GET" },
    { body: "{}" },
    { headers: { Authorization: "Bearer attacker" } }
  ]) {
    await assert.rejects(
      () => client.getDirectoryObjectsByIds({ ids: [validId], tenantId, ...escape }),
      /unsupported option/
    );
  }
  assert.equal(authorizationCalls, 0, "invalid semantic requests must be rejected before authorization");
  assert.equal(fetchCalls, 0, "invalid semantic requests must be rejected before network dispatch");
}

{
  const ids = Array.from(
    { length: 10 },
    (_, index) => `00000000-0000-0000-0000-${index.toString(16).padStart(12, "0")}`
  );
  let tokenCalls = 0;
  let fetchCalls = 0;
  const client = createMicrosoftGetTransport({
    maxRequestBodyBytes: 256,
    fetchImpl: async () => { fetchCalls += 1; return jsonResponse({ value: [] }); },
    acquireAccessToken: async () => { tokenCalls += 1; return accessToken; }
  });
  await expectCode(
    () => client.getDirectoryObjectsByIds({ ids, tenantId }),
    "request-body-too-large"
  );
  assert.equal(tokenCalls, 0, "oversized generated bodies are rejected before token acquisition");
  assert.equal(fetchCalls, 0);
}

{
  const requestedId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const otherId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
  const invalidResponses = [
    { value: [], "@odata.nextLink": `${directoryObjectsByIds}?$skiptoken=attacker` },
    { value: {} },
    { value: [null] },
    { value: [{ "@odata.type": "#microsoft.graph.user", id: otherId }] },
    { value: [{ id: requestedId }] },
    { value: [{ "@odata.type": "https://evil.example/type", id: requestedId }] },
    { value: [
      { "@odata.type": "#microsoft.graph.user", id: requestedId },
      { "@odata.type": "#microsoft.graph.user", id: requestedId }
    ] }
  ];
  for (const document of invalidResponses) {
    let calls = 0;
    const client = transportFor(async () => {
      calls += 1;
      return jsonResponse(document);
    });
    await expectCode(
      () => client.getDirectoryObjectsByIds({ ids: [requestedId], tenantId }),
      Object.hasOwn(document, "@odata.nextLink") ? "pagination-link-invalid" : "semantic-response-invalid"
    );
    assert.equal(calls, 1, "semantic reads never follow pagination links or retry malformed documents");
  }
}

for (const responseFactory of [
  () => jsonResponse({ value: [] }, { redirected: true }),
  () => jsonResponse({ value: [] }, { status: 302 }),
  () => jsonResponse({ value: [] }, { type: "opaqueredirect" }),
  () => jsonResponse({ value: [] }, { url: "https://evil.example/intercepted" })
]) {
  const client = transportFor(async () => responseFactory());
  await expectCode(
    () => client.getDirectoryObjectsByIds({
      ids: ["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"],
      tenantId
    }),
    "redirect-rejected"
  );
}

{
  const client = transportFor(async () => new Promise(() => {}), { timeoutMs: 25, retry: { maxAttempts: 1 } });
  const startedAt = Date.now();
  await expectCode(
    () => client.getDirectoryObjectsByIds({
      ids: ["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"],
      tenantId
    }),
    "request-timeout"
  );
  assert.equal(Date.now() - startedAt < 1_000, true, "semantic reads must remain deadline-bounded");
}

// --- Transient failures are retried per page; the pagination resumes at the
// failed page instead of restarting (api-node-05, PS-13, PS-24). ---
{
  const first = `${graphRoleDefinitions}?$top=1`;
  const second = `${graphRoleDefinitions}?$top=1&$skiptoken=page-2`;
  const requests = [];
  const sleeps = [];
  let secondAttempts = 0;
  const client = transportFor(async url => {
    requests.push(url);
    if (url === first) return jsonResponse({ value: [{ id: "role-1" }], "@odata.nextLink": second });
    secondAttempts += 1;
    if (secondAttempts === 1) {
      return jsonResponse(
        { error: { code: "TooManyRequests", message: `${responseSecret} throttled` } },
        { status: 429, headers: { "Retry-After": "30", "request-id": "aaaaaaaa-1111-4111-8111-000000000429" } }
      );
    }
    return jsonResponse({ value: [{ id: "role-2" }] });
  }, { sleep: async ms => { sleeps.push(ms); } });
  const result = await client.getJsonPages({ url: first, tenantId });
  assert.deepEqual(sleeps, [30_000], "Retry-After is honoured exactly");
  assert.deepEqual(requests, [first, second, second], "the first page is not fetched again");
  assert.deepEqual(result.pages.flatMap(page => page.value.map(item => item.id)), ["role-1", "role-2"]);
  assert.equal(result.retries, 1);
  assert.deepEqual(result.requestIds, ["aaaaaaaa-1111-4111-8111-000000000429"]);
}

{
  const sleeps = [];
  let calls = 0;
  const retryAt = new Date(Math.ceil((Date.now() + 5_000) / 1000) * 1000).toUTCString();
  const client = transportFor(async () => {
    calls += 1;
    return calls === 1
      ? jsonResponse({ error: { code: "serviceNotAvailable" } }, { status: 503, headers: { "Retry-After": retryAt } })
      : jsonResponse({ value: [] });
  }, { sleep: async ms => { sleeps.push(ms); } });
  await client.getJsonPages({ url: graphRoleDefinitions, tenantId });
  assert.equal(sleeps.length, 1);
  assert.ok(sleeps[0] > 3_000 && sleeps[0] <= 6_000, `HTTP-date Retry-After, got ${sleeps[0]}`);
}

{
  const first = `${graphRoleDefinitions}?$skip=0`;
  const second = `${graphRoleDefinitions}?$skip=1`;
  const sleeps = [];
  const client = transportFor(async url => (url === first
    ? jsonResponse({ value: [{ id: "role-1" }], "@odata.nextLink": second })
    : jsonResponse(
      { error: { code: "UnknownError", message: responseSecret, innerError: { "request-id": responseSecret } } },
      { status: 504, headers: { "request-id": "bbbbbbbb-2222-4222-8222-000000000504", "client-request-id": "cccccccc-3333-4333-8333-000000000504" } }
    )), { sleep: async ms => { sleeps.push(ms); }, random: () => 0 });
  const error = await expectCode(() => client.getJsonPages({ url: first, tenantId }), "http-error");
  assert.equal(error.status, 504);
  assert.equal(error.serviceCode, "UnknownError");
  assert.equal(error.requestId, "bbbbbbbb-2222-4222-8222-000000000504");
  assert.equal(error.clientRequestId, "cccccccc-3333-4333-8333-000000000504");
  assert.equal(error.pagesRead, 1, "the error reports how many pages were read before it");
  assert.equal(error.retries, 3, "four attempts in total");
  assert.deepEqual(sleeps, [500, 1_000, 2_000], "equal-jitter exponential backoff with random 0");
  assert.doesNotMatch(JSON.stringify(error), /provider-body/iu, "error bodies never cross the boundary");
}

for (const [status, code] of [[400, "Request_BadRequest"], [401, "InvalidAuthenticationToken"], [403, "Authorization_RequestDenied"], [404, "ResourceNotFound"]]) {
  let calls = 0;
  const client = transportFor(async () => {
    calls += 1;
    return jsonResponse({ error: { code } }, { status });
  });
  const error = await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "http-error");
  assert.equal(error.status, status);
  assert.equal(error.serviceCode, code);
  assert.equal(calls, 1, `HTTP ${status} is not transient`);
}

{
  let calls = 0;
  const sleeps = [];
  const client = transportFor(async () => {
    calls += 1;
    if (calls === 1) throw new Error(`${accessToken} ${responseSecret}`);
    return jsonResponse({ value: [{ id: "role-1" }] });
  }, { sleep: async ms => { sleeps.push(ms); }, random: () => 0.999999 });
  const result = await client.getJsonPages({ url: graphRoleDefinitions, tenantId });
  assert.equal(result.retries, 1, "network failures are transient");
  assert.ok(sleeps[0] >= 999 && sleeps[0] <= 1_000);
}

{
  let calls = 0;
  const client = transportFor(async () => {
    calls += 1;
    return calls === 1 ? new Promise(() => {}) : jsonResponse({ value: [] });
  }, { timeoutMs: 25 });
  const result = await client.getJsonPages({ url: graphRoleDefinitions, tenantId });
  assert.equal(calls, 2, "a per-request timeout is retried");
  assert.equal(result.retries, 1);
}

// The caller deadline bounds retries, waits and hanging requests.
{
  const sleeps = [];
  let calls = 0;
  const client = transportFor(async () => {
    calls += 1;
    return jsonResponse({}, { status: 429, headers: { "Retry-After": "120" } });
  }, { sleep: async ms => { sleeps.push(ms); } });
  const error = await expectCode(
    () => client.getJsonPages({ url: graphRoleDefinitions, tenantId, deadlineAt: Date.now() + 10_000 }),
    "http-error"
  );
  assert.equal(error.status, 429);
  assert.equal(error.retryAfterMs, 120_000, "the requested wait is reported to the caller");
  assert.deepEqual(sleeps, [], "a wait beyond the deadline is not started");
  assert.equal(calls, 1);
}

{
  const client = transportFor(async () => new Promise(() => {}), { timeoutMs: 30_000 });
  const startedAt = Date.now();
  await expectCode(
    () => client.getJsonPages({ url: graphRoleDefinitions, tenantId, deadlineAt: Date.now() + 60 }),
    "deadline-exceeded"
  );
  assert.ok(Date.now() - startedAt < 1_000, "the per-request timer is clipped to the caller deadline");
}

{
  let fetchCalls = 0;
  let tokenCalls = 0;
  const client = createMicrosoftGetTransport({
    fetchImpl: async () => { fetchCalls += 1; return jsonResponse({ value: [] }); },
    acquireAccessToken: async () => { tokenCalls += 1; return accessToken; }
  });
  await expectCode(
    () => client.getJsonPages({ url: graphRoleDefinitions, tenantId, deadlineAt: Date.now() - 1 }),
    "deadline-exceeded"
  );
  assert.equal(fetchCalls + tokenCalls, 0, "an expired deadline dispatches nothing");
  await expectCode(
    () => client.getJsonPages({ url: graphRoleDefinitions, tenantId, deadlineAt: "tomorrow" }),
    "request-contract-invalid"
  );
}

{
  let calls = 0;
  const client = createMicrosoftGetTransport({
    fetchImpl: async () => { calls += 1; return jsonResponse({}, { status: 503 }); },
    acquireAccessToken: async () => accessToken,
    maxCallDurationMs: 200,
    sleep: async () => {}
  });
  const error = await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "http-error");
  assert.equal(error.retries, 0, "no retry fits into the call budget");
  assert.equal(calls, 1);
}

{
  const controller = new AbortController();
  const client = transportFor(async () => jsonResponse({}, { status: 503 }), {
    sleep: (ms, signal) => new Promise((resolve, reject) => {
      signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
      controller.abort();
    })
  });
  await expectCode(
    () => client.getJsonPages({ url: graphRoleDefinitions, tenantId, signal: controller.signal }),
    "request-aborted"
  );
}

// Semantic principal reads are retried like GET pages.
{
  let calls = 0;
  const id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const client = transportFor(async () => {
    calls += 1;
    return calls === 1
      ? jsonResponse({}, { status: 503, headers: { "Retry-After": "1" } })
      : jsonResponse({ value: [{ "@odata.type": "#microsoft.graph.user", id }] });
  });
  const result = await client.getDirectoryObjectsByIds({ ids: [id], tenantId });
  assert.equal(result.itemCount, 1);
  assert.equal(result.retries, 1);
}

// Token failures cross the boundary only as allowlisted, secret-free fields.
{
  const client = createMicrosoftGetTransport({
    fetchImpl: async () => { throw new Error("not reached"); },
    acquireAccessToken: async () => {
      const error = new Error(`AADSTS7000215 ${responseSecret} ${accessToken}`);
      error.code = "token-request-rejected";
      error.status = 401;
      error.oauthError = "invalid_client";
      error.aadstsCode = "AADSTS7000215";
      error.correlationId = "DDDDDDDD-4444-4444-8444-000000000001";
      error.description = responseSecret;
      throw error;
    }
  });
  const error = await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "authorization-failed");
  assert.deepEqual(error.upstream, {
    code: "token-request-rejected",
    status: 401,
    oauthError: "invalid_client",
    aadstsCode: "AADSTS7000215",
    correlationId: "dddddddd-4444-4444-8444-000000000001"
  });
  assert.equal(error.status, undefined, "the token endpoint status is not a Microsoft API status");
  assert.doesNotMatch(`${error.message}\n${JSON.stringify(error)}`, /opaque-test-token|provider-body/iu);
}

{
  const client = createMicrosoftGetTransport({
    fetchImpl: async () => { throw new Error("not reached"); },
    acquireAccessToken: async () => {
      const error = new Error("hostile");
      error.code = "exfiltrate-me";
      error.aadstsCode = `AADSTS1 ${responseSecret}`;
      error.oauthError = "Invalid Client!";
      throw error;
    }
  });
  const error = await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "authorization-failed");
  assert.equal(error.upstream, undefined, "unknown codes and malformed fields are dropped");
}

// A nextLink may drop stable query options that the service encoded into its
// skip token, but may never add or change one.
{
  const assignments = "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments";
  const initial = `${assignments}?$expand=roleDefinition`;
  const client = transportFor(async url => (url === initial
    ? jsonResponse({ value: [{ id: "a1" }], "@odata.nextLink": `${assignments}?$skiptoken=next` })
    : jsonResponse({ value: [{ id: "a2" }] })));
  const result = await client.getJsonPages({ url: initial, tenantId });
  assert.equal(result.pageCount, 2);

  for (const nextLink of [
    `${assignments}?$expand=principal&$skiptoken=next`,
    `${assignments}?$expand=roleDefinition&$filter=principalId%20eq%20%27x%27&$skiptoken=next`
  ]) {
    const hostile = transportFor(async url => (url === initial
      ? jsonResponse({ value: [], "@odata.nextLink": nextLink })
      : jsonResponse({ value: [] })));
    await expectCode(() => hostile.getJsonPages({ url: initial, tenantId }), "pagination-link-invalid");
  }
}

// /api/machines documents pages of up to 10,000 devices; its page limit is
// raised accordingly while Graph pages keep the default limit.
{
  const bigPage = { value: [{ id: "machine-1", padding: "x".repeat(9 * 1024 * 1024) }] };
  const client = transportFor(async () => jsonResponse(bigPage));
  const result = await client.getJsonPages({ url: mdeMachines, tenantId });
  assert.equal(result.pageCount, 1);
  await expectCode(() => client.getJsonPages({ url: graphRoleDefinitions, tenantId }), "response-body-too-large");
  assert.equal(MICROSOFT_GET_ENDPOINT_ALLOWLIST.find(endpoint => endpoint.id === "defender-machines").pageBodyBytesFloor, 48 * 1024 * 1024);
}

// Retry-After parsing.
{
  const now = Date.parse("2026-09-27T10:00:00.000Z");
  assert.equal(parseRetryAfterMs("30", now), 30_000);
  assert.equal(parseRetryAfterMs(" 0 ", now), 0);
  assert.equal(parseRetryAfterMs("Sun, 27 Sep 2026 10:00:10 GMT", now), 10_000);
  assert.equal(parseRetryAfterMs("Sun, 27 Sep 2026 09:59:00 GMT", now), 0, "a past date means no wait");
  assert.equal(parseRetryAfterMs("99999999", now), 60 * 60 * 1000, "absurd values are capped at one hour");
  for (const invalid of ["-1", "1.5", "soon", "", null, undefined]) assert.equal(parseRetryAfterMs(invalid, now), null);
}

// Retry configuration is validated strictly.
{
  const base = { fetchImpl: async () => jsonResponse({ value: [] }), acquireAccessToken: async () => accessToken };
  assert.throws(() => createMicrosoftGetTransport({ ...base, retry: { maxAttempts: 0 } }), /retry\.maxAttempts/u);
  assert.throws(() => createMicrosoftGetTransport({ ...base, retry: { attempts: 3 } }), /unsupported option/u);
  assert.throws(() => createMicrosoftGetTransport({ ...base, retry: { baseDelayMs: 5_000, maxDelayMs: 1_000 } }), /at least retry\.baseDelayMs/u);
  assert.throws(() => createMicrosoftGetTransport({ ...base, sleep: 5 }), /sleep must be a function/u);
  assert.throws(() => createMicrosoftGetTransport({ ...base, maxCallDurationMs: 10 }), /maxCallDurationMs/u);
  assert.deepEqual(createMicrosoftGetTransport(base).retry, DEFAULT_MICROSOFT_GET_TRANSPORT_RETRY);
}

// A token renewed by the provider during a long pagination is used for the
// following pages instead of continuing with the expired one.
{
  const seenAuthorization = [];
  let issued = 0;
  const firstUrl = graphRoleDefinitions;
  const nextUrl = `${graphRoleDefinitions}?$skiptoken=page-2`;
  const client = createMicrosoftGetTransport({
    fetchImpl: async (url, init) => {
      seenAuthorization.push(init.headers.Authorization);
      return url === firstUrl
        ? jsonResponse({ value: [{ id: "role-1" }], "@odata.nextLink": nextUrl })
        : jsonResponse({ value: [{ id: "role-2" }] });
    },
    acquireAccessToken: async () => `rotated-token-${++issued}`,
    sleep: async () => {}
  });
  const result = await client.getJsonPages({ url: firstUrl, tenantId });
  assert.equal(result.pageCount, 2);
  assert.deepEqual(seenAuthorization, ["Bearer rotated-token-1", "Bearer rotated-token-2"]);
}

console.log("Microsoft GET transport adversarial tests ok");

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  createReadOnlyBffQueryService,
  READ_ONLY_BFF_DEFAULT_MAX_AGE_MS,
  READ_ONLY_BFF_TRUST_DIMENSIONS
} from "../src/application/read-only-bff-query-service.mjs";
import { nodeImportTrust } from "../src/app/node-import-trust.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const tenantId = "11111111-1111-4111-8111-111111111111";
const inaccessibleTenantId = "22222222-2222-4222-8222-222222222222";
const now = Date.parse("2026-07-17T11:00:00.000Z");
const maxAgeMs = 60 * 60 * 1_000;

function fixture(path) {
  return withRecomputedTenantSnapshotContentHash(JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8")));
}

const completeSnapshot = fixture("../fixtures/tenant-snapshots/valid/complete-empty-collections.json");
const partialSnapshot = fixture("../fixtures/tenant-snapshots/valid/partial-next-link-failure.json");

function syncRecord(overrides = {}) {
  return {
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
      lastError: {
        code: "partial-snapshot",
        message: "Bearer this-must-never-be-disclosed"
      }
    },
    ...overrides
  };
}

function actor(overrides = {}) {
  return {
    id: "analyst-1",
    displayName: "Alex Analyst",
    accessToken: "never expose this transport credential",
    tenantAccess: [{
      tenantId,
      displayName: "Contoso Security Lab",
      roles: ["Reader", "Evidence Reviewer"],
      clientSecret: "never expose auth adapter internals"
    }],
    ...overrides
  };
}

function repository(initialRecord = syncRecord()) {
  let readCalls = 0;
  const ids = [];
  return {
    get readCalls() { return readCalls; },
    ids,
    read: async requestedTenantId => {
      readCalls += 1;
      ids.push(requestedTenantId);
      return initialRecord === null ? null : structuredClone(initialRecord);
    }
  };
}

function service(store = repository(), overrides = {}) {
  return createReadOnlyBffQueryService({
    repository: store,
    assessImportDocument: nodeImportTrust.assessImportDocument,
    assessmentOptions: { maxAgeMs },
    clock: () => now,
    ...overrides
  });
}

assert.throws(
  () => createReadOnlyBffQueryService({ assessImportDocument: nodeImportTrust.assessImportDocument }),
  /repository\.read/
);
assert.throws(
  () => createReadOnlyBffQueryService({ repository: repository() }),
  /assessImportDocument/
);
assert.throws(
  () => service(repository(), { assessmentOptions: { maxAgeMs: -1 } }),
  /non-negative safe integer/
);
assert.throws(
  () => service(repository(), { assessmentOptions: { maxFutureSkewMs: 1 } }),
  /unsupported option/
);
assert.equal(READ_ONLY_BFF_DEFAULT_MAX_AGE_MS, 24 * 60 * 60 * 1_000);

{
  const store = repository();
  const response = await service(store).execute({ method: "GET", path: "/api/v1/health" });
  assert.equal(response.status, 200);
  assert.equal(response.body.mode, "read-only");
  assert.equal(response.body.capabilities.tenantWrite, false);
  assert.deepEqual(response.body.capabilities.microsoftMethods, ["GET"]);
  assert.equal(store.readCalls, 0, "health must be public and repository-independent");
}

{
  const store = repository();
  const response = await service(store).execute({ method: "POST", path: `/api/v1/tenants/${tenantId}`, actor: actor() });
  assert.equal(response.status, 405);
  assert.equal(response.body.error.code, "method-not-allowed");
  assert.equal(store.readCalls, 0, "mutating methods must be rejected before the repository");
}

{
  const store = repository();
  const response = await service(store).execute({ method: "GET", path: "/api/v1/session", actor: actor() });
  assert.equal(response.status, 200);
  assert.deepEqual(Object.keys(response.body.actor), ["id", "displayName"]);
  assert.deepEqual(response.body.tenantAccess[0], {
    tenantId,
    displayName: "Contoso Security Lab",
    roles: ["Evidence Reviewer", "Reader"]
  });
  assert.doesNotMatch(JSON.stringify(response.body), /accessToken|clientSecret|never expose/iu);
  assert.equal(store.readCalls, 0);
}

{
  const response = await service(repository()).execute({ method: "GET", path: "/api/v1/tenants", actor: actor() });
  assert.equal(response.status, 200);
  assert.deepEqual(response.body.tenants.map(tenant => tenant.tenantId), [tenantId]);
  assert.equal(response.body.capabilities.tenantWrite, false);
}

{
  const store = repository();
  const response = await service(store).execute({
    method: "GET",
    path: `/api/v1/tenants/${inaccessibleTenantId}/snapshots/latest`,
    actor: actor()
  });
  assert.equal(response.status, 404);
  assert.equal(response.body.error.code, "not-found");
  assert.equal(store.readCalls, 0, "cross-tenant IDOR must fail before repository.read");
}

{
  const store = repository();
  const response = await service(store).execute({
    method: "GET",
    path: `/api/v1/tenants/${tenantId}`,
    actor: actor()
  });
  assert.equal(response.status, 200);
  assert.equal(response.body.recordRevision, 7);
  assert.equal(response.body.snapshots.latest.snapshotId, partialSnapshot.snapshotId);
  assert.equal(response.body.snapshots.latest.status, "partial");
  assert.equal(response.body.snapshots.latest.trust.completeness.status, "fail");
  assert.equal(response.body.snapshots.lastComplete.snapshotId, completeSnapshot.snapshotId);
  assert.equal(response.body.snapshots.lastComplete.trust.completeness.status, "pass");
  assert.equal(store.readCalls, 1);
}

let latestResponse;
{
  const store = repository();
  latestResponse = await service(store).execute({
    method: "GET",
    path: `/api/v1/tenants/${tenantId}/snapshots/latest`,
    actor: actor()
  });
  assert.equal(latestResponse.status, 200);
  assert.equal(latestResponse.body.selection, "latest");
  assert.equal(latestResponse.body.snapshot.status, "partial", "partial evidence must remain visible, not be promoted to complete");
  assert.equal(latestResponse.body.assessment.valid, true);
  assert.deepEqual(Object.keys(latestResponse.body.assessment.trust), READ_ONLY_BFF_TRUST_DIMENSIONS);
  assert.equal(latestResponse.body.assessment.trust.completeness.status, "fail");
  assert.equal(latestResponse.body.assessment.trust.authority.deletionAuthoritative, false);
  assert.equal(latestResponse.body.publication.authenticity, "unverified");
  assert.equal(store.readCalls, 1);
}

{
  const direct = await nodeImportTrust.assessImportDocument(partialSnapshot, {
    maxAgeMs,
    now,
    externallyTrusted: false,
    allowDeletionAuthority: false
  });
  assert.deepEqual(latestResponse.body.assessment, {
    apiVersion: direct.apiVersion,
    contract: direct.contract,
    valid: direct.valid,
    authoritative: direct.authoritative,
    authoritativeCollections: direct.authoritativeCollections,
    diagnostics: direct.diagnostics.map(({ severity, phase, code, path, message }) => ({ severity, phase, code, path, message })),
    trust: direct.trust,
    policy: {
      maxAgeMs,
      assessedAt: new Date(now).toISOString(),
      externallyTrusted: false,
      allowDeletionAuthority: false
    }
  }, "BFF trust output must stay exactly aligned with the shared Node import trust boundary");
}

{
  const response = await service(repository()).execute({
    method: "GET",
    path: `/api/v1/tenants/${tenantId}/snapshots/last-complete`,
    actor: actor()
  });
  assert.equal(response.status, 200);
  assert.equal(response.body.selection, "last-complete");
  assert.equal(response.body.snapshot.snapshotId, completeSnapshot.snapshotId);
  assert.equal(response.body.snapshot.status, "complete");
}

{
  const staleSnapshot = withRecomputedTenantSnapshotContentHash({
    ...structuredClone(completeSnapshot),
    status: "stale"
  });
  const response = await service(repository(syncRecord({ latestSnapshot: staleSnapshot }))).execute({
    method: "GET",
    path: `/api/v1/tenants/${tenantId}/snapshots/latest`,
    actor: actor()
  });
  assert.equal(response.status, 200, "valid stale evidence must remain available for review");
  assert.equal(response.body.snapshot.status, "stale");
  assert.equal(response.body.assessment.trust.freshness.status, "fail");
  assert.deepEqual(response.body.assessment.trust.freshness.reasonCodes, ["document-declared-stale"]);
  assert.equal(response.body.assessment.trust.authority.deletionAuthoritative, false);
}

{
  for (const snapshot of [partialSnapshot, completeSnapshot]) {
    const response = await service(repository()).execute({
      method: "GET",
      path: `/api/v1/tenants/${tenantId}/snapshots/${snapshot.snapshotId}`,
      actor: actor()
    });
    assert.equal(response.status, 200);
    assert.equal(response.body.snapshot.snapshotId, snapshot.snapshotId);
  }
  const missing = await service(repository()).execute({
    method: "GET",
    path: `/api/v1/tenants/${tenantId}/snapshots/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaf`,
    actor: actor()
  });
  assert.equal(missing.status, 404);
}

{
  const response = await service(repository()).execute({
    method: "GET",
    path: `/api/v1/tenants/${tenantId}/sync/status`,
    actor: actor()
  });
  assert.equal(response.status, 200);
  assert.equal(response.body.sync.lastOutcome, "partial");
  assert.deepEqual(response.body.sync.lastError, { code: "partial-snapshot" });
  assert.doesNotMatch(JSON.stringify(response.body), /Bearer|this-must-never/iu, "sync transport must not disclose error messages or credentials");
}

{
  const emptyStore = repository(null);
  const tenant = await service(emptyStore).execute({ method: "GET", path: `/api/v1/tenants/${tenantId}`, actor: actor() });
  assert.equal(tenant.status, 200);
  assert.deepEqual(tenant.body.snapshots, { latest: null, lastComplete: null });
  const latest = await service(emptyStore).execute({ method: "GET", path: `/api/v1/tenants/${tenantId}/snapshots/latest`, actor: actor() });
  assert.equal(latest.status, 404);
}

{
  const corrupt = { ...partialSnapshot, contentHash: `sha256:${"0".repeat(64)}` };
  const response = await service(repository(syncRecord({ latestSnapshot: corrupt }))).execute({
    method: "GET",
    path: `/api/v1/tenants/${tenantId}/snapshots/latest`,
    actor: actor()
  });
  assert.equal(response.status, 503);
  assert.equal(response.body.error.code, "stored-evidence-invalid");
  assert.ok(!Object.hasOwn(response.body, "snapshot"));
}

{
  // The error body stays contract-exact but names the failed checks, while
  // the server-side detail for operator logs is never serialized.
  const corrupt = { ...partialSnapshot, contentHash: `sha256:${"0".repeat(64)}` };
  const response = await service(repository(syncRecord({ lastCompleteSnapshot: corrupt, latestSnapshot: completeSnapshot }))).execute({
    method: "GET",
    path: `/api/v1/tenants/${tenantId}`,
    actor: actor()
  });
  assert.equal(response.status, 503);
  assert.deepEqual(Object.keys(response.body), ["apiVersion", "error"]);
  assert.deepEqual(Object.keys(response.body.error), ["code", "message"]);
  assert.equal(response.body.error.code, "stored-evidence-invalid");
  assert.match(response.body.error.message, /last-complete snapshot failed validation \(integrity\/content-hash\.mismatch\)/u);
  assert.equal(Object.getOwnPropertyDescriptor(response, "internal")?.enumerable, false, "server-side detail must be non-enumerable");
  assert.equal(response.internal.selection, "last-complete");
  assert.equal(response.internal.tenantId, tenantId);
  assert.equal(response.internal.snapshotId, partialSnapshot.snapshotId);
  assert.deepEqual(response.internal.diagnostics[0], { phase: "integrity", code: "content-hash.mismatch", path: "/contentHash" });
  assert.doesNotMatch(JSON.stringify(response), /internal|diagnostics/u, "JSON serialization must not disclose server-side detail");
  assert.equal(structuredClone(response).internal, undefined, "structuredClone must not copy server-side detail");
  assert.equal({ ...response }.internal, undefined, "object spread must not copy server-side detail");

  // Diagnostic identifiers reach the public message only when they are plain
  // identifiers; free text or markup from an assessment is replaced.
  const hostile = await service(repository(syncRecord({ latestSnapshot: completeSnapshot, lastCompleteSnapshot: completeSnapshot })), {
    assessImportDocument: async () => ({
      valid: false,
      contract: "tenant-snapshot",
      diagnostics: [{ severity: "error", phase: "schema\n<b>", code: "Bearer abc <script>", path: "/x" }]
    })
  }).execute({ method: "GET", path: `/api/v1/tenants/${tenantId}`, actor: actor() });
  assert.equal(hostile.body.error.code, "stored-evidence-invalid");
  assert.equal(hostile.body.error.message, "The stored latest snapshot failed validation (assessment/assessment.failed)");
  assert.deepEqual(hostile.internal.diagnostics, [{ phase: "assessment", code: "assessment.failed", path: "/x" }]);
}

{
  // Typed, non-transient repository failures keep their precise code; any
  // other repository exception stays the retryable repository-unavailable.
  const corruptStore = {
    read: async () => {
      throw Object.assign(new Error("Bearer store-secret"), {
        code: "stored-record-invalid",
        cause: Object.assign(new Error("corrupt"), { code: "record-corrupt" })
      });
    }
  };
  const corrupt = await service(corruptStore).execute({ method: "GET", path: `/api/v1/tenants/${tenantId}`, actor: actor() });
  assert.equal(corrupt.status, 503);
  assert.equal(corrupt.body.error.code, "stored-record-invalid");
  assert.equal(corrupt.internal.repositoryErrorCode, "record-corrupt");
  assert.doesNotMatch(JSON.stringify(corrupt.body), /store-secret|record-corrupt/u);
  const unknownCode = await service({
    read: async () => { throw Object.assign(new Error("x"), { code: "stored-evidence-made-up" }); }
  }).execute({ method: "GET", path: `/api/v1/tenants/${tenantId}`, actor: actor() });
  assert.equal(unknownCode.body.error.code, "repository-unavailable", "unknown repository codes must not be passed through");
  assert.equal(unknownCode.internal.repositoryErrorCode, "stored-evidence-made-up");
}

{
  const tenantMismatch = withRecomputedTenantSnapshotContentHash({
    ...structuredClone(partialSnapshot),
    tenant: { ...partialSnapshot.tenant, id: inaccessibleTenantId }
  });
  const response = await service(repository(syncRecord({ latestSnapshot: tenantMismatch }))).execute({
    method: "GET",
    path: `/api/v1/tenants/${tenantId}/snapshots/latest`,
    actor: actor()
  });
  assert.equal(response.status, 503);
  assert.equal(response.body.error.code, "stored-evidence-tenant-mismatch");
}

{
  const withSecret = structuredClone(partialSnapshot);
  withSecret.data.defenderRoleDefinitions[0].payload.accessToken = "tenant-secret";
  const recomputed = withRecomputedTenantSnapshotContentHash(withSecret);
  const response = await service(repository(syncRecord({ latestSnapshot: recomputed }))).execute({
    method: "GET",
    path: `/api/v1/tenants/${tenantId}/snapshots/latest`,
    actor: actor()
  });
  assert.equal(response.status, 503);
  assert.equal(response.body.error.code, "stored-evidence-sensitive");
  assert.doesNotMatch(JSON.stringify(response.body), /tenant-secret/);
}

{
  const boundArtifact = {
    tenantId,
    snapshotId: partialSnapshot.snapshotId,
    contentHash: partialSnapshot.contentHash,
    signature: { value: "opaque" }
  };
  const response = await service(repository(syncRecord({ artifact: boundArtifact }))).execute({
    method: "GET",
    path: `/api/v1/tenants/${tenantId}/snapshots/latest`,
    actor: actor()
  });
  assert.equal(response.status, 200);
  assert.deepEqual(response.body.publication, { available: true, bindingMatches: true, authenticity: "unverified" });
  assert.doesNotMatch(JSON.stringify(response.body), /opaque/, "publication envelopes must not be disclosed through the query response");
  const mismatch = await service(repository(syncRecord({ artifact: { ...boundArtifact, snapshotId: completeSnapshot.snapshotId } }))).execute({
    method: "GET",
    path: `/api/v1/tenants/${tenantId}/snapshots/latest`,
    actor: actor()
  });
  assert.equal(mismatch.status, 503);
  assert.equal(mismatch.body.error.code, "publication-binding-invalid");
}

{
  const unavailableStore = { read: async () => { throw new Error("Bearer repository-secret"); } };
  const response = await service(unavailableStore).execute({
    method: "GET",
    path: `/api/v1/tenants/${tenantId}/snapshots/latest`,
    actor: actor()
  });
  assert.equal(response.status, 503);
  assert.equal(response.body.error.code, "repository-unavailable");
  assert.doesNotMatch(JSON.stringify(response.body), /repository-secret/);
}

{
  const store = repository();
  for (const path of [
    `/api/v1/tenants/${tenantId}/snapshots/latest?target=https://graph.microsoft.com`,
    `/api/v1/tenants/${tenantId}/snapshots/not-a-uuid`,
    "/api/v1/proxy/https%3A%2F%2Fgraph.microsoft.com"
  ]) {
    const response = await service(store).execute({ method: "GET", path, actor: actor() });
    assert.ok([400, 404].includes(response.status));
  }
  assert.equal(store.readCalls, 0, "invalid paths and generic-proxy attempts must never reach the repository");
}

console.log("read-only BFF query service tests ok");

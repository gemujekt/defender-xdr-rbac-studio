import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

import { createReadOnlyBffQueryService, READ_ONLY_BFF_API_VERSION } from "../../src/application/read-only-bff-query-service.mjs";
import { nodeImportTrust } from "../../src/app/node-import-trust.mjs";
import { READ_ONLY_BFF_SECURITY_HEADERS } from "../../src/infrastructure/http/read-only-bff-http-server.mjs";
import { withRecomputedTenantSnapshotContentHash } from "../../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const appUrl = "/dist/site/#/io";
const contosoTenantId = "11111111-1111-4111-8111-111111111111";
const fabrikamTenantId = "22222222-2222-4222-8222-222222222222";
const assessedAt = Date.parse("2026-07-20T12:00:00.000Z");
const maxAgeMs = 60 * 60 * 1_000;
const interceptedAppOrigin = "https://rbac-studio.test";
const hostedAppCsp = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; frame-ancestors 'none'; worker-src 'none'";

function retimeSnapshot(source, { tenantId, tenantName, snapshotId, capturedAt }) {
  const snapshot = structuredClone(source);
  const capturedMilliseconds = Date.parse(capturedAt);
  snapshot.snapshotId = snapshotId;
  snapshot.capturedAt = capturedAt;
  snapshot.publishedAt = new Date(capturedMilliseconds + 5_000).toISOString();
  snapshot.tenant = { ...snapshot.tenant, id: tenantId, displayName: tenantName };
  snapshot.sources = snapshot.sources.map((sourceRecord, index) => ({
    ...sourceRecord,
    startedAt: new Date(capturedMilliseconds - 10_000 + index * 1_000).toISOString(),
    completedAt: new Date(capturedMilliseconds + 3_000 + index * 1_000).toISOString()
  }));
  for (const collection of Object.values(snapshot.data)) {
    if (!Array.isArray(collection)) continue;
    for (const entity of collection) {
      if (entity && typeof entity === "object") entity.capturedAt = capturedAt;
    }
  }
  return withRecomputedTenantSnapshotContentHash(snapshot);
}

function record(snapshot, revision) {
  return {
    revision,
    latestSnapshot: snapshot,
    lastCompleteSnapshot: snapshot,
    artifact: null,
    lastCompleteArtifact: null,
    quarantine: null,
    syncState: {
      apiVersion: "1.1.0",
      lastOutcome: "complete",
      freshness: "fresh",
      consecutiveFailures: 0,
      lastAttemptAt: snapshot.publishedAt,
      lastSuccessfulCollectionAt: snapshot.publishedAt,
      lastCompleteAt: snapshot.publishedAt,
      freshUntil: new Date(Date.parse(snapshot.publishedAt) + maxAgeMs).toISOString(),
      nextAttemptAt: new Date(Date.parse(snapshot.publishedAt) + 15 * 60 * 1_000).toISOString(),
      lastError: null
    }
  };
}

async function createBffHarness({ staleContoso = false, olderCompleteFabrikam = false } = {}) {
  const fixture = JSON.parse(await readFile(new URL("../../fixtures/tenant-snapshots/valid/complete-canonical.json", import.meta.url), "utf8"));
  const contoso = retimeSnapshot(fixture, {
    tenantId: contosoTenantId,
    tenantName: "Contoso Security Lab",
    snapshotId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
    capturedAt: staleContoso ? "2026-05-12T11:55:00.000Z" : "2026-07-20T11:55:00.000Z"
  });
  const fabrikam = retimeSnapshot(fixture, {
    tenantId: fabrikamTenantId,
    tenantName: "Fabrikam MDR",
    snapshotId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2",
    capturedAt: "2026-07-20T11:57:00.000Z"
  });
  const fabrikamRecord = record(fabrikam, 23);
  if (olderCompleteFabrikam) {
    // The newest Fabrikam snapshot differs from the last complete one; the
    // route below rejects the newest one as stored evidence.
    fabrikamRecord.latestSnapshot = retimeSnapshot(fixture, {
      tenantId: fabrikamTenantId,
      tenantName: "Fabrikam MDR",
      snapshotId: "cccccccc-cccc-4ccc-8ccc-ccccccccccc3",
      capturedAt: "2026-07-20T11:59:00.000Z"
    });
  }
  const records = new Map([
    [contosoTenantId, record(contoso, 11)],
    [fabrikamTenantId, fabrikamRecord]
  ]);
  const queryService = createReadOnlyBffQueryService({
    repository: { read: async tenantId => structuredClone(records.get(tenantId) ?? null) },
    assessImportDocument: nodeImportTrust.assessImportDocument,
    assessmentOptions: { maxAgeMs },
    clock: () => assessedAt
  });
  return {
    queryService,
    actor: {
      id: "e2e-mssp-analyst",
      displayName: "E2E MSSP Analyst",
      tenantAccess: [
        { tenantId: contosoTenantId, displayName: "Contoso Security Lab", roles: ["Evidence Reviewer"] },
        { tenantId: fabrikamTenantId, displayName: "Fabrikam MDR", roles: ["Reader", "Evidence Reviewer"] }
      ]
    }
  };
}

async function installBffRoute(page, { baseURL, tamperLatestAssessment = false, staleContoso = false, rejectLatestFabrikam = false } = {}) {
  const harness = await createBffHarness({ staleContoso, olderCompleteFabrikam: rejectLatestFabrikam });
  const requests = [];
  let requestSequence = 0;
  const appOrigin = new URL(baseURL).origin;
  if (appOrigin === interceptedAppOrigin) {
    const appHtml = await readFile(new URL("../../dist/site/index.html", import.meta.url), "utf8");
    await page.route(interceptedAppOrigin + "/dist/site/", async route => {
      await route.fulfill({
        status: 200,
        headers: {
          "cache-control": "no-store",
          "content-security-policy": hostedAppCsp,
          "content-type": "text/html; charset=utf-8",
          "cross-origin-opener-policy": "same-origin",
          "permissions-policy": "camera=(), geolocation=(), microphone=()",
          "referrer-policy": "no-referrer",
          "x-content-type-options": "nosniff"
        },
        body: appHtml
      });
    });
  }
  await page.route("**/api/v1/**", async route => {
    const request = route.request();
    const url = new URL(request.url());
    requests.push({
      method: request.method(),
      path: `${url.pathname}${url.search}`,
      body: request.postData(),
      cookie: request.headers().cookie || ""
    });
    if (rejectLatestFabrikam && url.pathname === `/api/v1/tenants/${fabrikamTenantId}/snapshots/latest`) {
      await route.fulfill({
        status: 503,
        headers: READ_ONLY_BFF_SECURITY_HEADERS,
        body: JSON.stringify({ apiVersion: READ_ONLY_BFF_API_VERSION, error: { code: "stored-evidence-invalid", message: "The stored latest snapshot failed validation (integrity/content-hash.mismatch)" }, requestId: `e2e-read-only-${++requestSequence}` })
      });
      return;
    }
    const result = await harness.queryService.execute({
      method: request.method(),
      path: `${url.pathname}${url.search}`,
      actor: url.pathname === "/api/v1/health" ? null : harness.actor
    });
    const body = structuredClone(result.body);
    if (tamperLatestAssessment && url.pathname === `/api/v1/tenants/${fabrikamTenantId}/snapshots/latest` && body.assessment?.trust?.freshness) {
      body.assessment.trust.freshness.status = body.assessment.trust.freshness.status === "pass" ? "fail" : "pass";
    }
    body.requestId = `e2e-read-only-${++requestSequence}`;
    await route.fulfill({
      status: result.status,
      headers: READ_ONLY_BFF_SECURITY_HEADERS,
      body: JSON.stringify(body)
    });
  });
  return requests;
}

async function openFabrikamSnapshot(page) {
  await page.locator('[data-action="connect-read-only-bff"]').click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Tenant overview");
  await expect(dialog).toContainText("Read-only session confirmed");
  await expect(dialog).toContainText("2 authorized tenants");
  await expect(page.locator("#bffTenantList [data-bff-tenant-row]")).toHaveCount(2);
  await page.getByRole("radio", { name: /Fabrikam MDR/ }).check();
  await page.locator("#modalConfirmBtn").click();
  return dialog;
}

test.beforeEach(async ({ baseURL, context, page }) => {
  await context.addCookies([{ name: "rbac_e2e_session", value: "same-origin-session", url: new URL("/", baseURL).href, httpOnly: true, sameSite: "Lax" }]);
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
});

test("loads an authorized MSSP tenant through the same-origin GET-only BFF and persists a live read-only context", async ({ baseURL, page }) => {
  const requests = await installBffRoute(page, { baseURL });
  const appResponse = await page.goto(appUrl);
  expect(appResponse).not.toBeNull();
  expect((await appResponse.headers())["content-security-policy"]).toContain("connect-src 'self'");
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
  await expect(page.locator("[data-read-only-bff-card]")).toContainText("Protected read call prepared");
  expect(requests).toHaveLength(0);

  const dialog = await openFabrikamSnapshot(page);
  await expect(dialog.locator("#modalTitle")).toHaveText("Review directly retrieved data state");
  await expect(dialog).toContainText("The browser's full six-dimensional trust assessment matches the retrieval service's assessment exactly");
  await expect(dialog.locator(".stat-label")).toContainText(["New", "Changed", "Removed", "Conflicts", "Not imported", "Schema", "Semantics", "Authenticity and integrity", "Completeness", "Deletion authority", "Freshness"]);
  await expect(page.locator("#modalConfirmBtn")).toBeEnabled();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await expect(page.locator("#contextBadge")).toHaveText("DIRECT RETRIEVAL · READ ONLY");
  await expect(page.locator("#contextBadge")).toHaveAttribute("data-context", "live");
  await expect(page.locator("#tenantName")).toHaveText("Fabrikam MDR");
  await expect(page.locator("#tenantMode")).toHaveText("Direct retrieval · read-only");
  await expect(page.locator("[data-read-only-bff-card]")).toContainText("Retrieval service data state active");

  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const download = await downloadPromise;
  const exported = JSON.parse(await readFile(await download.path(), "utf8"));
  expect(exported.project.meta).toMatchObject({ tenantId: fabrikamTenantId, tenantName: "Fabrikam MDR", contextKind: "live", mode: "live-readonly" });
  expect(exported.project.sync).toMatchObject({
    mode: "bff",
    bffTenantId: fabrikamTenantId,
    bffRecordRevision: 23,
    bffSelection: "latest",
    publicationAvailable: false,
    publicationAuthenticity: "unverified"
  });
  expect(exported.project.sync.trust.authority.deletionAuthoritative).toBe(false);
  expect(exported.project.audit[0].title).toBe("Read-only direct retrieval updated");
  expect(exported.project.roles).toHaveLength(1);
  expect(exported.project.roles[0].externalId).toBe("22222222-2222-4222-8222-222222222222");
  expect(exported.project.roles.some(role => role.id === "role-tier2")).toBe(false);

  expect(requests.length).toBeGreaterThanOrEqual(6);
  expect(requests.every(request => request.method === "GET" && request.body === null)).toBe(true);
  expect(requests.every(request => request.path.startsWith("/api/v1/") && !request.path.includes("?"))).toBe(true);
  expect(requests.filter(request => request.path !== "/api/v1/health").every(request => request.cookie.includes("rbac_e2e_session=same-origin-session"))).toBe(true);
});

test("fails closed when the BFF assessment differs from the browser assessment", async ({ baseURL, page }) => {
  const requests = await installBffRoute(page, { baseURL, tamperLatestAssessment: true });
  await page.goto(appUrl);
  const baselineTenant = await page.locator("#tenantName").textContent();

  const dialog = await openFabrikamSnapshot(page);
  await expect(dialog.locator("#modalTitle")).toHaveText("Directly retrieved data state not imported");
  await expect(dialog).toContainText("The local data state was not changed.");
  await expect(dialog).toContainText("The browser and the retrieval service do not assess the data state identically.");
  await expect(page.locator("#tenantName")).toHaveText(baselineTenant || "");
  await expect(page.locator("#contextBadge")).not.toHaveText("DIRECT RETRIEVAL · READ ONLY");
  expect(requests.every(request => request.method === "GET" && request.body === null)).toBe(true);
});

test("reports an unchanged snapshot on a repeated direct fetch instead of phantom changes", async ({ baseURL, page }) => {
  await installBffRoute(page, { baseURL });
  await page.goto(appUrl);
  const dialog = await openFabrikamSnapshot(page);
  await expect(dialog.locator("#modalTitle")).toHaveText("Review directly retrieved data state");
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await expect(page.locator("#bffSyncStatus")).toContainText("Last collection run");

  await page.locator('[data-action="refresh-read-only-bff"]').click();
  await expect(dialog.locator("#modalTitle")).toHaveText("No new data state");
  await expect(dialog).toContainText("There are no changes.");
  await dialog.getByRole("button", { name: "Open review anyway" }).click();
  await expect(dialog.locator("#modalTitle")).toHaveText("Review directly retrieved data state");
  const stat = label => dialog.locator(".import-summary .stat").filter({ has: page.locator(".stat-label", { hasText: new RegExp(`^${label}$`, "u") }) }).locator(".stat-value");
  // The second observation of the identical snapshot must not report changes
  // (stored defaults such as scopeNotes [] used to differ from the incoming form).
  await expect(stat("New")).toHaveText("0");
  await expect(stat("Changed")).toHaveText("0");
  await expect(stat("Removed")).toHaveText("0");
});

test("rates stale tenants in the overview and offers the last complete snapshot when the newest one is rejected", async ({ baseURL, page }) => {
  await installBffRoute(page, { baseURL, staleContoso: true, rejectLatestFabrikam: true });
  await page.goto(appUrl);
  await page.locator('[data-action="connect-read-only-bff"]').click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Tenant overview");
  const contosoRow = page.locator("[data-bff-tenant-row]").filter({ hasText: "Contoso Security Lab" });
  await expect(contosoRow.locator(".badge")).toHaveText("Stale");
  await expect(contosoRow.locator(".badge")).toHaveClass(/amber/u);
  await expect(contosoRow).toContainText("Captured");
  await expect(page.locator("#bffAttentionCount")).not.toHaveText("0");

  await page.getByRole("radio", { name: /Fabrikam MDR/ }).check();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog.locator("#modalTitle")).toHaveText("Stored data state rejected");
  await expect(dialog).toContainText("failed the trust check of the retrieval service");
  // A deterministic rejection offers no pointless retry; the code is a detail.
  await expect(page.locator("#modalConfirmBtn")).toHaveText("Close");
  await expect(dialog.locator("details.recovery-details")).toContainText("stored-evidence-invalid");
  await expect(dialog.locator(".notice.error")).not.toContainText("stored-evidence-invalid");
  await dialog.getByRole("button", { name: "Review last complete state" }).click();
  await expect(dialog.locator("#modalTitle")).toHaveText("Review directly retrieved data state");
  await expect(dialog.locator("#modalCopy")).toContainText("last complete state");
});

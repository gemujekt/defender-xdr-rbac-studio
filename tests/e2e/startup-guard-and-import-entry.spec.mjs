import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem("rbac-e2e-storage-cleared") === "yes") return;
    localStorage.clear();
    sessionStorage.setItem("rbac-e2e-storage-cleared", "yes");
  });
});

test("shows a readable startup failure instead of a blank page when the runtime throws before boot", async ({ page }) => {
  const shippedHtml = await readFile(new URL("../../dist/site/index.html", import.meta.url), "utf8");
  const marker = '<script id="appRuntime">';
  expect(shippedHtml.split(marker)).toHaveLength(2);
  const brokenHtml = shippedHtml.replace(marker, () => `${marker}throw new TypeError("Simulated startup error");`);
  await page.route(`**${appUrl}`, route => route.fulfill({
    status: 200,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
    body: brokenHtml
  }));

  await page.goto(appUrl);

  const notice = page.getByRole("alert");
  await expect(notice).toBeVisible();
  await expect(page.getByRole("heading", { level: 1, name: "The application could not be started" })).toBeVisible();
  await expect(notice).toContainText("Diagnosis: TypeError: Simulated startup error");
  await expect(notice).toContainText("SHA256SUMS");
  await expect(page.getByRole("button", { name: "Reload page" })).toBeVisible();
  await expect(page.locator(".sidebar")).toHaveCount(0);
  await expect(page).toHaveTitle(/^Startup error/);
});

test("surfaces uncaught runtime errors after boot as a rate-limited error toast", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();
  await expect.poll(() => page.evaluate(() => window.DefenderRbacStartupGuard?.booted === true)).toBe(true);

  await page.evaluate(() => {
    setTimeout(() => { throw new TypeError("Simulated runtime error"); }, 0);
    setTimeout(() => { throw new TypeError("Simulated runtime error"); }, 0);
    Promise.reject(new Error("Simulated rejected promise"));
  });

  const toasts = page.locator("#toastRegion .toast.error");
  await expect(toasts).toHaveCount(2);
  await expect(toasts.first()).toContainText("Unexpected error");
  await expect(toasts.first()).toContainText("Diagnosis: TypeError: Simulated runtime error");
  await expect(toasts.nth(1)).toContainText("Diagnosis: Error: Simulated rejected promise");
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();
  await expect(page.locator(".template-guard-card")).toHaveCount(0);
});

test("leads from the locked file import straight into the protected draft", async ({ page }) => {
  await page.goto(`${appUrl}#/io`);
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();

  const headings = page.locator("#mainContent h2");
  const headingTexts = await headings.allTextContents();
  const indexOf = label => headingTexts.findIndex(text => text.trim().startsWith(label));
  // Reading a file is the primary task of this page (UX audit 2026-09): it
  // comes first, followed by the current data and the direct fetch.
  expect(indexOf("Read file")).toBe(0);
  expect(indexOf("Current data state")).toBeGreaterThan(indexOf("Read file"));
  expect(indexOf("Read-only data retrieval and tenant overview")).toBeGreaterThan(indexOf("Current data state"));
  expect(indexOf("Output formats")).toBeGreaterThan(indexOf("Read-only data retrieval and tenant overview"));
  expect(indexOf("Product capabilities and external boundaries")).toBe(headingTexts.length - 1);

  const jumpNav = page.getByRole("navigation", { name: "Sections of this page" });
  await expect(jumpNav.getByRole("button")).toHaveText(["Read file", "Current data state", "Tenant overview", "Output formats", "Policy packs", "Templates", "Custom application", "Boundaries"]);
  await jumpNav.getByRole("button", { name: "Output formats" }).click();
  await expect(page.getByRole("heading", { level: 2, name: "Output formats" })).toBeFocused();
  // The cloud support profile is an assessment assumption, not a step of the
  // import itself; it stays collapsed below the drop zone.
  await expect(page.locator("#tenantImportCloudProfileDetails")).not.toHaveAttribute("open", "");
  await expect(page.locator("#tenantImportCloudProfileDetails > summary")).toHaveText("Assessment assumption: Microsoft Global Cloud · Supported");
  // Without a confirmed read-only service the tenant overview is a secondary action.
  await expect(page.locator('[data-action="connect-read-only-bff"]')).not.toHaveClass(/\bprimary\b/);

  const dropZone = page.locator("#dropZone");
  await expect(dropZone).toHaveAttribute("data-import-locked", "true");
  await expect(dropZone).toContainText("Data import only in a protected draft");
  await expect(dropZone.getByRole("button", { name: "Choose file" })).toHaveCount(0);

  await expect(dropZone).toContainText("with “Edit” in the header");

  // The header stays the single entry into edit mode (UX audit 2026-07); the
  // locked zone therefore hands the user over to it instead of opening its own path.
  await dropZone.getByRole("button", { name: "Go to the “Edit” button" }).click();
  await expect(page.locator("#editModeBtn")).toBeFocused();
  // The hand-over only focuses and highlights the header switch; it never starts editing.
  await expect(page.locator("#editModeBtn")).toHaveClass(/\battention\b/);
  await expect(page.locator("#editModeBtn")).not.toHaveClass(/\battention\b/, { timeout: 4_000 });
  await expect(page.getByRole("dialog")).toBeHidden();

  await page.locator("#editModeBtn").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Activate editing" }).click();

  await expect(page.locator("#dropZone")).toHaveAttribute("data-import-locked", "false");
  await expect(page.locator("#dropZone")).toContainText("Drop a file here or choose one");
  await expect(page.locator("#dropZone").getByRole("button", { name: "Choose file" })).toBeVisible();
  await expect(page.locator("#saveEditBtn")).toBeVisible();
  // Starting the draft on this page continues with the file import.
  await expect(page.locator('#mainContent .view-actions [data-action="open-file"]')).toBeFocused();
});

test("names a missing read-only service instead of a contract code when the page is served statically", async ({ page }) => {
  await page.goto(`${appUrl}#/io`);
  await page.locator('[data-action="connect-read-only-bff"]').click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Retrieval service not reachable");
  await expect(dialog).toContainText("npm run dev:live");
  await expect(dialog).not.toContainText("content-type-invalid");
  await expect(dialog.locator("details.recovery-details")).toContainText("read-only-service-missing");
  // Retrying cannot help while no service runs: the only action closes.
  await expect(page.locator("#modalConfirmBtn")).toHaveText("Close");
  await expect(page.locator("#modalCancelBtn")).toHaveCount(0);
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await expect(page.locator("[data-bff-service-missing]")).toContainText("No retrieval service at this address");
  await expect(page.locator('[data-action="connect-read-only-bff"]')).toBeFocused();
});

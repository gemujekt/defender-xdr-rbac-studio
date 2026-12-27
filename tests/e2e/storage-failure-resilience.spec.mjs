import { readFile } from "node:fs/promises";

import { fileURLToPath } from "node:url";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";
const demoSnapshot = fileURLToPath(new URL("../../demo-data/02-nordlicht-werke-valid-tenant-snapshot.json", import.meta.url));

async function refreshDataState(page) {
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await page.locator('[data-view="io"]').click();
  await page.locator("#refreshInput").setInputFiles(demoSnapshot);
  const review = page.getByRole("dialog");
  await expect(review.getByRole("heading", { name: "Review data state update" })).toBeVisible();
  await review.getByRole("button", { name: "Update data state" }).click();
  return review;
}

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
}

async function renameTenant(page, name) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill(name);
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
}

test("starts an explicit session-only workbench when the browser blocks all site data", async ({ page }) => {
  const pageErrors = [];
  page.on("pageerror", error => pageErrors.push(error.message));
  // Chrome ("Don't allow sites to save data on your device"), cookie blocking and
  // enterprise policies throw a SecurityError from the storage getters.
  await page.addInitScript(() => {
    const blocked = () => { throw new DOMException("Access is denied for this document.", "SecurityError"); };
    Object.defineProperty(window, "localStorage", { configurable: true, get: blocked });
    Object.defineProperty(window, "indexedDB", { configurable: true, get: blocked });
  });
  await page.goto(appUrl);

  const banner = page.locator('[data-session-only="storage-blocked"]');
  await expect(banner).toBeVisible();
  await expect(banner).toContainText("Browser storage unavailable");
  await expect(banner).toContainText("site data");
  // A blocked store is not a purge: no deletion wording, no lock, a normal model.
  await expect(page.locator("#mainContent")).not.toContainText("protected deletion");
  await expect(page.locator("[data-remote-purge-lock]")).toHaveCount(0);
  await expect(page.locator("#tenantName")).not.toHaveText("Local data removed");
  await expect(page.locator("#saveState")).toHaveText("Session only, browser storage blocked");
  await expect(page.locator(".sync-state use")).toHaveAttribute("href", "#i-alert");

  await enterEditMode(page);
  await renameTenant(page, "Session-Only Ltd");
  await page.locator("#saveEditBtn").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Apply changes for this session?");
  await expect(dialog).toContainText("not stored permanently");
  const draftDownload = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Export draft as JSON file" }).click();
  const draft = JSON.parse(await readFile(await (await draftDownload).path(), "utf8"));
  expect(draft.project.meta.tenantName).toBe("Session-Only Ltd");
  await dialog.getByRole("button", { name: "Apply in this session" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.locator("#tenantName")).toHaveText("Session-Only Ltd");

  const projectDownload = page.waitForEvent("download");
  await page.locator('[data-session-only="storage-blocked"] [data-action="export-session-project"]').click();
  const exported = JSON.parse(await readFile(await (await projectDownload).path(), "utf8"));
  expect(exported.project.meta.tenantName).toBe("Session-Only Ltd");
  expect(pageErrors).toEqual([]);
});

test("keeps a draft rescuable when the verified save fails and reports every later failure", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    window.__failProjectWrites = false;
    const originalPut = IDBObjectStore.prototype.put;
    IDBObjectStore.prototype.put = function (...args) {
      if (window.__failProjectWrites) throw new DOMException("Quota exceeded (simulated)", "QuotaExceededError");
      return originalPut.apply(this, args);
    };
  });
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect(page.locator("#saveState")).toContainText(/Saved/u);
  await enterEditMode(page);
  await renameTenant(page, "Draft at risk");
  await page.evaluate(() => { window.__failProjectWrites = true; });

  await page.locator("#saveEditBtn").click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Save changes" }).click();
  const rescue = dialog.locator("#draftRescue");
  await expect(rescue).toBeVisible();
  await expect(rescue).toContainText("Draft not saved");
  await expect(rescue).toContainText("browser storage quota");
  await expect(page.locator("#modalConfirmBtn")).toHaveText("Save again");
  const download = page.waitForEvent("download");
  await rescue.getByRole("button", { name: "Export draft as JSON file" }).click();
  const draft = JSON.parse(await readFile(await (await download).path(), "utf8"));
  expect(draft.project.meta.tenantName).toBe("Draft at risk");
  await expect(rescue.locator("#draftRescueStatus")).toContainText("Exported");

  // The storage recovers: the retry saves the draft.
  await page.evaluate(() => { window.__failProjectWrites = false; });
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await expect(page.locator("#tenantName")).toHaveText("Draft at risk");

  // A later failure after a successful save is reported again (the one-time
  // warning latch is reset by the successful save).
  await enterEditMode(page);
  await renameTenant(page, "Second attempt");
  await page.evaluate(() => { window.__failProjectWrites = true; });
  await page.locator("#saveEditBtn").click();
  await dialog.getByRole("button", { name: "Save changes" }).click();
  await expect(dialog.locator("#draftRescue")).toBeVisible();
  await expect(dialog.locator("#draftRescue")).toContainText("Draft not saved");
});

test("ignores a stray rejection during the asynchronous start instead of replacing the application", async ({ page }) => {
  const pageErrors = [];
  page.on("pageerror", error => pageErrors.push(error.message));
  await page.addInitScript(() => {
    localStorage.clear();
    // An unrelated promise rejects while the bootstrap is still opening the
    // local stores (as an aborted IndexedDB read transaction used to).
    const originalOpen = IDBFactory.prototype.open;
    let injected = false;
    IDBFactory.prototype.open = function (...args) {
      if (!injected) {
        injected = true;
        Promise.reject(new Error("Simulated stray rejection during startup"));
      }
      return originalOpen.apply(this, args);
    };
  });
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();
  await expect(page.locator(".template-guard-card")).toHaveCount(0);
  await expect.poll(() => page.evaluate(() => window.DefenderRbacStartupGuard?.booted === true)).toBe(true);
  await expect(page.locator("#saveState")).toContainText(/Saved/u);
});

test("reports an updated data state only after it is saved", async ({ page }) => {
  await page.addInitScript(() => {
    // Every save holds this lock. The delay stands for a large data state.
    window.__pendingSaves = 0;
    window.__slowSaves = false;
    const originalRequest = navigator.locks.request.bind(navigator.locks);
    navigator.locks.request = async (...args) => {
      window.__pendingSaves += 1;
      try {
        const result = await originalRequest(...args);
        if (window.__slowSaves) await new Promise(resolve => setTimeout(resolve, 600));
        return result;
      } finally {
        window.__pendingSaves -= 1;
      }
    };
    new MutationObserver(() => {
      if (window.__pendingAtSuccess === undefined && [...document.querySelectorAll(".toast-title")].some(title => title.textContent === "Data state updated")) {
        window.__pendingAtSuccess = window.__pendingSaves;
      }
    }).observe(document, { childList: true, subtree: true });
  });
  await page.goto(appUrl);
  await expect(page.locator("#saveState")).toContainText(/Saved/u);
  await page.evaluate(() => { window.__slowSaves = true; });
  const review = await refreshDataState(page);
  await expect(page.locator("#modalConfirmBtn")).toHaveText("Saving data state…");
  await expect(review).toBeHidden();
  await expect(page.locator(".toast-title", { hasText: "Data state updated" })).toBeVisible();
  expect(await page.evaluate(() => window.__pendingAtSuccess)).toBe(0);

  await page.reload();
  await expect(page.locator("#tenantName")).toHaveText("Nordlicht Werke, live demo");
});

test("says that an updated data state could not be saved", async ({ page }) => {
  await page.addInitScript(() => {
    window.__failProjectWrites = false;
    const originalPut = IDBObjectStore.prototype.put;
    IDBObjectStore.prototype.put = function (...args) {
      if (window.__failProjectWrites && document.querySelector("#tenantName")?.textContent.startsWith("Nordlicht")) {
        throw new DOMException("Quota exceeded (simulated)", "QuotaExceededError");
      }
      return originalPut.apply(this, args);
    };
  });
  await page.goto(appUrl);
  await expect(page.locator("#saveState")).toContainText(/Saved/u);
  await page.evaluate(() => { window.__failProjectWrites = true; });
  const review = await refreshDataState(page);
  await expect(review).toBeHidden();
  await expect(page.locator("#tenantName")).toHaveText("Nordlicht Werke, live demo");
  await expect(page.locator(".toast-title", { hasText: "Data state updated, but not saved" })).toBeVisible();
  await expect(page.locator(".toast-title", { hasText: "Saving in the browser failed" })).toBeVisible();
});

import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
});

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
}

test("blocks a stale IndexedDB save across tabs and offers export plus verified reload", async ({ page, context }) => {
  const firstTabErrors = [];
  const secondTabErrors = [];
  page.on("pageerror", error => firstTabErrors.push(error.message));
  await page.goto(appUrl);
  await expect(page.locator("#saveState")).toContainText(/Saved/u);

  const secondPage = await context.newPage();
  secondPage.on("pageerror", error => secondTabErrors.push(error.message));
  await secondPage.goto(appUrl);
  await expect(secondPage.locator("main h1").first()).toBeVisible();
  await expect(secondPage.locator("#saveState")).toContainText(/Saved/u);
  await enterEditMode(page);
  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill("Multi-Tab Winner");
  await page.locator("#modalConfirmBtn").click();
  await page.locator("#saveEditBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page.locator("#saveState")).toContainText(/Saved/u);

  // The second tab still edits the revision it loaded before the first tab
  // published. A real local project change must be rejected at the stale
  // revision boundary; view and theme preferences intentionally do not save.
  await enterEditMode(secondPage);
  await secondPage.locator("#tenantSettingsBtn").click();
  await secondPage.locator("#projectTenantName").fill("Multi-Tab Stale Loser");
  await secondPage.locator("#modalConfirmBtn").click();
  await secondPage.locator("#saveEditBtn").click();
  await secondPage.locator("#modalConfirmBtn").click();
  await expect(secondPage.locator("#saveState")).toContainText("Save conflict");
  await secondPage.locator("#modalCancelBtn").click();
  const conflictGate = secondPage.getByRole("alert").filter({ hasText: "Concurrent save conflict detected" });
  await expect(conflictGate).toBeVisible();
  await expect(conflictGate).toContainText("When in doubt, the local state was rejected and not published");
  await expect(secondPage.locator("#saveState")).toContainText("Save conflict");
  await expect(secondPage.locator("#tenantName")).toHaveText("Multi-Tab Stale Loser");

  const downloadPromise = secondPage.waitForEvent("download");
  await conflictGate.getByRole("button", { name: "Export local state as file" }).click();
  const download = await downloadPromise;
  const path = await download.path();
  expect(path).toBeTruthy();
  const exported = JSON.parse(await readFile(path, "utf8"));
  expect(exported.kind).toBe("defender-rbac-project");
  expect(exported.project.meta.tenantName).toBe("Multi-Tab Stale Loser");

  await conflictGate.getByRole("button", { name: "Load newer revision" }).click();
  const dialog = secondPage.getByRole("dialog");
  await expect(dialog).toContainText("Load newer browser revision?");
  await dialog.locator("#reloadConflictConfirm").check();
  await dialog.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await expect(conflictGate).toBeHidden();
  await expect(secondPage.locator("#tenantName")).toHaveText("Multi-Tab Winner");
  await expect(secondPage.locator("#saveState")).not.toContainText("Save conflict");

  expect(firstTabErrors).toEqual([]);
  expect(secondTabErrors).toEqual([]);
});

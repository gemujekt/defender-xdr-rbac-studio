import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => { localStorage.clear(); sessionStorage.clear(); });
});

const raiseUnexpectedError = (page, message) => page.evaluate(text => { setTimeout(() => { throw new TypeError(text); }, 0); }, message);

test("keeps errors until they are dismissed, lets confirmations expire and caps the stack", async ({ page }) => {
  await page.goto(`${appUrl}#/io`);
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect.poll(() => page.evaluate(() => window.DefenderRbacStartupGuard?.booted === true)).toBe(true);
  const region = page.locator("#toastRegion");
  // One announcer for polite notices; the region itself is not a live region
  // that would be re-read as a whole on every new notice.
  await expect(region).not.toHaveAttribute("aria-live", /.+/u);
  await expect(page.locator("#toastAnnouncer")).toHaveAttribute("aria-live", "polite");

  // Starting a draft produces a transient info notice.
  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(region.locator(".toast.info")).toContainText("Editing mode active");
  await raiseUnexpectedError(page, "Persistent error");
  const error = region.locator(".toast.error");
  await expect(error).toHaveCount(1);
  await expect(error).toHaveAttribute("role", "alert");

  await page.waitForTimeout(6_600);
  await expect(region.locator(".toast.info")).toHaveCount(0);
  await expect(error).toHaveCount(1);

  for (const text of ["Second error", "Third error", "Fourth error"]) await raiseUnexpectedError(page, text);
  await expect(region.locator(".toast")).toHaveCount(3);
  await expect(region).toContainText("Fourth error");

  await region.locator(".toast").last().getByRole("button", { name: "Close notice" }).click();
  await expect(region.locator(".toast")).toHaveCount(2);
});

test("never places notices over an open dialog", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect.poll(() => page.evaluate(() => window.DefenderRbacStartupGuard?.booted === true)).toBe(true);
  await page.locator("#tenantSettingsBtn").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await expect(page.locator("#toastRegion")).toBeHidden();

  await raiseUnexpectedError(page, "Error during the dialog");
  const inDialog = dialog.locator("#modalNotices .toast.error");
  await expect(inDialog).toContainText("Error during the dialog");
  const [notice, close] = await Promise.all([inDialog.boundingBox(), page.locator("#closeModalBtn").boundingBox()]);
  const overlaps = notice.x < close.x + close.width && close.x < notice.x + notice.width && notice.y < close.y + close.height && close.y < notice.y + notice.height;
  expect(overlaps, "a notice must not cover the dialog's close button").toBe(false);
});

test("keeps the tenant name readable in the edit-mode header at 1280 px", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
  const tenant = await page.locator("#tenantName").boundingBox();
  expect(tenant.width, "the tenant name must not collapse while editing").toBeGreaterThanOrEqual(60);
  const saveState = page.locator("#saveState");
  const [tenantBox, stateBox] = await Promise.all([page.locator("#tenantSettingsBtn").boundingBox(), saveState.boundingBox()]);
  if (stateBox && stateBox.width > 0) {
    expect(stateBox.x, "save state and tenant context must not overlap").toBeGreaterThanOrEqual(tenantBox.x + tenantBox.width - 1);
  }
  await expect(page.locator("#quickSaveBtn")).toBeHidden();
});

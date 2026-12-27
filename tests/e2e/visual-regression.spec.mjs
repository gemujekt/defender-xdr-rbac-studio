import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

import { withRecomputedTenantSnapshotContentHash } from "../../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const appUrl = "/dist/site/";
const fixedNow = Date.parse("2026-07-17T11:00:00.000Z");
const screenshotOptions = Object.freeze({
  animations: "disabled",
  caret: "hide",
  maxDiffPixelRatio: 0.005,
  threshold: 0.25
});

// Font rasterization differs between macOS and Linux by two to six percent of
// all pixels, which is more than a complete change of the interface language
// produces. A shared reference set therefore cannot both pass on every platform
// and detect drift. Each platform compares against its own references: the
// "darwin" set for local development on macOS and the "linux" set, recorded in
// the Playwright container image, for Ubuntu CI. Other platforms skip.
const baselinePlatform = ["darwin", "linux"].includes(process.platform) ? process.platform : null;
test.skip(baselinePlatform === null, "Pixel references exist for macOS and Linux only.");

async function stabilize(page) {
  await page.addStyleTag({ content: `
    *, *::before, *::after {
      animation-delay: 0s !important;
      animation-duration: 0s !important;
      caret-color: transparent !important;
      transition-delay: 0s !important;
      transition-duration: 0s !important;
    }
    #toastRegion, [data-tooltip-popup] { display: none !important; }
  ` });
  await page.evaluate(async () => {
    await document.fonts?.ready;
  });
  await expect(page.locator("#mainContent")).toBeVisible();
  // Route rendering can restore a prior same-document scroll position after
  // fonts settle. Pin the final capture to the document origin.
  await page.evaluate(() => window.scrollTo(0, 0));
}

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.getByRole("button", { name: "Start editing mode" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Activate editing" }).click();
  await expect(page.locator("#saveEditBtn")).toBeVisible();
}

async function installVisualBaselineEnvironment(page) {
  await page.addInitScript(epoch => {
    if (sessionStorage.getItem("rbac-visual-baseline-initialized") !== "yes") {
      localStorage.clear();
      sessionStorage.clear();
      sessionStorage.setItem("rbac-visual-baseline-initialized", "yes");
    }
    const NativeDate = Date;
    class FixedDate extends NativeDate {
      constructor(...arguments_) {
        super(...(arguments_.length > 0 ? arguments_ : [epoch]));
      }

      static now() {
        return epoch;
      }
    }
    Object.defineProperty(globalThis, "Date", { configurable: true, value: FixedDate });
    let uuidCounter = 0;
    Object.defineProperty(globalThis.crypto, "randomUUID", {
      configurable: true,
      value: () => `00000000-0000-4000-8000-${String(++uuidCounter).padStart(12, "0")}`
    });
  }, fixedNow);
}

test("matches the versioned core UI baselines", async ({ page }, testInfo) => {
  test.setTimeout(90_000);
  testInfo.snapshotSuffix = baselinePlatform;
  await page.setViewportSize({ width: 1440, height: 900 });
  await installVisualBaselineEnvironment(page);

  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();
  await expect(page.locator("#brandTitle")).toHaveText("Defender XDR");
  await expect(page.locator("[data-core-workflow]")).toBeVisible();
  await stabilize(page);
  await expect(page).toHaveScreenshot("overview-light.png", screenshotOptions);

  await enterEditMode(page);
  await page.locator('[data-view="matrix"]').click();
  await expect(page.getByRole("heading", { level: 1, name: "Roles × permissions" })).toBeVisible();
  await stabilize(page);
  await expect(page).toHaveScreenshot("matrix-draft-light.png", screenshotOptions);

  await page.locator("#themeBtn").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.locator('[data-view="io"]').click();
  await page.locator('[data-action="open-appearance"]').click();
  const appearanceDialog = page.getByRole("dialog");
  await expect(appearanceDialog.getByRole("heading", { name: "Configure appearance" })).toBeVisible();
  await page.locator("#appearanceLightAction").evaluate(input => {
    input.value = "#ffffff";
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
  await page.locator("#modalConfirmBtn").click();
  await expect(page.locator("#appearanceLightAction")).toHaveAttribute("aria-invalid", "true");
  await stabilize(page);
  await expect(page).toHaveScreenshot("appearance-error-dark.png", screenshotOptions);

  await page.reload();
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
  // The tenant of the demo model: objects that this state does not contain stay
  // visible as "not observed". A state of another tenant would replace them.
  const canonical = JSON.parse(await readFile(
    new URL("../../fixtures/tenant-snapshots/valid/complete-canonical.json", import.meta.url),
    "utf8"
  ));
  canonical.tenant.id = "11111111-2222-4333-8444-555555555555";
  const snapshot = withRecomputedTenantSnapshotContentHash(canonical);
  await page.locator("#refreshInput").setInputFiles({
    name: "visual-read-only.snapshot.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(snapshot), "utf8")
  });
  const importDialog = page.getByRole("dialog");
  await expect(importDialog.locator("#modalTitle")).toHaveText("Review data state update");
  // The file has no group memberships, the demo model has.
  await importDialog.locator("#importReducedEvidenceConfirm").check();
  await expect(page.locator("#modalConfirmBtn")).toBeEnabled();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.locator("#contextBadge")).toContainText("FILE DATA STATE");
  await page.locator('[data-view="overview"]').click();
  await stabilize(page);
  await expect(page).toHaveScreenshot("file-snapshot-read-only-dark.png", screenshotOptions);

  await page.setViewportSize({ width: 320, height: 800 });
  await page.goto(`${appUrl}#/scopes`);
  await expect(page.getByRole("heading", { level: 1, name: "Device scopes" })).toBeVisible();
  await expect(page.locator('[aria-label="Prioritized device scopes as mobile cards"]')).toBeVisible();
  await stabilize(page);
  const mobileViewportOrigin = await page.evaluate(() => ({
    scrollY: window.scrollY,
    topbarTop: Math.round(document.querySelector(".topbar")?.getBoundingClientRect().top ?? -1),
    navigationTop: Math.round(document.querySelector(".sidebar")?.getBoundingClientRect().top ?? -1)
  }));
  expect(mobileViewportOrigin).toEqual({ scrollY: 0, topbarTop: 0, navigationTop: 62 });
  await expect(page).toHaveScreenshot("scopes-mobile-read-only-dark.png", screenshotOptions);
});

test("matches the selected-principal effective-access explanation baseline", async ({ page }, testInfo) => {
  testInfo.snapshotSuffix = baselinePlatform;
  await page.setViewportSize({ width: 1440, height: 1500 });
  await installVisualBaselineEnvironment(page);

  await page.goto(`${appUrl}#/access/principal/usr-anna`);
  await expect(page.getByRole("heading", { level: 1, name: "Effective access" })).toBeVisible();
  await expect(page.locator('[data-effective-principal="usr-anna"]')).toHaveAttribute("aria-selected", "true");
  const firstPath = page.locator(".effective-path").first();
  await expect(firstPath).toBeVisible();
  await firstPath.locator("details.effective-evidence > summary").click();
  await expect(firstPath.locator("details.effective-evidence")).toHaveAttribute("open", "");
  await stabilize(page);

  await expect(page.locator(".effective-layout")).toHaveScreenshot(
    "effective-access-principal-path-light.png",
    screenshotOptions
  );
});

test("matches the active local gated change-plan baseline", async ({ page }, testInfo) => {
  testInfo.snapshotSuffix = baselinePlatform;
  await page.setViewportSize({ width: 1440, height: 1400 });
  await installVisualBaselineEnvironment(page);

  await page.goto(`${appUrl}#/plan`);
  await expect(page.getByRole("heading", { level: 2, name: "No local change draft open yet" })).toBeVisible();
  await enterEditMode(page);
  await page.locator('.change-plan-view [data-action="new-role"]').click();
  await expect(page.locator("#roleDrawer")).toHaveClass(/open/);
  await page.locator("#roleName").fill("Visual Review Role");
  await page.locator("#saveRoleBtn").click();
  await expect(page.locator("#roleDrawer")).not.toHaveClass(/open/);
  await expect.poll(async () => Number(await page.locator("[data-plan-total]").textContent())).toBeGreaterThan(0);
  const firstChange = page.locator("[data-plan-change]").first();
  await expect(firstChange).toBeVisible();
  await firstChange.locator("summary").click();
  await expect(firstChange).toHaveAttribute("open", "");
  await expect(page.locator('[data-plan-gate="evidence"]')).toContainText("unsigned evidence bundle");
  await stabilize(page);

  await expect(page.locator("[data-change-plan-workspace]")).toHaveScreenshot(
    "plan-active-local-diff-light.png",
    screenshotOptions
  );
});

test("matches the six-phase overview workflow at 320 pixels", async ({ page }, testInfo) => {
  testInfo.snapshotSuffix = baselinePlatform;
  await page.setViewportSize({ width: 320, height: 2000 });
  await installVisualBaselineEnvironment(page);

  await page.goto(appUrl);
  const workflow = page.locator("[data-core-workflow]");
  await expect(workflow.getByRole("heading", { level: 2, name: "Review path in six phases" })).toBeVisible();
  await expect(workflow.getByRole("listitem")).toHaveCount(6);
  await stabilize(page);

  await expect(workflow).toHaveScreenshot("overview-workflow-320-light.png", screenshotOptions);
});

import AxeBuilder from "@axe-core/playwright";
import { waitForSettledUi } from "./settled-ui.mjs";
import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";
const viewHeadings = Object.freeze({
  overview: "Access model",
  matrix: "Roles × permissions",
  access: "Effective access",
  plan: "Change plan",
  graph: "Relationship graph",
  scopes: "Device scopes",
  entra: "Built-in Entra roles",
  io: "Data import and output",
  audit: "Versions and audit log",
  manual: "User manual"
});

const longTenantName = "Nordlicht security operations and managed detection for European research sites";
const longApplicationName = "Assurance workbench for explainable access security";
const longApplicationSubtitle = "Traceable Defender XDR reviews for operations, audit, and security consulting";
const longRoleName = "Coordinated security analysis and limited response for highly protected research endpoints";
const longDeviceGroupName = "Highly protected research endpoints with controlled response and documented approval";

test.use({
  viewport: { width: 320, height: 800 },
  hasTouch: true
});

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
});

async function openView(page, view) {
  await page.evaluate(nextView => {
    location.hash = `#/${nextView}`;
  }, view);
  await expect(page.getByRole("heading", { level: 1, name: viewHeadings[view] })).toBeVisible();
}

async function expectNoDocumentHorizontalOverflow(page, state) {
  await expect.poll(() => page.evaluate(() => ({
    clientWidth: document.documentElement.clientWidth,
    overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    viewportWidth: innerWidth
  })), { message: `${state} must not extend the 320-pixel document frame horizontally.` })
    .toEqual({ clientWidth: 320, overflow: 0, viewportWidth: 320 });
}

async function expectElementWithinViewport(page, locator, state) {
  await expect(locator, `${state} must be visible.`).toBeVisible();
  const geometry = await locator.evaluate(element => {
    const rect = element.getBoundingClientRect();
    return {
      left: Math.round(rect.left),
      right: Math.round(rect.right),
      width: Math.round(rect.width),
      innerOverflow: element.scrollWidth - element.clientWidth,
      documentOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth
    };
  });
  expect(geometry.left, `${state}: left boundary`).toBeGreaterThanOrEqual(0);
  expect(geometry.right, `${state}: right boundary`).toBeLessThanOrEqual(320);
  expect(geometry.width, `${state}: width`).toBeLessThanOrEqual(320);
  expect(geometry.innerOverflow, `${state}: inner horizontal overflow`).toBeLessThanOrEqual(1);
  expect(geometry.documentOverflow, `${state}: document overflow`).toBeLessThanOrEqual(1);
}

async function expectNoHighImpactAxeViolations(page, state) {
  await waitForSettledUi(page);
  const result = await new AxeBuilder({ page }).analyze();
  const failures = result.violations
    .filter(item => ["serious", "critical"].includes(item.impact))
    .map(violation => ({
      state,
      id: violation.id,
      impact: violation.impact,
      nodes: violation.nodes.map(node => node.target.join(" "))
    }));
  expect.soft(failures, `${state} must not contain serious or critical axe findings.`).toEqual([]);
}

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").tap();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Activate editing" }).tap();
  await expect(dialog).toBeHidden();
}

async function setColor(page, selector, value) {
  await page.locator(selector).evaluate((input, nextValue) => {
    input.value = nextValue;
    input.dispatchEvent(new Event("input", { bubbles: true }));
  }, value);
}

async function configureLongContentAndBranding(page) {
  await page.locator("#tenantSettingsBtn").tap();
  await page.locator("#projectTenantName").fill(longTenantName);
  await page.locator("#modalConfirmBtn").tap();
  await expect(page.locator("#tenantName")).toHaveText(longTenantName);

  await openView(page, "io");
  await page.locator('[data-action="open-appearance"]').tap();
  await page.locator("#appearanceAppName").fill(longApplicationName);
  await page.locator("#appearanceSubtitle").fill(longApplicationSubtitle);
  await setColor(page, "#appearanceLightAction", "#245846");
  await setColor(page, "#appearanceLightInteraction", "#0f6cbd");
  await setColor(page, "#appearanceDarkAction", "#7bc8a3");
  await setColor(page, "#appearanceDarkInteraction", "#60a5fa");
  await page.locator("#modalConfirmBtn").tap();
  await expect(page.getByRole("dialog")).toBeHidden();

  await openView(page, "overview");
  await page.locator('[data-action="new-role"]').first().tap();
  await page.locator("#roleName").fill(longRoleName);
  await page.locator("#roleDescription").fill("This deliberately long role description explains the goal, responsibility, approval limits, and the business purpose that must be reviewed regularly.");
  await page.locator("#saveRoleBtn").tap();
  await expect(page.locator("#roleDrawer")).not.toHaveClass(/open/);

  await openView(page, "scopes");
  await page.locator('[data-action="new-device-group"]').tap();
  await page.locator("#deviceGroupName").fill(longDeviceGroupName);
  await page.locator("#deviceGroupDescription").fill("Long business description with operational purpose, approval limit, and responsible review group.");
  await page.locator("#modalConfirmBtn").tap();
  await expect(page.getByRole("dialog")).toBeHidden();
}

test("keeps every primary view bounded and accessible with long content, custom branding, and an active draft", async ({ page }) => {
  test.setTimeout(120_000);
  const pageErrors = [];
  page.on("pageerror", error => pageErrors.push(error.message));

  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await enterEditMode(page);
  await configureLongContentAndBranding(page);

  const draftBar = page.locator("#mobileDraftBar");
  await expect(draftBar).toBeVisible();
  await expect(draftBar).toContainText(/Draft: [1-9]\d* changes?/u);

  for (const theme of ["light", "dark"]) {
    if (theme === "dark") await page.locator("#themeBtn").evaluate(button => button.click());
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);

    for (const view of Object.keys(viewHeadings)) {
      await openView(page, view);
      const state = `${view} · ${theme} · 320 px · long content`;
      await expectNoDocumentHorizontalOverflow(page, state);
      await expectElementWithinViewport(page, draftBar, `${state} · mobile draft bar`);
      await expectNoHighImpactAxeViolations(page, state);
    }
  }

  await openView(page, "matrix");
  await expect(page.locator('[aria-label="Roles and effective permissions as a mobile list"]')).toContainText(longRoleName);
  await openView(page, "scopes");
  await expect(page.locator('[aria-label="Prioritized device scopes as mobile cards"]')).toContainText(longDeviceGroupName);

  await openView(page, "overview");
  await page.locator('[data-action="new-role"]').first().tap();
  await page.locator("#roleName").fill("Long role change not yet applied, for the mobile protection dialog");
  await page.locator("#cancelRoleBtn").tap();
  const dirtyDialog = page.getByRole("dialog");
  await expect(dirtyDialog.getByRole("heading", { name: "Discard role changes?" })).toBeVisible();
  await expectElementWithinViewport(page, dirtyDialog, "Mobile role dirty guard");
  await expectNoHighImpactAxeViolations(page, "Mobile role dirty guard · dark · 320 px");
  await dirtyDialog.getByRole("button", { name: "Keep editing" }).tap();
  await page.locator("#cancelRoleBtn").tap();
  await dirtyDialog.getByRole("button", { name: "Discard changes" }).tap();

  expect(pageErrors).toEqual([]);
});

test("offers the dark appearance in the phone menu and keeps the open menu accessible", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto(`${appUrl}#/io`);
  await expect(page.getByRole("heading", { level: 1, name: viewHeadings.io })).toBeVisible();
  // The header toggle is hidden at this width; the menu is the phone entry point.
  await expect(page.locator("#themeBtn")).toBeHidden();
  await page.getByRole("button", { name: "More areas" }).click();
  const menu = page.getByRole("menu", { name: "More areas" });
  await expect(menu).toBeVisible();
  await expectNoHighImpactAxeViolations(page, "mobile more menu open on the active data view");
  const toggle = menu.getByRole("menuitemcheckbox", { name: /Dark appearance/ });
  await expect(toggle).toHaveAttribute("aria-checked", "false");
  await toggle.click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(toggle).toHaveAttribute("aria-checked", "true");
  await expectNoHighImpactAxeViolations(page, "mobile more menu open in dark appearance");
});

test.describe("system colour scheme", () => {
  test.use({ colorScheme: "dark", viewport: { width: 1280, height: 800 } });

  test("follows the system colour scheme on first start until the user chooses", async ({ page }) => {
    await page.goto(appUrl);
    await expect(page.getByRole("heading", { level: 1, name: viewHeadings.overview })).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.locator("#themeBtn").click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    // The beforeEach init script clears storage on every navigation, so the
    // stored choice is checked directly instead of across a reload.
    const stored = await page.evaluate(() => Object.keys(localStorage).map(key => localStorage.getItem(key)).find(value => value?.includes("\"theme\"")));
    expect(stored).toContain("\"theme\":\"light\"");
  });
});

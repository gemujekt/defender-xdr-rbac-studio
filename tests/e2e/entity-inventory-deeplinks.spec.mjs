import AxeBuilder from "@axe-core/playwright";
import { waitForSettledUi } from "./settled-ui.mjs";
import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
  });
});

async function searchInventory(page, query, kind) {
  await page.locator("#inventorySearch").fill(query);
  const result = page.locator(`[data-inventory-result-kind="${kind}"]`).first();
  await expect(result).toBeVisible();
  return result;
}

test("indexes all access entities and keeps canonical entity links in browser history", async ({ page, context, baseURL }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: new URL(baseURL).origin });
  await page.goto(`${appUrl}#/matrix`);

  await expect(page.getByRole("heading", { level: 2, name: "Central inventory" })).toBeVisible();
  await expect(page.locator(".entity-inventory-counts .badge")).toHaveCount(6);
  await expect(page.locator("#inventoryStatus")).toContainText("objects indexed");

  const role = await searchInventory(page, "role-tier2", "role");
  await expect(role).toContainText("SOC response (Tier 2)");
  await expect(role).toContainText("role-tier2");

  const copyLink = role.locator("[data-copy-entity-link]");
  await copyLink.click();
  await expect(copyLink).toHaveAttribute("aria-label", "Copied to clipboard");
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toMatch(/\/dist\/site\/#\/matrix\/role\/role-tier2$/);

  await role.locator("[data-open-entity]").click();
  await expect(page).toHaveURL(/#\/matrix\/role\/role-tier2$/);
  await expect(page.getByRole("dialog")).toContainText("SOC response (Tier 2)");
  await expect(page.getByRole("dialog")).toContainText("Stable role ID");

  await page.goBack();
  await expect(page).toHaveURL(/#\/matrix$/);
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page.getByRole("heading", { level: 2, name: "Central inventory" })).toBeVisible();

  await page.goForward();
  await expect(page).toHaveURL(/#\/matrix\/role\/role-tier2$/);
  await expect(page.getByRole("dialog")).toContainText("SOC response (Tier 2)");
  await page.locator("#modalConfirmBtn").click();
  await expect(page).toHaveURL(/#\/matrix$/);

  await page.goto(`${appUrl}#/matrix/role/not-present`);
  await expect(page).toHaveURL(/#\/matrix$/);
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page.locator("#toastRegion")).toContainText("Inventory object not found");
});

test("opens assignments, principals and data sources in their owning workspaces", async ({ page }) => {
  await page.goto(`${appUrl}#/matrix/assignment/role-tier2/as-tier2-global`);
  const assignmentDialog = page.getByRole("dialog");
  await expect(assignmentDialog).toContainText("Global response (Tier 2)");
  await expect(assignmentDialog).toContainText("as-tier2-global");
  await expect(assignmentDialog).toContainText("Assignment targets");
  await page.locator("#modalConfirmBtn").click();
  await expect(page).toHaveURL(/#\/matrix$/);

  await page.goto(`${appUrl}#/access/principal/usr-anna`);
  await expect(page.getByRole("heading", { level: 1, name: "Effective access" })).toBeVisible();
  await expect(page.locator("#effectiveAccessResultTitle")).toHaveText("Anna Berger");
  await expect(page).toHaveURL(/#\/access\/principal\/usr-anna$/);

  await page.goto(`${appUrl}#/matrix/source/endpoint`);
  const sourceDialog = page.getByRole("dialog");
  await expect(sourceDialog).toContainText("Defender for Endpoint");
  await expect(sourceDialog).toContainText("Stable data source ID");
  await expect(sourceDialog).toContainText("endpoint");
});

test("routes scopes and findings without changing the four-plus-more mobile IA", async ({ page }) => {
  await page.goto(`${appUrl}#/matrix`);
  const deviceGroup = await searchInventory(page, "dg-tier0", "device-group");
  await deviceGroup.locator("[data-open-entity]").click();
  await expect(page).toHaveURL(/#\/scopes\/device-group\/dg-tier0$/);
  await expect(page.getByRole("dialog")).toContainText("Tier 0 systems");
  await page.goBack();
  await expect(page).toHaveURL(/#\/matrix$/);

  const finding = await searchInventory(page, "future-data-sources", "finding");
  await finding.locator("[data-open-entity]").click();
  await expect(page).toHaveURL(/#\/overview\/finding\//);
  await expect(page.getByRole("dialog")).toContainText("Future data sources automatically included");
  await expect(page.getByRole("dialog")).toContainText("Finding identifier");

  await page.locator("#modalConfirmBtn").click();
  await page.setViewportSize({ width: 390, height: 800 });
  await page.locator('[data-view="matrix"]').click();
  await expect(page.locator(".nav-area")).toHaveCount(7);
  await expect(page.locator(".nav-btn[data-view]")).toHaveCount(10);
  await expect(page.locator('.nav-btn[data-mobile-primary="true"]')).toHaveCount(4);
  await expect(page.locator("#mobileNavMoreBtn")).toBeVisible();
  await page.locator("#inventorySearch").fill("as-tier2-global");
  await expect(page.locator('[data-inventory-result-kind="assignment"]')).toBeVisible();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);
});

test("uses a canonical gated change-plan workspace for a real local diff on desktop and mobile", async ({ page }) => {
  await page.goto(`${appUrl}#/plan`);
  await expect(page).toHaveURL(/#\/plan$/);
  await expect(page.getByRole("heading", { level: 1, name: "Change plan" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 2, name: "No local change draft open yet" })).toBeVisible();
  await expect(page.locator('[data-view="plan"]')).toHaveAttribute("data-mobile-primary", "true");
  await expect(page.locator('[data-view="graph"]')).not.toHaveAttribute("data-mobile-primary", "true");

  const emptyApply = page.locator("#tenantApplyBtn");
  await expect(emptyApply).toBeVisible();
  await expect(emptyApply).toBeDisabled();
  await expect(emptyApply).not.toHaveAttribute("data-action", /.+/);

  await expect(page.locator("#quickSaveBtn")).toBeEnabled();
  await page.locator("#quickSaveBtn").click();
  const versionDialog = page.getByRole("dialog");
  await expect(versionDialog.getByRole("heading", { name: "Save version" })).toBeVisible();
  await versionDialog.getByLabel("Version name").fill("Plan route contract");
  await versionDialog.getByRole("button", { name: "Save version", exact: true }).click();
  await expect(versionDialog).toBeHidden();
  await page.locator('[data-view="audit"]').click();
  await expect(page.locator(".snapshot-name")).toHaveText("Plan route contract");
  await page.locator('[data-view="plan"]').click();
  await expect(page).toHaveURL(/#\/plan$/);

  await page.locator('[data-action="focus-change-plan-entry"]').click();
  await expect(page.locator("#editModeBtn")).toBeFocused();
  await page.locator("#editModeBtn").press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Activate editing" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.locator("[data-change-plan-workspace]")).toBeVisible();
  await expect(page.locator("[data-change-plan-workspace]")).toHaveAttribute("data-plan-valid", "true");
  await expect(page.locator("[data-plan-total]")).toHaveText("0");

  await page.locator('.change-plan-view [data-action="new-role"]').click();
  await expect(page.locator("#roleDrawer")).toHaveClass(/open/);
  await page.locator("#roleName").fill("E2E Gated Change Role");
  await page.locator("#saveRoleBtn").click();
  await expect(page.locator("#roleDrawer")).not.toHaveClass(/open/);

  await expect.poll(async () => Number(await page.locator("[data-plan-total]").textContent())).toBeGreaterThan(0);
  await expect.poll(async () => Number(await page.locator("[data-plan-action-add]").textContent())).toBeGreaterThan(0);
  await expect.poll(async () => Number(await page.locator("[data-plan-affected-roles]").textContent())).toBeGreaterThan(0);
  await expect(page.locator("[data-plan-change]").first()).toContainText("E2E Gated Change Role");
  await expect(page.locator("[data-plan-change]").first()).toContainText("Risk:");
  await expect(page.locator('[data-plan-gate="diff"]')).toContainText("1 model change was");
  await expect(page.getByRole("article", { name: "Conservative restore plan (trial run)" })).toContainText("1 change can currently be computed");

  await expect(page.locator("[data-plan-gate]")).toHaveCount(4);
  await expect(page.locator('[data-plan-gate="trust"]')).toContainText("Data trust");
  await expect(page.locator('[data-plan-gate="findings"]')).toContainText("Review decisions");
  await expect(page.locator('[data-plan-gate="evidence"]')).toContainText("Handover open");
  await expect(page.locator('[data-plan-gate="evidence"]')).toContainText("unsigned evidence bundle");
  await expect(page.getByRole("heading", { level: 2, name: "Conservative restore plan (trial run)" })).toBeVisible();

  const applyContract = await page.locator("#tenantApplyBtn").evaluate(button => ({
    disabled: button.disabled,
    action: button.getAttribute("data-action"),
    inlineHandler: button.getAttribute("onclick"),
    ownClickHandler: button.onclick
  }));
  expect(applyContract).toEqual({ disabled: true, action: null, inlineHandler: null, ownClickHandler: null });
  await expect(page.locator("#tenantApplyBoundaryBtn")).toBeDisabled();
  await expect(page.locator("#tenantApplyBoundaryBtn")).not.toHaveAttribute("data-action", /.+/);
  await waitForSettledUi(page);
  const desktopAxe = await new AxeBuilder({ page }).analyze();
  expect(desktopAxe.violations.filter(item => ["critical", "serious"].includes(item.impact))).toEqual([]);

  await page.locator('.change-plan-context [data-nav="graph"]').click();
  await expect(page).toHaveURL(/#\/graph$/);
  await expect(page.getByRole("heading", { level: 1, name: "Relationship graph" })).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(/#\/plan$/);
  await expect(page.locator("[data-change-plan-workspace]")).toBeVisible();

  await page.setViewportSize({ width: 320, height: 800 });
  await expect(page.locator('[data-view="plan"]')).toBeVisible();
  await expect(page.locator('[data-view="graph"]')).toBeHidden();
  await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
  const mobileGeometry = await page.locator(".change-plan-view").evaluate(element => {
    const rect = element.getBoundingClientRect();
    return { left: Math.round(rect.left), right: Math.round(rect.right), viewport: innerWidth };
  });
  expect(mobileGeometry.left).toBeGreaterThanOrEqual(0);
  expect(mobileGeometry.right).toBeLessThanOrEqual(mobileGeometry.viewport);

  await page.locator("#mobileNavMoreBtn").click();
  const mobileGraph = page.locator('[data-nav-target="graph"]');
  await expect(mobileGraph).toBeVisible();
  await mobileGraph.click();
  await expect(page).toHaveURL(/#\/graph$/);
  await page.locator('[data-view="plan"]').focus();
  await expect(page.locator('[data-view="plan"]')).toBeFocused();
  await page.locator('[data-view="plan"]').press("Enter");
  await expect(page).toHaveURL(/#\/plan$/);
  await expect(page.getByRole("heading", { level: 1, name: "Change plan" })).toBeVisible();
  await waitForSettledUi(page);
  const mobileAxe = await new AxeBuilder({ page }).analyze();
  expect(mobileAxe.violations.filter(item => ["critical", "serious"].includes(item.impact))).toEqual([]);
});

test("shows the role matrix first and the central inventory below it", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto(`${appUrl}#/matrix`);
  const matrix = page.locator(".matrix-shell");
  const inventory = page.locator("[data-entity-inventory]");
  await expect(matrix).toBeVisible();
  expect(await matrix.evaluate((element, other) => Boolean(element.compareDocumentPosition(other) & Node.DOCUMENT_POSITION_FOLLOWING), await inventory.elementHandle())).toBe(true);
  const matrixTop = await matrix.evaluate(element => element.getBoundingClientRect().top);
  expect(matrixTop).toBeLessThan(800 / 2);
  await expect(page.getByRole("heading", { level: 2, name: "Central inventory" })).toBeAttached();
});

test("names the roles that a person has only through a group", async ({ page }) => {
  await page.goto(`${appUrl}#/matrix`);
  const person = await searchInventory(page, "usr-david", "principal");
  await expect(person).toContainText("David Klein");
  await expect(person).toContainText("1 role reference through groups");
  await expect(person).not.toContainText("no role reference");
  const group = await searchInventory(page, "grp-soc-tier2", "principal");
  await expect(group).toContainText("1 role reference");
  await expect(group).not.toContainText("through groups");
});

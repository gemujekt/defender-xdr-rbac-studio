import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.clear());
});

test("searches an Entra role profile by permission semantics without reopening the view", async ({ page }) => {
  await page.goto(`${appUrl}#/entra`);
  await page.locator('[data-entra-role-open="entra-global-admin"]').click();

  const dialog = page.locator("#modal");
  const surface = dialog.locator("[data-role-permission-search-surface]");
  const search = surface.locator("[data-role-permission-search]");
  const status = surface.locator("[data-role-permission-search-count]");
  const rows = surface.locator("[data-role-permission-row]");

  await expect(dialog.getByRole("heading", { name: "Global Administrator" })).toBeVisible();
  await expect(dialog.locator(".code-block", { hasText: "Global Administrator" })).toBeVisible();
  await expect(search).toBeVisible();
  await expect(status).toContainText("permissions");
  expect(await rows.count()).toBeGreaterThan(10);
  await expect(page.locator(".role-catalog-card .catalog-icon")).toHaveCount(0);
  await expect(page.locator('.role-catalog-grid use[href="#i-shield"]')).toHaveCount(0);
  await surface.evaluate(node => { node.dataset.testIdentity = "preserved"; });

  const sourceFilter = surface.locator('[data-role-permission-filter="source"]');
  const groupFilter = surface.locator('[data-role-permission-filter="group"]');
  const levelFilter = surface.locator('[data-role-permission-filter="level"]');
  const resetFilter = surface.locator("[data-role-permission-filter-reset]");
  await expect(sourceFilter).toBeVisible();
  await expect(groupFilter).toBeVisible();
  await expect(levelFilter).toBeVisible();
  await expect(levelFilter.locator('option[value="none"]')).toHaveCount(0);

  await sourceFilter.selectOption("office");
  await levelFilter.selectOption("manage");
  await groupFilter.selectOption("Security operations");
  const filteredRows = surface.locator("[data-role-permission-row]:visible");
  expect(await filteredRows.count()).toBeGreaterThan(0);
  expect(await filteredRows.evaluateAll(items => items.every(item => (
    item.dataset.permissionGroup === "Security operations"
      && item.dataset.permissionSources.split(/\s+/).includes("office")
      && item.dataset.permissionSourceLevels.split(/\s+/).includes("office:manage")
  )))).toBe(true);
  await expect(resetFilter).toBeVisible();
  await resetFilter.click();
  await expect(sourceFilter).toHaveValue("");
  await expect(groupFilter).toHaveValue("");
  await expect(levelFilter).toHaveValue("");
  await expect(surface.locator("[data-role-permission-row]:visible")).toHaveCount(await rows.count());

  await search.fill("sec.live.advanced");
  await expect(surface.locator("[data-role-permission-row]:visible")).toHaveCount(1);
  await expect(surface.locator("[data-role-permission-row]:visible")).toContainText("Advanced live response");
  await expect(surface).toHaveAttribute("data-test-identity", "preserved");

  await search.fill("Microsoft Defender for Office 365");
  expect(await surface.locator("[data-role-permission-row]:visible").count()).toBeGreaterThan(1);

  await search.fill("no-such-catalog-entry");
  await expect(status).toContainText("No matches");
  await expect(surface.locator("[data-role-permission-search-empty]")).toBeVisible();

  await search.press("Escape");
  await expect(search).toHaveValue("");
  await expect(surface.locator("[data-role-permission-search-empty]")).toBeHidden();
  await expect(surface.locator("[data-role-permission-row]:visible")).toHaveCount(await rows.count());
  await expect(dialog.getByText("Activate editing mode")).toHaveCount(0);
});

test("searches read-only and editable Unified role profiles and tracks changed grant levels", async ({ page }) => {
  await page.goto(`${appUrl}#/matrix`);
  await page.locator('.matrix-shell [data-edit-role="role-tier1"]').click();

  const dialog = page.getByRole("dialog");
  const readOnlySearch = dialog.locator("[data-role-permission-search]");
  await readOnlySearch.fill("posture.vulnerability");
  await expect(dialog.locator("[data-role-permission-row]:visible")).toHaveCount(1);
  await expect(dialog.locator("[data-role-permission-row]:visible")).toContainText("Vulnerability management");
  await readOnlySearch.fill("Microsoft Defender for Office 365");
  expect(await dialog.locator("[data-role-permission-row]:visible").count()).toBeGreaterThan(1);
  await page.locator("#modalConfirmBtn").click();

  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await page.locator('.matrix-shell [data-edit-role="role-tier1"]').click();

  const drawer = page.getByRole("dialog", { name: /SOC analysis \(Tier 1\)/ });
  const editSurface = drawer.locator("[data-role-permission-search-surface]");
  const editSearch = editSurface.locator("[data-role-permission-search]");
  const authorizationRow = editSurface.locator('[data-permission-select="auth.authorization"]').locator("..");
  await editSurface.evaluate(node => { node.dataset.testIdentity = "preserved"; });

  await editSearch.fill("auth.authorization");
  await expect(authorizationRow).toBeVisible();
  await expect(editSurface.locator('[data-role-permission-filter="level"] option[value="none"]')).toHaveCount(1);
  await authorizationRow.locator("select").selectOption("manage");
  await editSurface.locator('[data-role-permission-filter="source"]').selectOption("endpoint");
  await editSurface.locator('[data-role-permission-filter="level"]').selectOption("manage");
  await expect(authorizationRow).toBeVisible();
  await editSurface.locator("[data-role-permission-filter-reset]").click();
  await editSearch.fill("Manage");
  await expect(authorizationRow).toBeVisible();
  await expect(editSurface).toHaveAttribute("data-test-identity", "preserved");
});

test("makes target systems explicit per assignment and explains assignment targets without the term principal", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await page.locator('[data-view="matrix"]').click();
  await page.locator('[data-action="new-role"]').first().click();

  const drawer = page.locator("#roleDrawer");
  await expect(drawer).toContainText("Assignments and data sources");
  await expect(drawer).toContainText("No data source set yet");
  await drawer.getByRole("button", { name: "Assignment with data source" }).click();

  const dialog = page.locator("#modal");
  await expect(dialog.getByText("Data sources (Defender), required", { exact: true })).toBeVisible();
  await expect(dialog.getByText("Assignment targets (users and groups), required", { exact: true })).toBeVisible();
  await expect(dialog).toContainText("An assignment target is a Microsoft Entra user or Entra security group");
  await expect(dialog.getByText(/^Principals?$/)).toHaveCount(0);

  await dialog.locator("#assignmentName").fill("SOC Endpoint");
  await dialog.locator("#modalConfirmBtn").click();
  await expect(dialog.locator("#assignmentTargetSystemFieldset")).toHaveAttribute("aria-invalid", "true");
  await expect(dialog.locator("#assignmentPrincipalFieldset")).toHaveAttribute("aria-invalid", "true");
  await expect(dialog.locator('[data-assignment-source]').first()).toBeFocused();

  await dialog.locator('[data-assignment-source][value="endpoint"]').check();
  await expect(dialog.locator("#assignmentTargetSystemFieldset")).not.toHaveAttribute("aria-invalid", "true");
  await expect(dialog.locator("#assignmentPrincipalFieldset")).toHaveAttribute("aria-invalid", "true");
  await dialog.locator("[data-assignment-principal]").first().check();
  await expect(dialog.locator("#assignmentPrincipalFieldset")).not.toHaveAttribute("aria-invalid", "true");
  await dialog.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await expect(drawer).toContainText("Assignment targets:");
  await expect(drawer).toContainText("Data sources:");
  await expect(drawer).toContainText("Microsoft Defender for Endpoint");
});

test("states the real origin of an imported custom role instead of claiming a Microsoft Graph original", async ({ page }) => {
  await page.goto(`${appUrl}#/io`);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await page.locator("#fileInput").setInputFiles("demo-data/01-nordlicht-werke-demo-project.json");
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Review data import");
  await dialog.getByRole("radio", { name: "Create new local project from this file" }).check();
  await expect(page.locator("#modalConfirmBtn")).toBeEnabled();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await page.evaluate(() => { location.hash = "#/matrix"; });
  await page.locator('.matrix [data-edit-role="role-soc-level1"]').click();
  await expect(dialog.getByRole("heading", { name: "SOC Level 1 Analyst" })).toBeVisible();
  // A custom Unified RBAC role read from a project file carries a Microsoft ID
  // but was never observed in Microsoft Graph by this import.
  await expect(dialog).toContainText("Unmodified original from the data import");
  await expect(dialog).not.toContainText("Unmodified original from Microsoft Graph");
  await expect(dialog.locator(".field").filter({ hasText: "Source" }).locator(".code-block")).toHaveText("Custom Unified RBAC role, Microsoft ID present");
  await expect(dialog.locator(".field").filter({ hasText: "Source" }).locator(".code-block")).not.toHaveText("Local custom role");
});

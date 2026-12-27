import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
});

async function enterEditMode(page) {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
}

async function expectInlineError(page, selector) {
  const control = page.locator(selector);
  await expect(control).toHaveAttribute("aria-invalid", "true");
  const describedBy = await control.getAttribute("aria-describedby");
  expect(describedBy).toBeTruthy();
  await expect(page.locator(`#${describedBy.split(/\s+/).at(-1)}`)).toBeVisible();
  await expect(control).toBeFocused();
}

test("focuses and explains invalid fields across context, role, clean-start, and version editors", async ({ page }) => {
  await enterEditMode(page);

  await page.locator("#tenantSettingsBtn").click();
  let dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Edit work context" })).toBeVisible();
  const originalContext = await dialog.evaluate(root => ({
    name: root.querySelector("#projectTenantName")?.value,
    id: root.querySelector("#projectTenantId")?.value,
    date: root.querySelector("#projectCatalogDate")?.value
  }));
  await page.locator("#projectTenantName").fill("");
  await page.locator("#projectTenantId").fill("");
  await page.locator("#projectCatalogDate").fill("");
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog.locator('[data-settings-tab="general"]')).toHaveAttribute("aria-selected", "true");
  await expectInlineError(page, "#projectTenantName");
  await expect(page.locator("#projectTenantId")).toHaveAttribute("aria-invalid", "true");
  await expect(page.locator("#projectCatalogDate")).toHaveAttribute("aria-invalid", "true");

  await page.locator("#projectTenantName").fill(originalContext.name);
  await page.locator("#projectTenantId").fill(originalContext.id);
  await page.locator("#projectCatalogDate").fill(originalContext.date);
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator('[data-action="new-role"]').first().click();
  const drawer = page.locator("#roleDrawer");
  await expect(drawer).toHaveClass(/open/);
  await page.locator("#roleName").fill("");
  await page.locator("#saveRoleBtn").click();
  await expectInlineError(page, "#roleName");
  await page.locator("#roleName").fill("E2E Inline Validation Role");
  await page.locator("#saveRoleBtn").click();
  await expect(drawer).not.toHaveClass(/open/);

  await page.locator('[data-view="audit"]').click();
  await page.locator('[data-action="clean-start"]').click();
  await expect(dialog.getByRole("heading", { name: "Start empty project?" })).toBeVisible();
  await page.locator("#cleanProjectName").fill("");
  await page.locator("#cleanStartConfirm").check();
  await page.locator("#modalConfirmBtn").click();
  await expectInlineError(page, "#cleanProjectName");
  await page.locator("#cleanProjectName").fill("New organization");
  await page.locator("#cleanStartConfirm").uncheck();
  await page.locator("#modalCancelBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator("#discardEditBtn").click();
  await expect(dialog.getByRole("heading", { name: "Discard draft?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Discard draft", exact: true }).click();
  await expect(dialog).toBeHidden();

  await page.locator("#quickSaveBtn").click();
  await expect(dialog.getByRole("heading", { name: "Save version" })).toBeVisible();
  await page.locator("#snapshotName").fill("");
  await page.locator("#modalConfirmBtn").click();
  await expectInlineError(page, "#snapshotName");
  await page.locator("#snapshotName").fill("E2E Inline Version");
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator('[data-view="audit"]').click();
  const versionRow = page.locator(".snapshot").filter({ hasText: "E2E Inline Version" });
  await expect(versionRow).toBeVisible();
  await versionRow.locator("[data-rename-snapshot]").click();
  await expect(dialog.getByRole("heading", { name: "Rename version" })).toBeVisible();
  await page.locator("#snapshotRename").fill("");
  await page.locator("#modalConfirmBtn").click();
  await expectInlineError(page, "#snapshotRename");
});

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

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

async function expectNoDocumentHorizontalOverflow(page) {
  await expect.poll(() => page.evaluate(() => ({
    clientWidth: document.documentElement.clientWidth,
    overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    viewportWidth: window.innerWidth
  }))).toEqual({ clientWidth: 320, overflow: 0, viewportWidth: 320 });
}

async function expectTouchTarget(locator, minimum = 40) {
  const box = await locator.boundingBox();
  expect(box, "The mobile control must have a measurable visible target.").not.toBeNull();
  expect(box.width, "The mobile control must be wide enough for touch.").toBeGreaterThanOrEqual(minimum);
  expect(box.height, "The mobile control must be tall enough for touch.").toBeGreaterThanOrEqual(minimum);
}

async function expectOverlayFitsViewport(page, locator) {
  const measure = () => locator.evaluate(element => {
    const rect = element.getBoundingClientRect();
    return {
      left: Math.round(rect.left),
      right: Math.round(rect.right),
      width: Math.round(rect.width),
      innerOverflow: element.scrollWidth - element.clientWidth,
      documentOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth
    };
  });
  await expect.poll(async () => {
    const value = await measure();
    return value.left >= 0 && value.right <= 320 && value.width <= 320 && value.innerOverflow <= 1 && value.documentOverflow <= 1;
  }).toBe(true);
  const result = await measure();
  expect(result.left).toBeGreaterThanOrEqual(0);
  expect(result.right).toBeLessThanOrEqual(320);
  expect(result.width).toBeLessThanOrEqual(320);
  expect(result.innerOverflow).toBeLessThanOrEqual(1);
  expect(result.documentOverflow).toBeLessThanOrEqual(1);
}

test("offers an operable semantic role-card alternative to the desktop matrix at 320 px", async ({ page }) => {
  await page.goto(`${appUrl}#/matrix`);
  await expect(page.getByRole("heading", { level: 1, name: "Roles × permissions" })).toBeVisible();
  await expectNoDocumentHorizontalOverflow(page);

  await expect(page.locator(".matrix-shell")).toBeHidden();
  await expect(page.getByRole("table", { name: "Matrix of roles and Unified RBAC permissions" })).toBeHidden();

  const mobileRoles = page.locator(
    '[aria-label="Roles and effective permissions as a mobile list"]'
  );
  await expect(mobileRoles).toBeVisible();

  const cards = mobileRoles.locator(".mobile-entity-card");
  expect(await cards.count()).toBeGreaterThan(0);
  const firstCard = cards.first();
  await expect(firstCard.locator(".mobile-entity-title")).not.toHaveText("");
  await expect(firstCard).toContainText("Stable role ID");
  await expect(firstCard).toContainText("Permissions in the role model");
  await expect(firstCard.getByLabel("Granted permissions")).toBeVisible();

  const permissionDetail = mobileRoles.locator('[data-grant-action="detail"]').first();
  await expect(permissionDetail).toBeVisible();
  await expect(permissionDetail).toHaveAttribute("aria-haspopup", "dialog");
  await permissionDetail.focus();
  await expect(permissionDetail).toBeFocused();
  await permissionDetail.press("Enter");
  const permissionDialog = page.getByRole("dialog");
  await expect(permissionDialog).toBeVisible();
  await expect(permissionDialog).toContainText("Permission ID");
  await expect(permissionDialog).toContainText("Assignments and scopes");
  await page.locator("#modalConfirmBtn").tap();
  await expect(permissionDialog).toBeHidden();
  await expectTouchTarget(permissionDetail);

  const roleAction = firstCard.locator("[data-edit-role]");
  await expect(roleAction).toBeVisible();
  await roleAction.focus();
  await expect(roleAction).toBeFocused();
  await roleAction.press("Enter");

  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("Stable role ID");
  await expect(dialog).toContainText("Permissions");
  await page.locator("#modalConfirmBtn").tap();
  await expect(dialog).toBeHidden();
  await expectNoDocumentHorizontalOverflow(page);
  await expectTouchTarget(roleAction);
});

test("offers operable semantic scope cards while the desktop scope table stays hidden at 320 px", async ({ page }) => {
  await page.goto(`${appUrl}#/scopes`);
  await expect(page.getByRole("heading", { level: 1, name: "Device scopes" })).toBeVisible();
  await expectNoDocumentHorizontalOverflow(page);

  await expect(page.getByRole("table", { name: "Prioritized Defender device scopes" })).toBeHidden();
  const mobileScopes = page.locator(
    '[aria-label="Prioritized device scopes as mobile cards"]'
  );
  await expect(mobileScopes).toBeVisible();

  const cards = mobileScopes.locator(".mobile-entity-card");
  expect(await cards.count()).toBeGreaterThan(0);
  const firstCard = cards.first();
  await expect(firstCard.locator(".mobile-entity-title")).not.toHaveText("");
  for (const label of ["Assignment rule", "Remediation level", "Entra access", "Stable ID"]) {
    await expect(firstCard).toContainText(label);
  }

  const scopeAction = firstCard.locator("[data-edit-device-group]");
  await expect(scopeAction).toBeVisible();
  await scopeAction.tap();

  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("Mapping rules");
  await expect(dialog).toContainText("Entra access");
  await expect(dialog).toContainText("Stable references");
  await page.locator("#modalConfirmBtn").tap();
  await expect(dialog).toBeHidden();

  const search = page.getByRole("searchbox", { name: "Search all device scopes" });
  await search.fill("Security lab");
  await expect(search).toBeFocused();
  await expect(mobileScopes.locator(".mobile-entity-card")).toHaveCount(1);
  await expect(mobileScopes).toContainText("Security lab");
  await expectNoDocumentHorizontalOverflow(page);
  await expectTouchTarget(mobileScopes.locator("[data-edit-device-group]").first());
});

test("keeps graph search, both relation directions, and permission evidence operable without the desktop graph at 320 px", async ({ page }) => {
  await page.goto(`${appUrl}#/graph`);
  await expect(page.getByRole("heading", { level: 1, name: "Relationship graph" })).toBeVisible();
  await expectNoDocumentHorizontalOverflow(page);

  await expect(page.locator(".graph-card")).toBeHidden();
  await expect(page.locator("#graphViewport")).toBeHidden();
  await expect(page.getByRole("status").filter({ hasText: "Path view on small screens" })).toBeVisible();

  const search = page.getByRole("combobox", { name: "Search all objects in the relationship graph" });
  await expect(search).toBeVisible();
  await search.fill("Global response · Tier 2");
  await expect(search).toBeFocused();
  await expect(search).toHaveAttribute("aria-expanded", "true");

  const results = page.getByRole("listbox", { name: "Results in the relationship graph" });
  await expect(results).toBeVisible();
  const assignmentResult = results.getByRole("option").filter({ hasText: "Global response · Tier 2" }).first();
  await expect(assignmentResult).toBeVisible();
  await expectTouchTarget(assignmentResult);
  await assignmentResult.focus();
  await expect(assignmentResult).toBeFocused();
  await assignmentResult.press("Enter");

  const detail = page.locator(".graph-side .graph-detail").first();
  await expect(detail.locator(".detail-title")).toHaveText("Global response · Tier 2");
  await expect(detail.getByText("Backward", { exact: true })).toBeVisible();
  await expect(detail.getByText("Forward", { exact: true })).toBeVisible();

  const relationLists = detail.locator(".graph-relation-list");
  await expect(relationLists).toHaveCount(2);
  const backward = relationLists.nth(0).locator(".graph-relation-item").first();
  const forward = relationLists.nth(1).locator(".graph-relation-item").first();
  await expect(backward).toBeVisible();
  await expect(forward).toBeVisible();
  await expectTouchTarget(backward);
  await expectTouchTarget(forward);

  const permissionList = page.locator(".graph-permission-list");
  await expect(permissionList).toBeVisible();
  const permission = permissionList.locator(".graph-permission-row").first();
  await expect(permission).toBeVisible();
  await expectTouchTarget(permission);
  await permission.tap();

  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText("Permission evidence");
  await expect(dialog).toContainText("Role, assignment, and scope");
  await page.locator("#modalCancelBtn").tap();
  await expect(dialog).toBeHidden();

  await forward.tap();
  await expect(detail.locator(".detail-title")).not.toHaveText("Global response · Tier 2");
  await expectNoDocumentHorizontalOverflow(page);
});

test("keeps drawer, filter, migration, finding review, and import review operable at 320 px", async ({ page }) => {
  await page.goto(`${appUrl}#/io`);
  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').tap();
  const projectDownload = await downloadPromise;
  const projectPath = await projectDownload.path();
  expect(projectPath).toBeTruthy();

  await page.locator("#editModeBtn").tap();
  let dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Activate editing" }).tap();
  await expect(dialog).toBeHidden();

  await page.locator('[data-view="overview"]').tap();
  await page.locator('[data-action="new-role"]').first().tap();
  const drawer = page.locator("#roleDrawer");
  await expect(drawer).toHaveClass(/open/);
  await expectOverlayFitsViewport(page, drawer);
  await expect(page.locator(".drawer-foot")).toBeVisible();
  await expectTouchTarget(page.locator("#saveRoleBtn"));
  await page.locator("#cancelRoleBtn").tap();
  await expect(dialog.getByRole("heading", { name: "Discard role changes?" })).toBeVisible();
  await expectOverlayFitsViewport(page, dialog);
  await expectTouchTarget(page.locator("#modalConfirmBtn"));
  await page.locator("#modalConfirmBtn").tap();
  await expect(drawer).not.toHaveClass(/open/);

  await page.locator('[data-view="matrix"]').tap();
  await page.locator("#matrixRoleFilter summary").tap();
  const filter = page.locator("#matrixRoleFilter .multi-filter-popover");
  await expect(filter).toBeVisible();
  await expectOverlayFitsViewport(page, filter);
  await page.keyboard.press("Escape");

  await page.locator("#mobileNavMoreBtn").tap();
  await page.locator('[data-nav-target="graph"]').tap();
  await page.locator('[data-action="migration-plan"]').first().tap();
  await expect(dialog.getByRole("heading", { name: "Guided Unified RBAC migration" })).toBeVisible();
  await expectOverlayFitsViewport(page, dialog);
  await expect(page.locator("#modalFoot")).toBeVisible();
  await page.locator("#modalConfirmBtn").tap();
  await expect(dialog).toBeHidden();

  await page.locator('[data-view="overview"]').tap();
  await page.locator('[data-finding-origin]').first().getByRole("button", { name: "Decide" }).tap();
  await expect(dialog.getByRole("heading", { name: "Decide on finding" })).toBeVisible();
  await expectOverlayFitsViewport(page, dialog);
  await expect(page.locator("#modalFoot")).toBeVisible();
  await page.locator("#modalCancelBtn").tap();
  await expect(dialog).toBeHidden();

  await page.locator("#mobileNavMoreBtn").tap();
  await page.locator('[data-nav-target="io"]').tap();
  await page.locator("#fileInput").setInputFiles(projectPath);
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expectOverlayFitsViewport(page, dialog);
  await expect(page.locator("#modalFoot")).toBeVisible();
  await expectTouchTarget(page.locator("#modalConfirmBtn"));
});

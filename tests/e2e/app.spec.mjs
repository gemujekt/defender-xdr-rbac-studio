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

test("explains an incomplete end-user artifact instead of showing an empty application", async ({ page }) => {
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));

  await page.goto("/src/presentation/index.template.html");

  const guard = page.locator("[data-template-guard]");
  await expect(guard).toBeVisible();
  await expect(page.locator("#mainContent")).toBeVisible();
  await expect(page.getByRole("heading", { level: 1, name: "Application deployed incompletely" })).toBeVisible();
  await expect(guard).toContainText("valid single HTML file");
  await expect(guard).not.toContainText("npm");
  await expect(guard).not.toContainText("src/presentation");
  await expect(page.locator(".sidebar")).toHaveCount(0);
  const openApp = page.getByRole("link", { name: "Open full application" });
  await expect(openApp).toHaveAttribute("href", "../../index.html");
  expect(errors).toEqual([]);

  await openApp.click();
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();
  expect(errors).toEqual([]);
});

test("boots the generated release artifact and navigates every primary workspace", async ({ page }) => {
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();
  const brandTitle = page.locator("#brandTitle");
  await expect(brandTitle).toHaveText("Defender XDR");
  expect(await brandTitle.evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(0);
  await page.locator('[data-evidence-detail="schema"]').click();
  await expect(page.getByRole("dialog")).toContainText("Evidence quality: Schema");
  await expect(page.getByRole("dialog")).toContainText("Diagnostics");
  await page.locator("#modalConfirmBtn").click();

  const views = [
    ["matrix", "Roles × permissions"],
    ["graph", "Relationship graph"],
    ["scopes", "Device scopes"],
    ["entra", "Built-in Entra roles"],
    ["io", "Data import and output"],
    ["audit", "Versions and audit log"],
    ["manual", "User manual"]
  ];
  for (const [view, heading] of views) {
    await page.locator(`[data-view="${view}"]`).click();
    await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
  }
  expect(errors).toEqual([]);
});

test("keeps unavailable history and version actions focusable and explains them on activation", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();

  const popover = page.locator("#appInfoPopover");
  const undo = page.locator("#undoBtn");
  const redo = page.locator("#redoBtn");
  await expect(undo).toHaveAttribute("aria-disabled", "true");
  await expect(undo).not.toHaveAttribute("disabled", /.*/u);
  await expect(undo).toHaveAttribute("aria-describedby", "undoDisabledReason");
  await expect(redo).toHaveAttribute("aria-disabled", "true");
  await expect(page.locator("#undoDisabledHelp, #redoDisabledHelp, #quickSaveDisabledHelp")).toHaveCount(0);
  await undo.focus();
  await expect(undo).toBeFocused();
  await undo.press("Enter");
  await expect(popover.getByRole("heading", { name: "Undo is unavailable" })).toBeVisible();
  await expect(popover).toContainText("start editing mode");
  await popover.locator("[data-info-close]").click();
  await expect(undo).toBeFocused();

  const quickSave = page.locator("#quickSaveBtn");
  await expect(quickSave).toBeEnabled();
  await expect(quickSave).not.toHaveAttribute("aria-disabled", /.*/u);
  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(quickSave).toBeDisabled();
  await expect(quickSave).toHaveAttribute("aria-describedby", "quickSaveDisabledReason");
  // During a draft "Save version" is unavailable by design; the header
  // hides it (and its help) so the tenant context stays readable (UX-02).
  await expect(quickSave).toBeHidden();
  await expect(page.locator("#quickSaveDisabledReason")).toContainText("while a draft is open");
});

test("supports deep-linked workspaces and browser history", async ({ page }) => {
  await page.goto(`${appUrl}#/scopes`);
  await expect(page.getByRole("heading", { level: 1, name: "Device scopes" })).toBeVisible();
  await expect(page).toHaveURL(/#\/scopes$/);

  await page.locator('[data-view="matrix"]').click();
  await expect(page).toHaveURL(/#\/matrix$/);
  await page.locator('[data-view="graph"]').click();
  await expect(page).toHaveURL(/#\/graph$/);
  await page.goBack();
  await expect(page.getByRole("heading", { level: 1, name: "Roles × permissions" })).toBeVisible();
});

test("uses the full workspace and exposes structured permission help", async ({ page }) => {
  await page.setViewportSize({ width: 1600, height: 900 });
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();

  const viewWidth = async () => page.evaluate(() => {
    const main = document.querySelector("#mainContent");
    const view = main?.querySelector(".view");
    if (!main || !view) return null;
    const style = getComputedStyle(main);
    return {
      available: main.clientWidth - Number.parseFloat(style.paddingLeft) - Number.parseFloat(style.paddingRight),
      used: view.getBoundingClientRect().width
    };
  });
  const overviewWidth = await viewWidth();
  expect(overviewWidth).not.toBeNull();
  expect(Math.abs(overviewWidth.available - overviewWidth.used)).toBeLessThanOrEqual(1);

  await page.locator('[data-view="matrix"]').click();
  await expect(page.getByRole("heading", { level: 1, name: "Roles × permissions" })).toBeVisible();
  const headers = page.locator(".perm-head");
  const infoButtons = page.locator(".perm-head-info");
  await expect(headers).toHaveCount(await infoButtons.count());
  expect(await headers.count()).toBeGreaterThan(0);

  const firstInfo = infoButtons.first();
  await expect(firstInfo).toHaveAttribute("data-info-kind", "permission");
  await expect(firstInfo).toHaveAttribute("aria-haspopup", "dialog");
  await expect(firstInfo).toHaveAttribute("aria-controls", "appInfoPopover");
  await expect(firstInfo).toHaveAccessibleName(/Open details for .+/u);
  const geometry = await firstInfo.evaluate(button => {
    const label = button.closest(".perm-head-inner")?.querySelector(".perm-head-label");
    const inner = button.closest(".perm-head-inner");
    const buttonRect = button.getBoundingClientRect();
    const buttonStyle = getComputedStyle(button);
    const labelStyle = label ? getComputedStyle(label) : null;
    return {
      buttonWidth: buttonRect.width,
      buttonHeight: buttonRect.height,
      labelTransform: labelStyle?.transform || "none",
      writingMode: inner ? getComputedStyle(inner).writingMode : "",
      buttonTransform: buttonStyle.transform,
      anchorDelta: labelStyle
        ? Math.abs((Number.parseFloat(buttonStyle.insetInlineStart) + buttonRect.width / 2) - Number.parseFloat(labelStyle.insetInlineStart))
        : Number.POSITIVE_INFINITY
    };
  });
  expect(geometry.buttonWidth).toBeGreaterThanOrEqual(32);
  expect(geometry.buttonHeight).toBeGreaterThanOrEqual(32);
  expect(geometry.labelTransform).not.toBe("none");
  expect(geometry.writingMode).toBe("horizontal-tb");
  expect(geometry.buttonTransform).toBe("none");
  expect(geometry.anchorDelta).toBeLessThanOrEqual(4);

  await page.locator(".perm-head-label").first().hover();
  const tooltip = page.locator("#appTooltip");
  await expect(tooltip).toHaveClass(/open/);
  await expect(tooltip.locator(".app-tooltip-eyebrow")).not.toHaveText("");
  await expect(tooltip.locator(".app-tooltip-title")).not.toHaveText("");
  await expect(tooltip.locator(".app-tooltip-copy")).not.toHaveText("");

  await firstInfo.click();
  const popover = page.locator("#appInfoPopover");
  await expect(popover).toBeVisible();
  await expect(popover).toHaveAttribute("aria-labelledby", "infoPopoverTitle");
  await expect(popover).toHaveAttribute("aria-describedby", "infoPopoverDescription");
  await expect(firstInfo).toHaveAttribute("aria-expanded", "true");
  await expect(popover.locator("#infoPopoverTitle")).not.toHaveText("");
  await expect(popover.locator("#infoPopoverDescription")).not.toHaveText("");
  await expect(popover).toContainText("Catalog path");
  await expect(popover).toContainText("Permission ID");
  await expect(popover).toContainText("Data sources");
  await page.keyboard.press("Escape");
  await expect(popover).toBeHidden();
  await expect(firstInfo).toBeFocused();

  await firstInfo.click();
  const manualLink = popover.locator("#infoPopoverManualLink");
  await expect(manualLink).toBeVisible();
  await expect(manualLink).toHaveAccessibleName("Learn more in the user manual");
  await expect(manualLink).toHaveAttribute("data-help-manual-target", "manual-matrix");
  await manualLink.click();
  await expect(page).toHaveURL(/#\/manual$/u);
  await expect(page.locator("[data-manual-section] h2:focus")).toHaveCount(1);

  const contextualHelp = [
    ["overview", ["work-context", "data-trust", "north-star-metric", "editing-session"]],
    ["matrix", ["permission-matrix"]],
    ["access", ["effective-access"]],
    ["plan", ["change-plan"]],
    ["graph", ["relationship-graph", "migration-plan"]],
    ["scopes", ["device-scopes"]],
    ["entra", ["entra-additive"]],
    ["io", ["community-rules", "read-only-source"]],
    ["audit", ["signed-evidence", "local-evidence"]]
  ];
  for (const [view, kinds] of contextualHelp) {
    await page.goto(`${appUrl}#/${view}`);
    for (const kind of kinds) {
      const trigger = page.locator(`[data-info-trigger][data-info-kind="${kind}"]`).first();
      await expect(trigger).toBeVisible();
      await expect(trigger).toHaveAccessibleName(/^Information about /u);
      await expect(trigger).toHaveAttribute("aria-haspopup", "dialog");
      await expect(trigger).toHaveAttribute("aria-controls", "appInfoPopover");
    }
  }

  await page.goto(`${appUrl}#/matrix`);

  const matrixHelp = page.locator('[data-info-trigger][data-info-kind="permission-matrix"]');
  await matrixHelp.click();
  await popover.locator("#infoPopoverManualLink").focus();
  await page.setViewportSize({ width: 1500, height: 850 });
  await expect(popover).toBeHidden();
  await expect(matrixHelp).toBeFocused();

  await matrixHelp.click();
  await popover.locator("[data-info-close]").focus();
  await page.evaluate(() => window.dispatchEvent(new Event("scroll")));
  await expect(popover).toBeHidden();
  await expect(matrixHelp).toBeFocused();

  await matrixHelp.click();
  await popover.locator("[data-info-close]").focus();
  const matrixSearch = page.locator("#matrixSearch");
  await matrixSearch.click();
  await expect(popover).toBeHidden();
  await expect(matrixSearch).toBeFocused();

  await page.setViewportSize({ width: 390, height: 800 });
  await expect(page.locator(".matrix-shell")).toBeHidden();
  await expect(page.locator(".matrix-mobile-list")).toBeVisible();
  const mobileOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(mobileOverflow).toBeLessThanOrEqual(1);
  const mobileGeometry = await page.locator(".matrix-mobile-list [data-edit-role]").first().evaluate(button => {
    const rect = button.getBoundingClientRect();
    return { width: rect.width, height: rect.height };
  });
  expect(mobileGeometry.width).toBeGreaterThanOrEqual(40);
  expect(mobileGeometry.height).toBeGreaterThanOrEqual(40);
});

test("keeps device-scope detail actions consistently sized", async ({ page }) => {
  await page.setViewportSize({ width: 1600, height: 900 });
  await page.goto(`${appUrl}#/scopes`);
  await expect(page.getByRole("heading", { level: 1, name: "Device scopes" })).toBeVisible();

  const action = page.locator("[data-edit-device-group]").first();
  await expect(action).toBeVisible();
  const desktopTarget = await action.evaluate(button => {
    const rect = button.getBoundingClientRect();
    return { width: rect.width, height: rect.height };
  });
  expect(desktopTarget.width).toBeGreaterThanOrEqual(32);
  expect(desktopTarget.height).toBeGreaterThanOrEqual(32);

  await page.setViewportSize({ width: 390, height: 800 });
  const mobileAction = page.locator(".scope-mobile-list [data-edit-device-group]").first();
  await expect(mobileAction).toBeVisible();
  const mobileTarget = await mobileAction.evaluate(button => {
    const rect = button.getBoundingClientRect();
    return { width: rect.width, height: rect.height };
  });
  expect(mobileTarget.width).toBeGreaterThanOrEqual(40);
  expect(mobileTarget.height).toBeGreaterThanOrEqual(40);
});

test("protects, saves, reloads, and discards a model draft", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect(page.locator("#contextBadge")).toHaveText("DEMO");
  await expect(page.locator("#contextBadge")).toHaveAttribute("data-context", "demo");
  await page.locator("#editModeBtn").click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.locator("#editSessionActions")).toBeVisible();

  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill("E2E Tenant");
  await page.locator("#modalConfirmBtn").click();
  await expect(page.locator("#saveState")).toContainText("Unsaved draft");

  await page.locator("#saveEditBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page.locator("#saveState")).toContainText(/Saved/);
  await expect(page.locator("#tenantName")).toHaveText("E2E Tenant");
  await expect(page.locator("#contextBadge")).toHaveText("LOCAL MODEL");
  await expect(page.locator("#contextBadge")).toHaveAttribute("data-context", "local");
  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect(page.locator("#tenantName")).toHaveText("E2E Tenant");
  await expect(page.locator("#contextBadge")).toHaveText("LOCAL MODEL");

  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill("Discarded Tenant");
  await page.locator("#modalConfirmBtn").click();
  await page.locator("#discardEditBtn").click();
  await expect(page.getByRole("dialog")).toContainText("Discard draft");
  await page.locator("#modalConfirmBtn").click();
  await expect(page.locator("#tenantName")).toHaveText("E2E Tenant");
});

test("keeps the complete draft workflow operable in the 320px mobile action bar", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 800 });
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();

  const bar = page.locator("#mobileDraftBar");
  const title = page.locator("#mobileDraftTitle");
  const undo = page.locator("#mobileUndoBtn");
  const discard = page.locator("#mobileDiscardEditBtn");
  const save = page.locator("#mobileSaveEditBtn");
  await expect(bar).toBeHidden();

  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(bar).toBeVisible();
  await expect(title).toHaveText("Draft: 0 changes");
  await expect(undo).toBeVisible();
  await expect(discard).toBeVisible();
  await expect(save).toBeVisible();
  await expect(undo).toBeDisabled();
  await expect(save).toBeDisabled();

  const geometry = await bar.evaluate(element => {
    const rect = element.getBoundingClientRect();
    const buttons = [...element.querySelectorAll("button")].map(button => {
      const buttonRect = button.getBoundingClientRect();
      return { left: buttonRect.left, right: buttonRect.right, height: buttonRect.height };
    });
    return { left: rect.left, right: rect.right, viewport: innerWidth, buttons };
  });
  expect(geometry.left).toBeGreaterThanOrEqual(0);
  expect(geometry.right).toBeLessThanOrEqual(geometry.viewport);
  expect(geometry.buttons.every(button => button.left >= 0 && button.right <= geometry.viewport && button.height >= 38)).toBe(true);

  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill("Mobile Undo Tenant");
  await page.locator("#modalConfirmBtn").click();
  await expect(title).toHaveText("Draft: 1 change");
  await expect(undo).toBeEnabled();
  await expect(save).toBeEnabled();

  await undo.click();
  await expect(page.locator("#tenantName")).not.toHaveText("Mobile Undo Tenant");
  await expect(title).toHaveText("Draft: 0 changes");
  await expect(undo).toBeDisabled();
  await expect(save).toBeDisabled();

  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill("Mobile Discard Tenant");
  await page.locator("#modalConfirmBtn").click();
  await expect(title).toHaveText("Draft: 1 change");
  await discard.click();
  await expect(page.getByRole("dialog")).toContainText("Discard draft");
  await page.locator("#modalConfirmBtn").click();
  await expect(bar).toBeHidden();
  await expect(page.locator("#tenantName")).not.toHaveText("Mobile Discard Tenant");

  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(title).toHaveText("Draft: 0 changes");
  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill("Mobile Saved Tenant");
  await page.locator("#modalConfirmBtn").click();
  await expect(title).toHaveText("Draft: 1 change");
  await save.click();
  await expect(page.getByRole("dialog")).toContainText("Save changes");
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(bar).toBeHidden();

  await page.reload();
  await expect(page.locator("#tenantName")).toHaveText("Mobile Saved Tenant");
});

test("labels an editable copy of a file snapshot explicitly as SCENARIO", async ({ page }) => {
  await page.goto(`${appUrl}#/io`);

  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const download = await downloadPromise;
  const path = await download.path();
  expect(path).toBeTruthy();
  const project = JSON.parse(await readFile(path, "utf8"));

  await page.locator("#refreshInput").setInputFiles({
    name: "scenario-source.project.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(project), "utf8")
  });
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Review data state update" })).toBeVisible();
  await expect(page.locator("#modalConfirmBtn")).toBeEnabled();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  await expect(page.locator("#contextBadge")).toHaveText("FILE DATA STATE");
  await expect(page.locator("#contextBadge")).toHaveAttribute("data-context", "file");

  await page.locator("#editModeBtn").click();
  await expect(dialog.getByRole("heading", { name: "Create local scenario?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Create scenario" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  await expect(page.locator("#contextBadge")).toHaveText("SCENARIO");
  await expect(page.locator("#contextBadge")).toHaveAttribute("data-context", "scenario");
  await expect(page.locator("#tenantMode")).toHaveText("Scenario");
});

test("explains scenario changes with object diff, risk, and blast radius", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await page.locator('[data-view="matrix"]').click();

  const editableRoles = page.locator("[data-edit-role]");
  expect(await editableRoles.count()).toBeGreaterThan(0);
  await editableRoles.first().click();
  const permission = page.locator("[data-permission-select]").first();
  const selected = await permission.inputValue();
  const options = await permission.locator("option").evaluateAll(items => items.map(item => item.value));
  const replacement = options.find(value => value !== selected);
  expect(replacement).toBeTruthy();
  await permission.selectOption(replacement);
  await page.locator("#saveRoleBtn").click();

  await page.locator('[data-view="overview"]').click();
  await expect(page.locator('[data-action="scenario-details"]')).toBeVisible();
  await page.locator('[data-action="scenario-details"]').click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Scope of impact");
  await expect(dialog).toContainText("Object changes");
  await expect(dialog).toContainText("Before/after and risk rationale");
});

test("fully purges prior project revisions, legacy data, and local versions", async ({ page }) => {
  const secretTenant = "E2E Sensitive Tenant";
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill(secretTenant);
  await page.locator("#modalConfirmBtn").click();
  await page.locator("#saveEditBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();

  await page.locator("#quickSaveBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await page.locator('[data-view="audit"]').click();
  await page.locator('[data-action="purge-local-data"]').click();
  await page.locator("#purgeLocalDataConfirm").check();
  await page.locator("#purgeLocalDataPhrase").fill("DELETE LOCAL DATA");
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden({ timeout: 20_000 });
  await expect(page.locator("#tenantName")).toHaveText("New organization");

  const stored = await page.evaluate(async () => {
    const local = Object.keys(localStorage).sort().map(key => [key, localStorage.getItem(key)]);
    const database = await new Promise((resolve, reject) => {
      const request = indexedDB.open("defender-xdr-rbac-studio-projects", 1);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const indexed = await new Promise((resolve, reject) => {
      const transaction = database.transaction("project-records-v1", "readonly");
      const store = transaction.objectStore("project-records-v1");
      const keyRequest = store.getAllKeys(),valueRequest=store.getAll();
      transaction.oncomplete = () => resolve(keyRequest.result.map((key,index) => [String(key), String(valueRequest.result[index])]));
      transaction.onerror = () => reject(transaction.error);
    });
    database.close();
    return { local, indexed };
  });
  expect(JSON.stringify(stored)).not.toContain(secretTenant);
  expect(stored.local.some(([key]) => key.includes("snapshots"))).toBe(false);
  expect(stored.indexed.some(([key]) => key.includes(":version-repository:"))).toBe(false);
  expect(stored.indexed.some(([key]) => key.endsWith(":project-repository:slot:B"))).toBe(false);
  expect(stored.indexed.some(([key]) => key.endsWith(":project-repository:slot:A"))).toBe(true);
});

test("guards changed modal editors without losing their input", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill("Not yet applied");

  await page.locator("#closeModalBtn").click();
  await expect(page.getByRole("dialog")).toContainText("Entries not yet applied");
  await page.locator("#modalContinueBtn").click();
  await expect(page.locator("#projectTenantName")).toHaveValue("Not yet applied");

  await page.keyboard.press("Escape");
  await page.locator("#modalDiscardBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page.locator("#tenantName")).not.toHaveText("Not yet applied");

  await page.locator('[data-view="audit"]').click();
  await page.locator('[data-action="clean-start"]').click();
  await page.locator("#cleanProjectName").fill("Project not yet confirmed");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toContainText("Entries not yet applied");
  await page.locator("#modalContinueBtn").click();
  await expect(page.locator("#cleanProjectName")).toHaveValue("Project not yet confirmed");
  await page.keyboard.press("Escape");
  await page.locator("#modalDiscardBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
});

test("returns focus after Escape and keeps the mobile document within its viewport", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 760 });
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect(page.locator('[data-view="overview"] .nav-mobile-label')).toBeVisible();
  await expect(page.locator('[data-view="plan"] .nav-mobile-label')).toHaveText("Plan");
  await page.locator("#editModeBtn").focus();
  await page.locator("#editModeBtn").click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page.locator("#editModeBtn")).toBeFocused();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);
});

test("uses four mobile areas plus a keyboard-operable More menu while preserving leaf routes", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 760 });
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();

  const primary = page.locator('#navList [data-mobile-primary="true"]:visible');
  await expect(primary).toHaveCount(4);
  await expect(primary.locator(".nav-mobile-label")).toHaveText(["Overview", "Review", "Inventory", "Plan"]);
  await expect(page.locator("#navList > .mobile-nav-more > #mobileNavMoreBtn:visible")).toHaveText("More");
  await expect(page.locator("#navList button:visible")).toHaveCount(5);

  const more = page.locator("#mobileNavMoreBtn");
  await more.focus();
  await page.keyboard.press("ArrowDown");
  const menu = page.getByRole("menu", { name: "More areas" });
  await expect(menu).toBeVisible();
  await expect(more).toHaveAttribute("aria-expanded", "true");
  const graph = menu.getByRole("menuitem", { name: /Relationship graph/ });
  const evidence = menu.getByRole("menuitem", { name: /Versions and audit log.*Restore points and evidence/ });
  const data = menu.getByRole("menuitem", { name: /Data import and output.*Files, data states, and output formats/ });
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(more).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(menu).toBeVisible();
  await expect(graph).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(more).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(menu).toBeVisible();
  await expect(graph).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(evidence).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(data).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/#\/io$/);
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
  await expect(menu).toBeHidden();
  await expect(more).toHaveAttribute("aria-current", "location");

  await page.goBack();
  await expect(page).toHaveURL(/#\/overview$/);
  await expect(page.locator('[data-view="overview"]')).toHaveAttribute("aria-current", "page");

  await more.focus();
  await page.keyboard.press("ArrowUp");
  // The last entry is the appearance switch (the header toggle is hidden on phones).
  await expect(menu.getByRole("menuitemcheckbox", { name: /Dark appearance/u })).toBeFocused();
  await page.keyboard.press("ArrowUp");
  const entra = menu.locator('[data-nav-target="entra"]');
  await expect(entra).toBeFocused();
  await page.keyboard.press("ArrowUp");
  const scopes = menu.locator('[data-nav-target="scopes"]');
  await expect(scopes).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/#\/scopes$/);
  await expect(page.getByRole("heading", { level: 1, name: "Device scopes" })).toBeVisible();
  await expect(page.locator('[data-view="matrix"]')).toHaveAttribute("aria-current", "location");
  await expect(page.locator('[data-view="scopes"]')).toHaveAttribute("aria-current", "page");

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);
});

test("downloads a parseable versioned project envelope from the real browser", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const download = await downloadPromise;
  const path = await download.path();
  expect(path).toBeTruthy();
  const document = JSON.parse(await readFile(path, "utf8"));
  expect(document.kind).toBe("defender-rbac-project");
  expect(document.envelopeVersion).toBe(2);
  expect(document.project.roles.length).toBeGreaterThan(0);
});

test("boots the standalone offline artifact through HTTP without external runtime requests", async ({ page }) => {
  const externalRequests = [];
  page.on("request", request => {
    const url = new URL(request.url());
    if (url.hostname !== "127.0.0.1") externalRequests.push(request.url());
  });
  const response = await page.goto("/dist/defender-xdr-rbac-studio.html");
  expect(response).not.toBeNull();
  const headers = await response.headers();
  expect(headers["content-security-policy"]).toContain("connect-src 'none'");
  expect(headers["content-security-policy"]).toContain("frame-ancestors 'none'");
  expect(headers["x-frame-options"]).toBe("DENY");
  expect(headers["referrer-policy"]).toBe("no-referrer");
  expect(headers["permissions-policy"]).toContain("camera=()");
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();
  expect(externalRequests).toEqual([]);
});

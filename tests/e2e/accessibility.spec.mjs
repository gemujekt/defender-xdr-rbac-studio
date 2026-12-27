import AxeBuilder from "@axe-core/playwright";
import { waitForSettledUi } from "./settled-ui.mjs";
import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";
const views = ["overview", "matrix", "access", "plan", "graph", "scopes", "entra", "io", "audit", "manual"];
const visibleDialogControls = [
  "button:not([disabled]):visible",
  "input:not([disabled]):visible",
  "select:not([disabled]):visible",
  "textarea:not([disabled]):visible",
  "a[href]:visible"
].join(",");

async function expectNoHighImpactAxeViolations(page, state) {
  await waitForSettledUi(page);
  const result = await new AxeBuilder({ page }).analyze();
  const failures = result.violations
    .filter(item => ["serious", "critical"].includes(item.impact))
    .map(violation => ({
      state,
      id: violation.id,
      impact: violation.impact,
      nodes: violation.nodes.map(node => ({
        selector: node.target.join(" "),
        checks: [...node.any, ...node.all, ...node.none]
          .filter(check => check.data)
          .map(check => ({ id: check.id, message: check.message, data: check.data }))
      }))
    }));
  expect.soft(failures, `${state} must have no serious or critical axe violations`).toEqual([]);
}

async function activateWithKeyboard(page, control) {
  await control.focus();
  await expect(control).toBeFocused();
  await page.keyboard.press("Enter");
}

async function expectDialogFocusTrap(page, dialog) {
  await expect(dialog).toBeVisible();
  await expect.poll(() => dialog.evaluate(element => element.contains(document.activeElement))).toBe(true);

  const controls = dialog.locator(visibleDialogControls);
  const count = await controls.count();
  expect(count).toBeGreaterThanOrEqual(2);
  const first = controls.first();
  const last = controls.last();

  await first.focus();
  await page.keyboard.press("Shift+Tab");
  await expect(last).toBeFocused();

  await last.focus();
  await page.keyboard.press("Tab");
  await expect(first).toBeFocused();
}

async function dismissWithEscapeAndExpectFocusReturn(page, dialog, trigger) {
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();
}

async function enterEditModeWithKeyboard(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  const trigger = page.getByRole("button", { name: "Start editing mode" });
  await activateWithKeyboard(page, trigger);
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await activateWithKeyboard(page, dialog.getByRole("button", { name: "Activate editing" }));
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("button", { name: "Save draft" })).toBeVisible();
}

for (const theme of ["light", "dark"]) {
  test(`has no serious or critical axe violations across primary views in ${theme} mode`, async ({ page }) => {
    test.setTimeout(60_000);
    await page.addInitScript(() => {
      if (sessionStorage.getItem("rbac-e2e-storage-cleared") === "yes") return;
      localStorage.clear();
      sessionStorage.setItem("rbac-e2e-storage-cleared", "yes");
    });
    await page.goto("/dist/site/");
    await expect(page.locator("main h1").first()).toBeVisible();
    if (theme === "dark") await page.locator("#themeBtn").click();

    const failures = [];
    for (const view of views) {
      await page.locator(`[data-view="${view}"]`).click();
      await waitForSettledUi(page);
      const result = await new AxeBuilder({ page }).analyze();
      for (const violation of result.violations.filter(item => ["serious", "critical"].includes(item.impact))) {
        failures.push({
          view,
          id: violation.id,
          impact: violation.impact,
          nodes: violation.nodes.map(node => node.target.join(" "))
        });
      }
    }
    expect(failures).toEqual([]);
  });
}

test("accepts Evidence Health and Import Review with axe and keyboard in light mode", async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem("rbac-interaction-a11y-cleared") === "yes") return;
    localStorage.clear();
    sessionStorage.setItem("rbac-interaction-a11y-cleared", "yes");
  });
  await page.goto(appUrl);

  const evidenceTrigger = page.locator('[data-evidence-detail="schema"]');
  await activateWithKeyboard(page, evidenceTrigger);
  let dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Evidence quality: Schema" })).toBeVisible();
  await expectNoHighImpactAxeViolations(page, "Evidence Health modal in light mode");
  await expectDialogFocusTrap(page, dialog);
  await dismissWithEscapeAndExpectFocusReturn(page, dialog, evidenceTrigger);

  const ioNavigation = page.locator('[data-view="io"]');
  await activateWithKeyboard(page, ioNavigation);
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();

  const downloadPromise = page.waitForEvent("download");
  await activateWithKeyboard(page, page.locator('[data-action="export-json"]'));
  const download = await downloadPromise;
  const projectPath = await download.path();
  expect(projectPath).toBeTruthy();

  await enterEditModeWithKeyboard(page);
  const importTrigger = page.getByRole("button", { name: "Choose file", exact: true });
  // Entering edit mode closes the dialog, restores focus and fades in toasts; under
  // full parallel load that can still be settling when the trigger is focused.
  await waitForSettledUi(page);
  await expect(async () => {
    await importTrigger.focus();
    await expect(importTrigger).toBeFocused({ timeout: 1_000 });
  }).toPass({ timeout: 7_000 });
  await page.locator("#fileInput").setInputFiles(projectPath);

  dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expectNoHighImpactAxeViolations(page, "Import Review modal in light mode");
  await expectDialogFocusTrap(page, dialog);
  await dismissWithEscapeAndExpectFocusReturn(page, dialog, importTrigger);
});

test("accepts Scenario, Finding, Dirty Guard, and Recovery states with axe and keyboard in dark mode", async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem("rbac-interaction-a11y-cleared") === "yes") return;
    localStorage.clear();
    sessionStorage.setItem("rbac-interaction-a11y-cleared", "yes");
  });
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();

  await activateWithKeyboard(page, page.locator("#themeBtn"));
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await expect(page.locator("#saveState")).toContainText(/Saved/u);
  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

  await enterEditModeWithKeyboard(page);
  const scenarioTrigger = page.locator('[data-action="scenario-details"]');
  await activateWithKeyboard(page, scenarioTrigger);
  let dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Scenario impact" })).toBeVisible();
  await expectNoHighImpactAxeViolations(page, "Scenario Detail modal in dark mode");
  await expectDialogFocusTrap(page, dialog);
  await dismissWithEscapeAndExpectFocusReturn(page, dialog, scenarioTrigger);

  const findingTrigger = page.locator('[data-finding-origin="community-policy-pack"]').first().getByRole("button", { name: "Decide" });
  await activateWithKeyboard(page, findingTrigger);
  dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Decide on finding" })).toBeVisible();
  await expectNoHighImpactAxeViolations(page, "Finding Review modal in dark mode");
  await expectDialogFocusTrap(page, dialog);

  const actor = dialog.getByLabel("Reviewer identity ID");
  await actor.focus();
  await page.keyboard.type("axe-keyboard-reviewer");
  await page.keyboard.press("Escape");
  await expect(dialog.getByText("Entries not yet applied", { exact: true })).toBeVisible();
  await expect(dialog.locator("#modalContinueBtn")).toBeFocused();
  await expectNoHighImpactAxeViolations(page, "Dirty Guard in dark mode");
  await expectDialogFocusTrap(page, dialog);

  await activateWithKeyboard(page, dialog.locator("#modalContinueBtn"));
  await expect(actor).toHaveValue("axe-keyboard-reviewer");
  await expect.poll(() => dialog.evaluate(element => element.contains(document.activeElement))).toBe(true);

  await page.keyboard.press("Escape");
  await activateWithKeyboard(page, dialog.locator("#modalDiscardBtn"));
  await expect(dialog).toBeHidden();
  await expect(findingTrigger).toBeFocused();

  await page.evaluate(() => {
    localStorage.setItem("defender-rbac-studio-snapshots-v1", '{"corrupt":true');
  });
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

  const recoveryGate = page.getByRole("alert").filter({ hasText: "Local versions are damaged" });
  await expect(recoveryGate).toBeVisible();
  await expectNoHighImpactAxeViolations(page, "Snapshot Recovery Gate in dark mode");

  const recoveryTrigger = recoveryGate.getByRole("button", { name: "Reset version storage" });
  await expect(recoveryTrigger).toBeDisabled();
  const recoveryDownloadPromise = page.waitForEvent("download");
  await activateWithKeyboard(page, recoveryGate.getByRole("button", { name: "Export version raw data" }));
  await recoveryDownloadPromise;
  await expect(recoveryTrigger).toBeEnabled();
  await activateWithKeyboard(page, recoveryTrigger);
  dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Reset damaged version store?" })).toBeVisible();
  await expectNoHighImpactAxeViolations(page, "Snapshot Recovery confirmation in dark mode");
  await expectDialogFocusTrap(page, dialog);
  await dismissWithEscapeAndExpectFocusReturn(page, dialog, recoveryTrigger);
});

test("accepts role, filter, graph-search, migration, and branded inline-error states with axe and keyboard", async ({ page }) => {
  // Six full-page axe scans; about 10 s alone, far longer on a loaded runner.
  test.setTimeout(60_000);
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await enterEditModeWithKeyboard(page);

  const newRoleTrigger = page.locator('[data-action="new-role"]').first();
  await activateWithKeyboard(page, newRoleTrigger);
  const drawer = page.locator("#roleDrawer");
  await expect(drawer).toHaveClass(/open/);
  await expectNoHighImpactAxeViolations(page, "Role drawer");
  await expectDialogFocusTrap(page, drawer);
  await page.locator("#roleName").fill("");
  await activateWithKeyboard(page, page.locator("#saveRoleBtn"));
  await expect(page.locator("#roleName")).toHaveAttribute("aria-invalid", "true");
  await expect(page.locator("#roleName")).toBeFocused();
  await expectNoHighImpactAxeViolations(page, "Role drawer inline validation");
  await page.locator("#roleName").fill("A11y Interaction Role");
  await activateWithKeyboard(page, page.locator("#saveRoleBtn"));
  await expect(drawer).not.toHaveClass(/open/);
  await expect(drawer).toHaveAttribute("inert", "");

  await activateWithKeyboard(page, page.locator('[data-view="matrix"]'));
  const matrixFilter = page.locator("#matrixRoleFilter summary");
  await activateWithKeyboard(page, matrixFilter);
  await expect(page.locator("#matrixRoleFilter")).toHaveAttribute("open", "");
  await expectNoHighImpactAxeViolations(page, "Matrix role filter popover");
  await page.keyboard.press("Escape");
  await expect(page.locator("#matrixRoleFilter")).not.toHaveAttribute("open", "");
  await activateWithKeyboard(page, matrixFilter);
  await expect(page.locator("#matrixRoleFilter [data-multi-filter-search]")).toBeFocused();
  await activateWithKeyboard(page, page.locator("#matrixRoleFilter [data-multi-filter-apply]"));
  await expect(matrixFilter).toBeFocused();

  const hideEmpty = page.locator("#matrixHideEmpty");
  await hideEmpty.focus();
  await page.keyboard.press("Space");
  await expect(hideEmpty).toBeFocused();

  await activateWithKeyboard(page, page.locator('[data-view="graph"]'));
  const graphSearch = page.locator("#graphSearch");
  await graphSearch.focus();
  await page.keyboard.type("SOC");
  await expect(page.locator("#graphIndexResults")).toBeVisible();
  await expectNoHighImpactAxeViolations(page, "Graph search results");
  await page.keyboard.press("Escape");
  await expect(page.locator("#graphIndexResults")).toBeHidden();
  await page.waitForTimeout(250);

  const migrationTrigger = page.locator('[data-action="migration-plan"]').first();
  await activateWithKeyboard(page, migrationTrigger);
  let dialog = page.getByRole("dialog").filter({ has: page.getByRole("heading", { name: "Guided Unified RBAC migration" }) });
  await expect(dialog).toBeVisible();
  await expectNoHighImpactAxeViolations(page, "Guided migration dialog");
  await expectDialogFocusTrap(page, dialog);
  await dismissWithEscapeAndExpectFocusReturn(page, dialog, migrationTrigger);

  await activateWithKeyboard(page, page.locator('[data-view="io"]'));
  const appearanceTrigger = page.locator('[data-action="open-appearance"]');
  await activateWithKeyboard(page, appearanceTrigger);
  dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Configure appearance" })).toBeVisible();
  await page.locator("#appearanceLightAction").evaluate(input => {
    input.value = "#ffffff";
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
  await activateWithKeyboard(page, page.locator("#modalConfirmBtn"));
  await expect(page.locator("#appearanceLightAction")).toHaveAttribute("aria-invalid", "true");
  await expect(page.locator("#appearanceLightAction")).toBeFocused();
  await expectNoHighImpactAxeViolations(page, "Custom branding inline validation");
  await expectDialogFocusTrap(page, dialog);
});

test("starts destructive confirmations on the safe action and keeps reading dialogs at their top", async ({ page }) => {
  await page.addInitScript(() => { localStorage.clear(); sessionStorage.clear(); });
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill("Focus probe");
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();

  await page.locator("#discardEditBtn").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Discard draft?");
  // A stray Enter must not discard the draft.
  await expect(page.locator("#modalCancelBtn")).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(dialog).toBeHidden();
  await expect(page.locator("#tenantName")).toHaveText("Focus probe");
  await expect(page.locator("#discardEditBtn")).toBeFocused();
});

test("exposes the work-context sections as an accessible tab list with arrow-key navigation", async ({ page }) => {
  await page.addInitScript(() => { localStorage.clear(); sessionStorage.clear(); });
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#tenantSettingsBtn").click();
  const dialog = page.getByRole("dialog");
  const tablist = dialog.getByRole("tablist", { name: "Work context sections" });
  await expect(tablist).toBeVisible();
  const tabs = tablist.getByRole("tab");
  expect(await tabs.count()).toBeGreaterThanOrEqual(3);
  await expect(tabs.first()).toHaveAttribute("aria-selected", "true");
  await expect(tabs.nth(1)).toHaveAttribute("tabindex", "-1");
  const firstPanelId = await tabs.first().getAttribute("aria-controls");
  await expect(dialog.locator(`#${firstPanelId}`)).toHaveAttribute("role", "tabpanel");

  await tabs.first().focus();
  await page.keyboard.press("ArrowRight");
  await expect(tabs.nth(1)).toBeFocused();
  await expect(tabs.nth(1)).toHaveAttribute("aria-selected", "true");
  await expect(tabs.first()).toHaveAttribute("aria-selected", "false");
  await page.keyboard.press("End");
  await expect(tabs.last()).toBeFocused();
  await page.keyboard.press("Home");
  await expect(tabs.first()).toBeFocused();
  await page.keyboard.press("ArrowLeft");
  await expect(tabs.last()).toHaveAttribute("aria-selected", "true");
  await expectNoHighImpactAxeViolations(page, "work context dialog");
});

test("keeps the header save state readable and separate from stale data", async ({ page }) => {
  await page.addInitScript(() => { localStorage.clear(); sessionStorage.clear(); });
  await page.goto(`${appUrl}#/io`);
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
  // The demo snapshot was captured on Jul 20, 2026 and is stale by design.
  await page.locator("#refreshInput").setInputFiles("demo-data/02-nordlicht-werke-valid-tenant-snapshot.json");
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Review data state update");
  await expect(dialog.locator(".trust-freshness-detail")).toContainText("As of Jul 20, 2026");
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  // One compact statement for a read-only source: status and capture age.
  await expect(page.locator("#saveState")).toBeHidden();
  await expect(page.locator("#dataFreshness")).toBeVisible();
  await expect(page.locator("#dataFreshness")).toHaveText(/^Stale, captured \d+ days ago$/u);
  await expect(page.locator(".sync-state")).toHaveAttribute("data-tooltip", /^Data state captured on Jul 20, 2026/u);
  await expect(page.locator(".sync-state use")).not.toHaveAttribute("href", "#i-check");
  await waitForSettledUi(page);
  const contrast = await new AxeBuilder({ page }).include(".sync-state").withRules(["color-contrast"]).analyze();
  expect(contrast.violations).toEqual([]);
});

test("returns focus to the exact trigger when the view re-rendered behind the dialog and several controls share its action", async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem("rbac-focus-return-cleared") === "yes") return;
    localStorage.clear();
    sessionStorage.setItem("rbac-focus-return-cleared", "yes");
  });
  await page.goto(`${appUrl}#/io`);
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const projectPath = await (await downloadPromise).path();

  await enterEditModeWithKeyboard(page);
  // "Read file" precedes "Choose file"; both carry data-action="open-file".
  expect(await page.locator('#mainContent button[data-action="open-file"]').count()).toBeGreaterThan(1);
  const trigger = page.getByRole("button", { name: "Choose file", exact: true });
  await trigger.focus();
  await page.locator("#fileInput").setInputFiles(projectPath);
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();

  // Stand-in for an asynchronous re-render while the dialog is open: every
  // control of the view is replaced by an equivalent new node.
  await page.evaluate(() => {
    const main = document.querySelector("#mainContent");
    main.replaceChildren(...[...main.childNodes].map(node => node.cloneNode(true)));
  });
  await dismissWithEscapeAndExpectFocusReturn(page, dialog, trigger);
});

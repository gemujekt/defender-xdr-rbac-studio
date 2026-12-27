import { expect, test } from "@playwright/test";

// Regression tests for the wording and hierarchy fixes of UI wave B
// (UX-16, UX-19, UX-20, UX-22, UX-32).
const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
});

async function booted(page) {
  await expect.poll(() => page.evaluate(() => window.DefenderRbacStartupGuard?.booted === true)).toBe(true);
}

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
}

test("names demo data on first start and leads to own data", async ({ page }) => {
  await page.goto(appUrl);
  await booted(page);
  const notice = page.locator("[data-demo-notice]");
  await expect(notice).toBeVisible();
  await expect(notice.getByRole("heading", { name: "You are viewing the demo model “Contoso-Demo”" })).toBeVisible();
  await expect(notice).toContainText("unrelated to any real tenant");

  await notice.getByRole("button", { name: "Import your own data" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
  // Pure navigation: the single edit-mode entry stays in the header.
  await expect(page.locator("#editSessionActions")).toBeHidden();

  await page.locator('[data-view="overview"]').click();
  await page.locator("[data-demo-notice]").getByRole("button", { name: "Open quick start" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "User manual" })).toBeVisible();

  await page.locator('[data-view="overview"]').click();
  await page.locator("[data-demo-notice]").getByRole("button", { name: "Hide notice" }).click();
  await expect(page.locator("[data-demo-notice]")).toHaveCount(0);
  await page.locator('[data-view="matrix"]').click();
  await page.locator('[data-view="overview"]').click();
  await expect(page.locator("[data-demo-notice]")).toHaveCount(0);
});

test("summarises the draft in the save dialog without implementation details", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await booted(page);
  await enterEditMode(page);
  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill("Polished organization");
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();

  await page.locator("#saveEditBtn").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Save changes?");
  const impact = dialog.locator("[data-save-impact]");
  await expect(impact).toBeVisible();
  await expect(impact).toContainText("The Microsoft tenant is not changed.");
  await expect(impact).toHaveClass(/\binfo\b/u);
  await expect(dialog).not.toContainText("checksum");
  await expect(dialog.getByRole("button", { name: "Open change plan" })).toBeVisible();

  await dialog.getByRole("button", { name: "Open change plan" }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page.getByRole("heading", { level: 1, name: "Change plan" })).toBeVisible();
});

test("warns in the save dialog when the draft removes objects", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await booted(page);
  await enterEditMode(page);
  await page.locator('[data-view="audit"]').click();
  await page.locator('[data-action="clean-start"]').first().click();
  const cleanDialog = page.getByRole("dialog");
  await cleanDialog.locator("#cleanStartConfirm").check();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();

  await page.locator("#saveEditBtn").click();
  const impact = page.getByRole("dialog").locator("[data-save-impact]");
  await expect(impact).toHaveAttribute("data-save-risk", "critical");
  await expect(impact).toHaveClass(/\bwarn\b/u);
  await expect(impact).toContainText(/The draft removes [\d,]+ objects?\. Review the change plan before saving\./u);
});

test("describes finding evidence in words and explains how to decide", async ({ page }) => {
  await page.goto(appUrl);
  await booted(page);
  const worklist = page.getByRole("region", { name: "Findings worklist" });
  const finding = worklist.locator('[data-finding-origin="built-in-analysis"]').first();
  await expect(finding).toContainText(/\d+ evidence items?/u);
  await expect(finding).not.toContainText("Evidence:");
  await finding.getByRole("button", { name: "Details" }).click();
  const dialog = page.getByRole("dialog");
  const evidence = dialog.locator("[data-finding-evidence] .finding-evidence-row").first();
  await expect(evidence).toBeVisible();
  // The readable label must not be the raw JSON pointer; the pointer stays as a code line.
  await expect(evidence.locator(".finding-evidence-label")).not.toHaveText(/^\//u);
  await expect(evidence.locator(".finding-evidence-pointer")).toHaveText(/^\//u);
  await expect(dialog.locator("[data-finding-decision-hint]")).toContainText("To decide, start editing mode with “Edit” in the header.");
  await expect(dialog.getByRole("button", { name: /^Copy .* exactly$/u }).filter({ hasText: /^Technical keyword/u })).toHaveCount(0);
});

test("puts cause and correction editor before the diagnostics for broken JSON", async ({ page }) => {
  await page.goto(`${appUrl}#/io`);
  await expect(page.locator("main h1").first()).toBeVisible();
  await booted(page);
  await enterEditMode(page);
  await page.locator("#fileInput").setInputFiles({ name: "broken.json", mimeType: "application/json", buffer: Buffer.from('{"kind": "defender-rbac-project",\n  "roles": [1, 2,,]\n}') });
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Correct data import");
  await expect(dialog.locator(".section-label", { hasText: /^Data trust$/u })).toHaveCount(0);
  const editorSummary = dialog.locator("#importCorrectionEditor > summary");
  await expect(editorSummary).toHaveText("Open JSON in correction editor");
  await expect(editorSummary).toHaveClass(/\bprimary\b/u);
  const order = await dialog.evaluate(root => {
    const position = element => element ? [...root.querySelectorAll("*")].indexOf(element) : -1;
    return {
      notice: position(root.querySelector(".notice.error")),
      editor: position(root.querySelector("#importCorrectionEditor")),
      guidance: position(root.querySelector(".import-guidance")),
      diagnostics: position(root.querySelector("#importDiagnosticList"))
    };
  });
  expect(order.notice).toBeGreaterThanOrEqual(0);
  expect(order.editor).toBeGreaterThan(order.notice);
  expect(order.guidance).toBeGreaterThan(order.editor);
  expect(order.diagnostics).toBeGreaterThan(order.guidance);
  await expect(dialog.locator("#importDiagnosticSeverity option[value=\"info\"]")).toHaveText("Notices");
  await editorSummary.click();
  await expect(editorSummary).not.toHaveClass(/\bprimary\b/u);
});

test("keeps storage internals out of the purge dialog and offers a backup first", async ({ page }) => {
  await page.goto(`${appUrl}#/audit`);
  await booted(page);
  await page.locator('[data-action="purge-local-data"]').click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalCopy, .modal-copy").first()).toContainText("The project, local versions, and backup copies in this browser are permanently removed");
  const technical = dialog.locator("details.technical-details");
  await expect(technical).not.toHaveAttribute("open", /.*/u);
  await expect(technical.getByText(/storage-v2/u)).toBeHidden();
  const downloadPromise = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Back up project as file first" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toMatch(/^defender-rbac-.+\.json$/u);
  await expect(dialog.locator("#purgeBackupStatus")).toContainText("Saved as");
  await expect(dialog).toBeVisible();
});

test("keeps the tenant pill inside its box and clear of the save state at every desktop width", async ({ page }) => {
  for (const width of [1024, 1180, 1280, 1440, 1920]) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto(appUrl);
    await booted(page);
    const layout = await page.evaluate(() => {
      const pill = document.querySelector("#tenantSettingsBtn").getBoundingClientRect();
      const syncState = document.querySelector(".sync-state");
      const spill = [...document.querySelectorAll("#tenantSettingsBtn > *")]
        .filter(child => child.getClientRects().length)
        .map(child => child.getBoundingClientRect())
        .filter(rect => rect.width > 0 && (rect.right > pill.right + 0.5 || rect.left < pill.left - 0.5)).length;
      const sync = syncState.getClientRects().length ? syncState.getBoundingClientRect() : null;
      return { spill, gap: sync ? Math.round(sync.left - pill.right) : null };
    });
    expect(layout.spill, `pill content spills at ${width}px`).toBe(0);
    if (layout.gap !== null) expect(layout.gap, `pill overlaps save state at ${width}px`).toBeGreaterThanOrEqual(0);
  }
});

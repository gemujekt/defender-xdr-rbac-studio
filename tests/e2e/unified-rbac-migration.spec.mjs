import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
});

async function exportProject(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const download = await downloadPromise;
  const path = await download.path();
  expect(path).toBeTruthy();
  return JSON.parse(await readFile(path, "utf8"));
}

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
}

test("guides an observed Entra role through explicit mapping, review gates, export, and rollback", async ({ page }) => {
  await page.goto(appUrl);
  const envelope = await exportProject(page);
  const principalId = envelope.project.principals[0].id;
  envelope.exportedAt = new Date().toISOString();
  envelope.project.importedEntraRoles = [{
    id: "e2e-security-reader-observation",
    externalId: "e2e-directory-role-instance",
    templateId: "5d6b6bb7-de71-4623-b4af-96380a352509",
    displayName: "Security Reader",
    category: "Security",
    effect: "Additive Entra test observation",
    permissions: { "sec.data.basic": "read" },
    assignments: [{
      id: "e2e-entra-assignment",
      name: "E2E direct assignment",
      kind: "direct",
      principalIds: [principalId],
      directoryScopeId: "/",
      appScopeId: null,
      startDateTime: null,
      endDateTime: null
    }],
    unknownResourceActions: []
  }];

  await enterEditMode(page);
  await page.locator("#fileInput").setInputFiles({
    name: "e2e-unified-rbac-migration.project.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(envelope), "utf8")
  });
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(page.locator("#modalConfirmBtn")).toBeEnabled();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator('[data-view="graph"]').click();
  const migrationStatus = page.getByRole("region", { name: "Unified RBAC migration status" });
  await expect(migrationStatus).toContainText("0 of 1 observed Entra source roles explicitly mapped");
  await migrationStatus.getByRole("button", { name: "Open plan and gaps" }).click();
  await expect(dialog.getByRole("heading", { name: "Guided Unified RBAC migration" })).toBeVisible();
  await expect(dialog).toContainText("Read-only plan, no execution");
  await expect(dialog).toContainText("Security Reader");
  await expect(dialog).toContainText("The local Unified RBAC target role is missing.");
  await expect(dialog.getByText("End the additive Entra effect externally", { exact: true })).toBeVisible();

  await dialog.getByRole("button", { name: "Plan local target" }).click();
  await expect(page.locator("#roleDrawer")).toHaveClass(/open/);
  await expect(page.locator("#drawerSubtitle")).toContainText("Custom role");
  await page.locator("#closeDrawerBtn").click();
  await expect(page.locator("#roleDrawer")).not.toHaveClass(/open/);

  await page.locator('[data-view="graph"]').click();
  await page.locator('[data-action="migration-plan"]').first().click();
  await expect(dialog.getByRole("heading", { name: "Guided Unified RBAC migration" })).toBeVisible();
  await expect(dialog).toContainText("Review required");
  await expect(dialog).toContainText(/Target: Security Reader/);

  await dialog.getByText("Show rollback plan", { exact: true }).click();
  await expect(dialog).toContainText("Only an authorized external person can undo changes in the Microsoft tenant.");
  await expect(dialog).toContainText("Stop further external removals of assignments immediately.");

  const downloadPromise = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Export complete plan as JSON" }).click();
  const download = await downloadPromise;
  const path = await download.path();
  expect(path).toBeTruthy();
  const plan = JSON.parse(await readFile(path, "utf8"));
  expect(plan.kind).toBe("unified-rbac-migration-plan");
  expect(plan.mode).toBe("read-only-plan");
  expect(plan.tenantWriteAvailable).toBe(false);
  expect(plan.summary.candidateCount).toBe(1);
  expect(plan.summary.mappedCount).toBe(1);
  expect(plan.rollbackPlan.executable).toBe(false);
  expect(plan.activationSequence.every(step => step.executable === false)).toBe(true);
  expect(plan.exportContract.containsTenantMutation).toBe(false);
});

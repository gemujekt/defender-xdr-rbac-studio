import { readFile } from "node:fs/promises";

import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

import { IMPORT_FILE_MAX_BYTES } from "../../src/application/import-text-assessment.mjs";
import { exporterOrphanId, exporterShapedSnapshot, exporterUserId } from "../exporter-shaped-snapshot.mjs";
import { waitForSettledUi } from "./settled-ui.mjs";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.goto(appUrl);
});

const fileOf = (snapshot, name = "snapshot.json") => ({
  name,
  mimeType: "application/json",
  buffer: Buffer.from(typeof snapshot === "string" ? snapshot : JSON.stringify(snapshot), "utf8")
});

async function openProtectedImport(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.getByRole("button", { name: "Start editing mode" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Activate editing" }).click();
  await expect(dialog).toBeHidden();
  await page.locator('[data-view="io"]').click();
  return dialog;
}

async function applyToDraftAndSave(page) {
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Apply to draft" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  await page.getByRole("button", { name: "Save draft" }).click();
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
}

async function exportProject(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  return readFile(await (await downloadPromise).path(), "utf8");
}

test("explains a wrong checksum and lists the one error before all warnings", async ({ page }) => {
  const dialog = await openProtectedImport(page);
  const snapshot = exporterShapedSnapshot({ orphans: 35 });
  snapshot.contentHash = `sha256:${"f".repeat(64)}`;
  await page.locator("#fileInput").setInputFiles(fileOf(snapshot));

  await expect(dialog.getByRole("heading", { name: "Correct data import" })).toBeVisible();
  await expect(dialog.getByRole("alert").first()).toContainText(
    /The content does not match the checksum in the file\. A total of \d+ diagnostics are listed further below\. The current data state remained unchanged\./u
  );
  const guidance = dialog.locator(".import-guidance");
  await expect(guidance).toContainText("If the file was edited after the export, use the unedited file.");
  await expect(guidance).toContainText("Export-DefenderRbacSnapshot.ps1 of version 0.4.1 or older");
  await expect(guidance).toContainText("Download the current scripts and export again.");
  await expect(guidance).not.toContainText("Do not bypass integrity");
  // Editing cannot repair a checksum, so the dialog does not suggest it.
  await expect(dialog.locator("#importCorrectionEditor")).toHaveCount(0);
  await expect(dialog).not.toContainText("Correction editor not available");

  const rows = dialog.locator("[data-import-diagnostic]");
  expect(await rows.count()).toBeGreaterThan(35);
  await expect(rows.first()).toContainText("content-hash.mismatch");
  const severities = await rows.evaluateAll(items => items.map(item => item.dataset.severity));
  expect(severities.lastIndexOf("error")).toBeLessThan(severities.indexOf("warning"));
  await expect(dialog.getByRole("button", { name: "Apply to draft" })).toHaveCount(0);
});

test("reports directly assigned users but not every imported group member", async ({ page }) => {
  const dialog = await openProtectedImport(page);
  await page.locator("#fileInput").setInputFiles(fileOf(exporterShapedSnapshot({ membershipRows: 200, directUsers: [3] })));
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await applyToDraftAndSave(page);
  await page.locator('[data-view="overview"]').click();
  const worklist = page.locator("[data-assurance-finding-worklist]");
  await expect(worklist).toContainText("Direct user assignment");
  await expect(worklist).toContainText("Synthetic User 3");
  await expect(worklist).not.toContainText("Synthetic User 5");
});

test("replaces the demo model when a data state of a real tenant is refreshed", async ({ page }) => {
  // The README sends every new user this way: open the application, refresh.
  const dialog = page.getByRole("dialog");
  await page.locator('[data-view="io"]').click();
  await page.locator("#refreshInput").setInputFiles(fileOf(exporterShapedSnapshot({ orphans: 1 })));
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();
  await expect(dialog.getByRole("heading", { name: "Review data state update" })).toBeVisible();
  await expect(dialog).toContainText("Tenant switch without data mixing");
  await expect(dialog.getByText("Safely retained", { exact: true }).locator("xpath=following-sibling::*[1]")).toHaveText("0");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  await expect(page.locator("#contextBadge")).toHaveText("FILE DATA STATE");

  await page.locator('[data-view="access"]').click();
  await expect(page.locator("#effectivePrincipalCount")).toContainText("7 results");
  await expect(page.locator("main")).not.toContainText("Anna Berger");

  // The same tenant again: partial data must not remove what is already known.
  await page.locator('[data-view="io"]').click();
  await page.locator("#refreshInput").setInputFiles(fileOf(exporterShapedSnapshot({ orphans: 1, directUsers: [900] }), "second.json"));
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();
  await expect(dialog.getByRole("heading", { name: "Review data state update" })).toBeVisible();
  await expect(dialog).not.toContainText("Tenant switch without data mixing");
});

test("keeps the diagnostics of a badly damaged file searchable without rendering all of them", async ({ page }) => {
  const dialog = await openProtectedImport(page);
  const snapshot = exporterShapedSnapshot({ orphans: 2_000 });
  snapshot.contentHash = `sha256:${"f".repeat(64)}`;
  await page.locator("#fileInput").setInputFiles(fileOf(snapshot));

  await expect(dialog.getByRole("heading", { name: "Correct data import" })).toBeVisible();
  await expect(dialog.locator("[data-import-diagnostic]")).toHaveCount(500);
  await expect(dialog.locator("#importDiagnosticStatus")).toContainText("Narrow the search or download the diagnostic report");
  await dialog.locator("#importDiagnosticSearch").fill(exporterOrphanId(1_999));
  await expect(dialog.locator("[data-import-diagnostic]")).toHaveCount(1);
});

test("names the actual limit for files, data values and assignment targets that are too many", async ({ page }) => {
  test.setTimeout(90_000);
  const dialog = await openProtectedImport(page);
  const limitLabel = `${IMPORT_FILE_MAX_BYTES / 1024 / 1024} MB`;
  await expect(page.locator("#dropZone")).toContainText(`maximum ${limitLabel}`);

  await page.locator("#fileInput").setInputFiles(fileOf(" ".repeat(IMPORT_FILE_MAX_BYTES + 1)));
  await expect(dialog.getByRole("alert").first()).toContainText(`The data import accepts at most ${limitLabel}`);
  await expect(dialog.locator(".import-guidance")).toContainText("-AnalysisProfile Core");
  await dialog.locator("#modalConfirmBtn").click();

  await page.locator("#fileInput").setInputFiles(fileOf(`{"kind":"defender-rbac-tenant-snapshot","data":[${"0,".repeat(1_000_000)}0]}`));
  await expect(dialog.getByRole("alert").first()).toContainText("The file contains more than 1,000,000 data values.");
  await expect(dialog.locator(".import-guidance")).not.toContainText("Correct JSON structure");
  await dialog.locator("#modalConfirmBtn").click();

  await page.locator("#fileInput").setInputFiles(fileOf(exporterShapedSnapshot({ membershipRows: 20_001, uniqueMembers: 20_001 })));
  await expect(dialog.getByRole("alert").first()).toContainText("A project holds at most 20,000.", { timeout: 20_000 });
  await expect(dialog.getByRole("button", { name: "Apply to draft" })).toHaveCount(0);
});

test("imports, marks and refreshes a partial snapshot with orphaned assignments", async ({ page }) => {
  const dialog = await openProtectedImport(page);
  const snapshot = exporterShapedSnapshot({ orphans: 35 });
  await page.locator("#fileInput").setInputFiles(fileOf(snapshot));

  await expect(dialog.getByRole("heading", { name: "Prepare data import" })).toBeVisible();
  await expect(dialog.locator("[data-recovery-principal]")).toHaveCount(35);
  await expect(dialog).toContainText("accepts them in one step");
  await dialog.locator('[data-recovery-principal="3"]').selectOption("placeholder-user");
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();

  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(dialog.locator('[data-feature-readiness="identity-resolution"]')).toContainText("35 assignment targets are marked as unresolved");
  // Both groups have membership evidence; a missing object is not a group without evidence.
  await expect(dialog.locator('[data-feature-readiness="effective-access"]')).not.toContainText("Complete membership evidence is missing");
  await applyToDraftAndSave(page);

  await page.locator('[data-view="access"]').click();
  await page.locator("#effectiveAccessSearch").fill("missing object");
  await expect(page.locator("#effectivePrincipalCount")).toContainText("35 results");
  await page.locator(`[data-effective-principal="${exporterOrphanId(0)}"]`).click();
  await expect(page.locator(".effective-identity-meta")).toContainText("Missing object");
  await expect(page.locator(".effective-identity-meta")).toContainText("Not found in Microsoft Entra ID, assumed type: Group");
  await waitForSettledUi(page);
  const axe = await new AxeBuilder({ page }).analyze();
  expect(axe.violations.filter(item => ["serious", "critical"].includes(item.impact))).toEqual([]);

  await page.locator("#refreshInput").setInputFiles(fileOf(snapshot, "refresh.json"));
  await expect(dialog.getByRole("heading", { name: "Prepare data import" })).toBeVisible();
  await expect(dialog.locator('[data-recovery-principal="3"]')).toHaveValue("placeholder-user");
  await expect(dialog.locator('[data-recovery-principal="4"]')).toHaveValue("placeholder-group");
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();
  await expect(dialog.getByText("Changed", { exact: true }).locator("xpath=following-sibling::*[1]")).toHaveText("0");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });

  const exported = JSON.parse(await exportProject(page));
  const placeholders = exported.project.principals.filter(principal => principal.unresolved === true);
  expect(placeholders).toHaveLength(35);
  expect(placeholders.filter(principal => principal.type === "user").map(principal => principal.externalId)).toEqual([exporterOrphanId(3)]);
});

test("offers thousands of existing targets for orphaned assignments only in the opened list", async ({ page }) => {
  test.setTimeout(90_000);
  const dialog = await openProtectedImport(page);
  const snapshot = exporterShapedSnapshot({ membershipRows: 2_000, uniqueMembers: 1_000, orphans: 35 });
  await page.locator("#fileInput").setInputFiles(fileOf(snapshot));
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();
  await applyToDraftAndSave(page);

  await page.locator("#refreshInput").setInputFiles(fileOf(snapshot, "refresh.json"));
  await expect(dialog.getByRole("heading", { name: "Prepare data import" })).toBeVisible();
  const last = dialog.locator('[data-recovery-principal="34"]');
  await expect(last.locator("option")).toHaveCount(3);
  await last.focus();
  await expect(last.locator("option")).toHaveCount(3 + 1_005);
  await last.selectOption(`existing:${exporterUserId(7)}`);
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });

  const exported = JSON.parse(await exportProject(page));
  const mapped = exported.project.roles.flatMap(role => role.assignments).find(assignment => assignment.name === "Orphaned assignment 34");
  expect(mapped.principalIds).toEqual([exporterUserId(7)]);
});

test("keeps two directory objects with the same display name apart on import and refresh", async ({ page }) => {
  const dialog = await openProtectedImport(page);
  // Regular and admin account of one person, each with its own assignment.
  const snapshot = exporterShapedSnapshot({ directUsers: [0, 1], displayNames: { 0: "Anna Berger", 1: "Anna Berger" } });
  await page.locator("#fileInput").setInputFiles(fileOf(snapshot));
  await applyToDraftAndSave(page);

  await page.locator("#refreshInput").setInputFiles(fileOf(snapshot, "refresh.json"));
  await expect(dialog.getByRole("heading", { name: "Review data state update" })).toBeVisible();
  await expect(dialog.getByText("Conflicts", { exact: true }).locator("xpath=following-sibling::*[1]")).toHaveText("0");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });

  const exported = JSON.parse(await exportProject(page));
  const directTargets = exported.project.roles.flatMap(role => role.assignments).flatMap(assignment => assignment.principalIds);
  expect(directTargets).toEqual(expect.arrayContaining([exporterUserId(0), exporterUserId(1)]));
  const accounts = exported.project.principals.filter(principal => principal.displayName === "Anna Berger");
  expect(accounts.map(principal => principal.upn).sort()).toEqual(["synthetic.user.0@contoso.example", "synthetic.user.1@contoso.example"]);
});

test("keeps group membership evidence when an exported project is read in again", async ({ page }) => {
  const dialog = await openProtectedImport(page);
  await page.locator("#fileInput").setInputFiles(fileOf(exporterShapedSnapshot()));
  await applyToDraftAndSave(page);
  const firstText = await exportProject(page);

  await openProtectedImport(page);
  await page.locator("#fileInput").setInputFiles(fileOf(firstText, "project.json"));
  await dialog.getByLabel("Create new local project from this file").check();
  await applyToDraftAndSave(page);
  const second = JSON.parse(await exportProject(page));
  expect(second.project.graphImports.evidence).toEqual(JSON.parse(firstText).project.graphImports.evidence);
  expect(second.project.graphImports.evidence.transitiveMemberships).toHaveLength(8);
});

test("imports, saves, reloads and refreshes a data state with 27,000 group membership rows", async ({ page }) => {
  test.setTimeout(120_000);
  const dialog = await openProtectedImport(page);
  const text = JSON.stringify(exporterShapedSnapshot({ membershipRows: 27_000, uniqueMembers: 19_000 }));
  expect(Buffer.byteLength(text)).toBeGreaterThan(18 * 1024 * 1024);
  const startedAt = Date.now();
  await page.locator("#fileInput").setInputFiles(fileOf(text));
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible({ timeout: 20_000 });
  expect(Date.now() - startedAt).toBeLessThan(15_000);
  await applyToDraftAndSave(page);

  await page.locator('[data-view="overview"]').click();
  await expect(page.locator("[data-assurance-finding-worklist] > [data-finding-id]")).toHaveCount(50);
  await page.getByRole("button", { name: "Next findings" }).click();
  await expect(page.locator("#overviewFindingsPageStatus")).toContainText("Findings 51 to 68 of 68");
  await expect(page.locator("[data-assurance-finding-worklist] .overview-finding-index").first()).toHaveText("51");

  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect(page.locator("#saveState")).toContainText("Saved");
  await page.locator('[data-view="access"]').click();
  await expect(page.locator("#effectivePrincipalCount")).toContainText("19068 results");

  await page.locator("#refreshInput").setInputFiles(fileOf(text, "refresh.json"));
  await expect(dialog.getByRole("heading", { name: "Review data state update" })).toBeVisible({ timeout: 20_000 });
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 30_000 });
  await expect(page.locator("#toastRegion")).not.toContainText("Saving in the browser failed");

  const exported = await exportProject(page);
  expect(Buffer.byteLength(exported)).toBeLessThan(IMPORT_FILE_MAX_BYTES);
});

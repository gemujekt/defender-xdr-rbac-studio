import { readFile } from "node:fs/promises";

import AxeBuilder from "@axe-core/playwright";
import { waitForSettledUi } from "./settled-ui.mjs";
import { expect, test } from "@playwright/test";

import { withRecomputedTenantSnapshotContentHash } from "../../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const appUrl = "/dist/site/";
const projectFixture = new URL("../../demo-data/01-nordlicht-werke-demo-project.json", import.meta.url);
const snapshotFixture = new URL("../../demo-data/02-nordlicht-werke-valid-tenant-snapshot.json", import.meta.url);

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.getByRole("button", { name: "Start editing mode" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Activate editing" }).click();
  await expect(dialog).toBeHidden();
  await page.locator('[data-view="io"]').click();
});

async function exportProject(page) {
  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const download = await downloadPromise;
  return JSON.parse(await readFile(await download.path(), "utf8"));
}

async function saveDraft(page) {
  const dialog = page.getByRole("dialog");
  await page.getByRole("button", { name: "Save draft" }).click();
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  await page.locator('[data-view="io"]').click();
}

test("offers diagnostics, search, download, and an in-app retry for malformed JSON", async ({ page }) => {
  const validText = await readFile(projectFixture, "utf8");
  const malformedText = validText.replace(/\s*\}\s*$/u, ",\n}");
  await page.locator("#fileInput").setInputFiles({
    name: "project-with-json-error.json",
    mimeType: "application/json",
    buffer: Buffer.from(malformedText, "utf8")
  });

  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Correct data import" })).toBeVisible();
  await expect(dialog.getByText("What you can do next", { exact: true })).toBeVisible();
  await expect(dialog.locator("#importCorrectionText")).toHaveValue(malformedText);
  await dialog.locator("#importDiagnosticSearch").fill("json");
  await expect(dialog.locator("#importDiagnosticStatus")).toContainText("1 of 1 diagnostic visible");

  await waitForSettledUi(page);
  const axeResult = await new AxeBuilder({ page }).analyze();
  expect(axeResult.violations.filter(item => ["serious", "critical"].includes(item.impact))).toEqual([]);

  const reportDownload = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Download diagnostic report" }).click();
  const report = JSON.parse(await readFile(await (await reportDownload).path(), "utf8"));
  expect(report.kind).toBe("defender-rbac-import-diagnostic");
  expect(report.counts.error).toBe(1);
  expect(report.diagnostics[0].phase).toBe("parse");
  expect(report).not.toHaveProperty("document");

  await dialog.locator("#importCorrectionEditor").evaluate(element => { element.open = true; });
  await dialog.locator("#importCorrectionText").evaluate((element, value) => {
    element.value = value;
    element.dispatchEvent(new Event("input", { bubbles: true }));
  }, validText);
  await dialog.getByRole("button", { name: "Check changed file again" }).click();
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  // The project belongs to another tenant than the demo model.
  await expect(dialog.getByLabel("Create new local project from this file")).toBeChecked();
  await expect(dialog.getByLabel("Add file to the existing local project")).toBeDisabled();
});

test("repairs an unusable CSV directly in the same self-service flow", async ({ page }) => {
  const invalidCsv = "Role Name,Permissions\n";
  const correctedCsv = "Role Name,Permissions\nSelf Service Analyst,Security data basics (read)\n";
  await page.locator("#fileInput").setInputFiles({
    name: "role-export.csv",
    mimeType: "text/csv",
    buffer: Buffer.from(invalidCsv, "utf8")
  });

  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Correct data import" })).toBeVisible();
  await expect(dialog).toContainText("Correct CSV columns");
  await expect(dialog.getByText("Open CSV in correction editor", { exact: true })).toBeVisible();
  await dialog.locator("#importCorrectionEditor").evaluate(element => { element.open = true; });
  await dialog.locator("#importCorrectionText").fill(correctedCsv);
  await dialog.getByRole("button", { name: "Check changed file again" }).click();
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(dialog.getByText("New", { exact: true }).locator("xpath=following-sibling::*[1]")).toHaveText("1");
});

test("rescues usable records from a hash-invalid snapshot only as an untrusted local project", async ({ page }) => {
  const snapshot = JSON.parse(await readFile(snapshotFixture, "utf8"));
  snapshot.contentHash = `sha256:${"f".repeat(64)}`;
  await page.locator("#fileInput").setInputFiles({
    name: "snapshot-with-wrong-checksum.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(snapshot), "utf8")
  });

  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Correct data import" })).toBeVisible();
  await expect(dialog).toContainText("Update the export scripts");
  await dialog.getByRole("button", { name: "Review local data recovery" }).click();
  await expect(dialog.getByRole("heading", { name: "Confirm local data recovery" })).toBeVisible();
  await dialog.locator("#localImportRescueConfirm").check();
  await dialog.getByRole("button", { name: "Prepare local working copy" }).click();

  await expect(dialog.getByRole("heading", { name: "Prepare data import" })).toBeVisible();
  await expect(dialog).toContainText("local-rescue-working-copy");
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(dialog.getByText("Not met", { exact: true }).first()).toBeVisible();
  await expect(dialog.getByLabel("Create new local project from this file")).toBeChecked();
  await dialog.getByRole("button", { name: "Apply to draft" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });

  await saveDraft(page);
  const exported = await exportProject(page);
  expect(exported.project.roles).toHaveLength(snapshot.data.defenderRoleDefinitions.length);
  expect(exported.project.importRecovery.mode).toBe("local-rescue");
  expect(exported.project.importRecovery.securityBoundary).toEqual({
    tenantWrite: false,
    deletionAuthority: false,
    originalTrustNotInherited: true
  });
  expect(exported.project.sync.trust.integrity.valid).toBe(false);
  expect(exported.project.sync.trust.authority.deletionAuthoritative).toBe(false);
});

test("keeps orphan assignments and unresolved scopes visible for explicit self-service decisions", async ({ page }) => {
  const snapshot = JSON.parse(await readFile(snapshotFixture, "utf8"));
  snapshot.status = "partial";
  snapshot.publishedAt = null;
  const missingRoleDefinitionId = snapshot.data.defenderRoleDefinitions[0].payload.id;
  const missingScopeId = snapshot.data.defenderCustomAppScopes[0].payload.id;
  const affectedAssignmentId = snapshot.data.defenderRoleAssignments.find(item => item.payload.roleDefinitionId === missingRoleDefinitionId).payload.id;
  snapshot.data.defenderRoleDefinitions = snapshot.data.defenderRoleDefinitions.filter(item => item.payload.id !== missingRoleDefinitionId);
  snapshot.data.defenderCustomAppScopes = snapshot.data.defenderCustomAppScopes.filter(item => item.payload.id !== missingScopeId);
  const recoverable = withRecomputedTenantSnapshotContentHash(snapshot);

  await page.locator("#fileInput").setInputFiles({
    name: "snapshot-with-orphan-assignments.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(recoverable), "utf8")
  });

  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Prepare data import" })).toBeVisible();
  await expect(dialog.locator("[data-recovery-role]")).toHaveCount(1);
  await expect(dialog.locator("[data-recovery-scope]")).toHaveCount(1);
  await expect(dialog).toContainText(missingRoleDefinitionId);
  await expect(dialog).toContainText(missingScopeId);
  await dialog.locator('[data-recovery-role="0"]').selectOption("placeholder");
  await dialog.locator('[data-recovery-scope="0"]').selectOption("source:endpoint");
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await dialog.getByRole("button", { name: "Apply to draft" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });

  await saveDraft(page);
  const exported = await exportProject(page);
  const placeholder = exported.project.roles.find(role => role.missingRoleDefinitionId === missingRoleDefinitionId);
  expect(placeholder).toBeTruthy();
  expect(placeholder.unresolvedDefinition).toBe(true);
  expect(placeholder.resolutionDecision).toBe("accepted-placeholder");
  const assignment = placeholder.assignments.find(item => item.externalId === affectedAssignmentId);
  expect(assignment).toBeTruthy();
  expect(assignment.reviewRequired).toBe(false);
  expect(assignment.roleResolutionReviewed).toBe(true);
  expect(assignment.scopeResolutionReviewed).toBe(true);
  expect(assignment.dataSources).toContain("endpoint");
  expect(assignment.manualScopeMappings).toEqual(expect.arrayContaining([
    expect.objectContaining({ scopeId: missingScopeId, action: "map-data-source", targetId: "endpoint" })
  ]));
});

test("names an unsupported file format and the concrete cause instead of internal contract codes", async ({ page }) => {
  await page.locator("#fileInput").setInputFiles({ name: "foreign.json", mimeType: "application/json", buffer: Buffer.from('{"hello":"world"}') });
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Correct data import");
  await expect(dialog.locator("#modalCopy")).toHaveText("foreign.json, data format: not recognized");
  await expect(dialog.locator(".notice.error").first()).toContainText("This file has an unsupported format.");
  await expect(dialog.locator("#modalCopy")).not.toContainText("unclassified");

  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await page.locator("#fileInput").setInputFiles({ name: "broken.json", mimeType: "application/json", buffer: Buffer.from('{\n  "roles": [1,\n}') });
  await expect(dialog.locator("#modalTitle")).toHaveText("Correct data import");
  await expect(dialog.locator(".notice.error").first()).toContainText(/The file is not valid JSON \(line \d+, column \d+\)/u);
  await expect(dialog.locator("#importDiagnosticList")).toContainText("code json.parse");
});

test("keeps the import review dialog the same size when the import target is switched", async ({ page }) => {
  // Merging the CSV into the demo project lists retained objects (wide workspace);
  // replacing lists none. The dialog must not shrink under the pointer when the
  // target is switched, or the footer buttons move away from where the user clicks.
  await page.locator("#fileInput").setInputFiles("demo-data/04-nordlicht-werke-portal-export.csv");
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Review data import");
  await expect(dialog.locator('[name="importMode"][value="merge"]')).toBeChecked();
  await waitForSettledUi(page);
  const mergeWidth = (await dialog.boundingBox()).width;

  await dialog.locator('[name="importMode"][value="replace"]').check();
  await expect(dialog.locator('[name="importMode"][value="replace"]')).toBeChecked();
  await waitForSettledUi(page);
  expect((await dialog.boundingBox()).width).toBe(mergeWidth);

  await dialog.locator('[name="importMode"][value="merge"]').check();
  await expect(dialog.locator('[name="importMode"][value="merge"]')).toBeChecked();
  await waitForSettledUi(page);
  expect((await dialog.boundingBox()).width).toBe(mergeWidth);
});

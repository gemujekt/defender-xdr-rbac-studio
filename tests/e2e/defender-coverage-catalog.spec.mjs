import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

// Permission names as Microsoft Learn lists them on 27 December 2026, one earlier
// local name, and two entries that must not be imported as grants.
const permissionCell = [
  "Security data basics (read)",
  "Response (manage)",
  "Automation rules (read)",
  "Playbooks (manage)",
  "Integrations (read)",
  "Execute hard actions (manage)",
  "Approve soft actions (manage)",
  "Email & collaboration content: Emails associated with alerts (read)",
  "Quarantined emails (read)",
  "Data retention policies (read)",
  "Incident response settings (manage)"
].join("\n");

const csv = "Role name,Role description,Permissions included in the role,Assignment name,Assigned users or user groups,Assigned data sources\n"
  + `Coverage Probe,"Synthetic role for the catalog coverage test","${permissionCell}",Probe assignment,SG-Coverage-Probe,"Microsoft Threat Intelligence; Microsoft Sentinel"\n`;

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.getByRole("button", { name: "Start editing mode" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Activate editing" }).click();
  await expect(page.getByRole("button", { name: "Save draft" })).toBeVisible();
}

async function saveDraft(page) {
  await page.getByRole("button", { name: "Save draft" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Save changes?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
}

test("imports the current Microsoft permission and data-source names without inventing grants", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
  await enterEditMode(page);
  await page.locator("#fileInput").setInputFiles({
    name: "coverage-probe.csv",
    mimeType: "text/csv",
    buffer: Buffer.from(csv, "utf8")
  });

  const review = page.getByRole("dialog");
  await expect(review.getByRole("heading", { name: "Prepare data import" })).toBeVisible();
  await expect(review.locator("[data-recovery-action]")).toHaveCount(2);
  await review.getByRole("button", { name: "Apply corrections and continue" }).click();
  await expect(review.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await review.getByRole("button", { name: "Apply to draft" }).click();
  await expect(review).toBeHidden({ timeout: 20_000 });
  await saveDraft(page);

  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const download = await downloadPromise;
  const exported = JSON.parse(await readFile(await download.path(), "utf8"));
  const project = exported.project ?? exported;
  const role = project.roles.find(item => item.name === "Coverage Probe");
  expect(role, "the imported role must be part of the exported project").toBeTruthy();

  expect(role.permissions).toEqual({
    "sec.data.basic": "read",
    "sec.response": "manage",
    "sec.automation.rules": "read",
    "sec.playbooks": "manage",
    "sec.integrations": "read",
    "sec.actions.hard": "manage",
    "sec.approve.soft": "manage",
    "raw.email.alertContent": "read",
    "raw.email.quarantineContent": "read"
  });
  expect(role.unknownResourceActions).toEqual(["Data retention policies (read)", "Incident response settings (manage)"]);
  expect(role.assignments).toHaveLength(1);
  expect([...role.assignments[0].dataSources].sort()).toEqual(["sentinel", "threatIntelligence"]);
});

test("shows the automation permissions and the Microsoft Threat Intelligence data source in the matrix", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="matrix"]').click();
  const matrix = page.locator("#mainContent");
  // The matrix header shows the short catalog names.
  for (const label of ["Automation rules", "Playbooks", "Integrations", "Query actions", "Soft actions", "Hard actions", "Approve soft", "Approve hard"]) {
    await expect(matrix.getByText(label, { exact: true }).first()).toBeAttached();
  }
  await page.locator("#matrixWorkloadFilter").click();
  await expect(page.getByText("Microsoft Threat Intelligence", { exact: true }).first()).toBeVisible();
});

test("names the date of the built-in catalog, also for a project that began with an older one", async ({ page }) => {
  await page.addInitScript(() => Object.defineProperty(globalThis, "indexedDB", { value: undefined, configurable: true }));
  await page.goto("/dist/site/#/io");
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
  const downloaded = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const project = JSON.parse(await readFile(await (await downloaded).path(), "utf8")).project;
  project.meta.catalogDate = "2026-08-04";
  await page.evaluate(value => { localStorage.clear(); localStorage.setItem("defender-rbac-studio-v1", JSON.stringify(value)); }, project);
  await page.goto("/dist/site/#/entra");
  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect(page.locator("#catalogStatus")).toHaveText("Permission catalog from Microsoft Learn, as of Dec 27, 2026. Changes stay local.");
  await page.locator("#tenantSettingsBtn").click();
  const context = page.getByRole("dialog");
  await expect(context.locator(".detail-row").filter({ hasText: "Permission catalog" })).toContainText("Microsoft Learn, Dec 27, 2026");
  await expect(context.locator(".detail-row").filter({ hasText: "Catalog when the project began" })).toContainText("Aug 4, 2026");
});

import { readFile } from "node:fs/promises";

import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

import {
  activeEntraAssignment,
  entraRoleDefinitions,
  entraRoleIds,
  exporterGroupId,
  exporterOrphanId,
  exporterShapedSnapshot,
  exporterUserId,
  extendExporterSnapshot
} from "../exporter-shaped-snapshot.mjs";
import { waitForSettledUi } from "./settled-ui.mjs";

const appUrl = "/dist/site/";
const hour = 3_600_000;
const at = offset => new Date(Date.now() + offset).toISOString();

test.beforeEach(async ({ page }) => {
  await page.goto(appUrl);
});

const fileOf = (value, name = "snapshot.json") => ({
  name,
  mimeType: "application/json",
  buffer: Buffer.from(typeof value === "string" ? value : JSON.stringify(value), "utf8")
});

// Permanent, activated and eligible assignments as Microsoft Graph lists them.
const permanent = activeEntraAssignment({ id: "y-permanent-1", principalId: exporterUserId(1), roleDefinitionId: entraRoleIds.securityAdministrator });
const activated = activeEntraAssignment({ id: "y-activated-1", principalId: exporterUserId(2), roleDefinitionId: entraRoleIds.securityAdministrator, assignmentType: "Activated", startDateTime: at(-hour), endDateTime: at(7 * hour) });
const eligible = { id: "e-eligible-1", principalId: exporterUserId(3), roleDefinitionId: entraRoleIds.securityReader, directoryScopeId: "/", appScopeId: null, memberType: "Direct", startDateTime: at(-hour), endDateTime: null, roleEligibilityScheduleId: "e-eligible-1" };

const entraCollections = (active, eligibleInstances = [eligible]) => ({
  entraRoleDefinitions,
  entraRoleAssignments: active.map(item => item.assignment),
  pimActiveInstances: active.map(item => item.instance),
  pimEligibleInstances: eligibleInstances
});
const entraSnapshot = ({ active = [permanent, activated], eligibleInstances, base = {}, ...options } = {}) =>
  extendExporterSnapshot(exporterShapedSnapshot(base), { collections: entraCollections(active, eligibleInstances), ...options });

async function reviewRefresh(page, snapshot, name = "refresh.json") {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
  await page.locator("#refreshInput").setInputFiles(fileOf(snapshot, name));
  const dialog = page.getByRole("dialog");
  const corrections = dialog.getByRole("button", { name: "Apply corrections and continue" });
  const review = dialog.getByRole("heading", { name: "Review data state update" });
  await expect(corrections.or(review)).toBeVisible();
  if (await corrections.isVisible()) await corrections.click();
  await expect(review).toBeVisible();
  return dialog;
}

async function refresh(page, snapshot, name) {
  const dialog = await reviewRefresh(page, snapshot, name);
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
}

async function startScenario(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Create scenario" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
}

async function openAccess(page, principalId) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="access"]').click();
  await page.locator("#effectiveAccessSearch").fill(principalId);
  await expect(page.locator("#effectivePrincipalCount")).toContainText("1 result");
  await page.locator(`[data-effective-principal="${principalId}"]`).click();
  await expect(page.locator(".effective-identity-meta")).toContainText(principalId);
  return page.locator(".effective-path");
}

async function exportProject(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
  const downloaded = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  return readFile(await (await downloaded).path(), "utf8");
}

// Starts the application with a project that an earlier version stored.
async function seedStoredProject(page, project) {
  await page.evaluate(async () => {
    for (const { name } of await indexedDB.databases()) await new Promise(resolve => { const request = indexedDB.deleteDatabase(name); request.onsuccess = request.onerror = request.onblocked = resolve; });
  });
  await page.addInitScript(value => {
    if (sessionStorage.getItem("seeded")) return;
    sessionStorage.setItem("seeded", "yes");
    localStorage.clear();
    localStorage.setItem("defender-rbac-studio-v1", JSON.stringify(value));
  }, project);
  await page.goto("about:blank");
  await page.goto(appUrl);
  await expect(page.locator("#editModeBtn")).toContainText("Scenario");
}

const count = (dialog, label) => dialog.getByText(label, { exact: true }).locator("xpath=following-sibling::*[1]").first();

test("shows one access path for an assignment that Graph lists as role assignment and as PIM instance", async ({ page }) => {
  const dialog = await reviewRefresh(page, entraSnapshot());
  // Two active and one eligible assignment, not five records.
  await expect(dialog.locator('[data-feature-readiness="role-inventory"]')).toContainText("3 relevant role definitions and 5 assignments were imported from complete sources.");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });

  const paths = await openAccess(page, exporterUserId(1));
  const direct = paths.filter({ hasText: "Security Administrator" });
  await expect(direct).toHaveCount(1);
  await expect(direct).toContainText("Security Administrator › Direct assignment");
  await expect(direct).toContainText("y-permanent-1, Direct assignment");
  await expect(direct).toContainText("Active");

  await openAccess(page, exporterUserId(2));
  const pim = paths.filter({ hasText: "Security Administrator" });
  await expect(pim).toHaveCount(1);
  await expect(pim).toContainText("y-activated-1, PIM assignment, active");

  await openAccess(page, exporterUserId(3));
  await expect(paths.filter({ hasText: "Security Reader" })).toContainText("PIM assignment, eligible");
  // Assignments of Defender roles come from Unified RBAC, not from this application.
  await expect(paths.filter({ hasText: "SOC Incident Responder" }).first()).toContainText("Unified RBAC assignment");

  const { project } = JSON.parse(await exportProject(page));
  const assignments = project.importedEntraRoles.find(role => role.externalId === entraRoleIds.securityAdministrator).assignments;
  expect(assignments.map(item => [item.id, item.externalId, item.kind, item.startDateTime, item.endDateTime])).toEqual([
    ["y-permanent-1", "y-permanent-1", "direct", null, null],
    ["y-activated-1", "y-activated-1", "pim-active", activated.instance.startDateTime, activated.instance.endDateTime]
  ]);
  // Both source records stay available as evidence.
  expect(assignments[1].sourceRecord.payload.assignmentType).toBeUndefined();
  expect(assignments[1].scheduleInstance.payload.assignmentType).toBe("Activated");
  expect(assignments[1].scheduleInstance.sourceKind).toBe("graph-pim");

  // The state stays usable: second refresh, scenario, reading the export again.
  await refresh(page, entraSnapshot(), "second.json");
  const exported = await exportProject(page);
  await startScenario(page);
  await page.locator('[data-view="io"]').click();
  await page.locator("#fileInput").setInputFiles(fileOf(exported, "project.json"));
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
});

test("joins the published Graph fixtures of role assignments and PIM instances", async ({ page }) => {
  const fixture = async name => JSON.parse(await readFile(new URL(`../../fixtures/graph/${name}.json`, import.meta.url), "utf8")).value;
  const snapshot = extendExporterSnapshot(exporterShapedSnapshot(), {
    collections: {
      entraRoleDefinitions: await fixture("entra-role-definitions"),
      entraRoleAssignments: await fixture("entra-role-assignments"),
      pimActiveInstances: await fixture("pim-role-assignment-schedule-instances"),
      pimEligibleInstances: []
    }
  });
  for (const payload of await fixture("directory-principals")) snapshot.data.principals.push({ capturedAt: snapshot.capturedAt, payload, rawRef: "", sourceId: payload.id, sourceKind: "graph-entra" });
  await refresh(page, extendExporterSnapshot(snapshot));
  const group = await openAccess(page, "44444444-4444-4444-8444-444444444444");
  await expect(group).toHaveCount(1);
  await expect(group).toContainText("Security Reader › Direct assignment");
  await expect(group).toContainText("Direct assignment, active");
  // The activation of the fixture ended on 1 July 2026.
  const user = await openAccess(page, "55555555-5555-4555-8555-555555555555");
  await expect(user).toHaveCount(1);
  await expect(user).toContainText("Security Administrator › Activated");
  await expect(user).toContainText("Direct assignment, inactive");
});

test("keeps PIM instances with a repeated ID apart without changing the source ID", async ({ page }) => {
  // The same ID for another assignment target is not the same assignment.
  const other = { ...activated.instance, id: "y-permanent-1", roleAssignmentOriginId: "y-permanent-1" };
  const collections = entraCollections([permanent]);
  collections.pimActiveInstances.push({ ...other, id: "y-other-2" });
  collections.pimEligibleInstances = [{ ...eligible, id: "y-permanent-1" }];
  await refresh(page, extendExporterSnapshot(exporterShapedSnapshot(), { collections }));
  const { project } = JSON.parse(await exportProject(page));
  const assignments = project.importedEntraRoles.flatMap(role => role.assignments);
  expect(assignments.map(item => [item.id, item.externalId, item.kind])).toEqual([
    ["y-permanent-1", "y-permanent-1", "pim-eligible"],
    ["direct-y-permanent-1", "y-permanent-1", "direct"],
    ["y-other-2", "y-other-2", "pim-active"]
  ]);
});

test("ends assignments that a complete newer data state does not contain", async ({ page }) => {
  await refresh(page, entraSnapshot({ active: [permanent] }));
  await expect((await openAccess(page, exporterUserId(1))).filter({ hasText: "Security Administrator" })).toHaveCount(1);

  // Without PIM data nothing proves that the assignment ended.
  const withoutPim = extendExporterSnapshot(exporterShapedSnapshot(), { collections: { entraRoleDefinitions, entraRoleAssignments: [] } });
  let dialog = await reviewRefresh(page, withoutPim, "without-pim.json");
  await expect(dialog.locator("#importReviewRows")).toContainText("Security Administrator");
  await expect(count(dialog, "Safely retained")).toHaveText("2");
  await dialog.getByRole("button", { name: "Cancel" }).click();

  // Orphaned assignments leave only the directory source partial; the
  // assignment sources themselves are complete.
  dialog = await reviewRefresh(page, entraSnapshot({ active: [], base: { orphans: 1 } }), "ended.json");
  await expect(count(dialog, "Safely retained")).toHaveText("0");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  await expect((await openAccess(page, exporterUserId(1))).filter({ hasText: "Security Administrator" })).toHaveCount(0);
  await expect((await openAccess(page, exporterUserId(3))).filter({ hasText: "Security Reader" })).toHaveCount(1);
});

test("names the evidence that a smaller export would remove and asks for confirmation", async ({ page }) => {
  await refresh(page, entraSnapshot({ eligibleInstances: [{ ...eligible, roleDefinitionId: entraRoleIds.securityAdministrator }] }));

  const smaller = extendExporterSnapshot(exporterShapedSnapshot(), {
    collections: { entraRoleDefinitions, entraRoleAssignments: [permanent.assignment] },
    change: snapshot => {
      snapshot.data.groupMemberships = [];
      snapshot.sources.find(source => source.id === "entra-groups").collections = ["principals"];
    }
  });
  const dialog = await reviewRefresh(page, smaller, "smaller.json");
  const warning = dialog.locator("[data-reduced-evidence]");
  await expect(warning).toContainText("This file contains less than the current data state.");
  await expect(warning).toContainText("Active PIM assignments: not contained in the file, 2 affected records in the current data state");
  await expect(warning).toContainText("PIM eligibilities: not contained in the file, 1 affected record in the current data state");
  await expect(warning).toContainText("Group memberships: not contained in the file, 8 affected records in the current data state");
  await expect(warning).not.toContainText("Entra role assignments:");
  await expect(warning).toContainText("For every Entra role in the file, the file replaces all stored assignments. It also replaces all stored group memberships.");
  await expect(warning).toContainText("Entra roles that are not in the file keep their assignments.");
  await expect(dialog.locator('[data-feature-readiness="role-inventory"]')).toContainText("were imported. Not contained in the file: Active PIM assignments, PIM eligibilities.");

  const update = dialog.getByRole("button", { name: "Update data state" });
  await expect(update).toBeDisabled();
  await dialog.getByRole("button", { name: "Please confirm the possible loss of evidence first" }).click();
  await expect(dialog.locator("#importReducedEvidenceConfirm")).toBeFocused();
  await waitForSettledUi(page);
  const axe = await new AxeBuilder({ page }).analyze();
  expect(axe.violations.filter(item => ["serious", "critical"].includes(item.impact))).toEqual([]);
  await dialog.locator("#importReducedEvidenceConfirm").check();
  await update.click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });

  // The same scope again has nothing more to lose.
  const again = await reviewRefresh(page, smaller, "smaller-again.json");
  await expect(again.locator("[data-reduced-evidence]")).toHaveCount(0);
});

test("reports no change for the same content captured later and stores the new time", async ({ page }) => {
  const first = at(-2 * hour), second = at(-hour);
  await refresh(page, entraSnapshot({ base: { capturedAt: first, directUsers: [1] } }));
  const dialog = await reviewRefresh(page, entraSnapshot({ base: { capturedAt: second, directUsers: [1] } }), "later.json");
  await expect(count(dialog, "Changed")).toHaveText("0");
  await expect(count(dialog, "New")).toHaveText("0");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  const { project } = JSON.parse(await exportProject(page));
  for (const entity of [...project.roles, ...project.importedEntraRoles, ...project.principals]) expect(entity.sourceRecord.capturedAt).toBe(second);
  expect(project.roles.flatMap(role => role.assignments).every(item => item.provenance.capturedAt === second)).toBe(true);
});

test("does not offer to add the file of another tenant to the current project", async ({ page }) => {
  const otherTenant = extendExporterSnapshot(exporterShapedSnapshot(), {
    change: snapshot => { snapshot.tenant = { id: "77777777-7777-4777-8777-777777777777", displayName: "Fabrikam", verifiedDomains: ["fabrikam.example"] }; }
  });
  const dialog = page.getByRole("dialog");
  const merge = dialog.getByLabel("Add file to the existing local project");

  // The demo model is another tenant as well.
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.getByRole("button", { name: "Start editing mode" }).click();
  await dialog.getByRole("button", { name: "Activate editing" }).click();
  await page.locator('[data-view="io"]').click();
  await page.locator("#fileInput").setInputFiles(fileOf(exporterShapedSnapshot()));
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(merge).toBeDisabled();
  await dialog.getByRole("button", { name: "Apply to draft" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });

  await page.locator("#fileInput").setInputFiles(fileOf(otherTenant, "fabrikam.json"));
  await expect(dialog.getByLabel("Create new local project from this file")).toBeChecked();
  await expect(merge).toBeDisabled();
  await expect(dialog.locator("#importMergeReason")).toHaveText(
    "Not available: The file belongs to the tenant “Fabrikam” (77777777-7777-4777-8777-777777777777), the current project to “Offline Contoso” (11111111-1111-4111-8111-111111111111). Data of different tenants is not mixed."
  );
  await dialog.getByRole("button", { name: "Cancel" }).click();
  if (await dialog.getByRole("button", { name: /Discard/u }).isVisible()) await dialog.getByRole("button", { name: /Discard/u }).click();

  await page.locator("#fileInput").setInputFiles(fileOf(exporterShapedSnapshot(), "same-tenant.json"));
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(merge).toBeEnabled();
});

const machines = [
  { id: "m1", computerDnsName: "srv-1.contoso.example", rbacGroupId: 7, rbacGroupName: "Servers 7" },
  { id: "m2", computerDnsName: "srv-2.contoso.example", rbacGroupId: 8, rbacGroupName: "Servers 8" }
];
const deviceSnapshot = () => extendExporterSnapshot(exporterShapedSnapshot(), { collections: { devices: machines } });

test("claims nothing about settings of device groups that only the machine inventory names", async ({ page }) => {
  test.setTimeout(60_000);
  const unknown = "Not in this data state";
  await refresh(page, deviceSnapshot());

  await page.locator('[data-view="scopes"]').click();
  const row = page.locator("[data-scope-row]").first();
  await expect(row).toContainText("Servers 7");
  await expect(row.getByText(unknown)).toHaveCount(4);
  await expect(page.locator("[data-observed-device-groups]")).toContainText("2 device scopes are known only from the machine inventory.");
  const main = page.locator("main");
  for (const claim of ["without a restricting Entra access group", "No access group", "Rank 0", "null", "catch-all group for ungrouped devices", "Remediation in all folders"]) {
    await expect(main).not.toContainText(claim);
  }
  await waitForSettledUi(page);
  const axe = await new AxeBuilder({ page }).analyze();
  expect(axe.violations.filter(item => ["serious", "critical"].includes(item.impact))).toEqual([]);
  await row.getByRole("button", { name: "View Servers 7" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator(".device-detail-summary")).toContainText(/Rank\s*Not in this data state/u);
  await expect(dialog).not.toContainText("Catch-all rule");
  await expect(dialog).not.toContainText("No access group");
  await dialog.locator("#modalConfirmBtn").click();

  await page.locator('[data-view="overview"]').click();
  await expect(main).not.toContainText("Device scope without access group");
  // Neither a gap nor protection is documented.
  await expect(main).not.toContainText("Protected");
  await expect(main).toContainText("Access groups of 2 device scopes: Not in this data state");

  await page.locator('[data-view="scopes"]').click();
  const csvDownload = page.waitForEvent("download");
  await page.locator('[data-action="export-scopes-csv"]').click();
  const csv = await readFile(await (await csvDownload).path(), "utf8");
  expect(csv.split(/\r?\n/u).find(line => line.includes("Servers 7")).split(unknown)).toHaveLength(5);

  await page.locator('[data-view="io"]').click();
  const reportDownload = page.waitForEvent("download");
  await page.locator('[data-action="export-md"]').first().click();
  const report = await readFile(await (await reportDownload).path(), "utf8");
  expect(report.split("\n").find(line => line.includes("| Servers 7 |"))).toBe(`| ${unknown} | Servers 7 | 1 | ${unknown} | ${unknown} | ${unknown} |`);
  expect(report).not.toContain("Device scope without access group");

  // Second refresh, scenario, saved edit, export and reading it again.
  const second = await reviewRefresh(page, deviceSnapshot(), "second.json");
  await expect(count(second, "Changed")).toHaveText("0");
  await second.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  const exported = await exportProject(page);
  const groups = JSON.parse(exported).project.deviceGroups;
  expect(groups.map(group => [group.rank, group.remediation, group.evidenceKind])).toEqual([[null, undefined, "device-observation"], [null, undefined, "device-observation"]]);

  await startScenario(page);
  await page.locator('[data-view="scopes"]').click();
  await page.getByRole("button", { name: "Edit Servers 7" }).first().click();
  await dialog.locator("#deviceGroupDescription").fill("Reviewed");
  await dialog.getByRole("button", { name: "Apply", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(row.getByText(unknown)).toHaveCount(4);
  await page.getByRole("button", { name: "Edit Servers 7" }).first().click();
  await dialog.locator("#deviceGroupRank").fill("3");
  await dialog.getByRole("button", { name: "Apply", exact: true }).click();
  await expect(dialog).toContainText("Select the remediation level of the device scope.");
  await dialog.locator("#deviceGroupRemediation").selectOption("Full remediation");
  await dialog.getByRole("button", { name: "Apply", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(main).toContainText("1 device scope without a restricting Entra access group.");

  await page.locator('[data-view="io"]').click();
  await page.locator("#fileInput").setInputFiles(fileOf(exported, "project.json"));
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await dialog.getByLabel("Create new local project from this file").check();
  await dialog.getByRole("button", { name: "Apply to draft" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  await page.locator('[data-view="scopes"]').click();
  await expect(page.locator("[data-scope-row]")).toHaveCount(2);
  await expect(row.getByText(unknown)).toHaveCount(4);
});

test("refuses an import whose result could not be saved and names the reason", async ({ page }) => {
  await refresh(page, entraSnapshot());
  const invalid = structuredClone(activated);
  invalid.instance.endDateTime = "not a time";
  // The schema of the exporter does not check this field, the project does.
  const dialog = await reviewRefresh(page, entraSnapshot({ active: [permanent, invalid] }), "invalid.json");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog.locator(".field-error")).toHaveText('The imported data would not form a valid data state. “/importedEntraRoles/1/assignments/1/endDateTime” must match format "date-time". The data state remained unchanged.');
  await expect(dialog.locator("#importBackupFileContinue")).toHaveCount(0);
  await dialog.getByRole("button", { name: "Cancel" }).click();
  // The earlier state is intact and a valid file is accepted.
  await refresh(page, entraSnapshot(), "valid.json");
});

test("offers the backup file when the current state cannot become a restore point", async ({ page }) => {
  await refresh(page, entraSnapshot());
  const { project } = JSON.parse(await exportProject(page));
  // A state as an earlier version could have stored it.
  project.importedEntraRoles[0].assignments[0].endDateTime = "not a time";
  await seedStoredProject(page, project);

  const dialog = page.getByRole("dialog");
  await page.locator("#editModeBtn").click();
  await dialog.getByRole("button", { name: "Create scenario" }).click();
  await expect(dialog.locator(".field-error")).toHaveText('The required restore point could not be saved and verified. “/importedEntraRoles/0/assignments/0/endDateTime” must match format "date-time". The scenario was not created.');
  await expect(dialog.locator("#importBackupFileContinue")).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel" }).click();

  const review = await reviewRefresh(page, entraSnapshot(), "again.json");
  await review.getByRole("button", { name: "Update data state" }).click();
  const saved = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Save current state as JSON file and continue" }).click();
  expect((await saved).suggestedFilename()).toMatch(/^defender-rbac-backup-before-import-offline-contoso-/u);
  await expect(dialog).toBeHidden({ timeout: 20_000 });
});

test("keeps a state usable that version 0.4.1 stored with repeated assignment IDs and rank 0", async ({ page }) => {
  const devices = extendExporterSnapshot(entraSnapshot({ active: [permanent] }), { collections: { devices: machines } });
  await refresh(page, devices);
  const { project } = JSON.parse(await exportProject(page));
  const role = project.importedEntraRoles.find(item => item.externalId === entraRoleIds.securityAdministrator);
  role.assignments.push({ ...role.assignments[0], kind: "pim-active", name: "Assigned" });
  for (const group of project.deviceGroups) Object.assign(group, { rank: 0, remediation: "Semi - approval required for all folders" });
  await seedStoredProject(page, project);

  const paths = (await openAccess(page, exporterUserId(1))).filter({ hasText: "Security Administrator" });
  await expect(paths).toHaveCount(2);
  await page.locator('[data-view="scopes"]').click();
  await expect(page.locator("main")).not.toContainText("Remediation in all folders");
  await refresh(page, devices, "again.json");
  await openAccess(page, exporterUserId(1));
  await expect(paths).toHaveCount(1);
  await startScenario(page);
});

test("accepts two tenant roles with the same name on every refresh", async ({ page }) => {
  const twins = () => extendExporterSnapshot(exporterShapedSnapshot(), {
    change: snapshot => {
      const twin = structuredClone(snapshot.data.defenderRoleDefinitions[0]);
      twin.sourceId = twin.payload.id = "33333333-3333-4333-8333-333333333333";
      snapshot.data.defenderRoleDefinitions.push(twin);
      snapshot.data.defenderRoleAssignments[1].payload.roleDefinitionId = twin.payload.id;
    }
  });
  await refresh(page, twins());
  const dialog = await reviewRefresh(page, twins(), "again.json");
  await expect(count(dialog, "Conflicts")).toHaveText("0");
  await expect(count(dialog, "Changed")).toHaveText("0");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  await startScenario(page);
});

test("names the header button that a read-only data state really offers", async ({ page }) => {
  await refresh(page, exporterShapedSnapshot());
  await page.locator('[data-view="io"]').click();
  const card = page.locator("#ioFileImport");
  await expect(card).toContainText("Choose “Scenario” in the header to create an editable copy of this data state.");
  await expect(card).not.toContainText("“Edit”");
  await card.getByRole("button", { name: "Go to the “Scenario” button" }).click();
  await expect(page.locator("#editModeBtn")).toBeFocused();
  await page.locator('[data-view="plan"]').click();
  await expect(page.getByRole("button", { name: "Go to the “Scenario” button" })).toBeVisible();
});

test("does not count service principals and Entra catalog actions as gaps", async ({ page }) => {
  const collections = entraCollections([]);
  const servicePrincipal = { "@odata.type": "#microsoft.graph.servicePrincipal", id: exporterOrphanId(1), displayName: "Automation" };
  const snapshot = extendExporterSnapshot(exporterShapedSnapshot(), {
    collections,
    change: value => {
      value.data.principals.push({ capturedAt: value.capturedAt, payload: servicePrincipal, rawRef: "", sourceId: servicePrincipal.id, sourceKind: "graph-entra" });
      value.data.defenderRoleAssignments[0].payload.principalIds = [servicePrincipal.id];
      value.data.defenderRoleAssignments[1].payload.principalIds = [exporterGroupId(1)];
    }
  });
  const dialog = await reviewRefresh(page, snapshot);
  await expect(dialog.locator('[data-feature-readiness="effective-access"]')).not.toContainText("membership evidence is missing");
  await expect(dialog).toContainText("The only technical action of the Defender roles is contained in the action catalog.");
  await expect(dialog).toContainText("1 Defender role, 3 Entra role definitions and 3 assignments were observed.");
  await expect(dialog).not.toContainText("unknown in the reviewed action catalog");
});

// Device groups as the exporter writes them from -DeviceGroupCsv.
const portalRow = (id, name, rank, values = {}) => ({ id, name, rank, remediation: "Full remediation", rules: "", notes: "", accessGroupIds: [exporterGroupId(0)], ...values });
const portalSnapshot = (rows, { collections = {}, change = () => {} } = {}) => extendExporterSnapshot(exporterShapedSnapshot(), {
  collections,
  change: snapshot => {
    snapshot.sources.push({ ...structuredClone(snapshot.sources[0]), id: "defender-device-groups-portal", kind: "portal-evidence", apiVersion: null, endpoint: null, pages: 0, collections: ["deviceGroupObservations"] });
    snapshot.data.deviceGroupObservations.push(...rows.map(payload => ({ capturedAt: snapshot.capturedAt, payload, rawRef: "device-groups.csv", sourceId: payload.id, sourceKind: "portal-evidence" })));
    change(snapshot);
  }
});
const deviceGroupsOf = exported => JSON.parse(exported).project.deviceGroups.map(group => [group.id, group.name, group.rank, group.remediation ?? null, group.evidenceKind, group.deviceCount]);

for (const { title, snapshot, expected } of [
  {
    title: "only a portal CSV with empty cells",
    snapshot: () => portalSnapshot([portalRow("7", "Servers 7", ""), portalRow("8", "Servers 8", "2", { remediation: "" })]),
    expected: [["7", "Servers 7", null, "Full remediation", "portal-evidence", 0], ["8", "Servers 8", 2, null, "portal-evidence", 0]]
  },
  {
    title: "machines and a portal CSV with the same IDs",
    snapshot: () => portalSnapshot([portalRow("7", "Servers 7", ""), portalRow("8", "Servers 8", "2")], { collections: { devices: machines } }),
    expected: [["7", "Servers 7", null, "Full remediation", "mixed", 1], ["8", "Servers 8", 2, "Full remediation", "mixed", 1]]
  },
  {
    title: "machines and a portal CSV without IDs",
    snapshot: () => portalSnapshot([portalRow("portal-device-group-row-1", "Servers 7", "1"), portalRow("portal-device-group-row-2", "servers 8 ", "2")], { collections: { devices: machines } }),
    expected: [["7", "Servers 7", 1, "Full remediation", "mixed", 1], ["8", "servers 8", 2, "Full remediation", "mixed", 1]]
  }
]) {
  test(`imports, refreshes, exports and reads again: ${title}`, async ({ page }) => {
    test.setTimeout(60_000);
    const unknown = "Not in this data state", dialog = page.getByRole("dialog"), row = page.locator("[data-scope-row]");
    await refresh(page, snapshot());
    const second = await reviewRefresh(page, snapshot(), "second.json");
    await expect(count(second, "Changed")).toHaveText("0");
    await expect(count(second, "Conflicts")).toHaveText("0");
    await second.getByRole("button", { name: "Update data state" }).click();
    await expect(dialog).toBeHidden({ timeout: 20_000 });
    const exported = await exportProject(page);
    expect(deviceGroupsOf(exported)).toEqual(expected);
    // Empty rank and remediation cells, and the empty rule cell of every row.
    const gaps = expected.flatMap(group => [group[2], group[3], null]).filter(value => value === null).length;
    await page.locator('[data-view="scopes"]').click();
    await expect(row.getByText(unknown)).toHaveCount(gaps);
    await expect(page.locator("main")).not.toContainText("Rank 0");

    await startScenario(page);
    await page.locator('[data-view="scopes"]').click();
    await page.getByRole("button", { name: `Edit ${expected[0][1]}` }).first().click();
    await dialog.locator("#deviceGroupDescription").fill("Reviewed");
    await dialog.getByRole("button", { name: "Apply", exact: true }).click();
    await expect(dialog).toBeHidden();
    await page.locator('[data-view="io"]').click();
    await page.locator("#fileInput").setInputFiles(fileOf(exported, "project.json"));
    await dialog.getByLabel("Create new local project from this file").check();
    await dialog.getByRole("button", { name: "Apply to draft" }).click();
    await expect(dialog).toBeHidden({ timeout: 20_000 });
    await page.locator("#saveEditBtn").click();
    await page.locator("#modalConfirmBtn").click();
    await expect(dialog).toBeHidden({ timeout: 20_000 });
    expect(deviceGroupsOf(await exportProject(page))).toEqual(expected);
  });
}

test("shows the rule text of a portal CSV and asks before its settings are lost", async ({ page }) => {
  const machinesOnly = extendExporterSnapshot(exporterShapedSnapshot(), { collections: { devices: machines } });
  await refresh(page, portalSnapshot([portalRow("7", "Servers 7", "1", { rules: "DeviceTag Equals Tier0" }), portalRow("8", "Servers 8", "2")], { collections: { devices: machines } }));
  await page.locator('[data-view="scopes"]').click();
  await expect(page.locator('[data-scope-id="7"]')).toContainText("DeviceTag Equals Tier0");
  await expect(page.locator('[data-scope-id="8"]')).toContainText("Not in this data state");
  await expect(page.locator("main")).not.toContainText("catch-all group for ungrouped devices");

  const dialog = page.getByRole("dialog");
  await page.locator('[data-view="io"]').click();
  await page.locator("#refreshInput").setInputFiles({ name: "machines.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(machinesOnly)) });
  await expect(dialog.locator("[data-reduced-evidence]")).toContainText("Portal settings of device scopes (rank, rules, remediation level, access groups): not contained in the file, 2 affected records");
  await expect(dialog.locator("#importReducedEvidenceConfirm")).not.toBeChecked();
});

test("keeps all device group records when their names are ambiguous", async ({ page }) => {
  const snapshot = () => portalSnapshot([portalRow("row-1", "Servers 7", "1"), portalRow("row-2", "Servers 7", "2")], { collections: { devices: machines } });
  const dialog = await reviewRefresh(page, snapshot());
  await dialog.locator("details.import-issues > summary", { hasText: "validation notice" }).click();
  await expect(dialog).toContainText("The device scope name “Servers 7” occurs more than once in the file. The records were not joined; one is shown as “Servers 7 (ID row-1)”.");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  await refresh(page, snapshot(), "second.json");
  expect(deviceGroupsOf(await exportProject(page)).map(group => group.slice(0, 3))).toEqual([
    ["7", "Servers 7", null], ["8", "Servers 8", null], ["row-1", "Servers 7 (ID row-1)", 1], ["row-2", "Servers 7 (ID row-2)", 2]
  ]);
});

test("repairs rank 0 that version 0.4.1 stored for a portal record", async ({ page }) => {
  await refresh(page, portalSnapshot([portalRow("7", "Servers 7", "")]));
  const { project } = JSON.parse(await exportProject(page));
  project.deviceGroups[0].rank = 0;
  await seedStoredProject(page, project);
  // The file does not contain the group, so the stored copy is retained.
  await refresh(page, exporterShapedSnapshot(), "without-groups.json");
  expect(deviceGroupsOf(await exportProject(page))[0].slice(0, 3)).toEqual(["7", "Servers 7", null]);
});

test("a retained device group does not block a group that has its name and rank now", async ({ page }) => {
  await refresh(page, portalSnapshot([portalRow("7", "Servers", "1"), portalRow("8", "Lab", "2")]));
  const renamed = () => portalSnapshot([portalRow("8", "Servers", "1")]);
  const dialog = await reviewRefresh(page, renamed(), "renamed.json");
  await dialog.locator("details.import-issues > summary", { hasText: "validation notice" }).click();
  await expect(dialog).toContainText("The retained device scope “Servers” (ID 7) is not in this data state, but another device scope now has its name and rank. It is kept as “Servers (ID 7)” without a rank.");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  await refresh(page, renamed(), "again.json");
  expect(deviceGroupsOf(await exportProject(page)).map(group => group.slice(0, 3))).toEqual([["7", "Servers (ID 7)", null], ["8", "Servers", 1]]);
  await startScenario(page);
});

test("names an invalid current state as the reason and replaces it with the file", async ({ page }) => {
  await refresh(page, entraSnapshot());
  const { project } = JSON.parse(await exportProject(page));
  const role = project.importedEntraRoles.find(item => item.externalId === entraRoleIds.securityAdministrator);
  project.importedEntraRoles = [role];
  role.assignments[0].endDateTime = "not a time";
  await seedStoredProject(page, project);

  // The file does not contain the role, so the invalid copy would be retained.
  const dialog = await reviewRefresh(page, exporterShapedSnapshot(), "valid.json");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog.locator(".field-error")).toHaveText('The current data state is not valid and therefore cannot be updated. “/importedEntraRoles/0/assignments/0/endDateTime” must match format "date-time". The new data state itself is valid. You can save the current data state as a JSON file and replace it with the new one. Everything that the new data state does not contain is then only in the saved JSON file. The data state remained unchanged.');
  await waitForSettledUi(page);
  const axe = await new AxeBuilder({ page }).analyze();
  expect(axe.violations.filter(item => ["serious", "critical"].includes(item.impact))).toEqual([]);
  const saved = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Save current state as JSON file and replace it" }).click();
  const backup = JSON.parse(await readFile(await (await saved).path(), "utf8"));
  expect(backup.project.importedEntraRoles[0].assignments[0].endDateTime).toBe("not a time");
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  const replaced = JSON.parse(await exportProject(page)).project;
  expect(replaced.importedEntraRoles).toEqual([]);
  expect(replaced.roles.map(item => item.name)).toEqual(["SOC Incident Responder"]);
  await refresh(page, exporterShapedSnapshot(), "again.json");
  await startScenario(page);
});

test("ends assignments in a tenant without a license for PIM, but not when PIM was excluded", async ({ page }) => {
  const directOnly = (assignments, pim = {}) => extendExporterSnapshot(exporterShapedSnapshot(), {
    collections: { entraRoleDefinitions, entraRoleAssignments: assignments, ...pim },
    change: snapshot => {
      for (const source of snapshot.sources.filter(item => item.kind === "graph-pim")) {
        Object.assign(source, { status: "unavailable", pages: 0, errors: [{ code: "graph.pim-license-required", message: "The tenant has no license for PIM.", retryable: false }] });
        snapshot.status = "partial";
      }
    }
  });
  const noLicense = { pimActiveInstances: [], pimEligibleInstances: [] };
  await refresh(page, directOnly([permanent.assignment], noLicense));
  const excluded = await reviewRefresh(page, directOnly([]), "pim-excluded.json");
  await expect(count(excluded, "Safely retained")).toHaveText("1");
  await excluded.getByRole("button", { name: "Cancel" }).click();
  const dialog = await reviewRefresh(page, directOnly([], noLicense), "ended.json");
  await expect(count(dialog, "Safely retained")).toHaveText("0");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  await expect((await openAccess(page, exporterUserId(1))).filter({ hasText: "Security Administrator" })).toHaveCount(0);
});

test("asks for confirmation only when an incomplete file loses evidence", async ({ page }) => {
  // One group hides its members, so the source of the memberships is never complete.
  const hidden = (removed = 0) => extendExporterSnapshot(exporterShapedSnapshot(), {
    change: snapshot => {
      Object.assign(snapshot.sources.find(source => source.id === "entra-groups"), { status: "partial", errors: [{ code: "graph.group-members-hidden", message: "Synthetic hidden membership.", retryable: false }] });
      snapshot.status = "partial";
      const { payload } = snapshot.data.groupMemberships[0];
      payload.members.splice(0, removed);
      payload.memberIds = payload.members.map(member => member.id).sort();
    }
  });
  await refresh(page, hidden());
  let dialog = await reviewRefresh(page, hidden(), "identical.json");
  await expect(dialog.locator("[data-reduced-evidence]")).toHaveCount(0);
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  dialog = await reviewRefresh(page, hidden(1), "fewer.json");
  await expect(dialog.locator("[data-reduced-evidence]")).toContainText("Group memberships: incomplete in the file, 8 affected records in the current data state");
  await expect(dialog.getByRole("button", { name: "Update data state" })).toBeDisabled();
});

test("does not mix tenants when a project file refreshes the data state", async ({ page }) => {
  const fabrikam = extendExporterSnapshot(exporterShapedSnapshot({ directUsers: [7], displayNames: { 7: "Zoe Fabrikam" } }), {
    change: snapshot => { snapshot.tenant = { id: "77777777-7777-4777-8777-777777777777", displayName: "Fabrikam", verifiedDomains: ["fabrikam.example"] }; }
  });
  await refresh(page, fabrikam);
  const backup = await exportProject(page);
  const expected = JSON.parse(backup).project.principals.map(item => item.id).sort();
  const restore = async () => {
    const dialog = await reviewRefresh(page, backup, "fabrikam-project.json");
    await expect(dialog).toContainText("Tenant switch without data mixing");
    await expect(count(dialog, "Safely retained")).toHaveText("0");
    await dialog.getByRole("button", { name: "Update data state" }).click();
    await expect(dialog).toBeHidden({ timeout: 20_000 });
    const { project } = JSON.parse(await exportProject(page));
    expect(project.meta.tenantName).toBe("Fabrikam");
    expect(project.principals.map(item => item.id).sort()).toEqual(expected);
  };
  await refresh(page, entraSnapshot({ base: { directUsers: [1] } }), "contoso.json");
  await restore();

  // The demo model is another tenant as well.
  await page.evaluate(async () => {
    localStorage.clear();
    for (const { name } of await indexedDB.databases()) await new Promise(resolve => { const request = indexedDB.deleteDatabase(name); request.onsuccess = request.onerror = request.onblocked = resolve; });
  });
  await page.goto("about:blank");
  await page.goto(appUrl);
  await expect(page.locator("#editModeBtn")).toContainText("Edit");
  await restore();
});

test("keeps the assignment type of a Unified RBAC assignment when it is edited", async ({ page }) => {
  await refresh(page, extendExporterSnapshot(exporterShapedSnapshot(), { change: snapshot => { snapshot.data.defenderRoleDefinitions = []; } }));
  await startScenario(page);
  await page.locator('[data-view="matrix"]').click();
  await page.locator("[data-edit-role]:visible").first().click();
  await page.locator("[data-edit-assignment]").first().click();
  // The role editor behind it is a dialog as well.
  const dialog = page.locator("#modal");
  await expect(dialog.locator("#assignmentType option:checked")).toHaveText("Unified RBAC assignment");
  await dialog.locator("#assignmentName").fill("Reviewed assignment");
  await dialog.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await page.locator("#saveRoleBtn").click();
  await page.locator("#saveEditBtn").click();
  await dialog.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  const { project } = JSON.parse(await exportProject(page));
  expect(project.roles.flatMap(role => role.assignments).find(item => item.name === "Reviewed assignment").assignmentType).toBe("unified");
});

test("the migration plan names the header button that the current state offers", async ({ page }) => {
  await refresh(page, entraSnapshot());
  await page.locator('[data-view="graph"]').click();
  await page.locator('[data-action="migration-plan"]').first().click();
  await page.getByRole("button", { name: "Open scenario impact" }).click();
  await expect(page.locator("#toastRegion")).toContainText("Choose “Scenario” in the header and plan target roles to compare the scope of impact against the baseline.");
});

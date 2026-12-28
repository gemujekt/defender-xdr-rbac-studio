import { readFile } from "node:fs/promises";

import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

import { waitForSettledUi } from "./settled-ui.mjs";

const appUrl = "/dist/site/";
test.use({ timezoneId: "Europe/Berlin" });

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
  await page.goto(`${appUrl}#/io`);
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
});

const review = page => page.getByRole("dialog");
const notices = page => review(page).locator("#csvImportNotices");

async function startEditing(page) {
  await page.getByRole("button", { name: "Start editing mode" }).click();
  await review(page).getByRole("button", { name: "Activate editing" }).click();
  await expect(review(page)).toBeHidden();
}

const readFileInto = (page, content, name = "portal.csv") => page.locator("#fileInput").setInputFiles({ name, mimeType: "text/csv", buffer: Buffer.isBuffer(content) ? content : Buffer.from(content, "utf8") });

// Unknown permissions lead through “Prepare data import” first. They stay raw values.
async function keepRawValues(page) {
  await expect(review(page).getByRole("heading", { name: "Prepare data import" })).toBeVisible();
  await review(page).getByRole("button", { name: "Apply corrections and continue" }).click();
}

async function applyToDraft(page, mode = null) {
  await expect(review(page).getByRole("heading", { name: "Review data import" })).toBeVisible();
  if (mode) await review(page).locator(`[name="importMode"][value="${mode}"]`).check();
  await review(page).getByRole("button", { name: "Apply to draft" }).click();
  await expect(review(page)).toBeHidden({ timeout: 20_000 });
}

async function saveDraft(page) {
  await page.getByRole("button", { name: "Save draft" }).click();
  await review(page).getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(review(page)).toBeHidden({ timeout: 20_000 });
}

async function download(page, action) {
  await page.evaluate(() => { location.hash = "#/io"; });
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
  const started = page.waitForEvent("download");
  await page.locator(`.export-grid [data-action="${action}"]`).first().click();
  return readFile(await (await started).path(), "utf8");
}
const exportProject = async page => JSON.parse(await download(page, "export-json")).project;

test("keeps an end date that it cannot read as open question, never as access without end", async ({ page }) => {
  await startEditing(page);
  await readFileInto(page, [
    "Rollenname;Berechtigungen;Zuweisungsname;Zugewiesene Benutzer oder Gruppen;Datenquellen;Gültig ab;Gültig bis",
    "Ended;Security data basics (read);Ended DE;SG-Ended-DE;Microsoft Defender for Endpoint;;31.12.2025",
    "Unclear;Security data basics (read);Ended US;SG-Ended-US;Microsoft Defender for Endpoint;;12/31/2025"
  ].join("\n"));
  await expect(notices(page)).toBeVisible();
  await expect(notices(page).locator("li").first()).toContainText("Line 3, role “Unclear”:");
  await expect(notices(page).locator("li").first()).toContainText("12/31/2025");
  await waitForSettledUi(page);
  const axe = await new AxeBuilder({ page }).include("#modal").analyze();
  expect(axe.violations.filter(item => ["serious", "critical"].includes(item.impact))).toEqual([]);
  await applyToDraft(page);

  await page.evaluate(() => { location.hash = "#/access/permission/sec.data.basic"; });
  const holder = name => page.locator("[data-access-holder]").filter({ has: page.locator(".access-holder-name", { hasText: name }) });
  await expect(holder("SG-Ended-DE")).toHaveAttribute("data-status", "inactive");
  await expect(holder("SG-Ended-DE")).toContainText("Ended Dec 31, 2025");
  await expect(holder("SG-Ended-US")).toHaveAttribute("data-status", "indeterminate");

  // The assignment names the raw value, and the draft cannot be saved before it is reviewed.
  await page.getByRole("button", { name: "Save draft" }).click();
  await expect(page.locator("#toastRegion")).toContainText("Assignment review pending");
  await page.evaluate(() => { location.hash = "#/matrix"; });
  await page.getByRole("button", { name: "Edit Unclear" }).first().click();
  await page.locator('#roleDrawer [data-edit-assignment]').first().click();
  await expect(review(page).locator(".notice.warn").first()).toContainText("Valid until “12/31/2025”");
});

test("reads its own CSV export with the same permissions and periods", async ({ page }) => {
  await startEditing(page);
  await readFileInto(page, [
    "Role name,Permissions,Assignment name,Principal names,Data sources,Valid from,Valid until,Assignment type,Sentinel scopes",
    '"Contractor","Security data basics (read)|Core security settings (read and manage)|Alerts (manage)",Until autumn,SG-Contractor,Microsoft Defender for Endpoint; Microsoft Sentinel,2026-01-01T00:00:00Z,2026-11-01T08:30:00Z,pim-active,sentinel-de'
  ].join("\n"));
  await applyToDraft(page);
  await saveDraft(page);
  const before = await exportProject(page), csv = await download(page, "export-csv");

  await startEditing(page);
  await readFileInto(page, csv, "own-export.csv");
  await applyToDraft(page, "replace");
  await saveDraft(page);
  const after = await exportProject(page);
  const facts = project => Object.fromEntries(project.roles.map(role => [role.name, { permissions: role.permissions, assignments: role.assignments.map(item => [item.name, item.validFrom, item.validTo, item.assignmentType, item.dataSources, item.includeFutureSources]) }]));
  expect(facts(after)).toEqual(facts(before));
  expect(facts(after).Contractor.assignments[0].slice(1, 3)).toEqual(["2026-01-01T00:00:00.000Z", "2026-11-01T08:30:00.000Z"]);
});

test("shows unknown permissions and never raises a level", async ({ page }) => {
  await startEditing(page);
  await readFileInto(page, 'Role name,Permissions\nL,"Security data basics (read)\nResponse (read)\nFoo bar (manage)\nEmail quarantine (manage), Secure Score (read)"\nL,Core security settings (manage)\nL,Core security settings (read)\n');
  await expect(review(page).locator("[data-recovery-action]")).toHaveCount(2);
  await keepRawValues(page);
  await expect(notices(page)).toContainText("Response (read)");
  await expect(notices(page)).toContainText("Foo bar (manage)");
  await applyToDraft(page);
  await saveDraft(page);
  const role = (await exportProject(page)).roles.find(item => item.name === "L");
  expect(role.permissions).toEqual({ "sec.data.basic": "read", "sec.email.quarantine": "manage", "posture.exposure": "read", "auth.core": "read-manage" });
  expect(role.unknownResourceActions).toEqual(["Response (read)", "Foo bar (manage)"]);
  await page.evaluate(() => { location.hash = "#/access/permission/sec.response"; });
  await expect(page.locator("[data-access-completeness]")).toHaveAttribute("data-access-completeness", "partial");
});

test("asks which target is meant when a name exists twice, and keeps roles with different IDs apart", async ({ page }) => {
  const project = await exportProject(page), anna = project.principals.find(item => item.id === "usr-anna");
  anna.externalId = "ext-regular";
  project.principals.push({ ...anna, id: "usr-anna-adm", externalId: "ext-admin", upn: "adm-anna@contoso.com" });
  const envelope = { kind: "defender-rbac-project", envelopeVersion: 2, exportedAt: new Date().toISOString(), producer: { name: "Test", release: "0.5.0", schemaVersion: project.schemaVersion }, project };
  await startEditing(page);
  await page.locator("#fileInput").setInputFiles({ name: "project.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(envelope)) });
  await applyToDraft(page, "replace");

  const headers = "Role ID;Role external ID;Role name;Permissions;Assignment ID;Assignment name;Principal names;Data sources";
  await readFileInto(page, `${headers}\nr1;e1;Tier 1;Security data basics (read);A1;A1;Anna Berger;Microsoft Defender for Endpoint\nr2;e2;Tier 1;Core security settings (manage);A2;A2;SG-XDR-SOC-Tier2;Microsoft Defender for Endpoint\n`);
  await expect(notices(page)).toContainText("“Anna Berger”");
  const decision = review(page).getByLabel("Resolution for Anna Berger");
  await expect(decision.locator("option")).toHaveText(["Please decide", "Use existing target: Anna Berger (anna.berger@contoso.com)", "Use existing target: Anna Berger (adm-anna@contoso.com)", "Keep existing state, the target stays unresolved"]);
  await expect(review(page).getByRole("button", { name: "Apply to draft" })).toBeDisabled();
  await decision.selectOption({ label: "Use existing target: Anna Berger (adm-anna@contoso.com)" });
  await applyToDraft(page);
  await saveDraft(page);
  const roles = (await exportProject(page)).roles.filter(role => role.name === "Tier 1");
  expect(roles.map(role => [role.externalId, role.permissions, role.assignments.map(item => item.principalIds)])).toEqual([
    ["e1", { "sec.data.basic": "read" }, [["usr-anna-adm"]]],
    ["e2", { "auth.core": "manage" }, [["grp-soc-tier2"]]]
  ]);
});

test("keeps an undecided name as an unresolved target", async ({ page }) => {
  const project = await exportProject(page);
  await startEditing(page);
  const twin = { ...project.principals.find(item => item.id === "usr-anna"), id: "usr-anna-2", externalId: "ext-2" };
  await page.locator("#fileInput").setInputFiles({ name: "project.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify({ kind: "defender-rbac-project", envelopeVersion: 2, exportedAt: new Date().toISOString(), producer: { name: "Test", release: "0.5.0", schemaVersion: project.schemaVersion }, project: { ...project, principals: [...project.principals, twin] } })) });
  await applyToDraft(page, "replace");
  await readFileInto(page, "Role name;Permissions;Assignment name;Principal names;Data sources\nTier 1;Security data basics (read);A1;Anna Berger;Microsoft Defender for Endpoint\n");
  await review(page).getByRole("button", { name: "Keep visible decisions" }).click();
  await applyToDraft(page);
  await saveDraft(page);
  const after = await exportProject(page), [id] = after.roles.find(role => role.name === "Tier 1").assignments[0].principalIds;
  expect(after.principals.find(item => item.id === id)).toMatchObject({ displayName: "Unresolved assignment target: Anna Berger", unresolved: true });
  expect(["usr-anna", "usr-anna-2"]).not.toContain(id);
});

test("goes straight to the review when a name is ambiguous within the file", async ({ page }) => {
  await startEditing(page);
  await readFileInto(page, "Role name;Permissions;Assignment name;Principal IDs;Principal names;Data sources\nR;Security data basics (read);A;p1;Twin;Microsoft Defender for Endpoint\nR;Security data basics (read);B;p2;Twin;Microsoft Defender for Endpoint\nR;Security data basics (read);C;;Twin;Microsoft Defender for Endpoint\n");
  await expect(review(page).getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(notices(page).locator("li")).toHaveText(["Line 4, role “R”: The file has 2 assignment targets with the name “Twin”, and this line has no ID. The assignment goes to a separate, unresolved target."]);
  await applyToDraft(page, "replace");
  await saveDraft(page);
  const project = await exportProject(page), targets = project.roles[0].assignments.map(item => item.principalIds[0]);
  expect(targets.slice(0, 2)).toEqual(["p1", "p2"]);
  expect(project.principals.find(item => item.id === targets[2])).toMatchObject({ displayName: "Twin", unresolved: true });
});

test("creates a new project only from the objects of the CSV", async ({ page }) => {
  await startEditing(page);
  await readFileInto(page, "Role name;Permissions;Assignment name;Principal names;Data sources\nR;Security data basics (read);A;SG-Only;Microsoft Defender for Endpoint\n", "role-export.csv");
  await applyToDraft(page, "replace");
  await expect(page.locator("#tenantName")).toHaveText("role-export (CSV)");
  await saveDraft(page);
  const project = await exportProject(page);
  expect(project.principals.map(item => item.displayName)).toEqual(["SG-Only"]);
  expect(project.meta.tenantName).toBe("role-export (CSV)");
});

test("rejects a damaged CSV with the line and accepts the repaired one", async ({ page }) => {
  await startEditing(page);
  const broken = 'Role name,Permissions,Assignment name\nA,Security data basics (read),"As A\nB,Alerts (manage),As B\nC,Alerts (manage),As C\n';
  await readFileInto(page, broken.replaceAll("\n", "\r\n"));
  await expect(review(page).getByRole("heading", { name: "Correct data import" })).toBeVisible();
  await expect(review(page).locator(".notice.error").first()).toContainText("Line 2: a quotation mark is not closed");
  await review(page).getByRole("button", { name: "Show location in correction editor" }).click();
  const editor = review(page).locator("#importCorrectionText");
  await expect(editor).toBeFocused();
  expect(await editor.evaluate(area => area.value.slice(0, area.selectionStart).split("\n").length)).toBe(2);
  await editor.fill(broken.replace('"As A', "As A"));
  await review(page).getByRole("button", { name: "Check changed file again" }).click();
  await expect(review(page).getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(review(page).getByText("New", { exact: true }).locator("xpath=following-sibling::*[1]")).toHaveText("3");
});

test("reads rows without their empty last cells, but never as access without end", async ({ page }) => {
  await startEditing(page);
  await readFileInto(page, [
    "Role name;Permissions;Assignment name;Principal names;Data sources;Valid until;Device scopes;Ticket",
    "Short;Security data basics (read);As short;SG-Short;Microsoft Defender for Endpoint",
    "Complete;Security data basics (read);As complete;SG-Complete;Microsoft Defender for Endpoint;;",
    "Wide;Security data basics (read);As wide;SG-Wide;Microsoft Defender for Endpoint;;;;;"
  ].join("\r\n"));
  await expect(notices(page)).toContainText("Line 2, role “Short”: 5 of 8 columns are present.");
  await expect(notices(page)).toContainText("“Valid until”, “Device scopes” are missing, so the assignment needs your review.");
  await expect(notices(page)).toContainText("Line 3, role “Complete”: 7 of 8 columns are present.");
  await expect(notices(page)).toContainText("1 assignment is marked “Review required”");
  await applyToDraft(page);
  await page.evaluate(() => { location.hash = "#/access/permission/sec.data.basic"; });
  const status = name => page.locator("[data-access-holder]").filter({ has: page.locator(".access-holder-name", { hasText: name }) });
  await expect(status("SG-Short")).toHaveAttribute("data-status", "indeterminate");
  await expect(status("SG-Complete")).not.toHaveAttribute("data-status", "indeterminate");
  await expect(status("SG-Wide")).not.toHaveAttribute("data-status", "indeterminate");
});

test("reads a Windows-1252 file and says so", async ({ page }) => {
  await startEditing(page);
  await readFileInto(page, Buffer.from("Rollenname;Berechtigungen;Zuweisungsname;Zugewiesene Benutzer oder Gruppen;Datenquellen;Gültig bis;Künftige Datenquellen;Kostenstelle\nPrüfer Süd;Security data basics (read);Zuweisung Süd;SG-Süd;Microsoft Defender for Endpoint;2026-12-31;Ja;7\n", "latin1"));
  await expect(notices(page)).toContainText("Windows-1252");
  await expect(notices(page)).toContainText("Columns not imported: “Kostenstelle”.");
  await applyToDraft(page);
  await saveDraft(page);
  const role = (await exportProject(page)).roles.find(item => item.name === "Prüfer Süd");
  expect(role.assignments[0]).toMatchObject({ name: "Zuweisung Süd", validTo: "2026-12-31T22:59:00.000Z", includeFutureSources: true });
});

test("rejects a CSV that is no role list", async ({ page }) => {
  await startEditing(page);
  await readFileInto(page, "Name;Datum;Betrag\nMüller;01.02.2026;12\n", "invoices.csv");
  await expect(review(page).getByRole("heading", { name: "Correct data import" })).toBeVisible();
  await expect(review(page).locator(".notice.error").first()).toContainText("“Name”, “Datum”, “Betrag”");
});

test("explains that a CSV cannot refresh a data state and leads to the edit button", async ({ page }) => {
  await page.locator("#refreshInput").setInputFiles("demo-data/04-nordlicht-werke-portal-export.csv");
  await expect(review(page).getByRole("heading", { name: "A CSV cannot refresh a data state" })).toBeVisible();
  await expect(review(page)).toContainText("Read file");
  await expect(review(page)).not.toContainText("JSON is not valid");
  await waitForSettledUi(page);
  const axe = await new AxeBuilder({ page }).include("#modal").analyze();
  expect(axe.violations.filter(item => ["serious", "critical"].includes(item.impact))).toEqual([]);
  await review(page).getByRole("button", { name: "Go to the “Edit” button" }).click();
  await expect(review(page)).toBeHidden();
  const edit = page.locator("#editModeBtn");
  await expect(edit).toBeFocused();
  await expect(edit).toHaveAccessibleName(/Start editing mode/u);
});

test("reads the offered CSV template completely", async ({ page }) => {
  const template = await download(page, "download-template");
  await startEditing(page);
  await readFileInto(page, template, "template.csv");
  await expect(review(page).getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(notices(page)).toHaveCount(0);
  await applyToDraft(page, "replace");
  await saveDraft(page);
  const project = await exportProject(page);
  expect(project.principals.map(item => [item.id, item.displayName])).toEqual([["00000000-0000-4000-8000-000000000201", "SG-XDR-SOC-EU"]]);
  expect(project.roles).toHaveLength(1);
  expect(project.roles[0]).toMatchObject({ id: "role-soc-eu", externalId: "00000000-0000-4000-8000-000000000101", kind: "custom", name: "SOC EU Analyst", permissions: { "sec.data.basic": "read", "sec.alerts": "manage" }, unknownResourceActions: [] });
  expect(project.roles[0].assignments).toHaveLength(1);
  expect(project.roles[0].assignments[0]).toMatchObject({ id: "assignment-soc-eu", assignmentType: "direct", principalIds: ["00000000-0000-4000-8000-000000000201"], dataSources: ["endpoint", "office"], includeFutureSources: false, validFrom: "2026-01-01T00:00:00.000Z", validTo: null, deviceScopes: ["EU Workstations"], scopeNotes: ["Taken from approved role model"], reviewRequired: false });
});

test("lists every notice of a file with many unread values", async ({ page }) => {
  await startEditing(page);
  await readFileInto(page, ["Role name,Permissions,Assignment name,Principals,Data sources,Valid until", ...Array.from({ length: 12 }, (_, index) => `R${index},Alerts (manage),A${index},SG-${index},Microsoft Defender for Endpoint,12/${index + 10}/2025`)].join("\n"));
  await expect(notices(page)).toContainText("12 points to check in this file");
  await expect(notices(page).locator("li:visible")).toHaveCount(5);
  await notices(page).getByText("Show 7 more", { exact: true }).click();
  await expect(notices(page).locator("li:visible")).toHaveCount(12);
});

const envelopeOf = project => ({ kind: "defender-rbac-project", envelopeVersion: 2, exportedAt: new Date().toISOString(), producer: { name: "Test", release: "0.5.0", schemaVersion: project.schemaVersion }, project });
const readProject = (page, project) => page.locator("#fileInput").setInputFiles({ name: "project.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(envelopeOf(project))) });
const decision = page => page.locator(".effective-decision").first();
const group = (page, name) => page.locator("#accessGroupResults [data-access-holder]").filter({ has: page.locator(".access-holder-name", { hasText: name }) });
const show = (page, hash) => page.evaluate(value => { location.hash = value; }, hash);

test("a CSV says nothing about the activation of Unified RBAC, so its ways are possible", async ({ page }) => {
  await startEditing(page);
  await page.locator("#fileInput").setInputFiles("demo-data/04-nordlicht-werke-portal-export.csv");
  await applyToDraft(page, "replace");
  await show(page, "#/access/permission/sec.response");
  await expect(group(page, "NW-SG-XDR-SOC-Level2")).toHaveAttribute("data-status", "possible");
  await expect(decision(page)).toContainText(/This data state does not say whether Unified RBAC is activated for .*Endpoint.*\. Check it in the Defender portal\./u);
  await expect(decision(page)).not.toContainText("is not activated");
  await show(page, "#/graph");
  await expect(page.locator("#mainContent")).not.toContainText("No active assignment on this path");
});

test("a project without activation data says unknown, and a decision of the user stays", async ({ page }) => {
  const project = await exportProject(page), sources = Object.keys(project.workloads);
  const { workloads, ...withoutWorkloads } = project;
  expect(Object.values(workloads).some(value => value.active)).toBe(true);
  delete withoutWorkloads.graphImports;
  await startEditing(page);
  const status = async expected => {
    await show(page, "#/access/permission/sec.live.basic");
    await expect(group(page, "SG-XDR-Tier0-Response")).toHaveAttribute("data-status", expected);
    await show(page, "#/io");
    await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
  };
  await readProject(page, withoutWorkloads);
  await applyToDraft(page, "replace");
  await status("possible");

  // Earlier versions stored their default as if it were a statement.
  const catalogStatus = { endpoint: "active", vulnerability: "active", office: "active", identity: "active", cloudApps: "preview", cloud: "always", exposure: "automatic", threatIntelligence: "unknown", sentinel: "active" };
  await readProject(page, { ...withoutWorkloads, workloads: Object.fromEntries(sources.map(id => [id, { active: false, status: catalogStatus[id] }])) });
  await applyToDraft(page, "replace");
  await status("possible");

  // Saving the settings without touching the activation decides nothing.
  const settings = async change => {
    await page.locator("#tenantSettingsBtn").click();
    await review(page).getByRole("tab", { name: "Data sources" }).click();
    await change();
    await review(page).locator("#modalConfirmBtn").click();
    await expect(review(page)).toBeHidden();
  };
  await settings(async () => {
    await expect(review(page).locator('[data-workload-status="endpoint"]')).toHaveValue("unknown");
    await review(page).getByRole("tab", { name: "General" }).click();
    await review(page).locator("#projectTenantName").fill("Renamed");
  });
  await status("possible");
  await settings(() => review(page).locator('[data-workload-status="endpoint"]').selectOption("inactive"));
  await status("inactive");
  await show(page, "#/access/permission/sec.live.basic");
  await expect(decision(page)).toContainText("Unified RBAC is not activated for Microsoft Defender for Endpoint");
  await settings(() => review(page).locator('[data-workload-active="identity"]').check());
  await saveDraft(page);
  const saved = (await exportProject(page)).workloads;
  expect([saved.endpoint, saved.identity]).toEqual([{ active: false, status: "inactive" }, { active: true, status: "active" }]);
  expect(saved.office).toEqual({ active: false, status: "unknown", evidence: "not-observed" });
  // The decision survives another import into this project.
  await startEditing(page);
  await readFileInto(page, "Role name,Permissions,Assignment name,Principals,Data sources\nExtra,Basic live response (manage),A,SG-Extra,Microsoft Defender for Endpoint\n");
  await applyToDraft(page, "merge");
  await status("inactive");
});

test("own permission names that equal other Microsoft names are not mixed up", async ({ page }) => {
  const project = await exportProject(page);
  project.catalogOverrides = { permissions: { "sec.alerts": { label: "Response", short: "Resp", description: "Own" } }, dataSources: {} };
  await startEditing(page);
  await readProject(page, project);
  await applyToDraft(page, "replace");
  const path = "Security operations \\ Security data \\ Response (manage)";
  await readFileInto(page, `Role name,Role permissions,Permission IDs\nWith ID,${path},sec.alerts (manage)\nWithout ID,${path},\n`);
  await expect(review(page).locator("[data-recovery-action]")).toHaveCount(1);
  await keepRawValues(page);
  await expect(notices(page).locator("li")).toHaveText([`Line 3, role “Without ID”: “${path}” can mean “Alerts” or “Response”, because an own name is the same as a Microsoft name. The application does not guess.`]);
  await applyToDraft(page);
  await saveDraft(page);
  const roles = (await exportProject(page)).roles;
  expect(["With ID", "Without ID"].map(name => roles.find(role => role.name === name)).map(role => [role.permissions, role.unknownResourceActions])).toEqual([[{ "sec.alerts": "manage" }, []], [{}, [path]]]);
});

const twoRoles = "Role ID;Role external ID;Role name;Permissions;Assignment name;Principal names;Data sources\nr1;e1;SOC;Security data basics (read);A1;SG-Read;Microsoft Defender for Endpoint\nr2;e2;SOC;Response (manage);A2;SG-Resp;Microsoft Defender for Endpoint\n";

for (const [choice, expected] of [
  ["Update existing role: SOC (e2)", [["e1", "SOC", ["A1"]], ["e2", "SOC", ["New"]]]],
  ["Add as separate role: SOC (imported)", [["e1", "SOC", ["A1"]], ["e2", "SOC", ["A2"]], [undefined, "SOC (imported)", ["New"]]]],
  ["Keep existing state", [["e1", "SOC", ["A1"]], ["e2", "SOC", ["A2"]]]]
]) test(`a role name that exists twice can be decided: ${choice}`, async ({ page }) => {
  await startEditing(page);
  await readFileInto(page, twoRoles);
  await applyToDraft(page, "merge");
  await readFileInto(page, "Role name;Permissions;Assignment name;Principal names;Data sources\nSOC;Alerts (manage);New;SG-New;Microsoft Defender for Endpoint\n");
  const select = review(page).getByLabel("Resolution for SOC");
  await expect(select.locator("option")).toHaveText(["Please decide", "Update existing role: SOC (e1)", "Update existing role: SOC (e2)", "Add as separate role: SOC (imported)", "Keep existing state"]);
  await select.selectOption({ label: choice });
  await applyToDraft(page);
  await saveDraft(page);
  const roles = (await exportProject(page)).roles.filter(role => role.name.startsWith("SOC") && !/analysis|response/u.test(role.name));
  expect(roles.map(role => [role.externalId, role.name, role.assignments.map(item => item.name)])).toEqual(expected);
});

test("a role line without ID beside two roles with IDs does not block the file", async ({ page }) => {
  await startEditing(page);
  await readFileInto(page, `${twoRoles};;SOC;Alerts (manage);A3;SG-C;Microsoft Defender for Endpoint\n`);
  await expect(notices(page)).toContainText("Line 4: The file has 2 roles with the name “SOC”, and this line has no role ID. It is imported as the separate role “SOC (without ID, line 4)”.");
  await applyToDraft(page, "replace");
  await saveDraft(page);
  expect((await exportProject(page)).roles.map(role => role.name)).toEqual(["SOC", "SOC", "SOC (without ID, line 4)"]);
});

test("a confirmed assignment no longer shows the unread value, the log keeps it", async ({ page }) => {
  await startEditing(page);
  // A role with a source ID is read-only, but its assignment can be reviewed.
  await readFileInto(page, "Role external ID,Role name,Permissions,Assignment name,Principal names,Data sources,Valid until,Scope evidence\n,Local role,Alerts (manage),A1,SG-1,Microsoft Defender for Endpoint,12/31/2027,Ticket 7\ne9,Source role,Alerts (manage),A2,SG-2,Microsoft Defender for Endpoint,12/30/2027,Ticket 8\n");
  await applyToDraft(page, "replace");
  await show(page, "#/matrix");
  const correct = async (raw, note, date) => {
    await expect(review(page).locator(".notice.warn").first()).toContainText(`Valid until “${raw}”`);
    await expect(review(page).locator("#assignmentScopeNotes")).toHaveValue(note);
    await review(page).locator("#assignmentValidTo").fill(date);
    await review(page).getByRole("button", { name: "Review and apply" }).click();
  };
  await page.getByRole("button", { name: "Edit Local role" }).first().click();
  await page.locator("#roleDrawer [data-edit-assignment]").first().click();
  await correct("12/31/2027", "Ticket 7", "2027-12-31T23:59");
  await page.locator("#saveRoleBtn").click();
  await page.getByRole("button", { name: "View Source role" }).first().click();
  await review(page).getByRole("button", { name: "Review “A2”" }).click();
  await correct("12/30/2027", "Ticket 8", "2027-12-30T23:59");
  await expect(review(page)).toBeHidden();
  await saveDraft(page);
  const project = await exportProject(page);
  expect(project.roles.map(role => [role.externalId, role.assignments.map(item => [item.validTo, item.reviewRequired, item.scopeNotes])])).toEqual([
    [undefined, [["2027-12-31T22:59:00.000Z", false, ["Ticket 7"]]]],
    ["e9", [["2027-12-30T22:59:00.000Z", false, ["Ticket 8"]]]]
  ]);
  const log = project.audit.map(event => event.detail).join("\n");
  expect(log).toContain("“A1” reviewed, not understood in the CSV: line 2: Valid until “12/31/2027”");
  expect(log).toContain("“A2” reviewed, not understood in the CSV: line 3: Valid until “12/30/2027”");
});

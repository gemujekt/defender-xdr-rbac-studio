import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";

import { applyFindingReviewAction, createFindingReview } from "../../src/domain/finding-review.mjs";
import { exporterShapedSnapshot } from "../exporter-shaped-snapshot.mjs";
import { waitForSettledUi } from "./settled-ui.mjs";
import { appUrl, applyToDraft, exportProject, extended, fileOf, mara, membersOf, oneRoleCsv, payloadOf, readFileIntoProject, refresh, reviewFile, reviewRefresh, saveDraft, snapshotFile, startEditing, statValue, tier0Group } from "./support/data-state-files.mjs";

test.beforeEach(async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
});

const review = (findingId, at, decision) => applyFindingReviewAction(createFindingReview({ findingId, finding: { id: findingId, title: findingId } }), { action: "triage", at, actor: { id: "auditor" }, owner: { id: "owner" }, decision, evidence: [] });
const decisions = project => Object.fromEntries(project.findingReviews.map(item => [item.findingId, item.attestations.at(-1)?.decision ?? item.decision]));

async function projectWithDecisions(page) {
  const file = await exportProject(page), pack = JSON.parse(await readFile("community/policy-packs/packs/device-scope-hygiene.json", "utf8"));
  file.project.findingReviews = [review("finding-a", "2026-12-01T10:00:00.000Z", "Kept by the project"), review("finding-b", "2026-12-02T10:00:00.000Z", "Newer in the project"), review("finding-c", "2026-11-01T10:00:00.000Z", "Older in the project")];
  file.project.communityPolicyPacks = [pack];
  await readFileIntoProject(page, fileOf(file, "decisions.json"), "replace");
  return file;
}

test("adding a CSV keeps review decisions, policy packs and memberships", async ({ page }) => {
  const file = await projectWithDecisions(page);
  await readFileIntoProject(page, oneRoleCsv(), "merge");
  const { project } = await exportProject(page);
  expect(project.roles.some(role => role.name === "Added by CSV")).toBe(true);
  expect(project.findingReviews).toEqual(file.project.findingReviews);
  expect(project.communityPolicyPacks.map(pack => pack.id)).toEqual(file.project.communityPolicyPacks.map(pack => pack.id));
  expect(project.graphImports.evidence.transitiveMemberships).toEqual(file.project.graphImports.evidence.transitiveMemberships);
});

for (const way of ["merge", "refresh"]) {
  test(`${way === "merge" ? "adding" : "updating with"} a project file joins review decisions and policy packs`, async ({ page }) => {
    const file = await projectWithDecisions(page), incoming = structuredClone(file), other = JSON.parse(await readFile("community/policy-packs/packs/identity-least-privilege.json", "utf8"));
    incoming.project.findingReviews = [review("finding-b", "2026-12-01T10:00:00.000Z", "Older in the file"), review("finding-c", "2026-12-03T10:00:00.000Z", "Newer in the file"), review("finding-d", "2026-12-03T10:00:00.000Z", "Only in the file")];
    incoming.project.communityPolicyPacks = [other];
    let dialog;
    if (way === "merge") { await startEditing(page); dialog = await reviewFile(page, fileOf(incoming, "colleague.json"), "merge"); }
    else dialog = await reviewRefresh(page, fileOf(incoming, "colleague.json"));
    const notice = dialog.locator("[data-review-decisions]");
    await expect(notice).toContainText("2 findings have different review decisions. The newer decision is kept.");
    await expect(notice.locator("li").filter({ hasText: "finding-b" })).toContainText("decision of the current project from Dec 2, 2026");
    await expect(notice.locator("li").filter({ hasText: "finding-c" })).toContainText("decision of the file from Dec 3, 2026");
    if (way === "merge") { await applyToDraft(page); await saveDraft(page); }
    else { await dialog.getByRole("button", { name: "Update data state" }).click(); await expect(dialog).toBeHidden({ timeout: 20_000 }); }
    const { project } = await exportProject(page);
    expect(decisions(project)).toEqual({ "finding-a": "Kept by the project", "finding-b": "Newer in the project", "finding-c": "Newer in the file", "finding-d": "Only in the file" });
    expect(project.communityPolicyPacks.map(pack => pack.id).sort()).toEqual([file.project.communityPolicyPacks[0].id, other.id].sort());
  });
}

test("a project file with fewer group members replaces them only after a confirmation", async ({ page }) => {
  const file = await exportProject(page), smaller = structuredClone(file), before = file.project.graphImports.evidence.transitiveMemberships;
  expect(before.length).toBeGreaterThan(1);
  smaller.project.graphImports.evidence.transitiveMemberships = before.slice(1);
  await startEditing(page);
  const dialog = await reviewFile(page, fileOf(smaller, "smaller.json"), "merge");
  await expect(dialog.locator("[data-reduced-evidence]")).toContainText("Group memberships");
  await expect(page.locator("#modalConfirmBtn")).toBeDisabled();
  await expect(dialog.locator("[data-import-impact]")).toContainText("Members of");
  await dialog.locator("#importReducedEvidenceConfirm").check();
  await applyToDraft(page);
  const toast = page.locator("#toastRegion .toast").filter({ hasText: "Data applied to draft" });
  await expect(toast).toContainText("1 group with changed members");
  await expect(toast).not.toContainText("0 records");
  await saveDraft(page);
  expect((await exportProject(page)).project.graphImports.evidence.transitiveMemberships).toHaveLength(before.length - 1);
});

async function ambiguousProject(page) {
  const file = await exportProject(page), anna = file.project.principals.find(principal => principal.id === "usr-anna");
  Object.assign(anna, { externalId: "e1", upn: "anna.berger@contoso.example" });
  file.project.principals.push({ ...structuredClone(anna), id: "usr-anna-admin", externalId: "e2", upn: "adm.anna@contoso.example" });
  await readFileIntoProject(page, fileOf(file, "two-annas.json"), "replace");
  const colleague = structuredClone(file);
  Object.assign(colleague.project, { principals: [{ id: "colleague-1", type: "user", displayName: anna.displayName }], deviceGroups: [], importedEntraRoles: [], findingReviews: [] });
  delete colleague.project.graphImports;
  colleague.project.roles = [{ id: "role-colleague", source: "unified", kind: "custom", name: "Colleague role", description: "", permissions: { "auth.core": "manage" }, assignments: [{ id: "as-colleague", name: "A", principalIds: ["colleague-1"], dataSources: ["endpoint"] }] }];
  await startEditing(page);
  return fileOf(colleague, "colleague.json");
}
const targetOf = project => {
  const [id] = project.roles.find(role => role.name === "Colleague role").assignments[0].principalIds;
  return project.principals.find(principal => principal.id === id);
};

test("an ambiguous assignment target can be chosen among the existing ones", async ({ page }) => {
  const dialog = await reviewFile(page, await ambiguousProject(page), "merge");
  const choice = dialog.locator("[data-import-resolution]").first();
  await expect(choice.locator("option")).toHaveCount(5);
  await expect(page.locator("#modalConfirmBtn")).toBeDisabled();
  await choice.selectOption({ label: "Use existing target: Anna Berger (adm.anna@contoso.example)" });
  await expect(dialog.locator("#importReviewProgress")).toHaveText("1 of 1 conflict decided, 0 open");
  await applyToDraft(page);
  await saveDraft(page);
  const { project } = await exportProject(page);
  expect(targetOf(project)?.id).toBe("usr-anna-admin");
  expect(project.principals.filter(principal => principal.displayName === "Anna Berger")).toHaveLength(2);
});

test("keeping the existing targets of an ambiguous one leaves an unresolved target, never a dead reference", async ({ page }) => {
  const dialog = await reviewFile(page, await ambiguousProject(page), "merge");
  await dialog.locator("#importReviewKeepVisible").click();
  await applyToDraft(page);
  await saveDraft(page);
  const exported = await exportProject(page), target = targetOf(exported.project);
  expect(target).toMatchObject({ unresolved: true, type: "user" });
  expect(target.displayName).toContain("Anna Berger");
  // The own export can be read again, and the target can still be resolved then.
  await startEditing(page);
  await page.locator('[data-view="io"]').click();
  await page.locator("#fileInput").setInputFiles(fileOf(exported, "again.json"));
  const recovery = page.getByRole("dialog");
  await expect(recovery.getByRole("heading", { name: "Prepare data import" })).toBeVisible();
  await expect(recovery).toContainText("Several existing targets matched it when a file was added, 1 role assignment");
});

test("an import that would form an invalid project is refused with the reason", async ({ page }) => {
  await page.evaluate(() => {
    const runtime = globalThis.DefenderRbacRuntime;
    Object.defineProperty(globalThis, "DefenderRbacRuntime", { configurable: true, value: Object.freeze({ ...runtime, applyImportPlan: options => { const model = runtime.applyImportPlan(options); model.roles.at(-1).assignments = [{ id: "as-dead", name: "Dead", principalIds: ["nobody"], dataSources: [] }]; return model; } }) });
  });
  await startEditing(page);
  const dialog = await reviewFile(page, oneRoleCsv());
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toContainText("The imported data would not form a valid project.");
  await expect(dialog).toContainText("nobody");
  await expect(dialog).toContainText("The draft remained unchanged.");
  await expect(page.locator("#modalConfirmBtn")).toBeEnabled();
  await page.keyboard.press("Escape");
  await expect(page.locator("#saveState")).not.toHaveText("Unsaved draft");
});

test("an older data state of the same tenant needs a confirmation", async ({ page }) => {
  await refresh(page, extended);
  const older = await snapshotFile("older.json", { time: "2026-05-20T09:", id: "11000000-0000-4000-8000-000000000007", change: data => {
    const missing = data.defenderRoleDefinitions.find(item => payloadOf(item).displayName === "Nordlicht Threat Hunter");
    data.defenderRoleAssignments = data.defenderRoleAssignments.filter(item => payloadOf(item).roleDefinitionId !== payloadOf(missing).id);
    data.defenderRoleDefinitions = data.defenderRoleDefinitions.filter(item => item !== missing);
  } });
  const dialog = await reviewRefresh(page, older), warning = dialog.locator("[data-older-data-state]"), update = dialog.getByRole("button", { name: "Update data state" });
  await expect(warning).toContainText("This file is older than the current data state.");
  await expect(warning).toContainText("File: captured May 20, 2026");
  await expect(warning).toContainText("Current data state: captured Jul 20, 2026");
  await expect(update).toBeDisabled();
  await dialog.getByRole("button", { name: "Please confirm the older data state first" }).click();
  await expect(dialog.locator("#importOlderStateConfirm")).toBeFocused();
  await waitForSettledUi(page);
  const axe = await new AxeBuilder({ page }).analyze();
  expect(axe.violations.filter(item => ["serious", "critical"].includes(item.impact))).toEqual([]);
  await dialog.locator("#importOlderStateConfirm").check();
  await update.click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  const { project } = await exportProject(page);
  expect(project.sync.lastUpdatedAt).toBe("2026-05-20T09:30:00.000Z");
  const presence = project.roles.find(role => role.name === "Nordlicht Threat Hunter").sourcePresence;
  expect(presence).toMatchObject({ status: "absent-non-authoritative", observedAt: "2026-07-20T09:30:00.000Z" });
  expect(presence).not.toHaveProperty("absentAt");
  // The newer file again: no warning.
  await expect((await reviewRefresh(page, extended)).locator("[data-older-data-state]")).toHaveCount(0);
});

test("changed group members and their effect are shown before an update", async ({ page }) => {
  await refresh(page, extended);
  const membersOnly = await snapshotFile("mem-only.json", { time: "2026-07-20T11:", id: "11000000-0000-4000-8000-000000000006", change: data => membersOf(data, tier0Group).push(mara) });
  const dialog = await reviewRefresh(page, membersOnly), impact = dialog.locator("[data-import-impact]");
  await expect(statValue(dialog, "Changed")).toHaveText("0");
  await expect(statValue(dialog, "Groups with changed members")).toHaveText("1");
  await expect(impact).toContainText("1 person or group affected: 1 with more access");
  await expect(impact).toContainText("NW-SG-XDR-Tier0-Response");
  await expect(impact).toContainText("added Mara Hoffmann");
  await expect(dialog).not.toContainText("0 changes");
  await waitForSettledUi(page);
  const axe = await new AxeBuilder({ page }).analyze();
  expect(axe.violations.filter(item => ["serious", "critical"].includes(item.impact))).toEqual([]);
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
  const toast = page.locator("#toastRegion .toast").filter({ hasText: "Data state updated" }).last();
  await expect(toast).toContainText("1 group with changed members");
  await expect(toast).not.toContainText("0 changes");
  const { project } = await exportProject(page), entry = project.audit.find(event => event.detail.startsWith("mem-only.json"));
  expect(entry.detail).toContain("1 group with changed members");
  expect(entry.detail).toContain("1 with more access");
  expect(entry.detail).not.toMatch(/\b0 (?:new|updated|changes)/u);

  // The same content again changes nothing and says so.
  const again = await reviewRefresh(page, membersOnly);
  await expect(statValue(again, "Groups with changed members")).toHaveText("0");
  await expect(again.locator("[data-import-impact]")).toContainText("Nobody gains or loses access");
});

test("the update dialog follows the same rules as What changed", async ({ page }) => {
  // The role grants an Endpoint permission, its assignment covers only Defender
  // for Office 365: a new member of the group gains nothing by it.
  const group = "41000000-0000-4000-8000-000000000004", jonas = "42000000-0000-4000-8000-000000000002";
  const withMembers = members => data => {
    payloadOf(data.defenderRoleAssignments[2]).appScopeIds = ["Mdo"];
    const membership = structuredClone(data.groupMemberships[1]);
    if (membership.sourceId) membership.sourceId = group;
    Object.assign(payloadOf(membership), { id: group, groupId: group, memberIds: members });
    data.groupMemberships.push(membership);
  };
  await refresh(page, await snapshotFile("one.json", { change: withMembers([]) }));
  const dialog = await reviewRefresh(page, await snapshotFile("two.json", { time: "2026-07-20T11:", id: "11000000-0000-4000-8000-000000000006", change: withMembers([jonas]) }));
  await expect(statValue(dialog, "Groups with changed members")).toHaveText("1");
  await expect(dialog.locator("[data-import-impact]")).not.toContainText("with more access");
});

test("the effect on people follows the decisions and does not block a large update", async ({ page }) => {
  test.setTimeout(120_000);
  const large = directUsers => fileOf(exporterShapedSnapshot({ membershipRows: 27_000, uniqueMembers: 19_000, directUsers }), "large.json");
  const dialog = page.getByRole("dialog");
  await refresh(page, large([1]));
  await page.locator('[data-view="io"]').click();
  const file = large([1, 2]), startedAt = Date.now();
  await page.locator("#refreshInput").setInputFiles(file);
  await expect(dialog.getByRole("heading", { name: "Review data state update" })).toBeVisible({ timeout: 20_000 });
  expect(Date.now() - startedAt).toBeLessThan(12_000);
  await expect(dialog.locator("[data-import-impact]")).toContainText(/person or group affected|people or groups affected|Nobody gains or loses access/u, { timeout: 20_000 });
});

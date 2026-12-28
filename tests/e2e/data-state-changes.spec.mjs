import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";

import { withRecomputedTenantSnapshotContentHash } from "../../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";
import { waitForSettledUi } from "./settled-ui.mjs";

const appUrl = "/dist/site/";
const extended = "demo-data/05-nordlicht-werke-extended-tenant-snapshot.json";
const tier0 = "41000000-0000-4000-8000-000000000007", hunters = "41000000-0000-4000-8000-000000000003", level1 = "41000000-0000-4000-8000-000000000001";
const jonas = "42000000-0000-4000-8000-000000000002";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem("rbac-changes-cleared") === "yes") return;
    localStorage.clear();
    sessionStorage.setItem("rbac-changes-cleared", "yes");
  });
});

// The next export of the same tenant, by default one hour later.
async function nextExport(change = () => {}, time = "2026-07-20T10:") {
  const snapshot = JSON.parse((await readFile(extended, "utf8")).replaceAll("2026-07-20T09:", time));
  snapshot.snapshotId = "11000000-0000-4000-8000-000000000006";
  const payload = item => item.payload ?? item;
  change(snapshot.data, { role: name => payload(snapshot.data.defenderRoleDefinitions.find(item => payload(item).displayName === name)), assignment: name => payload(snapshot.data.defenderRoleAssignments.find(item => payload(item).displayName === name)), members: id => payload(snapshot.data.groupMemberships.find(item => payload(item).groupId === id)), payload, snapshot });
  return { name: "next.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(withRecomputedTenantSnapshotContentHash(snapshot))) };
}

async function importSnapshot(page, file) {
  await page.goto(`${appUrl}#/io`);
  // The file field is part of the page before the application has started.
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
  await page.locator("#refreshInput").setInputFiles(file);
  const dialog = page.getByRole("dialog");
  const confirmation = dialog.locator("#importReducedEvidenceConfirm");
  await expect(dialog.getByRole("button", { name: "Update data state" })).toBeVisible();
  if (await confirmation.count()) await confirmation.check();
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.locator("#toastRegion")).toContainText("Data state updated");
}

const entry = (page, list, name) => page.locator(`#change-${list}-list > li`).filter({ has: page.locator(".access-holder-name", { hasText: name }) });
const objectEntry = (page, name, meta) => entry(page, "objects", name).filter({ has: page.locator(".access-holder-meta", { hasText: meta }) });

test("shows after an import who gained or lost access and why", async ({ page }) => {
  await importSnapshot(page, extended);
  await expect(page.locator("#ioCurrentData").getByRole("button", { name: "What changed?" })).toHaveCount(0);
  await importSnapshot(page, await nextExport((data, { role, assignment, members }) => {
    members(hunters).memberIds.push(jonas);
    members(tier0).memberIds = [];
    role("Nordlicht Vulnerability Manager").rolePermissions[0].allowedResourceActions.pop();
    assignment("Response, production").principalIds.push(level1);
  }));

  await page.locator("#ioCurrentData").getByRole("button", { name: "What changed?" }).click();
  await expect(page).toHaveURL(/#\/audit\/changes\/snapshot-/);
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "What changed", exact: true })).toBeVisible();
  await expect(dialog.locator("[data-change-limits]")).toHaveCount(0);

  const person = entry(page, "people", "Jonas Weber");
  await expect(person).toContainText("More and less access");
  await expect(person.locator('[data-change-direction="lost"]')).toContainText("Response (Manage)");
  await expect(person.locator('[data-change-direction="lost"]')).toContainText("No longer a member of the group “NW-SG-XDR-Tier0-Response”");
  await expect(person.locator('[data-change-direction="no-longer-eligible"]')).toContainText("Authorization (Read and manage)");
  await expect(entry(page, "people", "Mara Hoffmann")).toHaveCount(0);
  // Groups without known members stand for themselves.
  await expect(entry(page, "people", "NW-SG-XDR-SOC-Level1")).toContainText("Added to the assignment “Response, production”");

  await dialog.getByRole("tab", { name: /Roles and other objects/ }).click();
  await expect(objectEntry(page, "Nordlicht Vulnerability Manager", "Role")).toContainText("Less access");
  await expect(objectEntry(page, "Response, production", "Assignment")).toContainText("Assigned to: added NW-SG-XDR-SOC-Level1");
  await expect(objectEntry(page, "NW-SG-XDR-Threat-Hunting", "Group members")).toContainText("Members: added Jonas Weber");
  await page.locator("#changeObjectKind").selectOption("membership");
  await expect(page.locator("#change-objects-list > li")).toHaveCount(2);
  await page.locator("#changeObjectSearch").fill("tier0");
  await expect(page.locator("#change-objects-list > li")).toHaveCount(1);

  // The person view opens from the list, and the back button returns to the comparison.
  await dialog.getByRole("tab", { name: /People and groups/ }).click();
  await person.getByRole("button", { name: "Show all access Jonas Weber" }).click();
  await expect(page.locator("#effectiveAccessResultTitle")).toHaveText("Jonas Weber");
  await expect(dialog).toBeHidden();
  await page.goBack();
  await expect(dialog.getByRole("heading", { name: "What changed", exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Close", exact: true }).last().click();
  await expect(page).toHaveURL(/#\/audit$/);

  await page.goto(`${appUrl}#/overview`);
  const panel = page.locator("[data-data-state-changes]");
  await expect(panel).toContainText("3 people or groups affected: 2 with more access, 2 with less access");
  await panel.getByRole("button", { name: "Show changes" }).click();
  await expect(dialog.getByRole("heading", { name: "What changed", exact: true })).toBeVisible();
  await page.reload();
  await expect(dialog.getByRole("heading", { name: "What changed", exact: true })).toBeVisible();
});

test("a new export without changes reports no change", async ({ page }) => {
  await importSnapshot(page, extended);
  await importSnapshot(page, await nextExport());
  await page.goto(`${appUrl}#/overview`);
  await expect(page.locator("[data-data-state-changes]")).toContainText("Nothing changed in roles, assignments, groups, or device scopes.");
  await page.getByRole("button", { name: "Show changes" }).click();
  await expect(page.locator("#change-people-status")).toHaveText("No access of a person or group changed.");
});

test("a PIM activation that ended between two exports is no longer active", async ({ page }) => {
  await importSnapshot(page, extended);
  await importSnapshot(page, await nextExport(undefined, "2026-07-21T09:"));
  await page.locator("#ioCurrentData").getByRole("button", { name: "What changed?" }).click();
  const group = entry(page, "people", "NW-SG-XDR-RBAC administration");
  await expect(group.locator('[data-change-direction="deactivated"]')).toContainText("The assignment “Activated” has ended, role “Security Administrator”");
  await expect(group).toContainText("Less access");
});

test("a new role with an unknown effect affects the person, not certain in which way", async ({ page }) => {
  await importSnapshot(page, extended);
  await importSnapshot(page, await nextExport(data => {
    const mara = "42000000-0000-4000-8000-000000000001", add = (collection, payload) => data[collection].push({ ...data[collection][0], sourceId: payload.id, payload });
    const cloudApps = "892c5842-a9a6-463a-8041-72aa08ca3cf6", billing = "b0f54661-2d74-4c50-afa3-1ec803f12efe";
    [[cloudApps, "Cloud App Security Administrator"], [billing, "Billing Administrator"]].forEach(([id, displayName], index) => {
      add("entraRoleDefinitions", { id, templateId: id, displayName, description: "", isBuiltIn: true, rolePermissions: [{ allowedResourceActions: [] }] });
      add("entraRoleAssignments", { id: `71000000-0000-4000-8000-00000000002${index}`, roleDefinitionId: id, principalId: index ? jonas : mara, directoryScopeId: "/", appScopeId: null });
    });
  }));
  await page.goto(`${appUrl}#/overview`);
  await expect(page.locator("[data-data-state-changes]")).toContainText("1 person or group affected: 1 not certain");
  await page.locator("[data-data-state-changes]").getByRole("button", { name: "Show changes" }).click();
  const person = entry(page, "people", "Mara Hoffmann");
  await expect(person).toContainText("Not certain");
  await expect(person.locator('[data-change-direction="undetermined"]')).toContainText("Role “Cloud App Security Administrator”: it is not known what this role allows in Defender");
  await expect(person.locator('[data-change-direction="undetermined"]')).toContainText("Why: New role “Cloud App Security Administrator”");
  await expect(entry(page, "people", "Jonas Weber")).toHaveCount(0);
});

test("names where a new permission applies, and the part of the directory", async ({ page }) => {
  await importSnapshot(page, extended);
  await importSnapshot(page, await nextExport(data => {
    data.entraRoleAssignments.push({ ...data.entraRoleAssignments[0], sourceId: "71000000-0000-4000-8000-000000000030", payload: { ...data.entraRoleAssignments[0].payload, id: "71000000-0000-4000-8000-000000000030", principalId: "42000000-0000-4000-8000-000000000001", directoryScopeId: "/administrativeUnits/1" } });
  }));
  await page.locator("#ioCurrentData").getByRole("button", { name: "What changed?" }).click();
  const gained = entry(page, "people", "Mara Hoffmann").locator('[data-change-direction="gained"]');
  await expect(gained).toContainText("Response (Manage)");
  await expect(gained.locator(".change-item-line").filter({ hasText: /^Only in Microsoft Defender for Office 365 \(.*Response/u })).toHaveCount(1);
  await expect(gained).toContainText("Assigned only for /administrativeUnits/1. Microsoft does not document the effect in Defender");
});

test("members that the newer file does not contain are no loss", async ({ page }) => {
  await importSnapshot(page, extended);
  await page.goto(`${appUrl}#/io`);
  await page.locator("#refreshInput").setInputFiles(await nextExport(data => { data.groupMemberships = data.groupMemberships.filter(item => item.payload.groupId !== tier0); }));
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Members of NW-SG-XDR-Tier0-Response: not in the new data state");
  await expect(dialog).toContainText("Jonas Weber: not certain");
  await dialog.locator('input[type="checkbox"]').evaluateAll(boxes => boxes.forEach(box => { if (!box.checked) box.click(); }));
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(page.locator("#toastRegion")).toContainText("members of 1 group not in the new data state");
  await page.locator("#ioCurrentData").getByRole("button", { name: "What changed?" }).click();
  await expect(page.locator("[data-change-limits]")).toContainText("The current state does not contain the members of 1 group: NW-SG-XDR-Tier0-Response.");
  const person = entry(page, "people", "Jonas Weber");
  await expect(person).toContainText("Not certain");
  await expect(person.locator('[data-change-direction="no-longer-captured"]').first()).toContainText("Through: group “NW-SG-XDR-Tier0-Response”");
  await expect(person.locator('[data-change-direction="lost"]')).toHaveCount(0);
  await dialog.getByRole("tab", { name: /Roles and other objects/ }).click();
  await expect(objectEntry(page, "NW-SG-XDR-Tier0-Response", "Group members")).toContainText("No longer captured");
  await expect(page.locator("#change-objects-list")).not.toContainText("removed Jonas Weber");
});

test("a role that is missing in a file is no longer observed, never removed", async ({ page }) => {
  await importSnapshot(page, extended);
  await importSnapshot(page, await nextExport((data, { payload }) => {
    const missing = data.defenderRoleDefinitions.find(item => payload(item).displayName === "Nordlicht Threat Hunter");
    data.defenderRoleAssignments = data.defenderRoleAssignments.filter(item => payload(item).roleDefinitionId !== payload(missing).id);
    data.defenderRoleDefinitions = data.defenderRoleDefinitions.filter(item => item !== missing);
  }));
  await page.locator("#ioCurrentData").getByRole("button", { name: "What changed?" }).click();
  await expect(entry(page, "people", "Mara Hoffmann").locator('[data-change-direction="unobserved"]')).toContainText("The role “Nordlicht Threat Hunter” is not in the newer data state");
  await expect(entry(page, "people", "Mara Hoffmann")).toContainText("Not certain");
  await page.getByRole("tab", { name: /Roles and other objects/ }).click();
  await expect(entry(page, "objects", "Nordlicht Threat Hunter")).toContainText("No longer observed");
  await expect(page.locator("#change-objects-list")).not.toContainText("Removed");
});

test("a smaller export does not claim that people lost access", async ({ page }) => {
  await importSnapshot(page, extended);
  await importSnapshot(page, await nextExport((data, { snapshot }) => {
    data.groupMemberships = [];
    snapshot.sources = snapshot.sources.filter(source => !source.collections.includes("groupMemberships"));
  }));
  await page.locator("#ioCurrentData").getByRole("button", { name: "What changed?" }).click();
  await expect(page.locator("[data-change-limits]")).toContainText("The current state does not completely contain: group members.");
  await expect(entry(page, "people", "Jonas Weber").locator("[data-change-direction]").first()).toHaveAttribute("data-change-direction", "no-longer-captured");
  await expect(page.locator('[data-change-direction="lost"]')).toHaveCount(0);
  const less = page.getByRole("dialog").locator(".effective-summary-item").filter({ hasText: "Less access" }).locator("strong");
  await expect(less).toHaveText("0");
});

test("versions of another tenant cannot be compared, and a deleted version is explained", async ({ page }) => {
  await importSnapshot(page, extended);
  await page.goto(`${appUrl}#/overview`);
  await expect(page.locator("[data-data-state-changes]")).toHaveCount(0);
  await page.goto(`${appUrl}#/audit`);
  const demoVersion = page.locator(".snapshot").filter({ hasText: "Contoso-Demo" });
  await expect(demoVersion.getByRole("button", { name: /Compare version/ }).first()).toBeDisabled();
  await demoVersion.getByRole("button", { name: /Compare version with the current state/ }).last().click();
  await expect(page.locator("#appInfoPopover")).toContainText("belongs to the tenant “Contoso-Demo”");
  await page.keyboard.press("Escape");
  await page.goto(`${appUrl}#/audit/changes/snapshot-deleted`);
  await expect(page.locator("#toastRegion")).toContainText("The version for this comparison was deleted");
  await expect(page).toHaveURL(/#\/audit$/);
});

test("compares with any earlier version of the same tenant", async ({ page }) => {
  await importSnapshot(page, extended);
  await importSnapshot(page, await nextExport((data, { members }) => { members(hunters).memberIds.push(jonas); }));
  await importSnapshot(page, await nextExport((data, { members, snapshot }) => { members(hunters).memberIds.push(jonas); snapshot.snapshotId = "11000000-0000-4000-8000-000000000007"; }, "2026-07-20T11:"));
  await page.locator("#ioCurrentData").getByRole("button", { name: "What changed?" }).click();
  await expect(page.locator("#change-people-status")).toHaveText("No access of a person or group changed.");
  const versions = page.locator("#changeVersion option");
  await expect(versions).toHaveCount(2);
  const oldest = await versions.last().getAttribute("value");
  await page.locator("#changeVersion").selectOption(oldest);
  await expect(page).toHaveURL(new RegExp(`${oldest}$`, "u"));
  await expect(page.locator("#changeVersion")).toHaveValue(oldest);
  await expect(entry(page, "people", "Jonas Weber").locator('[data-change-direction="scope"]')).toContainText("New member of the group “NW-SG-XDR-Threat-Hunting”");
});

test("compares a local model with a saved version", async ({ page }) => {
  await page.goto(`${appUrl}#/matrix`);
  await expect(page.getByRole("heading", { level: 1, name: "Roles × permissions" })).toBeVisible();
  await page.locator("#quickSaveBtn").click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: /Save/ }).last().click();
  await expect(dialog).toBeHidden();
  await page.locator("#editModeBtn").click();
  await dialog.getByRole("button", { name: "Activate editing" }).click();
  await page.locator('[data-role="role-tier1"][data-permission="sec.response"]').click();
  await page.evaluate(() => { location.hash = "#/audit"; });
  await page.locator(".snapshot").getByRole("button", { name: /Compare version/ }).first().click();
  await expect(dialog).toContainText("open draft");
  await expect(entry(page, "people", "Anna Berger").locator('[data-change-direction="gained"]')).toContainText("The role “SOC analysis (Tier 1)” was extended");
});

test("shows names from the tenant as text, never as markup", async ({ page }) => {
  const markup = `<img src=x onerror="window.__injected=1"><script>window.__injected=1</script>`;
  await importSnapshot(page, extended);
  await importSnapshot(page, await nextExport((data, { role, assignment, payload }) => {
    role("Nordlicht Incident Responder").displayName = `${markup}Role`;
    assignment("Response, production").displayName = `${markup}Assignment`;
    payload(data.principals.find(item => payload(item).id === jonas)).displayName = `${markup}Person`;
    data.groupMemberships.forEach(item => { if (payload(item).groupId === hunters) payload(item).memberIds.push(jonas); });
  }));
  await page.goto(`${appUrl}#/access/permission/sec.response`);
  await expect(page.locator("#accessHolderResults")).toContainText("<img src=x");
  await page.goto(`${appUrl}#/overview`);
  await page.getByRole("button", { name: "Show changes" }).click();
  await expect(page.locator("#change-people-list")).toContainText("<img src=x");
  await page.getByRole("tab", { name: /Roles and other objects/ }).click();
  await expect(page.locator("#change-objects-list")).toContainText("<img src=x");
  expect(await page.evaluate(() => [window.__injected, document.querySelectorAll("#modal img, #mainContent img[src='x']").length])).toEqual([undefined, 0]);
});

test("an open comparison survives when another tab deletes its version", async ({ context, page }) => {
  await importSnapshot(page, extended);
  await importSnapshot(page, await nextExport((data, { members }) => { members(hunters).memberIds.push(jonas); }));
  await page.locator("#ioCurrentData").getByRole("button", { name: "What changed?" }).click();
  await expect(entry(page, "people", "Jonas Weber")).toBeVisible();
  const version = new URL(page.url()).hash.split("/").at(-1);
  const other = await context.newPage();
  await other.goto(`${appUrl}#/audit`);
  await other.locator(`[data-delete-snapshot="${version}"]`).click();
  await other.locator("#modalConfirmBtn").click();
  await expect(other.locator(`[data-delete-snapshot="${version}"]`)).toHaveCount(0);
  await expect(entry(page, "people", "Jonas Weber")).toBeVisible();
  await page.keyboard.press("Escape");
  await page.goto(`${appUrl}#/audit/changes/${version}`);
  await expect(page.locator("#toastRegion")).toContainText("The version for this comparison was deleted");
});

for (const width of [320, 1280]) {
  test(`the comparison stays readable and accessible at ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await importSnapshot(page, extended);
    await importSnapshot(page, await nextExport((data, { members, assignment }) => { members(hunters).memberIds.push(jonas); assignment("Response, production").appScopeIds.pop(); }));
    await page.locator("#ioCurrentData").getByRole("button", { name: "What changed?" }).click();
    await expect(page.locator("#change-people-list > li").first()).toBeVisible();
    for (const tab of [/People and groups/, /Roles and other objects/]) {
      await page.getByRole("tab", { name: tab }).click();
      const overflow = await page.evaluate(() => ["#modalBody", ".access-holder", ".change-items", ".change-compare", ".access-holder-filters"].flatMap(selector => [...document.querySelectorAll(selector)].map(element => [selector, element.scrollWidth - element.clientWidth])).filter(([, value]) => value > 1));
      expect(overflow).toEqual([]);
      await waitForSettledUi(page);
      const result = await new AxeBuilder({ page }).include("#modal").analyze();
      expect(result.violations.map(item => [item.id, item.nodes.map(node => node.target)])).toEqual([]);
    }
  });
}

import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

import { readFile } from "node:fs/promises";

import { withRecomputedTenantSnapshotContentHash } from "../../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";
import { waitForSettledUi } from "./settled-ui.mjs";

const appUrl = "/dist/site/";
const extendedSnapshot = "demo-data/05-nordlicht-werke-extended-tenant-snapshot.json";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem("rbac-holders-cleared") === "yes") return;
    localStorage.clear();
    sessionStorage.setItem("rbac-holders-cleared", "yes");
  });
});

async function importSnapshot(page, file = extendedSnapshot) {
  await page.goto(`${appUrl}#/io`);
  // The file field is part of the page before the application has started.
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
  await page.locator("#refreshInput").setInputFiles(file);
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.locator("#toastRegion")).toContainText("Data state updated");
}

async function changedSnapshot(change) {
  const snapshot = JSON.parse(await readFile(extendedSnapshot, "utf8"));
  change(snapshot.data);
  return { name: "changed.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(withRecomputedTenantSnapshotContentHash(snapshot))) };
}
const tier0 = "41000000-0000-4000-8000-000000000007";
const addMember = (data, payload) => {
  data.principals.push({ ...data.principals[0], sourceId: payload.id, payload });
  data.groupMemberships.find(item => item.payload.groupId === tier0).payload.memberIds.push(payload.id);
};

const holder = (page, name) => page.locator("[data-access-holder]").filter({ has: page.locator(".access-holder-name", { hasText: name }) });

test("answers who can use a permission, with the way of each person", async ({ page }) => {
  await page.goto(`${appUrl}#/access`);
  const lens = page.getByRole("group", { name: "Direction of the question" });
  await expect(lens.getByRole("button", { name: "By person or group" })).toHaveAttribute("aria-pressed", "true");
  await lens.getByRole("button", { name: "By permission" }).click();
  await expect(page.locator("#accessHolderTitle")).toBeFocused();

  await page.getByLabel("Search permissions").fill("basic live");
  await page.getByRole("option", { name: /Basic live response/ }).click();
  await expect(page).toHaveURL(/#\/access\/permission\/sec\.live\.basic$/);
  await expect(page.getByRole("heading", { level: 2, name: "Who can use “Basic live response”?" })).toBeVisible();

  const david = holder(page, "David Klein");
  await expect(david).toHaveAttribute("data-status", "modeled");
  await expect(david.getByRole("list", { name: "Way to the permission" }).getByRole("listitem")).toHaveText(["Group SG-XDR-SOC-Tier2", "Assignment Global response (Tier 2)", "Role SOC response (Tier 2)"]);
  await expect(holder(page, "Anna Berger")).toHaveCount(0);

  // The second assigned group has no known members. The answer must say so.
  await expect(page.locator("[data-access-completeness]")).toHaveAttribute("data-access-completeness", "partial");
  await expect(page.locator("[data-access-completeness]")).toContainText("1 assigned group has no known members");
  await expect(page.locator("#accessGroupResults")).toContainText("SG-XDR-Tier0-Response");
  await expect(page.locator("#accessGroupResults")).toContainText("No known members");
});

test("both directions agree and the back button returns to the question", async ({ page }) => {
  await importSnapshot(page);
  await page.goto(`${appUrl}#/access/permission/sec.response`);
  const jonas = holder(page, "Jonas Weber");
  await expect(jonas.locator("[data-access-way]")).toHaveCount(2);
  await expect(jonas).toContainText("Nordlicht Incident Responder");
  await expect(jonas).toContainText("Eligible in PIM, not activated");

  await jonas.getByRole("button", { name: "Show all access of Jonas Weber" }).click();
  await expect(page).toHaveURL(/#\/access\/principal\//);
  await expect(page.locator("#effectiveAccessResultTitle")).toHaveText("Jonas Weber");
  await expect(page.locator(".effective-path").filter({ hasText: "Nordlicht Incident Responder" })).toContainText("Response");

  await page.goBack();
  await expect(page.getByRole("heading", { level: 2, name: "Who can use “Response”?" })).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading", { level: 2, name: "Who can use “Response”?" })).toBeVisible();
  await expect(holder(page, "Jonas Weber")).toBeVisible();

  await page.getByRole("button", { name: "Effective access – Review" }).click();
  await expect(page).toHaveURL(/#\/access$/);
  await expect(page.locator("#effectiveAccessResultTitle")).toBeVisible();
});

test("opens the access of a person who is already selected in the person view", async ({ page }) => {
  await importSnapshot(page);
  await page.goto(`${appUrl}#/access`);
  await page.locator("[data-effective-principal]").filter({ hasText: "Jonas Weber" }).click();
  await expect(page.locator("#effectiveAccessResultTitle")).toHaveText("Jonas Weber");
  await page.goto(`${appUrl}#/access/permission/sec.response`);
  await holder(page, "Jonas Weber").getByRole("button", { name: "Show all access of Jonas Weber" }).click();
  await expect(page).toHaveURL(/#\/access\/principal\//);
  await expect(page.locator("#effectiveAccessResultTitle")).toHaveText("Jonas Weber");
  await expect(page.locator("#effectiveAccessResultTitle")).toBeFocused();
  await expect(page.getByRole("button", { name: "By person or group" })).toHaveAttribute("aria-pressed", "true");
  await page.goBack();
  await expect(page.getByRole("heading", { level: 2, name: "Who can use “Response”?" })).toBeVisible();
});

test("keeps eligible, ended and unsuitable assignments out of the active count", async ({ page }) => {
  await importSnapshot(page);
  await page.goto(`${appUrl}#/access/permission/auth.authorization`);
  const jonas = holder(page, "Jonas Weber");
  await expect(jonas).toHaveAttribute("data-status", "inactive");
  const tile = label => page.locator(".effective-summary-item").filter({ hasText: label }).locator("strong");
  await expect(tile("Active").first()).toHaveText("0");
  await expect(tile("Not active now")).toHaveText("1");
  await expect(page.locator("#accessGroupResults")).toContainText("Ended");
  await page.getByLabel("Status").selectOption("active");
  await expect(page.getByText("No match for the search and filters")).toBeVisible();
});

test("answers who can access a device scope and narrows to one permission", async ({ page }) => {
  await page.goto(`${appUrl}#/scopes`);
  await page.locator('[data-scope-id="dg-prod-servers"]').getByRole("button").last().click();
  await page.getByRole("dialog").getByRole("button", { name: "Who can access this device scope?" }).click();
  await expect(page).toHaveURL(/#\/access\/device-access\/dg-prod-servers$/);
  await expect(page.getByRole("heading", { level: 2, name: "Who can access “Production servers”?" })).toBeVisible();
  const david = holder(page, "David Klein");
  await expect(david).toContainText("Permissions:");
  await page.locator("#accessScopePermission").selectOption("sec.live.basic");
  await expect(david).toBeVisible();
  await expect(david).not.toContainText("Permissions:");
  await page.locator("#accessScopePermission").selectOption("posture.baseline");
  await expect(david).toHaveCount(0);
});

test("opens the question from the matrix header and from a matrix cell", async ({ page }) => {
  await page.goto(`${appUrl}#/matrix`);
  await page.getByRole("button", { name: "Open details for Alerts" }).first().click();
  await page.locator("#appInfoPopover").getByRole("button", { name: "Who can do this?" }).click();
  await expect(page).toHaveURL(/#\/access\/permission\/sec\.alerts$/);
  await expect(page.locator("#appInfoPopover")).toBeHidden();
  await expect(holder(page, "Anna Berger")).toBeVisible();

  await page.goto(`${appUrl}#/matrix`);
  await page.locator('.grant-btn[data-role="role-tier2"][data-permission="sec.response"]').click();
  await page.getByRole("dialog").getByRole("button", { name: "Who can do this?" }).click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page).toHaveURL(/#\/access\/permission\/sec\.response$/);
  await expect(page.locator("#accessHolderTitle")).toBeFocused();
});

test("searches the list, supports the keyboard and rejects unknown links", async ({ page }) => {
  await page.goto(`${appUrl}#/access/permission/sec.data.basic`);
  const search = page.getByLabel("Search in this list");
  await search.fill("tier 1");
  await expect(page.locator("#accessHolderResults > li")).toHaveCount(1);
  await expect(search).toBeFocused();
  await search.press("Escape");
  await expect(search).toHaveValue("");
  await expect(page.locator("#accessHolderResults > li")).toHaveCount(2);

  await page.locator('#accessSubjectResults [aria-selected="true"]').focus();
  await page.keyboard.press("ArrowDown");
  await expect(page.locator('[data-access-subject]:focus')).toContainText("Alerts");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/#\/access\/permission\/sec\.alerts$/);

  await page.goto(`${appUrl}#/access/permission/does.not.exist`);
  await expect(page).toHaveURL(/#\/access$/);
  await expect(page.locator("#toastRegion")).toContainText("Inventory object not found");
  await expect(page.locator("#effectiveAccessResultTitle")).toBeVisible();
});

test("follows a draft change without a reload", async ({ page }) => {
  await page.goto(`${appUrl}#/matrix`);
  await expect(page.getByRole("heading", { level: 1, name: "Roles × permissions" })).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.getByRole("dialog").getByRole("button", { name: "Activate editing" }).click();
  await page.locator('[data-role="role-tier1"][data-permission="sec.response"]').click();
  await page.evaluate(() => { location.hash = "#/access/permission/sec.response"; });
  await expect(holder(page, "Anna Berger")).toBeVisible();
  await page.keyboard.press("ControlOrMeta+z");
  await expect(holder(page, "Anna Berger")).toHaveCount(0);
});

test("keeps accounts with the same name apart and names service identities", async ({ page }) => {
  await importSnapshot(page, await changedSnapshot(data => {
    addMember(data, { id: "42000000-0000-4000-8000-000000000009", displayName: "Jonas Weber", userPrincipalName: "adm-jonas.weber@nordlicht.example", "@odata.type": "#microsoft.graph.user" });
    addMember(data, { id: "43000000-0000-4000-8000-000000000001", displayName: "Automation App", "@odata.type": "#microsoft.graph.servicePrincipal" });
  }));
  await page.goto(`${appUrl}#/access/permission/sec.response`);
  await expect(page.locator("#accessHolderResults > li")).toHaveCount(3);
  await expect(holder(page, "Automation App")).toContainText("Service identity");
  const admin = page.locator("#accessHolderResults > li").filter({ hasText: "adm-jonas.weber@nordlicht.example" });
  await admin.getByRole("button", { name: "Show all access of Jonas Weber" }).click();
  await expect(page.locator(".effective-identity-meta")).toContainText("adm-jonas.weber@nordlicht.example");
});

test("another tenant leaves no search, selection or person of the previous one", async ({ page }) => {
  await page.goto(`${appUrl}#/access/device-access/dg-prod-servers`);
  await page.getByLabel("Search in this list").fill("David");
  await expect(holder(page, "David Klein")).toBeVisible();
  await importSnapshot(page);
  await page.goto(`${appUrl}#/access/device-access/dg-prod-servers`);
  await expect(page.locator("#toastRegion")).toContainText("Inventory object not found");
  await expect(page).toHaveURL(/#\/access$/);
  await page.getByRole("button", { name: "By permission" }).click();
  await expect(page.getByLabel("Search in this list")).toHaveValue("");
  await expect(page.locator("#mainContent")).not.toContainText("David Klein");
});

for (const width of [320, 760, 1280]) {
  test(`stays readable and accessible at ${width} px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await importSnapshot(page);
    for (const route of ["permission/sec.response", "device-access/10"]) {
      await page.goto(`${appUrl}#/access/${route}`);
      await expect(page.locator("#accessHolderTitle")).toBeVisible();
      const overflow = await page.evaluate(() => ["html", "#mainContent", ".access-lens", ".effective-result", ".access-holder", ".access-way", ".access-holder-filters"].flatMap(selector => [...document.querySelectorAll(selector)].map(element => [selector, element.scrollWidth - element.clientWidth])).filter(([, value]) => value > 1));
      expect(overflow).toEqual([]);
      await waitForSettledUi(page);
      const result = await new AxeBuilder({ page }).include("#mainContent").analyze();
      expect(result.violations.map(item => [item.id, item.nodes.map(node => node.target)])).toEqual([]);
    }
  });
}

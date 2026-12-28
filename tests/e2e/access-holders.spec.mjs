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

// Mara directly holds Entra roles in a data state that contains the members of
// every assigned group.
const mara = "42000000-0000-4000-8000-000000000001", cloudAppSecurity = "892c5842-a9a6-463a-8041-72aa08ca3cf6", billing = "b0f54661-2d74-4c50-afa3-1ec803f12efe";
const wrapped = (data, collection, payload) => data[collection].push({ ...data[collection][0], sourceId: payload.id, payload });
function completeMembers(data) {
  const known = new Set(data.groupMemberships.map(item => item.payload.groupId));
  data.principals.filter(item => item.payload["@odata.type"].endsWith("group") && !known.has(item.sourceId)).forEach(item => wrapped(data, "groupMemberships", { id: item.sourceId, groupId: item.sourceId, memberIds: [], relationship: "transitive" }));
}
function assignEntraRole(data, target, templateId, displayName, { isBuiltIn = true, directoryScopeId = "/" } = {}) {
  const number = String(data.entraRoleAssignments.length + 10).padStart(12, "0");
  if (!data.entraRoleDefinitions.some(item => item.sourceId === templateId)) wrapped(data, "entraRoleDefinitions", { id: templateId, templateId, displayName, description: "", isBuiltIn, rolePermissions: [{ allowedResourceActions: ["microsoft.directory/users/standard/read"] }] });
  wrapped(data, "entraRoleAssignments", { id: `71000000-0000-4000-8000-${number}`, roleDefinitionId: templateId, principalId: target, directoryScopeId, appScopeId: null });
}
const completeness = page => page.locator("[data-access-completeness]");
// A complete data state that was captured two hours ago; older data prove nothing.
async function currentSnapshot(change, status = "complete") {
  const snapshot = JSON.parse(await readFile(extendedSnapshot, "utf8")), time = offset => new Date(Date.now() - 7_200_000 + offset).toISOString();
  completeMembers(snapshot.data);
  change(snapshot.data, snapshot.sources);
  Object.assign(snapshot, { status, capturedAt: time(0), publishedAt: time(60_000) });
  snapshot.sources.forEach(source => Object.assign(source, { startedAt: time(-20_000), completedAt: time(30_000) }));
  Object.values(snapshot.data).flat().forEach(item => { item.capturedAt = time(0); });
  return { name: "current.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(withRecomputedTenantSnapshotContentHash(snapshot))) };
}

test("names a role whose effect in Defender is not known instead of calling the answer complete", async ({ page }) => {
  await importSnapshot(page, await currentSnapshot(data => {
    data.defenderRoleDefinitions.forEach(item => { item.payload.rolePermissions[0].allowedResourceActions = item.payload.rolePermissions[0].allowedResourceActions.filter(action => !action.includes("provider-preview")); });
    assignEntraRole(data, mara, billing, "Billing Administrator");
    assignEntraRole(data, mara, cloudAppSecurity, "Cloud App Security Administrator");
    assignEntraRole(data, mara, "ffffffff-0000-4000-8000-000000000001", "Brand New Administrator");
  }));
  await page.goto(`${appUrl}#/access/permission/sec.alerts`);
  await expect(completeness(page)).toHaveAttribute("data-access-completeness", "partial");
  await expect(completeness(page).locator("li")).toHaveText(["It is not known what 1 assigned role allows in Defender: Cloud App Security Administrator.", /^Not assessed: “Brand New Administrator”\./u]);
  await expect(holder(page, "Mara Hoffmann")).toHaveCount(0);
  // The same role cannot start a live response session, and Billing Administrator has no effect at all.
  await page.goto(`${appUrl}#/access/permission/sec.live.basic`);
  await expect(completeness(page)).toHaveAttribute("data-access-completeness", "complete");
  await expect(completeness(page)).toContainText("Not assessed: “Brand New Administrator”. The role list of this application does not contain this built-in Entra role. Check in Microsoft Learn whether it works in Defender.");

  await page.goto(`${appUrl}#/access/principal/${mara}`);
  await expect(page.locator("#effectiveAccessResultTitle")).toHaveText("Mara Hoffmann");
  const path = name => page.locator(".effective-path").filter({ hasText: name });
  await expect(path("Cloud App Security Administrator")).toContainText("This role works in Microsoft Defender for Cloud Apps, Microsoft Defender for Identity. It is not known which permissions it grants there.");
  await expect(path("Billing Administrator").locator(".effective-path-head .badge")).toHaveText("No Defender permission");
  await expect(path("Billing Administrator")).toContainText("Microsoft documents no Defender permission for this role.");
});

test("names roles with built-in access in Defender for Cloud Apps without questioning the answer", async ({ page }) => {
  await importSnapshot(page, await currentSnapshot(data => {
    data.defenderRoleDefinitions.forEach(item => { item.payload.rolePermissions[0].allowedResourceActions = item.payload.rolePermissions[0].allowedResourceActions.filter(action => !action.includes("provider-preview")); });
    assignEntraRole(data, mara, "5f2222b1-57c3-48ba-8ad5-d4759f1fde6f", "Security Operator");
  }));
  await page.goto(`${appUrl}#/access/permission/sec.alerts`);
  await expect(completeness(page)).toHaveAttribute("data-access-completeness", "complete");
  await expect(completeness(page)).toContainText("Not assessed: Security Operator also has built-in access in Microsoft Defender for Cloud Apps.");
  await expect(holder(page, "Mara Hoffmann")).toHaveCount(0);
  await page.goto(`${appUrl}#/access/permission/sec.live.basic`);
  await expect(holder(page, "Mara Hoffmann")).toBeVisible();
  await expect(completeness(page)).not.toContainText("Not assessed");
});

test("keeps a long list of roles with an unknown effect readable", async ({ page }) => {
  await importSnapshot(page, await currentSnapshot(data => {
    for (let index = 1; index <= 20; index += 1) assignEntraRole(data, mara, `95000000-0000-4000-8000-${String(index).padStart(12, "0")}`, `Own role ${String(index).padStart(2, "0")}`, { isBuiltIn: false });
  }));
  await page.goto(`${appUrl}#/access/permission/sec.alerts`);
  const gap = completeness(page).locator("li").filter({ hasText: "It is not known" });
  await expect(gap).toContainText("It is not known what 20 assigned roles allow in Defender: Own role 01, Own role 02, Own role 03, Own role 04, Own role 05 and 15 more.");
  await expect(gap.locator(".access-gap-more")).not.toHaveAttribute("open");
  await gap.getByText("Show 15 more names").click();
  await expect(gap.locator(".access-gap-more")).toHaveAttribute("open");
  await expect(gap.locator(".access-gap-more")).toContainText("Own role 20");
  await page.setViewportSize({ width: 320, height: 800 });
  expect(await page.locator(".effective-decision").evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(1);
  await waitForSettledUi(page);
  expect((await new AxeBuilder({ page }).include("#mainContent").analyze()).violations.map(item => item.id)).toEqual([]);
});

test("names the data sources and the scope in which a permission really applies", async ({ page }) => {
  await importSnapshot(page, await currentSnapshot(data => {
    assignEntraRole(data, mara, "5d6b6bb7-de71-4623-b4af-96380a352509", "Security Reader");
    assignEntraRole(data, mara, "fe930be7-5e62-47db-91af-98c3a49a38b1", "User Administrator", { directoryScopeId: "/administrativeUnits/a7000000-0000-4000-8000-000000000001" });
  }));
  await page.goto(`${appUrl}#/access/permission/sec.response`);
  const reader = holder(page, "Mara Hoffmann");
  await expect(reader).toHaveAttribute("data-status", "confirmed");
  await expect(reader.locator(".access-holder-reach")).toHaveText("Only in Microsoft Defender for Office 365");
  await expect(holder(page, "Jonas Weber").locator("[data-access-way]").first()).toContainText("Scope: Production servers, Tier 0 systems");

  await page.goto(`${appUrl}#/access/permission/posture.exposure`);
  await expect(reader).toContainText("Assigned only for /administrativeUnits/a7000000-0000-4000-8000-000000000001. Microsoft does not document the effect in Defender");
  await page.goto(`${appUrl}#/access/device-access/10`);
  await expect(reader).toHaveAttribute("data-status", "possible");
  await expect(reader).toContainText("Access to device data may need more configuration in Defender for Endpoint");
  await expect(completeness(page)).toContainText("The access list of this device scope is not in this data state.");

  await page.goto(`${appUrl}#/access/principal/${mara}`);
  await expect(page.locator(".effective-path").filter({ hasText: "Security Reader" }).locator(".effective-grant").filter({ hasText: "sec.response" })).toContainText("Only in Microsoft Defender for Office 365");
});

test("does not call an administrator of a part of the directory an administrator of every device", async ({ page }) => {
  await importSnapshot(page, await currentSnapshot(data => {
    assignEntraRole(data, mara, "194ae4cb-b126-40b2-bd5b-6091b380977d", "Security Administrator", { directoryScopeId: "/administrativeUnits/1" });
    assignEntraRole(data, "42000000-0000-4000-8000-000000000002", "194ae4cb-b126-40b2-bd5b-6091b380977d", "Security Administrator");
  }));
  await page.goto(`${appUrl}#/access/device-access/10`);
  await expect(holder(page, "Mara Hoffmann")).toContainText("Assigned only for /administrativeUnits/1. Microsoft does not document the effect in Defender");
  await expect(holder(page, "Mara Hoffmann")).not.toContainText("reach every device");
  await expect(holder(page, "Jonas Weber")).toContainText("Global and Security Administrators reach every device");
  await page.goto(`${appUrl}#/access/permission/sec.alerts`);
  await expect(holder(page, "Jonas Weber").locator(".access-holder-reach")).toHaveText("Documented for Microsoft Defender for Endpoint, Microsoft Defender for Identity, Microsoft Defender for Office 365; also has built-in access in Microsoft Defender for Cloud Apps");
});

test("keeps the known members of a group when another source is missing", async ({ page }) => {
  await importSnapshot(page, await currentSnapshot((data, sources) => {
    sources.push({ ...structuredClone(sources[0]), id: "defender-device-groups-portal", kind: "portal-evidence", apiVersion: null, endpoint: null, pages: 0, collections: ["deviceGroupObservations"] });
    Object.assign(sources.find(source => source.collections.includes("pimActiveInstances")), { status: "unavailable", errors: [{ code: "graph.pim-license-required", message: "No license.", retryable: false }] });
    data.pimActiveInstances = [];
    wrapped(data, "defenderRoleAssignments", { id: "32000000-0000-4000-8000-000000000050", displayName: "All devices", roleDefinitionId: "22000000-0000-4000-8000-000000000001", principalIds: [mara], appScopeIds: ["Mde"] });
    Object.assign(data.deviceGroupObservations[0], { sourceKind: "portal-evidence", payload: { id: "10", name: "Tier 0 systems", rank: "1", remediation: "Full remediation", rules: "Tag = tier0", accessGroupIds: [tier0], deviceIds: [] } });
  }, "partial"));
  await page.goto(`${appUrl}#/access/device-access/10`);
  await expect(page.locator("#accessHolderTitle")).toBeVisible();
  await expect(holder(page, "Mara Hoffmann")).toHaveCount(0);
  await expect(page.locator('[data-access-holder][data-status="indeterminate"]')).toHaveCount(0);
  await expect(completeness(page)).toContainText("The data state is partial or no longer current.");
  await expect(completeness(page)).not.toContainText("not completely known");
});

test("names the data sources in the person view only where they differ from the assignment", async ({ page }) => {
  await page.goto(`${appUrl}#/access/principal/usr-anna`);
  await expect(page.locator("#effectiveAccessResultTitle")).toHaveText("Anna Berger");
  const grant = permission => page.locator(".effective-path .effective-grant").filter({ hasText: permission });
  await expect(grant("posture.vulnerability")).toContainText("Only in Microsoft Defender for Endpoint, Microsoft Defender Vulnerability Management");
  await expect(grant("sec.alerts")).toContainText("Only in Microsoft Defender for Endpoint, Microsoft Defender for Identity, Microsoft Defender for Office 365");
  // It applies in every data source of the assignment, and these stand next to it.
  await expect(grant("sec.data.basic")).toBeVisible();
  await expect(grant("sec.data.basic")).not.toContainText("Only in");
  // The list by permission shows the data sources nowhere else.
  await page.goto(`${appUrl}#/access/permission/sec.data.basic`);
  await expect(holder(page, "Anna Berger").locator(".access-holder-reach")).toContainText("Only in");
});

test("does not leave out people when the members of an access group are not known", async ({ page }) => {
  await importSnapshot(page, await currentSnapshot((data, sources) => {
    sources.push({ ...structuredClone(sources[0]), id: "defender-device-groups-portal", kind: "portal-evidence", apiVersion: null, endpoint: null, pages: 0, collections: ["deviceGroupObservations"] });
    const closed = "41000000-0000-4000-8000-000000000099";
    data.principals.push({ ...data.principals[0], sourceId: closed, payload: { ...data.principals[0].payload, id: closed, displayName: "NW-SG-Closed" } });
    wrapped(data, "defenderRoleAssignments", { id: "32000000-0000-4000-8000-000000000050", displayName: "All devices", roleDefinitionId: "22000000-0000-4000-8000-000000000001", principalIds: [mara], appScopeIds: ["Mde"] });
    Object.assign(data.deviceGroupObservations[0], { sourceKind: "portal-evidence", payload: { id: "10", name: "Tier 0 systems", rank: "1", remediation: "Full remediation", rules: "Tag = tier0", accessGroupIds: [closed], deviceIds: [] } });
  }));
  await page.goto(`${appUrl}#/access/device-access/10`);
  await expect(holder(page, "Mara Hoffmann")).toHaveAttribute("data-status", "indeterminate");
  await expect(holder(page, "Mara Hoffmann")).toContainText("The members of a group on the access list are not completely known");
  await expect(completeness(page)).toContainText("The members of 1 access group of this device scope are not completely known: NW-SG-Closed.");
  await page.goto(`${appUrl}#/access/principal/${mara}`);
  await expect(page.locator(".effective-path").filter({ hasText: "All devices" })).toContainText("Cannot be determined for");
  await expect(page.locator(".effective-decision .badge")).toHaveText("Fully observed, members of access groups not completely known");
});

test("shows a permission that another one includes, without storing it", async ({ page }) => {
  await page.goto(`${appUrl}#/matrix`);
  await expect(page.getByRole("heading", { level: 1, name: "Roles × permissions" })).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.getByRole("dialog").getByRole("button", { name: "Activate editing" }).click();
  const cell = permission => page.locator(`.grant-btn[data-role="role-tier2"][data-permission="${permission}"]`);
  await cell("sec.actions.soft").click();
  await cell("sec.actions.query").click();
  await expect(cell("sec.actions.soft")).toHaveAccessibleName(/Execute soft actions: Manage\. Included in “Execute hard actions”$/u);
  await expect(cell("sec.actions.soft")).toHaveClass(/included/u);
  await waitForSettledUi(page);
  expect((await new AxeBuilder({ page }).include(".matrix-shell").analyze()).violations.map(item => item.id)).toEqual([]);
  await page.evaluate(() => { location.hash = "#/access/permission/sec.actions.soft"; });
  await expect(holder(page, "David Klein")).toContainText("Included in “Execute hard actions”");
  await page.evaluate(() => { location.hash = "#/matrix"; });
  await cell("sec.actions.hard").click();
  await expect(cell("sec.actions.soft")).toHaveAccessibleName(/Execute soft actions: Not granted$/u);
  await cell("sec.actions.hard").click();
  await cell("sec.actions.soft").click();
  await expect(cell("sec.actions.soft")).toHaveAccessibleName(/Execute soft actions: Manage$/u);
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

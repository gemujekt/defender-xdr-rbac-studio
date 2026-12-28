import { readFile } from "node:fs/promises";

import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

import { exporterGroupId, exporterShapedSnapshot, exporterUserId, extendExporterSnapshot } from "../exporter-shaped-snapshot.mjs";
import { waitForSettledUi } from "./settled-ui.mjs";

const appUrl = "/dist/site/";
const unknownGroupId = "41000000-0000-4000-8000-0000000000aa";
const machines = [
  { id: "device-1", computerDnsName: "srv-1.contoso.example", rbacGroupId: 10, rbacGroupName: "Tier 0 systems" },
  { id: "device-2", computerDnsName: "lab-1.contoso.example", rbacGroupId: 11, rbacGroupName: "Lab" }
];

test.beforeEach(async ({ page }) => {
  await page.goto(`${appUrl}#/io`);
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
});

// One device group as the exporter writes it from -DeviceGroupCsv.
const addPortalRow = (data, snapshot, accessGroupIds) => {
  snapshot.sources.push({ ...structuredClone(snapshot.sources[0]), id: "portal", kind: "portal-evidence", apiVersion: null, endpoint: null, pages: 0, collections: ["deviceGroupObservations"] });
  data.deviceGroupObservations.push({ capturedAt: snapshot.capturedAt, rawRef: "device-groups.csv", sourceId: "10", sourceKind: "portal-evidence", payload: { id: "10", name: "Tier 0 systems", rank: "1", accessGroupIds } });
};

const responseSnapshot = change => extendExporterSnapshot(exporterShapedSnapshot(), {
  collections: { devices: machines },
  change: snapshot => {
    snapshot.data.defenderRoleDefinitions[0].payload.rolePermissions = [{ allowedResourceActions: ["microsoft.xdr/secops/securitydata/response/manage"] }];
    change(snapshot.data, snapshot);
  }
});

async function selectFile(page, snapshot, name = "snapshot.json") {
  await page.locator('[data-view="io"]').click();
  await page.locator("#refreshInput").setInputFiles({ name, mimeType: "application/json", buffer: Buffer.from(JSON.stringify(snapshot)) });
  return page.getByRole("dialog");
}

async function update(page, dialog) {
  await expect(dialog.getByRole("heading", { name: "Review data state update" })).toBeVisible();
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
}

async function exportedProject(page) {
  await page.locator('[data-view="io"]').click();
  const downloaded = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  return JSON.parse(await readFile(await (await downloaded).path(), "utf8")).project;
}

// The people who reach the device scope, as the question "Who can access …?" shows them.
async function holdersOf(page, deviceScope) {
  await page.locator('[data-view="access"]').click();
  await page.locator('[data-access-lens="device-scope"]').click();
  await page.getByRole("option", { name: new RegExp(`^${deviceScope}`, "u") }).click();
  await expect(page.getByRole("heading", { level: 2, name: `Who can access “${deviceScope}”?` })).toBeVisible();
  return page.locator("[data-access-holder]").evaluateAll(items => items.map(item => `${item.querySelector(".access-holder-name").textContent.trim()}: ${item.dataset.status}`).sort());
}

test("gives the same answer for every spelling of a device scope", async ({ page }) => {
  test.setTimeout(120_000);
  const documented = { id: "10", type: "DeviceGroups", displayName: "Tier 0 systems", description: "", customAttributes: [] };
  const fullPath = { id: "/DeviceGroup/10", type: "DeviceGroup", displayName: "Tier 0 systems" };
  let expected = null;
  for (const [appScopeId, definition] of [
    ["/DeviceGroup/10", fullPath],
    ["/DeviceGroup/10", documented],
    ["/DeviceGroups/10", documented],
    ["/MicrosoftDefenderForEndpoint/DeviceGroups/10", documented],
    ["/mde/devicegroup/10", fullPath]
  ]) {
    await test.step(`${appScopeId} with the definition ${definition.id}`, async () => {
      const dialog = await selectFile(page, responseSnapshot(data => {
        data.defenderCustomAppScopes = [{ ...structuredClone(data.defenderRoleDefinitions[0]), sourceId: definition.id, payload: definition }];
        data.defenderRoleAssignments[0].payload.appScopeIds = [appScopeId];
        data.defenderRoleAssignments.length = 1;
      }));
      // Nothing needs a correction, and the check reports a complete data state.
      await update(page, dialog);
      const project = await exportedProject(page), [assignment] = project.roles[0].assignments;
      expect(assignment.rawAppScopeIds).toEqual([appScopeId]);
      expect(assignment.deviceScopeRefs.map(scope => scope.id)).toEqual([appScopeId]);
      const { dataSources, deviceScopes, unresolvedScopeRefs, reviewRequired } = assignment;
      const answer = { dataSources, deviceScopes, unresolvedScopeRefs, reviewRequired, status: project.sync.status, holders: await holdersOf(page, "Tier 0 systems"), others: await holdersOf(page, "Lab") };
      expected ??= answer;
      expect(answer).toEqual(expected);
    });
  }
  expect(expected).toMatchObject({ dataSources: ["endpoint", "vulnerability"], deviceScopes: ["Tier 0 systems"], unresolvedScopeRefs: [], reviewRequired: false, status: "complete", others: [] });
  expect(expected.holders).toEqual(["SG-XDR-Access-0: possible", ...[0, 1, 2, 3].map(index => `Synthetic User ${index}: possible`)]);
});

test("keeps a scope of an unknown type visible without a data source", async ({ page }) => {
  const dialog = await selectFile(page, responseSnapshot(data => {
    data.defenderRoleAssignments[0].payload.appScopeIds = ["/DeviceCollection/10"];
  }));
  await expect(dialog.getByRole("heading", { name: "Prepare data import" })).toBeVisible();
  await expect(dialog.locator("[data-recovery-scope]")).toHaveCount(1);
  await expect(dialog).toContainText("/DeviceCollection/10");
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();
  await update(page, dialog);
  const assignment = (await exportedProject(page)).roles[0].assignments.find(item => item.rawAppScopeIds.includes("/DeviceCollection/10"));
  expect(assignment.dataSources).toEqual([]);
});

test("connects references whose object IDs are written differently", async ({ page }) => {
  const groupId = exporterGroupId(0), memberId = exporterUserId(0);
  const dialog = await selectFile(page, responseSnapshot((data, snapshot) => {
    const [assignment] = data.defenderRoleAssignments;
    assignment.payload.principalIds = [groupId.toUpperCase()];
    assignment.payload.roleDefinitionId = `{${assignment.payload.roleDefinitionId.toUpperCase()}}`;
    const membership = data.groupMemberships.find(item => item.payload.groupId === groupId).payload;
    membership.groupId = `{${groupId}}`;
    membership.memberIds = membership.memberIds.map(id => id.toUpperCase());
    addPortalRow(data, snapshot, [groupId.toUpperCase()]);
  }));
  // No placeholder is offered: every reference has its directory object.
  await update(page, dialog);

  const project = await exportedProject(page);
  expect(project.principals.filter(principal => principal.unresolved)).toEqual([]);
  expect(project.principals.filter(principal => principal.id.toLowerCase() === groupId).map(principal => principal.id)).toEqual([groupId]);
  expect(project.roles).toHaveLength(1);
  const assignment = project.roles[0].assignments.find(item => item.principalIds.includes(groupId));
  expect(assignment.raw.principalIds).toEqual([groupId.toUpperCase()]);
  expect(project.deviceGroups.find(group => group.id === "10").accessGroupIds).toEqual([groupId]);
  const edges = project.graphImports.evidence.transitiveMemberships.filter(edge => edge.groupId === groupId);
  expect(edges.map(edge => edge.memberId)).toEqual([0, 1, 2, 3].map(exporterUserId));

  await page.locator('[data-view="access"]').click();
  await page.locator("#effectiveAccessSearch").fill(memberId);
  await page.locator(`[data-effective-principal="${memberId}"]`).click();
  await expect(page.locator(".effective-path").filter({ hasText: assignment.name })).toHaveCount(1);
});

test("recognizes a built-in Entra role by its template ID in any spelling", async ({ page }) => {
  const reader = "5d6b6bb7-de71-4623-b4af-96380a352509".toUpperCase(), record = (sourceId, payload, snapshot) => ({ capturedAt: snapshot.capturedAt, rawRef: null, sourceId, sourceKind: "graph-entra", payload });
  const dialog = await selectFile(page, responseSnapshot((data, snapshot) => {
    snapshot.sources.push({ ...structuredClone(snapshot.sources[0]), id: "entra-roles", kind: "graph-entra", apiVersion: "v1.0", endpoint: "/roleManagement/directory/roleDefinitions", collections: ["entraRoleDefinitions"] }, { ...structuredClone(snapshot.sources[0]), id: "entra-assignments", kind: "graph-entra", apiVersion: "v1.0", endpoint: "/roleManagement/directory/roleAssignments", collections: ["entraRoleAssignments"] });
    data.entraRoleDefinitions.push(record(reader, { id: reader, templateId: reader, displayName: "Security Reader", description: "", isBuiltIn: true, rolePermissions: [{ allowedResourceActions: ["microsoft.directory/users/standard/read"] }] }, snapshot));
    data.entraRoleAssignments.push(record("e1", { id: "e1", roleDefinitionId: reader, principalId: exporterUserId(0), directoryScopeId: "/", appScopeId: null }, snapshot));
  }));
  await update(page, dialog);
  await page.goto(`${appUrl}#/access/principal/${exporterUserId(0)}`);
  await expect(page.locator(".effective-path").filter({ hasText: "Security Reader" }).locator(".effective-grant").filter({ hasText: "sec.response" })).toContainText("Only in Microsoft Defender for Office 365");
});

test("a built-in Entra role without an effect in Defender limits nothing", async ({ page }) => {
  const billing = "b0f54661-2d74-4c50-afa3-1ec803f12efe", record = (sourceId, payload, snapshot) => ({ capturedAt: snapshot.capturedAt, rawRef: null, sourceId, sourceKind: "graph-entra", payload });
  const dialog = await selectFile(page, responseSnapshot((data, snapshot) => {
    for (const collection of ["entraRoleDefinitions", "entraRoleAssignments"]) snapshot.sources.push({ ...structuredClone(snapshot.sources[0]), id: collection, kind: "graph-entra", apiVersion: "v1.0", endpoint: `/roleManagement/directory/${collection === "entraRoleDefinitions" ? "roleDefinitions" : "roleAssignments"}`, collections: [collection] });
    data.entraRoleDefinitions.push(record(billing, { id: billing, templateId: billing, displayName: "Billing Administrator", description: "", isBuiltIn: true, rolePermissions: [{ allowedResourceActions: ["microsoft.commerce.billing/allEntities/allTasks"] }] }, snapshot));
    data.entraRoleAssignments.push(record("e1", { id: "e1", roleDefinitionId: billing, principalId: exporterUserId(0), directoryScopeId: "/", appScopeId: null }, snapshot));
  }));
  await expect(dialog.getByRole("heading", { name: "Review data state update" })).toBeVisible();
  await expect(dialog.locator('[data-feature-readiness="permission-matrix"]')).not.toContainText("no assigned permission");
});

test("imports an access group that the data state does not explain and lets the reviewer decide", async ({ page }) => {
  const dialog = await selectFile(page, responseSnapshot((data, snapshot) => {
    addPortalRow(data, snapshot, [unknownGroupId]);
  }));
  await expect(dialog.getByRole("heading", { name: "Prepare data import" })).toBeVisible();
  const row = dialog.locator(".import-review-row").filter({ hasText: unknownGroupId });
  await expect(row).toHaveCount(1);
  await expect(row).toContainText("No directory object in this data state, 0 role assignments, 1 device scope");
  await expect(row).toContainText("Tier 0 systems");
  // Only a group can be on an access list, and removing the entry would make
  // the list look empty.
  await expect(row.locator("option")).toHaveText(["Accept as reviewable group placeholder"]);
  await waitForSettledUi(page);
  const axe = await new AxeBuilder({ page }).analyze();
  expect(axe.violations.filter(item => ["serious", "critical"].includes(item.impact))).toEqual([]);
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();
  await update(page, dialog);

  const project = await exportedProject(page);
  expect(project.principals.filter(principal => principal.unresolved).map(({ id, type }) => [id, type])).toEqual([[unknownGroupId, "group"]]);
  expect(project.deviceGroups.find(group => group.id === "10").accessGroupIds).toEqual([unknownGroupId]);

  // The next data state contains the group. The placeholder becomes this group.
  const second = await selectFile(page, responseSnapshot((data, snapshot) => {
    addPortalRow(data, snapshot, [unknownGroupId]);
    data.principals.push({ ...structuredClone(data.principals[0]), sourceId: unknownGroupId, payload: { ...data.principals[0].payload, id: unknownGroupId, displayName: "SG-Tier0-Access" } });
  }), "second.json");
  await update(page, second);
  const resolved = (await exportedProject(page)).principals.filter(principal => principal.id === unknownGroupId);
  expect(resolved.map(({ displayName, unresolved }) => [displayName, unresolved === true])).toEqual([["SG-Tier0-Access", false]]);
});

test("says that it is not certain who reaches a device scope with a new, unread access group", async ({ page }) => {
  const withList = (list, id) => responseSnapshot((data, snapshot) => { snapshot.snapshotId = id; addPortalRow(data, snapshot, list); });
  await update(page, await selectFile(page, withList([exporterGroupId(0)], "11000000-0000-4000-8000-0000000000a1")));
  let dialog = await selectFile(page, withList([exporterGroupId(0), unknownGroupId], "11000000-0000-4000-8000-0000000000a2"));
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();
  dialog = page.getByRole("dialog");
  const impact = dialog.locator("[data-import-impact]");
  await expect(impact).toContainText("Not certain who reaches 1 device scope");
  await expect(impact).toContainText(`It is not certain who reaches Tier 0 systems: the members of Unresolved access group: ${unknownGroupId} are not in the data state.`);
  await expect(impact).not.toContainText("Nobody gains or loses access");
  await update(page, dialog);
  await expect(page.locator("#toastRegion .toast").last()).toContainText("Not certain who reaches 1 device scope");
  await page.locator('[data-view="overview"]').click();
  await expect(page.locator("main")).toContainText("Not certain who reaches 1 device scope");
  await expect(page.locator("main")).not.toContainText("No person affected");
});

test("keeps the entry of an access list when the assignments of the same group are excluded", async ({ page }) => {
  const existing = await selectFile(page, responseSnapshot(() => {}));
  await update(page, existing);
  const dialog = await selectFile(page, responseSnapshot((data, snapshot) => {
    addPortalRow(data, snapshot, [unknownGroupId]);
    data.defenderRoleAssignments[0].payload.principalIds = [unknownGroupId.toUpperCase()];
  }), "orphan.json");
  const row = dialog.locator(".import-review-row").filter({ hasText: unknownGroupId.toUpperCase() });
  await expect(row).toContainText("1 role assignment, 1 device scope");
  // People cannot be on an access list, so only groups are offered.
  await expect(row.locator("option", { hasText: "Use existing target: SG-XDR-Access-" })).toHaveCount(2);
  await expect(row.locator("option", { hasText: "Synthetic User" })).toHaveCount(0);
  await row.getByRole("combobox").selectOption("exclude");
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();
  await update(page, dialog);
  const project = await exportedProject(page);
  expect(project.deviceGroups.find(group => group.id === "10").accessGroupIds).toEqual([unknownGroupId.toUpperCase()]);
  expect(project.principals.filter(principal => principal.unresolved).map(principal => principal.resolutionDecision)).toEqual(["accepted-placeholder"]);
  expect(project.roles[0].assignments.flatMap(item => item.principalIds)).not.toContain(unknownGroupId.toUpperCase());
});

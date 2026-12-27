import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }, testInfo) => {
  const useIndexedDb = testInfo.title.includes("IndexedDB");
  await page.addInitScript(({ useIndexedDb }) => {
    if (!useIndexedDb) Object.defineProperty(globalThis, "indexedDB", { value: undefined, configurable: true });
    if (sessionStorage.getItem("assignment-scope-picker-seed-ready") === "yes") return;
    localStorage.clear();
    sessionStorage.setItem("assignment-scope-picker-seed-ready", "yes");
  }, { useIndexedDb });
});

async function downloadProject(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const download = await downloadPromise;
  const path = await download.path();
  expect(path).toBeTruthy();
  return JSON.parse(await readFile(path, "utf8")).project;
}

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
}

async function openTierOneAssignment(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="matrix"]').click();
  await page.locator('.matrix-shell [data-edit-role="role-tier1"]').click();
  await page.locator("[data-edit-assignment]").first().click();
  await expect(page.locator("#assignmentDeviceScopeFieldset")).toBeVisible();
}

test("keeps 2,000 assignment device scopes bounded, searchable, selectable, and lossless", async ({ page }) => {
  test.setTimeout(60_000);
  await page.goto(appUrl);
  const project = await downloadProject(page);
  const customScope = "/DeviceGroup/custom-e2e-scope";
  const baselineGroups = structuredClone(project.deviceGroups);
  const occupiedRanks = new Set(baselineGroups.map(group => group.rank).filter(Number.isInteger));
  const ranks = Array.from({ length: 2_000 }, (_, index) => index + 1).filter(rank => !occupiedRanks.has(rank));
  const generated = Array.from({ length: 2_000 - baselineGroups.length }, (_, index) => {
    const sequence = String(index + 1).padStart(4, "0");
    return {
      id: `assignment-scope-${sequence}`,
      name: `Assignment Device Group ${sequence}`,
      description: `Bounded assignment scope fixture ${sequence}`,
      rank: ranks[index],
      remediation: "Semi - approval required for all folders",
      rules: [{ property: "tag", operator: "equals", values: [`assignment-ring-${sequence}`] }],
      accessGroupIds: [],
      deviceCount: index + 1,
      locked: false,
      isDefault: false
    };
  });
  generated[0].name = customScope;
  generated[0].externalId = customScope;
  project.deviceGroups = [...baselineGroups, ...generated];
  const tailId = generated.at(-1).id;
  const collidingGroupId = generated[0].id;
  const targetRole = project.roles.find(role => role.id === "role-tier1");
  const targetAssignment = targetRole.assignments[0];
  const existingLocalScope = "/DeviceGroup/local-e2e-preserved";
  const structuredScopeId = "/DeviceGroup/structured-e2e-preserved";
  const typedScopeId = "/DeviceGroup/typed-e2e-preserved";
  const rawScopeId = "/DeviceGroup/raw-e2e-preserved";
  targetAssignment.dataSources = ["community-unknown-source"];
  targetAssignment.deviceScopes = [existingLocalScope];
  targetAssignment.deviceScopeRefs = [{ id: structuredScopeId, label: "Structured preserved scope", raw: { contract: "deviceScopeRefs" }, provenance: { source: "assignment-scope-e2e" } }];
  targetAssignment.scopeRefs = [{ id: typedScopeId, label: "Typed preserved scope", kind: "device", raw: { contract: "scopeRefs" }, provenance: { source: "assignment-scope-e2e" } }];
  targetAssignment.rawAppScopeIds = [rawScopeId];

  await page.evaluate(seed => {
    localStorage.clear();
    localStorage.setItem("defender-rbac-studio-v1", JSON.stringify(seed));
  }, project);
  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  await enterEditMode(page);
  await openTierOneAssignment(page);

  const dialog = page.locator("#modal");
  const options = dialog.locator("#assignmentDeviceScopeResults [data-assignment-device-scope]");
  const search = dialog.locator("#assignmentDeviceScopeSearch");

  await expect(options).toHaveCount(50);
  await expect(dialog.locator("#assignmentDeviceScopeResultStatus")).toContainText("2,004 matches");
  await expect(dialog.locator("#assignmentDeviceScopePageStatus")).toHaveText("Page 1 of 41");

  await search.fill(tailId);
  await expect(options).toHaveCount(1);
  await expect(options).toHaveValue(`group:${tailId}`);
  await options.check();
  await expect(dialog.locator("#assignmentDeviceScopeResultStatus")).toContainText("5 selected");

  await dialog.locator("#assignmentCustomDeviceScopeAdd").click();
  await expect(dialog.locator("#assignmentCustomDeviceScope")).toHaveAttribute("aria-invalid", "true");
  await expect(dialog.locator("#assignmentCustomDeviceScope")).toBeFocused();
  await dialog.locator("#assignmentCustomDeviceScope").fill(customScope);
  await dialog.locator("#assignmentCustomDeviceScopeAdd").click();
  await expect(search).toHaveValue(customScope);
  await expect(options).toHaveCount(2);
  const exactCustomOption = dialog.locator(`#assignmentDeviceScopeResults [data-assignment-device-scope][value="exact:${customScope}"]`);
  const collidingGroupOption = dialog.locator(`#assignmentDeviceScopeResults [data-assignment-device-scope][value="group:${collidingGroupId}"]`);
  await expect(exactCustomOption).toBeChecked();
  await expect(collidingGroupOption).not.toBeChecked();
  await expect(dialog.locator("#assignmentDeviceScopeResultStatus")).toContainText("6 selected");

  await search.fill(tailId);
  await expect(options).toBeChecked();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await page.locator("#saveRoleBtn").click();
  await page.locator("#saveEditBtn").click();
  await expect(dialog).toContainText("Save changes");
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });

  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  const persisted = await downloadProject(page);
  const persistedAssignment = persisted.roles.find(role => role.id === targetRole.id).assignments.find(assignment => assignment.id === targetAssignment.id);
  expect(persistedAssignment.dataSources).toEqual(["community-unknown-source"]);
  expect(persistedAssignment.deviceScopes).toEqual(expect.arrayContaining([existingLocalScope, tailId, customScope]));
  expect(persistedAssignment.deviceScopes).not.toContain(collidingGroupId);
  expect(persistedAssignment.deviceScopeRefs).toEqual(targetAssignment.deviceScopeRefs);
  expect(persistedAssignment.scopeRefs).toEqual(targetAssignment.scopeRefs);
  expect(persistedAssignment.rawAppScopeIds).toEqual(targetAssignment.rawAppScopeIds);
  await enterEditMode(page);
  await openTierOneAssignment(page);
  await search.fill(tailId);
  await expect(options).toHaveCount(1);
  await expect(options).toBeChecked();
  await search.fill(customScope);
  await expect(options).toHaveCount(2);
  await expect(exactCustomOption).toBeChecked();
  await expect(collidingGroupOption).not.toBeChecked();
});

test("persists an exact custom assignment scope through the IndexedDB A/B repository and export", async ({ page }) => {
  test.setTimeout(60_000);
  const customScope = "/DeviceGroup/indexeddb-e2e-scope";
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  const baseline = await downloadProject(page);
  const targetRole = baseline.roles.find(role => role.id === "role-tier1");
  const targetAssignment = targetRole.assignments[0];

  await enterEditMode(page);
  await openTierOneAssignment(page);
  const dialog = page.locator("#modal");
  await dialog.locator("#assignmentCustomDeviceScope").fill(customScope);
  await dialog.locator("#assignmentCustomDeviceScopeAdd").click();
  const scopeOption = dialog.locator("#assignmentDeviceScopeResults [data-assignment-device-scope]");
  await expect(scopeOption).toHaveCount(1);
  await expect(scopeOption).toHaveValue(`exact:${customScope}`);
  await expect(scopeOption).toBeChecked();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await page.locator("#saveRoleBtn").click();
  await page.locator("#saveEditBtn").click();
  await expect(dialog.locator("#modalTitle")).toHaveText("Save changes?");
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });

  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  const exported = await downloadProject(page);
  const exportedAssignment = exported.roles.find(role => role.id === targetRole.id).assignments.find(assignment => assignment.id === targetAssignment.id);
  expect(exportedAssignment.deviceScopes).toContain(customScope);

  await enterEditMode(page);
  await openTierOneAssignment(page);
  await dialog.locator("#assignmentDeviceScopeSearch").fill(customScope);
  await expect(scopeOption).toHaveCount(1);
  await expect(scopeOption).toHaveValue(`exact:${customScope}`);
  await expect(scopeOption).toBeChecked();
});

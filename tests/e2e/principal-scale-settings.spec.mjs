import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";
const principalCount = 20_000;

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(globalThis, "indexedDB", { value: undefined, configurable: true });
    if (sessionStorage.getItem("principal-scale-seed-ready") === "yes") return;
    localStorage.clear();
    sessionStorage.setItem("principal-scale-seed-ready", "yes");
  });
});

async function downloadProject(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const download = await downloadPromise;
  const path = await download.path();
  expect(path).toBeTruthy();
  return JSON.parse(await readFile(path, "utf8"));
}

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
}

test("keeps 20,000 principals bounded, searchable, editable, and lossless", async ({ page }) => {
  test.setTimeout(60_000);
  await page.goto(appUrl);
  const seedEnvelope = await downloadProject(page);
  const seed = seedEnvelope.project;
  const generatedCount = principalCount - seed.principals.length;
  const generated = Array.from({ length: generatedCount }, (_, index) => {
    const sequence = String(index + 1).padStart(5, "0");
    return {
      id: `principal-scale-${sequence}`,
      externalId: `00000000-0000-4000-8000-${sequence.padStart(12, "0")}`,
      type: "group",
      displayName: `Scale Security Group ${sequence}`,
      members: index % 997
    };
  });
  seed.principals.push(...generated);
  const groupPrincipalCount = seed.principals.filter(principal => principal.type === "group").length;
  const target = generated.at(-2);
  const unseen = generated.at(-1);
  const editedName = "Scale Security Group 19999 · Edited";

  await page.evaluate(project => {
    localStorage.clear();
    localStorage.setItem("defender-rbac-studio-v1", JSON.stringify(project));
  }, seed);
  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();

  await enterEditMode(page);
  await page.locator("#tenantSettingsBtn").click();
  await page.locator('[data-settings-tab="principals"]').click();

  const dialog = page.locator("#modal");
  const editorRows = dialog.locator("#principalEditorList [data-principal-row]");
  await expect(dialog.locator("#principalEditorResultStatus")).toContainText("20,000 in total");
  await expect(editorRows).toHaveCount(50);

  const settingsSearch = dialog.locator("#principalEditorSearch");
  await settingsSearch.fill(target.externalId);
  await expect(editorRows).toHaveCount(1);
  await expect(editorRows.first()).toHaveAttribute("data-principal-id", target.id);
  await editorRows.locator("[data-principal-name]").fill(editedName);

  await page.setViewportSize({ width: 360, height: 800 });
  const overflow = await dialog.evaluate(node => ({
    dialog: node.scrollWidth - node.clientWidth,
    document: document.documentElement.scrollWidth - document.documentElement.clientWidth
  }));
  expect(overflow.dialog).toBeLessThanOrEqual(1);
  expect(overflow.document).toBeLessThanOrEqual(1);

  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await page.setViewportSize({ width: 1280, height: 900 });

  await page.locator('[data-view="matrix"]').click();
  await page.locator('.matrix-shell [data-edit-role="role-tier1"]').click();
  await page.locator("[data-edit-assignment]").first().click();
  await expect(dialog).toBeVisible();

  const assignmentOptions = dialog.locator("#assignmentPrincipalResults [data-assignment-principal]");
  await expect(assignmentOptions).toHaveCount(50);
  await dialog.locator("#assignmentPrincipalSearch").fill(target.id);
  await expect(assignmentOptions).toHaveCount(1);
  await assignmentOptions.check();
  await expect(dialog.locator("#assignmentPrincipalResultStatus")).toContainText("selected");
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await page.locator("#saveRoleBtn").click();

  await page.locator("#tenantSettingsBtn").click();
  await page.locator('[data-settings-tab="principals"]').click();
  await expect(dialog.locator("#principalEditorResultStatus")).toContainText("20,000 in total");
  await dialog.locator("#principalEditorSearch").fill(target.id);
  await expect(dialog.locator("#principalEditorList [data-principal-row]")).toHaveCount(1);
  await expect(dialog.locator("#principalEditorList [data-principal-name]")).toHaveValue(editedName);
  await dialog.locator("#principalEditorSearch").fill(unseen.id);
  await expect(dialog.locator("#principalEditorList [data-principal-row]")).toHaveCount(1);
  await expect(dialog.locator("#principalEditorList [data-principal-name]")).toHaveValue(unseen.displayName);
  await page.locator("#closeModalBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator('[data-view="scopes"]').click();
  const deviceGroupButton = page.locator("[data-edit-device-group]").first();
  const editedDeviceGroupId = await deviceGroupButton.getAttribute("data-edit-device-group");
  await deviceGroupButton.click();
  await expect(dialog).toBeVisible();
  const accessOptions = dialog.locator("#deviceAccessResults [data-device-access]");
  await expect(accessOptions).toHaveCount(50);
  await expect(dialog.locator("#deviceAccessResultStatus")).toContainText(`${groupPrincipalCount.toLocaleString("en-US")} matches`);
  await dialog.locator("#deviceAccessSearch").fill(target.externalId);
  await expect(accessOptions).toHaveCount(1);
  await accessOptions.check();
  await expect(dialog.locator("#deviceAccessResultStatus")).toContainText("selected");
  await dialog.locator("#deviceAccessSearch").fill(unseen.id);
  await expect(accessOptions).toHaveCount(1);
  await accessOptions.check();
  await dialog.locator("#deviceAccessSearch").fill(target.id);
  await expect(dialog.locator(`#deviceAccessResults [data-device-access][value="${target.id}"]`)).toBeChecked();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator(`[data-edit-device-group="${editedDeviceGroupId}"]`).first().click();
  await dialog.locator("#deviceAccessSearch").fill(unseen.externalId);
  await expect(dialog.locator(`#deviceAccessResults [data-device-access][value="${unseen.id}"]`)).toBeChecked();
  await page.locator("#modalCancelBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator('[data-view="matrix"]').click();
  await page.locator('.matrix-shell [data-edit-role="role-tier1"]').click();
  await page.locator("[data-edit-assignment]").first().click();
  await dialog.locator("#assignmentPrincipalSearch").fill(target.id);
  await expect(dialog.locator(`#assignmentPrincipalResults [data-assignment-principal][value="${target.id}"]`)).toBeChecked();
});

test("keeps 20,000 already selected assignment and ACL principals out of the DOM while preserving every ID", async ({ page }) => {
  test.setTimeout(120_000);
  await page.goto(appUrl);
  const envelope = await downloadProject(page);
  const selectedPrincipals = Array.from({ length: principalCount }, (_, index) => {
    const sequence = String(index + 1).padStart(5, "0");
    return { id: `bounded-selected-${sequence}`, type: "group", displayName: `Bounded Selected Group ${sequence}`, members: index % 997 };
  });
  const selectedIds = selectedPrincipals.map(principal => principal.id);
  const targetRole = envelope.project.roles.find(role => role.id === "role-tier1");
  const targetAssignment = targetRole.assignments[0];
  const targetGroup = envelope.project.deviceGroups.find(group => !group.isDefault && !group.locked) || envelope.project.deviceGroups[0];
  const baselineGroups = [...envelope.project.deviceGroups];
  const usedRanks = new Set(baselineGroups.map(group => group.rank).filter(Number.isInteger));
  const freeRanks = Array.from({ length: 2000 }, (_, index) => index + 1).filter(rank => !usedRanks.has(rank));
  const generatedGroups = Array.from({ length: 2000 - baselineGroups.length }, (_, index) => {
    const sequence = String(index + 1).padStart(4, "0");
    return { id: `bounded-scope-${sequence}`, name: `Bounded Scope ${sequence}`, description: "Graph scope overflow fixture", rank: freeRanks[index], remediation: "Semi - approval required for all folders", rules: [{ property: "tag", operator: "equals", values: [`bounded-${sequence}`] }], accessGroupIds: [], deviceCount: index + 1, locked: false, isDefault: false };
  });
  targetAssignment.principalIds = [...selectedIds];
  targetGroup.accessGroupIds = [...selectedIds];
  envelope.project.principals = selectedPrincipals;
  envelope.project.deviceGroups = [...baselineGroups, ...generatedGroups];
  envelope.project.settings.selectedGraphRoleId = targetRole.id;
  envelope.project.settings.selectedGraphRoleIds = [targetRole.id];
  envelope.project.settings.selectedGraphNodeId = null;
  const lastPrincipal = selectedPrincipals.at(-1);

  await page.evaluate(project => {
    localStorage.clear();
    localStorage.setItem("defender-rbac-studio-v1", JSON.stringify(project));
  }, envelope.project);
  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect(page.locator("#tenantName")).toHaveText(envelope.project.meta.tenantName);

  await page.locator('[data-view="matrix"]').click();
  await page.locator(`.matrix-shell [data-edit-role="${targetRole.id}"]`).click();
  const dialog = page.locator("#modal");
  await expect(dialog).toBeVisible();
  const rolePrincipalSummary = dialog.locator(`[data-bounded-assignment-id="${targetAssignment.id}"] [data-bounded-summary][data-bounded-total="${principalCount}"]`);
  await expect(rolePrincipalSummary).toHaveAttribute("data-bounded-visible", "12");
  await expect(rolePrincipalSummary.locator("[data-bounded-remaining]")).toContainText("19,988 more");
  await expect(dialog).not.toContainText(lastPrincipal.displayName);

  await dialog.locator(`[data-bounded-assignment-id="${targetAssignment.id}"] [data-open-bounded-assignment]`).click();
  await expect(dialog.locator("#modalTitle")).toHaveText(targetAssignment.name);
  const assignmentRows = dialog.locator("#assignmentPrincipalReadonlyResults [data-bounded-principal-id]");
  await expect(assignmentRows).toHaveCount(50);
  await expect(dialog.locator("#assignmentPrincipalReadonlyResultStatus")).toContainText("20,000 matches");
  await expect(dialog).not.toContainText(lastPrincipal.displayName);
  await dialog.locator("#assignmentPrincipalReadonlySearch").fill(lastPrincipal.id);
  await expect(assignmentRows).toHaveCount(1);
  await expect(assignmentRows.first()).toContainText(lastPrincipal.displayName);
  await expect(assignmentRows.first()).toContainText(lastPrincipal.id);
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator('[data-view="matrix"]').click();
  await page.locator(`.matrix-shell [data-role="${targetRole.id}"][data-permission="sec.data.basic"]`).click();
  await expect(dialog).toBeVisible();
  const matrixSummary = dialog.locator(`[data-bounded-assignment-id="${targetAssignment.id}"] [data-bounded-summary][data-bounded-total="${principalCount}"]`);
  await expect(matrixSummary).toHaveAttribute("data-bounded-visible", "12");
  await expect(dialog.locator("#matrixAssignmentEvidenceResults [data-bounded-assignment-id]")).toHaveCount(1);
  await expect(dialog).not.toContainText(lastPrincipal.displayName);
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator('[data-view="graph"]').click();
  await expect(page.locator("[data-graph-principal-bound]")).toContainText("19,988 more assignment targets");
  await expect(page.locator("[data-graph-scope-bound]")).toContainText("more scope references");
  await expect(page.locator(".graph-node.principal")).toHaveCount(13);
  expect(await page.locator(".graph-node.scope").count()).toBeLessThanOrEqual(20);
  const overflowNode = page.locator('.graph-node.principal[aria-label*="more assignment targets"]');
  await expect(overflowNode).toHaveCount(1);
  await overflowNode.click();
  await page.locator('[data-action="edit-selected-node"]').click();
  await expect(dialog.locator("#modalTitle")).toHaveText(targetAssignment.name);
  await dialog.locator("#assignmentPrincipalReadonlySearch").fill(lastPrincipal.id);
  await expect(dialog.locator("#assignmentPrincipalReadonlyResults [data-bounded-principal-id]")).toHaveCount(1);
  await expect(dialog.locator("#assignmentPrincipalReadonlyResults")).toContainText(lastPrincipal.displayName);
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator('[data-view="graph"]').click();
  await expect(page.locator("[data-graph-scope-bound]")).toBeVisible();
  const scopeOverflowNode = page.locator('.graph-node.scope[aria-label*="more scopes"]').first();
  await expect(scopeOverflowNode).toBeVisible();
  await scopeOverflowNode.click();
  await page.locator('[data-action="edit-selected-node"]').click();
  await expect(page.getByRole("heading", { level: 1, name: "Device scopes" })).toBeVisible();
  await expect(page.locator("[data-scope-row]")).toHaveCount(50);

  await page.locator('[data-view="scopes"]').click();
  const scopeRow = page.locator(`[data-scope-id="${targetGroup.id}"]`).first();
  const aclSummary = scopeRow.locator(`[data-bounded-summary][data-bounded-total="${principalCount}"]`);
  await expect(aclSummary).toHaveAttribute("data-bounded-visible", "12");
  await expect(scopeRow).not.toContainText(lastPrincipal.displayName);
  await scopeRow.locator(`[data-edit-device-group="${targetGroup.id}"]`).click();
  await expect(dialog.locator("#modalTitle")).toHaveText(targetGroup.name);
  const aclRows = dialog.locator("#deviceAclReadonlyResults [data-bounded-principal-id]");
  await expect(aclRows).toHaveCount(50);
  await expect(dialog.locator("#deviceAclReadonlyResultStatus")).toContainText("20,000 matches");
  await dialog.locator("#deviceAclReadonlySearch").fill(lastPrincipal.id);
  await expect(aclRows).toHaveCount(1);
  await expect(aclRows.first()).toContainText(lastPrincipal.displayName);
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  const exported = await downloadProject(page);
  const exportedAssignment = exported.project.roles.find(role => role.id === targetRole.id).assignments.find(assignment => assignment.id === targetAssignment.id);
  const exportedGroup = exported.project.deviceGroups.find(group => group.id === targetGroup.id);
  expect(exportedAssignment.principalIds).toHaveLength(principalCount);
  expect(exportedAssignment.principalIds.at(-1)).toBe(lastPrincipal.id);
  expect(exportedGroup.accessGroupIds).toHaveLength(principalCount);
  expect(exportedGroup.accessGroupIds.at(-1)).toBe(lastPrincipal.id);

  await enterEditMode(page);
  await page.locator('[data-view="matrix"]').click();
  await page.locator(`.matrix-shell [data-edit-role="${targetRole.id}"]`).click();
  const drawer = page.locator("#roleDrawer");
  await expect(drawer).toHaveClass(/open/u);
  const drawerSummary = drawer.locator(`[data-bounded-assignment-id="${targetAssignment.id}"] [data-bounded-summary][data-bounded-total="${principalCount}"]`);
  await expect(drawerSummary).toHaveAttribute("data-bounded-visible", "12");
  await expect(drawer).not.toContainText(lastPrincipal.displayName);
});

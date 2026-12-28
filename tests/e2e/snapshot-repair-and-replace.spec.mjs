import { readFile } from "node:fs/promises";

import AxeBuilder from "@axe-core/playwright";
import { waitForSettledUi } from "./settled-ui.mjs";
import { expect, test } from "@playwright/test";

import { withRecomputedTenantSnapshotContentHash } from "../../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const appUrl = "/dist/site/";
const fixtureUrl = new URL("../../demo-data/02-nordlicht-werke-valid-tenant-snapshot.json", import.meta.url);

async function expectNoHighImpactAxeViolations(page, state) {
  await waitForSettledUi(page);
  const result = await new AxeBuilder({ page }).analyze();
  const failures = result.violations.filter(item => ["serious", "critical"].includes(item.impact)).map(item => ({
    state,
    id: item.id,
    impact: item.impact,
    targets: item.nodes.map(node => node.target.join(" "))
  }));
  expect(failures).toEqual([]);
}

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.getByRole("button", { name: "Start editing mode" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Activate editing" }).click();
  await expect(dialog).toBeHidden();
}

async function reportedFailureSnapshot() {
  const snapshot = JSON.parse(await readFile(fixtureUrl, "utf8"));
  snapshot.status = "partial";
  snapshot.publishedAt = null;
  const ids = Array.from({ length: 9 }, (_, index) => `d000000${index}-62f1-48c8-b0cb-6102c315fbf9`);
  snapshot.data.defenderRoleAssignments.forEach((entity, index) => {
    entity.payload.principalIds = index === 0 ? ids.slice(0, 3)
      : index === 1 ? ids.slice(3, 5)
        : index === 2 ? ids.slice(5, 7) : ids.slice(7);
  });
  [0, 1, 2].forEach(index => {
    const actions = snapshot.data.defenderRoleDefinitions[index].payload.rolePermissions[0].allowedResourceActions;
    actions.push(actions[0]);
  });
  const principalSource = snapshot.sources.find(source => source.collections.includes("principals"));
  principalSource.status = "partial";
  principalSource.errors = ids.map(id => ({
    code: "graph.principal-unresolved",
    message: `Directory object ${id} could not be resolved.`,
    retryable: false
  }));
  return { snapshot: withRecomputedTenantSnapshotContentHash(snapshot), ids };
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
  await page.goto(appUrl);
});

test("repairs duplicate actions, resolves principal gaps in the wizard, and replaces the local project without residue", async ({ page }) => {
  const { snapshot, ids } = await reportedFailureSnapshot();
  await expect(page.locator("#roleCountNav")).not.toHaveText("0");
  await enterEditMode(page);
  await page.locator('[data-view="io"]').click();
  await page.locator("#fileInput").setInputFiles({
    name: "reported-partial-snapshot.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(snapshot), "utf8")
  });

  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Prepare data import" })).toBeVisible();
  await expect(dialog.getByText("Automatic repairs", { exact: true }).locator("xpath=following-sibling::*[1]")).toHaveText("3");
  await expect(dialog.getByText("Assignment targets to resolve", { exact: true }).locator("xpath=following-sibling::*[1]")).toHaveText("9");
  await expect(dialog.locator('[data-recovery-principal]')).toHaveCount(9);
  await expect(dialog).toContainText(snapshot.contentHash);
  await expectNoHighImpactAxeViolations(page, "snapshot recovery wizard");

  await dialog.locator('[data-recovery-principal="0"]').selectOption("placeholder-user");
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();

  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(dialog.getByLabel("Create new local project from this file")).toBeChecked();
  await expect(dialog.getByText("With repairs", { exact: true })).toBeVisible();
  await expect(dialog.getByText("Original checksum matches, not signed", { exact: true })).toBeVisible();
  await expect(dialog).toContainText("Local project replacement is selected");
  await expectNoHighImpactAxeViolations(page, "snapshot replacement review");
  await dialog.getByRole("button", { name: "Apply to draft" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });

  await page.getByRole("button", { name: "Save draft" }).click();
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });

  await page.locator('[data-view="io"]').click();
  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const download = await downloadPromise;
  const exported = JSON.parse(await readFile(await download.path(), "utf8"));
  const importedRoleIds = new Set(exported.project.roles.map(role => role.id));
  expect(importedRoleIds.has("role-tier1")).toBe(false, "the previous demo project must not survive replacement");
  expect(exported.project.roles).toHaveLength(snapshot.data.defenderRoleDefinitions.length);
  expect(exported.project.importRecovery.originalContentHash).toBe(snapshot.contentHash);
  expect(exported.project.importRecovery.repairs).toHaveLength(3);
  const placeholders = exported.project.principals.filter(principal => ids.includes(principal.externalId));
  expect(placeholders).toHaveLength(9);
  expect(placeholders.every(principal => principal.unresolved === true)).toBe(true);
  expect(placeholders.find(principal => principal.externalId === ids[0]).type).toBe("user");
  expect(placeholders.slice(1).every(principal => principal.type === "group")).toBe(true);
});

// Files and steps shared by the tests about provenance and merging of data states.
import { expect } from "@playwright/test";
import { readFile } from "node:fs/promises";

import { withRecomputedTenantSnapshotContentHash } from "../../../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

export const appUrl = "/dist/site/";
export const extended = "demo-data/05-nordlicht-werke-extended-tenant-snapshot.json";
export const tier0Group = "41000000-0000-4000-8000-000000000007";
export const mara = "42000000-0000-4000-8000-000000000001";

export const fileOf = (value, name) => ({ name, mimeType: name.endsWith(".csv") ? "text/csv" : "application/json", buffer: Buffer.from(typeof value === "string" ? value : JSON.stringify(value), "utf8") });
export const oneRoleCsv = (name = "Added by CSV") => fileOf(`Role ID,Role name,Permissions included in the role\nrole-${name.toLowerCase().replaceAll(" ", "-")},${name},Alerts (manage)\n`, "mini.csv");
export const payloadOf = item => item.payload ?? item;

/** The extended demo data state, captured at another hour or day and changed as given; the checksum is calculated again. */
export async function snapshotFile(name, { time = "2026-07-20T09:", id = "11000000-0000-4000-8000-000000000005", change = () => {} } = {}) {
  const snapshot = JSON.parse((await readFile(extended, "utf8")).replaceAll("2026-07-20T09:", time));
  snapshot.snapshotId = id;
  change(snapshot.data, snapshot);
  return fileOf(withRecomputedTenantSnapshotContentHash(snapshot), name);
}
export const membersOf = (data, groupId) => payloadOf(data.groupMemberships.find(item => payloadOf(item).groupId === groupId)).memberIds;

export async function openIo(page) {
  await page.goto(`${appUrl}#/io`);
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
}

export async function reviewRefresh(page, file) {
  await openIo(page);
  await page.locator("#refreshInput").setInputFiles(file);
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Review data state update" })).toBeVisible();
  return dialog;
}

export async function refresh(page, file) {
  const dialog = await reviewRefresh(page, file);
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
}

export async function startEditing(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: /^(?:Activate editing|Create scenario)$/u }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
}

export async function reviewFile(page, file, mode = null) {
  await page.locator('[data-view="io"]').click();
  await page.locator("#fileInput").setInputFiles(file);
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  if (mode) await dialog.locator(`[name="importMode"][value="${mode}"]`).check();
  return dialog;
}

export async function applyToDraft(page) {
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Apply to draft" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
}

export async function saveDraft(page) {
  await page.getByRole("button", { name: "Save draft" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
}

export async function readFileIntoProject(page, file, mode) {
  await startEditing(page);
  await reviewFile(page, file, mode);
  await applyToDraft(page);
  await saveDraft(page);
}

export async function exportProject(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
  const downloaded = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  return JSON.parse(await readFile(await (await downloaded).path(), "utf8"));
}

export async function inFreshBrowser(browser, run) {
  const context = await browser.newContext({ locale: "de-DE" });
  try {
    const page = await context.newPage();
    await page.goto(appUrl);
    await expect(page.locator("main h1").first()).toBeVisible();
    return await run(page);
  } finally { await context.close(); }
}

export const trustBadge = (dialog, label) => dialog.locator(".card.stat").filter({ has: dialog.page().getByText(label, { exact: true }) }).locator(".badge");
export const statValue = (dialog, label) => dialog.getByText(label, { exact: true }).locator("xpath=following-sibling::*[1]").first();
export const evidenceBadge = (page, dimension) => page.locator(`[data-evidence-detail="${dimension}"]`);

import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";

import { createSignedEvidenceVerificationReceiptId } from "../../src/domain/signed-evidence-bundle.mjs";
import { appUrl, applyToDraft, evidenceBadge, exportProject, extended, fileOf, inFreshBrowser, mara, membersOf, oneRoleCsv, openIo, readFileIntoProject, refresh, reviewFile, reviewRefresh, saveDraft, snapshotFile, startEditing, tier0Group, trustBadge } from "./support/data-state-files.mjs";

const captured = "2026-07-20T09:30:00.000Z";
const checksumOnly = "Checksum matches, not signed";

test.beforeEach(async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
});

async function expectCapturedInJuly(page) {
  await page.goto(`${appUrl}#/overview`);
  await expect(page.locator(".overview-evidence-copy")).toContainText(/captured Jul 20, 2026, .+ \(\d+ days ago\)/u);
  await expect(page.locator(".overview-evidence-copy")).not.toContainText("just now");
  await expect(evidenceBadge(page, "freshness")).toContainText("Not met");
  await page.goto(`${appUrl}#/access`);
  await expect(page.locator("main")).toContainText("Data captured Jul 20, 2026");
}

test("a project file keeps the capture time, the notices and the logs of its data state", async ({ page, browser }) => {
  await refresh(page, extended);
  const exported = await exportProject(page);
  const bundleHash = `sha256:${"a".repeat(64)}`, keyId = `ed25519:${"A".repeat(43)}`, digest = letter => `sha256:${letter.repeat(64)}`;
  exported.project.evidenceVerifications = [{ kind: "defender-rbac-signed-evidence-verification", schemaVersion: "1.0.0", id: createSignedEvidenceVerificationReceiptId(bundleHash, keyId), status: "verified", verifiedAt: captured, tenantId: "t", projectId: "p", bundleHash, signedAt: captured, keyId, projectHash: digest("b"), trustHash: digest("c"), reviewStateHash: digest("d"), sourceProjectUpdatedAt: captured, findingCount: 0, reviewedFindingCount: 0, evidenceStatus: "healthy" }];
  const notices = exported.project.sync.issues.map(issue => issue.message), events = exported.project.audit.map(event => event.id);
  expect(notices.length).toBeGreaterThan(3);

  const check = async (target, dialog) => {
    await expect(dialog.locator(".trust-freshness-detail")).toContainText("As of Jul 20, 2026");
    await expect(dialog.locator(".trust-freshness-detail")).toContainText("File saved on");
    await expect(dialog).not.toContainText("age 0 minutes");
    await expect(trustBadge(dialog, "Freshness")).toHaveText("Not met");
  };
  const checkResult = async target => {
    const { project } = await exportProject(target);
    expect(project.sync.lastUpdatedAt).toBe(captured);
    expect(project.sync.trust.freshness.status).toBe("fail");
    expect(project.sync.issues.map(issue => issue.message)).toEqual(expect.arrayContaining(notices));
    expect(project.audit.map(event => event.id)).toEqual(expect.arrayContaining(events));
    expect(project.evidenceVerifications).toEqual(exported.project.evidenceVerifications);
    await expectCapturedInJuly(target);
  };

  await inFreshBrowser(browser, async target => {
    await startEditing(target);
    const dialog = await reviewFile(target, fileOf(exported, "A.json"), "replace");
    await check(target, dialog);
    await applyToDraft(target);
    await saveDraft(target);
    await checkResult(target);
  });
  await inFreshBrowser(browser, async target => {
    const dialog = await reviewRefresh(target, fileOf(exported, "A.json"));
    await check(target, dialog);
    await dialog.getByRole("button", { name: "Update data state" }).click();
    await expect(dialog).toBeHidden({ timeout: 20_000 });
    await expect(target.locator("#contextBadge")).toHaveText("FILE DATA STATE");
    await expect(target.locator("#dataFreshness")).toHaveText(/^Stale, captured \d+ days ago$/u);
    await expect(target.locator(".sync-state")).toHaveAttribute("data-tooltip", /captured on Jul 20, 2026/u);
    await checkResult(target);
  });
});

test("a project file of a complete data state is unconfirmed, not incomplete", async ({ page, browser }) => {
  await refresh(page, await snapshotFile("now.json", { time: new Date(Date.now() - 3_600_000).toISOString().slice(0, 14) }));
  const exported = await exportProject(page);
  expect(exported.project.sync.status).toBe("complete");
  await inFreshBrowser(browser, async target => {
    await refresh(target, fileOf(exported, "complete.json"));
    await target.goto(`${appUrl}#/overview`);
    const signal = target.locator("main");
    await expect(signal).toContainText("Data state comes from a file without a checksum");
    await expect(signal).not.toContainText("At least one entity group is missing or contains errors");
    await expect(target.locator("#dataFreshness")).toHaveText(/^Not confirmed, captured /u);
    await expect(target.locator("[data-workflow-step]").first()).toContainText("Not confirmed");
    await target.goto(`${appUrl}#/access/permission/sec.response`);
    await expect(target.locator("[data-access-completeness]")).toContainText("The data state comes from a file without a checksum");
    await expect(target.locator("[data-access-completeness]")).not.toContainText("no longer current");
    expect((await exportProject(target)).project.sync.status).toBe("partial");
    const downloaded = target.waitForEvent("download");
    await target.locator('[data-action="export-md"]').click();
    const report = await readFile(await (await downloaded).path(), "utf8");
    expect(report).toContain("Status: Not confirmed");
    expect(report).not.toMatch(/partial|incomplete/iu);
  });
});

test("a CSV does not claim that data are missing, it does not say whether it is complete", async ({ page }) => {
  await readFileIntoProject(page, oneRoleCsv(), "replace");
  await page.goto(`${appUrl}#/overview`);
  await expect(page.locator("main")).toContainText("The file does not say whether it is complete");
  await expect(page.locator("main")).not.toContainText("At least one entity group is missing or contains errors");
  await expect(page.locator("#dataFreshness")).toHaveText("Completeness unknown");
});

test("a CSV added to an old data state does not make the data look younger", async ({ page }) => {
  await refresh(page, extended);
  await startEditing(page);
  const dialog = await reviewFile(page, oneRoleCsv());
  await expect(dialog.locator(".trust-freshness-detail")).toContainText("Capture time not in this file");
  await applyToDraft(page);
  await saveDraft(page);
  await expect(page.locator("#contextBadge")).toHaveText("SCENARIO");
  await expectCapturedInJuly(page);
  const { project } = await exportProject(page);
  expect(project.roles.some(role => role.name === "Added by CSV")).toBe(true);
  expect(project.sync.lastUpdatedAt).toBe(captured);
  expect(project.sync.sourceName).toContain("05-nordlicht-werke-extended-tenant-snapshot.json");
  expect(project.sync.issues.map(issue => issue.message).join(" ")).toContain("mini.csv was added to this data state. Its capture time is not in the file.");
});

test("a CSV and a purely local project state no capture time", async ({ page, browser }) => {
  const local = await exportProject(page);
  const check = async (target, file) => {
    await startEditing(target);
    const dialog = await reviewFile(target, file, "replace");
    await expect(dialog.locator(".trust-freshness-detail")).toContainText("Capture time not in this file");
    await expect(dialog).not.toContainText("age 0 minutes");
    await expect(trustBadge(dialog, "Freshness")).toHaveText("Unchecked");
    if (file.name.endsWith(".csv")) await expect(trustBadge(dialog, "Completeness")).toHaveText("Unchecked");
    await applyToDraft(target);
    await saveDraft(target);
    await target.goto(`${appUrl}#/overview`);
    await expect(target.locator(".overview-evidence-copy")).toContainText(`${file.name}, capture time not in this file`);
    await expect(evidenceBadge(target, "freshness")).toContainText("Unchecked");
    if (file.name.endsWith(".csv")) await expect(evidenceBadge(target, "completeness")).toContainText("Unchecked");
    await evidenceBadge(target, "freshness").click();
    await expect(target.getByRole("dialog")).toContainText("Capture time not in this file");
    await target.keyboard.press("Escape");
    for (const view of ["access", "io", "overview"]) {
      await target.goto(`${appUrl}#/${view}`);
      await expect(target.locator("main")).not.toContainText(/just now|Data captured/u);
    }
    return exportProject(target);
  };
  const csvProject = await check(page, oneRoleCsv());
  expect(Number.isNaN(Date.parse(csvProject.project.sync.lastUpdatedAt)), "older versions need a date here").toBe(false);
  await inFreshBrowser(browser, target => check(target, fileOf(local, "local.json")));
  // The unknown time stays unknown when the project is passed on.
  await inFreshBrowser(browser, target => check(target, fileOf(csvProject, "again.json")));
});

test("a local model claims no capture time, a data state without one says so", async ({ page }) => {
  await page.goto(`${appUrl}#/overview`);
  await expect(evidenceBadge(page, "freshness")).toContainText("Unchecked");
  await page.goto(`${appUrl}#/access/permission/sec.alerts`);
  await expect(page.locator("main")).not.toContainText("Data captured");
  await refresh(page, fileOf(await exportProject(page), "local.json"));
  await expect(page.locator("#dataFreshness")).toContainText("capture time unknown");
  await expect(page.locator(".sync-state")).toHaveAttribute("data-tooltip", /capture time/iu);
  await page.goto(`${appUrl}#/access`);
  await expect(page.locator("main")).toContainText("Capture time unknown");
});

test("a changed file with a new checksum is not shown as confirmed origin", async ({ page }) => {
  const tampered = await snapshotFile("tampered.json", { change: data => membersOf(data, tier0Group).push(mara) });
  const dialog = await reviewRefresh(page, tampered);
  await expect(trustBadge(dialog, "Authenticity and integrity")).toHaveText(checksumOnly);
  await expect(dialog).toContainText("The imported data are unchanged since their checksum was calculated. The origin is not verified because they are not signed.");
  await dialog.getByRole("button", { name: "Update data state" }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });

  await page.goto(`${appUrl}#/overview`);
  await expect(evidenceBadge(page, "authenticity")).toContainText(checksumOnly);
  await evidenceBadge(page, "authenticity").click();
  await expect(dialog).toContainText("The origin is not verified because they are not signed.");
  await expect(dialog).not.toContainText("are confirmed");
  await expect(dialog).not.toContainText("Local changes");
  await expect(dialog.locator(".detail-row").filter({ hasText: "Origin confirmed by a signature" })).toContainText("No, not signed");
  await expect(dialog.locator(".detail-row").filter({ hasText: "Checksum matches the content" })).toContainText("Yes");
  await page.keyboard.press("Escape");

  await page.goto(`${appUrl}#/audit`);
  const downloaded = page.waitForEvent("download");
  await page.locator('[data-evidence-bundle-card] [data-action="export-evidence-bundle"]').click();
  await page.locator("#modalConfirmBtn").click();
  const archive = (await readFile(await (await downloaded).path())).toString("utf8");
  expect(archive).toContain("The imported data are unchanged since their checksum was calculated. The origin is not verified because they are not signed.");
  expect(archive).not.toContain("Authenticity and integrity of the evidence are confirmed");
});

async function applySourceVersion(page) {
  await page.locator('[data-view="audit"]').click();
  const version = page.locator("[data-restore-snapshot]").first();
  await version.click();
  await page.getByRole("dialog").getByRole("button", { name: "Apply to draft" }).click();
  await expect(page.getByRole("dialog")).toBeHidden({ timeout: 20_000 });
}

test("a restored data state keeps its marking until it is changed", async ({ page }) => {
  await refresh(page, extended);
  const { project: { sync: { snapshotId } } } = await exportProject(page);
  await startEditing(page);
  await expect(page.locator("#contextBadge")).toHaveText("SCENARIO");
  await applySourceVersion(page);
  await expect(page.locator("#contextBadge")).toHaveText("FILE DATA STATE");
  await saveDraft(page);
  await expect(page.locator("#contextBadge")).toHaveText("FILE DATA STATE");

  // Changed by hand.
  await startEditing(page);
  await applySourceVersion(page);
  await page.locator('[data-view="matrix"]').click();
  await page.locator('[data-action="new-role"]').first().click();
  await page.locator("#roleName").fill("Invented role");
  await page.locator("#saveRoleBtn").click();
  await expect(page.locator("#roleDrawer")).not.toHaveClass(/open/u);
  await expect(page.locator("#contextBadge")).toHaveText("SCENARIO");
  await saveDraft(page);
  const { project } = await exportProject(page);
  expect(project.roles.some(role => role.name === "Invented role")).toBe(true);
  expect([project.meta.mode, project.meta.contextKind, project.sync.mode, project.sync.parentSnapshotId, project.sync.lastUpdatedAt]).toEqual(["simulation", "scenario", "scenario", snapshotId, captured]);
});

test("a restored data state becomes a scenario when a file is added to it", async ({ page }) => {
  await refresh(page, extended);
  const { project: { sync: { snapshotId } } } = await exportProject(page);
  await startEditing(page);
  await applySourceVersion(page);
  await reviewFile(page, oneRoleCsv());
  await applyToDraft(page);
  await expect(page.locator("#contextBadge")).toHaveText("SCENARIO");
  await page.locator("#undoBtn").click();
  await expect(page.locator("#contextBadge")).toHaveText("FILE DATA STATE");
  await page.locator("#redoBtn").click();
  await expect(page.locator("#contextBadge")).toHaveText("SCENARIO");
  await saveDraft(page);
  const { project } = await exportProject(page);
  expect([project.meta.mode, project.meta.contextKind, project.sync.mode, project.sync.parentSnapshotId]).toEqual(["simulation", "scenario", "scenario", snapshotId]);
});

test("a scenario stays a scenario when its project file is read as data state", async ({ page, browser }) => {
  await refresh(page, extended);
  await startEditing(page);
  await reviewFile(page, oneRoleCsv());
  await applyToDraft(page);
  await saveDraft(page);
  const exported = await exportProject(page);
  await inFreshBrowser(browser, async target => {
    const dialog = await reviewRefresh(target, fileOf(exported, "scenario.json"));
    await expect(dialog).toContainText("This file contains a scenario with local changes.");
    await dialog.getByRole("button", { name: "Update data state" }).click();
    await expect(dialog).toBeHidden({ timeout: 20_000 });
    await expect(target.locator("#contextBadge")).toHaveText("SCENARIO");
    await expectCapturedInJuly(target);
  });
});

test("discarding an unchanged scenario returns to the data state", async ({ page }) => {
  await refresh(page, extended);
  await startEditing(page);
  await page.locator("#discardEditBtn").click();
  await expect(page.locator("#contextBadge")).toHaveText("FILE DATA STATE");
  // The background save holds a lock until the state is stored.
  await page.waitForFunction(async () => { const { held, pending } = await navigator.locks.query(); return !held.length && !pending.length; });
  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect(page.locator("#contextBadge")).toHaveText("FILE DATA STATE");
});

test("names of permissions that differ from Microsoft are listed before and shown after the import", async ({ page }) => {
  const foreign = await exportProject(page);
  foreign.project.catalogOverrides = {
    permissions: { "sec.response": { label: "Security data basics", short: "Basics X", description: "Read-only view of security data." } },
    dataSources: { endpoint: { name: "Office printers", short: "Printers", note: "" } }
  };
  await startEditing(page);
  const dialog = await reviewFile(page, fileOf(foreign, "foreign.json"), "replace");
  const names = dialog.locator("[data-renamed-catalog-entries]");
  await expect(names).toContainText("This file uses its own names for 1 permission and 1 data source.");
  await expect(names.locator("li").filter({ hasText: "Security data basics" })).toContainText("Microsoft name: Response");
  await expect(names.locator("li").filter({ hasText: "Security data basics" })).toContainText("sec.response");
  await expect(names.locator("li").filter({ hasText: "Office printers" })).toContainText("Microsoft name: Microsoft Defender for Endpoint");
  await dialog.locator('[name="importMode"][value="merge"]').check();
  await expect(names).toContainText("The names of the current project stay in use.");
  await dialog.locator('[name="importMode"][value="replace"]').check();
  await applyToDraft(page);
  await saveDraft(page);

  await page.locator('[data-view="matrix"]').click();
  const header = page.locator('th[data-permission-column="sec.response"] .perm-head-label');
  await expect(header).toHaveAttribute("data-tooltip-meta", /Microsoft name: Response/u);
  await header.locator("xpath=..").getByRole("button").click();
  await expect(page.locator("#appInfoPopover")).toContainText("Microsoft name");
  await page.keyboard.press("Escape");
  await page.locator('[data-grant-action="detail"][data-permission="sec.response"]').first().click();
  await expect(page.getByRole("dialog").locator("[data-microsoft-name]")).toContainText("Microsoft name: Response");
  await page.keyboard.press("Escape");
  await page.goto(`${appUrl}#/access/permission/sec.response`);
  await expect(page.locator(".effective-identity-meta")).toContainText("Microsoft name: Response");

  await openIo(page);
  for (const action of ["export-md", "export-html"]) {
    const downloaded = page.waitForEvent("download");
    await page.locator(`[data-action="${action}"]`).click();
    const report = await readFile(await (await downloaded).path(), "utf8");
    // Once in the list of own names, and again where a role holds the permission.
    expect(report.split("Security data basics (Microsoft name: Response").length - 1).toBeGreaterThan(1);
    expect(report).toContain("Office printers (Microsoft name: Microsoft Defender for Endpoint");
  }
});

import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";
const legacyProjectKey = "defender-rbac-studio-v1";
const legacySnapshotKey = "defender-rbac-studio-snapshots-v1";
const purgeInterlockKey = "defender-rbac-studio:storage-v2:workspace:purge-interlock";
const purgeExecutionLockName = "defender-rbac-studio:storage-v2:workspace:purge-execution";

function activePurgeRecord({
  token = "purge-e2e-active",
  generation = 1,
  ownerId = "e2e-interrupted-tab",
  startedAt = "2026-07-19T12:00:00.000Z",
  instanceId = "workspace"
} = {}) {
  return {
    kind: "defender-rbac-local-purge-interlock",
    schemaVersion: "3.0.0",
    instanceId,
    status: "active",
    outcome: null,
    token,
    generation,
    ownerId,
    startedAt,
    completedAt: null,
    baseToken: null,
    baseGeneration: 0,
    baseStartedAt: null,
    baseCompletedAt: null,
    resultProjectRevision: null,
    resultProjectChecksum: null
  };
}

function completedPurgeRecord({
  token = "purge-e2e-completed",
  outcome = "cancelled",
  ownerId = "e2e-completed-tab",
  startedAt = "2026-07-19T12:00:00.000Z",
  completedAt = "2026-07-19T12:00:01.000Z"
} = {}) {
  return {
    ...activePurgeRecord({ token, ownerId, startedAt }),
    status: "completed",
    outcome,
    completedAt
  };
}

async function initializeEmptyOrigin(context) {
  const resetPage = await context.newPage();
  await resetPage.goto("/schemas/project-envelope.schema.json");
  await resetPage.evaluate(async () => {
    localStorage.clear();
    sessionStorage.clear();

    if (typeof indexedDB.databases !== "function") {
      throw new Error("The browser cannot list the IndexedDB databases for the E2E reset.");
    }

    const databases = await indexedDB.databases();
    await Promise.all([...new Set(databases.map(database => database.name).filter(Boolean))].map(name => (
      new Promise((resolve, reject) => {
        const request = indexedDB.deleteDatabase(name);
        request.onsuccess = () => resolve();
        request.onerror = () => reject(request.error ?? new Error(`IndexedDB ${name} could not be deleted.`));
        request.onblocked = () => reject(new Error(`IndexedDB ${name} is blocked during the reset.`));
      })
    )));

    if ("caches" in globalThis) {
      const cacheNames = await caches.keys();
      await Promise.all(cacheNames.map(name => caches.delete(name)));
    }
  });
  await resetPage.close();
}

async function openApp(page, pageErrors) {
  page.on("pageerror", error => pageErrors.push(error.message));
  await page.goto(appUrl);
  await expect(page.locator("#mainContent").getByRole("heading", { level: 1 })).toBeVisible();
  await expect(page.locator("#quickSaveBtn")).toBeEnabled();
}

async function suppressAdvisoryCrossTabSignals(page) {
  await page.addInitScript(() => {
    class SilentBroadcastChannel {
      constructor(name) {
        this.name = name;
      }

      addEventListener() {}
      removeEventListener() {}
      postMessage() {}
      close() {}
    }

    Object.defineProperty(globalThis, "BroadcastChannel", {
      configurable: true,
      writable: true,
      value: SilentBroadcastChannel
    });

    // Keep this tab genuinely stale. The destructive action must discover the
    // completed tombstone itself instead of relying on advisory notifications.
    const windowAddEventListener = window.addEventListener;
    window.addEventListener = function addEventListener(type, listener, options) {
      if (["focus", "pageshow", "storage"].includes(type)) return;
      return windowAddEventListener.call(this, type, listener, options);
    };
    const documentAddEventListener = document.addEventListener;
    document.addEventListener = function addEventListener(type, listener, options) {
      if (type === "visibilitychange") return;
      return documentAddEventListener.call(this, type, listener, options);
    };
  });
}

async function saveVersion(page, name) {
  await page.locator("#quickSaveBtn").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Save version" })).toBeVisible();
  await dialog.locator("#snapshotName").fill(name);
  await dialog.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
}

async function saveTenantName(page, tenantName) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.getByRole("dialog").locator("#modalConfirmBtn").click();
  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill(tenantName);
  await page.getByRole("dialog").locator("#modalConfirmBtn").click();
  await page.locator("#saveEditBtn").click();
  await page.getByRole("dialog").locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page.locator("#tenantName")).toHaveText(tenantName);
  await expect(page.locator("#saveState")).toContainText(/Saved/);
}

async function openVersions(page) {
  const heading = page.getByRole("heading", { level: 1, name: "Versions and audit log" });
  if (!(await heading.isVisible())) await page.locator('[data-view="audit"]').click();
  await expect(heading).toBeVisible();
  await expect(page.locator("#saveState")).not.toContainText("Backup in progress");
}

async function prepareFullPurge(page) {
  await openVersions(page);
  await page.locator('[data-action="purge-local-data"]').click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Delete all local data completely?" })).toBeVisible();
  await dialog.locator("#purgeLocalDataConfirm").check();
  await dialog.locator("#purgeLocalDataPhrase").fill("DELETE LOCAL DATA");
  await expect(dialog.locator("#modalConfirmBtn")).toBeEnabled();
  return dialog;
}

async function readPurgeRecord(page) {
  return page.evaluate(key => {
    const raw = localStorage.getItem(key);
    return raw === null ? null : JSON.parse(raw);
  }, purgeInterlockKey);
}

async function expectDedicatedPurgeGate(page, title) {
  const main = page.locator("#mainContent");
  const gate = main.locator(":scope > [data-remote-purge-lock]");
  await expect(gate).toHaveCount(1);
  await expect(gate).toBeVisible();
  if (title) await expect(gate.locator("#remotePurgeTitle")).toHaveText(title);
  await expect(main.locator(":scope > :not([data-remote-purge-lock])")).toHaveCount(0);
  await expect(page.locator("#quickSaveBtn")).toBeDisabled();
  await expect(main.locator("[data-export-snapshot]")).toHaveCount(0);
}

async function exportProjectThroughUi(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const download = await downloadPromise;
  const path = await download.path();
  expect(path).toBeTruthy();
  return JSON.parse(await readFile(path, "utf8"));
}

async function installLegacyVersions(context, snapshots) {
  const setupPage = await context.newPage();
  await setupPage.goto("/schemas/project-envelope.schema.json");
  await setupPage.evaluate(({ key, value }) => {
    localStorage.setItem(key, value);
  }, { key: legacySnapshotKey, value: JSON.stringify(snapshots) });
  await setupPage.close();
}

async function readStoredOriginData(page) {
  return page.evaluate(async () => {
    const local = Object.keys(localStorage).sort().map(key => [key, localStorage.getItem(key)]);
    const database = await new Promise((resolve, reject) => {
      const request = indexedDB.open("defender-xdr-rbac-studio-projects", 1);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const indexed = await new Promise((resolve, reject) => {
      const transaction = database.transaction("project-records-v1", "readonly");
      const store = transaction.objectStore("project-records-v1");
      const keyRequest = store.getAllKeys();
      const valueRequest = store.getAll();
      transaction.oncomplete = () => resolve(keyRequest.result.map((key, index) => [
        String(key),
        String(valueRequest.result[index])
      ]));
      transaction.onerror = () => reject(transaction.error);
    });
    database.close();
    return { local, indexed };
  });
}

function versionsCard(page) {
  return page.locator("article.card").filter({
    has: page.getByRole("heading", { level: 2, name: "Versions", exact: true })
  });
}

function versionRow(page, name) {
  return versionsCard(page).locator(".snapshot").filter({ hasText: name });
}

async function expectVersionNames(page, names) {
  const card = versionsCard(page);
  await expect(card.locator(".snapshot")).toHaveCount(names.length);
  for (const name of names) {
    const row = versionRow(page, name);
    await expect(row).toHaveCount(1);
    await expect(row.locator(".snapshot-name")).toHaveText(name);
  }
}

async function renameVersion(page, currentName, nextName) {
  const row = versionRow(page, currentName);
  await expect(row).toBeVisible();
  await row.locator("[data-rename-snapshot]").click();

  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Rename version" })).toBeVisible();
  await expect(dialog.locator("#snapshotRename")).toHaveValue(currentName);
  await dialog.locator("#snapshotRename").fill(nextName);
  await dialog.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await expect(versionRow(page, nextName)).toBeVisible();
}

test("restores a validated version only into the active local draft and keeps the prior draft undoable", async ({ context }) => {
  await initializeEmptyOrigin(context);

  const pageErrors = [];
  const page = await context.newPage();
  await openApp(page, pageErrors);

  const originalTenantName = (await page.locator("#tenantName").textContent())?.trim();
  expect(originalTenantName).toBeTruthy();
  await saveVersion(page, "Review baseline before change");

  await page.locator("#editModeBtn").click();
  await page.getByRole("dialog").locator("#modalConfirmBtn").click();
  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill("Local interim draft");
  await page.getByRole("dialog").locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page.locator("#tenantName")).toHaveText("Local interim draft");

  await openVersions(page);
  const row = versionRow(page, "Review baseline before change");
  const restoreButton = row.getByRole("button", {
    name: "Apply version Review baseline before change to draft"
  });
  await expect(restoreButton).toBeEnabled();
  await restoreButton.click();

  const restoreDialog = page.getByRole("dialog");
  await expect(restoreDialog.getByRole("heading", { name: "Apply version to draft?" })).toBeVisible();
  await expect(restoreDialog).toContainText("The current draft stays in the undo history");
  await restoreDialog.getByRole("button", { name: "Apply to draft", exact: true }).click();
  await expect(restoreDialog).toBeHidden();
  await expect(page.locator("#tenantName")).toHaveText(originalTenantName);

  await expect(page.locator("#undoBtn")).toBeEnabled();
  await page.locator("#undoBtn").click();
  await expect(page.locator("#tenantName")).toHaveText("Local interim draft");
  expect(pageErrors).toEqual([]);
});

test("rebases stable version changes across tabs and blocks a stale bulk clear", async ({ context }) => {
  await initializeEmptyOrigin(context);

  const firstTabErrors = [];
  const secondTabErrors = [];
  const firstPage = await context.newPage();
  await openApp(firstPage, firstTabErrors);

  await saveVersion(firstPage, "Audit Baseline");
  await openVersions(firstPage);
  const baselineRow = versionRow(firstPage, "Audit Baseline");
  await expect(baselineRow).toBeVisible();
  await baselineRow.locator("[data-rename-snapshot]").click();

  const renameDialog = firstPage.getByRole("dialog");
  await expect(renameDialog.getByRole("heading", { name: "Rename version" })).toBeVisible();
  await expect(renameDialog.locator("#snapshotRename")).toHaveValue("Audit Baseline");

  const secondPage = await context.newPage();
  await openApp(secondPage, secondTabErrors);
  await saveVersion(secondPage, "Concurrent B");

  await renameDialog.locator("#snapshotRename").fill("Renamed A");
  await renameDialog.locator("#modalConfirmBtn").click();
  await expect(renameDialog).toBeHidden();
  await expectVersionNames(firstPage, ["Renamed A", "Concurrent B"]);

  await firstPage.reload();
  await expect(firstPage.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  await expectVersionNames(firstPage, ["Renamed A", "Concurrent B"]);

  const card = versionsCard(firstPage);
  await card.locator('[data-action="clear-snapshots"]').click();
  const clearDialog = firstPage.getByRole("dialog");
  await expect(clearDialog.getByRole("heading", { name: "Permanently delete all versions?" })).toBeVisible();
  await clearDialog.locator("#deleteSnapshotsConfirm").check();
  await expect(clearDialog.locator("#modalConfirmBtn")).toBeEnabled();

  await saveVersion(secondPage, "Concurrent C");

  await clearDialog.locator("#modalConfirmBtn").click();
  await expect(clearDialog).toBeHidden();
  const conflictToast = firstPage.locator("#toastRegion").getByRole("alert").filter({
    hasText: /Version conflict detected.*The change made there was kept/s
  });
  await expect(conflictToast).toBeVisible();

  await firstPage.reload();
  await expect(firstPage.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  await expectVersionNames(firstPage, ["Renamed A", "Concurrent B", "Concurrent C"]);

  expect(firstTabErrors).toEqual([]);
  expect(secondTabErrors).toEqual([]);
});

test("fails closed when another tab renames the same version before a stale rename or delete", async ({ context }) => {
  await initializeEmptyOrigin(context);

  const firstTabErrors = [];
  const secondTabErrors = [];
  const firstPage = await context.newPage();
  await openApp(firstPage, firstTabErrors);
  await saveVersion(firstPage, "Shared Version");
  await openVersions(firstPage);

  const secondPage = await context.newPage();
  await openApp(secondPage, secondTabErrors);
  await openVersions(secondPage);
  await expectVersionNames(secondPage, ["Shared Version"]);

  await versionRow(firstPage, "Shared Version").locator("[data-rename-snapshot]").click();
  const staleRenameDialog = firstPage.getByRole("dialog");
  await expect(staleRenameDialog.getByRole("heading", { name: "Rename version" })).toBeVisible();
  await expect(staleRenameDialog.locator("#snapshotRename")).toHaveValue("Shared Version");

  await renameVersion(secondPage, "Shared Version", "Renamed by B");

  await staleRenameDialog.locator("#snapshotRename").fill("Stale Rename by A");
  await staleRenameDialog.locator("#modalConfirmBtn").click();
  await expect(staleRenameDialog).toBeHidden();
  const renameConflict = firstPage.locator("#toastRegion").getByRole("alert").filter({
    hasText: /Version conflict detected.*The same version was already renamed or removed in another browser tab/s
  });
  await expect(renameConflict).toBeVisible();
  await expectVersionNames(firstPage, ["Renamed by B"]);
  await expect(versionRow(firstPage, "Stale Rename by A")).toHaveCount(0);

  await Promise.all([firstPage.reload(), secondPage.reload()]);
  await expect(firstPage.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  await expect(secondPage.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  await expectVersionNames(firstPage, ["Renamed by B"]);
  await expectVersionNames(secondPage, ["Renamed by B"]);

  await versionRow(firstPage, "Renamed by B").locator("[data-delete-snapshot]").click();
  const staleDeleteDialog = firstPage.getByRole("dialog");
  await expect(staleDeleteDialog.getByRole("heading", { name: "Delete version?" })).toBeVisible();
  await expect(staleDeleteDialog).toContainText("Renamed by B");

  await renameVersion(secondPage, "Renamed by B", "Final Name by B");

  await staleDeleteDialog.locator("#modalConfirmBtn").click();
  await expect(staleDeleteDialog).toBeHidden();
  const deleteConflict = firstPage.locator("#toastRegion").getByRole("alert").filter({
    hasText: /Version conflict detected.*The same version was already renamed or removed in another browser tab/s
  });
  await expect(deleteConflict).toBeVisible();
  await expectVersionNames(firstPage, ["Final Name by B"]);

  await Promise.all([firstPage.reload(), secondPage.reload()]);
  await expect(firstPage.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  await expect(secondPage.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  await expectVersionNames(firstPage, ["Final Name by B"]);
  await expectVersionNames(secondPage, ["Final Name by B"]);

  expect(firstTabErrors).toEqual([]);
  expect(secondTabErrors).toEqual([]);
});

test("a completed purge tombstone blocks a truly stale tab without advisory cross-tab delivery", async ({ context }) => {
  await initializeEmptyOrigin(context);

  const secretTenant = "Persistent Tombstone Secret Tenant";
  const firstTabErrors = [];
  const staleTabErrors = [];
  const firstPage = await context.newPage();
  await openApp(firstPage, firstTabErrors);
  await saveTenantName(firstPage, secretTenant);
  await saveVersion(firstPage, "Pre-Purge Tombstone Version");

  const stalePage = await context.newPage();
  await suppressAdvisoryCrossTabSignals(stalePage);
  await openApp(stalePage, staleTabErrors);
  await expect(stalePage.locator("#tenantName")).toHaveText(secretTenant);
  await stalePage.locator("#quickSaveBtn").click();
  const staleSaveDialog = stalePage.getByRole("dialog");
  await expect(staleSaveDialog.getByRole("heading", { name: "Save version" })).toBeVisible();
  await staleSaveDialog.locator("#snapshotName").fill("Stale Resurrection Attempt");

  const purgeDialog = await prepareFullPurge(firstPage);
  await purgeDialog.locator("#modalConfirmBtn").click();
  await expect(purgeDialog).toBeHidden({ timeout: 20_000 });
  await expect(firstPage.locator("#tenantName")).toHaveText("New organization");

  const completed = await readPurgeRecord(firstPage);
  expect(completed).toMatchObject({
    kind: "defender-rbac-local-purge-interlock",
    schemaVersion: "3.0.0",
    instanceId: "workspace",
    status: "completed",
    outcome: "purged",
    generation: 1,
    baseToken: null,
    baseGeneration: 0
  });

  // This click is intentionally made from a tab that did not receive
  // BroadcastChannel, storage, focus, pageshow, or visibility notifications.
  // Its own action boundary must synchronously notice the persisted tombstone.
  await staleSaveDialog.locator("#modalConfirmBtn").click();
  await expect(staleSaveDialog).toBeHidden({ timeout: 20_000 });
  await expect(stalePage.locator("#tenantName")).toHaveText("New organization");
  await expect(stalePage.locator("body")).not.toContainText(secretTenant);

  await openVersions(stalePage);
  await expectVersionNames(stalePage, []);
  await saveVersion(stalePage, "Post-Purge Tombstone Version");
  await firstPage.reload();
  await expect(firstPage.locator("#tenantName")).toHaveText("New organization");
  await openVersions(firstPage);
  await expectVersionNames(firstPage, ["Post-Purge Tombstone Version"]);

  const persisted = await readStoredOriginData(firstPage);
  expect(JSON.stringify(persisted)).not.toContain(secretTenant);
  expect(JSON.stringify(persisted)).not.toContain("Pre-Purge Tombstone Version");
  expect(JSON.stringify(persisted)).not.toContain("Stale Resurrection Attempt");
  expect(await readPurgeRecord(firstPage)).toEqual(completed);

  expect(firstTabErrors).toEqual([]);
  expect(staleTabErrors).toEqual([]);
});

test("a completed purge tombstone blocks native copy from a truly stale tab", async ({ context, baseURL }) => {
  await initializeEmptyOrigin(context);
  await context.grantPermissions(["clipboard-read", "clipboard-write"], {
    origin: new URL(baseURL).origin
  });

  const secretTenant = "Native Copy Secret Tenant";
  const firstTabErrors = [];
  const staleTabErrors = [];
  const firstPage = await context.newPage();
  await openApp(firstPage, firstTabErrors);
  await saveTenantName(firstPage, secretTenant);

  const stalePage = await context.newPage();
  await suppressAdvisoryCrossTabSignals(stalePage);
  await openApp(stalePage, staleTabErrors);
  await expect(stalePage.locator("#tenantName")).toHaveText(secretTenant);
  await stalePage.locator("#tenantName").evaluate(element => {
    const range = document.createRange();
    range.selectNodeContents(element);
    const selection = getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
  });
  await stalePage.evaluate(() => navigator.clipboard.writeText("Unchanged clipboard"));

  const purgeDialog = await prepareFullPurge(firstPage);
  await purgeDialog.locator("#modalConfirmBtn").click();
  await expect(purgeDialog).toBeHidden({ timeout: 20_000 });
  await expect.poll(async () => (await readPurgeRecord(firstPage))?.outcome).toBe("purged");

  // No app signal reaches this tab. The native browser copy event itself must
  // discover the completed generation before the selected stale text is copied.
  await stalePage.keyboard.press("ControlOrMeta+C");
  // The stale tab reloads itself once it sees the purge; a read that lands in
  // that navigation is repeated instead of failing the test.
  await expect.poll(() => stalePage.evaluate(() => navigator.clipboard.readText()).catch(() => null)).toBe("Unchanged clipboard");
  await expect(stalePage.locator("#tenantName")).toHaveText("New organization");
  await expect(stalePage.locator("body")).not.toContainText(secretTenant);

  expect(firstTabErrors).toEqual([]);
  expect(staleTabErrors).toEqual([]);
});

test("an active purge generation survives reload, blocks direct export, and can be safely resumed", async ({ context }) => {
  await initializeEmptyOrigin(context);

  const secretTenant = "Interrupted Purge Secret Tenant";
  const pageErrors = [];
  const page = await context.newPage();
  await openApp(page, pageErrors);
  await saveTenantName(page, secretTenant);
  await saveVersion(page, "Interrupted Purge Version");
  await openVersions(page);

  const exportButton = versionRow(page, "Interrupted Purge Version").locator("[data-export-snapshot]");
  await expect(exportButton).toBeVisible();
  const downloads = [];
  page.on("download", download => downloads.push(download.suggestedFilename()));
  // Resolve the button before publishing the active generation, then perform
  // both actions in one browser turn. Focus/visibility guards may otherwise
  // replace the stale UI with the safety gate before Playwright can click it.
  await exportButton.evaluate((button, { key, record }) => {
    localStorage.setItem(key, JSON.stringify(record));
    button.click();
  }, { key: purgeInterlockKey, record: activePurgeRecord() });
  await expectDedicatedPurgeGate(page, "Local data is being deleted in another browser tab");
  expect(downloads).toEqual([]);
  await expect(page.locator("body")).not.toContainText(secretTenant);
  await expect(page.locator("body")).not.toContainText("Interrupted Purge Version");

  await page.reload();
  await expectDedicatedPurgeGate(page, "Local data is being deleted in another browser tab");
  await expect(page.locator("body")).not.toContainText(secretTenant);
  await expect(page.locator("body")).not.toContainText("Interrupted Purge Version");
  expect(await readPurgeRecord(page)).toEqual(activePurgeRecord());

  await page.getByRole("button", { name: "Take over deletion in this browser tab" }).click();
  const purgeDialog = page.getByRole("dialog");
  await expect(purgeDialog.getByRole("heading", { name: "Delete all local data completely?" })).toBeVisible();
  await purgeDialog.locator("#purgeLocalDataConfirm").check();
  await purgeDialog.locator("#purgeLocalDataPhrase").fill("DELETE LOCAL DATA");
  await purgeDialog.locator("#modalConfirmBtn").click();
  await expect(purgeDialog).toBeHidden({ timeout: 20_000 });
  await expect(page.locator("#tenantName")).toHaveText("New organization");
  await expect(page.locator("body")).not.toContainText(secretTenant);
  expect(await readPurgeRecord(page)).toMatchObject({
    status: "completed",
    outcome: "purged",
    token: "purge-e2e-active",
    generation: 1,
    baseToken: null,
    baseGeneration: 0
  });
  expect(pageErrors).toEqual([]);
});

test("a configured offline app reads its purge gate before parsing the embedded tenant seed", async ({ context }) => {
  await initializeEmptyOrigin(context);

  const secretTenant = "Embedded Seed Must Stay Unparsed";
  const exportErrors = [];
  const exportPage = await context.newPage();
  await openApp(exportPage, exportErrors);
  await saveTenantName(exportPage, secretTenant);
  await exportPage.locator('[data-view="io"]').click();
  const downloadPromise = exportPage.waitForEvent("download");
  await exportPage.locator('[data-action="export-app-html"]').click();
  const download = await downloadPromise;
  const downloadPath = await download.path();
  expect(downloadPath).toBeTruthy();
  const configuredHtml = await readFile(downloadPath, "utf8");
  expect(configuredHtml).toContain("connect-src 'none'");
  expect(configuredHtml).not.toContain("connect-src 'self'");
  const instanceId = configuredHtml.match(/data-instance-id="([a-z0-9-]+)"/)?.[1];
  expect(instanceId).toBeTruthy();
  expect(configuredHtml).toContain(secretTenant);
  await exportPage.close();
  expect(exportErrors).toEqual([]);

  const scopedPurgeKey = `defender-rbac-studio:storage-v2:${instanceId}:purge-interlock`;
  const setupPage = await context.newPage();
  await setupPage.goto("/schemas/project-envelope.schema.json");
  await setupPage.evaluate(({ key, record }) => {
    localStorage.setItem(key, JSON.stringify(record));
  }, {
    key: scopedPurgeKey,
    record: activePurgeRecord({ instanceId, token: "configured-seed-active-purge" })
  });
  await setupPage.close();

  await context.route("**/configured-seed-purge-e2e.html", route => route.fulfill({
    status: 200,
    contentType: "text/html; charset=utf-8",
    body: configuredHtml
  }));
  const gatedErrors = [];
  const gatedPage = await context.newPage();
  await gatedPage.addInitScript(secret => {
    const parse = JSON.parse;
    globalThis.__embeddedSeedParseAttempts = 0;
    JSON.parse = function guardedJsonParse(value, ...args) {
      if (typeof value === "string" && value.includes(secret)) {
        globalThis.__embeddedSeedParseAttempts += 1;
      }
      return parse.call(this, value, ...args);
    };
  }, secretTenant);
  gatedPage.on("pageerror", error => gatedErrors.push(error.message));
  await gatedPage.goto("/configured-seed-purge-e2e.html");
  await expectDedicatedPurgeGate(gatedPage, "Local data is being deleted in another browser tab");
  expect(await gatedPage.evaluate(() => globalThis.__embeddedSeedParseAttempts)).toBe(0);
  expect(gatedErrors).toEqual([]);
  await gatedPage.close();

  const clearPage = await context.newPage();
  await clearPage.goto("/schemas/project-envelope.schema.json");
  await clearPage.evaluate(key => localStorage.removeItem(key), scopedPurgeKey);
  await clearPage.close();

  const normalErrors = [];
  const normalPage = await context.newPage();
  normalPage.on("pageerror", error => normalErrors.push(error.message));
  await normalPage.goto("/configured-seed-purge-e2e.html");
  await expect(normalPage.locator("#tenantName")).toHaveText(secretTenant);
  await expect(normalPage.locator("#quickSaveBtn")).toBeEnabled();
  expect(normalErrors).toEqual([]);
});

test("malformed and unreadable purge-generation records fail closed before tenant data is loaded", async ({ context }) => {
  await initializeEmptyOrigin(context);

  const seedErrors = [];
  const seedPage = await context.newPage();
  await openApp(seedPage, seedErrors);
  await saveTenantName(seedPage, "Fail-Closed Marker Secret");
  await saveVersion(seedPage, "Fail-Closed Marker Version");
  const impossibleRecord = {
    ...activePurgeRecord({
      token: "impossible-current-token",
      generation: 2,
      startedAt: "2026-07-19T12:00:00.000Z"
    }),
    baseToken: "impossible-current-token",
    baseGeneration: 2,
    baseStartedAt: "2026-07-19T12:00:02.000Z",
    baseCompletedAt: "2026-07-19T12:00:01.000Z"
  };
  await seedPage.evaluate(({ key, record }) => {
    localStorage.setItem(key, JSON.stringify(record));
  }, { key: purgeInterlockKey, record: impossibleRecord });
  await seedPage.close();
  expect(seedErrors).toEqual([]);

  const invalidErrors = [];
  const invalidPage = await context.newPage();
  invalidPage.on("pageerror", error => invalidErrors.push(error.message));
  await invalidPage.goto(appUrl);
  await expectDedicatedPurgeGate(invalidPage, "Local data is being deleted in another browser tab");
  await expect(invalidPage.locator("body")).not.toContainText("Fail-Closed Marker Secret");
  await expect(invalidPage.locator("body")).not.toContainText("Fail-Closed Marker Version");
  expect(invalidErrors).toEqual([]);
  await invalidPage.close();

  const setupPage = await context.newPage();
  await setupPage.goto("/schemas/project-envelope.schema.json");
  await setupPage.evaluate(key => localStorage.removeItem(key), purgeInterlockKey);
  await setupPage.close();

  const readErrorMessages = [];
  const unreadablePage = await context.newPage();
  await unreadablePage.addInitScript(key => {
    const getItem = Storage.prototype.getItem;
    Storage.prototype.getItem = function guardedGetItem(candidate) {
      if (candidate === key) throw new DOMException("E2E denied purge-marker read", "SecurityError");
      return getItem.call(this, candidate);
    };
  }, purgeInterlockKey);
  unreadablePage.on("pageerror", error => readErrorMessages.push(error.message));
  await unreadablePage.goto(appUrl);
  // One unreadable record in an otherwise reachable store is not "blocked site
  // data": the fail-closed gate stays, worded as a storage read problem.
  await expectDedicatedPurgeGate(unreadablePage, "Browser storage not readable");
  await expect(unreadablePage.getByRole("button", { name: "Check again" })).toBeVisible();
  await expect(unreadablePage.locator("[data-remote-purge-lock]")).toContainText("site data");
  await expect(unreadablePage.locator("[data-remote-purge-lock] details")).toContainText("SecurityError");
  await expect(unreadablePage.locator("body")).not.toContainText("Fail-Closed Marker Secret");
  await expect(unreadablePage.locator("body")).not.toContainText("Fail-Closed Marker Version");
  expect(readErrorMessages).toEqual([]);
});

test("two simultaneous full-purge confirmations serialize to one generation without resurrecting data", async ({ context }) => {
  test.setTimeout(60_000);
  await initializeEmptyOrigin(context);

  const secretTenant = "Serialized Purge Secret Tenant";
  const firstTabErrors = [];
  const secondTabErrors = [];
  const firstPage = await context.newPage();
  await openApp(firstPage, firstTabErrors);
  await saveTenantName(firstPage, secretTenant);
  await saveVersion(firstPage, "Serialized Purge Secret Version");

  const secondPage = await context.newPage();
  await openApp(secondPage, secondTabErrors);
  await expect(secondPage.locator("#tenantName")).toHaveText(secretTenant);

  const driftTabErrors = [];
  const driftPage = await context.newPage();
  await suppressAdvisoryCrossTabSignals(driftPage);
  await openApp(driftPage, driftTabErrors);
  await expect(driftPage.locator("#tenantName")).toHaveText(secretTenant);

  const firstDialog = await prepareFullPurge(firstPage);
  const secondDialog = await prepareFullPurge(secondPage);
  const driftDialog = await prepareFullPurge(driftPage);
  // View navigation and purge preflights publish no project revision, so no
  // tab may enter a save conflict before the simultaneous confirmations race.
  await expect(secondPage.locator("#saveState")).not.toContainText("Save conflict");
  const observerPage = await context.newPage();
  await observerPage.goto("/schemas/project-envelope.schema.json");
  await observerPage.evaluate(async lockName => {
    let markAcquired;
    const acquired = new Promise(resolve => { markAcquired = resolve; });
    globalThis.__purgeLockPromise = navigator.locks.request(lockName, { mode: "exclusive" }, async () => {
      let release;
      const held = new Promise(resolve => { release = resolve; });
      globalThis.__releasePurgeLock = release;
      markAcquired();
      await held;
    });
    await acquired;
  }, purgeExecutionLockName);

  await Promise.all([
    firstDialog.locator("#modalConfirmBtn").evaluate(button => button.click()),
    secondDialog.locator("#modalConfirmBtn").evaluate(button => button.click())
  ]);
  await expect.poll(() => observerPage.evaluate(async lockName => {
    const snapshot = await navigator.locks.query();
    return snapshot.pending.filter(lock => lock.name === lockName && lock.mode === "exclusive").length;
  }, purgeExecutionLockName)).toBe(2);
  await Promise.all([firstPage, secondPage].map(page => page.evaluate(() => {
    const region = document.querySelector("#toastRegion");
    globalThis.__purgeToastHistory = [];
    globalThis.__purgeToastObserver = new MutationObserver(() => {
      globalThis.__purgeToastHistory.push(region?.textContent || "");
    });
    globalThis.__purgeToastObserver.observe(region, { childList: true, subtree: true, characterData: true });
  })));
  await observerPage.evaluate(async () => {
    globalThis.__releasePurgeLock();
    await globalThis.__purgeLockPromise;
  });

  await expect.poll(async () => {
    const record = await readPurgeRecord(observerPage);
    return record ? {
      status: record.status,
      outcome: record.outcome,
      generation: record.generation,
      baseGeneration: record.baseGeneration
    } : null;
  }, { timeout: 20_000 }).toEqual({
    status: "completed",
    outcome: "purged",
    generation: 1,
    baseGeneration: 0
  });
  await expect(firstDialog).toBeHidden({ timeout: 20_000 });
  await expect(secondDialog).toBeHidden({ timeout: 20_000 });
  await expect(firstPage.locator("#toastRegion")).not.toContainText("Local deletion aborted");
  await expect(secondPage.locator("#toastRegion")).not.toContainText("Local deletion aborted");
  await expect.poll(async () => (await Promise.all([firstPage, secondPage].map(page => page.evaluate(() => (
    globalThis.__purgeToastHistory.some(entry => entry.includes("Parallel deletion verified and adopted"))
  ))))).filter(Boolean).length).toBe(1);

  const completed = await readPurgeRecord(observerPage);
  expect(completed).toMatchObject({
    status: "completed",
    outcome: "purged",
    generation: 1,
    baseGeneration: 0,
    resultProjectRevision: 1,
    resultProjectChecksum: expect.stringMatching(/^sha256:[0-9a-f]{64}$/)
  });

  // A queued stale confirmation may adopt generation 1 only while the exact
  // empty-project revision/checksum bound into the tombstone still matches.
  // Theme and view preferences no longer touch the revisioned project, so the
  // drift must come from a real project mutation. Then bypass the stale tab's
  // click boundary once so the adversarial handler reaches the adoption
  // preflight.
  await firstPage.locator("#themeBtn").click();
  await expect(firstPage.locator("#saveState")).not.toContainText("Backup in progress");
  await expect(firstPage.locator("html")).toHaveAttribute("data-theme", "dark");
  await firstPage.locator("#editModeBtn").click();
  await firstPage.getByRole("dialog").locator("#modalConfirmBtn").click();
  await firstPage.locator("#tenantSettingsBtn").click();
  await firstPage.locator("#projectTenantName").fill("Subsequent local change");
  // The purged empty project carries no tenant id; the context dialog demands
  // a stable one before it applies the draft.
  await firstPage.locator("#projectTenantId").fill("31000000-0000-4000-8000-000000000031");
  await firstPage.getByRole("dialog").locator("#modalConfirmBtn").click();
  await firstPage.locator("#saveEditBtn").click();
  await firstPage.getByRole("dialog").locator("#modalConfirmBtn").click();
  await expect(firstPage.getByRole("dialog")).toBeHidden();
  await expect(firstPage.locator("#tenantName")).toHaveText("Subsequent local change");
  await expect(firstPage.locator("#saveState")).toContainText(/Saved/);
  await driftDialog.locator("#modalConfirmBtn").evaluate((button, key) => {
    const nativeGetItem = Storage.prototype.getItem;
    let hideMarkerOnce = true;
    Storage.prototype.getItem = function getItem(candidate) {
      if (hideMarkerOnce && candidate === key) {
        hideMarkerOnce = false;
        return null;
      }
      return nativeGetItem.call(this, candidate);
    };
    const nativeSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = function guardedSetTimeout(callback, delay, ...args) {
      if (delay === 40) return 0;
      return nativeSetTimeout(callback, delay, ...args);
    };
    button.click();
  }, purgeInterlockKey);
  await expect(driftDialog).toBeHidden({ timeout: 20_000 });
  const driftFailureToast = driftPage.locator("#toastRegion").getByRole("alert").filter({
    hasText: /Local deletion aborted.*could not be confirmed as completely empty/s
  });
  await expect(driftFailureToast).toBeVisible();
  await expect(driftPage.locator("#toastRegion")).not.toContainText("Parallel deletion verified and adopted");
  expect(await readPurgeRecord(driftPage)).toEqual(completed);
  await firstPage.reload();
  await expect(firstPage.locator("html")).toHaveAttribute("data-theme", "dark");
  await driftPage.close();
  await observerPage.close();

  await Promise.all([firstPage.reload(), secondPage.reload()]);
  await expect(firstPage.locator("#tenantName")).toHaveText("Subsequent local change");
  await expect(secondPage.locator("#tenantName")).toHaveText("Subsequent local change");
  await Promise.all([openVersions(firstPage), openVersions(secondPage)]);
  await expectVersionNames(firstPage, []);
  await expectVersionNames(secondPage, []);

  await saveVersion(secondPage, "Serialized Purge Clean Version");
  await firstPage.reload();
  await expect(firstPage.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  await expectVersionNames(firstPage, ["Serialized Purge Clean Version"]);
  expect(await readPurgeRecord(firstPage)).toEqual(completed);

  const persisted = await readStoredOriginData(firstPage);
  expect(JSON.stringify(persisted)).not.toContain(secretTenant);
  expect(JSON.stringify(persisted)).not.toContain("Serialized Purge Secret Version");

  expect(firstTabErrors).toEqual([]);
  expect(secondTabErrors).toEqual([]);
  expect(driftTabErrors).toEqual([]);
});

test("stops a stale full purge before deleting anything when another tab changes versions", async ({ context }) => {
  await initializeEmptyOrigin(context);

  const firstTabErrors = [];
  const secondTabErrors = [];
  const firstPage = await context.newPage();
  await openApp(firstPage, firstTabErrors);
  await saveVersion(firstPage, "Purge Basis A");
  await openVersions(firstPage);
  await firstPage.locator('[data-action="purge-local-data"]').click();

  const stalePurgeDialog = firstPage.getByRole("dialog");
  await expect(stalePurgeDialog.getByRole("heading", { name: "Delete all local data completely?" })).toBeVisible();
  await stalePurgeDialog.locator("#purgeLocalDataConfirm").check();
  await stalePurgeDialog.locator("#purgeLocalDataPhrase").fill("DELETE LOCAL DATA");
  await expect(stalePurgeDialog.locator("#modalConfirmBtn")).toBeEnabled();

  const secondPage = await context.newPage();
  await openApp(secondPage, secondTabErrors);
  await saveVersion(secondPage, "Concurrent Purge Blocker B");

  await stalePurgeDialog.locator("#modalConfirmBtn").click();
  await expect(stalePurgeDialog).toBeHidden();
  const failureToast = firstPage.locator("#toastRegion").getByRole("alert").filter({
    hasText: "Local deletion aborted"
  });
  await expect(failureToast).toBeVisible();
  const abortedNotice = firstPage.getByRole("alert").filter({
    hasText: "Local deletion safely aborted"
  });
  await expect(abortedNotice).toBeVisible();
  await expect(abortedNotice).toContainText("No local data was deleted");
  expect(await readPurgeRecord(firstPage)).toBeNull();

  await Promise.all([firstPage.reload(), secondPage.reload()]);
  await expect(firstPage.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  await openVersions(secondPage);
  await expectVersionNames(firstPage, ["Purge Basis A", "Concurrent Purge Blocker B"]);
  await expectVersionNames(secondPage, ["Purge Basis A", "Concurrent Purge Blocker B"]);
  await expect(firstPage.locator("#tenantName")).not.toHaveText("New organization");

  expect(firstTabErrors).toEqual([]);
  expect(secondTabErrors).toEqual([]);
});

test("reloads a stale tab after a full purge without exporting or re-persisting prior tenant data", async ({ context }) => {
  await initializeEmptyOrigin(context);

  const secretTenant = "E2E Multi-Tab Secret Tenant";
  const firstTabErrors = [];
  const secondTabErrors = [];
  const firstPage = await context.newPage();
  await openApp(firstPage, firstTabErrors);
  await saveTenantName(firstPage, secretTenant);
  await saveVersion(firstPage, "Secret Pre-Purge Version");

  const secondPage = await context.newPage();
  await openApp(secondPage, secondTabErrors);
  await expect(secondPage.locator("#tenantName")).toHaveText(secretTenant);

  let secondTabReloads = 0;
  secondPage.on("load", () => {
    secondTabReloads += 1;
  });

  await openVersions(firstPage);
  await firstPage.locator('[data-action="purge-local-data"]').click();
  const purgeDialog = firstPage.getByRole("dialog");
  await expect(purgeDialog.getByRole("heading", { name: "Delete all local data completely?" })).toBeVisible();
  await purgeDialog.locator("#purgeLocalDataConfirm").check();
  await purgeDialog.locator("#purgeLocalDataPhrase").fill("DELETE LOCAL DATA");
  await purgeDialog.locator("#modalConfirmBtn").click();
  await expect(purgeDialog).toBeHidden({ timeout: 20_000 });
  await expect(firstPage.locator("#tenantName")).toHaveText("New organization");

  await expect.poll(() => secondTabReloads).toBeGreaterThan(0);
  await expect(secondPage.locator("#tenantName")).toHaveText("New organization");
  await expect(secondPage.locator("body")).not.toContainText(secretTenant);

  const cleanExport = await exportProjectThroughUi(secondPage);
  expect(cleanExport.project?.meta?.tenantName).toBe("New organization");
  expect(JSON.stringify(cleanExport)).not.toContain(secretTenant);

  await saveVersion(secondPage, "Post-Purge Clean Version");
  await openVersions(secondPage);
  await expectVersionNames(secondPage, ["Post-Purge Clean Version"]);
  await secondPage.reload();
  await expect(secondPage.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  await expect(secondPage.locator("#tenantName")).toHaveText("New organization");
  await expectVersionNames(secondPage, ["Post-Purge Clean Version"]);

  const stored = await readStoredOriginData(secondPage);
  expect(JSON.stringify(stored)).not.toContain(secretTenant);
  expect(JSON.stringify(stored)).not.toContain("Secret Pre-Purge Version");

  expect(firstTabErrors).toEqual([]);
  expect(secondTabErrors).toEqual([]);
});

test("a cancelled purge generation preserves valid legacy project and version migration", async ({ context }) => {
  const exportErrors = [];
  const exportPage = await context.newPage();
  await openApp(exportPage, exportErrors);
  const exported = await exportProjectThroughUi(exportPage);
  await exportPage.close();
  expect(exportErrors).toEqual([]);

  await initializeEmptyOrigin(context);
  const legacyProject = structuredClone(exported.project);
  legacyProject.meta.tenantName = "Cancelled Generation Legacy Tenant";
  const legacyVersion = {
    id: "snapshot-cancelled-generation-legacy",
    name: "Cancelled Generation Legacy Version",
    at: "2026-07-19T12:00:02.000Z",
    data: legacyProject
  };
  const cancelled = completedPurgeRecord();
  const setupPage = await context.newPage();
  await setupPage.goto("/schemas/project-envelope.schema.json");
  await setupPage.evaluate(({ projectKey, snapshotKey, purgeKey, project, snapshots, record }) => {
    localStorage.setItem(projectKey, JSON.stringify(project));
    localStorage.setItem(snapshotKey, JSON.stringify(snapshots));
    localStorage.setItem(purgeKey, JSON.stringify(record));
  }, {
    projectKey: legacyProjectKey,
    snapshotKey: legacySnapshotKey,
    purgeKey: purgeInterlockKey,
    project: legacyProject,
    snapshots: [legacyVersion],
    record: cancelled
  });
  await setupPage.close();

  const pageErrors = [];
  const page = await context.newPage();
  await openApp(page, pageErrors);
  await expect(page.locator("#tenantName")).toHaveText("Cancelled Generation Legacy Tenant");
  await openVersions(page);
  await expectVersionNames(page, ["Cancelled Generation Legacy Version"]);
  expect(await readPurgeRecord(page)).toEqual(cancelled);

  await page.reload();
  await expect(page.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  await expect(page.locator("#tenantName")).toHaveText("Cancelled Generation Legacy Tenant");
  await expectVersionNames(page, ["Cancelled Generation Legacy Version"]);

  const purgeDialog = await prepareFullPurge(page);
  await purgeDialog.locator("#modalConfirmBtn").click();
  await expect(purgeDialog).toBeHidden({ timeout: 20_000 });
  await expect(page.locator("#tenantName")).toHaveText("New organization");
  expect(await readPurgeRecord(page)).toMatchObject({
    status: "completed",
    outcome: "purged",
    generation: 2,
    baseToken: cancelled.token,
    baseGeneration: 1,
    baseStartedAt: cancelled.startedAt,
    baseCompletedAt: cancelled.completedAt
  });
  expect(pageErrors).toEqual([]);
});

test("concurrent tabs migrate one valid legacy version without a false recovery gate", async ({ context }) => {
  const exportErrors = [];
  const exportPage = await context.newPage();
  await openApp(exportPage, exportErrors);
  const exported = await exportProjectThroughUi(exportPage);
  expect(exported.kind).toBe("defender-rbac-project");
  expect(exported.project?.roles?.length).toBeGreaterThan(0);
  await exportPage.close();
  expect(exportErrors).toEqual([]);

  await initializeEmptyOrigin(context);
  const legacyVersion = {
    id: "snapshot-legacy-migration-race",
    name: "Legacy Migration Race",
    at: "2026-07-19T12:00:00.000Z",
    data: exported.project
  };
  await installLegacyVersions(context, [legacyVersion]);

  const firstTabErrors = [];
  const secondTabErrors = [];
  const firstPage = await context.newPage();
  const secondPage = await context.newPage();
  await Promise.all([
    openApp(firstPage, firstTabErrors),
    openApp(secondPage, secondTabErrors)
  ]);

  const recoveryGate = page => page.getByRole("alert").filter({
    hasText: "Local versions are damaged"
  });
  await expect(recoveryGate(firstPage)).toHaveCount(0);
  await expect(recoveryGate(secondPage)).toHaveCount(0);

  await Promise.all([openVersions(firstPage), openVersions(secondPage)]);
  await expectVersionNames(firstPage, ["Legacy Migration Race"]);
  await expectVersionNames(secondPage, ["Legacy Migration Race"]);

  await Promise.all([firstPage.reload(), secondPage.reload()]);
  await expect(firstPage.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  await expect(secondPage.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  await expectVersionNames(firstPage, ["Legacy Migration Race"]);
  await expectVersionNames(secondPage, ["Legacy Migration Race"]);
  await expect(recoveryGate(firstPage)).toHaveCount(0);
  await expect(recoveryGate(secondPage)).toHaveCount(0);

  expect(firstTabErrors).toEqual([]);
  expect(secondTabErrors).toEqual([]);
});

test("keeps keyboard focus on the same control when another tab's version save re-renders the view", async ({ context }) => {
  await initializeEmptyOrigin(context);

  const pageErrors = [];
  const watchingPage = await context.newPage();
  await openApp(watchingPage, pageErrors);
  await saveVersion(watchingPage, "Initial state");
  await openVersions(watchingPage);

  // Any keyboard-reachable control of the view that the app can identify again
  // after a re-render (id or data attributes).
  const descriptor = await watchingPage.evaluate(() => {
    const candidate = [...document.querySelectorAll("#mainContent button, #mainContent input, #mainContent select")]
      .find(element => !element.disabled && element.getClientRects().length && (element.id || [...element.attributes].some(attribute => attribute.name.startsWith("data-action"))));
    if (!candidate) return null;
    candidate.focus();
    candidate.__beforeExternalRefresh = true;
    return candidate.id ? `#${CSS.escape(candidate.id)}` : `${candidate.localName}[data-action="${CSS.escape(candidate.dataset.action)}"]`;
  });
  expect(descriptor).toBeTruthy();

  const savingPage = await context.newPage();
  await openApp(savingPage, pageErrors);
  await saveVersion(savingPage, "State from second tab");

  // The watching tab re-renders the whole view for the external version ...
  await expect.poll(() => watchingPage.evaluate(selector => {
    const current = document.querySelector(`#mainContent ${selector}`);
    return Boolean(current) && current.__beforeExternalRefresh !== true;
  }, descriptor)).toBe(true);
  await expect(versionRow(watchingPage, "State from second tab")).toBeVisible();
  // ... and the keyboard user stays on the equivalent control.
  expect(await watchingPage.evaluate(selector => document.activeElement === document.querySelector(`#mainContent ${selector}`), descriptor)).toBe(true);
  expect(pageErrors).toEqual([]);
});

import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";
const principalCount = 20_000;
const minimumBytes = 5 * 1024 * 1024;

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem("rbac-indexeddb-e2e-storage-cleared") === "yes") return;
    localStorage.clear();
    sessionStorage.clear();
    sessionStorage.setItem("rbac-indexeddb-e2e-storage-cleared", "yes");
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

async function readIndexedRepository(page) {
  return page.evaluate(async () => {
    const markerKey = Object.keys(localStorage).find(key => key.endsWith(":storage-authority"));
    if (!markerKey) return null;
    const marker = JSON.parse(localStorage.getItem(markerKey));
    const namespace = marker.namespace;
    const database = await new Promise((resolve, reject) => {
      const request = indexedDB.open(marker.database, marker.version);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const get = key => new Promise((resolve, reject) => {
      const request = database.transaction(marker.store, "readonly").objectStore(marker.store).get(key);
      request.onsuccess = () => resolve(request.result ?? null);
      request.onerror = () => reject(request.error);
    });
    const headRaw = await get(`${namespace}:head`);
    const head = headRaw ? JSON.parse(headRaw) : null;
    const recordRaw = head ? await get(`${namespace}:slot:${head.slot}`) : null;
    const slotARaw = await get(`${namespace}:slot:A`);
    const slotBRaw = await get(`${namespace}:slot:B`);
    database.close();
    return {
      marker,
      head,
      headRaw,
      recordRaw,
      slotARaw,
      slotBRaw,
      localRepositoryKeys: Object.keys(localStorage)
        .filter(key => key.startsWith(namespace) && key !== markerKey)
        .sort()
    };
  });
}

test("keeps 20 view changes, filters, selections, and theme preferences outside the project revision", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect.poll(async () => (await readIndexedRepository(page))?.head?.revision ?? 0).toBeGreaterThanOrEqual(1);
  const before = await readIndexedRepository(page);
  const views = ["overview", "matrix", "access", "plan", "graph", "scopes", "entra", "io", "audit", "manual"];
  for (const view of [...views, ...views]) {
    await page.locator(`[data-view="${view}"]`).click();
    await expect(page).toHaveURL(new RegExp(`#/${view}$`, "u"));
  }
  await page.locator("#themeBtn").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.locator("#themeBtn").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

  await page.locator('[data-view="matrix"]').click();
  await page.locator("#matrixHideEmpty").check();
  await page.locator("#matrixSearch").fill("SOC");
  await page.locator("#matrixSearch").press("Tab");
  await page.locator('[data-view="scopes"]').click();
  await page.locator("#scopeSearch").fill("Windows");
  await page.locator("#scopeSearch").press("Tab");
  await page.locator('[data-view="manual"]').click();
  await page.waitForTimeout(250);

  const after = await readIndexedRepository(page);
  expect(after.head.revision).toBe(before.head.revision);
  const persistedProject = JSON.parse(after.recordRaw).project;
  for (const key of [
    "activeView", "theme", "matrixSources", "matrixWorkloads", "matrixRoleIds", "matrixQuery", "matrixHideEmpty",
    "entraQuery", "entraCategories", "entraRoleIds", "scopeQuery", "scopeGroupIds", "scopePage",
    "selectedGraphRoleId", "selectedGraphRoleIds", "selectedGraphNodeId", "graphRoleQuery", "graphQuery",
    "effectiveAccessPrincipalId", "effectiveAccessQuery", "effectiveAccessEffect"
  ]) expect(persistedProject.settings).not.toHaveProperty(key);
  const preferences = await page.evaluate(() => Object.values(localStorage)
    .map(raw => { try { return JSON.parse(raw); } catch { return null; } })
    .find(value => value?.kind === "defender-rbac-ui-preferences"));
  expect(preferences).toMatchObject({
    schemaVersion:2,
    settings:{ activeView:"manual", theme:"light", matrixQuery:"SOC", matrixHideEmpty:true, scopeQuery:"Windows" }
  });
});

test("migrates v1 view and theme preferences into the complete v2 UI settings contract", async ({ page }) => {
  const preferenceKey = "defender-rbac-studio:storage-v2:workspace:ui-preferences:v1";
  await page.goto(appUrl);
  await page.evaluate(key => localStorage.setItem(key, JSON.stringify({
    kind:"defender-rbac-ui-preferences",
    schemaVersion:1,
    activeView:"scopes",
    theme:"dark"
  })), preferenceKey);

  await page.goto(appUrl);
  await expect(page).toHaveURL(/#\/scopes$/u);
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  const migrated = await page.evaluate(key => JSON.parse(localStorage.getItem(key)), preferenceKey);
  expect(migrated).toMatchObject({
    kind:"defender-rbac-ui-preferences",
    schemaVersion:2,
    settings:{ activeView:"scopes", theme:"dark", matrixSources:[], scopePage:0 }
  });
  expect(migrated).not.toHaveProperty("activeView");
  expect(migrated).not.toHaveProperty("theme");
});

test("persists and reloads a >5 MB project with 20,000 principals through verified IndexedDB A/B storage", async ({ page }) => {
  test.setTimeout(120_000);
  const pageErrors = [];
  page.on("pageerror", error => pageErrors.push(error.message));
  await page.goto(appUrl);
  await page.waitForTimeout(500);
  expect(pageErrors).toEqual([]);

  await expect.poll(() => page.evaluate(() => Object.values(localStorage).some(raw => {
    try {
      return JSON.parse(raw)?.kind === "defender-rbac-browser-storage-authority";
    } catch {
      return false;
    }
  }))).toBe(true);

  const envelope = await downloadProject(page);
  const existing = envelope.project.principals;
  envelope.project.principals = [
    ...existing,
    ...Array.from({ length: principalCount - existing.length }, (_, index) => {
      const sequence = String(index + 1).padStart(5, "0");
      return {
        id: `indexeddb-scale-principal-${sequence}`,
        externalId: `10000000-0000-4000-8000-${sequence.padStart(12, "0")}`,
        type: "group",
        displayName: `IndexedDB Scale Principal ${sequence}`,
        members: index % 997,
        raw: {
          source: "indexeddb-large-project-e2e",
          evidencePadding: `${sequence}:${"x".repeat(80)}`
        }
      };
    })
  ];
  envelope.exportedAt = new Date().toISOString();
  const importBytes = Buffer.byteLength(JSON.stringify(envelope), "utf8");
  expect(importBytes).toBeGreaterThan(minimumBytes);

  await enterEditMode(page);
  await page.locator("#fileInput").setInputFiles({
    name: "indexeddb-20k-principals.project.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(envelope), "utf8")
  });
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Review data import", { timeout: 45_000 });
  await expect(page.locator("#modalConfirmBtn")).toBeEnabled();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await expect(page.locator("#saveEditBtn")).toBeEnabled();
  await page.locator("#saveEditBtn").click();
  await expect(dialog.locator("#modalTitle")).toHaveText("Save changes?");
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden({ timeout: 45_000 });
  await expect(page.locator("#saveState")).toContainText(/Saved/u);

  const persisted = await readIndexedRepository(page);
  expect(persisted).not.toBeNull();
  expect(persisted.marker.backend).toBe("indexeddb");
  expect(persisted.localRepositoryKeys).toEqual([]);
  expect(persisted.head.revision).toBeGreaterThanOrEqual(2);
  expect(persisted.recordRaw.length).toBeGreaterThan(minimumBytes);
  const record = JSON.parse(persisted.recordRaw);
  expect(record.project.principals).toHaveLength(principalCount);
  expect(record.checksum).toMatch(/^sha256:[0-9a-f]{64}$/u);

  await page.reload();
  await expect(page.locator("#tenantName")).toHaveText(envelope.project.meta.tenantName, { timeout: 45_000 });
  const reloaded = await downloadProject(page);
  expect(reloaded.project.principals).toHaveLength(principalCount);
  expect(reloaded.project.principals.at(-1).raw.evidencePadding).toContain("xxxxx");

  const afterReload = await readIndexedRepository(page);
  expect(afterReload.marker.namespace).toBe(persisted.marker.namespace);
  expect(afterReload.localRepositoryKeys).toEqual([]);
  expect(JSON.parse(afterReload.recordRaw).project.principals).toHaveLength(principalCount);
});

test("migrates a valid LocalStorage A/B repository byte-for-byte and fails closed when authoritative IndexedDB is later unavailable", async ({ page, context }) => {
  test.setTimeout(60_000);
  await page.addInitScript(() => {
    Object.defineProperty(globalThis, "indexedDB", { value: undefined, configurable: true });
  });
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect.poll(() => page.evaluate(() => {
    const headKey = Object.keys(localStorage).find(key => key.endsWith(":project-repository:head"));
    return headKey ? JSON.parse(localStorage.getItem(headKey)).revision : 0;
  })).toBeGreaterThanOrEqual(1);

  await enterEditMode(page);
  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill("LocalStorage Migration Source");
  await page.locator("#modalConfirmBtn").click();
  await page.locator("#saveEditBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.locator("#saveState")).toContainText(/Saved/u);
  await expect.poll(() => page.evaluate(() => {
    const headKey = Object.keys(localStorage).find(key => key.endsWith(":project-repository:head"));
    return headKey ? JSON.parse(localStorage.getItem(headKey)).revision : 0;
  })).toBeGreaterThanOrEqual(2);

  const localBefore = await page.evaluate(() => {
    const headKey = Object.keys(localStorage).find(key => key.endsWith(":project-repository:head"));
    const namespace = headKey.slice(0, -":head".length);
    return {
      namespace,
      head: localStorage.getItem(headKey),
      slotA: localStorage.getItem(`${namespace}:slot:A`),
      slotB: localStorage.getItem(`${namespace}:slot:B`)
    };
  });
  await page.close();

  const migratedPage = await context.newPage();
  const migrationErrors = [];
  migratedPage.on("pageerror", error => migrationErrors.push(error.message));
  await migratedPage.goto(appUrl);
  await expect(migratedPage.locator("main h1").first()).toBeVisible();
  await expect.poll(() => migratedPage.evaluate(() => Object.keys(localStorage).some(key => key.endsWith(":storage-authority")))).toBe(true);
  expect(migrationErrors).toEqual([]);

  const migrated = await readIndexedRepository(migratedPage);
  expect(migrated.marker.namespace).toBe(localBefore.namespace);
  expect(migrated.headRaw).toBe(localBefore.head);
  expect(migrated.slotARaw).toBe(localBefore.slotA);
  expect(migrated.slotBRaw).toBe(localBefore.slotB);
  const retainedCopy = await migratedPage.evaluate(namespace => ({
    head: localStorage.getItem(`${namespace}:head`),
    slotA: localStorage.getItem(`${namespace}:slot:A`),
    slotB: localStorage.getItem(`${namespace}:slot:B`)
  }), localBefore.namespace);
  expect(retainedCopy).toEqual({ head: localBefore.head, slotA: localBefore.slotA, slotB: localBefore.slotB });

  await enterEditMode(migratedPage);
  await migratedPage.locator("#tenantSettingsBtn").click();
  await migratedPage.locator("#projectTenantName").fill("IndexedDB Migration Winner");
  await migratedPage.locator("#modalConfirmBtn").click();
  await migratedPage.locator("#saveEditBtn").click();
  await migratedPage.locator("#modalConfirmBtn").click();
  await expect(migratedPage.locator("#saveState")).toContainText(/Saved/u);
  await expect.poll(async () => (await readIndexedRepository(migratedPage)).head.revision).toBeGreaterThan(JSON.parse(localBefore.head).revision);
  expect(await migratedPage.evaluate(namespace => localStorage.getItem(`${namespace}:head`), localBefore.namespace)).toBe(localBefore.head);
  await migratedPage.close();

  const blockedPage = await context.newPage();
  await blockedPage.addInitScript(() => {
    Object.defineProperty(globalThis, "indexedDB", { value: undefined, configurable: true });
  });
  await blockedPage.goto(appUrl);
  await expect(blockedPage.locator("main h1").first()).toBeVisible();
  await enterEditMode(blockedPage);
  await blockedPage.locator("#tenantSettingsBtn").click();
  await blockedPage.locator("#projectTenantName").fill("Blocked Session Only");
  await blockedPage.locator("#modalConfirmBtn").click();
  await blockedPage.locator("#saveEditBtn").click();
  // Without verified persistence the draft is not trapped: it can be adopted
  // for this session (and exported), but nothing is written to the old store.
  await expect(blockedPage.locator("#modalTitle")).toHaveText("Apply changes for this session?");
  await blockedPage.locator("#modalConfirmBtn").click();
  await expect(blockedPage.getByRole("dialog")).toBeHidden();
  await blockedPage.waitForTimeout(250);
  expect(await blockedPage.evaluate(namespace => localStorage.getItem(`${namespace}:head`), localBefore.namespace)).toBe(localBefore.head);
  await expect(blockedPage.locator("#saveState")).toHaveText("Session only, not saved permanently");
  await expect(blockedPage.locator("#tenantName")).toHaveText("Blocked Session Only");
  await expect(blockedPage.locator('[data-session-only="repository-unavailable"]')).toBeVisible();
});

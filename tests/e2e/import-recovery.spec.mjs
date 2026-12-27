import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem("rbac-e2e-storage-cleared") === "yes") return;
    localStorage.clear();
    sessionStorage.setItem("rbac-e2e-storage-cleared", "yes");
  });
});

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
}

const projectRecoveryGate = page => page.getByRole("alert").filter({
  hasText: "Local data state requires recovery"
});

const snapshotRecoveryGate = page => page.getByRole("alert").filter({
  hasText: "Local versions are damaged"
});

const recoveryOnlyWorkspace = page => page.locator('[data-recovery-only="true"]');

async function indexedRepository(page, repositoryName) {
  return page.evaluate(name => {
    const suffix = `:${name}:storage-authority`;
    const markerKeys = Object.keys(localStorage).filter(key => key.endsWith(suffix));
    if (markerKeys.length !== 1) {
      throw new Error(`Expected one ${name} IndexedDB authority marker, found ${markerKeys.length}`);
    }
    const markerKey = markerKeys[0];
    const marker = JSON.parse(localStorage.getItem(markerKey));
    return {
      markerKey,
      namespace: marker.namespace,
      database: marker.database,
      store: marker.store,
      version: marker.version,
      keys: {
        head: `${marker.namespace}:head`,
        slots: {
          A: `${marker.namespace}:slot:A`,
          B: `${marker.namespace}:slot:B`
        }
      }
    };
  }, repositoryName);
}

async function readRepositoryRaw(page, repository) {
  return page.evaluate(async descriptor => {
    const database = await new Promise((resolve, reject) => {
      const request = indexedDB.open(descriptor.database, descriptor.version);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    try {
      return await new Promise((resolve, reject) => {
        const transaction = database.transaction(descriptor.store, "readonly");
        const store = transaction.objectStore(descriptor.store);
        const headRequest = store.get(descriptor.keys.head);
        const slotARequest = store.get(descriptor.keys.slots.A);
        const slotBRequest = store.get(descriptor.keys.slots.B);
        transaction.oncomplete = () => resolve({
          head: headRequest.result ?? null,
          slots: {
            A: slotARequest.result ?? null,
            B: slotBRequest.result ?? null
          }
        });
        transaction.onerror = () => reject(transaction.error);
        transaction.onabort = () => reject(transaction.error ?? new Error("IndexedDB read aborted"));
      });
    } finally {
      database.close();
    }
  }, repository);
}

async function writeRepositoryHead(page, repository, raw) {
  await page.evaluate(async ({ descriptor, value }) => {
    const database = await new Promise((resolve, reject) => {
      const request = indexedDB.open(descriptor.database, descriptor.version);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    try {
      await new Promise((resolve, reject) => {
        const transaction = database.transaction(descriptor.store, "readwrite");
        transaction.objectStore(descriptor.store).put(value, descriptor.keys.head);
        transaction.oncomplete = () => resolve();
        transaction.onerror = () => reject(transaction.error);
        transaction.onabort = () => reject(transaction.error ?? new Error("IndexedDB write aborted"));
      });
    } finally {
      database.close();
    }
  }, { descriptor: repository, value: raw });
}

async function clearRepositoryRaw(page, repository) {
  await page.evaluate(async descriptor => {
    const database = await new Promise((resolve, reject) => {
      const request = indexedDB.open(descriptor.database, descriptor.version);
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    try {
      await new Promise((resolve, reject) => {
        const transaction = database.transaction(descriptor.store, "readwrite");
        const store = transaction.objectStore(descriptor.store);
        store.delete(descriptor.keys.head);
        store.delete(descriptor.keys.slots.A);
        store.delete(descriptor.keys.slots.B);
        transaction.oncomplete = () => resolve();
        transaction.onerror = () => reject(transaction.error);
        transaction.onabort = () => reject(transaction.error ?? new Error("IndexedDB reset aborted"));
      });
    } finally {
      database.close();
    }
  }, repository);
}

async function corruptProjectHead(page, raw) {
  const repository = await indexedRepository(page, "project-repository");
  const before = await readRepositoryRaw(page, repository);
  if (!before.head || (!before.slots.A && !before.slots.B)) {
    throw new Error("Project repository has no committed revision to recover");
  }
  await writeRepositoryHead(page, repository, raw);
  return {
    ...repository,
    raw: { head: raw, slots: before.slots }
  };
}

async function readJsonDownload(download) {
  const path = await download.path();
  expect(path).toBeTruthy();
  return JSON.parse(await readFile(path, "utf8"));
}

test("reviews a valid project import across all six independent trust dimensions", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();

  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const projectDownload = await downloadPromise;
  const projectPath = await projectDownload.path();
  expect(projectPath).toBeTruthy();

  await enterEditMode(page);
  await page.locator("#fileInput").setInputFiles(projectPath);

  const review = page.getByRole("dialog");
  await expect(review).toBeVisible();
  await expect(review.locator("#modalTitle")).toHaveText("Review data import");

  const trustHeading = review.locator(".section-label", { hasText: /^Data trust$/ });
  await expect(trustHeading).toBeVisible();
  const trustGrid = trustHeading.locator("xpath=following-sibling::*[1]");
  await expect(trustGrid.locator(".stat")).toHaveCount(6);
  for (const dimension of [
    "Schema",
    "Semantics",
    "Authenticity and integrity",
    "Completeness",
    "Deletion authority",
    "Freshness"
  ]) {
    await expect(trustGrid.getByText(dimension, { exact: true })).toBeVisible();
  }

  await expect(review.getByText("No deletion authority", { exact: true })).toBeVisible();
  await expect(review).toContainText("Missing records are retained.");
  await expect(review.getByText("Verified deletion authority", { exact: true })).toHaveCount(0);
});

test("rejects duplicate JSON object keys before opening the import review", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await enterEditMode(page);

  await page.locator("#fileInput").setInputFiles({
    name: "duplicate-key-project.json",
    mimeType: "application/json",
    buffer: Buffer.from('{"schemaVersion":"1.1.0","schemaVersion":"1.1.0"}', "utf8")
  });

  const rejection = page.getByRole("dialog");
  await expect(rejection.getByRole("heading", { name: "Correct data import" })).toBeVisible();
  await expect(rejection).toContainText("The file has not been imported yet.");
  await expect(rejection.getByRole("button", { name: "Download diagnostic report" })).toBeVisible();
  await expect(rejection.getByText("Open JSON in correction editor", { exact: true })).toBeVisible();
  const diagnostic = rejection.getByRole("list", { name: "Data import diagnostics" }).getByRole("listitem");
  await expect(diagnostic).toHaveCount(1);
  await expect(diagnostic).toContainText("json.duplicate-key");
  await expect(diagnostic).toContainText("/schemaVersion");
  await expect(diagnostic).toContainText("The JSON object key “schemaVersion” appears more than once.");
  await expect(rejection.getByRole("button", { name: "Close", exact: true })).toBeVisible();
});

test("rejects escaped prototype-pollution keys before JSON.parse reaches the import review", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await enterEditMode(page);

  await page.locator("#fileInput").setInputFiles({
    name: "prototype-pollution-project.json",
    mimeType: "application/json",
    buffer: Buffer.from('{"safe":{"\\u0070rototype":{"polluted":true}}}', "utf8")
  });

  const rejection = page.getByRole("dialog");
  await expect(rejection.getByRole("heading", { name: "Correct data import" })).toBeVisible();
  const diagnostic = rejection.getByRole("list", { name: "Data import diagnostics" }).getByRole("listitem");
  await expect(diagnostic).toHaveCount(1);
  await expect(diagnostic).toContainText("json.forbidden-key");
  await expect(diagnostic).toContainText("/safe/prototype");
  expect(await page.evaluate(() => Object.prototype.polluted)).toBeUndefined();
});

test("keeps corrupt project repository bytes untouched behind the recovery gate", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();

  const corruption = await corruptProjectHead(
    page,
    '{"corrupt":true,"sentinel":"must-not-be-overwritten"'
  );

  await page.reload();

  const recoveryGate = page.getByRole("alert").filter({
    hasText: "Local data state requires recovery"
  });
  await expect(recoveryGate).toBeVisible();
  await expect(recoveryGate.getByRole("button", { name: "Export raw data" })).toBeVisible();
  await expect(recoveryGate.getByRole("button", { name: "Restore revision" })).toBeDisabled();
  await expect(recoveryGate.getByRole("button", { name: "Reset storage" })).toBeDisabled();
  await expect(recoveryOnlyWorkspace(page)).toBeVisible();
  await expect(page.locator("#contextBadge")).toHaveText("DATA RECOVERY: RAW DATA ONLY");
  await expect(page.locator("#tenantName")).toHaveText("Local data locked");

  const recoveryManual = page.locator("[data-recovery-manual]");
  await expect(recoveryManual.getByText("Detailed data recovery instructions from the user manual", { exact: true })).toBeVisible();
  await recoveryManual.locator("summary").click();
  await expect(recoveryManual.getByRole("heading", { level: 2, name: "Master versions, the audit log, and data recovery" })).toBeVisible();
  await expect(recoveryManual).toContainText("Damaged raw data is never silently replaced or overwritten with demo data.");

  await expect(page.locator('[data-view="matrix"]')).toBeDisabled();
  await expect(page.locator("#editModeBtn")).toBeDisabled();
  await expect(page.locator("#quickSaveBtn")).toBeDisabled();
  await expect(page.getByRole("heading", { level: 1, name: "Roles × permissions" })).toHaveCount(0);
  await expect(page.locator('[data-action="export-json"]')).toHaveCount(0);
  await expect.poll(async () => readRepositoryRaw(page, corruption)).toEqual(corruption.raw);
});

test("never presents a corrupt legacy project as demo data", async ({ page }) => {
  const storageKey = "defender-rbac-studio-v1";
  const raw = '{"sentinel":"structurally-corrupt-legacy-project"}';
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();
  const repository = await indexedRepository(page, "project-repository");
  await clearRepositoryRaw(page, repository);
  await page.evaluate(({ key, value }) => localStorage.setItem(key, value), { key: storageKey, value: raw });

  await page.reload();

  const recoveryGate = projectRecoveryGate(page);
  await expect(recoveryOnlyWorkspace(page)).toBeVisible();
  await expect(recoveryGate).toBeVisible();
  await expect(page.locator("#contextBadge")).toHaveText("DATA RECOVERY: RAW DATA ONLY");
  await expect(page.locator("#tenantName")).toHaveText("Local data locked");
  await expect(page.getByText("Contoso-Demo", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toHaveCount(0);
  await expect(page.getByText("No versions", { exact: false })).toHaveCount(0);
  await expect(recoveryGate.getByRole("button", { name: "Continue with baseline" })).toBeDisabled();
  await expect(recoveryGate.getByRole("button", { name: "Reset storage" })).toBeDisabled();
  await expect.poll(() => page.evaluate(key => localStorage.getItem(key), storageKey)).toBe(raw);

  const downloadPromise = page.waitForEvent("download");
  await recoveryGate.getByRole("button", { name: "Export raw data" }).click();
  const recoveryDocument = await readJsonDownload(await downloadPromise);
  expect(recoveryDocument).toMatchObject({
    kind: "defender-rbac-legacy-project-recovery",
    status: "recovery-required",
    namespace: storageKey,
    raw: { project: raw },
    diagnostics: expect.arrayContaining([
      expect.objectContaining({ code: "legacy.invalid-project", location: storageKey })
    ])
  });
  await expect(recoveryGate.getByRole("button", { name: "Continue with baseline" })).toBeEnabled();
  await expect(recoveryGate.getByRole("button", { name: "Reset storage" })).toBeEnabled();
  await expect.poll(() => page.evaluate(key => localStorage.getItem(key), storageKey)).toBe(raw);
});

test("downloads every project recovery byte without mutating the quarantined repository", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();

  const corruptRaw = '{"corrupt":true,"sentinel":"project-recovery-download"';
  const corruption = await corruptProjectHead(page, corruptRaw);
  await page.reload();

  const recoveryGate = projectRecoveryGate(page);
  await expect(recoveryGate).toBeVisible();
  const downloadPromise = page.waitForEvent("download");
  await recoveryGate.getByRole("button", { name: "Export raw data" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toMatch(/^defender-rbac-recovery-\d{4}-\d{2}-\d{2}\.json$/);

  const recoveryDocument = await readJsonDownload(download);
  expect(recoveryDocument).toMatchObject({
    kind: "defender-rbac-browser-project-recovery",
    version: 1,
    status: "recovery-required",
    namespace: corruption.namespace
  });
  expect(recoveryDocument.raw).toEqual(corruption.raw);
  expect(recoveryDocument.diagnostics).toEqual(expect.arrayContaining([
    expect.objectContaining({ code: "head.invalid-json", location: "head" })
  ]));

  const storedAfterDownload = await readRepositoryRaw(page, corruption);
  expect(storedAfterDownload).toEqual(corruption.raw);
  await expect(recoveryGate.getByRole("button", { name: "Restore revision" })).toBeEnabled();
  await expect(recoveryGate.getByRole("button", { name: "Reset storage" })).toBeEnabled();
});

test("accepts the validated recovery candidate and commits it as the next durable revision", async ({ page }) => {
  const recoveredTenant = "E2E Validated Recovery Candidate";
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();

  await enterEditMode(page);
  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill(recoveredTenant);
  await page.locator("#modalConfirmBtn").click();
  await page.locator("#saveEditBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(page.locator("#saveState")).toContainText(/Saved/);

  const corruption = await corruptProjectHead(
    page,
    '{"corrupt":true,"sentinel":"accept-validated-candidate"'
  );
  const validCandidates = Object.entries(corruption.raw.slots)
    .filter(([, raw]) => raw !== null)
    .map(([slot, raw]) => ({ slot, record: JSON.parse(raw) }));
  const expectedCandidate = validCandidates.sort((left, right) => right.record.revision - left.record.revision)[0];
  expect(expectedCandidate.record.project.meta.tenantName).toBe(recoveredTenant);

  await page.reload();
  const recoveryGate = projectRecoveryGate(page);
  await expect(recoveryGate).toBeVisible();
  await expect(recoveryGate).toContainText(`revision (${expectedCandidate.record.revision})`);
  const downloadPromise = page.waitForEvent("download");
  await recoveryGate.getByRole("button", { name: "Export raw data" }).click();
  await downloadPromise;
  await recoveryGate.getByRole("button", { name: "Restore revision" }).click();
  await expect(recoveryGate).toBeHidden();
  await expect(page.locator("#tenantName")).toHaveText(recoveredTenant);

  await expect.poll(async () => {
    const raw = await readRepositoryRaw(page, corruption);
    const headRaw = raw.head;
    if (!headRaw || headRaw.startsWith('{"corrupt"')) return null;
    const head = JSON.parse(headRaw);
    const record = JSON.parse(raw.slots[head.slot]);
    return { head, record };
  }).not.toBeNull();

  const acceptedRaw = await readRepositoryRaw(page, corruption);
  const storedHead = JSON.parse(acceptedRaw.head);
  const stored = {
    head: storedHead,
    record: JSON.parse(acceptedRaw.slots[storedHead.slot])
  };
  expect(stored.head.revision).toBe(expectedCandidate.record.revision + 1);
  expect(stored.record.revision).toBe(stored.head.revision);
  expect(stored.record.checksum).toBe(stored.head.checksum);
  expect(stored.record.project.meta.tenantName).toBe(recoveredTenant);

  await page.reload();
  await expect(projectRecoveryGate(page)).toBeHidden();
  await expect(page.locator("#tenantName")).toHaveText(recoveredTenant);
});

test("resets a quarantined project repository only after confirmation", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();

  await page.locator("#quickSaveBtn").click();
  await page.locator("#snapshotName").fill("Recovery reset boundary");
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();
  const versionRepository = await indexedRepository(page, "version-repository");
  const versionsBeforeReset = await readRepositoryRaw(page, versionRepository);
  expect(JSON.stringify(versionsBeforeReset)).toContain("Recovery reset boundary");
  await expect(page.locator("#saveState")).toContainText(/Saved/);

  const corruptRaw = '{"corrupt":true,"sentinel":"confirmed-project-reset"';
  const corruption = await corruptProjectHead(page, corruptRaw);
  await page.reload();

  const recoveryGate = projectRecoveryGate(page);
  await expect(recoveryGate).toBeVisible();
  await expect(recoveryGate.getByRole("button", { name: "Reset storage" })).toBeDisabled();
  const downloadPromise = page.waitForEvent("download");
  await recoveryGate.getByRole("button", { name: "Export raw data" }).click();
  await downloadPromise;
  await expect(recoveryGate.getByRole("button", { name: "Reset storage" })).toBeEnabled();
  await recoveryGate.getByRole("button", { name: "Reset storage" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Reset local project storage?" })).toBeVisible();
  await page.locator("#projectRecoveryResetConfirm").check();
  await dialog.getByRole("button", { name: "Reset storage permanently" }).click();
  await expect(dialog).toBeHidden();
  await expect(projectRecoveryGate(page)).toBeHidden();

  const resetProjectRaw = await readRepositoryRaw(page, corruption);
  const resetHead = JSON.parse(resetProjectRaw.head);
  const resetRecord = JSON.parse(resetProjectRaw.slots[resetHead.slot]);
  expect(resetProjectRaw.head).not.toBe(corruptRaw);
  expect(resetHead).toMatchObject({ revision: 1, slot: "A" });
  expect(resetRecord).toMatchObject({ revision: 1 });
  expect(resetRecord.project.meta.tenantName).toBe(await page.locator("#tenantName").textContent());
  expect(resetProjectRaw.slots.A).not.toBeNull();
  expect(resetProjectRaw.slots.B).toBeNull();
  expect(await readRepositoryRaw(page, versionRepository)).toEqual(versionsBeforeReset);
});

test("quarantines structurally corrupt local versions without overwriting their raw bytes", async ({ page }) => {
  const key = "defender-rbac-studio-snapshots-v1";
  const raw = JSON.stringify([{ id: "broken", name: "Broken version", at: "not-a-date", data: {} }]);
  await page.addInitScript(({ storageKey, storageValue }) => {
    localStorage.setItem(storageKey, storageValue);
  }, { storageKey: key, storageValue: raw });

  await page.goto(appUrl);
  const recoveryGate = page.getByRole("alert").filter({ hasText: "Local versions are damaged" });
  await expect(recoveryGate).toBeVisible();
  await expect(recoveryGate.getByRole("button", { name: "Export version raw data" })).toBeVisible();
  await expect(recoveryGate.getByRole("button", { name: "Reset version storage" })).toBeDisabled();
  await expect(recoveryOnlyWorkspace(page)).toBeVisible();
  await expect(page.locator("#contextBadge")).toHaveText("DATA RECOVERY: RAW DATA ONLY");

  await expect(page.locator('[data-view="audit"]')).toBeDisabled();
  await expect(page.getByRole("heading", { level: 1, name: "Versions and audit log" })).toHaveCount(0);
  await expect(page.getByText("No versions", { exact: false })).toHaveCount(0);
  await expect(page.locator('[data-action="export-json"]')).toHaveCount(0);
  await expect.poll(() => page.evaluate(storageKey => localStorage.getItem(storageKey), key)).toBe(raw);
});

test("exports the exact quarantined version value and resets it only after confirmation", async ({ page }) => {
  const storageKey = "defender-rbac-studio-snapshots-v1";
  const raw = '[{"sentinel":"version-recovery-download-and-reset"';
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();
  await page.evaluate(({ key, value }) => localStorage.setItem(key, value), { key: storageKey, value: raw });
  await page.reload();

  const recoveryGate = snapshotRecoveryGate(page);
  await expect(recoveryGate).toBeVisible();
  const downloadPromise = page.waitForEvent("download");
  await recoveryGate.getByRole("button", { name: "Export version raw data" }).click();
  const download = await downloadPromise;
  expect(download.suggestedFilename()).toMatch(/^defender-rbac-version-recovery-\d{4}-\d{2}-\d{2}\.json$/);
  const recoveryDocument = await readJsonDownload(download);
  expect(recoveryDocument).toMatchObject({
    kind: "defender-rbac-legacy-version-recovery",
    schemaVersion: "1.0.0",
    status: "recovery-required",
    namespace: storageKey,
    raw: { legacy: raw },
    diagnostics: expect.arrayContaining([
      expect.objectContaining({
        severity: "error",
        code: "legacy.invalid",
        location: storageKey
      })
    ])
  });
  expect(await page.evaluate(key => localStorage.getItem(key), storageKey)).toBe(raw);

  await expect(recoveryGate.getByRole("button", { name: "Reset version storage" })).toBeEnabled();
  await recoveryGate.getByRole("button", { name: "Reset version storage" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Reset damaged version store?" })).toBeVisible();
  await page.locator("#snapshotRecoveryResetConfirm").check();
  await dialog.getByRole("button", { name: "Reset version store", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(snapshotRecoveryGate(page)).toBeHidden();
  await expect.poll(() => page.evaluate(key => localStorage.getItem(key), storageKey)).toBeNull();
});

test("quarantines duplicate local version identities before ambiguous actions are possible", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="audit"]').click();
  await page.locator('[data-action="save-snapshot"]').first().click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.locator("#modalConfirmBtn").click();
  await expect(page.getByRole("dialog")).toBeHidden();

  const versionRepository = await indexedRepository(page, "version-repository");
  const versionRaw = await readRepositoryRaw(page, versionRepository);
  const versionHead = JSON.parse(versionRaw.head);
  const activeRecord = JSON.parse(versionRaw.slots[versionHead.slot]);
  const snapshot = activeRecord.project.snapshots[0];
  const corruption = {
    storageKey: "defender-rbac-studio-snapshots-v1",
    raw: JSON.stringify([snapshot, structuredClone(snapshot)])
  };
  await clearRepositoryRaw(page, versionRepository);
  await page.evaluate(({ storageKey, raw }) => {
    localStorage.setItem(storageKey, raw);
  }, corruption);

  await page.reload();
  const recoveryGate = page.getByRole("alert").filter({ hasText: "Local versions are damaged" });
  await expect(recoveryGate).toBeVisible();
  await expect(recoveryOnlyWorkspace(page)).toBeVisible();
  await expect(page.getByText("No versions", { exact: false })).toHaveCount(0);
  await expect(page.locator("[data-restore-snapshot]")).toHaveCount(0);
  await expect.poll(() => page.evaluate(key => localStorage.getItem(key), corruption.storageKey)).toBe(corruption.raw);
});

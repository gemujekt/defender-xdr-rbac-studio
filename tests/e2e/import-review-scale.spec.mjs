import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";
const scaleRoleCount = 61;

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(globalThis, "indexedDB", { value: undefined, configurable: true });
    localStorage.clear();
    sessionStorage.clear();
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
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
}

async function readPersistedProject(page) {
  await expect.poll(() => page.evaluate(() => {
    const headKey = Object.keys(localStorage).find(key => key.endsWith(":project-repository:head"));
    if (!headKey) return false;
    const head = JSON.parse(localStorage.getItem(headKey));
    const namespace = headKey.slice(0, -":head".length);
    return Boolean(localStorage.getItem(`${namespace}:slot:${head.slot}`));
  })).toBe(true);

  return page.evaluate(() => {
    const headKey = Object.keys(localStorage).find(key => key.endsWith(":project-repository:head"));
    const head = JSON.parse(localStorage.getItem(headKey));
    const namespace = headKey.slice(0, -":head".length);
    return JSON.parse(localStorage.getItem(`${namespace}:slot:${head.slot}`)).project;
  });
}

function uploadJson(page, selector, name, document) {
  return page.locator(selector).setInputFiles({
    name,
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(document), "utf8")
  });
}

function createLargeBaseline(exportedProject) {
  const baseline = structuredClone(exportedProject);
  const sourceRole = baseline.project.roles[0];
  const scaleRoles = Array.from({ length: scaleRoleCount }, (_, index) => {
    const sequence = String(index + 1).padStart(3, "0");
    const role = structuredClone(sourceRole);
    role.id = `scale-review-role-${sequence}`;
    role.name = `Scale Review Role ${sequence}`;
    role.description = `Valid E2E scale fixture ${sequence}`;
    delete role.externalId;
    role.assignments = (role.assignments || []).map((assignment, assignmentIndex) => ({
      ...assignment,
      id: `scale-review-assignment-${sequence}-${assignmentIndex + 1}`,
      name: `Scale Review Assignment ${sequence}.${assignmentIndex + 1}`
    }));
    return role;
  });
  baseline.exportedAt = new Date().toISOString();
  baseline.project.roles.push(...scaleRoles);
  return { baseline, scaleRoles };
}

function createConflictImport(baseline, scaleRoles) {
  const incoming = structuredClone(baseline);
  const scaleRoleIds = new Set(scaleRoles.map(role => role.id));
  const conflictIds = [];

  incoming.exportedAt = new Date().toISOString();
  incoming.project.roles = incoming.project.roles.map(role => {
    if (!scaleRoleIds.has(role.id)) return role;
    const sequence = role.id.slice(-3);
    const conflictId = `incoming-conflict-role-${sequence}`;
    conflictIds.push(conflictId);
    return { ...role, id: conflictId };
  });
  incoming.project.principals[0].members = Number(incoming.project.principals[0].members || 0) + 1;
  return { incoming, conflictIds };
}

test("reimports an unchanged own export with zero detected model changes", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  const persistedProject = await readPersistedProject(page);
  const exportedProject = await downloadProject(page);
  expect(exportedProject.project.roles).toEqual(persistedProject.roles);
  await enterEditMode(page);
  await uploadJson(page, "#fileInput", "unchanged-own-export.project.json", exportedProject);

  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Review data import");
  const summary = dialog.locator(".stats.import-summary").first();
  await expect(summary.locator(".stat-label")).toHaveText([
    "New",
    "Changed",
    "Removed",
    "Safely retained",
    "Conflicts",
    "Not imported"
  ]);
  await expect(summary.locator(".stat-value")).toHaveText(["0", "0", "0", "0", "0", "0"]);
  await expect(dialog.locator("#importReviewRows")).toHaveCount(0);
  await expect(page.locator("#modalConfirmBtn")).toBeEnabled();
});

test("scales a real project import review across search, filters, pages, progress, and safe bulk decisions", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  const exportedProject = await downloadProject(page);
  expect(exportedProject.kind).toBe("defender-rbac-project");
  expect(exportedProject.envelopeVersion).toBe(2);

  const { baseline, scaleRoles } = createLargeBaseline(exportedProject);
  await enterEditMode(page);
  await uploadJson(page, "#fileInput", "large-baseline.project.json", baseline);

  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Review data import");
  await expect(dialog).toContainText(`${scaleRoleCount}`);
  await expect(page.locator("#modalConfirmBtn")).toBeEnabled();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  const { incoming, conflictIds } = createConflictImport(baseline, scaleRoles);
  await uploadJson(page, "#fileInput", "large-conflict-review.project.json", incoming);
  await expect(dialog.locator("#modalTitle")).toHaveText("Review data import");

  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await uploadJson(page, "#fileInput", "large-conflict-review.project.json", incoming);
  await expect(dialog.locator("#modalTitle")).toHaveText("Review data import");

  const rows = dialog.locator(".import-review-row");
  const progress = dialog.locator("#importReviewProgress");
  const resultStatus = dialog.locator("#importReviewResultStatus");
  const previous = dialog.locator("#importReviewPrevious");
  const next = dialog.locator("#importReviewNext");
  const search = dialog.locator("#importReviewSearch");
  const collection = dialog.locator("#importReviewCollection");
  const status = dialog.locator("#importReviewStatus");
  const onlyOpen = dialog.locator("#importReviewOnlyOpen");
  const keepVisible = dialog.locator("#importReviewKeepVisible");

  await expect(progress).toHaveText(`0 of ${scaleRoleCount} conflicts decided, ${scaleRoleCount} open`);
  await expect(resultStatus).toHaveText(`62 matches, page 1 of 2, up to 50 entries`);
  await expect(rows).toHaveCount(50);
  await expect(previous).toBeDisabled();
  await expect(next).toBeEnabled();
  await expect(page.locator("#modalConfirmBtn")).toBeDisabled();
  // The reason for the disabled primary action sits next to it in the footer (UX-26).
  const footStatus = dialog.locator("#importReviewFootStatus");
  await expect(footStatus).toHaveText(`${scaleRoleCount} conflicts still open – please decide`);
  await expect(page.locator("#modalConfirmBtn")).toHaveAttribute("aria-describedby", "importReviewFootStatus");

  await search.fill("Scale Review Role 061");
  await expect(resultStatus).toHaveText("1 match, page 1 of 1, up to 50 entries");
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("Scale Review Role 061");

  await search.clear();
  await collection.selectOption("principals");
  await expect(resultStatus).toHaveText("1 match, page 1 of 1, up to 50 entries");
  await expect(rows.first()).toContainText("Assignment target, Change detected");

  await collection.selectOption("all");
  await status.selectOption("updated");
  await expect(resultStatus).toHaveText("1 match, page 1 of 1, up to 50 entries");
  await expect(rows.first()).toContainText("Change detected");
  await status.selectOption("conflict");
  await expect(resultStatus).toHaveText(`${scaleRoleCount} matches, page 1 of 2, up to 50 entries`);
  await expect(rows).toHaveCount(50);
  await status.selectOption("all");

  await next.click();
  await expect(resultStatus).toHaveText("62 matches, page 2 of 2, up to 50 entries");
  await expect(rows).toHaveCount(12);
  await expect(previous).toBeEnabled();
  await expect(next).toBeDisabled();
  await previous.click();
  await expect(resultStatus).toHaveText("62 matches, page 1 of 2, up to 50 entries");
  await next.click();

  const manuallyResolvedRow = rows.first();
  const manuallyResolvedName = await manuallyResolvedRow.locator("strong").textContent();
  expect(manuallyResolvedName).toBeTruthy();
  await manuallyResolvedRow.locator("select[data-import-resolution]").selectOption("existing");
  await expect(progress).toHaveText(`1 of ${scaleRoleCount} conflicts decided, ${scaleRoleCount - 1} open`);

  await page.keyboard.press("Escape");
  await expect(dialog).toContainText("Entries not yet applied");
  await page.locator("#modalContinueBtn").click();
  await expect(manuallyResolvedRow.locator("select[data-import-resolution]")).toHaveValue("existing");

  await onlyOpen.check();
  await expect(resultStatus).toHaveText(`${scaleRoleCount - 1} matches, page 1 of 2, up to 50 entries`);
  await expect(rows).toHaveCount(50);
  await search.fill(manuallyResolvedName);
  await expect(resultStatus).toHaveText("0 matches, page 1 of 1, up to 50 entries");
  await expect(rows).toHaveCount(0);

  await search.clear();
  const bulkResolvedName = await rows.first().locator("strong").textContent();
  expect(bulkResolvedName).toBeTruthy();
  await keepVisible.click();
  await expect(progress).toHaveText(`51 of ${scaleRoleCount} conflicts decided, 10 open`);
  await expect(footStatus).toHaveText("10 conflicts still open – please decide");
  await footStatus.click();
  const focusedDecision = dialog.locator("select[data-import-resolution]:focus");
  await expect(focusedDecision).toHaveCount(1);
  await expect(focusedDecision).toHaveValue("");
  await expect(resultStatus).toHaveText("10 matches, page 1 of 1, up to 50 entries");
  await expect(rows).toHaveCount(10);

  await onlyOpen.uncheck();
  await search.fill(bulkResolvedName);
  await expect(rows).toHaveCount(1);
  await expect(rows.first().locator("select[data-import-resolution]")).toHaveValue("existing");

  await search.clear();
  await onlyOpen.check();
  await expect(rows).toHaveCount(10);
  await keepVisible.click();
  await expect(progress).toHaveText(`${scaleRoleCount} of ${scaleRoleCount} conflicts decided, 0 open`);
  await expect(resultStatus).toHaveText("0 matches, page 1 of 1, up to 50 entries");
  await expect(page.locator("#modalConfirmBtn")).toBeEnabled();
  await expect(footStatus).toBeHidden();
  await expect(page.locator("#modalConfirmBtn")).not.toHaveAttribute("aria-describedby", /.+/u);

  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await page.locator("#saveEditBtn").click();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  const savedProject = await downloadProject(page);
  const savedRoleIds = new Set(savedProject.project.roles.map(role => role.id));
  for (const role of scaleRoles) expect(savedRoleIds.has(role.id)).toBe(true);
  for (const id of conflictIds) expect(savedRoleIds.has(id)).toBe(false);
  expect(savedProject.project.principals[0].members).toBe(incoming.project.principals[0].members);
});

test("never preselects deletion at the authoritative runtime-review boundary", async ({ page }) => {
  test.info().annotations.push({
    type: "boundary",
    description: "The product has no external trust-provider UI yet; this test injects an authoritative assessment at the configurable browser-runtime boundary."
  });

  await page.goto(appUrl);
  const exportedProject = await downloadProject(page);
  const incoming = structuredClone(exportedProject);
  incoming.exportedAt = new Date().toISOString();
  incoming.project.roles = incoming.project.roles.slice(0, 1);

  await page.evaluate(() => {
    const runtime = globalThis.DefenderRbacRuntime;
    const assessImportText = runtime.importTrust.assessImportText;
    const authoritativeCollections = ["roles"];
    const importTrust = Object.freeze({
      ...runtime.importTrust,
      assessImportText: async (text, options) => {
        const assessment = await assessImportText(text, options);
        if (!assessment.valid) return assessment;
        return {
          ...assessment,
          authoritative: true,
          authoritativeCollections,
          trust: {
            ...assessment.trust,
            authority: {
              ...assessment.trust.authority,
              status: "pass",
              eligible: true,
              externallyTrusted: true,
              deletionAuthoritative: true,
              candidateCollections: authoritativeCollections,
              reasonCodes: []
            }
          }
        };
      }
    });
    Object.defineProperty(globalThis, "DefenderRbacRuntime", {
      value: Object.freeze({ ...runtime, importTrust }),
      configurable: true,
      enumerable: false,
      writable: false
    });
  });

  await uploadJson(page, "#refreshInput", "authoritative-runtime-review.project.json", incoming);
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Review data state update");
  await expect(dialog).toContainText("Verified deletion authority");
  await dialog.locator("#importReviewStatus").selectOption("removed");

  const removalRows = dialog.locator(".import-review-row");
  const removalDecisions = removalRows.locator("select[data-import-resolution]");
  await expect(removalRows).toHaveCount(exportedProject.project.roles.length - 1);
  await expect(removalRows.first()).toContainText("Not present in the authoritative source");
  await expect(removalRows.first()).toContainText("Explicitly remove from current state");
  expect(await removalDecisions.evaluateAll(selects => selects.map(select => select.value))).toEqual(
    Array(exportedProject.project.roles.length - 1).fill("existing")
  );
  expect(await removalDecisions.locator('option[value="incoming"]:checked').count()).toBe(0);
});

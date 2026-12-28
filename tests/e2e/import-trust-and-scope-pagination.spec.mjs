import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

import { withRecomputedTenantSnapshotContentHash } from "../../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const appUrl = "/dist/site/";

const trustDimensionLabels = [
  "Schema",
  "Semantics",
  "Authenticity and integrity",
  "Completeness",
  "Deletion authority",
  "Freshness"
];

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem("defender-rbac-import-scope-test-started") !== "true") {
      localStorage.clear();
      sessionStorage.setItem("defender-rbac-import-scope-test-started", "true");
    }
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

async function uploadJson(page, name, document) {
  await page.locator("#fileInput").setInputFiles({
    name,
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(document), "utf8")
  });
}

test("shows a complete six-dimension fail-closed review for parseable schema-invalid projects", async ({ page }) => {
  await page.goto(appUrl);
  const baselineTenant = await page.locator("#tenantName").textContent();
  expect(baselineTenant).toBeTruthy();
  const invalidProject = await downloadProject(page);
  invalidProject.project.meta.tenantName = "MUST NOT BE IMPORTED";
  invalidProject.project.roles[0].name = 42;

  const expectedAssessment = await page.evaluate(async document => {
    const assessment = await globalThis.DefenderRbacRuntime.importTrust.assessImportText(
      JSON.stringify(document),
      {
        maxAgeMs: 24 * 60 * 60 * 1000,
        externallyTrusted: false,
        allowDeletionAuthority: false
      }
    );
    return {
      valid: assessment.valid,
      diagnostics: assessment.diagnostics.map(({ code, phase, path, message }) => ({
        code,
        phase: phase || "",
        path: path || "",
        message
      }))
    };
  }, invalidProject);
  expect(expectedAssessment.valid).toBe(false);
  expect(expectedAssessment.diagnostics.length).toBeGreaterThan(0);

  await enterEditMode(page);
  await uploadJson(page, "schema-invalid-project.json", invalidProject);

  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog.locator("#modalTitle")).toHaveText("Correct data import");
  await expect(dialog).toContainText("The file has not been imported yet.");

  const trustHeading = dialog.locator(".section-label", { hasText: /^Data trust$/ });
  await expect(trustHeading).toBeVisible();
  const trustGrid = trustHeading.locator("xpath=following-sibling::*[1]");
  await expect(trustGrid.locator(".stat")).toHaveCount(6);
  await expect(trustGrid.locator(".stat-label")).toHaveText(trustDimensionLabels);

  await expect(dialog.getByText("All diagnostics", { exact: true })).toBeVisible();
  const renderedDiagnostics = dialog.getByRole("list", { name: "Data import diagnostics" }).getByRole("listitem");
  await expect(renderedDiagnostics).toHaveCount(expectedAssessment.diagnostics.length);
  for (const [index, diagnostic] of expectedAssessment.diagnostics.entries()) {
    const item = renderedDiagnostics.nth(index);
    await expect(item).toContainText(diagnostic.code);
    if (diagnostic.phase) await expect(item).toContainText(diagnostic.phase);
    if (diagnostic.path) await expect(item).toContainText(diagnostic.path);
    const itemText = (await item.innerText()).trim();
    expect(itemText.length).toBeGreaterThan(diagnostic.code.length + diagnostic.phase.length + diagnostic.path.length);
  }

  await expect(page.locator("#modalConfirmBtn")).toHaveText("Close");
  await expect(page.locator("#modalCancelBtn")).toBeHidden();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
  await expect(page.locator("#tenantName")).toHaveText(baselineTenant);
  await expect(page.getByText("MUST NOT BE IMPORTED", { exact: true })).toHaveCount(0);
  await expect(page.locator("#saveState")).not.toContainText("Unsaved draft");
});

test("paginates 2,000 Device Groups and keeps the searchable multi-picker bounded and persistent", async ({ page }) => {
  test.setTimeout(60_000);
  await page.goto(appUrl);
  const largeProject = await downloadProject(page);
  const baselineGroups = structuredClone(largeProject.project.deviceGroups);
  const occupiedRanks = new Set(baselineGroups.map(group => group.rank).filter(Number.isInteger));
  const availableRanks = Array.from({ length: 2000 }, (_, index) => index + 1)
    .filter(rank => !occupiedRanks.has(rank));
  const generatedGroups = Array.from({ length: 2000 - baselineGroups.length }, (_, index) => {
    const number = index + 1;
    const sequence = String(number).padStart(4, "0");
    return {
      id: `scope-scale-${sequence}`,
      name: `Scale Device Group ${sequence}`,
      description: `E2E pagination fixture ${sequence}`,
      rank: availableRanks[index],
      remediation: number % 2 === 0 ? "Full" : "Semi - All files",
      rules: [{
        property: "DeviceTag",
        operator: "Equals",
        values: [`scale-ring-${sequence}`]
      }],
      accessGroupIds: [],
      deviceCount: number
    };
  });
  largeProject.project.deviceGroups = [...baselineGroups, ...generatedGroups];
  largeProject.exportedAt = new Date().toISOString();
  const expectedOrder = [...largeProject.project.deviceGroups]
    .sort((left, right) => {
      const leftDefault = Boolean(left.isDefault || left.locked || left.name === "Ungrouped devices");
      const rightDefault = Boolean(right.isDefault || right.locked || right.name === "Ungrouped devices");
      return Number(leftDefault) - Number(rightDefault)
        || (Number(left.rank) || 2001) - (Number(right.rank) || 2001)
        || String(left.name).localeCompare(String(right.name), "en");
    })
    .map(group => group.id);

  await enterEditMode(page);
  await uploadJson(page, "device-groups-2000.project.json", largeProject);
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Review data import");
  await expect(page.locator("#modalConfirmBtn")).toBeEnabled();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator('[data-view="scopes"]').click();
  await expect(page.getByRole("heading", { level: 1, name: "Device scopes" })).toBeVisible();

  const tableRows = page.locator("[data-scope-row]");
  const pageStatus = page.locator("#scopePageStatus");
  const previous = page.getByRole("button", { name: "Back", exact: true });
  const next = page.getByRole("button", { name: "Next", exact: true });

  await expect(page.locator("#scopeSearchCount")).toHaveText("2000 of 2000 device scopes");
  await expect(pageStatus).toHaveText("2000 results, page 1 of 40, maximum 50 rows");
  await expect(tableRows).toHaveCount(50);
  await expect(page.locator("[data-scope-priority]"), "the evaluation order is explained once above the table, not repeated as a second list").toHaveCount(0);
  await expect(tableRows.first()).toHaveAttribute("data-scope-id", expectedOrder[0]);
  await expect(tableRows.last()).toHaveAttribute("data-scope-id", expectedOrder[49]);
  await expect(previous).toBeDisabled();
  await expect(next).toBeEnabled();

  await next.click();
  await expect(pageStatus).toHaveText("2000 results, page 2 of 40, maximum 50 rows");
  await expect(pageStatus).toBeFocused();
  await expect(tableRows).toHaveCount(50);
  await expect(tableRows.first()).toHaveAttribute("data-scope-id", expectedOrder[50]);
  await expect(tableRows.last()).toHaveAttribute("data-scope-id", expectedOrder[99]);
  await expect(previous).toBeEnabled();

  await previous.click();
  await expect(pageStatus).toHaveText("2000 results, page 1 of 40, maximum 50 rows");
  await expect(pageStatus).toBeFocused();
  await expect(tableRows.first()).toHaveAttribute("data-scope-id", expectedOrder[0]);

  const search = page.getByRole("searchbox", { name: "Search all device scopes" });
  await search.fill("scale-ring-1737");
  await expect(page.locator("#scopeSearchCount")).toHaveText("1 of 2000 device scopes");
  await expect(pageStatus).toHaveText("1 result, page 1 of 1, maximum 50 rows");
  await expect(search).toBeFocused();
  await expect(tableRows).toHaveCount(1);
  await expect(tableRows.first()).toHaveAttribute("data-scope-id", "scope-scale-1737");
  await expect(tableRows.first()).toContainText("Scale Device Group 1737");

  await search.fill("scope-scale-1995");
  await expect(page.locator("#scopeSearchCount")).toHaveText("1 of 2000 device scopes");
  await expect(tableRows).toHaveCount(1);
  await expect(tableRows.first()).toHaveAttribute("data-scope-id", "scope-scale-1995");
  await expect(search).toBeFocused();

  await search.fill("");
  await expect(tableRows).toHaveCount(50);

  const pickerTarget = generatedGroups.at(-1);
  const picker = page.locator("#scopeGroupFilter");
  const pickerSummary = picker.locator("summary");
  await pickerSummary.click();

  const pickerSearch = picker.getByRole("searchbox", { name: "Search device scopes" });
  const pickerOptions = picker.locator("[data-multi-filter-option]");
  const pickerStatus = picker.locator("[data-multi-filter-status]");
  await expect(pickerSearch).toBeFocused();
  await expect(pickerOptions).toHaveCount(50);
  await expect(pickerStatus).toHaveText("2000 matches, 50 shown, 0 selected, maximum 50 options");
  expect(await pickerOptions.count()).toBeLessThanOrEqual(Number(await picker.getAttribute("data-visible-limit")));
  await pickerSearch.press("ArrowDown");
  await expect(pickerOptions.first()).toBeFocused();
  await pickerOptions.first().press("ArrowUp");
  await expect(pickerSearch).toBeFocused();

  const headId = await pickerOptions.first().getAttribute("value");
  expect(headId).toBeTruthy();
  await pickerOptions.first().check();
  await expect(pickerStatus).toContainText("1 selected");

  await pickerSearch.fill(pickerTarget.id);
  await expect(pickerOptions).toHaveCount(1);
  await expect(pickerOptions.first()).toHaveValue(pickerTarget.id);
  await pickerOptions.first().check();
  await expect(pickerStatus).toHaveText("1 match, 1 shown, 2 selected, maximum 50 options");

  await pickerSearch.fill("no-such-device-group");
  await expect(pickerOptions).toHaveCount(0);
  await expect(picker.locator("[data-multi-filter-empty]")).toBeVisible();
  await expect(pickerStatus).toHaveText("0 matches, 0 shown, 2 selected, maximum 50 options");

  await pickerSearch.fill(headId);
  await expect(pickerOptions).toHaveCount(1);
  await expect(pickerOptions.first()).toBeChecked();
  await pickerSearch.fill(pickerTarget.id);
  await expect(pickerOptions.first()).toBeChecked();
  await picker.locator("[data-multi-filter-apply]").click();

  await expect(pickerSummary).toBeFocused();
  await expect(picker.locator(".multi-filter-count")).toHaveText("2");
  await expect(page.locator("#scopeSearchCount")).toHaveText("2 of 2000 device scopes");
  await expect(tableRows).toHaveCount(2);
  await expect(page.locator(`[data-scope-row][data-scope-id="${pickerTarget.id}"]`)).toHaveCount(1);

  await page.locator("#saveEditBtn").click();
  await expect(dialog.locator("#modalTitle")).toHaveText("Save changes?");
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await page.reload();
  await expect(page.getByRole("heading", { level: 1, name: "Device scopes" })).toBeVisible();
  await expect(page.locator("#scopeGroupFilter .multi-filter-count")).toHaveText("2");
  await expect(page.locator("[data-scope-row]")).toHaveCount(2);
  await expect(page.locator(`[data-scope-row][data-scope-id="${headId}"]`)).toHaveCount(1);
  await expect(page.locator(`[data-scope-row][data-scope-id="${pickerTarget.id}"]`)).toHaveCount(1);

  await page.locator("#scopeGroupFilter summary").click();
  const restoredSearch = page.locator("#scopeGroupFilter [data-multi-filter-search]");
  await restoredSearch.fill(pickerTarget.id);
  await expect(page.locator(`#scopeGroupFilter [data-multi-filter-option][value="${pickerTarget.id}"]`)).toBeChecked();
});

test("preserves deceptively similar unknown Graph actions through the project export roundtrip", async ({ page }) => {
  const roleId = "e2e-unknown-action-role";
  const knownAction = "microsoft.xdr/secops/securitydata/securitydata-basic/read";
  const unknownAction = `${knownAction}/future-provider-extension`;
  const graphBundle = {
    schemaVersion: "1.1.0",
    producer: { name: "E2E read-only fixture", release: "1.0.0" },
    defender: {
      roleDefinitions: {
        value: [{
          id: roleId,
          displayName: "E2E Unknown Action Preservation",
          description: "Proves exact-only mapping and lossless preservation",
          isBuiltIn: false,
          rolePermissions: [{ allowedResourceActions: [knownAction, unknownAction] }]
        }]
      },
      roleAssignments: { value: [] },
      customAppScopes: { value: [] }
    },
    entra: {
      roleDefinitions: { value: [] },
      roleAssignments: { value: [] },
      activePimInstances: { value: [] },
      eligiblePimInstances: { value: [] },
      principals: { value: [] },
      transitiveGroupMemberships: { value: [] }
    }
  };

  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await enterEditMode(page);
  await page.locator('[data-view="io"]').click();
  await uploadJson(page, "unknown-graph-action.json", graphBundle);

  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Prepare data import");
  await expect(dialog.locator('[data-recovery-action]')).toHaveCount(1);
  await expect(dialog.locator('[data-recovery-action]')).toHaveValue("preserve");
  await dialog.getByRole("button", { name: "Apply corrections and continue" }).click();
  await expect(dialog.locator("#modalTitle")).toHaveText("Review data import");
  await expect(dialog).toContainText("1 technical action from “allowedResourceActions” could not be mapped to the local catalog and is retained as a raw value.");
  await expect(page.locator("#modalConfirmBtn")).toBeEnabled();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator("#saveEditBtn").click();
  await expect(dialog).toContainText("Save changes");
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  const exportedProject = await downloadProject(page);
  const importedRole = exportedProject.project.roles.find(role => role.id === roleId);
  expect(importedRole).toBeTruthy();
  expect(importedRole.permissions).toMatchObject({ "sec.data.basic": "read" });
  expect(importedRole.unknownResourceActions).toEqual([unknownAction]);
  expect(importedRole.raw.rolePermissions[0].allowedResourceActions).toEqual([knownAction, unknownAction]);
});

test("preserves every per-entity snapshot provenance field through project export", async ({ page }) => {
  const fixturePath = new URL("../../fixtures/tenant-snapshots/valid/complete-canonical.json", import.meta.url);
  const snapshot = JSON.parse(await readFile(fixturePath, "utf8"));
  const capturedAt = new Date().toISOString();
  snapshot.capturedAt = capturedAt;
  snapshot.publishedAt = capturedAt;
  snapshot.sources = snapshot.sources.map(source => ({
    ...source,
    startedAt: new Date(Date.parse(capturedAt) - 1000).toISOString(),
    completedAt: capturedAt
  }));
  for (const collection of Object.values(snapshot.data)) {
    if (!Array.isArray(collection)) continue;
    for (const entity of collection) {
      if (entity && typeof entity === "object") entity.capturedAt = capturedAt;
    }
  }
  const roleRecord = snapshot.data.defenderRoleDefinitions[0];
  roleRecord.rawRef = "evidence://defender/roles/22222222";
  roleRecord.payload.providerExtension = {
    opaque: true,
    nested: { version: 7, tokens: ["alpha", "beta"] }
  };
  const assignmentRecord = snapshot.data.defenderRoleAssignments[0];
  assignmentRecord.rawRef = "evidence://defender/assignments/33333333";
  assignmentRecord.payload.providerAssignmentExtension = { correlationId: "opaque-correlation" };
  const principalRecord = snapshot.data.principals[0];
  principalRecord.rawRef = "evidence://entra/principals/44444444";
  principalRecord.payload.providerPrincipalExtension = { classification: "external-evidence" };
  const hashedSnapshot = withRecomputedTenantSnapshotContentHash(snapshot);

  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await enterEditMode(page);
  await page.locator('[data-view="io"]').click();
  await uploadJson(page, "provenance-roundtrip.snapshot.json", hashedSnapshot);

  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("#modalTitle")).toHaveText("Review data import");
  const trustHeading = dialog.locator(".section-label", { hasText: /^Data trust$/ });
  const trustCards = trustHeading.locator("xpath=following-sibling::*[1]").locator(".stat");
  await expect(trustCards).toHaveCount(6);
  for (const [label, status] of [["Schema", "Confirmed"], ["Semantics", "Confirmed"], ["Authenticity and integrity", "Checksum matches, not signed"]]) {
    const card = trustCards.filter({ hasText: label });
    await expect(card).toHaveCount(1);
    await expect(card.locator(".badge")).toHaveText(status);
  }
  await expect(dialog.getByText("No deletion authority", { exact: true })).toBeVisible();
  await expect(page.locator("#modalConfirmBtn")).toBeEnabled();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator("#saveEditBtn").click();
  await expect(dialog).toContainText("Save changes");
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  const exportedProject = await downloadProject(page);
  const importedRole = exportedProject.project.roles.find(role => role.externalId === roleRecord.sourceId);
  expect(importedRole).toBeTruthy();
  expect(importedRole.provenance).toEqual({
    sourceId: roleRecord.sourceId,
    sourceKind: roleRecord.sourceKind,
    capturedAt: roleRecord.capturedAt,
    rawRef: roleRecord.rawRef
  });
  expect(importedRole.sourceRecord).toEqual(roleRecord);
  expect(importedRole.raw).toEqual(roleRecord.payload);

  const importedAssignment = importedRole.assignments.find(assignment => assignment.externalId === assignmentRecord.sourceId);
  expect(importedAssignment).toBeTruthy();
  expect(importedAssignment.sourceRecord).toEqual(assignmentRecord);
  expect(importedAssignment.raw).toEqual(assignmentRecord.payload);

  const importedPrincipal = exportedProject.project.principals.find(principal => principal.externalId === principalRecord.sourceId);
  expect(importedPrincipal).toBeTruthy();
  expect(importedPrincipal.sourceRecord).toEqual(principalRecord);
  expect(importedPrincipal.raw).toEqual(principalRecord.payload);
});

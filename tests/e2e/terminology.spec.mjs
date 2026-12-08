import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
});

test("uses the canonical access terminology across the core UI", async ({ browserName, page }) => {
  test.skip(browserName !== "chromium", "The canonical terminology is checked once, specifically in Chromium.");

  await page.goto(appUrl);
  const overview = page.locator("#mainContent .view");
  await expect(overview.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();
  await expect(overview.getByRole("heading", { name: "Findings worklist", exact: true })).toBeVisible();
  await expect(overview.getByRole("heading", { name: "Evidence quality", exact: true })).toBeVisible();
  const roleMetric = overview.locator(".overview-metric").filter({ hasText: "Unified RBAC roles and assignments" });
  await expect(roleMetric.locator(".overview-metric-value")).toHaveText(/^\d+ roles? · \d+ assignments?$/);
  await expect(overview.locator(".overview-metric").filter({ hasText: "Data sources" }).locator(".overview-metric-value")).toHaveText(/^\d+ of \d+$/);
  await expect(overview.locator(".overview-metric").filter({ hasText: "Device scopes without an access group" })).toBeVisible();
  await expect(overview.getByRole("heading", { level: 2, name: "Device scopes" })).toBeVisible();
  await expect(overview).not.toContainText("Finding worklist");
  await expect(overview).not.toContainText("Evidence Health");
  await expect(overview).not.toContainText("Community Policy Pack");

  await page.goto(`${appUrl}#/access`);
  const effectiveAccess = page.locator("#mainContent .view");
  await expect(effectiveAccess.getByRole("heading", { level: 1, name: "Effective access" })).toBeVisible();
  await expect(effectiveAccess.getByLabel("Search assignment targets")).toBeVisible();
  const effectivePath = effectiveAccess.locator(".effective-path").first();
  await expect(effectivePath).toBeVisible();
  await expect(effectivePath.locator(".effective-chain-kind").nth(0)).toHaveText("Assignment target");
  await expect(effectivePath.locator(".effective-chain-kind").nth(2)).toHaveText("Assignment");
  await expect(effectivePath.getByRole("heading", { name: "Scopes and device scope correlations" })).toBeVisible();
  await expect(effectiveAccess.getByRole("button", { name: "Copy assignment target ID" }).first()).toBeVisible();

  await page.goto(`${appUrl}#/graph`);
  const graph = page.locator("#mainContent .view");
  await expect(graph.getByRole("heading", { level: 1, name: "Relationship graph" })).toBeVisible();
  await expect(graph.locator(".view-description")).toContainText("role, assignment, assignment target, data source, and scope");
  const graphSearch = graph.getByRole("combobox", { name: "Search all objects in the relationship graph" });
  await graphSearch.fill("Assignment");
  const graphResults = graph.getByRole("listbox", { name: "Results in the relationship graph" });
  await expect(graphResults).toBeVisible();
  await expect(graphResults.getByRole("option").filter({ hasText: "Assignment" }).first()).toBeVisible();
  await graphSearch.fill("Principal");
  await expect(graphResults.getByRole("option").filter({ hasText: "Assignment target" }).first()).toBeVisible();

  await page.goto(`${appUrl}#/scopes`);
  const deviceScopes = page.locator("#mainContent .view");
  await expect(deviceScopes.getByRole("heading", { level: 1, name: "Device scopes" })).toBeVisible();
  await expect(deviceScopes.locator(".view-description")).toContainText("separate system for limiting device access");
  await expect(deviceScopes.locator('[data-tooltip-meta="Device scope"]').first()).toBeVisible();

  await page.goto(`${appUrl}#/entra`);
  const entraRoles = page.locator("#mainContent .view");
  await expect(entraRoles.getByRole("heading", { level: 1, name: "Built-in Entra roles" })).toBeVisible();
  await expect(entraRoles).not.toContainText("Entra Built-in Roles");

  await page.goto(`${appUrl}#/io`);
  const dataExchange = page.locator("#mainContent .view");
  await expect(dataExchange.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();

  const defenderConnector = dataExchange.locator("article.connector").filter({
    has: page.getByRole("heading", { level: 3, name: "Microsoft Graph for Defender", exact: true })
  });
  const entraConnector = dataExchange.locator("article.connector").filter({
    has: page.getByRole("heading", { level: 3, name: "Microsoft Graph for Entra", exact: true })
  });
  await expect(defenderConnector).toHaveCount(1);
  await expect(entraConnector).toHaveCount(1);
  await expect(defenderConnector.locator(".connector-meta-row").filter({ hasText: "Tenant changes" })).toContainText("Not planned");
  await expect(entraConnector.locator(".connector-meta-row").filter({ hasText: "Tenant changes" })).toContainText("Not planned");

  const capabilityTable = dataExchange.getByRole("table", {
    name: "Product capabilities and external boundaries by RBAC area"
  });
  await expect(capabilityTable.getByRole("columnheader", { name: "Tenant changes" })).toBeVisible();
  for (const capability of [
    "Defender role definitions",
    "Defender assignments",
    "Custom Defender application scopes",
    "Device scope rules",
    "Entra RBAC and PIM"
  ]) {
    const row = capabilityTable.getByRole("row").filter({ hasText: capability });
    await expect(row).toHaveCount(1);
    await expect(row.getByRole("cell").nth(2)).toHaveText("Not planned");
  }

  const dataExchangeText = await dataExchange.innerText();
  expect(dataExchangeText).not.toContain("Create/Delete");
  expect(dataExchangeText).not.toContain("POST · DELETE");
  expect(dataExchangeText).not.toContain("RoleManagement.ReadWrite");
  for (const legacyTerm of [
    "Import & Export",
    "Tenant-Write",
    "Defender Custom App Scopes",
    "Device-Group-Rules",
    "Community Policy Packs",
    "Policy Pack",
    "Read-only contract"
  ]) {
    expect(dataExchangeText).not.toContain(legacyTerm);
  }

  await defenderConnector.getByRole("button", { name: "Show details on read-only access" }).click();
  const readOnlyContract = page.getByRole("dialog");
  await expect(readOnlyContract.getByRole("heading", { name: "Microsoft Graph for Defender · read-only access" })).toBeVisible();
  const allowedReadPaths = readOnlyContract.locator(".code-block").first();
  const pathLines = await allowedReadPaths.evaluate(element => element.textContent
    .split("\n")
    .map(line => line.trim())
    .filter(Boolean));
  expect(pathLines).toEqual([
    "GET /beta/roleManagement/defender/roleDefinitions",
    "GET /beta/roleManagement/defender/roleAssignments",
    "GET /beta/roleManagement/defender/customAppScopes"
  ]);
  await expect(readOnlyContract.getByText("RoleManagement.Read.Defender", { exact: true })).toBeVisible();
  const unavailableNotice = readOnlyContract.locator('.notice[role="status"]');
  await expect(unavailableNotice).toContainText("No changes in the tenant");
  await expect(unavailableNotice).toContainText("neither write permissions nor a technical write capability");
  await expect(unavailableNotice).toContainText("separate product and security approval");
  await expect(unavailableNotice).toContainText("cannot be activated");
  const contractText = await readOnlyContract.innerText();
  expect(contractText).not.toMatch(/\bPOST\b/);
  expect(contractText).not.toContain("RoleManagement.ReadWrite");
  expect(contractText).not.toMatch(/\bCreate(?:\/|\b)|\bDelete\b/i);
  expect(contractText).not.toContain("Read-only contract");
  expect(contractText).not.toContain("Tenant-Write");
  await readOnlyContract.getByRole("button", { name: "Close", exact: true }).click();
  await expect(readOnlyContract).toBeHidden();

  const markdownDownload = page.waitForEvent("download");
  await dataExchange.locator('[data-action="export-md"]').click();
  const markdown = await markdownDownload;
  const markdownPath = await markdown.path();
  expect(markdownPath).not.toBeNull();
  const markdownText = await readFile(markdownPath, "utf8");
  expect(markdownText).toContain("fixed GET read paths only");
  expect(markdownText).toContain("Microsoft write endpoints and the application in the tenant are neither connected nor executable");
  expect(markdownText).not.toContain("GET/POST/DELETE");

  await page.goto(`${appUrl}#/audit`);
  const auditView = page.locator("#mainContent .view");
  await expect(auditView.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  await expect(auditView.getByRole("heading", { name: "Review decisions", exact: true })).toBeVisible();
  await expect(auditView.getByRole("heading", { name: "Evidence bundle", exact: true })).toBeVisible();
  const auditText = await auditView.innerText();
  expect(auditText).not.toContain("Versions & Audit");
  expect(auditText).not.toContain("Finding Reviews");
  expect(auditText).not.toContain("Evidence Review Set");
  expect(auditText).not.toContain("Trust Dimensions");
  expect(auditText).not.toContain("Review Completion");

  await page.goto(`${appUrl}#/matrix/assignment/role-tier2/as-tier2-global`);
  let dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Stable assignment ID", { exact: true })).toBeVisible();
  await expect(dialog.getByText("Assignment targets", { exact: true })).toBeVisible();
  await expect(dialog.getByText("Scopes and evidence", { exact: true })).toBeVisible();
  await page.locator("#modalConfirmBtn").click();

  await page.locator("#editModeBtn").click();
  dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await page.locator("#modalConfirmBtn").click();
  await page.locator('[data-view="matrix"]').click();
  await page.locator('.matrix-shell [data-edit-role="role-tier2"]').click();
  const roleEditor = page.locator("#roleDrawer");
  await expect(roleEditor).toContainText("Assignments and data sources");
  await expect(roleEditor).toContainText("Assignment targets:");
  await roleEditor.locator('[data-edit-assignment="as-tier2-global"]').click();
  dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Edit assignment" })).toBeVisible();
  await expect(dialog.getByText("Assignment targets (users and groups) · required", { exact: true })).toBeVisible();
  await expect(dialog.getByText("Device scopes and custom application scopes", { exact: true })).toBeVisible();
  await expect(dialog.getByText("Scope and import evidence", { exact: true })).toBeVisible();
  await expect(dialog.getByPlaceholder("Exact scope ID or reference")).toBeVisible();
  await expect(dialog).not.toContainText("Scope ID");
  await page.locator("#modalCancelBtn").click();
  await page.locator("#closeDrawerBtn").click();

  await page.locator('[data-view="graph"]').click();
  const migrationStatus = page.getByRole("region", { name: "Unified RBAC migration status" });
  await expect(migrationStatus).toBeVisible();
  await graph.getByRole("button", { name: "Migration plan", exact: true }).click();
  dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Guided Unified RBAC migration" })).toBeVisible();
  await expect(dialog.locator(".notice.warn").first()).toContainText("Read-only plan, no execution");
  await expect(dialog.getByText("Confirm assignments and scopes", { exact: true })).toBeVisible();
  await expect(dialog.getByText("Resolve assignment targets completely", { exact: true })).toBeVisible();
});

test("names the active view, tenant and application in the document title", async ({ browserName, page }) => {
  test.skip(browserName !== "chromium", "The page titles are checked once, specifically in Chromium.");
  await page.goto(appUrl);
  await expect(page).toHaveTitle("Access model · Contoso-Demo · Defender XDR");
  for (const [route, title] of [["matrix", "Roles × permissions"], ["access", "Effective access"], ["plan", "Change plan"], ["graph", "Relationship graph"], ["scopes", "Device scopes"], ["io", "Data import and output"], ["audit", "Versions and audit log"], ["manual", "User manual"]]) {
    await page.goto(`${appUrl}#/${route}`);
    await expect(page).toHaveTitle(`${title} · Contoso-Demo · Defender XDR`);
  }
});

import { expect, test } from "@playwright/test";
import { readFile } from "node:fs/promises";

const appUrl = "/dist/site/";

async function seedProject(page, change) {
  await page.addInitScript(() => Object.defineProperty(globalThis, "indexedDB", { value: undefined, configurable: true }));
  await page.goto(`${appUrl}#/io`);
  const downloaded = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const project = JSON.parse(await readFile(await (await downloaded).path(), "utf8")).project;
  change(project);
  await page.evaluate(value => {
    localStorage.clear();
    localStorage.setItem("defender-rbac-studio-v1", JSON.stringify(value));
  }, project);
  await page.goto(`${appUrl}#/access`);
  await page.reload();
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem("rbac-effective-access-e2e-cleared") === "yes") return;
    localStorage.clear();
    sessionStorage.setItem("rbac-effective-access-e2e-cleared", "yes");
  });
});

async function activateWithKeyboard(page, locator) {
  await locator.focus();
  await expect(locator).toBeFocused();
  await page.keyboard.press("Enter");
}

test("deep-links and navigates to an honest, explainable access path for Anna", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();

  await page.goto(`${appUrl}#/access`);

  await expect(page).toHaveURL(/\/dist\/site\/#\/access$/);
  await expect(page.getByRole("heading", { level: 1, name: "Effective access" })).toBeVisible();
  await expect(page.locator('[data-view="access"]')).toHaveAttribute("aria-current", "page");

  const annaResult = page.locator("#effectiveAccessResultTitle");
  await expect(annaResult).toHaveText("Anna Berger");
  const decision = page.locator(".effective-decision");
  await expect(decision).toContainText("Access path derivable, evidence incomplete");
  await expect(decision).toContainText("Local model · Memberships incomplete");

  const path = page.locator(".effective-path").filter({
    hasText: "SOC analysis · Tier 1 · Operations Europe · Tier 1"
  });
  await expect(path).toHaveCount(1);
  await expect(path).toContainText("Indirect through group membership");
  await expect(path).toContainText("Modeled");

  const chain = path.getByRole("list", { name: "Permission path" });
  const nodes = chain.getByRole("listitem");
  await expect(nodes).toHaveCount(4);
  await expect(nodes.nth(0)).toContainText("Assignment target");
  await expect(nodes.nth(0)).toContainText("Anna Berger");
  await expect(nodes.nth(1)).toContainText("Group path");
  await expect(nodes.nth(1)).toContainText("SG-XDR-SOC-Tier1");
  await expect(nodes.nth(1)).toContainText("provenance documented");
  await expect(nodes.nth(2)).toContainText("Assignment");
  await expect(nodes.nth(2)).toContainText("Operations Europe · Tier 1");
  await expect(nodes.nth(3)).toContainText("Role");
  await expect(nodes.nth(3)).toContainText("SOC analysis · Tier 1");

  await expect(path.getByRole("heading", { name: "Permissions and unknown actions" })).toBeVisible();
  await expect(path).toContainText("Security data basics");
  await expect(path).toContainText("Alerts");
  await expect(path.getByRole("heading", { name: "Scopes and device scope correlations" })).toBeVisible();
  await expect(path).toContainText("Microsoft Defender for Endpoint");
  await expect(path).toContainText("Workstations Europe");

  const statusFilter = page.getByLabel("Path status");
  await statusFilter.selectOption("inactive");
  await expect(page.locator(".effective-path")).toHaveCount(0);
  await expect(page.getByText("No path in the selected filter", { exact: true })).toBeVisible();
  await statusFilter.selectOption("effective");
  await expect(page.locator(".effective-path")).toHaveCount(1);

  const openGraph = page.getByRole("button", { name: "Open in relationship graph" });
  await activateWithKeyboard(page, openGraph);
  await expect(page).toHaveURL(/#\/graph$/);
  await expect(page.getByRole("heading", { level: 1, name: "Relationship graph" })).toBeVisible();
  await expect(page.locator("#rbacGraphSvg")).toHaveAttribute("aria-label", /SOC analysis · Tier 1/);

  await activateWithKeyboard(page, page.locator('[data-view="access"]'));
  await expect(page).toHaveURL(/#\/access$/);
  await expect(page.getByRole("heading", { level: 1, name: "Effective access" })).toBeVisible();
});

test("searches and switches assignment targets with the keyboard", async ({ page }) => {
  await page.goto(`${appUrl}#/access`);

  const search = page.getByLabel("Search assignment targets");
  await search.focus();
  await page.keyboard.type("David");
  await expect(page.locator("#effectivePrincipalCount")).toHaveText("1 result");

  const david = page.getByRole("option", { name: /David Klein/ });
  await expect(david).toBeVisible();
  await activateWithKeyboard(page, david);

  await expect(page.locator("#effectiveAccessResultTitle")).toBeFocused();
  await expect(page.locator("#effectiveAccessResultTitle")).toHaveText("David Klein");
  await expect(page.locator(".effective-path")).toContainText("SOC response · Tier 2 · Global response · Tier 2");
  await expect(page.locator(".effective-path")).toContainText("SG-XDR-SOC-Tier2");
  await expect(page.locator(".effective-decision")).toContainText("Memberships incomplete");
});

test("keeps the 320px access path semantic, keyboard-operable, and free of inner horizontal overflow", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 760 });
  await page.goto(appUrl);

  const accessNavigation = page.locator('[data-view="access"]');
  await activateWithKeyboard(page, accessNavigation);
  await expect(page).toHaveURL(/#\/access$/);
  await expect(page.getByRole("heading", { level: 1, name: "Effective access" })).toBeVisible();

  const chain = page.getByRole("list", { name: "Permission path" });
  await expect(chain).toBeVisible();
  await expect(chain.getByRole("listitem")).toHaveCount(4);
  const overflow = await page.evaluate(() => {
    const selectors = [
      "html",
      "#mainContent",
      ".effective-layout",
      ".effective-result",
      ".effective-path-list",
      ".effective-path",
      ".effective-path-body",
      ".effective-chain",
      ".effective-chain-node"
    ];
    return selectors.flatMap(selector => [...document.querySelectorAll(selector)].map(element => ({
      selector,
      clientWidth: element.clientWidth,
      scrollWidth: element.scrollWidth,
      overflow: element.scrollWidth - element.clientWidth
    }))).filter(item => item.overflow > 1);
  });
  expect(overflow).toEqual([]);

  const statusFilter = page.getByLabel("Path status");
  await statusFilter.focus();
  await expect(statusFilter).toBeFocused();
  await statusFilter.selectOption("indeterminate");
  await expect(page.getByLabel("Path status")).toHaveValue("indeterminate");
  await expect(page.getByText("No path in the selected filter", { exact: true })).toBeVisible();
  await page.getByLabel("Path status").selectOption("effective");
  await expect(page.getByLabel("Path status")).toHaveValue("effective");
  await expect(page.locator(".effective-path")).toHaveCount(1);

  const evidenceDetails = page.getByText("Show evidence, activity, and stable IDs", { exact: true });
  await activateWithKeyboard(page, evidenceDetails);
  await expect(page.locator(".effective-evidence").first()).toHaveAttribute("open", "");
});

test("pages all identity matches and keeps search results reachable by keyboard", async ({ page }) => {
  await seedProject(page, project => {
    project.principals = Array.from({ length: 123 }, (_, index) => ({
      id: `audit-${index}`, type: "user", displayName: `Audit Identity ${String(index).padStart(3, "0")}`
    }));
    project.roles = []; project.importedEntraRoles = []; project.deviceGroups = [];
    project.settings.effectiveAccessPrincipalId = "audit-0";
  });
  await expect(page.locator("#effectivePrincipalResults").getByRole("option")).toHaveCount(50);
  await expect(page.locator("#effectiveAccessPageStatus")).toHaveText("Page 1 of 3 · 1 to 50 of 123");
  await page.getByRole("button", { name: "Next assignment targets" }).click();
  await expect(page.locator("#effectiveAccessPageStatus")).toBeFocused();
  await expect(page.locator("#effectivePrincipalResults").getByRole("option")).toHaveCount(50);
  await page.getByRole("button", { name: "Next assignment targets" }).click();
  await expect(page.locator("#effectivePrincipalResults").getByRole("option")).toHaveCount(23);
  await expect(page.getByRole("option", { name: /Audit Identity 122/ })).toBeVisible();
  const search = page.getByLabel("Search assignment targets");
  await search.fill("Audit Identity 121");
  await expect(page.locator("#effectivePrincipalResults").getByRole("option")).toHaveCount(1);
  await expect(page.locator("#effectiveAccessPageStatus")).toHaveCount(0);
  await search.press("Tab");
  await expect(page.getByRole("option", { name: /Audit Identity 121/ })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.locator("#effectiveAccessResultTitle")).toHaveText("Audit Identity 121");
  await expect(page.locator("#effectiveAccessResultTitle")).toBeFocused();
  await search.fill("");
  await expect(page.locator("#effectivePrincipalResults").getByRole("option")).toHaveCount(50);
  await expect(page.locator("#effectiveAccessPageStatus")).toContainText("Page 1 of 3");
  for (const width of [320, 430, 760, 1280, 1600]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
  }
});

test("evaluates PIM at the current clock and never promotes stale or activation-unproven evidence", async ({ page }) => {
  await page.clock.install({ time: new Date("2026-10-09T12:00:00.000Z") });
  await seedProject(page, project => {
    project.meta.mode = "snapshot-readonly";
    project.sync = { mode: "file", status: "complete", lastUpdatedAt: "2026-10-09T11:00:00.000Z", trust: {
      schema: { status: "pass" }, semantics: { status: "pass" }, completeness: { status: "pass" }, freshness: { status: "pass", maxAgeMs: 86400000 }
    } };
    project.roles = [project.roles.find(role => role.id === "role-tier1")];
    project.importedEntraRoles = [];
    project.settings.effectiveAccessPrincipalId = "grp-soc-tier1";
    project.roles[0].assignments[0].validTo = "2026-10-09T11:30:00.000Z";
    project.roles[0].assignments[0].assignmentType = "pim-active";
  });
  await expect(page.getByText("Time basis and limits of the statement", { exact: true })).toBeVisible();
  await expect(page.locator(".effective-path")).toHaveAttribute("data-effective-effect", "inactive");
  await expect(page.locator(".effective-decision")).not.toContainText("Effective access confirmed");
  await page.getByText("Show evidence, activity, and stable IDs", { exact: true }).click();
  await expect(page.locator(".effective-evidence")).toContainText("Validity period expired");
  await page.clock.setFixedTime(new Date("2026-10-10T13:00:00.000Z"));
  await page.reload();
  await expect(page.locator("#dataFreshness")).toHaveAttribute("data-status", "stale");
  await expect(page.locator("#dataFreshness")).toContainText("Stale");
  await page.locator('[data-nav="graph"]').click();
  await expect(page.locator(".graph-detail").filter({ hasText: "Permissions in the path" })).toContainText("No time-active assignment in the captured model");
  await expect(page.locator(".graph-detail").filter({ hasText: "time-active in the model" })).toHaveCount(0);
});

test("pages many access paths of one identity without dropping them from the report", async ({ page }) => {
  await seedProject(page, project => {
    const role = project.roles.find(candidate => candidate.id === "role-tier1");
    const template = role.assignments[0];
    role.assignments = Array.from({ length: 60 }, (_, index) => ({ ...structuredClone(template), id: `${template.id}-page-${index}`, name: `Page test ${String(index).padStart(2, "0")}` }));
    project.roles = [role];
    project.importedEntraRoles = [];
    project.settings.effectiveAccessPrincipalId = "grp-soc-tier1";
    project.settings.effectiveAccessEffect = "all";
  });
  await expect(page.locator(".effective-path")).toHaveCount(25);
  await expect(page.locator("#effectivePathPageStatus")).toHaveText("Paths 1 to 25 of 60 · Page 1 of 3");
  await expect(page.locator(".effective-path-toolbar")).toContainText("60 of 60 paths visible");
  await page.getByRole("button", { name: "Next access paths" }).click();
  await expect(page.locator("#effectivePathPageStatus")).toBeFocused();
  await expect(page.locator("#effectivePathPageStatus")).toHaveText("Paths 26 to 50 of 60 · Page 2 of 3");
  await page.getByRole("button", { name: "Next access paths" }).click();
  await expect(page.locator(".effective-path")).toHaveCount(10);
  await expect(page.getByRole("button", { name: "Next access paths" })).toBeDisabled();
  await page.locator("#effectiveAccessEffect").selectOption("inactive");
  await expect(page.locator("#effectivePathPageStatus")).toHaveCount(0);
  await page.locator("#effectiveAccessEffect").selectOption("all");
  await expect(page.locator("#effectivePathPageStatus")).toContainText("Page 1 of 3");
  for (const width of [320, 1280]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
  }
});

test("wraps the result column by its own width so no label breaks mid-word beside the identity list", async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 900 });
  await page.goto(`${appUrl}#/access`);
  await expect(page.locator(".effective-decision")).toBeVisible();
  const resultWidth = await page.locator(".effective-result").evaluate(element => element.getBoundingClientRect().width);
  expect(resultWidth).toBeLessThanOrEqual(640);
  const decisionCopyWidth = await page.locator(".effective-decision > div").first().evaluate(element => element.getBoundingClientRect().width);
  expect(decisionCopyWidth).toBeGreaterThan(resultWidth * 0.6);
  expect(await page.locator(".effective-chain").evaluate(element => getComputedStyle(element).gridTemplateColumns.split(" ").length)).toBe(1);
  expect(await page.locator(".effective-path-grid").first().evaluate(element => getComputedStyle(element).gridTemplateColumns.split(" ").length)).toBe(1);
  // The narrower sidebar wraps labels instead of scrolling sideways; counts stay inline.
  expect(await page.locator(".sidebar").evaluate(element => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(1);
  expect(await page.locator(".nav-btn .count").first().evaluate(element => getComputedStyle(element).position)).toBe("static");
  await page.setViewportSize({ width: 1600, height: 900 });
  expect(await page.locator(".effective-chain").evaluate(element => getComputedStyle(element).gridTemplateColumns.split(" ").length)).toBe(4);
});

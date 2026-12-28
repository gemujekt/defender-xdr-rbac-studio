import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";
const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const demoFile = name => join(projectRoot, "demo-data", name);

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.getByRole("button", { name: "Start editing mode" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Activate editing" }).click();
  await expect(page.getByRole("button", { name: "Save draft" })).toBeVisible();
}

async function saveDraft(page) {
  await page.getByRole("button", { name: "Save draft" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Save changes?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden({ timeout: 20_000 });
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
});

for (const [name, contractCopy] of [
  ["01-nordlicht-werke-demo-project.json", "01-nordlicht-werke-demo-project.json"],
  ["03-nordlicht-werke-graph-bundle.json", "03-nordlicht-werke-graph-bundle.json"],
  ["04-nordlicht-werke-portal-export.csv", "04-nordlicht-werke-portal-export.csv"]
]) {
  test(`opens the guided review for ${name}`, async ({ page }) => {
    await enterEditMode(page);
    await page.locator("#fileInput").setInputFiles(demoFile(name));

    const review = page.getByRole("dialog");
    if(name.includes("graph-bundle")){
      await expect(review.getByRole("heading", { name: "Prepare data import" })).toBeVisible();
      await expect(review.locator('[data-recovery-action]')).not.toHaveCount(0);
      await review.getByRole("button", { name: "Apply corrections and continue" }).click();
    }
    await expect(review.getByRole("heading", { name: "Review data import" })).toBeVisible();
    await expect(review).toContainText(contractCopy);
    await expect(review).toContainText("Data trust");
    await expect(review).toContainText("No deletion authority");
    if (name.endsWith(".csv")) {
      for (const dimension of [
        "Schema",
        "Semantics",
        "Authenticity and integrity",
        "Completeness",
        "Deletion authority",
        "Freshness"
      ]) await expect(review.getByText(dimension, { exact: true })).toBeVisible();
      // A CSV states neither its capture time nor whether it is complete.
      await expect(review.getByText("Confirmed", { exact: true })).toHaveCount(2);
      await expect(review.getByText("Unchecked", { exact: true })).toHaveCount(2);
      await expect(review.getByText("Not applicable", { exact: true })).toHaveCount(1);
      await expect(review.getByText("Not met", { exact: true })).toHaveCount(1);
    }
    await expect(review.getByRole("button", { name: "Apply to draft" })).toBeVisible();
  });
}

test("applies and saves the complete live-demo project", async ({ page }) => {
  await enterEditMode(page);
  await page.locator('[data-view="audit"]').click();
  await page.locator('[data-action="clean-start"]').click();
  const cleanStart = page.getByRole("dialog");
  await expect(cleanStart.getByRole("heading", { name: "Start empty project?" })).toBeVisible();
  await cleanStart.getByLabel("New project name").fill("Nordlicht Werke, live demo");
  await cleanStart.getByLabel("Tenant ID (optional)").fill("10000000-0000-4000-8000-000000000001");
  await cleanStart.locator("#cleanStartConfirm").check();
  await cleanStart.getByRole("button", { name: "Create empty draft" }).click();
  await expect(cleanStart).toBeHidden();
  await page.locator('[data-view="io"]').click();
  await page.locator("#fileInput").setInputFiles(demoFile("01-nordlicht-werke-demo-project.json"));

  const review = page.getByRole("dialog");
  await expect(review.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(review.getByRole("button", { name: "Apply to draft" })).toBeEnabled();
  await review.getByRole("button", { name: "Apply to draft" }).click();
  await expect(review).toBeHidden({ timeout: 20_000 });
  await expect(page.locator("#tenantName")).toHaveText("Nordlicht Werke, live demo");
  await expect(page.locator("#roleCountNav")).toHaveText("31");
  await expect(page.locator("#scopeCountNav")).toHaveText("5");

  await saveDraft(page);
  await page.locator('[data-view="overview"]').click();
  await expect(page.getByText("Advanced remote response without base permission", { exact: true }).first()).toBeVisible();
  await page.locator('[data-view="access"]').click();
  await expect(page.locator("#effectiveAccessResultTitle")).toHaveText("Jonas Weber");
});

test("opens the valid tenant snapshot as a read-only runtime review", async ({ page }) => {
  await page.locator("#refreshInput").setInputFiles(demoFile("02-nordlicht-werke-valid-tenant-snapshot.json"));

  const review = page.getByRole("dialog");
  await expect(review.getByRole("heading", { name: "Review data state update" })).toBeVisible();
  await expect(review).toContainText("02-nordlicht-werke-valid-tenant-snapshot.json");
  await expect(review).toContainText("Data trust");
  await expect(review).toContainText("No deletion authority");
  await expect(review.getByRole("button", { name: "Update data state" })).toBeVisible();
});

test("opens controlled recovery for an integrity-valid snapshot with an unresolved semantic reference", async ({ page }) => {
  await enterEditMode(page);
  await page.locator("#fileInput").setInputFiles(demoFile("90-invalid-semantic-unresolved-assignment.json"));

  const recovery = page.getByRole("dialog");
  await expect(recovery.getByRole("heading", { name: "Prepare data import" })).toBeVisible();
  await expect(recovery).toContainText("49000000-0000-4000-8000-000000009999");
  await expect(recovery.locator('[data-recovery-principal]')).toHaveCount(1);
  await expect(recovery).toContainText("Reviewed original");
  await recovery.getByRole("button", { name: "Apply corrections and continue" }).click();
  await expect(recovery.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(recovery.getByText("With repairs", { exact: true })).toBeVisible();
  await expect(recovery.getByText("Original checksum matches, not signed", { exact: true })).toBeVisible();
});

test("maps Entra roles, PIM instances, memberships and device evidence of the extended snapshot", async ({ page }) => {
  await page.locator("#refreshInput").setInputFiles(demoFile("05-nordlicht-werke-extended-tenant-snapshot.json"));

  const review = page.getByRole("dialog");
  await expect(review.getByRole("heading", { name: "Review data state update" })).toBeVisible();
  await expect(review).toContainText("05-nordlicht-werke-extended-tenant-snapshot.json");
  await review.getByRole("button", { name: "Update data state" }).click();
  await expect(review).toBeHidden({ timeout: 20_000 });

  // Device groups observed through the machine inventory must survive the
  // mapping; before the dedicated mapper they were dropped by a name filter.
  // The scopes view keeps a semantic alternative for narrow viewports, so the
  // assertion has to target the rendering a desktop user actually sees.
  await page.locator('[data-view="scopes"]').click();
  const visibleText = (label, exact = true) => page.locator("#mainContent").getByText(label, { exact }).filter({ visible: true }).first();
  await expect(visibleText("Workstations Germany")).toBeVisible();
  await expect(visibleText("Tier 0 systems")).toBeVisible();

  // Imported Entra roles merge into the local catalog through their template
  // id and stay marked as observed evidence instead of silently replacing it.
  await page.locator('[data-view="entra"]').click();
  const entra = page.locator("#mainContent");
  await expect(entra.getByText("194ae4cb-b126-40b2-bd5b-6091b380977d", { exact: true })).toBeVisible();
  await expect(entra.getByText("5d6b6bb7-de71-4623-b4af-96380a352509", { exact: true })).toBeVisible();
  await expect(entra.getByText("Imported from Microsoft Graph")).toHaveCount(2);

  // A PIM-eligible assignment is evidence of eligibility, never of active
  // access, so the effective-access explorer must report it as inactive.
  await page.locator('[data-view="access"]').click();
  await page.locator("#effectiveAccessSearch").fill("Jonas Weber");
  // The search is debounced and re-renders the list, so wait for the settled
  // result count before clicking to avoid hitting a replaced node.
  await expect(page.locator("#effectivePrincipalCount")).toHaveText("1 result");
  const jonas = page.locator("[data-effective-principal]").filter({ hasText: "Jonas Weber" });
  await expect(jonas).toHaveCount(1);
  await jonas.click();
  await expect(page.locator("#effectiveAccessResultTitle")).toHaveText("Jonas Weber");
  await page.locator("#effectiveAccessEffect").selectOption("inactive");
  await expect(page.locator("#mainContent")).toContainText("Inactive");
});

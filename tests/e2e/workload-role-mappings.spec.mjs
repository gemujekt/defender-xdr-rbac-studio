import AxeBuilder from "@axe-core/playwright";
import { waitForSettledUi } from "./settled-ui.mjs";
import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="entra"]').first().click();
});

test("lists the published workload role mappings and filters them with the role search", async ({ page }) => {
  const sections = page.locator("[data-workload-section]");
  await expect(sections).toHaveCount(7);
  await expect(page.locator("[data-workload-role]")).toHaveCount(67);

  await page.locator("#entraSearch").fill("MDI viewer");
  const identity = page.locator('[data-workload-section="Microsoft Defender for Identity"]');
  await expect(identity).toBeVisible();
  await expect(identity).toHaveAttribute("open", "");
  await expect(page.locator("[data-workload-role]:visible")).toHaveCount(1);
  const row = identity.locator("[data-workload-role]:visible");
  await expect(row).toContainText("Security data basics (read)");
  await expect(row).toContainText("Core security settings (read)");
  await expect(row).toContainText("System settings (read)");
  await expect(page.locator('[data-workload-section="SaaS Security"]')).toBeHidden();
});

test("marks workload permissions without a Unified RBAC equivalent and stays accessible", async ({ page }) => {
  const endpoint = page.locator("[data-workload-section]").first();
  await endpoint.locator("summary").click();
  const intune = endpoint.locator("[data-workload-role]", { hasText: "Microsoft Intune" });
  await expect(intune).toContainText("No Unified RBAC equivalent");
  await expect(intune).toContainText("managed in the Microsoft Intune admin center");
  await waitForSettledUi(page);
  const results = await new AxeBuilder({ page }).include(".workload-mappings").analyze();
  expect(results.violations).toEqual([]);
});

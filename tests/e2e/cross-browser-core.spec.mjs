import { readFile } from "node:fs/promises";

import AxeBuilder from "@axe-core/playwright";
import { waitForSettledUi } from "./settled-ui.mjs";
import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test("keeps the persisted core journey portable across browser engines", async ({ browserName, page }) => {
  const pageErrors = [];
  page.on("pageerror", error => pageErrors.push(error.message));

  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();
  await expect(page.locator("#contextBadge")).toHaveAttribute("data-context", "demo");
  expect(await page.evaluate(() => typeof indexedDB?.open === "function")).toBe(true);

  await page.getByRole("button", { name: "Start editing mode" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Activate editing" }).click();

  await page.locator("#tenantSettingsBtn").click();
  await page.locator("#projectTenantName").fill(`${browserName} core path`);
  await page.locator("#modalConfirmBtn").click();
  await page.getByRole("button", { name: "Save draft" }).click();
  await expect(dialog.getByRole("heading", { name: "Save changes?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Save changes" }).click();

  await expect(page.locator("#contextBadge")).toHaveAttribute("data-context", "local");
  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect(page.locator("#tenantName")).toHaveText(`${browserName} core path`);
  await expect(page.locator("#contextBadge")).toHaveAttribute("data-context", "local");

  await page.locator('[data-view="io"]').click();
  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const download = await downloadPromise;
  const downloadedPath = await download.path();
  expect(downloadedPath).toBeTruthy();
  const exportedEnvelope = JSON.parse(await readFile(downloadedPath, "utf8"));
  expect(exportedEnvelope.kind).toBe("defender-rbac-project");
  expect(exportedEnvelope.project.meta.contextKind).toBe("local");
  expect(exportedEnvelope.project.meta.tenantName).toBe(`${browserName} core path`);

  await page.setViewportSize({ width: 320, height: 800 });
  await page.goto(`${appUrl}#/scopes`);
  await expect(page.getByRole("heading", { level: 1, name: "Device scopes" })).toBeVisible();
  await expect(page.locator('[aria-label="Prioritized device scopes as mobile cards"]')).toBeVisible();
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(1);

  await waitForSettledUi(page);
  const axeResult = await new AxeBuilder({ page }).analyze();
  const highImpactViolations = axeResult.violations
    .filter(violation => ["serious", "critical"].includes(violation.impact))
    .map(violation => ({
      id: violation.id,
      impact: violation.impact,
      nodes: violation.nodes.map(node => ({
        html: node.html,
        target: node.target,
        summary: node.failureSummary
      }))
    }));
  expect(highImpactViolations).toEqual([]);
  expect(pageErrors).toEqual([]);
});

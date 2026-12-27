import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
});

async function enterEditMode(page) {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
}

async function setColor(page, selector, value) {
  await page.locator(selector).evaluate((input, next) => {
    input.value = next;
    input.dispatchEvent(new Event("input", { bubbles: true }));
  }, value);
}

async function tokenContrastReport(page) {
  return page.evaluate(() => {
    const styles = getComputedStyle(document.documentElement);
    const rgb = value => {
      const match = value.trim().match(/^#([0-9a-f]{6})$/i);
      if (!match) throw new Error(`Expected computed hex token, received ${value}`);
      return [0, 2, 4].map(index => Number.parseInt(match[1].slice(index, index + 2), 16));
    };
    const luminance = value => rgb(value).map(channel => channel / 255).map(channel => (
      channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4
    )).reduce((sum, channel, index) => sum + channel * [0.2126, 0.7152, 0.0722][index], 0);
    const contrast = (left, right) => {
      const values = [luminance(left), luminance(right)].sort((a, b) => b - a);
      return (values[0] + 0.05) / (values[1] + 0.05);
    };
    const token = name => styles.getPropertyValue(name).trim();
    return {
      actionOn: contrast(token("--action"), token("--action-on")),
      actionSoftText: contrast(token("--action-soft"), token("--action-text")),
      interactionOn: contrast(token("--interaction"), token("--interaction-on")),
      interactionSoftText: contrast(token("--interaction-soft"), token("--interaction-text")),
      interactionFocus: contrast(token("--interaction"), token("--surface-2"))
    };
  });
}

test("rejects adversarial custom colors inline and keeps every derived brand token contrast-safe", async ({ page }) => {
  await enterEditMode(page);
  await page.locator('[data-view="io"]').click();
  await page.locator('[data-action="open-appearance"]').click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Configure appearance" })).toBeVisible();

  await setColor(page, "#appearanceLightAction", "#ffffff");
  await setColor(page, "#appearanceLightInteraction", "#ffffff");
  await setColor(page, "#appearanceDarkAction", "#000000");
  await setColor(page, "#appearanceDarkInteraction", "#000000");
  await page.locator("#modalConfirmBtn").click();

  for (const selector of ["#appearanceLightAction", "#appearanceLightInteraction", "#appearanceDarkAction", "#appearanceDarkInteraction"]) {
    await expect(page.locator(selector)).toHaveAttribute("aria-invalid", "true");
    await expect.poll(async () => page.locator(selector).getAttribute("aria-describedby")).not.toBeNull();
  }
  await expect(page.locator("#appearanceLightAction")).toBeFocused();
  await expect(dialog).toContainText("does not meet WCAG AA (4.5:1) on all surfaces used");
  await expect(dialog).toContainText("does not provide enough contrast (at least 3:1)");

  await setColor(page, "#appearanceLightAction", "#245846");
  await setColor(page, "#appearanceLightInteraction", "#0f6cbd");
  await setColor(page, "#appearanceDarkAction", "#7bc8a3");
  await setColor(page, "#appearanceDarkInteraction", "#60a5fa");
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  let report = await tokenContrastReport(page);
  expect(report.actionOn).toBeGreaterThanOrEqual(4.5);
  expect(report.actionSoftText).toBeGreaterThanOrEqual(4.5);
  expect(report.interactionOn).toBeGreaterThanOrEqual(4.5);
  expect(report.interactionSoftText).toBeGreaterThanOrEqual(4.5);
  expect(report.interactionFocus).toBeGreaterThanOrEqual(3);

  await page.locator("#themeBtn").click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  report = await tokenContrastReport(page);
  expect(report.actionOn).toBeGreaterThanOrEqual(4.5);
  expect(report.actionSoftText).toBeGreaterThanOrEqual(4.5);
  expect(report.interactionOn).toBeGreaterThanOrEqual(4.5);
  expect(report.interactionSoftText).toBeGreaterThanOrEqual(4.5);
  expect(report.interactionFocus).toBeGreaterThanOrEqual(3);
});

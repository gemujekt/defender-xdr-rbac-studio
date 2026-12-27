import { expect, test } from "@playwright/test";

import { verifyAnswers } from "./support/access-answers.mjs";

// More random tenants on request, for example DEFENDER_REFERENCE_SEEDS=1,2,3.
const seeds = (process.env.DEFENDER_REFERENCE_SEEDS ?? "4").split(",").map(Number);

for (const seed of seeds) {
  test(`every answer about access matches the independent reference, tenant ${seed}`, async ({ page }) => {
    test.setTimeout(180_000);
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.goto("/dist/site/");
    await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();
    const { comparisons, problems } = await verifyAnswers(page, seed);
    expect(problems).toEqual([]);
    expect(errors).toEqual([]);
    comparisons.forEach(count => expect(count).toBeGreaterThan(30));
  });
}

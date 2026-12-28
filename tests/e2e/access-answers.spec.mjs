import { expect, test } from "@playwright/test";

import { verifyAnswers, verifyLostEvidence, verifyModel, verifyOldState, verifyUnreadGroup, verifyWithoutPim } from "./support/access-answers.mjs";

// More random tenants on request, for example DEFENDER_REFERENCE_SEEDS=1,2,3.
const seeds = (process.env.DEFENDER_REFERENCE_SEEDS ?? "4").split(",").map(Number);

for (const seed of seeds) for (const [name, verify] of [["tenant", verifyAnswers], ["local model", verifyModel], ["without a license for PIM", verifyWithoutPim], ["captured three days ago", verifyOldState],
  ["one group could not be read", verifyUnreadGroup], ["members of a group only in the earlier state", verifyLostEvidence]]) {
  test(`every answer about access matches the independent reference, ${name} ${seed}`, async ({ page }) => {
    test.setTimeout(180_000);
    const errors = [];
    page.on("pageerror", error => errors.push(error.message));
    await page.goto("/dist/site/");
    await expect(page.getByRole("heading", { level: 1, name: "Access model" })).toBeVisible();
    const { comparisons, problems } = await verify(page, seed);
    expect(problems).toEqual([]);
    expect(errors).toEqual([]);
    comparisons.forEach(count => expect(count).toBeGreaterThan(30));
  });
}

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

const findingWorklistRegion = page => page.getByRole("region", { name: "Findings worklist" });

const cardWithHeading = (page, name) => page.locator("article").filter({
  has: page.getByRole("heading", { name, exact: true })
});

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
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("button", { name: "Start editing mode" })).toBeVisible();
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem("rbac-assurance-e2e-storage-cleared") === "yes") return;
    localStorage.clear();
    sessionStorage.setItem("rbac-assurance-e2e-storage-cleared", "yes");
  });
});

test("shows built-in and Community findings in one origin-transparent stable worklist", async ({ page }) => {
  await page.goto(appUrl);

  const worklist = findingWorklistRegion(page);
  await expect(worklist).toBeVisible();
  await expect(page.getByRole("heading", { name: "Findings worklist", exact: true })).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "Community Assurance", exact: true })).toHaveCount(0);
  await expect(worklist).toContainText(/\d+ built-in, \d+ from the community; sorted by severity and decision status\./);

  const builtInFinding = worklist.locator('[data-finding-origin="built-in-analysis"]').first();
  await expect(builtInFinding).toBeVisible();
  await expect(builtInFinding).toContainText("Built-in");
  await expect(builtInFinding).toContainText("Built-in analysis, rule");
  await expect(builtInFinding).toContainText("Affected objects: 1 object");
  await expect(builtInFinding).toContainText(/\d+ evidence items?/);
  await expect.poll(() => builtInFinding.getAttribute("data-finding-id")).toMatch(/^built-in\//);

  const communityFinding = worklist.locator('[data-finding-origin="community-policy-pack"]').first();
  await expect(communityFinding).toBeVisible();
  await expect(communityFinding.getByRole("button", { name: "Details", exact: true })).toBeVisible();
  await expect(communityFinding).toContainText("Community policy pack");
  await expect.poll(() => communityFinding.getAttribute("data-finding-id")).toMatch(
    /^community-policy\/studio\.community\.baseline@1\.0\.0\//
  );

  await page.locator('[data-view="io"]').click();
  const policyPacks = cardWithHeading(page, "Community policy packs");
  await expect(policyPacks).toContainText("Baseline policy pack for access assurance");
  await expect(policyPacks).toContainText("studio.community.baseline @ 1.0.0");
  await expect(policyPacks.getByText("Built-in", { exact: true })).toBeVisible();
});

test("keeps edit activation in the global header and details read-only", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();

  await expect(page.getByRole("button", { name: "Start editing mode" })).toHaveCount(1);
  for (const view of ["matrix", "graph", "scopes", "entra", "io", "audit"]) {
    await page.locator(`[data-view="${view}"]`).click();
    await expect(page.locator('main [data-action="enter-edit-mode"]')).toHaveCount(0);
  }

  await page.locator('[data-view="matrix"]').click();
  await page.locator("[data-edit-role]").first().click();
  let dialog = page.getByRole("dialog");
  await expect(dialog.getByText(/Activate editing mode|Activate editing/)).toHaveCount(0);
  await dialog.getByRole("button", { name: "Close", exact: true }).click();

  await page.locator('[data-grant-action="detail"][data-permission]').first().click();
  dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Permission ID", { exact: true })).toBeVisible();
  await expect(dialog.getByText("Role ID", { exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Close", exact: true }).click();

  await page.locator('[data-view="overview"]').click();
  await page.locator('[data-finding-origin="community-policy-pack"]').first().getByRole("button", { name: "Details" }).click();
  dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Finding identifier", { exact: true })).toBeVisible();
  await expect(dialog.getByText(/Activate editing mode|Activate editing/)).toHaveCount(0);
  await dialog.getByRole("button", { name: "Close", exact: true }).click();
});

test("completes a finding review from triage through exception, re-review, and remediation", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();

  const finding = findingWorklistRegion(page).locator('[data-finding-origin="community-policy-pack"]').first();
  await expect(finding).toBeVisible();
  const findingId = await finding.getAttribute("data-finding-id");
  const findingTitle = (await finding.locator(".overview-finding-title").textContent())?.trim();
  expect(findingId).toBeTruthy();
  expect(findingTitle).toBeTruthy();
  const findingById = () => findingWorklistRegion(page).locator(`[data-finding-id="${findingId}"]`);
  const dueDate = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  const expiryDate = new Date(Date.now() + 60 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);

  await enterEditMode(page);
  await findingById().getByRole("button", { name: "Decide", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Decide on finding" })).toBeVisible();
  await expect(dialog.getByLabel("Action")).toHaveValue("triage");
  await dialog.getByLabel("Reviewer identity ID").fill("e2e-actor");
  await dialog.getByLabel("ID of the responsible person or group").fill("e2e-owner");
  await dialog.getByLabel("Display name of the responsible person or group").fill("E2E Assurance Owner");
  await dialog.getByLabel("Decision and rationale").fill("Triaged on the merits in the E2E workflow.");
  await dialog.getByRole("button", { name: "Save review record" }).click();
  await expect(dialog).toBeHidden();
  await expect(findingById().getByText("Provisionally triaged", { exact: true })).toBeVisible();

  await findingById().getByRole("button", { name: "Decide", exact: true }).click();
  await dialog.getByLabel("Action").selectOption("grant-exception");
  await dialog.getByLabel("Reviewer identity ID").fill("e2e-exception-actor");
  await dialog.getByLabel("ID of the responsible person or group").fill("e2e-owner");
  await dialog.getByLabel("Display name of the responsible person or group").fill("E2E Assurance Owner");
  await dialog.getByLabel("Decision and rationale").fill("Time-limited exception until the controlled follow-up review.");

  const evidence = dialog.getByLabel("Evidence note");
  await dialog.getByRole("button", { name: "Save review record" }).click();
  await expect(evidence).toHaveAttribute("aria-invalid", "true");
  await expect(evidence).toBeFocused();
  await expect(dialog.locator(".field-error")).toContainText("This action requires evidence.");

  await evidence.fill("Ticket E2E-421 and snapshot e2e-exception-baseline.json");
  await dialog.getByLabel("Next review no later than").fill(dueDate);
  await dialog.getByLabel("Exception ends").fill(expiryDate);
  await dialog.getByLabel("Exception reason").fill("A dependent platform change requires a time-limited maintenance window.");
  await dialog.getByRole("button", { name: "Save review record" }).click();
  await expect(dialog).toBeHidden();
  await expect(findingById().getByText("Exception", { exact: true })).toBeVisible();

  await page.locator('[data-view="audit"]').click();
  let reviews = cardWithHeading(page, "Review decisions");
  const exceptionReview = reviews.locator(`[data-audit-finding-review="${findingId}"]`);
  await expect(exceptionReview).toContainText("Exception");
  await expect(exceptionReview).toContainText("next review");
  await expect(exceptionReview).toContainText("exception ends");

  await page.locator('[data-view="overview"]').click();
  await findingById().getByRole("button", { name: "Decide", exact: true }).click();
  await expect(dialog.getByLabel("Action")).toHaveValue("re-review");
  await expect(dialog.getByLabel("Action").locator("option")).toHaveCount(1);
  await dialog.getByLabel("Reviewer identity ID").fill("e2e-rereview-actor");
  await dialog.getByLabel("ID of the responsible person or group").fill("e2e-owner");
  await dialog.getByLabel("Display name of the responsible person or group").fill("E2E Assurance Owner");
  await dialog.getByLabel("Decision and rationale").fill("Exception re-assessed on time; the finding returns to triage.");
  await dialog.getByLabel("Evidence note").fill("Re-review record E2E-421-R1");
  await dialog.getByRole("button", { name: "Save review record" }).click();
  await expect(dialog).toBeHidden();
  await expect(findingById().getByText("Provisionally triaged", { exact: true })).toBeVisible();

  await findingById().getByRole("button", { name: "Decide", exact: true }).click();
  await dialog.getByLabel("Action").selectOption("remediate");
  await dialog.getByLabel("Reviewer identity ID").fill("e2e-remediation-actor");
  await dialog.getByLabel("ID of the responsible person or group").fill("e2e-owner");
  await dialog.getByLabel("Display name of the responsible person or group").fill("E2E Assurance Owner");
  await dialog.getByLabel("Decision and rationale").fill("Root cause fixed and effectiveness of the measure demonstrated.");
  await dialog.getByLabel("Evidence note").fill("Remediation evidence E2E-421-FINAL");
  await dialog.getByRole("button", { name: "Save review record" }).click();
  await expect(dialog).toBeHidden();
  await expect(findingById().getByText("Remediated", { exact: true })).toBeVisible();

  await saveDraft(page);
  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  await expect(page.locator("[data-north-star-metric]")).toContainText("Completions recorded");
  await expect(page.locator("[data-north-star-completed]")).toHaveText("2");
  await expect(page.locator("[data-north-star-rate]")).toContainText("2 completed reviews for this local project");
  await page.locator('[data-view="audit"]').click();
  await expect(page.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();

  reviews = cardWithHeading(page, "Review decisions");
  await expect(reviews).toContainText(findingTitle);
  await expect(reviews.getByText("Remediated", { exact: true })).toBeVisible();

  const audit = cardWithHeading(page, "Change log");
  await expect(audit.getByText("Review decision confirmed", { exact: true })).toHaveCount(4);
  await expect(audit).toContainText(`Triage provisionally: ${findingId}`);
  await expect(audit).toContainText(`Time-limited exception: ${findingId}`);
  await expect(audit).toContainText(`Check again: ${findingId}`);
  await expect(audit).toContainText(`Confirm as remediated: ${findingId}`);

  const persistedReview = reviews.locator(`[data-audit-finding-review="${findingId}"]`);
  await persistedReview.getByRole("button", { name: "Open details" }).click();
  await expect(dialog.getByText("Remediation evidence E2E-421-FINAL", { exact: true })).toBeVisible();
  await expect(dialog.locator(".detail-row").filter({ hasText: "review records" })).toContainText("4");
});

test("installs a valid policy pack through the dedicated file input", async ({ page }) => {
  const policyPack = {
    kind: "defender-rbac-community-policy-pack",
    schemaVersion: "1.0.0",
    id: "community.e2e.assurance",
    version: "1.0.0",
    name: "E2E Assurance Pack",
    description: "A deterministic policy pack installed by the browser E2E workflow.",
    publisher: { name: "E2E Community" },
    rules: [
      {
        id: "group-principal-review",
        title: "Group principal review",
        severity: "info",
        target: "principals",
        condition: { path: "/type", operator: "equals", value: "group" },
        message: "The group principal is included in the E2E assurance review.",
        recommendation: "Retain a documented owner for the group.",
        evidencePaths: ["/displayName", "/type"],
        tags: ["e2e", "community"]
      }
    ]
  };

  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await enterEditMode(page);
  await page.locator('[data-view="io"]').click();

  await page.locator("#policyPackInput").setInputFiles({
    name: "e2e-assurance-policy-pack.json",
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(policyPack))
  });

  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Install policy pack?" })).toBeVisible();
  await expect(dialog).toContainText("community.e2e.assurance@1.0.0");
  await dialog.getByRole("button", { name: "Install policy pack" }).click();
  await expect(dialog).toBeHidden();

  let policyPacks = cardWithHeading(page, "Community policy packs");
  await expect(policyPacks).toContainText("E2E Assurance Pack");
  await expect(policyPacks).toContainText("community.e2e.assurance @ 1.0.0");
  await expect(policyPacks.getByText("Community", { exact: true })).toBeVisible();

  await saveDraft(page);
  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
  policyPacks = cardWithHeading(page, "Community policy packs");
  await expect(policyPacks).toContainText("E2E Assurance Pack");
  await expect(policyPacks).toContainText("community.e2e.assurance @ 1.0.0");
});

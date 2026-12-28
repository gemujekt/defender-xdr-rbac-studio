import { readFile } from "node:fs/promises";

import AxeBuilder from "@axe-core/playwright";
import { waitForSettledUi } from "./settled-ui.mjs";
import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

const workflow = page => page.locator("[data-core-workflow]");
const workflowStep = (page, id) => workflow(page).locator(`[data-workflow-step="${id}"]`);

async function expectNoHighImpactAxeViolations(page, state) {
  await waitForSettledUi(page);
  const result = await new AxeBuilder({ page }).analyze();
  const failures = result.violations
    .filter(item => ["serious", "critical"].includes(item.impact))
    .map(item => ({
      state,
      id: item.id,
      impact: item.impact,
      selectors: item.nodes.map(node => node.target.join(" "))
    }));
  expect(failures, `${state} must have no serious or critical axe violations`).toEqual([]);
}

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.getByRole("button", { name: "Start editing mode" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Activate editing" }).click();
  await expect(page.getByRole("button", { name: "Save draft" })).toBeVisible();
}

async function attestFinding(page, findingId, { action, actor, decision, evidence = "" }) {
  const finding = page.locator(`[data-finding-id="${findingId}"]`);
  await finding.getByRole("button", { name: "Decide", exact: true }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Decide on finding" })).toBeVisible();
  await dialog.getByLabel("Action").selectOption(action);
  await dialog.getByLabel("Reviewer identity ID").fill(actor);
  await dialog.getByLabel("ID of the responsible person or group").fill("guided-workflow-owner");
  await dialog.getByLabel("Display name of the responsible person or group").fill("Responsible person in the guided workflow");
  await dialog.getByLabel("Decision and rationale").fill(decision);
  if (evidence) await dialog.getByLabel("Evidence note").fill(evidence);
  await dialog.getByRole("button", { name: "Save review record" }).click();
  await expect(dialog).toBeHidden();
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
});

test("guides one continuous local journey through all six assurance phases", async ({ page }) => {
  test.setTimeout(60_000);
  await page.goto(appUrl);

  await expect(workflow(page)).toBeVisible();
  await expect(workflow(page).getByRole("listitem")).toHaveCount(6);
  await expect(workflow(page)).toContainText("Microsoft write access: 0");
  await expect(workflowStep(page, "import")).toHaveAttribute("data-workflow-status", /Data available|Demo model available/u);
  await expect(workflowStep(page, "trust")).toHaveAttribute("data-workflow-status", "Not evidenced");
  await expect(workflowStep(page, "access")).toHaveAttribute("data-workflow-status", "Ready to explain");
  await expect(workflowStep(page, "scenario")).toHaveAttribute("data-workflow-status", "Not started yet");
  await expect(workflowStep(page, "evidence")).toContainText("unsigned evidence bundle bound to checksums");

  // 1 · Import / Sync: start in the workflow, then round-trip the current
  // deterministic project through the real browser import review.
  await workflowStep(page, "import").getByRole("button", { name: /Open data/u }).click();
  await expect(page).toHaveURL(/#\/io$/u);
  await expect(page.getByRole("heading", { level: 1, name: "Data import and output" })).toBeVisible();
  const projectDownloadPromise = page.waitForEvent("download");
  await page.locator('[data-action="export-json"]').click();
  const projectDownload = await projectDownloadPromise;
  const projectPath = await projectDownload.path();
  expect(projectPath).toBeTruthy();
  expect(JSON.parse(await readFile(projectPath, "utf8"))).toMatchObject({ kind: "defender-rbac-project" });

  await enterEditMode(page);
  await page.locator("#fileInput").setInputFiles(projectPath);
  let dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Review data import" })).toBeVisible();
  await expect(dialog).toContainText("Data trust");
  await dialog.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();

  await page.locator('[data-view="overview"]').click();
  await expect(workflowStep(page, "import")).toHaveAttribute("data-workflow-status", "Not confirmed");

  // 2 · Data trust: the workflow opens the real six-dimension Evidence Health
  // surface and reports the project import as constrained, never authoritative.
  const trustStep = workflowStep(page, "trust");
  await expect(trustStep).toHaveAttribute("data-workflow-status", /^\d\/6 confirmed$/u);
  await trustStep.getByRole("button", { name: /Trust details/u }).click();
  await expect(page.getByRole("heading", { name: "Evidence quality", exact: true })).toBeFocused();
  await expect(page.locator("[data-evidence-dimension]")).toHaveCount(6);

  // 3 · Explain access: navigation uses the canonical route and the existing
  // fail-closed Effective Access evaluator.
  await workflowStep(page, "access").getByRole("button", { name: /Open access/u }).click();
  await expect(page).toHaveURL(/#\/access$/u);
  await expect(page.getByRole("heading", { level: 1, name: "Effective access" })).toBeVisible();
  await expect(page.locator(".effective-decision")).toBeVisible();

  // 4 · Decide a finding: use the same controlled review transitions and
  // evidence contract as the normal Finding worklist.
  await page.locator('[data-view="overview"]').click();
  await workflowStep(page, "findings").getByRole("button", { name: /Open findings/u }).click();
  await expect(page.getByRole("heading", { name: "Findings worklist", exact: true })).toBeFocused();
  const finding = page.locator('[data-finding-origin="built-in-analysis"]').first();
  const findingId = await finding.getAttribute("data-finding-id");
  expect(findingId).toBeTruthy();
  await attestFinding(page, findingId, {
    action: "triage",
    actor: "guided-workflow-triage",
    decision: "Triaged on the merits in the continuous review path."
  });
  await attestFinding(page, findingId, {
    action: "remediate",
    actor: "guided-workflow-remediation",
    decision: "Control measure reviewed and decided as remediated.",
    evidence: "Evidence of the guided workflow GWF-001"
  });
  await expect(page.locator(`[data-finding-id="${findingId}"]`)).toContainText("Remediated");
  await expect(workflowStep(page, "findings")).toHaveAttribute("data-workflow-status", /^1\/\d+ decided$/u);

  // Create one real local access-model change so phase 5 reflects the shared
  // Scenario Diff domain result rather than a synthetic progress flag.
  await page.locator('[data-view="matrix"]').click();
  await page.locator('.matrix-shell [data-edit-role="role-tier1"]').click();
  const permission = page.locator("[data-permission-select]").first();
  const currentPermission = await permission.inputValue();
  const replacement = await permission.locator("option").evaluateAll((options, selected) => (
    options.map(option => option.value).find(value => value !== selected)
  ), currentPermission);
  expect(replacement).toBeTruthy();
  await permission.selectOption(replacement);
  await page.locator("#saveRoleBtn").click();

  // 5 · Simulate the change: canonical #/plan, real diff and permanently
  // disabled Tenant Apply boundary.
  await page.locator('[data-view="overview"]').click();
  await expect(workflowStep(page, "scenario")).toHaveAttribute("data-workflow-status", /^\d+ changes?$/u);
  await workflowStep(page, "scenario").getByRole("button", { name: /Open plan/u }).click();
  await expect(page).toHaveURL(/#\/plan$/u);
  await expect(page.getByRole("heading", { level: 1, name: "Change plan" })).toBeVisible();
  await expect(page.locator("[data-plan-total]")).not.toHaveText("0");
  await expect(page.getByRole("button", { name: "Execution locked" }).first()).toBeDisabled();
  await expectNoHighImpactAxeViolations(page, "gated change plan in continuous workflow");

  // 6 · Export evidence: the browser download is real and remains explicitly
  // unsigned. Returning to the workflow derives the exported state from Audit.
  await page.locator('[data-view="overview"]').click();
  await workflowStep(page, "evidence").getByRole("button", { name: /Open evidence/u }).click();
  await expect(page).toHaveURL(/#\/audit$/u);
  const evidenceCard = page.locator("[data-evidence-bundle-card]");
  await expect(evidenceCard).toContainText("The browser application does not hold a private key");
  const evidenceDownloadPromise = page.waitForEvent("download");
  await evidenceCard.getByRole("button", { name: "Export evidence bundle" }).click();
  const privacyDialog=page.getByRole("dialog");
  await expect(privacyDialog).toContainText("May contain personal data – consider the recipients");
  await privacyDialog.locator("#modalConfirmBtn").click();
  const evidenceDownload = await evidenceDownloadPromise;
  expect(evidenceDownload.suggestedFilename()).toMatch(/^defender-rbac-evidence-.+\.zip$/u);

  await page.locator('[data-view="overview"]').click();
  await expect(workflowStep(page, "evidence")).toHaveAttribute("data-workflow-status", "Exported locally");
  await expect(workflowStep(page, "evidence")).toContainText("external signature and verification remain open");
  await expectNoHighImpactAxeViolations(page, "six-phase assurance workflow overview");
});

test("keeps all six workflow phases visible, operable, and overflow-free at 320 px", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 780 });
  await page.goto(appUrl);

  await expect(workflow(page)).toBeVisible();
  const steps = workflow(page).getByRole("listitem");
  await expect(steps).toHaveCount(6);
  for (const id of ["import", "trust", "access", "findings", "scenario", "evidence"]) {
    const step = workflowStep(page, id);
    await expect(step.locator(".core-workflow-status")).toBeVisible();
    await expect(step.getByRole("button")).toBeVisible();
    const box = await step.boundingBox();
    expect(box).not.toBeNull();
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(320);
  }
  const overflow = await page.evaluate(() => ({
    document: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    workflow: document.querySelector("[data-core-workflow]").scrollWidth
      - document.querySelector("[data-core-workflow]").clientWidth
  }));
  expect(overflow).toEqual({ document: 0, workflow: 0 });
  await expectNoHighImpactAxeViolations(page, "320px six-phase workflow");

  await workflowStep(page, "scenario").getByRole("button", { name: /Open plan/u }).click();
  await expect(page).toHaveURL(/#\/plan$/u);
  await expect(page.getByRole("heading", { level: 1, name: "Change plan" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBe(0);
});

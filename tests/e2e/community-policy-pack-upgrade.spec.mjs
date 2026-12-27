import AxeBuilder from "@axe-core/playwright";
import { waitForSettledUi } from "./settled-ui.mjs";
import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";
const packId = "community.e2e.upgrade";

const clone = value => structuredClone(value);

function basePolicyPack() {
  return {
    kind: "defender-rbac-community-policy-pack",
    schemaVersion: "1.0.0",
    id: packId,
    version: "1.0.0",
    name: "E2E upgrade contract",
    description: "Deterministic browser test data for upgrading a community policy pack.",
    publisher: {
      name: "E2E community",
      url: "https://example.invalid/community-policy-packs"
    },
    rules: [
      {
        id: "project-schema-observed",
        title: "Project schema observed",
        severity: "info",
        target: "project",
        condition: { path: "/schemaVersion", operator: "exists" },
        message: "The project exposes a schema version.",
        recommendation: "Retain the schema version in evidence.",
        evidencePaths: ["/schemaVersion"],
        tags: ["e2e", "upgrade"]
      }
    ]
  };
}

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.getByRole("button", { name: "Start editing mode" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Activate editing mode?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Activate editing" }).click();
  await expect(dialog).toBeHidden();
}

async function saveDraft(page) {
  await page.getByRole("button", { name: "Save draft" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Save changes?" })).toBeVisible();
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden();
}

async function uploadPolicyPack(page, policyPack, fileName) {
  await page.locator("#policyPackInput").setInputFiles({
    name: fileName,
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify(policyPack))
  });
}

const installedPackRow = page => page.locator(`[data-policy-pack-id="${packId}"]`);

async function closeDiagnosticDialog(page) {
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Close", exact: true }).click();
  await expect(dialog).toBeHidden();
}

async function expectNoHighImpactAxeViolations(page, state) {
  await waitForSettledUi(page);
  const result = await new AxeBuilder({ page }).analyze();
  const failures = result.violations
    .filter(item => ["serious", "critical"].includes(item.impact))
    .map(item => ({ state, id: item.id, impact: item.impact, targets: item.nodes.map(node => node.target.join(" ")) }));
  expect(failures).toEqual([]);
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
});

test("installs and atomically upgrades a pack while fail-closing incompatible candidates", async ({ page }) => {
  test.setTimeout(75_000);
  const base = basePolicyPack();

  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await enterEditMode(page);
  await page.locator('[data-view="io"]').click();

  await uploadPolicyPack(page, base, "community-upgrade-1.0.0.json");
  let dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Install policy pack?" })).toBeVisible();
  await expect(dialog.locator('[data-policy-pack-upgrade-status="new"]')).toContainText("New local installation");
  await expect(dialog).toContainText("Publisher not cryptographically verified");
  await expect(dialog).toContainText("no program code is executed and no remote directory is contacted");
  await expectNoHighImpactAxeViolations(page, "new policy pack installation review");
  await dialog.getByRole("button", { name: "Install policy pack" }).click();
  await expect(dialog).toBeHidden();
  await expect(installedPackRow(page)).toHaveCount(1);
  await expect(installedPackRow(page)).toHaveAttribute("data-policy-pack-version", "1.0.0");

  await uploadPolicyPack(page, base, "community-upgrade-identical.json");
  dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Policy pack already installed" })).toBeVisible();
  await expect(dialog.locator('[data-policy-pack-upgrade-status="idempotent"]')).toContainText("Version and content are identical");
  await closeDiagnosticDialog(page);
  await expect(installedPackRow(page)).toHaveAttribute("data-policy-pack-version", "1.0.0");

  const sameVersionMutation = clone(base);
  sameVersionMutation.description += " Mutated without a version bump.";
  await uploadPolicyPack(page, sameVersionMutation, "community-upgrade-mutated-1.0.0.json");
  dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Policy pack rejected" })).toBeVisible();
  await expect(dialog.locator("[data-policy-pack-rejection]")).toContainText("Version is not immutable");
  await expect(dialog).toContainText("policy-pack-same-version-content-changed");
  await closeDiagnosticDialog(page);
  await expect(installedPackRow(page)).toHaveAttribute("data-policy-pack-version", "1.0.0");

  const metadataPatch = clone(base);
  metadataPatch.version = "1.0.1";
  metadataPatch.description += " Reviewed clarification of the metadata.";
  await uploadPolicyPack(page, metadataPatch, "community-upgrade-1.0.1.json");
  dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Review policy pack update" })).toBeVisible();
  await expect(dialog.locator('[data-policy-pack-upgrade-status="compatible"]')).toContainText("Automatically compatible under the community rules");
  await expect(dialog.locator('[data-policy-pack-change-classification="metadata"]')).toHaveText("Metadata: 1");
  await expect(dialog.locator(".detail-row").filter({ hasText: "Installed version" })).toContainText("1.0.0");
  await expect(dialog.locator(".detail-row").filter({ hasText: "New version" })).toContainText("1.0.1");
  await dialog.getByRole("button", { name: "Install update" }).click();
  await expect(dialog).toBeHidden();
  await expect(installedPackRow(page)).toHaveCount(1);
  await expect(installedPackRow(page)).toHaveAttribute("data-policy-pack-version", "1.0.1");

  await uploadPolicyPack(page, base, "community-upgrade-downgrade.json");
  dialog = page.getByRole("dialog");
  await expect(dialog.locator("[data-policy-pack-rejection]")).toContainText("Downgrade rejected");
  await expect(dialog).toContainText("policy-pack-downgrade-rejected");
  await closeDiagnosticDialog(page);
  await expect(installedPackRow(page)).toHaveAttribute("data-policy-pack-version", "1.0.1");

  const publisherMismatch = clone(metadataPatch);
  publisherMismatch.version = "1.0.2";
  publisherMismatch.publisher.name = "Different unverified publisher";
  await uploadPolicyPack(page, publisherMismatch, "community-upgrade-publisher-change.json");
  dialog = page.getByRole("dialog");
  await expect(dialog.locator("[data-policy-pack-rejection]")).toContainText("Publisher binding incompatible");
  await expect(dialog).toContainText("policy-pack-publisher-incompatible");
  await closeDiagnosticDialog(page);
  await expect(installedPackRow(page)).toHaveAttribute("data-policy-pack-version", "1.0.1");

  const additivePatch = clone(metadataPatch);
  additivePatch.version = "1.0.2";
  additivePatch.rules.push({
    id: "new-additive-rule",
    title: "Additive rule",
    severity: "low",
    target: "project",
    condition: { path: "/kind", operator: "exists" },
    message: "The project kind is present."
  });
  await uploadPolicyPack(page, additivePatch, "community-upgrade-insufficient-patch.json");
  dialog = page.getByRole("dialog");
  await expect(dialog.locator("[data-policy-pack-rejection]")).toContainText("Version bump too small");
  await expect(dialog.locator('[data-policy-pack-change-classification="additive"]')).toHaveText("Additive: 1");
  await expect(dialog).toContainText("policy-pack-version-bump-insufficient");
  await closeDiagnosticDialog(page);
  await expect(installedPackRow(page)).toHaveAttribute("data-policy-pack-version", "1.0.1");

  const unsupportedSchema = clone(metadataPatch);
  unsupportedSchema.schemaVersion = "2.0.0";
  unsupportedSchema.version = "2.0.0";
  await uploadPolicyPack(page, unsupportedSchema, "community-upgrade-unsupported-schema.json");
  dialog = page.getByRole("dialog");
  await expect(dialog.locator("[data-policy-pack-rejection]")).toContainText("The general check of the policy pack failed");
  await expect(dialog).toContainText("policy-pack-schema-unsupported");
  await closeDiagnosticDialog(page);
  await expect(installedPackRow(page)).toHaveAttribute("data-policy-pack-version", "1.0.1");

  const invalidStableId = clone(metadataPatch);
  invalidStableId.id = "unnamespaced";
  invalidStableId.version = "1.0.2";
  await uploadPolicyPack(page, invalidStableId, "community-upgrade-invalid-id.json");
  dialog = page.getByRole("dialog");
  await expect(dialog.locator("[data-policy-pack-rejection]")).toContainText("The stricter publication rules of the community are not met");
  await expect(dialog).toContainText("policy-pack-id-not-namespaced");
  await closeDiagnosticDialog(page);
  await expect(installedPackRow(page)).toHaveAttribute("data-policy-pack-version", "1.0.1");

  const majorUpgrade = clone(metadataPatch);
  majorUpgrade.version = "2.0.0";
  majorUpgrade.rules[0].condition = { path: "/schemaVersion", operator: "equals", value: "1.1.0" };
  await page.setViewportSize({ width: 320, height: 760 });
  await uploadPolicyPack(page, majorUpgrade, "community-upgrade-2.0.0.json");
  dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Review policy pack update manually" })).toBeVisible();
  await expect(dialog.locator('[data-policy-pack-upgrade-status="manual-review"]')).toContainText("Not automatically compatible");
  await expect(dialog.locator('[data-policy-pack-change-classification="breaking"]')).toHaveText("Breaking: 1");
  const dialogBox = await dialog.boundingBox();
  expect(dialogBox).not.toBeNull();
  expect(dialogBox.x).toBeGreaterThanOrEqual(0);
  expect(dialogBox.x + dialogBox.width).toBeLessThanOrEqual(320);
  await expectNoHighImpactAxeViolations(page, "320px major policy pack review");

  const explicitReview = dialog.getByRole("checkbox", { name: /I have reviewed all displayed rule changes/ });
  await dialog.getByRole("button", { name: "Install after review" }).click();
  await expect(explicitReview).toHaveAttribute("aria-invalid", "true");
  await expect(dialog.getByText("Explicit review confirmation is required for this update.")).toBeVisible();
  await explicitReview.check();
  await expect(explicitReview).not.toHaveAttribute("aria-invalid", "true");

  await page.keyboard.press("Escape");
  await expect(dialog.getByText("Entries not yet applied")).toBeVisible();
  await dialog.getByRole("button", { name: "Keep editing" }).click();
  await expect(explicitReview).toBeChecked();
  await dialog.getByRole("button", { name: "Install after review" }).click();
  await expect(dialog).toBeHidden();
  await expect(installedPackRow(page)).toHaveCount(1);
  await expect(installedPackRow(page)).toHaveAttribute("data-policy-pack-version", "2.0.0");

  await saveDraft(page);
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="io"]').click();
  await expect(installedPackRow(page)).toHaveCount(1);
  await expect(installedPackRow(page)).toHaveAttribute("data-policy-pack-version", "2.0.0");
  await expect(installedPackRow(page)).toContainText("community.e2e.upgrade @ 2.0.0");
});

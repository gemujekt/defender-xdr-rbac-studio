import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

import { verifyEvidenceBundleBindings } from "../../src/infrastructure/integrity/evidence-bundle.mjs";

const appUrl = "/dist/site/";
const expectedArchiveEntries = [
  "README.txt",
  "evidence-bundle.json",
  "source-project.json",
  "source-trust.json"
];

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.clear());
});

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/** Reads the deliberately dependency-free, uncompressed ZIP format emitted by the browser app. */
function readStoredZip(buffer) {
  const bytes = new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const decoder = new TextDecoder();
  const files = new Map();
  let offset = 0;

  while (offset + 4 <= bytes.length && view.getUint32(offset, true) === 0x04034b50) {
    expect(offset + 30).toBeLessThanOrEqual(bytes.length);
    const flags = view.getUint16(offset + 6, true);
    const method = view.getUint16(offset + 8, true);
    const expectedCrc = view.getUint32(offset + 14, true);
    const compressedSize = view.getUint32(offset + 18, true);
    const uncompressedSize = view.getUint32(offset + 22, true);
    const nameLength = view.getUint16(offset + 26, true);
    const extraLength = view.getUint16(offset + 28, true);
    const nameStart = offset + 30;
    const dataStart = nameStart + nameLength + extraLength;
    const dataEnd = dataStart + compressedSize;

    expect(flags & 0x0001, "ZIP entries must not be encrypted").toBe(0);
    expect(flags & 0x0008, "ZIP entries must carry their sizes in the local header").toBe(0);
    expect(method, "the browser exporter intentionally uses stored ZIP entries").toBe(0);
    expect(compressedSize).toBe(uncompressedSize);
    expect(dataEnd).toBeLessThanOrEqual(bytes.length);

    const name = decoder.decode(bytes.subarray(nameStart, nameStart + nameLength));
    const data = bytes.slice(dataStart, dataEnd);
    expect(files.has(name), `duplicate ZIP entry ${name}`).toBe(false);
    expect(crc32(data), `CRC-32 mismatch for ${name}`).toBe(expectedCrc);
    files.set(name, data);
    offset = dataEnd;
  }

  expect(files.size).toBeGreaterThan(0);
  expect(view.getUint32(offset, true), "central directory must follow the local entries").toBe(0x02014b50);
  return files;
}

function decodeText(files, name) {
  const bytes = files.get(name);
  expect(bytes, `${name} must be contained in the evidence bundle`).toBeDefined();
  return new TextDecoder().decode(bytes);
}

function parseJson(files, name) {
  return JSON.parse(decodeText(files, name));
}

async function downloadEvidenceArchive(page) {
  const exportButton = page.locator('[data-evidence-bundle-card] [data-action="export-evidence-bundle"]');
  await expect(exportButton).toBeEnabled();
  const downloadPromise = page.waitForEvent("download");
  const exportErrorPromise = page.locator("#toastRegion .toast.error").waitFor({ state: "visible" }).then(async () => {
    throw new Error(`Browser export failed: ${await page.locator("#toastRegion .toast.error").last().innerText()}`);
  });
  await exportButton.click();
  const privacyDialog=page.getByRole("dialog");
  await expect(privacyDialog).toContainText("May contain personal data – consider the recipients");
  await privacyDialog.locator("#modalConfirmBtn").click();
  const download = await Promise.race([downloadPromise, exportErrorPromise]);
  expect(download.suggestedFilename()).toMatch(/^defender-rbac-evidence-[a-z0-9-]+-\d{4}-\d{2}-\d{2}\.zip$/u);
  const path = await download.path();
  expect(path).not.toBeNull();
  return readStoredZip(await readFile(path));
}

function expectValidBoundEvidence(files, { scenarioIncluded }) {
  expect([...files.keys()].sort()).toEqual(expectedArchiveEntries);

  const bundle = parseJson(files, "evidence-bundle.json");
  const project = parseJson(files, "source-project.json");
  const trust = parseJson(files, "source-trust.json");
  const readme = decodeText(files, "README.txt");
  expect(readme).toContain("The bundle may contain personal data");

  expect(bundle).toMatchObject({
    kind: "defender-rbac-evidence-bundle",
    schemaVersion: "1.0.0",
    integrity: {
      canonicalization: "RFC8785",
      hashAlgorithm: "SHA-256",
      projectHash: { profile: "defender-rbac-evidence-project/v1" },
      trustHash: { profile: "defender-rbac-evidence-trust/v1" }
    },
    summary: { scenarioIncluded }
  });
  expect(bundle.generatedAt).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u);
  expect(bundle.tenant.id).not.toBe("");
  expect(bundle.project.id).not.toBe("");
  expect(bundle.project.schemaVersion).toBe(project.schemaVersion);
  expect(bundle.evidenceHealth.dimensions.map(dimension => dimension.id)).toEqual([
    "schema",
    "semantics",
    "authenticity",
    "completeness",
    "authority",
    "freshness"
  ]);
  expect(Array.isArray(bundle.findings)).toBe(true);
  for (const finding of bundle.findings) {
    expect(finding.id).not.toBe("");
    expect(finding.origin?.kind).not.toBe("");
  }

  expect(project).toMatchObject({ schemaVersion: expect.any(String) });
  expect(Array.isArray(project.roles)).toBe(true);
  expect(Object.hasOwn(project, "sync")).toBe(true);
  expect(readme).toContain("deliberately unsigned");
  expect(readme).toContain("source-project.json");
  expect(readme).toContain("source-trust.json");
  expect(readme).toContain("evidence:verify");

  const verification = verifyEvidenceBundleBindings(bundle, {
    project,
    trust,
    expectedTenantId: bundle.tenant.id,
    expectedProjectId: bundle.project.id
  });
  expect(verification.valid).toBe(true);
  expect(verification.projectHashValid).toBe(true);
  expect(verification.trustHashValid).toBe(true);
  expect(verification.sourceBindingsVerified).toBe(true);
  expect(verification.diagnostics).toEqual([]);

  return { bundle, project, trust };
}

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
}

test("discloses the browser signing boundary and exports a source-bound evidence package", async ({ page }) => {
  await page.goto(`${appUrl}#/audit`);
  await expect(page.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();

  const card = page.locator("[data-evidence-bundle-card]");
  await expect(card).toBeVisible();
  await expect(card.getByRole("heading", { name: "Evidence bundle" })).toBeVisible();
  await expect(card).toContainText("Six trust dimensions");
  await expect(card).toContainText("project bound exactly by checksum and the bound trust evidence");
  await expect(card).toContainText("Signature boundary");
  await expect(card).toContainText("does not hold a private key");
  await expect(card).toContainText("signed externally with the command-line evidence tool");
  await expect(card).toContainText("The currently saved project state is documented.");

  const files = await downloadEvidenceArchive(page);
  const { bundle } = expectValidBoundEvidence(files, { scenarioIncluded: false });
  expect(bundle.scenarioDiff).toBeNull();
});

test("includes a canonical scenario comparison when the exported evidence package comes from an open draft", async ({ page }) => {
  await page.goto(`${appUrl}#/matrix`);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  await page.locator("#modalConfirmBtn").click();

  await page.locator('.matrix-shell [data-edit-role="role-tier1"]').click();
  const permission = page.locator("[data-permission-select]").first();
  const current = await permission.inputValue();
  const replacement = await permission.locator("option").evaluateAll((options, selected) => (
    options.map(option => option.value).find(value => value !== selected)
  ), current);
  expect(replacement).toBeTruthy();
  await permission.selectOption(replacement);
  await page.locator("#saveRoleBtn").click();
  await expect(page.locator("#saveState")).toContainText("Unsaved draft");

  await page.locator('[data-view="audit"]').click();
  const card = page.locator("[data-evidence-bundle-card]");
  await expect(card).toContainText("The current draft is documented as a scenario comparison against its baseline.");

  const files = await downloadEvidenceArchive(page);
  const { bundle, project } = expectValidBoundEvidence(files, { scenarioIncluded: true });
  expect(bundle.scenarioDiff).toMatchObject({
    apiVersion: "1.0.0",
    valid: true,
    hasChanges: true,
    summary: { total: expect.any(Number) },
    changes: expect.any(Array),
    findings: expect.any(Array)
  });
  expect(bundle.scenarioDiff.summary.total).toBeGreaterThan(0);
  expect(bundle.scenarioDiff.changes.length).toBe(bundle.scenarioDiff.summary.total);
  expect(bundle.scenarioDiff.changes.some(change => change.resourceGroup === "roles")).toBe(true);
  expect(project.roles.find(role => role.id === "role-tier1")?.permissions).toBeDefined();
});

test("binds a persisted built-in finding review into the audit log and the evidence bundle", async ({ page }) => {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();

  const worklist = page.getByRole("region", { name: "Findings worklist" });
  const finding = worklist.locator('[data-finding-origin="built-in-analysis"]').first();
  await expect(finding).toBeVisible();
  const findingId = await finding.getAttribute("data-finding-id");
  const findingTitle = (await finding.locator(".overview-finding-title").textContent())?.trim();
  expect(findingId).toMatch(/^built-in\//u);
  expect(findingTitle).toBeTruthy();
  await expect(finding).toContainText("Built-in analysis, rule");
  await expect(finding).toContainText("Affected objects: 1 object");

  await enterEditMode(page);
  await finding.getByRole("button", { name: "Decide", exact: true }).click();
  let dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("heading", { name: "Decide on finding" })).toBeVisible();
  await expect(dialog).toContainText("Built-in analysis");
  await expect(dialog.getByText("Bound evidence", { exact: true })).toBeVisible();
  await expect(dialog.getByText(/^\d+ evidence items?$/u)).toBeVisible();
  await dialog.getByLabel("Reviewer identity ID").fill("e2e-built-in-reviewer");
  await dialog.getByLabel("ID of the responsible person or group").fill("e2e-built-in-owner");
  await dialog.getByLabel("Display name of the responsible person or group").fill("E2E Responsible Person");
  await dialog.getByLabel("Decision and rationale").fill("Triaged the object-related built-in finding on its merits.");
  await dialog.getByRole("button", { name: "Save review record" }).click();
  await expect(dialog).toBeHidden();
  await saveDraft(page);

  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="audit"]').click();
  const reviewCard = page.locator("article").filter({
    has: page.getByRole("heading", { name: "Review decisions", exact: true })
  });
  const auditReview = reviewCard.locator("[data-audit-finding-review]").filter({ hasText: findingTitle });
  await expect(auditReview).toBeVisible();
  await expect(auditReview).toContainText("Provisionally triaged");
  await expect(auditReview).toContainText("Built-in analysis");
  await expect(auditReview).toHaveAttribute("data-audit-finding-review", findingId);

  const files = await downloadEvidenceArchive(page);
  const { bundle, project } = expectValidBoundEvidence(files, { scenarioIncluded: false });
  const boundFinding = bundle.findings.find(item => item.id === findingId);
  expect(boundFinding).toMatchObject({
    id: findingId,
    title: findingTitle,
    origin: {
      kind: "built-in-analysis",
      artifactId: "studio.built-in.assurance",
      ruleId: expect.any(String)
    },
    subject: { id: expect.any(String), label: expect.any(String) },
    evidence: { type: "built-in-analysis", observations: expect.any(Array) },
    review: {
      findingId,
      status: "triaged",
      owner: { id: "e2e-built-in-owner", displayName: "E2E Responsible Person" },
      decision: "Triaged the object-related built-in finding on its merits."
    }
  });
  expect(boundFinding.evidence.observations.length).toBeGreaterThan(0);
  expect(boundFinding.review.attestations).toHaveLength(1);
  expect(project.findingReviews.find(review => review.findingId === findingId)).toMatchObject({
    findingId,
    status: "triaged"
  });
  expect(bundle.summary.reviewedFindingCount).toBeGreaterThanOrEqual(1);
});

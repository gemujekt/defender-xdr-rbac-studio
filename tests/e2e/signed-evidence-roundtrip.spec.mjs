import { readFile } from "node:fs/promises";

import AxeBuilder from "@axe-core/playwright";
import { waitForSettledUi } from "./settled-ui.mjs";
import { expect, test } from "@playwright/test";

import { generateEd25519SigningKeyPair } from "../../src/infrastructure/integrity/ed25519-key-material.mjs";
import { createSignedEvidenceBundleEnvelope } from "../../src/infrastructure/integrity/signed-evidence-bundle-envelope.mjs";

const appUrl = "/dist/site/";

function crc32(bytes) {
  let crc = 0xffffffff;
  for (const byte of bytes) {
    crc ^= byte;
    for (let bit = 0; bit < 8; bit += 1) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function readStoredZip(buffer) {
  const bytes = new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const decoder = new TextDecoder();
  const files = new Map();
  let offset = 0;
  while (offset + 4 <= bytes.length && view.getUint32(offset, true) === 0x04034b50) {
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
    expect(flags & 0x0009).toBe(0);
    expect(method).toBe(0);
    expect(compressedSize).toBe(uncompressedSize);
    expect(dataEnd).toBeLessThanOrEqual(bytes.length);
    const name = decoder.decode(bytes.subarray(nameStart, nameStart + nameLength));
    const data = bytes.slice(dataStart, dataEnd);
    expect(crc32(data)).toBe(expectedCrc);
    files.set(name, data);
    offset = dataEnd;
  }
  return files;
}

const decode = (files, name) => new TextDecoder().decode(files.get(name));
const jsonFile = (name, value) => ({ name, mimeType: "application/json", buffer: Buffer.from(JSON.stringify(value, null, 2)) });
const textFile = (name, value) => ({ name, mimeType: "application/x-pem-file", buffer: Buffer.from(value) });

async function openAuditAndCreateSignedArtifacts(page) {
  await page.goto(appUrl);
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="audit"]').click();
  await expect(page.getByRole("heading", { level: 1, name: "Versions and audit log" })).toBeVisible();
  const downloadPromise = page.waitForEvent("download");
  await page.locator('[data-evidence-bundle-card] [data-action="export-evidence-bundle"]').click();
  const privacyDialog=page.getByRole("dialog");
  await expect(privacyDialog).toContainText("May contain personal data – consider the recipients");
  await privacyDialog.locator("#modalConfirmBtn").click();
  const download = await downloadPromise;
  const downloadPath = await download.path();
  const files = readStoredZip(await readFile(downloadPath));
  const bundle = JSON.parse(decode(files, "evidence-bundle.json"));
  const project = JSON.parse(decode(files, "source-project.json"));
  const trust = JSON.parse(decode(files, "source-trust.json"));
  const signingKey = generateEd25519SigningKeyPair();
  const envelope = createSignedEvidenceBundleEnvelope(bundle, {
    privateKey: signingKey.privateKey,
    signedAt: new Date(Date.parse(bundle.generatedAt) + 1000).toISOString()
  });
  return { bundle, project, trust, signingKey, envelope };
}

async function submitVerification(page, { envelope, publicKeyPem, project, trust }) {
  // The native picker is visually replaced; the chosen name is announced next to the button.
  await page.locator("#signedEvidenceEnvelopeInput").setInputFiles(jsonFile("evidence-bundle.signed.json", envelope));
  await expect(page.locator('[data-file-name-for="signedEvidenceEnvelopeInput"]')).toHaveText("evidence-bundle.signed.json");
  await page.locator("#signedEvidencePublicKeyInput").setInputFiles(textFile("evidence-public.pem", publicKeyPem));
  await page.locator("#signedEvidenceProjectInput").setInputFiles(jsonFile("source-project.json", project));
  await page.locator("#signedEvidenceTrustInput").setInputFiles(jsonFile("source-trust.json", trust));
  await page.locator("#verifySignedEvidenceButton").click();
}

async function expectNoHighImpactAxeViolations(page, state) {
  await waitForSettledUi(page);
  const result = await new AxeBuilder({ page }).analyze();
  const failures = result.violations.filter(item => ["serious", "critical"].includes(item.impact)).map(item => ({
    state,
    id: item.id,
    impact: item.impact,
    selectors: item.nodes.map(node => node.target.join(" "))
  }));
  expect(failures).toEqual([]);
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
});

test("round-trips a CLI-signed browser evidence bundle, persists its receipt, and marks later subject-matter drift", async ({ page }) => {
  test.setTimeout(60_000);
  const artifacts = await openAuditAndCreateSignedArtifacts(page);
  await submitVerification(page, {
    envelope: artifacts.envelope,
    publicKeyPem: artifacts.signingKey.publicKeyPem,
    project: artifacts.project,
    trust: artifacts.trust
  });

  const card = page.locator("[data-signed-evidence-verification-card]");
  await expect(card.locator("[data-evidence-verification-result]")).toContainText("Signed review completion saved locally");
  await expect(card.locator("[data-evidence-verification-receipt]")).toHaveCount(1);
  await expect(card.locator('[data-receipt-session-verified="true"]')).toContainText("Cryptographically confirmed in this session");
  await expect(page.getByText("Signature verification logged locally", { exact: true })).toBeVisible();
  await expectNoHighImpactAxeViolations(page, "verified signed evidence bundle receipt");

  await page.locator('[data-view="overview"]').click();
  const evidenceStep = page.locator('[data-workflow-step="evidence"]');
  await expect(evidenceStep).toHaveAttribute("data-workflow-status", "Signature confirmed");
  await expect(evidenceStep).toContainText("cryptographically confirmed");

  await page.reload();
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator('[data-view="audit"]').click();
  await expect(page.locator('[data-evidence-verification-receipt][data-receipt-subject-current="true"][data-receipt-session-verified="false"]')).toContainText("Check again");
  await page.locator('[data-view="overview"]').click();
  await expect(page.locator('[data-workflow-step="evidence"]')).toHaveAttribute("data-workflow-status", "Re-verification required");

  await page.locator('[data-view="audit"]').click();
  await submitVerification(page, {
    envelope: artifacts.envelope,
    publicKeyPem: artifacts.signingKey.publicKeyPem,
    project: artifacts.project,
    trust: artifacts.trust
  });
  await expect(page.locator('[data-evidence-verification-receipt][data-receipt-session-verified="true"]')).toContainText("Cryptographically confirmed in this session");

  await page.getByRole("button", { name: "Start editing mode" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Activate editing" }).click();
  await page.locator('[data-view="plan"]').click();
  await expect(page.locator('[data-plan-gate="evidence"]')).toHaveAttribute("data-status", "pass");
  await expect(page.locator('[data-plan-gate="evidence"]')).toContainText("Verified");
  await page.locator('[data-view="matrix"]').click();
  await page.locator('.matrix-shell [data-edit-role="role-tier1"]').click();
  const permission = page.locator("[data-permission-select]").first();
  const previous = await permission.inputValue();
  const replacement = await permission.locator("option").evaluateAll((options, selected) => options.map(option => option.value).find(value => value !== selected), previous);
  await permission.selectOption(replacement);
  await page.locator("#saveRoleBtn").click();
  await page.locator('[data-view="plan"]').click();
  await expect(page.locator('[data-plan-gate="evidence"]')).toContainText("Evidence outdated");
  await page.locator("#saveEditBtn").click();
  await page.getByRole("dialog").getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("button", { name: "Start editing mode" })).toBeVisible();

  await page.locator('[data-view="overview"]').click();
  await expect(page.locator('[data-workflow-step="evidence"]')).toHaveAttribute("data-workflow-status", "Evidence outdated");
  await page.locator('[data-view="audit"]').click();
  await expect(page.locator('[data-evidence-verification-receipt][data-receipt-subject-current="false"]')).toContainText("Outdated");
});

for (const failure of ["tamper", "wrong-key", "private-key", "source-binding"]) {
  test(`rejects ${failure} without publishing a local verification receipt`, async ({ page }) => {
    test.setTimeout(45_000);
    const artifacts = await openAuditAndCreateSignedArtifacts(page);
    const candidate = {
      envelope: structuredClone(artifacts.envelope),
      publicKeyPem: artifacts.signingKey.publicKeyPem,
      project: structuredClone(artifacts.project),
      trust: structuredClone(artifacts.trust)
    };
    if (failure === "tamper") candidate.envelope.bundle.findings[0].message = "Manipulated after external signing";
    if (failure === "wrong-key") candidate.publicKeyPem = generateEd25519SigningKeyPair().publicKeyPem;
    if (failure === "private-key") candidate.publicKeyPem = artifacts.signingKey.privateKeyPem;
    if (failure === "source-binding") candidate.project.roles[0].description = "Changed source with unchanged meta.updatedAt";
    await submitVerification(page, candidate);

    const result = page.locator("[data-evidence-verification-result]");
    await expect(result).toContainText("Verification rejected");
    await expect(page.locator("[data-evidence-verification-receipt]")).toHaveCount(0);
    await expect(page.getByText("Signature verification logged locally", { exact: true })).toHaveCount(0);
    if (failure === "tamper") await expect(result).toContainText(/content-hash\.mismatch|signature\.invalid/u);
    if (failure === "wrong-key") await expect(result).toContainText("trust.key-id-mismatch");
    if (failure === "private-key") await expect(result).toContainText("trust.private-key-rejected");
    if (failure === "source-binding") await expect(result).toContainText(/binding\.project-hash-mismatch|binding\.current-review-state-mismatch/u);
  });
}

test("keeps the four-file verification boundary accessible and overflow-free at 320 px", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 820 });
  await page.goto(`${appUrl}#/audit`);
  const card = page.locator("[data-signed-evidence-verification-card]");
  await expect(card).toBeVisible();
  await expect(card.locator('input[type="file"]')).toHaveCount(4);
  await expect(card.getByRole("button", { name: "Verify signature and sources" })).toBeVisible();
  const overflow = await page.evaluate(() => ({
    document: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    card: document.querySelector("[data-signed-evidence-verification-card]").scrollWidth
      - document.querySelector("[data-signed-evidence-verification-card]").clientWidth
  }));
  expect(overflow).toEqual({ document: 0, card: 0 });
  await expectNoHighImpactAxeViolations(page, "320px signed evidence verification boundary");
});

test("retains invalid or oversized legacy evidence receipts behind the recovery gate", async ({ browser, baseURL }) => {
  const baseLegacyProject = {
    schemaVersion: "1.1.0",
    meta: { tenantName: "Invalid legacy receipt" },
    principals: [],
    roles: [],
    deviceGroups: [],
    importedEntraRoles: []
  };
  const keyId = `ed25519:${"A".repeat(43)}`;
  const forgedIdentity = [{
      kind: "defender-rbac-signed-evidence-verification",
      status: "verified",
      id: "forged-receipt-id",
      bundleHash: `sha256:${"a".repeat(64)}`,
      keyId
  }];
  const oversized = Array.from({ length: 26 }, (_, index) => {
    const bundleHash = `sha256:${index.toString(16).padStart(64, "0")}`;
    return {
      kind: "defender-rbac-signed-evidence-verification",
      status: "verified",
      id: `${bundleHash}:${keyId}`,
      bundleHash,
      keyId
    };
  });

  for (const evidenceVerifications of [forgedIdentity, oversized]) {
    const raw = JSON.stringify({ ...baseLegacyProject, evidenceVerifications });
    const context = await browser.newContext();
    await context.addInitScript(({ key, value }) => {
      try {
        localStorage.clear();
        sessionStorage.clear();
        localStorage.setItem(key, value);
      } catch {
        // The script also runs for the initial opaque document; the app-origin
        // navigation executes it again with localStorage available.
      }
    }, { key: "defender-rbac-studio-v1", value: raw });
    const page = await context.newPage();
    try {
      await page.goto(new URL(appUrl, baseURL).href);
      await expect(page.getByRole("alert").filter({ hasText: "Local data state requires recovery" })).toBeVisible();
      await expect(page.getByRole("button", { name: "Export raw data" })).toBeVisible();
      expect(await page.evaluate(key => localStorage.getItem(key), "defender-rbac-studio-v1")).toBe(raw);
    } finally {
      await context.close();
    }
  }
});

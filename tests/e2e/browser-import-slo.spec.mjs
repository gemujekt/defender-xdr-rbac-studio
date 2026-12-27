import { createHash } from "node:crypto";
import { mkdir, readFile, stat, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";
const fixturePath = fileURLToPath(new URL(
  "../../fixtures/design-partner/generated/S7-scale.project.json",
  import.meta.url
));
const sampleCount = 20;
const p95BudgetMs = 5_000;
const readinessTimeoutMs = 15_000;
const trustDimensionLabels = [
  "Schema",
  "Semantics",
  "Authenticity and integrity",
  "Completeness",
  "Deletion authority",
  "Freshness"
];

function percentileNearestRank(values, percentile) {
  if (!values.length) throw new Error("Cannot calculate a percentile without samples");
  if (!(percentile > 0 && percentile <= 1)) throw new Error("Percentile must be in (0, 1]");
  const sorted = [...values].sort((left, right) => left - right);
  return sorted[Math.ceil(percentile * sorted.length) - 1];
}

function median(values) {
  if (!values.length) throw new Error("Cannot calculate a median without samples");
  const sorted = [...values].sort((left, right) => left - right);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? (sorted[middle - 1] + sorted[middle]) / 2
    : sorted[middle];
}

function roundMilliseconds(value) {
  return Math.round(value * 1_000) / 1_000;
}

function contextOptions(projectUse) {
  const allowed = [
    "baseURL",
    "colorScheme",
    "deviceScaleFactor",
    "hasTouch",
    "isMobile",
    "locale",
    "serviceWorkers",
    "userAgent",
    "viewport"
  ];
  return Object.fromEntries(allowed
    .filter(key => projectUse[key] !== undefined)
    .map(key => [key, projectUse[key]]));
}

async function enterEditMode(page) {
  await expect(page.locator("main h1").first()).toBeVisible();
  await page.locator("#editModeBtn").click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await page.locator("#modalConfirmBtn").click();
  await expect(dialog).toBeHidden();
}

async function waitForFullyInitializedImportReview(page) {
  await page.waitForFunction(({ expectedTrustLabels }) => {
    // The application also keeps an inert role drawer and info popover in the
    // DOM. Target the import modal explicitly so their hidden state cannot
    // mask a ready review.
    const dialog = document.querySelector("#modal");
    if (!dialog || dialog.getAttribute("aria-hidden") === "true" || dialog.getClientRects().length === 0) {
      return false;
    }

    const title = dialog.querySelector("#modalTitle")?.textContent?.trim();
    const trustHeading = [...dialog.querySelectorAll(".section-label")]
      .find(node => node.textContent?.trim() === "Data trust");
    const trustGrid = trustHeading?.nextElementSibling;
    const actualTrustLabels = trustGrid
      ? [...trustGrid.querySelectorAll(".stat-label")].map(node => node.textContent?.trim())
      : [];
    // Both the change summary and the trust grid share the import-summary
    // layout class; only the change summary owns numeric stat-value nodes.
    const summaryValues = [...dialog.querySelectorAll(".stats.import-summary .stat-value")]
      .map(node => node.textContent?.trim());
    const progress = dialog.querySelector("#importReviewProgress")?.textContent?.trim() || "";
    const resultStatus = dialog.querySelector("#importReviewResultStatus")?.textContent?.trim() || "";
    const confirm = dialog.querySelector("#modalConfirmBtn");

    return title === "Review data import"
      && actualTrustLabels.length === expectedTrustLabels.length
      && actualTrustLabels.every((label, index) => label === expectedTrustLabels[index])
      && summaryValues.length === 6
      && summaryValues.every(value => /^\d+$/.test(value))
      && progress === "0 of 0 conflicts decided, 0 open"
      && /^\d+ matches?, page 1 of \d+, up to 50 entries$/.test(resultStatus)
      && confirm instanceof HTMLButtonElement
      && !confirm.hidden
      && confirm.disabled === false;
  }, { expectedTrustLabels: trustDimensionLabels }, { timeout: readinessTimeoutMs });
}

async function attachReport(testInfo, report) {
  await testInfo.attach("browser-import-slo.json", {
    body: Buffer.from(`${JSON.stringify(report, null, 2)}\n`, "utf8"),
    contentType: "application/json"
  });
}

test("keeps the S7 time-to-visible import review p95 below five seconds", async ({ browser, browserName }, testInfo) => {
  test.setTimeout(300_000);

  const fixtureBytes = await readFile(fixturePath);
  const fixtureStats = await stat(fixturePath);
  const fixtureSha256 = createHash("sha256").update(fixtureBytes).digest("hex");
  const fixture = JSON.parse(fixtureBytes.toString("utf8"));
  expect(fixture.kind).toBe("defender-rbac-project");
  expect(fixture.project?.principals).toHaveLength(20_000);
  expect(fixture.project?.deviceGroups).toHaveLength(2_000);
  // Adding the file to the demo project is the larger review. It is offered
  // only within one tenant, so the uploaded copy names the demo tenant.
  const uploadPath = testInfo.outputPath("S7-scale-demo-tenant.project.json");
  const uploadText = fixtureBytes.toString("utf8").replace(JSON.stringify(fixture.project.meta.tenantId), JSON.stringify("11111111-2222-4333-8444-555555555555"));
  await mkdir(dirname(uploadPath), { recursive: true });
  await writeFile(uploadPath, uploadText);
  expect(JSON.parse(uploadText).project.meta.tenantId).toBe("11111111-2222-4333-8444-555555555555");
  const samples = [];
  let browserRuntime = null;

  for (let run = 1; run <= sampleCount; run += 1) {
    // A fresh BrowserContext gives every sample an independent storage, cache,
    // service-worker and page lifecycle without excluding the first cold run.
    const context = await browser.newContext(contextOptions(testInfo.project.use));
    const page = await context.newPage();
    const pageErrors = [];
    page.on("pageerror", error => pageErrors.push(error.message));

    try {
      await page.goto(appUrl, { waitUntil: "domcontentloaded" });
      await expect(page.locator("main h1").first()).toBeVisible();
      await expect(page.locator("#editModeBtn")).toBeVisible();
      await enterEditMode(page);

      if (!browserRuntime) {
        browserRuntime = await page.evaluate(() => ({
          userAgent: navigator.userAgent,
          hardwareConcurrency: navigator.hardwareConcurrency,
          deviceMemoryGiB: navigator.deviceMemory ?? null,
          viewport: {
            width: window.innerWidth,
            height: window.innerHeight,
            devicePixelRatio: window.devicePixelRatio
          }
        }));
      }

      const startedAt = performance.now();
      await page.locator("#fileInput").setInputFiles(uploadPath);
      await waitForFullyInitializedImportReview(page);
      const durationMs = performance.now() - startedAt;

      samples.push({
        run,
        durationMs,
        ready: true,
        pageErrors
      });
      console.log(`[browser-import-slo] sample ${run}/${sampleCount}: ${roundMilliseconds(durationMs)} ms`);
    } catch (error) {
      samples.push({
        run,
        durationMs: null,
        ready: false,
        pageErrors,
        error: error instanceof Error ? error.message : String(error)
      });
      const partialReport = {
        status: "not-ready",
        failedRun: run,
        contract: {
          metric: "setInputFiles start to visible, fully initialized import review",
          p95BudgetMs,
          sampleCount,
          percentileMethod: "nearest-rank (ceil(p * n) - 1)"
        },
        samples: samples.map(sample => ({
          ...sample,
          durationMs: sample.durationMs == null ? null : roundMilliseconds(sample.durationMs)
        }))
      };
      await attachReport(testInfo, partialReport);
      throw new Error(`S7 import review was not ready in sample ${run}/${sampleCount}: ${partialReport.samples.at(-1).error}`);
    } finally {
      await context.close();
    }
  }

  const durations = samples.map(sample => sample.durationMs);
  const p95Ms = percentileNearestRank(durations, 0.95);
  const medianMs = median(durations);
  const maxMs = Math.max(...durations);
  const report = {
    status: p95Ms < p95BudgetMs ? "pass" : "fail",
    contract: {
      metric: "setInputFiles start to visible, fully initialized import review",
      start: "Immediately before Locator.setInputFiles with the checked-in S7 fixture path",
      end: "Visible Review data import dialog with all six trust labels, six numeric summary values, initialized result/progress status and enabled confirmation",
      p95BudgetMs,
      sampleCount,
      percentileMethod: "nearest-rank (ceil(p * n) - 1); for n=20 p95 is sorted sample 19",
      isolation: "One fresh BrowserContext per sample; no import is accepted"
    },
    result: {
      p95Ms: roundMilliseconds(p95Ms),
      medianMs: roundMilliseconds(medianMs),
      maxMs: roundMilliseconds(maxMs)
    },
    fixture: {
      path: "fixtures/design-partner/generated/S7-scale.project.json",
      sizeBytes: fixtureStats.size,
      sha256: fixtureSha256,
      observedScale: {
        principals: fixture.project.principals.length,
        deviceGroups: fixture.project.deviceGroups.length
      }
    },
    browser: {
      name: browserName,
      version: browser.version(),
      project: testInfo.project.name,
      ...browserRuntime
    },
    runner: {
      node: process.version,
      platform: process.platform,
      architecture: process.arch,
      ci: Boolean(process.env.CI),
      workerIndex: testInfo.workerIndex,
      parallelIndex: testInfo.parallelIndex,
      retry: testInfo.retry,
      repeatEachIndex: testInfo.repeatEachIndex
    },
    samples: samples.map(sample => ({
      ...sample,
      durationMs: roundMilliseconds(sample.durationMs)
    }))
  };

  await attachReport(testInfo, report);
  console.log(`[browser-import-slo] summary ${JSON.stringify(report)}`);

  expect(samples).toHaveLength(sampleCount);
  expect(samples.every(sample => sample.ready && sample.pageErrors.length === 0),
    `Every sample must reach the import-review readiness contract without page errors: ${JSON.stringify(report.samples)}`)
    .toBe(true);
  expect(p95Ms,
    `S7 browser import p95 must be < ${p95BudgetMs} ms; median=${roundMilliseconds(medianMs)} ms, p95=${roundMilliseconds(p95Ms)} ms, max=${roundMilliseconds(maxMs)} ms`)
    .toBeLessThan(p95BudgetMs);
});

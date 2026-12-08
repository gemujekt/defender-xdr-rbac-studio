import { execFile } from "node:child_process";
import { mkdir, readFile, readdir, stat } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";
const execFileAsync = promisify(execFile);
const enabled = process.env.MANUAL_PDF_VISUAL_CHECK === "1";

test.skip(!enabled, "The expensive PDF raster check runs through npm run manual:pdf:check.");

// pdfinfo and pdftoppm come from poppler-utils and are not an npm dependency.
// Without this hint the run only reports a bare "spawn pdfinfo ENOENT".
async function requirePopplerTooling() {
  for (const binary of ["pdfinfo", "pdftoppm"]) {
    try {
      await execFileAsync(binary, ["-v"]);
    } catch (error) {
      if (error?.code === "ENOENT") {
        throw new Error(`The PDF raster check requires the Poppler tool "${binary}". Install it with "brew install poppler" (macOS) or "apt-get install -y poppler-utils" (Debian/Ubuntu).`);
      }
    }
  }
}

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
});

function pngDimensions(buffer) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  expect(buffer.subarray(0, 8)).toEqual(signature);
  return { width: buffer.readUInt32BE(16), height: buffer.readUInt32BE(20) };
}

test("generates and rasterizes the complete user manual as an A4 PDF", async ({ page }, testInfo) => {
  await requirePopplerTooling();
  const outputDirectory = testInfo.outputPath("manual-pdf");
  await mkdir(outputDirectory, { recursive: true });
  const pdfPath = path.join(outputDirectory, "defender-xdr-user-manual.pdf");
  const pagePrefix = path.join(outputDirectory, "page");

  await page.goto(`${appUrl}#/manual`);
  await expect(page.getByRole("heading", { level: 1, name: "User manual" })).toBeVisible();
  await expect(page.locator("[data-manual-section]")).toHaveCount(12);
  await expect(page.locator(".manual-shot img")).toHaveCount(4);
  await page.evaluate(async () => {
    await Promise.all([...document.querySelectorAll(".manual-shot img")].map(async image => {
      if (!image.complete) await new Promise((resolve, reject) => {
        image.addEventListener("load", resolve, { once: true });
        image.addEventListener("error", reject, { once: true });
      });
      await image.decode();
    }));
  });

  await page.emulateMedia({ media: "print" });
  const printState = await page.evaluate(() => ({
    visibleSections: [...document.querySelectorAll("[data-manual-section]")].filter(section => getComputedStyle(section).display !== "none").length,
    hiddenNavigation: getComputedStyle(document.querySelector(".sidebar")).display === "none",
    hiddenTableOfContents: getComputedStyle(document.querySelector(".manual-toc")).display === "none",
    hiddenSkipLink: getComputedStyle(document.querySelector(".skip-link")).display === "none",
    hiddenChapterActions: [...document.querySelectorAll(".manual-section-head .btn")].every(button => getComputedStyle(button).display === "none"),
    loadedImages: [...document.querySelectorAll(".manual-shot img")].every(image => image.complete && image.naturalWidth >= 1280 && image.naturalHeight >= 720)
  }));
  expect(printState).toEqual({ visibleSections: 12, hiddenNavigation: true, hiddenTableOfContents: true, hiddenSkipLink: true, hiddenChapterActions: true, loadedImages: true });

  const pdf = await page.pdf({
    path: pdfPath,
    format: "A4",
    preferCSSPageSize: true,
    printBackground: true,
    tagged: true,
    outline: true
  });
  expect(pdf.subarray(0, 5).toString("ascii")).toBe("%PDF-");
  expect(pdf.byteLength).toBeGreaterThan(400 * 1024);

  const { stdout: information } = await execFileAsync("pdfinfo", [pdfPath], { maxBuffer: 2 * 1024 * 1024 });
  const pageCount = Number(information.match(/^Pages:\s+(\d+)$/mu)?.[1] || 0);
  expect(pageCount).toBeGreaterThanOrEqual(12);
  expect(pageCount).toBeLessThanOrEqual(60);
  const pageSize = information.match(/^Page size:\s+([\d.]+) x ([\d.]+) pts \(A4\)$/mu);
  expect(pageSize).not.toBeNull();
  expect(Math.abs(Number(pageSize[1]) - 595)).toBeLessThan(1);
  expect(Math.abs(Number(pageSize[2]) - 842)).toBeLessThan(1);

  await execFileAsync("pdftoppm", ["-png", "-r", "96", pdfPath, pagePrefix], { maxBuffer: 4 * 1024 * 1024 });
  const renderedPages = (await readdir(outputDirectory))
    .filter(name => /^page-\d+\.png$/u.test(name))
    .sort((left, right) => Number(left.match(/\d+/u)?.[0]) - Number(right.match(/\d+/u)?.[0]));
  expect(renderedPages).toHaveLength(pageCount);

  let expectedDimensions = null;
  for (const name of renderedPages) {
    const renderedPath = path.join(outputDirectory, name);
    expect((await stat(renderedPath)).size).toBeGreaterThan(10 * 1024);
    const dimensions = pngDimensions(await readFile(renderedPath));
    expectedDimensions ??= dimensions;
    expect(dimensions).toEqual(expectedDimensions);
    expect(dimensions.width).toBeGreaterThan(700);
    expect(dimensions.height).toBeGreaterThan(1_000);
  }

  await testInfo.attach("User manual A4", { path: pdfPath, contentType: "application/pdf" });
  for (const [label, index] of [["First page", 0], ["Middle page", Math.floor((pageCount - 1) / 2)], ["Last page", pageCount - 1]]) {
    await testInfo.attach(label, { path: path.join(outputDirectory, renderedPages[index]), contentType: "image/png" });
  }
});

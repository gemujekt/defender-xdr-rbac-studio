import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
});

test("opens the embedded manual with searchable sections and screenshots", async ({ page }) => {
  await page.goto(`${appUrl}#/manual`);

  await expect(page.getByRole("heading", { level: 1, name: "User manual" })).toBeVisible();
  await expect(page.locator('[data-view="manual"]')).toHaveAttribute("aria-current", "page");
  await expect(page.locator("[data-manual-section]")).toHaveCount(12);
  await expect(page.locator(".manual-shot img")).toHaveCount(4);
  await expect(page.locator(".manual-shot figcaption")).toHaveCount(4);

  const manualImages = page.locator(".manual-shot img");
  for (let index = 0; index < await manualImages.count(); index += 1) {
    const image = manualImages.nth(index);
    await image.scrollIntoViewIfNeeded();
    await expect.poll(() => image.evaluate(element => element.complete && element.naturalWidth >= 1280 && element.naturalHeight >= 720)).toBe(true);
    const imageData = await image.evaluate(element => {
      const src = element.getAttribute("src") || "";
      const binary = src.startsWith("data:image/webp;base64,") ? atob(src.slice(src.indexOf(",") + 1)) : "";
      return {
        src,
        alt: element.getAttribute("alt"),
        decodedBytes: binary.length,
        containsPlaceholder: binary.includes("Manual view is generated during the build")
      };
    });
    expect(imageData.src).toMatch(/^data:image\/webp;base64,/u);
    expect(imageData.decodedBytes).toBeGreaterThanOrEqual(20 * 1024);
    expect(imageData.containsPlaceholder).toBe(false);
    expect(imageData.alt?.length).toBeGreaterThan(25);
  }

  const search = page.locator("#manualSearch");
  await search.fill("restore");
  await expect(page.locator("[data-manual-section]:visible")).toHaveCount(3);
  await expect(page.locator("#manualSearchStatus")).toHaveText("3 of 12 chapters");
  await search.press("Escape");
  await expect(search).toHaveValue("");
  await expect(page.locator("[data-manual-section]:visible")).toHaveCount(12);

  for (const target of [
    "manual-orientation",
    "manual-access",
    "manual-matrix",
    "manual-scopes",
    "manual-entra",
    "manual-plan",
    "manual-graph",
    "manual-data",
    "manual-assurance",
    "manual-audit",
    "manual-edit",
    "manual-terms"
  ]) {
    await expect(page.locator(`[data-manual-target="${target}"]`)).toHaveCount(1);
  }

  const accessTarget = page.locator('[data-manual-target="manual-access"]');
  await accessTarget.click();
  await expect(accessTarget).toHaveAttribute("aria-current", "location");
  await expect(page.locator("#manualAccessTitle")).toBeFocused();
});

test("finds chapters by the exact labels used in the interface", async ({ page }) => {
  await page.goto(`${appUrl}#/manual`);
  const search = page.locator("#manualSearch");
  for (const [query, target] of [
    ["Tenant overview", "manual-data"],
    ["Read file", "manual-data"],
    ["single-file HTML", "manual-data"],
    ["Delete all local data", "manual-audit"],
    ["Storage conflict", "manual-audit"],
    ["Public key", "manual-audit"]
  ]) {
    await search.fill(query);
    await expect(page.locator(`#${target}`), `${query} must reveal ${target}`).toBeVisible();
    await expect(page.locator("#manualSearchStatus")).not.toHaveText("0 of 12 chapters");
  }
});

test("keeps the manual readable on narrow and wide viewports", async ({ page }) => {
  for (const width of [320, 760, 1280, 1600]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto(`${appUrl}#/manual`);
    await expect(page.getByRole("heading", { level: 1, name: "User manual" })).toBeVisible();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow, `manual must not overflow at ${width}px`).toBeLessThanOrEqual(1);
  }
});

for (const viewport of [{ width: 1280, height: 600 }, { width: 1024, height: 568 }]) {
  test(`keeps every chapter keyboard-reachable at ${viewport.width} × ${viewport.height}`, async ({ page }) => {
    await page.setViewportSize(viewport);
    await page.goto(`${appUrl}#/manual`);
    const tableOfContents = page.locator(".manual-toc-list");
    const lastTarget = page.locator('[data-manual-target="manual-terms"]');
    await expect(page.locator("#manualSearch")).toBeVisible();
    await page.locator("#manualSearch").focus();
    for (let index = 0; index < 12; index += 1) await page.keyboard.press("Tab");
    await expect(lastTarget).toBeFocused();
    const geometry = await lastTarget.evaluate((button, navigation) => {
      const buttonRect = button.getBoundingClientRect();
      const navigationRect = navigation.getBoundingClientRect();
      return {
        buttonTop: buttonRect.top,
        buttonBottom: buttonRect.bottom,
        navigationTop: navigationRect.top,
        navigationBottom: navigationRect.bottom
      };
    }, await tableOfContents.elementHandle());
    expect(geometry.buttonTop).toBeGreaterThanOrEqual(geometry.navigationTop - 1);
    expect(geometry.buttonBottom).toBeLessThanOrEqual(geometry.navigationBottom + 1);
    await lastTarget.press("Enter");
    await expect(page.locator("#manualTermsTitle")).toBeFocused();
  });
}

test("loads every manual image before opening the print dialog", async ({ page }) => {
  await page.goto(`${appUrl}#/manual`);
  await page.locator("#manualSearch").fill("restore");
  await page.evaluate(() => {
    window.__manualPrintSnapshot = null;
    window.print = () => {
      window.__manualPrintSnapshot = {
        images: [...document.querySelectorAll(".manual-shot img")].map(image => ({
          complete: image.complete,
          width: image.naturalWidth,
          height: image.naturalHeight
        })),
        visibleSections: [...document.querySelectorAll("[data-manual-section]")].filter(section => !section.hidden).length,
        search: document.querySelector("#manualSearch")?.value ?? null
      };
    };
  });
  await page.locator("[data-manual-print]").click();
  await expect.poll(() => page.evaluate(() => window.__manualPrintSnapshot)).not.toBeNull();
  const snapshot = await page.evaluate(() => window.__manualPrintSnapshot);
  expect(snapshot.images).toHaveLength(4);
  expect(snapshot.images.every(image => image.complete && image.width >= 1280 && image.height >= 720)).toBe(true);
  expect(snapshot.visibleSections).toBe(12);
  expect(snapshot.search).toBe("");
});

test("uses controlled typography and navigation without decorative dots", async ({ page }) => {
  await page.goto(`${appUrl}#/manual`);
  await expect(page.locator(".manual-view")).toBeVisible();

  const typography = await page.evaluate(() => ({
    text: document.body.innerText,
    protectedTerms: document.querySelector(".manual-view")?.textContent || "",
    headingTransforms: [...document.querySelectorAll(".manual-view h1, .manual-view h2")].map(element => getComputedStyle(element).textTransform),
    navMarker: getComputedStyle(document.querySelector(".nav-area-title"), "::before").content
  }));
  expect(typography.text).not.toContain("—");
  expect(typography.protectedTerms).toContain("Unified RBAC");
  expect(typography.protectedTerms).toContain("restore plan");
  expect(typography.headingTransforms.every(value => value === "none")).toBe(true);
  expect(["none", "normal", "\"\""]).toContain(typography.navMarker);
});

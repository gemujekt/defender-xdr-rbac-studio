import { expect, test } from "@playwright/test";

const appUrl = "/dist/site/#/graph";

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => {
    if (sessionStorage.getItem("rbac-graph-interaction-e2e-cleared") === "yes") return;
    localStorage.clear();
    sessionStorage.setItem("rbac-graph-interaction-e2e-cleared", "yes");
  });
});

async function openGraph(page, viewport = { width: 1600, height: 900 }) {
  await page.setViewportSize(viewport);
  await page.goto(appUrl);
  await expect(page.getByRole("heading", { level: 1, name: "Relationship graph" })).toBeVisible();
  await expect(page.locator("#rbacGraphSvg")).toBeVisible();
  await expect(page.locator(".graph-mobile-note")).toBeHidden();
}

async function zoomPercent(status) {
  const text = await status.innerText();
  const match = text.match(/(\d+(?:[.,]\d+)?)\s*%/);
  expect(match, `Zoom status must contain a percentage value, received: ${text}`).not.toBeNull();
  return Number(match[1].replace(",", "."));
}

async function viewportTransform(page) {
  return page.locator("[data-graph-panzoom-layer]").evaluate(element =>
    element.getAttribute("transform") || element.style.transform || getComputedStyle(element).transform
  );
}

test("zooms, fits, resets, and pans the graph without breaking node selection", async ({ page }) => {
  await openGraph(page);

  const viewport = page.locator("#graphViewport");
  const status = page.locator("#graphZoomStatus");
  const zoomIn = page.locator("[data-graph-zoom-in]");
  const zoomOut = page.locator("[data-graph-zoom-out]");
  const fit = page.locator("[data-graph-fit]");
  const reset = page.locator("[data-graph-reset]");

  await expect(viewport).toBeVisible();
  await expect(page.locator("[data-graph-panzoom-layer]")).toHaveCount(1);
  await expect(zoomIn).toHaveAccessibleName("Zoom in relationship graph");
  await expect(zoomOut).toHaveAccessibleName("Zoom out relationship graph");
  await expect(fit).toHaveAccessibleName("Fit the complete graph to the visible area");
  await expect(reset).toHaveAccessibleName("Reset graph to 100 percent and original position");
  await expect(status).toHaveAttribute("role", "status");
  await expect(status).toHaveAttribute("aria-live", "polite");

  await reset.click();
  await expect.poll(() => zoomPercent(status)).toBe(100);
  const resetTransform = await viewportTransform(page);

  for (const modifier of ["ctrlKey", "metaKey"]) {
    const browserZoomPercent = await zoomPercent(status);
    const defaultAllowed = await viewport.evaluate((element, key) => {
      const event = new WheelEvent("wheel", {
        bubbles: true,
        cancelable: true,
        deltaY: -100,
        [key]: true
      });
      return element.dispatchEvent(event);
    }, modifier);
    expect(defaultAllowed, `${modifier} + mouse wheel must stay with the browser`).toBe(true);
    await expect.poll(() => zoomPercent(status)).toBe(browserZoomPercent);
  }

  await zoomIn.click();
  await expect.poll(() => zoomPercent(status)).toBeGreaterThan(100);
  const enlargedPercent = await zoomPercent(status);
  expect(enlargedPercent).toBeGreaterThan(100);
  await expect.poll(() => viewportTransform(page)).not.toBe(resetTransform);

  await zoomOut.click();
  await expect.poll(() => zoomPercent(status)).toBe(100);

  await zoomIn.click();
  await zoomIn.click();
  const manuallyEnlargedPercent = await zoomPercent(status);
  await fit.click();
  await expect.poll(() => zoomPercent(status)).toBeLessThan(manuallyEnlargedPercent);

  await reset.click();
  await expect.poll(() => zoomPercent(status)).toBe(100);
  const beforePan = await viewportTransform(page);
  const viewportBox = await viewport.boundingBox();
  expect(viewportBox).not.toBeNull();
  const startX = viewportBox.x + Math.min(48, viewportBox.width * 0.08);
  const startY = viewportBox.y + Math.min(96, viewportBox.height * 0.15);
  await page.mouse.move(startX, startY);
  await page.mouse.down();
  await page.mouse.move(startX + 84, startY - 52, { steps: 6 });
  await page.mouse.up();
  await expect.poll(() => viewportTransform(page)).not.toBe(beforePan);
  await expect.poll(() => zoomPercent(status)).toBe(100);
  await expect(viewport).not.toHaveClass(/is-panning/);
  await page.evaluate(() => new Promise(resolve => setTimeout(resolve, 0)));

  const cameraBeforeSelection = await viewportTransform(page);
  const candidate = page.locator("[data-graph-node]").nth(1);
  const nodeId = await candidate.getAttribute("data-graph-node");
  expect(nodeId).toBeTruthy();
  await candidate.click();
  await expect(page.locator(`[data-graph-node="${nodeId}"]`)).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator(".graph-detail .detail-title").first()).not.toHaveText("");
  await expect.poll(() => viewportTransform(page)).toBe(cameraBeforeSelection);
});

test("models 200 percent browser zoom through a halved CSS viewport without document overflow", async ({ page }) => {
  await openGraph(page, { width: 1800, height: 1000 });

  const wide = await page.evaluate(() => {
    const title = document.querySelector(".view-title");
    const graph = document.querySelector(".graph-card");
    const layer = document.querySelector("[data-graph-panzoom-layer]");
    const side = document.querySelector(".graph-side");
    const sidebar = document.querySelector(".sidebar");
    if (!title || !graph || !layer || !side || !sidebar) return null;
    const graphRect = graph.getBoundingClientRect();
    const sideRect = side.getBoundingClientRect();
    return {
      viewportWidth: window.innerWidth,
      titleFontSize: Number.parseFloat(getComputedStyle(title).fontSize),
      sidebarWidth: sidebar.getBoundingClientRect().width,
      layerWidth: layer.offsetWidth,
      graphTop: graphRect.top,
      graphRight: graphRect.right,
      sideTop: sideRect.top,
      sideLeft: sideRect.left
    };
  });
  expect(wide).not.toBeNull();
  expect(wide.viewportWidth).toBe(1800);
  expect(wide.sideLeft).toBeGreaterThan(wide.graphRight - 2);
  expect(Math.abs(wide.sideTop - wide.graphTop)).toBeLessThanOrEqual(2);

  // A browser zoom of 200% halves the available CSS viewport. Resizing to the
  // equivalent viewport makes responsive behavior deterministic in Playwright.
  await page.setViewportSize({ width: 900, height: 500 });
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));

  const zoomed = await page.evaluate(() => {
    const title = document.querySelector(".view-title");
    const graph = document.querySelector(".graph-card");
    const stage = document.querySelector("#graphViewport");
    const layer = document.querySelector("[data-graph-panzoom-layer]");
    const side = document.querySelector(".graph-side");
    const sidebar = document.querySelector(".sidebar");
    if (!title || !graph || !stage || !layer || !side || !sidebar) return null;
    const graphRect = graph.getBoundingClientRect();
    const sideRect = side.getBoundingClientRect();
    return {
      viewportWidth: window.innerWidth,
      titleFontSize: Number.parseFloat(getComputedStyle(title).fontSize),
      sidebarWidth: sidebar.getBoundingClientRect().width,
      layerWidth: layer.offsetWidth,
      graphBottom: graphRect.bottom,
      sideTop: sideRect.top,
      stageClientWidth: stage.clientWidth,
      stageScrollWidth: stage.scrollWidth,
      documentOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth
    };
  });

  expect(zoomed).not.toBeNull();
  expect(zoomed.viewportWidth).toBe(900);
  expect(zoomed.titleFontSize).toBeLessThan(wide.titleFontSize);
  expect(zoomed.sidebarWidth).toBeLessThan(wide.sidebarWidth);
  expect(zoomed.layerWidth).toBe(wide.layerWidth);
  expect(zoomed.sideTop).toBeGreaterThanOrEqual(zoomed.graphBottom - 2);
  expect(zoomed.stageScrollWidth).toBeGreaterThanOrEqual(zoomed.stageClientWidth);
  expect(zoomed.documentOverflow).toBeLessThanOrEqual(1);
});

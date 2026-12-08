import { expect, test } from "@playwright/test";
import { writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const updateRequested = process.env.DEFENDER_UPDATE_MANUAL_SCREENSHOTS === "1";
const screenshotDirectory = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "src",
  "presentation",
  "manual-screenshots"
);

test.skip(!updateRequested, "Manual images are only updated via npm run manual:screenshots.");
// Captured at double pixel density so text stays sharp on high-resolution displays.
test.use({ viewport: { width: 1440, height: 810 }, deviceScaleFactor: 2 });

const captures = [
  { fileName: "overview.webp", route: "", heading: "Access model" },
  { fileName: "effective-access.webp", route: "#/access/principal/usr-anna", heading: "Effective access" },
  { fileName: "roles-permissions.webp", route: "#/matrix", heading: "Roles × permissions" },
  { fileName: "import-export.webp", route: "#/io", heading: "Data import and output" }
];

async function stabilize(page) {
  await page.addStyleTag({ content: `
    *, *::before, *::after {
      animation-delay: 0s !important;
      animation-duration: 0s !important;
      caret-color: transparent !important;
      transition-delay: 0s !important;
      transition-duration: 0s !important;
    }
    #toastRegion, .app-tooltip, .info-popover { display: none !important; }
  ` });
  await page.evaluate(async () => {
    await document.fonts?.ready;
    window.scrollTo(0, 0);
  });
  await expect(page.locator("#mainContent")).toBeVisible();
}

test("generates the four current product views for the user manual", async ({ page }) => {
  test.setTimeout(60_000);
  await page.addInitScript(() => {
    localStorage.clear();
    sessionStorage.clear();
  });

  for (const capture of captures) {
    await page.goto(`/dist/site/${capture.route}`);
    await expect(page.getByRole("heading", { level: 1, name: capture.heading })).toBeVisible();
    await stabilize(page);
    const png=await page.screenshot({
      type: "png",
      animations: "disabled",
      caret: "hide",
      fullPage: false
    });
    const webpDataUrl=await page.evaluate(async pngBase64=>{
      const image=new Image();
      image.src=`data:image/png;base64,${pngBase64}`;
      await image.decode();
      const canvas=document.createElement("canvas");canvas.width=2560;canvas.height=1440;
      const context=canvas.getContext("2d");if(!context)throw new Error("WebP conversion canvas is unavailable");
      context.drawImage(image,0,0,canvas.width,canvas.height);
      const dataUrl=canvas.toDataURL("image/webp",.82);
      if(!dataUrl.startsWith("data:image/webp;base64,"))throw new Error("Browser does not support WebP encoding");
      return dataUrl;
    },png.toString("base64"));
    await writeFile(path.join(screenshotDirectory,capture.fileName),Buffer.from(webpDataUrl.slice(webpDataUrl.indexOf(",")+1),"base64"));
  }
});

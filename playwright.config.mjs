import { defineConfig, devices } from "@playwright/test";

const rawE2ePort = process.env.DEFENDER_E2E_PORT ?? "8766";
if (!/^[1-9][0-9]{3,4}$/.test(rawE2ePort)) {
  throw new Error("DEFENDER_E2E_PORT must be a decimal TCP port between 1024 and 65535.");
}
const e2ePort = Number(rawE2ePort);
if (!Number.isSafeInteger(e2ePort) || e2ePort < 1024 || e2ePort > 65_535) {
  throw new Error("DEFENDER_E2E_PORT must be a decimal TCP port between 1024 and 65535.");
}
const e2eOrigin = `http://127.0.0.1:${e2ePort}`;

export default defineConfig({
  testDir: "./tests/e2e",
  outputDir: "./artifacts/playwright",
  timeout: 30_000,
  expect: { timeout: 7_000 },
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  // The largest accessibility and multi-tab journeys are intentionally CPU-
  // heavy. Capping local concurrency keeps their 30/60-second behavioral
  // budgets meaningful instead of turning host contention into false failures.
  workers: process.env.CI ? 1 : 3,
  reporter: process.env.CI ? [["line"], ["html", { outputFolder: "artifacts/playwright-report", open: "never" }]] : "line",
  // Visual references intentionally remain independent of the project name:
  // the pixel baselines are produced and evaluated only by Chromium, while
  // Firefox and WebKit execute the semantic cross-browser contract below.
  snapshotPathTemplate: "{testDir}/{testFilePath}-snapshots/{arg}{-snapshotSuffix}{ext}",
  use: {
    baseURL: e2eOrigin,
    colorScheme: "light",
    locale: "de-DE",
    serviceWorkers: "block",
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
    video: "retain-on-failure"
  },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] }
    },
    {
      name: "firefox-core",
      testMatch: /cross-browser-core\.spec\.mjs/,
      use: { ...devices["Desktop Firefox"] }
    },
    {
      name: "webkit-core",
      testMatch: /cross-browser-core\.spec\.mjs/,
      use: { ...devices["Desktop Safari"] }
    }
  ],
  webServer: {
    command: `node scripts/serve-static.mjs --port ${e2ePort} --root .`,
    url: `${e2eOrigin}/dist/site/`,
    // Each invocation owns its server lifecycle. Reusing a server that belongs
    // to a just-finished Playwright process can race with that process' cleanup
    // and produce mid-suite ERR_CONNECTION_REFUSED failures.
    reuseExistingServer: false,
    timeout: 20_000
  }
});

import { defineConfig, devices } from "@playwright/test";

import baseConfig from "./playwright.config.mjs";

// This focused configuration exercises the hosted same-origin BFF journey
// without opening a local listener. The spec fulfills both the generated SPA
// document and every API response on one intercepted HTTPS origin.
export default defineConfig({
  ...baseConfig,
  testMatch: /read-only-bff-live\.spec\.mjs/,
  webServer: undefined,
  workers: 1,
  use: {
    ...baseConfig.use,
    baseURL: "https://rbac-studio.test"
  },
  projects: [
    {
      name: "chromium-no-server",
      use: { ...devices["Desktop Chrome"] }
    }
  ]
});

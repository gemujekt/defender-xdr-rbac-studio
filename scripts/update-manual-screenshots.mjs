import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { runPlaywrightE2e } from "./run-playwright-e2e.mjs";

const scriptDirectory = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(scriptDirectory, "..");

process.env.DEFENDER_UPDATE_MANUAL_SCREENSHOTS = "1";

const testStatus = await runPlaywrightE2e([
  "tests/e2e/manual-screenshot-capture.spec.mjs",
  "--project=chromium",
  "--workers=1"
]);

if (testStatus !== 0) {
  process.exitCode = testStatus;
} else {
  const build = spawnSync(process.execPath, [path.join(scriptDirectory, "build.mjs")], {
    cwd: projectRoot,
    encoding: "utf8",
    stdio: "inherit"
  });
  process.exitCode = Number.isInteger(build.status) ? build.status : 1;
}

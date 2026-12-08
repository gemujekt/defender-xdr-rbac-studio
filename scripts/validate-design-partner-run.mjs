import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { evaluateDesignPartnerValidationRun } from "../src/domain/design-partner-validation.mjs";
import { parseJsonRejectingDuplicateKeys } from "../src/infrastructure/importers/strict-json.mjs";
import {
  CliUsageError,
  defineCliUsage,
  parseNamedArguments,
  runCli
} from "./integrity-cli-helpers.mjs";

const USAGE = defineCliUsage({
  command: "npm run validation:check --",
  summary: "Check a validation run with design partners against the approval criteria.",
  synopsis: "npm run validation:check -- <run.json> [--json]",
  description: [
    "For privacy reasons the output names neither the file path nor any content of the input;",
    "diagnostics refer only to JSON paths and check codes."
  ],
  options: [
    ["<run.json>", "Exactly one file containing the validation run. Required."],
    ["--json", "Print the result as JSON."]
  ],
  exitCodes: [
    ["0", "All approval criteria are met."],
    ["1", "At least one criterion is not met or the file is not readable."],
    ["2", "Invocation error, e.g. no file, several files or an unknown option."]
  ],
  examples: [
    "npm run validation:check -- /protected/path/run.json"
  ]
});

// Input problems are described without the path or any input fragment.
function inputFailure(error) {
  const code = error?.code === "json.duplicate-key"
    ? "json.duplicate-key"
    : error?.code === "json.parse" || error instanceof SyntaxError
      ? "json.parse"
      : error?.code === "ENOENT"
        ? "input.not-found"
        : "input.read";
  const message = {
    "json.duplicate-key": "The input contains a duplicate JSON key.",
    "json.parse": "The input is not valid, strict JSON.",
    "input.not-found": "The input file was not found.",
    "input.read": "The input file could not be read."
  }[code];
  return { passed: false, metrics: null, diagnostics: [{ code, path: "", message }] };
}

await runCli(USAGE, () => {
  const options = parseNamedArguments(process.argv.slice(2), { booleans: ["--json"], positionals: true });
  if (options._.length !== 1) {
    throw new CliUsageError(options._.length ? "Specify exactly one file." : "Required argument missing: <run.json>", { code: "cli.missing-option" });
  }
  let result;
  let document;
  try {
    document = parseJsonRejectingDuplicateKeys(readFileSync(resolve(options._[0]), "utf8"));
  } catch (error) {
    result = inputFailure(error);
  }

  if (!result) {
    try {
      result = evaluateDesignPartnerValidationRun(document);
    } catch {
      result = {
        passed: false,
        metrics: null,
        diagnostics: [{
          code: "validation.internal",
          path: "",
          message: "The validation could not be completed safely."
        }]
      };
    }
  }

  if (options["--json"]) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`${result.passed ? "PASSED" : "NOT PASSED"} · Validation run with design partners`);
    for (const item of result.diagnostics) {
      console.log(`  ${item.code} ${item.path || "/"}: ${item.message}`);
    }
    if (result.metrics) {
      const { ttfi, northStar, accessibility, triage } = result.metrics;
      console.log(`  Time to first insight (median): ${ttfi.medianSeconds ?? "n/a"} s · under 10 min: ${ttfi.underTenMinutes}/5`);
      console.log(`  North star under 15 min: ${northStar.passedUnderFifteenMinutes}/5 · Accessibility: ${accessibility.completedRows}/12 · deferred P2/P3 findings: ${triage.deferredFindings}`);
    }
  }

  if (!result.passed) process.exitCode = 1;
});

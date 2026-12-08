import { assessImportText } from "../src/app/node-import-trust.mjs";
import { classifyImportDocument as classifySharedImportDocument } from "../src/infrastructure/importers/import-classification.mjs";
import {
  CliUsageError,
  defineCliUsage,
  parseNamedArguments,
  readTextFile,
  runCli,
  severityLabel
} from "./integrity-cli-helpers.mjs";

export const classifyImportDocument = classifySharedImportDocument;

const USAGE = defineCliUsage({
  command: "npm run validate:import --",
  summary: "Check import files without applying them (schema, semantics, integrity and authority).",
  synopsis: "npm run validate:import -- <file.json> [more.json …] [--json]",
  description: [
    "Detects project, project envelope, app seed and tenant snapshot automatically. Each file is",
    "assessed individually; an unreadable file appears as an invalid result, the others are",
    "still checked. Snapshots count as current for 24 hours."
  ],
  options: [
    ["<file.json> …", "One or more files to check. Required."],
    ["--json", "Print results as a JSON list (without the checked documents)."]
  ],
  exitCodes: [
    ["0", "All files are valid."],
    ["1", "At least one file is invalid or not readable."],
    ["2", "Invocation error, e.g. no file specified or unknown option."]
  ],
  examples: [
    "npm run validate:import -- fixtures/tenant-snapshots/valid/complete-canonical.json",
    "npm run validate:import -- snapshot.json project.json --json"
  ]
});

async function validateFile(fileName) {
  let absolutePath = fileName;
  try {
    const input = readTextFile(fileName);
    absolutePath = input.path;
    const result = await assessImportText(input.text, {
      maxAgeMs: 24 * 60 * 60 * 1000,
      externallyTrusted: false,
      allowDeletionAuthority: false
    });
    const counts = (result.diagnostics || []).reduce((summary, diagnostic) => {
      summary[diagnostic.severity] = (summary[diagnostic.severity] || 0) + 1;
      return summary;
    }, { error: 0, warning: 0, info: 0 });
    const compatibilityContract = result.contract === "app-seed"
      ? "project"
      : result.contract === "project" && result.document?.kind === "defender-rbac-project"
        ? "project-envelope"
        : result.contract;
    const migrated = (result.diagnostics || []).some(diagnostic => diagnostic.phase === "migration");
    const { document: _validatedDocument, ...summary } = result;
    return { file: absolutePath, ...summary, contract: compatibilityContract, ...(migrated ? { migrated: true } : {}), counts };
  } catch (error) {
    return {
      file: error?.path ?? absolutePath,
      valid: false,
      authoritative: false,
      counts: { error: 1, warning: 0, info: 0 },
      diagnostics: [{
        severity: "error",
        phase: String(error?.code || "").startsWith("cli.input") ? "read" : "parse",
        code: error?.code || "json.parse",
        path: "",
        message: error?.message ?? String(error)
      }]
    };
  }
}

await runCli(USAGE, async () => {
  const options = parseNamedArguments(process.argv.slice(2), { booleans: ["--json"], positionals: true });
  const fileNames = options._;
  if (!fileNames.length) throw new CliUsageError("Specify at least one file to check.");
  const results = await Promise.all(fileNames.map(validateFile));

  if (options["--json"]) {
    console.log(JSON.stringify(results, null, 2));
  } else {
    for (const result of results) {
      const authority = Object.hasOwn(result, "authoritative")
        ? ` · ${result.authoritative ? "authoritative" : "non-authoritative"}`
        : "";
      console.log(`${result.valid ? "VALID" : "INVALID"}${authority} · ${result.file}`);
      for (const diagnostic of result.diagnostics || result.errors || []) {
        console.log(`  ${severityLabel(diagnostic.severity)} ${diagnostic.phase || "schema"} ${diagnostic.code} ${diagnostic.path || "/"}: ${diagnostic.message}`);
      }
    }
  }

  if (results.some(result => !result.valid)) process.exitCode = 1;
});

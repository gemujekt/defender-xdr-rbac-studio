import {
  computeEvidenceBundleHash,
  createEvidenceBundle
} from "../src/infrastructure/integrity/evidence-bundle.mjs";
import {
  CliUsageError,
  defineCliUsage,
  parseNamedArguments,
  readJsonFile,
  requireOption,
  runCli,
  writeTextFile
} from "./integrity-cli-helpers.mjs";

const USAGE = defineCliUsage({
  command: "npm run evidence:create --",
  summary: "Create an evidence bundle from a prepared input file.",
  synopsis: "npm run evidence:create -- --input <bundle-input.json> --output <bundle.json|-> [--force]",
  description: [
    "The bundle binds the project and trust state through hashes; the raw project and raw assessment are",
    "not embedded. With --output - the bundle is written to standard output."
  ],
  options: [
    ["--input <file>", "Input file for the evidence bundle (JSON). Required."],
    ["--output <file|->", "Target of the bundle, or - for standard output. Required."],
    ["--force", "Deliberately overwrite an existing output file."]
  ],
  examples: [
    "npm run evidence:create -- --input bundle-input.json --output evidence-bundle.json"
  ]
});

await runCli(USAGE, () => {
  const options = parseNamedArguments(process.argv.slice(2), {
    values: ["--input", "--output"],
    booleans: ["--force"]
  });
  const inputPath = requireOption(options, "--input");
  const output = requireOption(options, "--output");
  if (output === "-" && options["--force"] === true) {
    throw new CliUsageError("--force is only allowed for an output file.");
  }
  const { document: input } = readJsonFile(inputPath, { option: "--input" });

  const bundle = createEvidenceBundle(input);
  const bundleHash = computeEvidenceBundleHash(bundle);
  const serialized = `${JSON.stringify(bundle, null, 2)}\n`;
  if (output === "-") {
    process.stdout.write(serialized);
  } else {
    const path = writeTextFile(output, serialized, { force: options["--force"] === true });
    console.log(JSON.stringify({
      valid: true,
      output: path,
      tenantId: bundle.tenant.id,
      projectId: bundle.project.id,
      bundleHash
    }, null, 2));
  }
});

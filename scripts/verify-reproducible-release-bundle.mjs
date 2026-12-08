import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync
} from "node:fs";
import { dirname, join, parse, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";

import {
  buildReleaseBundle,
  RELEASE_BUNDLE_ALLOWED_FILES,
  resolveSourceDateEpoch,
  verifyReleaseBundle
} from "./build-release-bundle.mjs";

const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const allowedFiles = new Set(RELEASE_BUNDLE_ALLOWED_FILES);

const parseArguments = argv => {
  const options = {
    outputDirectory: join(projectRoot, "dist", "release-bundle"),
    requireLicense: false,
    quiet: false
  };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--output-directory") {
      if (!argv[index + 1] || argv[index + 1].startsWith("--")) throw new Error("--output-directory requires a path.");
      options.outputDirectory = resolve(argv[++index]);
    } else if (argument === "--source-date-epoch") {
      if (!argv[index + 1] || argv[index + 1].startsWith("--")) throw new Error("--source-date-epoch requires Unix seconds.");
      options.sourceDateEpoch = argv[++index];
    } else if (argument === "--match-build-root") {
      if (!argv[index + 1] || argv[index + 1].startsWith("--")) throw new Error("--match-build-root requires a path.");
      options.matchBuildRoot = resolve(argv[++index]);
    } else if (argument === "--require-license") options.requireLicense = true;
    else if (argument === "--quiet") options.quiet = true;
    else throw new Error(`Unknown reproducible-release argument: ${argument}`);
  }
  options.sourceDateEpoch = resolveSourceDateEpoch({ explicit: options.sourceDateEpoch });
  return options;
};

const listFiles = directory => readdirSync(directory, { withFileTypes: true }).map(entry => {
  if (!entry.isFile()) throw new Error(`Release bundle contains a non-file entry: ${entry.name}`);
  return entry.name;
}).sort((left, right) => left.localeCompare(right, "en"));

const compareBundles = (first, second) => {
  const firstFiles = listFiles(first);
  const secondFiles = listFiles(second);
  if (JSON.stringify(firstFiles) !== JSON.stringify(secondFiles)) {
    throw new Error("Repeated release builds produced different file sets.");
  }
  for (const name of firstFiles) {
    if (!readFileSync(join(first, name)).equals(readFileSync(join(second, name)))) {
      throw new Error(`Repeated release builds differ at ${name}.`);
    }
  }
  return firstFiles;
};

const promoteVerifiedBundle = (source, outputDirectory, fileNames) => {
  const output = resolve(outputDirectory);
  if (output === parse(output).root || output === projectRoot) {
    throw new Error(`Refusing unsafe release promotion directory: ${output}`);
  }
  if (existsSync(output)) {
    const metadata = lstatSync(output);
    if (metadata.isSymbolicLink() || !metadata.isDirectory()) {
      throw new Error(`Release promotion target must be a real directory, not a link or file: ${output}`);
    }
  }
  mkdirSync(output, { recursive: true });
  for (const entry of readdirSync(output, { withFileTypes: true })) {
    if (!entry.isFile() || !allowedFiles.has(entry.name)) {
      throw new Error(`Release promotion target contains an unexpected entry and was not modified: ${entry.name}`);
    }
  }
  for (const name of RELEASE_BUNDLE_ALLOWED_FILES) rmSync(join(output, name), { force: true });
  for (const name of fileNames) {
    const destination = join(output, name);
    const temporary = `${destination}.tmp-${process.pid}`;
    try {
      writeFileSync(temporary, readFileSync(join(source, name)));
      renameSync(temporary, destination);
    } finally {
      rmSync(temporary, { force: true });
    }
  }
  return output;
};

export async function verifyReproducibleReleaseBundle(options) {
  const firstRoot = mkdtempSync(join(tmpdir(), "defender-rbac-release-a-"));
  const secondRoot = mkdtempSync(join(tmpdir(), "defender-rbac-release-b-"));
  const first = join(firstRoot, "bundle");
  const second = join(secondRoot, "bundle");
  try {
    await buildReleaseBundle({
      outputDirectory: first,
      sourceDateEpoch: options.sourceDateEpoch,
      requireLicense: options.requireLicense
    });
    await buildReleaseBundle({
      outputDirectory: second,
      sourceDateEpoch: options.sourceDateEpoch,
      requireLicense: options.requireLicense
    });
    const firstVerification = verifyReleaseBundle({
      directory: first,
      expectedSourceDateEpoch: options.sourceDateEpoch,
      requireLicense: options.requireLicense,
      matchBuildRoot: options.matchBuildRoot
    });
    const secondVerification = verifyReleaseBundle({
      directory: second,
      expectedSourceDateEpoch: options.sourceDateEpoch,
      requireLicense: options.requireLicense,
      matchBuildRoot: options.matchBuildRoot
    });
    const files = compareBundles(first, second);
    if (firstVerification.bundleSha256 !== secondVerification.bundleSha256) {
      throw new Error("Repeated release builds produced different bundle digests.");
    }
    const output = promoteVerifiedBundle(first, options.outputDirectory, files);
    const promoted = verifyReleaseBundle({
      directory: output,
      expectedSourceDateEpoch: options.sourceDateEpoch,
      requireLicense: options.requireLicense,
      matchBuildRoot: options.matchBuildRoot
    });
    return promoted;
  } finally {
    rmSync(firstRoot, { recursive: true, force: true });
    rmSync(secondRoot, { recursive: true, force: true });
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const options = parseArguments(process.argv.slice(2));
    const result = await verifyReproducibleReleaseBundle(options);
    if (!options.quiet) {
      console.log(
        `reproducible release bundle ok: ${result.files.length} byte-identical files · sha256:${result.bundleSha256}`
      );
    }
  } catch (error) {
    console.error(`REPRODUCIBLE RELEASE FAILED · ${error.code || error.name}: ${error.message}`);
    process.exitCode = 1;
  }
}

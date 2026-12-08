import { createHash } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  openSync,
  readSync
} from "node:fs";
import { extname, resolve } from "node:path";

import { createDefenderActionCandidateReport } from "../src/domain/defender-action-candidate-report.mjs";
import { DEFENDER_ACTION_DEFINITION_PACK } from "../src/domain/defender-action-definition-pack.mjs";
import {
  CliUsageError,
  parseJsonRejectingDuplicateKeys,
  printFailure,
  writeTextFile
} from "./integrity-cli-helpers.mjs";
import {
  extractWordDefinitionCandidateSource,
  WORD_DEFINITION_SOURCE_LIMITS
} from "./word-definition-candidate-source.mjs";

const USAGE = "Usage: npm run definitions:candidates -- [--input <support-bundle.json> ...] [--word-input <definition.docx> ...] --output <candidate-report.json> [--force]";
const MAX_INPUT_BYTES = 16 * 1024 * 1024;
const MAX_COMBINED_INPUTS = 1_000;
const MAX_TOTAL_INPUT_BYTES = 128 * 1024 * 1024;
const MAX_TOTAL_WORD_UNCOMPRESSED_BYTES = 256 * 1024 * 1024;
const MAX_TOTAL_WORD_BLOCKS = 500_000;
const MAX_TOTAL_WORD_OBSERVATIONS = 200_000;
const MAX_TOTAL_WORD_ARCHIVE_ENTRIES = 10_000;
const STRICT_UTF8 = new TextDecoder("utf-8", { fatal: true });

function requireValue(argv, index, option) {
  const value = argv[index + 1];
  if (!value || value.startsWith("--")) throw new CliUsageError(`Missing value for ${option}`);
  return value;
}

function parseArguments(argv) {
  const result = { inputs: [], wordInputs: [], output: null, force: false };
  for (let index = 0; index < argv.length; index += 1) {
    const option = argv[index];
    if (option === "--input") {
      const value = requireValue(argv, index, option);
      result.inputs.push(value);
      if (result.inputs.length + result.wordInputs.length > MAX_COMBINED_INPUTS) {
        throw new CliUsageError(`At most ${MAX_COMBINED_INPUTS} combined --input and --word-input options are allowed`);
      }
      index += 1;
    } else if (option === "--word-input") {
      const value = requireValue(argv, index, option);
      result.wordInputs.push(value);
      if (result.inputs.length + result.wordInputs.length > MAX_COMBINED_INPUTS) {
        throw new CliUsageError(`At most ${MAX_COMBINED_INPUTS} combined --input and --word-input options are allowed`);
      }
      index += 1;
    } else if (option === "--output") {
      if (result.output !== null) throw new CliUsageError("Duplicate option: --output");
      result.output = requireValue(argv, index, option);
      index += 1;
    } else if (option === "--force") {
      if (result.force) throw new CliUsageError("Duplicate option: --force");
      result.force = true;
    } else if (option?.startsWith("--")) {
      throw new CliUsageError(`Unknown option: ${option}`);
    } else {
      throw new CliUsageError(`Unexpected positional argument: ${option}`);
    }
  }
  if (result.inputs.length + result.wordInputs.length === 0) {
    throw new CliUsageError("At least one --input support bundle or --word-input DOCX is required");
  }
  if (!result.output) throw new CliUsageError("Required option missing: --output");
  return result;
}

function readBoundedRegularFile(fileName, maxBytes, option, aggregateBudget) {
  const path = resolve(fileName);
  let descriptor;
  try {
    // O_NOFOLLOW closes the final-component symlink swap on POSIX. Windows
    // does not expose FILE_FLAG_OPEN_REPARSE_POINT through Node, so it receives
    // a best-effort pre-open lstat while the descriptor still bounds the exact
    // regular file that is read.
    if (process.platform === "win32" && lstatSync(path).isSymbolicLink()) {
      throw new CliUsageError(`${option} must not reference a symbolic link: ${fileName}`);
    }
    const noFollow = process.platform === "win32" ? 0 : (fsConstants.O_NOFOLLOW ?? 0);
    descriptor = openSync(path, fsConstants.O_RDONLY | noFollow);
    const metadata = fstatSync(descriptor);
    if (!metadata.isFile()) throw new CliUsageError(`${option} must reference a regular file: ${fileName}`);
    if (!Number.isSafeInteger(metadata.size) || metadata.size < 0 || metadata.size > maxBytes) {
      throw new CliUsageError(`${option} exceeds the ${maxBytes} byte safety limit: ${fileName}`);
    }
    if (metadata.size > aggregateBudget.maxBytes - aggregateBudget.bytes) {
      throw new CliUsageError(`Combined candidate inputs exceed the ${aggregateBudget.maxBytes} byte safety limit`);
    }

    // Allocate for the descriptor's actual size plus one growth sentinel, not
    // for the per-file maximum. A concurrent shrink or growth is rejected.
    const bounded = Buffer.allocUnsafe(metadata.size + 1);
    let length = 0;
    while (length < bounded.length) {
      const read = readSync(descriptor, bounded, length, bounded.length - length, null);
      if (read === 0) break;
      length += read;
    }
    if (length !== metadata.size) {
      bounded.fill(0);
      throw new CliUsageError(`${option} changed while it was being read: ${fileName}`);
    }
    aggregateBudget.bytes += length;
    return { path, bytes: bounded.subarray(0, length) };
  } catch (error) {
    if (error instanceof CliUsageError) throw error;
    if (["ELOOP", "EMLINK"].includes(error?.code)) {
      throw new CliUsageError(`${option} must not reference a symbolic link: ${fileName}`);
    }
    throw error;
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

function readWordSource(fileName, aggregateBudget) {
  const path = resolve(fileName);
  if (extname(path).toLowerCase() !== ".docx") throw new CliUsageError(`--word-input must use the .docx extension: ${fileName}`);
  const input = readBoundedRegularFile(fileName, WORD_DEFINITION_SOURCE_LIMITS.maxArchiveBytes, "--word-input", aggregateBudget);
  try {
    const inputDigest = createHash("sha256").update(input.bytes).digest("hex");
    if (aggregateBudget.wordDigests.has(inputDigest)) return { path: input.path, source: null };
    const source = extractWordDefinitionCandidateSource({
      bytes: input.bytes,
      knownActions: DEFENDER_ACTION_DEFINITION_PACK.actions.map(entry => entry.action)
    });
    const nextUncompressedBytes = aggregateBudget.wordUncompressedBytes + source.extraction.declaredUncompressedBytes;
    const nextBlocks = aggregateBudget.wordBlocks + source.extraction.blockCount;
    const nextObservations = aggregateBudget.wordObservations + source.extraction.actionObservationCount;
    const nextArchiveEntries = aggregateBudget.wordArchiveEntries + source.extraction.archiveEntryCount;
    if (nextUncompressedBytes > MAX_TOTAL_WORD_UNCOMPRESSED_BYTES) {
      throw new CliUsageError(`Word inputs exceed the ${MAX_TOTAL_WORD_UNCOMPRESSED_BYTES} declared uncompressed byte safety limit`);
    }
    if (nextBlocks > MAX_TOTAL_WORD_BLOCKS) {
      throw new CliUsageError(`Word inputs exceed the ${MAX_TOTAL_WORD_BLOCKS} extracted block safety limit`);
    }
    if (nextObservations > MAX_TOTAL_WORD_OBSERVATIONS) {
      throw new CliUsageError(`Word inputs exceed the ${MAX_TOTAL_WORD_OBSERVATIONS} action observation safety limit`);
    }
    if (nextArchiveEntries > MAX_TOTAL_WORD_ARCHIVE_ENTRIES) {
      throw new CliUsageError(`Word inputs exceed the ${MAX_TOTAL_WORD_ARCHIVE_ENTRIES} archive entry safety limit`);
    }
    aggregateBudget.wordUncompressedBytes = nextUncompressedBytes;
    aggregateBudget.wordBlocks = nextBlocks;
    aggregateBudget.wordObservations = nextObservations;
    aggregateBudget.wordArchiveEntries = nextArchiveEntries;
    aggregateBudget.wordDigests.add(inputDigest);
    return { path: input.path, source };
  } finally {
    input.bytes.fill(0);
  }
}

function readSupportBundle(fileName, aggregateBudget) {
  const input = readBoundedRegularFile(fileName, MAX_INPUT_BYTES, "--input", aggregateBudget);
  try {
    const inputDigest = createHash("sha256").update(input.bytes).digest("hex");
    if (aggregateBudget.supportDigests.has(inputDigest)) return { path: input.path, document: null };
    let text;
    try {
      text = STRICT_UTF8.decode(input.bytes);
    } catch {
      throw new CliUsageError(`--input must contain valid UTF-8 JSON: ${fileName}`);
    }
    const document = parseJsonRejectingDuplicateKeys(text);
    aggregateBudget.supportDigests.add(inputDigest);
    return { path: input.path, document };
  } finally {
    input.bytes.fill(0);
  }
}

function uniqueResolvedInputs(fileNames) {
  const seen = new Set();
  const unique = [];
  for (const fileName of fileNames) {
    const path = resolve(fileName);
    const key = process.platform === "win32" ? path.toLowerCase() : path;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push({ fileName, path });
  }
  return unique;
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 1 && ["--help", "-h"].includes(argv[0])) {
    console.log(USAGE);
    return;
  }
  const options = parseArguments(argv);
  const outputPath = resolve(options.output);
  const plannedInputs = uniqueResolvedInputs(options.inputs);
  const plannedWordInputs = uniqueResolvedInputs(options.wordInputs);
  const normalizedOutputPath = process.platform === "win32" ? outputPath.toLowerCase() : outputPath;
  if ([...plannedInputs, ...plannedWordInputs].some(input =>
    (process.platform === "win32" ? input.path.toLowerCase() : input.path) === normalizedOutputPath)) {
    throw new CliUsageError("--output must not overwrite an input source");
  }
  const aggregateBudget = {
    bytes: 0,
    maxBytes: MAX_TOTAL_INPUT_BYTES,
    supportDigests: new Set(),
    wordDigests: new Set(),
    wordUncompressedBytes: 0,
    wordBlocks: 0,
    wordObservations: 0,
    wordArchiveEntries: 0
  };
  const inputs = [];
  const wordInputs = [];
  for (const input of plannedInputs) {
    const loaded = readSupportBundle(input.fileName, aggregateBudget);
    if (loaded.document !== null) inputs.push(loaded);
  }
  for (const input of plannedWordInputs) {
    const loaded = readWordSource(input.fileName, aggregateBudget);
    if (loaded.source !== null) wordInputs.push(loaded);
  }

  const report = await createDefenderActionCandidateReport({
    bundles: inputs.map(input => input.document),
    wordSources: wordInputs.map(input => input.source),
    sha256: value => createHash("sha256").update(value, "utf8").digest("hex")
  });
  const target = writeTextFile(outputPath, `${JSON.stringify(report, null, 2)}\n`, {
    force: options.force,
    mode: 0o600
  });
  console.log(`Candidate-Report erstellt: ${target}`);
  console.log(`${report.summary.candidateCount} candidate(s) from ${report.inputs.uniqueBundleCount} support bundle(s) and ${report.inputs.uniqueDocumentCount} Word document(s).`);
  console.log("No grants derived; the embedded definition pack was not changed.");
}

main().catch(error => printFailure(error, USAGE));

import {
  closeSync,
  fsyncSync,
  linkSync,
  lstatSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync
} from "node:fs";
import { randomBytes } from "node:crypto";
import { basename, dirname, join, resolve } from "node:path";

import {
  DuplicateJsonKeyError,
  ForbiddenJsonKeyError,
  parseJsonRejectingDuplicateKeys
} from "../src/infrastructure/importers/strict-json.mjs";

export { DuplicateJsonKeyError, ForbiddenJsonKeyError, parseJsonRejectingDuplicateKeys };

// ---------------------------------------------------------------------------
// Error types. Exit codes: 0 success (and --help), 1 failed check or runtime
// failure, 2 invocation error the caller can correct (unknown or missing
// option, invalid value, existing output file).
// ---------------------------------------------------------------------------

export class CliUsageError extends Error {
  constructor(message, { code = "cli.usage" } = {}) {
    super(message);
    this.name = "CliUsageError";
    this.code = code;
  }
}

/** Raised by parseNamedArguments for --help/-h; printFailure prints the help and exits 0. */
export class CliHelpRequest extends Error {
  constructor() {
    super("Help requested");
    this.name = "CliHelpRequest";
    this.code = "cli.help";
  }
}

/** An input file that cannot be read or parsed; the message names path and option. */
export class CliInputError extends Error {
  constructor(code, message, { path = null, option = null, cause } = {}) {
    super(message);
    this.name = "CliInputError";
    this.code = code;
    this.path = path;
    this.option = option;
    if (cause !== undefined) this.cause = cause;
  }
}

/** An output that cannot be written; never names temporary files. */
export class CliOutputError extends Error {
  constructor(code, message, { path = null, cause } = {}) {
    super(message);
    this.name = "CliOutputError";
    this.code = code;
    this.path = path;
    if (cause !== undefined) this.cause = cause;
  }
}

/** The requested output path is occupied or unusable; the caller must choose. */
export class CliOutputConflictError extends CliUsageError {
  constructor(code, message, { path = null } = {}) {
    super(message, { code });
    this.name = "CliOutputConflictError";
    this.path = path;
  }
}

export class CliOutputDurabilityError extends Error {
  constructor(path, cause, {
    directoryDurabilityConfirmed = false,
    temporaryCleanup = "complete"
  } = {}) {
    const cleanupMessage = temporaryCleanup === "failed"
      ? "The temporary file could not be removed."
      : "The temporary file was removed.";
    const durabilityMessage = directoryDurabilityConfirmed
      ? "The directory state was confirmed as durable."
      : "The directory state could not be confirmed as durably stored.";
    super(`The output may already be visible at ${path}. ${cleanupMessage} ${durabilityMessage}`);
    this.name = "CliOutputDurabilityError";
    this.code = "cli-output-durability-failed";
    this.path = path;
    this.cause = cause;
    this.directoryDurabilityConfirmed = directoryDurabilityConfirmed;
    this.temporaryCleanup = temporaryCleanup;
  }
}

// ---------------------------------------------------------------------------
// Usage and help texts
// ---------------------------------------------------------------------------

const HELP_OPTION = Object.freeze(["-h, --help", "Show this help and exit without further action."]);
export const DEFAULT_EXIT_CODES = Object.freeze([
  Object.freeze(["0", "Completed successfully."]),
  Object.freeze(["1", "Check failed or processing failed."]),
  Object.freeze(["2", "Invocation error: unknown, duplicate or missing option, invalid value, or output file already exists."])
]);

function indentedTable(rows) {
  const width = Math.min(34, Math.max(...rows.map(([left]) => left.length)) + 2);
  return rows.map(([left, right]) => (left.length + 2 > width
    ? `  ${left}\n  ${" ".repeat(width)}${right}`
    : `  ${left.padEnd(width)}${right}`)).join("\n");
}

/**
 * Describes one command line tool. `synopsis` lines are shown on usage errors,
 * the full help text on --help.
 */
export function defineCliUsage({
  command,
  summary,
  synopsis,
  description = [],
  options = [],
  exitCodes = DEFAULT_EXIT_CODES,
  examples = []
}) {
  if (typeof command !== "string" || !command) throw new TypeError("command is required");
  if (typeof summary !== "string" || !summary) throw new TypeError("summary is required");
  const synopsisLines = (Array.isArray(synopsis) ? synopsis : [synopsis]).filter(Boolean);
  if (!synopsisLines.length) throw new TypeError("synopsis is required");
  const synopsisText = `Usage:\n${synopsisLines.map(line => `  ${line}`).join("\n")}`;
  const sections = [summary, synopsisText];
  if (description.length) sections.push(description.join("\n"));
  sections.push(`Options:\n${indentedTable([...options, HELP_OPTION])}`);
  if (exitCodes.length) sections.push(`Exit codes:\n${indentedTable(exitCodes)}`);
  if (examples.length) sections.push(`Examples:\n${examples.map(line => `  ${line}`).join("\n")}`);
  const help = sections.join("\n\n");
  const hint = `Full help: ${command} --help`;
  return Object.freeze({
    command,
    summary,
    synopsis: synopsisText,
    help,
    hint,
    toString: () => synopsisText
  });
}

// Callers outside this package may still pass a plain "Usage: ..." string.
function legacyUsageText(usage) {
  return String(usage ?? "");
}

const helpTextOf = usage => (usage && typeof usage === "object" && typeof usage.help === "string" ? usage.help : legacyUsageText(usage));
const synopsisOf = usage => (usage && typeof usage === "object" && typeof usage.synopsis === "string" ? usage.synopsis : legacyUsageText(usage));
const hintOf = usage => (usage && typeof usage === "object" && typeof usage.hint === "string" ? usage.hint : null);

// ---------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------

function editDistance(left, right) {
  const previous = Array.from({ length: right.length + 1 }, (_, index) => index);
  for (let row = 1; row <= left.length; row += 1) {
    let diagonal = previous[0];
    previous[0] = row;
    for (let column = 1; column <= right.length; column += 1) {
      const above = previous[column];
      previous[column] = Math.min(
        previous[column] + 1,
        previous[column - 1] + 1,
        diagonal + (left[row - 1] === right[column - 1] ? 0 : 1)
      );
      diagonal = above;
    }
  }
  return previous[right.length];
}

function suggestion(name, known) {
  let best = null;
  let bestDistance = Infinity;
  for (const candidate of known) {
    const distance = editDistance(name, candidate);
    if (distance < bestDistance) {
      best = candidate;
      bestDistance = distance;
    }
  }
  return best && bestDistance <= Math.max(2, Math.floor(name.length / 4)) ? best : null;
}

const isHelpArgument = argument => argument === "--help" || argument === "-h";
// A following token is taken as the next option, not as a value, only when it
// looks like one ("--name" or "-x"); "-" (standard output) and "-5" are values.
const looksLikeOption = argument => argument.startsWith("--") || /^-[A-Za-z]$/u.test(argument);

/**
 * Parses `--name value`, `--name=value` and boolean `--flag` options. Unknown,
 * duplicate and empty options are invocation errors; `--help`/`-h` anywhere
 * raises CliHelpRequest. Positional arguments are rejected unless
 * `positionals: true`, in which case they are returned in `parsed._`.
 */
export function parseNamedArguments(argv, { values = [], booleans = [], positionals = false } = {}) {
  const valueNames = new Set(values);
  const booleanNames = new Set(booleans);
  const known = [...valueNames, ...booleanNames];
  if (argv.some(isHelpArgument)) throw new CliHelpRequest();
  const parsed = {};
  const positionalValues = [];
  let optionsEnded = false;
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (optionsEnded || argument === "-" || !argument.startsWith("-")) {
      if (!positionals) throw new CliUsageError(`Unexpected argument: ${argument}. Options start with --.`);
      positionalValues.push(argument);
      continue;
    }
    if (argument === "--") {
      optionsEnded = true;
      continue;
    }
    const separator = argument.indexOf("=");
    const name = separator > 2 ? argument.slice(0, separator) : argument;
    const inlineValue = separator > 2 ? argument.slice(separator + 1) : undefined;
    if (!valueNames.has(name) && !booleanNames.has(name)) {
      const hint = suggestion(name, known);
      throw new CliUsageError(`Unknown option: ${name}.${hint ? ` Did you mean ${hint}?` : ""}`, { code: "cli.unknown-option" });
    }
    if (Object.hasOwn(parsed, name)) throw new CliUsageError(`Option specified more than once: ${name}`, { code: "cli.duplicate-option" });
    if (booleanNames.has(name)) {
      if (inlineValue !== undefined) throw new CliUsageError(`The option ${name} does not take a value.`, { code: "cli.unexpected-value" });
      parsed[name] = true;
      continue;
    }
    let value = inlineValue;
    if (value === undefined) {
      value = argv[index + 1];
      if (value === undefined || looksLikeOption(value)) {
        throw new CliUsageError(`Missing value for ${name}.`, { code: "cli.missing-value" });
      }
      index += 1;
    }
    if (!value.trim()) {
      throw new CliUsageError(`An empty value for ${name} is not allowed.`, { code: "cli.empty-value" });
    }
    parsed[name] = value;
  }
  if (positionals) parsed._ = positionalValues;
  return parsed;
}

export function requireOption(options, name) {
  const value = options[name];
  if (typeof value !== "string" || !value.trim()) {
    throw new CliUsageError(`Required option missing: ${name}`, { code: "cli.missing-option" });
  }
  return value;
}

export function parseNonNegativeSafeInteger(value, optionName) {
  if (value === undefined) return undefined;
  if (!/^(?:0|[1-9][0-9]*)$/u.test(value)) {
    throw new CliUsageError(`${optionName} must be a non-negative integer.`, { code: "cli.invalid-value" });
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) {
    throw new CliUsageError(`${optionName} exceeds the safe integer range.`, { code: "cli.invalid-value" });
  }
  return parsed;
}

export function parseVerificationTime(value, optionName = "--now") {
  if (value === undefined) return undefined;
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) {
    throw new CliUsageError(`${optionName} must be a valid timestamp (ISO 8601, e.g. 2026-09-27T10:00:00Z).`, { code: "cli.invalid-value" });
  }
  return parsed;
}

/** Validates a profile option against an own-property allowlist. */
export function parseProfileOption(options, name, profiles, fallback) {
  const value = options[name] ?? fallback;
  if (!Object.hasOwn(profiles, value)) {
    throw new CliUsageError(`${name} is not supported: ${value}. Allowed: ${Object.keys(profiles).join(", ")}.`, { code: "cli.invalid-value" });
  }
  return value;
}

// ---------------------------------------------------------------------------
// Input files
// ---------------------------------------------------------------------------

const optionSuffix = option => (option ? ` (${option})` : "");

function readInput(fileName, option) {
  const path = resolve(fileName);
  try {
    return { path, text: readFileSync(path, "utf8") };
  } catch (error) {
    const suffix = optionSuffix(option);
    if (error?.code === "ENOENT") {
      throw new CliInputError("cli.input-not-found", `Input file not found: ${path}${suffix}`, { path, option, cause: error });
    }
    if (error?.code === "EISDIR") {
      throw new CliInputError("cli.input-is-directory", `Input path is a directory, not a file: ${path}${suffix}`, { path, option, cause: error });
    }
    if (error?.code === "EACCES" || error?.code === "EPERM") {
      throw new CliInputError("cli.input-unreadable", `No read permission for the input file: ${path}${suffix}`, { path, option, cause: error });
    }
    throw new CliInputError("cli.input-unreadable", `Input file could not be read: ${path}${suffix} (${error?.code || error?.name || "Error"})`, { path, option, cause: error });
  }
}

export function readJsonFile(fileName, { option = null } = {}) {
  const { path, text } = readInput(fileName, option);
  try {
    return { path, document: parseJsonRejectingDuplicateKeys(text) };
  } catch (error) {
    const suffix = optionSuffix(option);
    if (error instanceof DuplicateJsonKeyError || error?.code === "json.duplicate-key") {
      throw new CliInputError("json.duplicate-key", `The input file contains a duplicate JSON key: ${path}${suffix}. ${error.message}`, { path, option, cause: error });
    }
    if (error instanceof ForbiddenJsonKeyError || error?.code === "json.forbidden-key") {
      throw new CliInputError("json.forbidden-key", `The input file contains a forbidden JSON key: ${path}${suffix}. ${error.message}`, { path, option, cause: error });
    }
    throw new CliInputError("json.parse", `The input file is not valid JSON: ${path}${suffix}. ${error?.message ?? ""}`.trim(), { path, option, cause: error });
  }
}

export function readTextFile(fileName, { option = null } = {}) {
  return readInput(fileName, option);
}

// ---------------------------------------------------------------------------
// Atomic output
// ---------------------------------------------------------------------------

function assertOutputTarget(path, { force, overwriteOption }) {
  const directory = dirname(path);
  let directoryStat;
  try {
    directoryStat = statSync(directory);
  } catch (error) {
    if (error?.code === "ENOENT" || error?.code === "ENOTDIR") {
      throw new CliOutputConflictError("cli.output-directory-missing", `Target directory does not exist: ${directory}`, { path });
    }
    throw new CliOutputError("cli.output-failed", `Target directory cannot be checked: ${directory} (${error?.code || error?.name || "Error"})`, { path, cause: error });
  }
  if (!directoryStat.isDirectory()) {
    throw new CliOutputConflictError("cli.output-directory-missing", `Target directory is not a directory: ${directory}`, { path });
  }
  let targetStat = null;
  try {
    targetStat = lstatSync(path);
  } catch (error) {
    if (error?.code !== "ENOENT") {
      throw new CliOutputError("cli.output-failed", `Output path cannot be checked: ${path} (${error?.code || error?.name || "Error"})`, { path, cause: error });
    }
  }
  if (targetStat?.isDirectory()) {
    throw new CliOutputConflictError("cli.output-is-directory", `Output path is a directory: ${path}`, { path });
  }
  if (targetStat && !force) throw outputExists(path, overwriteOption);
}

function outputExists(path, overwriteOption) {
  return new CliOutputConflictError(
    "cli.output-exists",
    overwriteOption
      ? `Output file already exists: ${path}. Overwrite deliberately with ${overwriteOption} or choose a different path.`
      : `Output file already exists: ${path}. Existing files are never overwritten; choose a new path.`,
    { path }
  );
}

function outputFailure(path, error) {
  if (error instanceof CliUsageError || error instanceof CliOutputError || error instanceof CliOutputDurabilityError) return error;
  const directory = dirname(path);
  if (error?.code === "ENOENT" || error?.code === "ENOTDIR") {
    return new CliOutputConflictError("cli.output-directory-missing", `Target directory does not exist: ${directory}`, { path });
  }
  if (error?.code === "EACCES" || error?.code === "EPERM" || error?.code === "EROFS") {
    return new CliOutputError("cli.output-permission-denied", `No write permission in the target directory: ${directory}`, { path, cause: error });
  }
  if (error?.code === "ENOSPC" || error?.code === "EDQUOT") {
    return new CliOutputError("cli.output-no-space", `Not enough disk space in the target directory: ${directory}`, { path, cause: error });
  }
  return new CliOutputError("cli.output-failed", `Output file could not be written: ${path} (${error?.code || error?.name || "Error"})`, { path, cause: error });
}

function createTemporaryOutput(target, mode) {
  const directory = dirname(target);
  const prefix = `.${basename(target)}.${process.pid}.`;
  for (let attempt = 0; attempt < 16; attempt += 1) {
    const temporaryPath = join(directory, `${prefix}${randomBytes(8).toString("hex")}.tmp`);
    try {
      const descriptor = openSync(temporaryPath, "wx", mode);
      return { descriptor, temporaryPath };
    } catch (error) {
      if (error?.code !== "EEXIST") throw outputFailure(target, error);
    }
  }
  throw new CliOutputError("cli.output-failed", `A temporary file could not be created next to ${target}.`, { path: target });
}

function resolveDirectoryDurability(adapter) {
  if (adapter !== undefined && (adapter === null || typeof adapter !== "object")) {
    throw new TypeError("durability must be an object when provided");
  }
  const platform = adapter?.platform ?? process.platform;
  const observer = adapter?.observer;
  const openDirectory = adapter?.openDirectory ?? (directory => openSync(directory, "r"));
  const syncDirectory = adapter?.syncDirectory ?? (descriptor => fsyncSync(descriptor));
  const closeDirectory = adapter?.closeDirectory ?? (descriptor => closeSync(descriptor));
  const unlinkTemporary = adapter?.unlinkTemporary ?? (temporaryPath => unlinkSync(temporaryPath));
  if (typeof platform !== "string" || !platform) throw new TypeError("durability.platform must be a non-empty string");
  if (observer !== undefined && typeof observer !== "function") {
    throw new TypeError("durability.observer must be a function");
  }
  for (const [name, operation] of Object.entries({
    openDirectory,
    syncDirectory,
    closeDirectory,
    unlinkTemporary
  })) {
    if (typeof operation !== "function") throw new TypeError(`durability.${name} must be a function`);
  }
  return { platform, observer, openDirectory, syncDirectory, closeDirectory, unlinkTemporary };
}

function syncContainingDirectory(target, durability) {
  const directory = dirname(target);
  const step = "cli-output-directory-fsync";
  if (durability.platform === "win32") {
    durability.observer?.(`unavailable:${step}`);
    return false;
  }

  let descriptor;
  let descriptorOpen = false;
  let closeAttempted = false;
  try {
    durability.observer?.(`before:${step}`);
    descriptor = durability.openDirectory(directory);
    descriptorOpen = true;
    durability.syncDirectory(descriptor);
    closeAttempted = true;
    durability.closeDirectory(descriptor);
    descriptorOpen = false;
    durability.observer?.(`after:${step}`);
    return true;
  } catch (error) {
    let closeError;
    if (descriptorOpen && !closeAttempted) {
      try {
        closeAttempted = true;
        durability.closeDirectory(descriptor);
      } catch (caughtCloseError) {
        closeError = caughtCloseError;
      }
    }
    const cause = closeError
      ? new AggregateError([error, closeError], "Directory durability and descriptor cleanup both failed.")
      : error;
    throw new CliOutputDurabilityError(target, cause);
  }
}

/**
 * Writes through a same-directory temporary file and publishes it atomically.
 * Without `force`, hard-link publication is an atomic no-clobber operation.
 * POSIX publication only succeeds after the containing directory is fsynced;
 * Windows exposes that unavailable boundary to an optional durability observer.
 * Failures are reported with the target path only, never with the name of the
 * temporary file. `overwriteOption` names the flag that permits overwriting
 * (null for tools that never overwrite, such as key generation).
 */
export function writeTextFile(fileName, text, {
  force = false,
  mode = 0o644,
  durability,
  overwriteOption = "--force"
} = {}) {
  const path = resolve(fileName);
  const directoryDurability = resolveDirectoryDurability(durability);
  assertOutputTarget(path, { force, overwriteOption });
  const { descriptor, temporaryPath } = createTemporaryOutput(path, mode);
  let descriptorOpen = true;
  let temporaryExists = true;
  let preservePublishedTemporary = false;
  try {
    try {
      writeFileSync(descriptor, text, { encoding: "utf8" });
      fsyncSync(descriptor);
      closeSync(descriptor);
      descriptorOpen = false;
    } catch (error) {
      throw outputFailure(path, error);
    }

    if (force) {
      try {
        renameSync(temporaryPath, path);
      } catch (error) {
        if (error?.code === "EISDIR" || error?.code === "ENOTEMPTY" || error?.code === "EEXIST") {
          throw new CliOutputConflictError("cli.output-is-directory", `Output path is a directory: ${path}`, { path });
        }
        throw outputFailure(path, error);
      }
      temporaryExists = false;
    } else {
      try {
        linkSync(temporaryPath, path);
      } catch (error) {
        if (error?.code === "EEXIST") throw outputExists(path, overwriteOption);
        if (error?.code === "EPERM" || error?.code === "ENOTSUP" || error?.code === "EOPNOTSUPP" || error?.code === "EXDEV") {
          throw new CliOutputError(
            "cli.output-hardlink-unsupported",
            `The file system of ${dirname(path)} does not support atomic publication without overwriting (hard links). Choose a different target directory${overwriteOption ? ` or use ${overwriteOption}` : ""}.`,
            { path, cause: error }
          );
        }
        throw outputFailure(path, error);
      }
      try {
        directoryDurability.unlinkTemporary(temporaryPath);
        temporaryExists = false;
      } catch (cleanupError) {
        preservePublishedTemporary = true;
        let directoryDurabilityConfirmed = false;
        let directoryError;
        try {
          directoryDurabilityConfirmed = syncContainingDirectory(path, directoryDurability);
        } catch (error) {
          directoryError = error;
        }
        const cause = directoryError
          ? new AggregateError(
              [cleanupError, directoryError.cause ?? directoryError],
              "Atomic publication cleanup and directory durability both failed."
            )
          : cleanupError;
        throw new CliOutputDurabilityError(path, cause, {
          directoryDurabilityConfirmed,
          temporaryCleanup: "failed"
        });
      }
    }
    syncContainingDirectory(path, directoryDurability);
    return path;
  } finally {
    if (descriptorOpen) {
      try { closeSync(descriptor); } catch { /* already closed by the runtime */ }
    }
    if (temporaryExists && !preservePublishedTemporary) {
      try { directoryDurability.unlinkTemporary(temporaryPath); } catch { /* preserve the original failure */ }
    }
  }
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

const SEVERITY_LABELS = Object.freeze({ error: "Error", warning: "Warning", info: "Notice" });
export const severityLabel = severity => SEVERITY_LABELS[severity] || SEVERITY_LABELS.error;

// Wording for failures raised by shared integrity modules; the original
// technical message is still printed as detail.
const FAILURE_MESSAGES = Object.freeze({
  "key.invalid-private": "The private key is not a valid Ed25519 key in PEM format.",
  "key.invalid-public": "The public key is not a valid Ed25519 key in PEM format.",
  "signature.invalid-signed-at": "The signing time (--signed-at) is not a valid, canonical UTC timestamp.",
  "evidence-bundle.input-invalid": "The input for the evidence bundle must be a JSON object."
});

export function printFailure(error, usage) {
  if (error instanceof CliHelpRequest) {
    process.stdout.write(`${helpTextOf(usage)}\n`);
    process.exitCode = 0;
    return;
  }
  if (error instanceof CliUsageError) {
    console.error(`Usage error · ${error.message}`);
    console.error(synopsisOf(usage));
    const hint = hintOf(usage);
    if (hint) console.error(hint);
    process.exitCode = 2;
    return;
  }
  const code = error?.code || error?.name || "Error";
  const technical = error?.message ?? String(error);
  const known = typeof code === "string" && Object.hasOwn(FAILURE_MESSAGES, code) ? FAILURE_MESSAGES[code] : null;
  console.error(`Failed · ${code}: ${known ?? technical}`);
  if (known && technical && technical !== known) console.error(`  Technical details: ${technical}`);
  for (const diagnostic of error?.diagnostics || []) {
    console.error(`  ${severityLabel(diagnostic.severity)} ${diagnostic.code} ${diagnostic.path || "/"}: ${diagnostic.message}`);
  }
  process.exitCode = 1;
}

/** Runs a synchronous or asynchronous CLI body and reports every failure uniformly. */
export async function runCli(usage, main) {
  try {
    await main();
  } catch (error) {
    printFailure(error, usage);
  }
}

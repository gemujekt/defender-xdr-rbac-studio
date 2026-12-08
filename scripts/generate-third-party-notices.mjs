import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const defaultProjectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const normalizeText = value => value.replaceAll("\r\n", "\n").replaceAll("\r", "\n").replace(/\n*$/, "\n");

const atomicWrite = (fileName, content) => {
  mkdirSync(dirname(fileName), { recursive: true });
  const temporaryPath = `${fileName}.tmp-${process.pid}`;
  try {
    writeFileSync(temporaryPath, content);
    renameSync(temporaryPath, fileName);
  } finally {
    rmSync(temporaryPath, { force: true });
  }
};

const findLicenseFile = packageDirectory => {
  const candidates = readdirSync(packageDirectory)
    .filter(name => /^(?:licen[cs]e|copying)(?:\..*)?$/i.test(name))
    .sort((left, right) => left.localeCompare(right, "en"));
  if (!candidates.length) throw new Error(`No license text found in ${packageDirectory}`);
  return join(packageDirectory, candidates[0]);
};

export function createThirdPartyNotices({ projectRoot = defaultProjectRoot } = {}) {
  const lock = JSON.parse(readFileSync(join(projectRoot, "package-lock.json"), "utf8"));
  const productionEntries = Object.entries(lock.packages || {})
    .filter(([packagePath, metadata]) => packagePath.startsWith("node_modules/") && metadata.dev !== true)
    .map(([packagePath]) => packagePath);
  const packages = new Map();

  for (const packagePath of productionEntries) {
    if (packagePath.split("/").includes("..")) throw new Error(`Unsafe package-lock path: ${packagePath}`);
    const packageDirectory = resolve(projectRoot, packagePath);
    const metadata = JSON.parse(readFileSync(join(packageDirectory, "package.json"), "utf8"));
    const identifier = `${metadata.name}@${metadata.version}`;
    if (packages.has(identifier)) continue;
    const license = Array.isArray(metadata.license)
      ? metadata.license.join(" OR ")
      : typeof metadata.license === "object"
        ? metadata.license.type
        : metadata.license;
    if (typeof license !== "string" || !license.trim()) throw new Error(`${identifier} has no machine-readable license metadata`);
    packages.set(identifier, {
      identifier,
      license: license.trim(),
      text: normalizeText(readFileSync(findLicenseFile(packageDirectory), "utf8")).trimEnd()
    });
  }

  const sections = [...packages.values()]
    .sort((left, right) => left.identifier.localeCompare(right.identifier, "en"))
    .map(item => `${"=".repeat(78)}\n${item.identifier}\nLicense: ${item.license}\n${"-".repeat(78)}\n${item.text}`);
  return normalizeText([
    "Defender XDR Access Assurance Workbench – Third-Party Notices",
    "",
    "Generated deterministically from package-lock.json and installed production packages.",
    "This file covers third-party components; the project license is distributed separately.",
    "",
    ...sections
  ].join("\n"));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const outputIndex = process.argv.indexOf("--output");
  if (outputIndex >= 0 && !process.argv[outputIndex + 1]) throw new Error("--output requires a path");
  const outputPath = resolve(outputIndex >= 0 ? process.argv[outputIndex + 1] : join(defaultProjectRoot, "THIRD_PARTY_NOTICES.txt"));
  const notices = createThirdPartyNotices();
  // Without --check nothing ever re-derives this legal artifact: the CI gate only
  // asserts that the committed file is git-clean, never that it is still correct.
  if (process.argv.includes("--check")) {
    const current = existsSync(outputPath) ? readFileSync(outputPath, "utf8") : null;
    if (current !== notices) {
      console.error(`third-party notices are out of date: ${outputPath}. Run npm run notices:generate and commit the result.`);
      process.exit(1);
    }
    console.log(`third-party notices current: ${outputPath}`);
  } else {
    atomicWrite(outputPath, notices);
    console.log(`third-party notices generated: ${outputPath}`);
  }
}

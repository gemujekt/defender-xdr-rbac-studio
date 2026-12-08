import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync
} from "node:fs";
import { dirname, join, parse, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";

import { canonicalizeJson } from "../src/infrastructure/integrity/canonical-json.mjs";
import { build } from "./build.mjs";

export const RELEASE_BUNDLE_SCHEMA_VERSION = "1.0.0";
export const RELEASE_BUNDLE_MANIFEST = "release-bundle-manifest.json";
export const RELEASE_BUNDLE_CHECKSUMS = "RELEASE-SHA256SUMS";

const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const releaseBuilderPath = fileURLToPath(import.meta.url);
const MAX_SOURCE_DATE_EPOCH = 253_402_300_799;
// Reviewed project documents that ship with every release. They are copied
// byte for byte from the release commit, so the bundle stays reproducible.
export const RELEASE_DOCUMENT_SOURCES = Object.freeze([
  ["SECURITY.md", "SECURITY.md"],
  ["PRIVACY.md", "PRIVACY.md"],
  ["SUPPLY-CHAIN.md", "SUPPLY-CHAIN.md"],
  ["VEX.cdx.json", "docs/security/vex.cdx.json"],
  ["NPM-AUDIT-SUMMARY.json", "docs/security/npm-audit-summary.json"]
]);
const CORE_PAYLOAD_NAMES = Object.freeze([
  "defender-xdr-rbac-studio.html",
  "build-manifest.json",
  "SHA256SUMS",
  "THIRD_PARTY_NOTICES.txt",
  "sbom.cdx.json",
  ...RELEASE_DOCUMENT_SOURCES.map(([name]) => name)
]);
const OPTIONAL_PAYLOAD_NAMES = Object.freeze(["LICENSE", "NOTICE"]);
export const RELEASE_BUNDLE_ALLOWED_FILES = Object.freeze([
  ...CORE_PAYLOAD_NAMES,
  ...OPTIONAL_PAYLOAD_NAMES,
  RELEASE_BUNDLE_MANIFEST,
  RELEASE_BUNDLE_CHECKSUMS
]);
const ALL_BUNDLE_NAMES = new Set(RELEASE_BUNDLE_ALLOWED_FILES);

const sha256 = value => createHash("sha256").update(value).digest("hex");
const isPlainObject = value => Boolean(value) && typeof value === "object" && !Array.isArray(value);

export class ReleaseBundleError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "ReleaseBundleError";
    this.code = code;
  }
}

const fail = (code, message) => {
  throw new ReleaseBundleError(code, message);
};

export function parseSourceDateEpoch(value, label = "SOURCE_DATE_EPOCH") {
  const text = String(value ?? "");
  if (!/^(?:0|[1-9][0-9]*)$/u.test(text)) {
    fail("release.source-date-epoch.invalid", `${label} must be a non-negative integer number of Unix seconds.`);
  }
  const epoch = Number(text);
  if (!Number.isSafeInteger(epoch) || epoch > MAX_SOURCE_DATE_EPOCH) {
    fail("release.source-date-epoch.range", `${label} is outside the supported RFC 3339 range.`);
  }
  return epoch;
}

export function resolveSourceDateEpoch({ explicit, environment = process.env.SOURCE_DATE_EPOCH } = {}) {
  if (explicit !== undefined) return parseSourceDateEpoch(explicit, "--source-date-epoch");
  if (environment !== undefined && environment !== "") return parseSourceDateEpoch(environment);
  fail(
    "release.source-date-epoch.missing",
    "A deterministic timestamp is required. Pass --source-date-epoch or set SOURCE_DATE_EPOCH."
  );
}

const sourceDateIso = epoch => new Date(epoch * 1_000).toISOString();

const deterministicUuid = digestHex => {
  const bytes = Buffer.from(digestHex.slice(0, 32), "hex");
  bytes[6] = (bytes[6] & 0x0f) | 0x80;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
};

const readJson = (fileName, label) => {
  let document;
  try {
    document = JSON.parse(readFileSync(fileName, "utf8"));
  } catch (error) {
    fail("release.json.invalid", `${label} is not valid JSON: ${error.message}`);
  }
  if (!isPlainObject(document)) fail("release.json.shape", `${label} must contain a JSON object.`);
  return document;
};

const assertSafeFileName = name => {
  if (typeof name !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/u.test(name)) {
    fail("release.file-name.invalid", `Unsafe release-bundle file name: ${String(name)}`);
  }
  return name;
};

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

const prepareExactOutputDirectory = outputDirectory => {
  const resolved = resolve(outputDirectory);
  if (resolved === parse(resolved).root || resolved === projectRoot) {
    fail("release.output-directory.unsafe", `Refusing unsafe release output directory: ${resolved}`);
  }
  if (existsSync(resolved)) {
    const metadata = lstatSync(resolved);
    if (metadata.isSymbolicLink() || !metadata.isDirectory()) {
      fail("release.output-directory.unsafe", `Release output must be a real directory, not a link or file: ${resolved}`);
    }
  }
  mkdirSync(resolved, { recursive: true });
  for (const entry of readdirSync(resolved, { withFileTypes: true })) {
    if (!entry.isFile() || !ALL_BUNDLE_NAMES.has(entry.name)) {
      fail(
        "release.output-directory.not-empty",
        `Release output contains an unexpected entry and was not modified: ${entry.name}`
      );
    }
  }
  for (const name of ALL_BUNDLE_NAMES) rmSync(join(resolved, name), { force: true });
  return resolved;
};

const runNpmSbom = ({ sourceDateEpoch }) => {
  const command = process.platform === "win32" ? "npm.cmd" : "npm";
  const result = spawnSync(command, ["sbom", "--sbom-format", "cyclonedx", "--omit=dev"], {
    cwd: projectRoot,
    encoding: "utf8",
    env: { ...process.env, SOURCE_DATE_EPOCH: String(sourceDateEpoch) },
    maxBuffer: 32 * 1024 * 1024,
    stdio: "pipe"
  });
  if (result.status !== 0) {
    fail(
      "release.sbom.command-failed",
      `npm sbom failed with status ${String(result.status)}: ${(result.stderr || result.stdout || "no output").trim()}`
    );
  }
  let document;
  try {
    document = JSON.parse(result.stdout);
  } catch (error) {
    fail("release.sbom.invalid-json", `npm sbom returned invalid JSON: ${error.message}`);
  }
  return document;
};

const findBuildInput = (buildManifest, path) => {
  const input = Array.isArray(buildManifest.inputs)
    ? buildManifest.inputs.find(item => item?.path === path)
    : null;
  if (!input || !/^[a-f0-9]{64}$/u.test(input.sha256 || "")) {
    fail("release.build-input.missing", `Build manifest is missing hashed input provenance for ${path}.`);
  }
  return input;
};

const canonicalReleaseInput = ({ buildManifest, buildManifestSha256, sbomBase, sourceDateEpoch, releaseBuilderSha256 }) => {
  if (!/^[a-f0-9]{64}$/u.test(buildManifestSha256 || "")) {
    fail("release.build-manifest.digest", "Build manifest SHA-256 is missing or invalid.");
  }
  const packageInput = findBuildInput(buildManifest, "package.json");
  const packageLockInput = findBuildInput(buildManifest, "package-lock.json");
  const nodeVersionInput = findBuildInput(buildManifest, ".node-version");
  const buildGeneratorInput = findBuildInput(buildManifest, "scripts/build.mjs");
  return {
    schemaVersion: RELEASE_BUNDLE_SCHEMA_VERSION,
    sourceDateEpoch,
    buildManifestSha256,
    packageJsonSha256: packageInput.sha256,
    packageLockSha256: packageLockInput.sha256,
    nodeVersionSha256: nodeVersionInput.sha256,
    buildGeneratorSha256: buildGeneratorInput.sha256,
    releaseGeneratorSha256: releaseBuilderSha256,
    sbomBaseSha256: sha256(Buffer.from(canonicalizeJson(sbomBase), "utf8"))
  };
};

const normalizeSbom = ({ rawSbom, buildManifest, buildManifestSha256, packageDocument, sourceDateEpoch, releaseBuilderSha256 }) => {
  if (!isPlainObject(rawSbom) || rawSbom.bomFormat !== "CycloneDX" || !isPlainObject(rawSbom.metadata)) {
    fail("release.sbom.shape", "npm sbom did not return the expected CycloneDX object with metadata.");
  }
  const rootComponent = rawSbom.metadata.component;
  const expectedPurl = `pkg:npm/${packageDocument.name}@${packageDocument.version}`;
  if (!isPlainObject(rootComponent) || rootComponent.version !== packageDocument.version
      || rootComponent.purl !== expectedPurl) {
    fail("release.sbom.component", "CycloneDX root component does not match package.json identity and version.");
  }
  const sbomBase = structuredClone(rawSbom);
  delete sbomBase.serialNumber;
  delete sbomBase.metadata.timestamp;
  sbomBase.metadata.component.type = "application";
  sbomBase.metadata.component.name = packageDocument.name;
  sbomBase.metadata.component.version = packageDocument.version;
  sbomBase.metadata.component["bom-ref"] = `${packageDocument.name}@${packageDocument.version}`;
  sbomBase.metadata.component.purl = expectedPurl;
  const canonicalInput = canonicalReleaseInput({
    buildManifest,
    buildManifestSha256,
    sbomBase,
    sourceDateEpoch,
    releaseBuilderSha256
  });
  const inputSha256 = sha256(Buffer.from(canonicalizeJson(canonicalInput), "utf8"));
  const serialNumber = `urn:uuid:${deterministicUuid(inputSha256)}`;
  const timestamp = sourceDateIso(sourceDateEpoch);
  const normalized = structuredClone(sbomBase);
  normalized.serialNumber = serialNumber;
  normalized.metadata.timestamp = timestamp;
  return {
    bytes: Buffer.from(`${canonicalizeJson(normalized)}\n`, "utf8"),
    canonicalInput,
    inputSha256,
    serialNumber,
    timestamp
  };
};

const artifactRecord = ({ name, content }) => ({
  name,
  bytes: content.byteLength,
  sha256: sha256(content)
});

const expectedBuildArtifact = (buildManifest, path, content) => {
  const record = Array.isArray(buildManifest.artifacts)
    ? buildManifest.artifacts.find(item => item?.path === path)
    : null;
  if (!record) fail("release.build-artifact.missing", `Build manifest does not attest ${path}.`);
  if (record.bytes !== content.byteLength || record.sha256 !== sha256(content)) {
    fail("release.build-artifact.mismatch", `Built artifact does not match its manifest entry: ${path}.`);
  }
};

const copyBuildPayload = ({ buildRoot, buildManifest, requireLicense }) => {
  const mappings = [
    ["defender-xdr-rbac-studio.html", "dist/defender-xdr-rbac-studio.html"],
    ["build-manifest.json", "dist/build-manifest.json"],
    ["SHA256SUMS", "dist/SHA256SUMS"],
    ["THIRD_PARTY_NOTICES.txt", "dist/THIRD_PARTY_NOTICES.txt"],
    ["LICENSE", "dist/LICENSE"],
    ["NOTICE", "dist/NOTICE"]
  ];
  const files = [];
  for (const [name, relativePath] of mappings) {
    const path = join(buildRoot, relativePath);
    if (!existsSync(path)) {
      if (name === "LICENSE" && requireLicense) {
        fail("release.license.missing", "LICENSE is required for a publishable release bundle.");
      }
      if (OPTIONAL_PAYLOAD_NAMES.includes(name)) continue;
      fail("release.payload.missing", `Required generated release payload is missing: ${relativePath}.`);
    }
    const content = readFileSync(path);
    if (!["build-manifest.json", "SHA256SUMS"].includes(name)) {
      expectedBuildArtifact(buildManifest, relativePath, content);
    }
    files.push({ name, content });
  }
  for (const [name, relativePath] of RELEASE_DOCUMENT_SOURCES) {
    const path = join(projectRoot, relativePath);
    if (!existsSync(path)) fail("release.document.missing", `Release document is missing: ${relativePath}.`);
    files.push({ name, content: readFileSync(path) });
  }
  return files;
};

export function computeReleaseBundleDigest(files) {
  const records = [...files]
    .map(file => artifactRecord(file))
    .sort((left, right) => left.name.localeCompare(right.name, "en"));
  return sha256(Buffer.from(canonicalizeJson(records), "utf8"));
}

const assertHexDigest = (value, label) => {
  if (!/^[a-f0-9]{64}$/u.test(value || "")) fail("release.digest.invalid", `${label} must be a lowercase SHA-256 digest.`);
};

const equalCanonical = (left, right) => canonicalizeJson(left) === canonicalizeJson(right);
const assertExactKeys = (value, expected, label) => {
  if (!isPlainObject(value)) fail("release.manifest.shape", `${label} must be an object.`);
  const actual = Object.keys(value).sort();
  const wanted = [...expected].sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    fail("release.manifest.closed", `${label} contains missing or unknown fields.`);
  }
};

export function verifyReleaseBundle({
  directory = join(projectRoot, "dist", "release-bundle"),
  expectedSourceDateEpoch,
  requireLicense = false,
  verifyLocalGenerator = true,
  matchBuildRoot
} = {}) {
  const bundleDirectory = resolve(directory);
  if (!existsSync(bundleDirectory) || !statSync(bundleDirectory).isDirectory()) {
    fail("release.bundle.missing", `Release-bundle directory does not exist: ${bundleDirectory}`);
  }
  if (lstatSync(bundleDirectory).isSymbolicLink()) {
    fail("release.bundle.entry", `Release-bundle directory must not be a symbolic link: ${bundleDirectory}`);
  }
  const actualNames = readdirSync(bundleDirectory, { withFileTypes: true }).map(entry => {
    if (!entry.isFile()) fail("release.bundle.entry", `Release bundle contains a non-file entry: ${entry.name}`);
    return assertSafeFileName(entry.name);
  }).sort((left, right) => left.localeCompare(right, "en"));
  const manifestPath = join(bundleDirectory, RELEASE_BUNDLE_MANIFEST);
  const manifestBytes = readFileSync(manifestPath);
  const manifest = readJson(manifestPath, RELEASE_BUNDLE_MANIFEST);
  if (!manifestBytes.equals(Buffer.from(`${canonicalizeJson(manifest)}\n`, "utf8"))) {
    fail("release.manifest.non-canonical", `${RELEASE_BUNDLE_MANIFEST} is not canonical RFC 8785 JSON.`);
  }
  if (manifest.schemaVersion !== RELEASE_BUNDLE_SCHEMA_VERSION || manifest.reproducible !== true
      || manifest.canonicalization !== "RFC8785") {
    fail("release.manifest.contract", "Release-bundle manifest has an unsupported contract or is not reproducible.");
  }
  assertExactKeys(manifest, [
    "schemaVersion", "package", "sourceDateEpoch", "createdAt", "reproducible", "canonicalization",
    "canonicalInput", "sbom", "payload", "artifacts", "checksums"
  ], "Release manifest");
  assertExactKeys(manifest.package, ["name", "version"], "Release package identity");
  assertExactKeys(manifest.canonicalInput, ["sha256", "fields"], "Canonical release input");
  assertExactKeys(manifest.canonicalInput.fields, [
    "schemaVersion", "sourceDateEpoch", "buildManifestSha256", "packageJsonSha256", "packageLockSha256",
    "nodeVersionSha256", "buildGeneratorSha256", "releaseGeneratorSha256", "sbomBaseSha256"
  ], "Canonical release input fields");
  assertExactKeys(manifest.sbom, ["format", "serialNumber", "sha256"], "Release SBOM identity");
  assertExactKeys(manifest.payload, ["algorithm", "sha256"], "Release payload identity");
  assertExactKeys(manifest.checksums, ["algorithm", "file", "covers"], "Release checksum contract");
  const epoch = parseSourceDateEpoch(manifest.sourceDateEpoch, "manifest.sourceDateEpoch");
  if (expectedSourceDateEpoch !== undefined
      && epoch !== parseSourceDateEpoch(expectedSourceDateEpoch, "expected source date epoch")) {
    fail("release.source-date-epoch.mismatch", "Release bundle does not match the expected SOURCE_DATE_EPOCH.");
  }
  if (manifest.createdAt !== sourceDateIso(epoch)) {
    fail("release.timestamp.mismatch", "Release manifest timestamp is not derived from SOURCE_DATE_EPOCH.");
  }
  if (!isPlainObject(manifest.package) || typeof manifest.package.name !== "string"
      || typeof manifest.package.version !== "string") {
    fail("release.package.invalid", "Release manifest package identity is invalid.");
  }
  if (!Array.isArray(manifest.artifacts) || manifest.artifacts.length < CORE_PAYLOAD_NAMES.length) {
    fail("release.artifacts.invalid", "Release manifest has no complete artifact inventory.");
  }
  const artifactNames = new Set();
  for (const record of manifest.artifacts) {
    if (!isPlainObject(record)) fail("release.artifact.invalid", "Release artifact record must be an object.");
    assertExactKeys(record, ["name", "bytes", "sha256"], "Release artifact record");
    const name = assertSafeFileName(record.name);
    if (artifactNames.has(name)) fail("release.artifact.duplicate", `Duplicate release artifact record: ${name}`);
    artifactNames.add(name);
    if (!Number.isSafeInteger(record.bytes) || record.bytes < 1) {
      fail("release.artifact.bytes", `Invalid byte length for release artifact: ${name}`);
    }
    assertHexDigest(record.sha256, `artifact ${name}`);
    const content = readFileSync(join(bundleDirectory, name));
    if (content.byteLength !== record.bytes || sha256(content) !== record.sha256) {
      fail("release.artifact.mismatch", `Release artifact differs from its manifest: ${name}`);
    }
  }
  for (const required of CORE_PAYLOAD_NAMES) {
    if (!artifactNames.has(required)) fail("release.artifact.missing", `Release manifest is missing ${required}.`);
  }
  if (requireLicense && !artifactNames.has("LICENSE")) {
    fail("release.license.missing", "Publishable release bundle does not contain LICENSE.");
  }
  for (const name of artifactNames) {
    if (![...CORE_PAYLOAD_NAMES, ...OPTIONAL_PAYLOAD_NAMES].includes(name)) {
      fail("release.artifact.unexpected", `Release manifest declares an unexpected payload: ${name}`);
    }
  }
  const payloadSha256 = sha256(Buffer.from(canonicalizeJson(manifest.artifacts), "utf8"));
  if (manifest.payload?.algorithm !== "SHA-256" || manifest.payload?.sha256 !== payloadSha256) {
    fail("release.payload.digest", "Portable payload digest does not match the closed artifact inventory.");
  }
  const expectedNames = [...artifactNames, RELEASE_BUNDLE_MANIFEST, RELEASE_BUNDLE_CHECKSUMS]
    .sort((left, right) => left.localeCompare(right, "en"));
  if (JSON.stringify(actualNames) !== JSON.stringify(expectedNames)) {
    fail("release.file-set.mismatch", "Release bundle file set differs from its closed manifest contract.");
  }

  const expectedCovers = [...manifest.artifacts.map(record => record.name), RELEASE_BUNDLE_MANIFEST];
  if (!isPlainObject(manifest.checksums) || manifest.checksums.algorithm !== "SHA-256"
      || manifest.checksums.file !== RELEASE_BUNDLE_CHECKSUMS
      || JSON.stringify(manifest.checksums.covers) !== JSON.stringify(expectedCovers)) {
    fail("release.checksums.contract", "Release checksum coverage does not match the complete manifest inventory.");
  }
  const checksumText = readFileSync(join(bundleDirectory, RELEASE_BUNDLE_CHECKSUMS), "utf8");
  const expectedChecksumText = `${expectedCovers
    .map(name => `${sha256(readFileSync(join(bundleDirectory, name)))}  ${name}`)
    .join("\n")}\n`;
  if (checksumText !== expectedChecksumText) {
    fail("release.checksums.mismatch", `${RELEASE_BUNDLE_CHECKSUMS} is incomplete, reordered, or incorrect.`);
  }

  const buildManifestPath = join(bundleDirectory, "build-manifest.json");
  const buildManifest = readJson(buildManifestPath, "build-manifest.json");
  const sbomPath = join(bundleDirectory, "sbom.cdx.json");
  const sbomBytes = readFileSync(sbomPath);
  const sbom = readJson(sbomPath, "sbom.cdx.json");
  if (!sbomBytes.equals(Buffer.from(`${canonicalizeJson(sbom)}\n`, "utf8"))) {
    fail("release.sbom.non-canonical", "sbom.cdx.json is not canonical RFC 8785 JSON.");
  }
  if (!isPlainObject(sbom.metadata) || sbom.metadata.timestamp !== sourceDateIso(epoch)
      || sbom.metadata.component?.name !== manifest.package.name
      || sbom.metadata.component?.version !== manifest.package.version) {
    fail("release.sbom.metadata", "Normalized SBOM metadata does not match the release manifest.");
  }
  const sbomBase = structuredClone(sbom);
  delete sbomBase.serialNumber;
  delete sbomBase.metadata.timestamp;
  const declaredFields = manifest.canonicalInput?.fields;
  if (!isPlainObject(declaredFields)) fail("release.canonical-input.invalid", "Canonical release input fields are missing.");
  assertHexDigest(declaredFields.releaseGeneratorSha256, "release generator");
  if (verifyLocalGenerator && declaredFields.releaseGeneratorSha256 !== sha256(readFileSync(releaseBuilderPath))) {
    fail("release.generator.mismatch", "Release bundle was not produced by the current release generator.");
  }
  const recomputedFields = canonicalReleaseInput({
    buildManifest,
    buildManifestSha256: sha256(readFileSync(buildManifestPath)),
    sbomBase,
    sourceDateEpoch: epoch,
    releaseBuilderSha256: declaredFields.releaseGeneratorSha256
  });
  if (!equalCanonical(declaredFields, recomputedFields)) {
    fail("release.canonical-input.mismatch", "Canonical release input fields do not match bundle contents.");
  }
  const inputSha256 = sha256(Buffer.from(canonicalizeJson(recomputedFields), "utf8"));
  assertHexDigest(manifest.canonicalInput?.sha256, "canonical input");
  if (manifest.canonicalInput.sha256 !== inputSha256) {
    fail("release.canonical-input.digest", "Canonical release input digest is incorrect.");
  }
  const serialNumber = `urn:uuid:${deterministicUuid(inputSha256)}`;
  if (sbom.serialNumber !== serialNumber || manifest.sbom?.serialNumber !== serialNumber
      || manifest.sbom?.format !== "CycloneDX" || manifest.sbom?.sha256 !== sha256(sbomBytes)) {
    fail("release.sbom.identity", "SBOM identity is not deterministically bound to canonical release inputs.");
  }

  if (matchBuildRoot !== undefined) {
    const generatedRoot = resolve(matchBuildRoot);
    const mappings = [
      ["defender-xdr-rbac-studio.html", "dist/defender-xdr-rbac-studio.html"],
      ["build-manifest.json", "dist/build-manifest.json"],
      ["SHA256SUMS", "dist/SHA256SUMS"],
      ["THIRD_PARTY_NOTICES.txt", "dist/THIRD_PARTY_NOTICES.txt"],
      ["LICENSE", "dist/LICENSE"],
      ["NOTICE", "dist/NOTICE"],
      ...RELEASE_DOCUMENT_SOURCES
    ];
    for (const [name, relativePath] of mappings) {
      if (!artifactNames.has(name)) continue;
      const generatedPath = join(generatedRoot, relativePath);
      if (!existsSync(generatedPath)
          || !readFileSync(generatedPath).equals(readFileSync(join(bundleDirectory, name)))) {
        fail("release.promoted-build.mismatch", `Release payload is not byte-identical to the verified build: ${name}`);
      }
    }
  }
  const files = actualNames.map(name => ({ name, content: readFileSync(join(bundleDirectory, name)) }));
  return {
    directory: bundleDirectory,
    files: actualNames,
    bundleSha256: computeReleaseBundleDigest(files),
    sourceDateEpoch: epoch,
    createdAt: manifest.createdAt,
    package: manifest.package,
    sbomSerialNumber: serialNumber
  };
}

export async function buildReleaseBundle({
  outputDirectory = join(projectRoot, "dist", "release-bundle"),
  sourceDateEpoch,
  requireLicense = false,
  sbomDocument
} = {}) {
  const epoch = resolveSourceDateEpoch({ explicit: sourceDateEpoch });
  const requestedOutput = resolve(outputDirectory);
  const buildRoot = mkdtempSync(join(tmpdir(), "defender-rbac-release-build-"));
  try {
    await build({ outputRoot: buildRoot });
    const buildManifestPath = join(buildRoot, "dist", "build-manifest.json");
    const buildManifestBytes = readFileSync(buildManifestPath);
    const buildManifest = readJson(buildManifestPath, "build-manifest.json");
    const packageDocument = readJson(join(projectRoot, "package.json"), "package.json");
    const releaseBuilderSha256 = sha256(readFileSync(releaseBuilderPath));
    const normalizedSbom = normalizeSbom({
      rawSbom: sbomDocument === undefined ? runNpmSbom({ sourceDateEpoch: epoch }) : structuredClone(sbomDocument),
      buildManifest,
      buildManifestSha256: sha256(buildManifestBytes),
      packageDocument,
      sourceDateEpoch: epoch,
      releaseBuilderSha256
    });
    const payload = copyBuildPayload({ buildRoot, buildManifest, requireLicense });
    payload.push({ name: "sbom.cdx.json", content: normalizedSbom.bytes });
    payload.sort((left, right) => left.name.localeCompare(right.name, "en"));
    const payloadRecords = payload.map(artifactRecord);
    const payloadSha256 = sha256(Buffer.from(canonicalizeJson(payloadRecords), "utf8"));

    const manifest = {
      schemaVersion: RELEASE_BUNDLE_SCHEMA_VERSION,
      package: { name: packageDocument.name, version: packageDocument.version },
      sourceDateEpoch: epoch,
      createdAt: normalizedSbom.timestamp,
      reproducible: true,
      canonicalization: "RFC8785",
      canonicalInput: {
        sha256: normalizedSbom.inputSha256,
        fields: normalizedSbom.canonicalInput
      },
      sbom: {
        format: "CycloneDX",
        serialNumber: normalizedSbom.serialNumber,
        sha256: sha256(normalizedSbom.bytes)
      },
      payload: {
        algorithm: "SHA-256",
        sha256: payloadSha256
      },
      artifacts: payloadRecords,
      checksums: {
        algorithm: "SHA-256",
        file: RELEASE_BUNDLE_CHECKSUMS,
        covers: [...payload.map(file => file.name), RELEASE_BUNDLE_MANIFEST]
      }
    };
    const manifestBytes = Buffer.from(`${canonicalizeJson(manifest)}\n`, "utf8");
    const filesBeforeChecksums = [
      ...payload,
      { name: RELEASE_BUNDLE_MANIFEST, content: manifestBytes }
    ];
    const checksumBytes = Buffer.from(`${filesBeforeChecksums
      .map(file => `${sha256(file.content)}  ${file.name}`)
      .join("\n")}\n`, "utf8");
    const files = [
      ...filesBeforeChecksums,
      { name: RELEASE_BUNDLE_CHECKSUMS, content: checksumBytes }
    ];
    const output = prepareExactOutputDirectory(requestedOutput);
    for (const file of files) {
      assertSafeFileName(file.name);
      atomicWrite(join(output, file.name), file.content);
    }
    return {
      outputDirectory: output,
      files: files.map(file => file.name),
      bundleSha256: computeReleaseBundleDigest(files),
      sourceDateEpoch: epoch,
      createdAt: normalizedSbom.timestamp,
      sbomSerialNumber: normalizedSbom.serialNumber
    };
  } finally {
    rmSync(buildRoot, { recursive: true, force: true });
  }
}

const parseArguments = argv => {
  const options = { outputDirectory: join(projectRoot, "dist", "release-bundle"), requireLicense: false, quiet: false };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--output-directory") {
      if (!argv[index + 1] || argv[index + 1].startsWith("--")) fail("release.arguments", "--output-directory requires a path.");
      options.outputDirectory = resolve(argv[++index]);
    } else if (argument === "--source-date-epoch") {
      if (!argv[index + 1] || argv[index + 1].startsWith("--")) fail("release.arguments", "--source-date-epoch requires Unix seconds.");
      options.sourceDateEpoch = argv[++index];
    } else if (argument === "--require-license") options.requireLicense = true;
    else if (argument === "--quiet") options.quiet = true;
    else fail("release.arguments", `Unknown release-bundle argument: ${argument}`);
  }
  return options;
};

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const options = parseArguments(process.argv.slice(2));
    const result = await buildReleaseBundle(options);
    if (!options.quiet) {
      console.log(
        `release bundle complete: ${result.files.length} files · sha256:${result.bundleSha256} · ${result.createdAt}`
      );
    }
  } catch (error) {
    console.error(`RELEASE BUNDLE FAILED · ${error.code || error.name}: ${error.message}`);
    process.exitCode = 1;
  }
}

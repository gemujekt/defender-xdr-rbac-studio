import { createHash } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  writeFileSync
} from "node:fs";
import { dirname, join, parse, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  DESIGN_PARTNER_FIXTURE_API_VERSION,
  DESIGN_PARTNER_FIXTURE_CLASSIFICATION,
  DESIGN_PARTNER_FIXTURE_FILES,
  DESIGN_PARTNER_FIXTURE_FIXED_AT,
  DESIGN_PARTNER_FIXTURE_SET_VERSION,
  createDesignPartnerFixtureDocuments
} from "../src/domain/design-partner-fixtures.mjs";
import { validateProjectSemantics } from "../src/domain/project-semantics.mjs";
import { validateTenantSnapshotSemantics } from "../src/domain/tenant-snapshot-semantics.mjs";
import { canonicalizeJson } from "../src/infrastructure/integrity/canonical-json.mjs";
import {
  verifyTenantSnapshotContentHash,
  withRecomputedTenantSnapshotContentHash
} from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";
import {
  validateProjectEnvelope,
  validateTenantSnapshot
} from "../src/infrastructure/importers/import-schema-validation.mjs";
import { parseJsonRejectingDuplicateKeys } from "../src/infrastructure/importers/strict-json.mjs";

export const DESIGN_PARTNER_FIXTURE_MANIFEST = "manifest.json";
export const DESIGN_PARTNER_FIXTURE_MANIFEST_SCHEMA_VERSION = "1.0.0";
export const DESIGN_PARTNER_FIXTURE_SET_ID = "defender-xdr-access-assurance-synthetic-design-partner-preflight";

const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const defaultPartialSnapshotPath = join(
  projectRoot,
  "fixtures",
  "tenant-snapshots",
  "valid",
  "partial-next-link-failure.json"
);
export const DEFAULT_DESIGN_PARTNER_FIXTURE_DIRECTORY = join(
  projectRoot,
  "fixtures",
  "design-partner",
  "generated"
);

const SETUP_IDS = Object.freeze(Object.keys(DESIGN_PARTNER_FIXTURE_FILES));
const ALLOWED_FILES = Object.freeze([
  ...Object.values(DESIGN_PARTNER_FIXTURE_FILES),
  DESIGN_PARTNER_FIXTURE_MANIFEST
]);
const ALLOWED_FILE_SET = new Set(ALLOWED_FILES);
const SHA256_PATTERN = /^sha256:[a-f0-9]{64}$/u;

export class DesignPartnerFixturePackageError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "DesignPartnerFixturePackageError";
    this.code = code;
  }
}

const fail = (code, message) => {
  throw new DesignPartnerFixturePackageError(code, message);
};
const sha256 = value => `sha256:${createHash("sha256").update(value).digest("hex")}`;
const serialize = document => Buffer.from(`${canonicalizeJson(document)}\n`, "utf8");
const normalizedRelativePath = fileName => relative(projectRoot, fileName).split("\\").join("/");

function strictJson(bytes, label) {
  try {
    return parseJsonRejectingDuplicateKeys(bytes.toString("utf8"));
  } catch (error) {
    fail("fixtures.json.invalid", `${label} is not strict JSON: ${error.message}`);
  }
}

function assertDescriptor(record) {
  const descriptor = record.document;
  if (descriptor?.kind !== "defender-rbac-design-partner-setup-descriptor"
      || descriptor.schemaVersion !== "1.0.0"
      || descriptor.setupId !== record.setupId
      || descriptor.classification !== DESIGN_PARTNER_FIXTURE_CLASSIFICATION) {
    fail("fixtures.descriptor.invalid", `${record.setupId} is not a valid synthetic setup descriptor.`);
  }
  if (descriptor.safety?.realTenantData !== false
      || descriptor.safety?.participantData !== false
      || descriptor.safety?.recordedOutcomes !== false) {
    fail("fixtures.descriptor.safety", `${record.setupId} must explicitly exclude real data and recorded outcomes.`);
  }
}

function assertFixtureContracts(records) {
  for (const record of records) {
    if (record.classification !== DESIGN_PARTNER_FIXTURE_CLASSIFICATION) {
      fail("fixtures.classification.invalid", `${record.setupId} is not explicitly classified as synthetic study preparation.`);
    }
    if (record.contract === "project-envelope") {
      const schema = validateProjectEnvelope(record.document);
      if (!schema.valid) {
        const first = schema.errors[0];
        fail(
          "fixtures.project.schema",
          `${record.setupId} project envelope is schema-invalid at ${first?.path || "/"}: ${first?.message || "unknown error"}`
        );
      }
      const semantics = validateProjectSemantics(record.document.project);
      if (!semantics.valid) {
        const first = semantics.diagnostics[0];
        fail(
          "fixtures.project.semantics",
          `${record.setupId} project is semantically invalid at ${first?.path || "/"}: ${first?.message || "unknown error"}`
        );
      }
      const marker = record.document.project?.studyFixture;
      if (marker?.classification !== DESIGN_PARTNER_FIXTURE_CLASSIFICATION
          || marker.realTenantData !== false
          || marker.participantData !== false
          || marker.recordedOutcomes !== false) {
        fail("fixtures.project.safety", `${record.setupId} project lacks its explicit synthetic safety marker.`);
      }
    } else if (record.contract === "tenant-snapshot") {
      const schema = validateTenantSnapshot(record.document);
      const semantics = validateTenantSnapshotSemantics(record.document);
      const integrity = verifyTenantSnapshotContentHash(record.document);
      if (!schema.valid || !semantics.valid || !integrity.valid || record.document.status !== "partial") {
        fail("fixtures.snapshot.invalid", `${record.setupId} must remain the valid non-authoritative partial snapshot.`);
      }
    } else if (record.contract === "setup-descriptor") {
      assertDescriptor(record);
    } else {
      fail("fixtures.contract.unknown", `${record.setupId} uses the unknown contract ${String(record.contract)}.`);
    }
  }
}

function setBinding({ artifactRecords, sourceInput }) {
  return {
    kind: "defender-rbac-design-partner-fixture-set-binding",
    schemaVersion: DESIGN_PARTNER_FIXTURE_MANIFEST_SCHEMA_VERSION,
    fixtureSetId: DESIGN_PARTNER_FIXTURE_SET_ID,
    fixtureSetVersion: DESIGN_PARTNER_FIXTURE_SET_VERSION,
    classification: DESIGN_PARTNER_FIXTURE_CLASSIFICATION,
    generatedAt: DESIGN_PARTNER_FIXTURE_FIXED_AT,
    sourceInput,
    artifacts: Object.fromEntries(SETUP_IDS.map(setupId => {
      const artifact = artifactRecords[setupId];
      return [setupId, {
        fileName: artifact.fileName,
        contract: artifact.contract,
        sha256: artifact.sha256,
        bytes: artifact.bytes
      }];
    }))
  };
}

function manifestDocument({ artifactRecords, sourceInput }) {
  const binding = setBinding({ artifactRecords, sourceInput });
  const setSha256 = sha256(Buffer.from(canonicalizeJson(binding), "utf8"));
  const fixtureHashes = Object.fromEntries(SETUP_IDS.map(setupId => [
    setupId,
    artifactRecords[setupId].sha256
  ]));
  return {
    kind: "defender-rbac-design-partner-fixture-manifest",
    schemaVersion: DESIGN_PARTNER_FIXTURE_MANIFEST_SCHEMA_VERSION,
    apiVersion: DESIGN_PARTNER_FIXTURE_API_VERSION,
    fixtureSet: {
      id: DESIGN_PARTNER_FIXTURE_SET_ID,
      version: DESIGN_PARTNER_FIXTURE_SET_VERSION,
      classification: DESIGN_PARTNER_FIXTURE_CLASSIFICATION,
      generatedAt: DESIGN_PARTNER_FIXTURE_FIXED_AT,
      serialization: "RFC8785 canonical JSON followed by one LF byte",
      realTenantData: false,
      participantData: false,
      recordedOutcomes: false
    },
    sourceInputs: {
      partialTenantSnapshot: sourceInput
    },
    fixtures: Object.fromEntries(SETUP_IDS.map(setupId => [
      setupId,
      artifactRecords[setupId]
    ])),
    setSha256,
    validationRunBinding: {
      setSha256,
      ...fixtureHashes
    },
    integrity: {
      artifactAlgorithm: "SHA-256 over exact artifact bytes including final LF",
      setAlgorithm: "SHA-256 over RFC8785 canonical fixture-set binding without manifest bytes",
      manifestSelfHashIncluded: false
    },
    warnings: [
      "Synthetic study preparation: no artifact contains a real design partner result.",
      "The hashes freeze inputs only; they prove neither usability success nor a human accessibility review.",
      "In the final run, S6 is the follow-up state that the participant produced in S5; the descriptor must not replace it."
    ]
  };
}

function loadPartialSnapshot(partialSnapshotPath) {
  const resolved = resolve(partialSnapshotPath);
  const bytes = readFileSync(resolved);
  return {
    document: strictJson(bytes, normalizedRelativePath(resolved)),
    sourceInput: {
      path: normalizedRelativePath(resolved),
      sha256: sha256(bytes),
      bytes: bytes.length,
      derivation: "Canonical copy with contentHash recomputed over the exact S2 study document"
    }
  };
}

/** Creates every exact output byte in memory before touching the target directory. */
export function createDesignPartnerFixturePackage({
  partialSnapshotPath = defaultPartialSnapshotPath
} = {}) {
  const partial = loadPartialSnapshot(partialSnapshotPath);
  const records = createDesignPartnerFixtureDocuments({
    partialSnapshot: withRecomputedTenantSnapshotContentHash(partial.document)
  });
  assertFixtureContracts(records);

  const files = new Map();
  const artifactRecords = {};
  for (const record of records) {
    const bytes = serialize(record.document);
    files.set(record.fileName, bytes);
    artifactRecords[record.setupId] = {
      fileName: record.fileName,
      contract: record.contract,
      classification: record.classification,
      sha256: sha256(bytes),
      bytes: bytes.length
    };
  }
  const manifest = manifestDocument({ artifactRecords, sourceInput: partial.sourceInput });
  files.set(DESIGN_PARTNER_FIXTURE_MANIFEST, serialize(manifest));
  return Object.freeze({
    manifest,
    files,
    records
  });
}

function inspectOutputDirectory(outputDirectory, { requireExactFiles = false } = {}) {
  const resolved = resolve(outputDirectory);
  if (resolved === parse(resolved).root || resolved === projectRoot) {
    fail("fixtures.output.unsafe", `Refusing unsafe fixture output directory: ${resolved}`);
  }
  if (!existsSync(resolved)) {
    if (requireExactFiles) fail("fixtures.output.missing", `Fixture package directory does not exist: ${resolved}`);
    return { resolved, entries: [] };
  }
  const metadata = lstatSync(resolved);
  if (metadata.isSymbolicLink() || !metadata.isDirectory()) {
    fail("fixtures.output.unsafe", `Fixture output must be a real directory, not a link or file: ${resolved}`);
  }
  const entries = readdirSync(resolved, { withFileTypes: true });
  for (const entry of entries) {
    if (!entry.isFile() || !ALLOWED_FILE_SET.has(entry.name)) {
      fail("fixtures.output.unexpected", `Fixture output contains an unexpected entry and was not modified: ${entry.name}`);
    }
  }
  if (requireExactFiles) {
    const names = entries.map(entry => entry.name).sort();
    const expected = [...ALLOWED_FILES].sort();
    if (JSON.stringify(names) !== JSON.stringify(expected)) {
      fail("fixtures.output.incomplete", "Fixture package does not contain the exact S1-S7 plus manifest file set.");
    }
  }
  return { resolved, entries };
}

function atomicWrite(fileName, bytes) {
  const temporary = `${fileName}.tmp-${process.pid}`;
  try {
    writeFileSync(temporary, bytes);
    renameSync(temporary, fileName);
  } finally {
    // A successful rename removes the temporary path. On failure, remove only
    // this explicitly constructed sibling and preserve every prior artifact.
    rmSync(temporary, { force: true });
  }
}

/** Writes only the closed, known fixture file set and refuses unknown entries. */
export function buildDesignPartnerFixturePackage({
  outputDirectory = DEFAULT_DESIGN_PARTNER_FIXTURE_DIRECTORY,
  partialSnapshotPath = defaultPartialSnapshotPath
} = {}) {
  const packageData = createDesignPartnerFixturePackage({ partialSnapshotPath });
  const { resolved } = inspectOutputDirectory(outputDirectory);
  mkdirSync(resolved, { recursive: true });
  for (const name of ALLOWED_FILES) atomicWrite(join(resolved, name), packageData.files.get(name));
  const verification = verifyDesignPartnerFixturePackage({ directory: resolved });
  return Object.freeze({ ...verification, directory: resolved });
}

function manifestArtifactRecords(manifest) {
  if (manifest?.kind !== "defender-rbac-design-partner-fixture-manifest"
      || manifest.schemaVersion !== DESIGN_PARTNER_FIXTURE_MANIFEST_SCHEMA_VERSION
      || manifest.apiVersion !== DESIGN_PARTNER_FIXTURE_API_VERSION
      || manifest.fixtureSet?.id !== DESIGN_PARTNER_FIXTURE_SET_ID
      || manifest.fixtureSet?.version !== DESIGN_PARTNER_FIXTURE_SET_VERSION
      || manifest.fixtureSet?.classification !== DESIGN_PARTNER_FIXTURE_CLASSIFICATION
      || manifest.fixtureSet?.generatedAt !== DESIGN_PARTNER_FIXTURE_FIXED_AT
      || manifest.fixtureSet?.realTenantData !== false
      || manifest.fixtureSet?.participantData !== false
      || manifest.fixtureSet?.recordedOutcomes !== false) {
    fail("fixtures.manifest.contract", "Fixture manifest identity, version, clock, or synthetic safety contract is invalid.");
  }
  const records = {};
  for (const setupId of SETUP_IDS) {
    const record = manifest.fixtures?.[setupId];
    if (record?.fileName !== DESIGN_PARTNER_FIXTURE_FILES[setupId]
        || !["project-envelope", "tenant-snapshot", "setup-descriptor"].includes(record.contract)
        || record.classification !== DESIGN_PARTNER_FIXTURE_CLASSIFICATION
        || !SHA256_PATTERN.test(record.sha256 || "")
        || !Number.isSafeInteger(record.bytes)
        || record.bytes < 1) {
      fail("fixtures.manifest.artifact", `Manifest record ${setupId} is invalid.`);
    }
    records[setupId] = record;
  }
  if (!SHA256_PATTERN.test(manifest.setSha256 || "")) {
    fail("fixtures.manifest.set-hash", "Fixture manifest setSha256 is invalid.");
  }
  return records;
}

/** Verifies exact bytes, all hashes, set binding, schemas, and semantics. */
export function verifyDesignPartnerFixturePackage({
  directory = DEFAULT_DESIGN_PARTNER_FIXTURE_DIRECTORY
} = {}) {
  const { resolved } = inspectOutputDirectory(directory, { requireExactFiles: true });
  const manifestBytes = readFileSync(join(resolved, DESIGN_PARTNER_FIXTURE_MANIFEST));
  const manifest = strictJson(manifestBytes, DESIGN_PARTNER_FIXTURE_MANIFEST);
  const artifactRecords = manifestArtifactRecords(manifest);
  const contractRecords = [];
  for (const setupId of SETUP_IDS) {
    const record = artifactRecords[setupId];
    const bytes = readFileSync(join(resolved, record.fileName));
    if (bytes.length !== record.bytes || sha256(bytes) !== record.sha256) {
      fail("fixtures.artifact.integrity", `${setupId} artifact bytes do not match the manifest.`);
    }
    contractRecords.push({
      setupId,
      fileName: record.fileName,
      contract: record.contract,
      classification: record.classification,
      document: strictJson(bytes, record.fileName)
    });
    if (manifest.validationRunBinding?.[setupId] !== record.sha256) {
      fail("fixtures.manifest.validation-binding", `${setupId} validation-run binding does not match its artifact hash.`);
    }
  }
  assertFixtureContracts(contractRecords);
  const sourceInput = manifest.sourceInputs?.partialTenantSnapshot;
  if (typeof sourceInput?.path !== "string"
      || !SHA256_PATTERN.test(sourceInput?.sha256 || "")
      || !Number.isSafeInteger(sourceInput?.bytes)
      || sourceInput.bytes < 1) {
    fail("fixtures.manifest.source-input", "Partial tenant-snapshot source binding is invalid.");
  }
  const expectedSetHash = sha256(Buffer.from(canonicalizeJson(setBinding({
    artifactRecords,
    sourceInput
  })), "utf8"));
  if (manifest.setSha256 !== expectedSetHash
      || manifest.validationRunBinding?.setSha256 !== expectedSetHash) {
    fail("fixtures.set.integrity", "Fixture-set hash or validation-run set binding is invalid.");
  }
  return Object.freeze({
    fixtureCount: SETUP_IDS.length,
    setSha256: expectedSetHash,
    manifestSha256: sha256(manifestBytes),
    fixtureHashes: Object.freeze(Object.fromEntries(SETUP_IDS.map(setupId => [
      setupId,
      artifactRecords[setupId].sha256
    ])))
  });
}

/** Compares a checked-in package byte-for-byte with a fresh deterministic build. */
export function checkDesignPartnerFixturePackage({
  directory = DEFAULT_DESIGN_PARTNER_FIXTURE_DIRECTORY,
  partialSnapshotPath = defaultPartialSnapshotPath
} = {}) {
  const expected = createDesignPartnerFixturePackage({ partialSnapshotPath });
  const { resolved } = inspectOutputDirectory(directory, { requireExactFiles: true });
  for (const name of ALLOWED_FILES) {
    const actual = readFileSync(join(resolved, name));
    if (!actual.equals(expected.files.get(name))) {
      fail("fixtures.reproducibility", `Checked fixture package differs from deterministic generator output at ${name}.`);
    }
  }
  return verifyDesignPartnerFixturePackage({ directory: resolved });
}

function parseArguments(argv) {
  const options = {
    outputDirectory: DEFAULT_DESIGN_PARTNER_FIXTURE_DIRECTORY,
    partialSnapshotPath: defaultPartialSnapshotPath,
    check: false,
    quiet: false
  };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--output-directory") {
      if (!argv[index + 1] || argv[index + 1].startsWith("--")) {
        fail("fixtures.arguments", "--output-directory requires a path.");
      }
      options.outputDirectory = resolve(argv[++index]);
    } else if (argument === "--partial-snapshot") {
      if (!argv[index + 1] || argv[index + 1].startsWith("--")) {
        fail("fixtures.arguments", "--partial-snapshot requires a path.");
      }
      options.partialSnapshotPath = resolve(argv[++index]);
    } else if (argument === "--check") options.check = true;
    else if (argument === "--quiet") options.quiet = true;
    else fail("fixtures.arguments", `Unknown fixture-package argument: ${argument}`);
  }
  return options;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const options = parseArguments(process.argv.slice(2));
    const result = options.check
      ? checkDesignPartnerFixturePackage({
          directory: options.outputDirectory,
          partialSnapshotPath: options.partialSnapshotPath
        })
      : buildDesignPartnerFixturePackage({
          outputDirectory: options.outputDirectory,
          partialSnapshotPath: options.partialSnapshotPath
        });
    if (!options.quiet) {
      console.log(
        `${options.check ? "design-partner fixture check" : "design-partner fixture build"} ok: `
        + `${result.fixtureCount} synthetic setup artifacts · ${result.setSha256}`
      );
    }
  } catch (error) {
    console.error(`DESIGN-PARTNER FIXTURES FAILED · ${error.code || error.name}: ${error.message}`);
    process.exitCode = 1;
  }
}

import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  buildTechnicalDelivery,
  parseTechnicalDeliveryOptions
} from "./build-technical-delivery.mjs";

const TECHNICAL_ARCHIVE = /^defender-xdr-rbac-studio-[0-9]+\.[0-9]+\.[0-9]+-delivery-[0-9]{8}\.zip(?:\.sha256)?$/u;

const byteEqual = (left, right, label) => {
  if (!readFileSync(left).equals(readFileSync(right))) {
    throw new Error(`Repeated technical delivery builds differ at ${label}`);
  }
};

const atomicCopy = (source, target) => {
  const temporary = `${target}.tmp-${process.pid}`;
  try {
    writeFileSync(temporary, readFileSync(source));
    renameSync(temporary, target);
  } finally {
    rmSync(temporary, { force: true });
  }
};

const assertChecksumContract = result => {
  const expected = `${result.archiveSha256}  ${result.archiveName}\n`;
  if (readFileSync(result.archiveChecksumPath, "utf8") !== expected) {
    throw new Error("Technical delivery checksum sidecar does not exactly bind the archive name and SHA-256");
  }
};

export function verifyReproducibleTechnicalDelivery(options) {
  const firstRoot = mkdtempSync(join(tmpdir(), "defender-rbac-technical-a-"));
  const secondRoot = mkdtempSync(join(tmpdir(), "defender-rbac-technical-b-"));
  try {
    const shared = {
      date: options.date,
      sourceDateEpoch: options.sourceDateEpoch,
      force: false,
      quiet: true
    };
    const first = buildTechnicalDelivery({ ...shared, outputDirectory: firstRoot });
    // The second build runs in a far-away time zone: the archive must not
    // depend on the zone of the build machine.
    const previousTimeZone = process.env.TZ;
    let second;
    try {
      process.env.TZ = "Pacific/Kiritimati";
      second = buildTechnicalDelivery({ ...shared, outputDirectory: secondRoot });
    } finally {
      if (previousTimeZone === undefined) delete process.env.TZ;
      else process.env.TZ = previousTimeZone;
    }
    if (first.archiveName !== second.archiveName || first.archiveSha256 !== second.archiveSha256) {
      throw new Error("Repeated technical delivery builds produced different identities");
    }
    byteEqual(first.archivePath, second.archivePath, first.archiveName);
    byteEqual(first.archiveChecksumPath, second.archiveChecksumPath, `${first.archiveName}.sha256`);
    assertChecksumContract(first);
    assertChecksumContract(second);

    const outputDirectory = resolve(options.outputDirectory);
    mkdirSync(outputDirectory, { recursive: true });
    const archivePath = join(outputDirectory, first.archiveName);
    const archiveChecksumPath = `${archivePath}.sha256`;
    const unexpected = readdirSync(outputDirectory)
      .filter(name => TECHNICAL_ARCHIVE.test(name))
      .filter(name => ![basename(archivePath), basename(archiveChecksumPath)].includes(name));
    if (unexpected.length > 0) {
      throw new Error(`Technical delivery output contains another release candidate: ${unexpected.join(", ")}`);
    }
    if (!options.force && (existsSync(archivePath) || existsSync(archiveChecksumPath))) {
      throw new Error(`Technical delivery already exists: ${first.archiveName} (use --force to replace it)`);
    }
    if (options.force) {
      rmSync(archivePath, { force: true });
      rmSync(archiveChecksumPath, { force: true });
    }
    atomicCopy(first.archivePath, archivePath);
    atomicCopy(first.archiveChecksumPath, archiveChecksumPath);
    byteEqual(first.archivePath, archivePath, `promoted ${first.archiveName}`);
    byteEqual(first.archiveChecksumPath, archiveChecksumPath, `promoted ${first.archiveName}.sha256`);
    return { ...first, archivePath, archiveChecksumPath };
  } finally {
    rmSync(firstRoot, { recursive: true, force: true });
    rmSync(secondRoot, { recursive: true, force: true });
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    const options = parseTechnicalDeliveryOptions(process.argv.slice(2));
    const result = verifyReproducibleTechnicalDelivery(options);
    if (!options.quiet) {
      console.log(`reproducible technical delivery ok: ${result.archiveName} · sha256:${result.archiveSha256}`);
    }
  } catch (error) {
    console.error(`REPRODUCIBLE TECHNICAL DELIVERY FAILED: ${error.message}`);
    process.exitCode = 1;
  }
}

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import {
  RELEASE_DOCUMENT_SOURCES,
  buildReleaseBundle,
  parseSourceDateEpoch,
  verifyReleaseBundle
} from "../scripts/build-release-bundle.mjs";
import { canonicalizeJson } from "../src/infrastructure/integrity/canonical-json.mjs";

const sha256 = value => createHash("sha256").update(value).digest("hex");

const epoch = 1_721_260_800;
const packageDocument = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const packageName = packageDocument.name;
const packageVersion = packageDocument.version;
const fakeSbom = ({ serialNumber, timestamp }) => ({
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  serialNumber,
  version: 1,
  metadata: {
    timestamp,
    tools: { components: [] },
    component: {
      "bom-ref": `${packageName}@${packageVersion}`,
      type: "library",
      name: "host-directory-name-must-not-leak",
      version: packageVersion,
      scope: "required",
      purl: `pkg:npm/${packageName}@${packageVersion}`,
      properties: [],
      externalReferences: []
    }
  },
  components: [],
  dependencies: [{ ref: `${packageName}@${packageVersion}`, dependsOn: [] }]
});

assert.equal(parseSourceDateEpoch("0"), 0);
assert.equal(parseSourceDateEpoch(String(epoch)), epoch);
for (const invalid of ["", "-1", "1.5", "01", "253402300800", "not-a-time"]) {
  assert.throws(() => parseSourceDateEpoch(invalid), error => error?.code?.startsWith("release.source-date-epoch."));
}

const root = mkdtempSync(join(tmpdir(), "defender-rbac-release-test-"));
try {
  const first = join(root, "first");
  const second = join(root, "second");
  const third = join(root, "third");
  const firstResult = await buildReleaseBundle({
    outputDirectory: first,
    sourceDateEpoch: epoch,
    sbomDocument: fakeSbom({ serialNumber: "urn:uuid:11111111-1111-4111-8111-111111111111", timestamp: "2030-01-01T00:00:00.000Z" })
  });
  const secondResult = await buildReleaseBundle({
    outputDirectory: second,
    sourceDateEpoch: epoch,
    sbomDocument: fakeSbom({ serialNumber: "urn:uuid:22222222-2222-4222-8222-222222222222", timestamp: "2040-12-31T23:59:59.999Z" })
  });
  assert.deepEqual(readdirSync(first).sort(), readdirSync(second).sort());
  for (const name of readdirSync(first)) {
    assert.deepEqual(readFileSync(join(first, name)), readFileSync(join(second, name)), `${name} must be byte-identical`);
  }
  assert.equal(firstResult.bundleSha256, secondResult.bundleSha256);

  const verified = verifyReleaseBundle({ directory: first, expectedSourceDateEpoch: epoch });
  assert.equal(verified.bundleSha256, firstResult.bundleSha256);
  assert.equal(verified.createdAt, "2024-07-18T00:00:00.000Z");
  assert.match(verified.sbomSerialNumber, /^urn:uuid:[a-f0-9]{8}-[a-f0-9]{4}-8[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u);

  // Every checksum list in the bundle must be usable where the files are downloaded.
  const bundledNames = readdirSync(first);
  assert.deepEqual(bundledNames.filter(name => name.endsWith("SHA256SUMS")), ["RELEASE-SHA256SUMS"]);
  const checksumLines = readFileSync(join(first, "RELEASE-SHA256SUMS"), "utf8").trimEnd().split("\n");
  assert.deepEqual(checksumLines.map(line => line.slice(66)).sort(), bundledNames.filter(name => name !== "RELEASE-SHA256SUMS").sort());

  const manifest = JSON.parse(readFileSync(join(first, "release-bundle-manifest.json"), "utf8"));
  assert.equal(manifest.sourceDateEpoch, epoch);
  assert.equal(manifest.createdAt, "2024-07-18T00:00:00.000Z");
  assert.equal(manifest.sbom.serialNumber, verified.sbomSerialNumber);
  assert.match(manifest.payload.sha256, /^[a-f0-9]{64}$/u);
  assert.equal(manifest.canonicalInput.fields.sourceDateEpoch, epoch);
  assert.match(manifest.canonicalInput.fields.releaseGeneratorSha256, /^[a-f0-9]{64}$/u);
  const buildManifest = JSON.parse(readFileSync(join(first, "build-manifest.json"), "utf8"));
  assert.ok(buildManifest.inputs.some(item => item.path === ".node-version"));
  assert.ok(buildManifest.inputs.some(item => item.path === "scripts/build.mjs"));

  const normalizedSbom = JSON.parse(readFileSync(join(first, "sbom.cdx.json"), "utf8"));
  assert.equal(normalizedSbom.serialNumber, verified.sbomSerialNumber);
  assert.equal(normalizedSbom.metadata.timestamp, "2024-07-18T00:00:00.000Z");
  assert.equal(normalizedSbom.metadata.component.name, packageName);
  assert.equal(normalizedSbom.metadata.component.type, "application");

  // Security, privacy and supply-chain documents ship byte-identical to the release commit.
  assert.deepEqual(RELEASE_DOCUMENT_SOURCES.map(([name]) => name), ["SECURITY.md", "PRIVACY.md", "SUPPLY-CHAIN.md", "VEX.cdx.json", "NPM-AUDIT-SUMMARY.json"]);
  for (const [name, sourcePath] of RELEASE_DOCUMENT_SOURCES) {
    assert.deepEqual(readFileSync(join(first, name)), readFileSync(new URL(`../${sourcePath}`, import.meta.url)), `${name} must equal ${sourcePath}`);
    assert.ok(manifest.artifacts.some(item => item.name === name), `${name} must be in the closed artifact inventory`);
    assert.ok(manifest.checksums.covers.includes(name), `${name} must be covered by RELEASE-SHA256SUMS`);
  }
  const vexDocument = JSON.parse(readFileSync(join(first, "VEX.cdx.json"), "utf8"));
  assert.equal(vexDocument.metadata.component.purl, `pkg:npm/${packageName}@${packageVersion}`);
  let missingLicenseDirectory = first;
  if (manifest.artifacts.some(item => item.name === "LICENSE")) {
    missingLicenseDirectory = join(root, "missing-license");
    await buildReleaseBundle({
      outputDirectory: missingLicenseDirectory,
      sourceDateEpoch: epoch,
      sbomDocument: fakeSbom({ serialNumber: "urn:uuid:55555555-5555-4555-8555-555555555555", timestamp: "2070-01-01T00:00:00.000Z" })
    });
    const missingManifestPath = join(missingLicenseDirectory, "release-bundle-manifest.json");
    const missingManifest = JSON.parse(readFileSync(missingManifestPath, "utf8"));
    missingManifest.artifacts = missingManifest.artifacts.filter(item => item.name !== "LICENSE");
    missingManifest.payload.sha256 = sha256(Buffer.from(canonicalizeJson(missingManifest.artifacts), "utf8"));
    missingManifest.checksums.covers = missingManifest.checksums.covers.filter(name => name !== "LICENSE");
    const missingManifestBytes = Buffer.from(`${canonicalizeJson(missingManifest)}\n`, "utf8");
    writeFileSync(missingManifestPath, missingManifestBytes);
    rmSync(join(missingLicenseDirectory, "LICENSE"));
    writeFileSync(
      join(missingLicenseDirectory, "RELEASE-SHA256SUMS"),
      `${missingManifest.checksums.covers.map(name => `${sha256(readFileSync(join(missingLicenseDirectory, name)))}  ${name}`).join("\n")}\n`
    );
  }
  assert.throws(
    () => verifyReleaseBundle({ directory: missingLicenseDirectory, requireLicense: true }),
    error => error?.code === "release.license.missing"
  );
  assert.throws(
    () => verifyReleaseBundle({ directory: first, matchBuildRoot: join(root, "not-the-built-source") }),
    error => error?.code === "release.promoted-build.mismatch"
  );

  const thirdResult = await buildReleaseBundle({
    outputDirectory: third,
    sourceDateEpoch: epoch + 1,
    sbomDocument: fakeSbom({ serialNumber: "urn:uuid:33333333-3333-4333-8333-333333333333", timestamp: "2050-01-01T00:00:00.000Z" })
  });
  assert.notEqual(firstResult.bundleSha256, thirdResult.bundleSha256, "SOURCE_DATE_EPOCH is a release input");
  assert.throws(
    () => verifyReleaseBundle({ directory: first, expectedSourceDateEpoch: epoch + 1 }),
    error => error?.code === "release.source-date-epoch.mismatch"
  );

  const sbomPath = join(second, "sbom.cdx.json");
  writeFileSync(sbomPath, `${readFileSync(sbomPath, "utf8")} `);
  assert.throws(
    () => verifyReleaseBundle({ directory: second, expectedSourceDateEpoch: epoch }),
    error => error?.code === "release.artifact.mismatch"
  );

  const generatorMismatch = join(root, "generator-mismatch");
  await buildReleaseBundle({
    outputDirectory: generatorMismatch,
    sourceDateEpoch: epoch,
    sbomDocument: fakeSbom({ serialNumber: "urn:uuid:44444444-4444-4444-8444-444444444444", timestamp: "2060-01-01T00:00:00.000Z" })
  });
  const generatorManifestPath = join(generatorMismatch, "release-bundle-manifest.json");
  const generatorManifest = JSON.parse(readFileSync(generatorManifestPath, "utf8"));
  generatorManifest.canonicalInput.fields.releaseGeneratorSha256 = "0".repeat(64);
  const generatorManifestBytes = Buffer.from(`${canonicalizeJson(generatorManifest)}\n`, "utf8");
  writeFileSync(generatorManifestPath, generatorManifestBytes);
  const checksumPath = join(generatorMismatch, "RELEASE-SHA256SUMS");
  const checksumText = readFileSync(checksumPath, "utf8").replace(
    /^[a-f0-9]{64}  release-bundle-manifest\.json$/mu,
    `${sha256(generatorManifestBytes)}  release-bundle-manifest.json`
  );
  writeFileSync(checksumPath, checksumText);
  assert.throws(
    () => verifyReleaseBundle({ directory: generatorMismatch }),
    error => error?.code === "release.generator.mismatch"
  );

  writeFileSync(join(first, "unexpected.txt"), "unexpected\n");
  assert.throws(
    () => verifyReleaseBundle({ directory: first }),
    error => error?.code === "release.file-set.mismatch"
  );
} finally {
  rmSync(root, { recursive: true, force: true });
}

console.log("deterministic release bundle tests ok");

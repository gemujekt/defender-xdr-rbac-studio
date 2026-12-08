import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  assertBuildInputsTracked,
  assertNoTechnicalDeliveryWorktreeChanges,
  assertNoUntrackedTechnicalDeliveryPaths,
  parseTechnicalDeliveryOptions,
  selectTrackedTechnicalDeliveryPaths,
  TECHNICAL_DELIVERY_SOURCE_FILES,
  TECHNICAL_DELIVERY_SOURCE_ROOTS
} from "../scripts/build-technical-delivery.mjs";

assert.ok(TECHNICAL_DELIVERY_SOURCE_ROOTS.includes("definitions"));
assert.ok(TECHNICAL_DELIVERY_SOURCE_FILES.includes(".node-version"));

assert.deepEqual(
  selectTrackedTechnicalDeliveryPaths([
    "src/app/browser-runtime.mjs",
    "definitions/microsoft-defender-actions.v3.json",
    ".node-version",
    "dist/release-bundle/release-bundle-manifest.json",
    "var/private-snapshot.json",
    "src/app/browser-runtime.mjs"
  ]),
  [
    ".node-version",
    "definitions/microsoft-defender-actions.v3.json",
    "src/app/browser-runtime.mjs"
  ]
);

assert.doesNotThrow(() => assertNoUntrackedTechnicalDeliveryPaths(["dist/local.zip", "var/private.json"]));
assert.throws(
  () => assertNoUntrackedTechnicalDeliveryPaths(["docs/customer-snapshot.json"]),
  /Untracked files are not allowed/u
);
assert.throws(
  () => selectTrackedTechnicalDeliveryPaths(["src/unsafe\nname.mjs"]),
  /unsafe tracked path/u
);
assert.throws(
  () => selectTrackedTechnicalDeliveryPaths(["src\\ambiguous.mjs"]),
  /unsafe tracked path/u
);
assert.doesNotThrow(() => assertNoTechnicalDeliveryWorktreeChanges(Buffer.alloc(0)));
assert.throws(
  () => assertNoTechnicalDeliveryWorktreeChanges(Buffer.from(" M README.md\0", "utf8")),
  /differ from the checked-out Git revision/u
);

const manifest = { inputs: [{ path: ".node-version" }, { path: "definitions/microsoft-defender-actions.v3.json" }] };
assert.doesNotThrow(() => assertBuildInputsTracked(manifest, [
  ".node-version",
  "definitions/microsoft-defender-actions.v3.json"
]));
assert.throws(
  () => assertBuildInputsTracked(manifest, [".node-version"]),
  /Verified build inputs are not tracked/u
);

const options = parseTechnicalDeliveryOptions([
  "--source-date-epoch", "1721260800",
  "--output-directory", "/tmp/technical-delivery-test",
  "--quiet"
]);
assert.equal(options.date, "20240718");
assert.equal(options.sourceDateEpoch, 1721260800);
assert.equal(options.outputDirectory, "/tmp/technical-delivery-test");
assert.equal(options.quiet, true);

const builderSource = readFileSync(new URL("../scripts/build-technical-delivery.mjs", import.meta.url), "utf8");
assert.match(builderSource, /verifyReleaseBundle\(\{[\s\S]*?expectedSourceDateEpoch:[\s\S]*?requireLicense: true,[\s\S]*?matchBuildRoot: projectRoot/u);
assert.match(builderSource, /gitPaths\(\["ls-files", "--others", "--exclude-standard", "-z"/u);
assert.match(builderSource, /git[\s\S]*?status[\s\S]*?--porcelain=v1[\s\S]*?assertNoTechnicalDeliveryWorktreeChanges/u);
assert.match(builderSource, /assertBuildInputsTracked\(releaseBuildManifest, trackedPaths\)/u);
assert.match(builderSource, /chmodSync\(target, 0o644\)/u);

const verifierSource = readFileSync(new URL("../scripts/verify-reproducible-technical-delivery.mjs", import.meta.url), "utf8");
assert.match(verifierSource, /buildTechnicalDelivery\(\{ \.\.\.shared, outputDirectory: firstRoot \}\)/u);
assert.match(verifierSource, /buildTechnicalDelivery\(\{ \.\.\.shared, outputDirectory: secondRoot \}\)/u);
assert.match(verifierSource, /Repeated technical delivery builds produced different identities/u);

console.log("technical delivery closed-source and reproducibility contracts ok");

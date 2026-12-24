import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  assertBuildInputsTracked,
  assertNoTechnicalDeliveryWorktreeChanges,
  assertNoUntrackedTechnicalDeliveryPaths,
  brokenDeliveryLinks,
  deliveryReadme,
  documentationCopy,
  parseTechnicalDeliveryOptions,
  selectTrackedTechnicalDeliveryPaths,
  TECHNICAL_DELIVERY_SOURCE_FILES,
  TECHNICAL_DELIVERY_SOURCE_ROOTS
} from "../scripts/build-technical-delivery.mjs";

assert.ok(TECHNICAL_DELIVERY_SOURCE_ROOTS.includes("definitions"));
assert.ok(TECHNICAL_DELIVERY_SOURCE_FILES.includes(".node-version"));
assert.ok(TECHNICAL_DELIVERY_SOURCE_ROOTS.includes("assets"), "the README of the delivered source shows images from assets/");

// Copies under documentation/ lie flat, so links must follow the new location.
const delivered = new Set([
  "documentation/STATUS.md",
  "documentation/tenant-architecture.md",
  "documentation/preview.md",
  "source/docs/STATUS.md",
  "source/docs/backup.md",
  "source/docs/connectors/tenant.md",
  "source/docs/connectors/preview.md"
]);
const documentationTargets = new Map([
  ["docs/STATUS.md", "documentation/STATUS.md"],
  ["docs/connectors/tenant.md", "documentation/tenant-architecture.md"],
  ["docs/connectors/preview.md", "documentation/preview.md"]
]);
const original = "[s](../STATUS.md#open) [t](tenant.md) [b](../backup.md) [w](https://example.org/a.md) [h](#here)";
const copied = documentationCopy(original, "docs/connectors/preview.md", documentationTargets);
assert.equal(
  copied,
  "[s](STATUS.md#open) [t](tenant-architecture.md) [b](../source/docs/backup.md) [w](https://example.org/a.md) [h](#here)"
);
assert.deepEqual(brokenDeliveryLinks("documentation/preview.md", copied, delivered), []);
assert.deepEqual(brokenDeliveryLinks("documentation/preview.md", original, delivered), ["../STATUS.md", "tenant.md", "../backup.md"]);
assert.deepEqual(brokenDeliveryLinks("source/README.md", '<img src="assets/logo.svg"> [d](docs/backup.md)', delivered), ["assets/logo.svg"]);

const quickStart = deliveryReadme({ packageRootName: "package", sourceDateEpoch: 1721260800 });
assert.match(quickStart, /Initialize-DefenderRbacAccess\.ps1/u);
assert.match(quickStart, /-WhatIfPermissions/u);
assert.match(quickStart, /-UseMgGraphSession/u);
assert.match(quickStart, /Unblock-File/u);
assert.doesNotMatch(quickStart, /Graph PowerShell module or client secret is not/u);
assert.deepEqual(brokenDeliveryLinks("application/PRIVACY.md", readFileSync(new URL("../PRIVACY.md", import.meta.url), "utf8"), new Set(["application/PRIVACY.md", "application/SECURITY.md"])), []);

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

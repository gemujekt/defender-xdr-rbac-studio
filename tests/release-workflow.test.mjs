import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const workflow = readFileSync(new URL("../.github/workflows/release.yml", import.meta.url), "utf8");
const ciWorkflow = readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8");
const macosWorkflow = readFileSync(new URL("../.github/workflows/macos.yml", import.meta.url), "utf8");
const packageDocument = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const buildSource = readFileSync(new URL("../scripts/build.mjs", import.meta.url), "utf8");
const bundleSource = readFileSync(new URL("../scripts/build-release-bundle.mjs", import.meta.url), "utf8");
const deliverySource = readFileSync(new URL("../scripts/build-technical-delivery.mjs", import.meta.url), "utf8");
const deliveryVerifierSource = readFileSync(new URL("../scripts/verify-reproducible-technical-delivery.mjs", import.meta.url), "utf8");

assert.equal(packageDocument.scripts["release:bundle"], "node scripts/build-release-bundle.mjs");
assert.equal(packageDocument.scripts["release:bundle:check"], "node scripts/verify-release-bundle.mjs");
assert.equal(packageDocument.scripts["verify:release-reproducible"], "node scripts/verify-reproducible-release-bundle.mjs");
assert.equal(packageDocument.scripts["verify:technical-delivery-reproducible"], "node scripts/verify-reproducible-technical-delivery.mjs");
assert.match(buildSource, /join\(projectRoot, "\.node-version"\)/u);
assert.match(buildSource, /join\(projectRoot, "scripts", "build\.mjs"\)/u);
assert.match(bundleSource, /\["sbom", "--sbom-format", "cyclonedx", "--omit=dev"\]/u);
assert.match(bundleSource, /delete sbomBase\.serialNumber;[\s\S]*?delete sbomBase\.metadata\.timestamp;/u);
assert.match(bundleSource, /deterministicUuid\(inputSha256\)/u);
assert.match(deliverySource, /verifyReleaseBundle\(\{[\s\S]*?expectedSourceDateEpoch:[\s\S]*?requireLicense: true,[\s\S]*?matchBuildRoot: projectRoot/u);
assert.match(deliveryVerifierSource, /Repeated technical delivery builds produced different identities/u);

assert.match(workflow, /git show -s --format=%ct "\$GITHUB_SHA"/u);
assert.equal([...ciWorkflow.matchAll(/npm audit --omit=dev --audit-level=high/gu)].length, 1);
assert.match(ciWorkflow, /npm ci --ignore-scripts[\s\S]*?npm audit --omit=dev --audit-level=high[\s\S]*?npm run build/u);
assert.equal([...workflow.matchAll(/npm audit --omit=dev --audit-level=high/gu)].length, 1);
assert.match(workflow, /npm ci --ignore-scripts[\s\S]*?npm audit --omit=dev --audit-level=high[\s\S]*?npm run release:check/u);
assert.match(workflow, /npm run release:check[\s\S]*?npm run verify[\s\S]*?npm run test:e2e[\s\S]*?npm run verify:release-reproducible -- --source-date-epoch "\$SOURCE_DATE_EPOCH" --require-license --match-build-root \./u);
assert.match(workflow, /Install-Module Pester -RequiredVersion 5\.7\.1[\s\S]*?npm run test:powershell[\s\S]*?npm run test:e2e/u);
for (const [name, source] of [["CI", ciWorkflow], ["release", workflow]]) {
  assert.match(
    source,
    /powershell-windows:[\s\S]*?runs-on:\s*windows-2025[\s\S]*?actions\/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce[\s\S]*?npm ci --omit=dev --ignore-scripts[\s\S]*?4799A560B7C312FBC1AE5209724A5CDDD3F1E626257685AF43B6BB57112758E3[\s\S]*?PowerShell-7\.4\.16-win-x64\.zip[\s\S]*?Install-Module Pester -RequiredVersion 5\.7\.1[\s\S]*?Invoke-Pester -Path \.\/tests\/powershell -CI/u,
    `${name} must gate the collector on pinned Windows, Node, PowerShell 7.4, and Pester runtimes`
  );
}
for (const [name, source] of [["CI", ciWorkflow], ["release", workflow]]) {
  assert.match(
    source,
    /powershell-unix:[\s\S]*?ubuntu-24\.04-arm[\s\S]*?powershell-7\.4\.16-linux-arm64\.tar\.gz[\s\S]*?9ef15313aff603031a7d6d62324da5f742f98e1c09172c93b0965f6b4e343f06[\s\S]*?npm ci --omit=dev --ignore-scripts[\s\S]*?PowerShell 7\.4\.16 archive digest mismatch[\s\S]*?Install-Module Pester -RequiredVersion 5\.7\.1[\s\S]*?Invoke-Pester -Path \.\/tests\/powershell -CI/u,
    `${name} must gate the collector on checksum-pinned PowerShell 7.4 for Linux x64 and Linux arm64`
  );
}
// GitHub does not always assign a macOS runner. macOS therefore has its own
// workflow, so that a missing runner turns neither the CI badge nor a release red.
assert.doesNotMatch(ciWorkflow, /macos/iu);
assert.match(macosWorkflow, /^name: macOS$/mu);
assert.match(macosWorkflow, /push:\s*\n\s+branches:\s*\n\s+- main\s*\n\s+pull_request:/u);
assert.match(macosWorkflow, /runs-on:\s*macos-15[\s\S]*?npm ci --omit=dev --ignore-scripts[\s\S]*?powershell-7\.4\.16-osx-arm64\.tar\.gz[\s\S]*?d1372333e44fae9fa1613f694e363fb2c714e1fc2fee08ee7a376da9b97365b8[\s\S]*?PowerShell 7\.4\.16 archive digest mismatch[\s\S]*?Install-Module Pester -RequiredVersion 5\.7\.1[\s\S]*?Invoke-Pester -Path \.\/tests\/powershell -CI/u);
assert.doesNotMatch(workflow, /os:\s*macos|runs-on:\s*macos/u);
assert.match(workflow, /publish:[\s\S]*?needs:\s*\[verify, powershell-windows, powershell-unix\]/u);
assert.match(workflow, /npm run verify:release-reproducible[\s\S]*?sha256sum -c RELEASE-SHA256SUMS[\s\S]*?npm run verify:technical-delivery-reproducible -- --source-date-epoch "\$SOURCE_DATE_EPOCH"/u);
assert.match(workflow, /actions\/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7\.0\.2/u);
assert.match(workflow, /artifact_id:\s*\$\{\{ steps\.upload_release_bundle\.outputs\.artifact-id \}\}/u);
assert.match(workflow, /artifact_digest:\s*\$\{\{ steps\.upload_release_bundle\.outputs\.artifact-digest \}\}/u);
assert.match(workflow, /technical_zip_name:\s*\$\{\{ steps\.release_metadata\.outputs\.technical_zip_name \}\}/u);
assert.match(workflow, /technical_zip_sha256:\s*\$\{\{ steps\.release_metadata\.outputs\.technical_zip_sha256 \}\}/u);
assert.match(workflow, /dist\/\*-delivery-\*\.zip[\s\S]*?dist\/\*-delivery-\*\.zip\.sha256/u);
assert.match(workflow, /actions\/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8\.0\.2/u);
assert.match(workflow, /artifact-ids:\s*\$\{\{ needs\.verify\.outputs\.artifact_id \}\}[\s\S]*?digest-mismatch:\s*error/u);
assert.match(workflow, /artifact-ids:\s*\$\{\{ needs\.verify\.outputs\.artifact_id \}\}[\s\S]*?path:\s*dist/u);
assert.match(workflow, /gh api "repos\/\$GITHUB_REPOSITORY\/actions\/artifacts\/\$EXPECTED_ARTIFACT_ID"/u);
assert.match(workflow, /server_digest#sha256:[\s\S]*?EXPECTED_ARTIFACT_DIGEST#sha256:/u);
assert.match(workflow, /server_head_sha" = "\$GITHUB_SHA/u);
assert.match(workflow, /mapfile -t expected[\s\S]*?mapfile -t actual[\s\S]*?sha256sum -c RELEASE-SHA256SUMS/u);
assert.match(workflow, /EXPECTED_TECHNICAL_ZIP_SHA256[\s\S]*?sha256sum "\$technical_zip"[\s\S]*?sha256sum -c "\$EXPECTED_TECHNICAL_ZIP_NAME\.sha256"[\s\S]*?unzip -tq "\$technical_zip"/u);

const publish = workflow.slice(workflow.indexOf("\n  publish:"));
assert.ok(publish.length > 0, "publish job is missing");
assert.doesNotMatch(publish, /actions\/checkout|actions\/setup-node|\bnpm\b|\bnpx\b|npm sbom|Build release assets/u);
assert.match(publish, /permissions:\s*\n\s+actions: read\s*\n\s+contents: write/u);
assert.match(publish, /assets=\([^\n]*\$bundle\/defender-xdr-rbac-studio\.html[^\n]*\$bundle\/release-bundle-manifest\.json[^\n]*\$bundle\/RELEASE-SHA256SUMS/u);
// dist/SHA256SUMS lists build paths that do not exist next to the downloaded assets.
assert.doesNotMatch(publish, /\/SHA256SUMS/u);
assert.match(publish, /assets=\([^\n]*dist\/\$EXPECTED_TECHNICAL_ZIP_NAME" "dist\/\$EXPECTED_TECHNICAL_ZIP_NAME\.sha256"/u);
assert.match(publish, /gh release create "\$GITHUB_REF_NAME" "\$\{assets\[@\]\}"/u);
// The publish job has no checkout, so gh needs the repository named explicitly.
assert.doesNotMatch(publish, /actions\/checkout@/u);
assert.match(publish, /gh release create [^\n]*\\\n\s+--repo "\$GITHUB_REPOSITORY"/u);

console.log("build-once release workflow contract ok");

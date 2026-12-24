import { createHash } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  utimesSync,
  writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, posix, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

import { verifyReleaseBundle } from "./build-release-bundle.mjs";

const projectRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const packageDocument = JSON.parse(readFileSync(join(projectRoot, "package.json"), "utf8"));
const evidenceBaseline = JSON.parse(readFileSync(join(projectRoot, "docs", "current-evidence-baseline.json"), "utf8"));
const releaseBundleRoot = join(projectRoot, "dist", "release-bundle");
export const TECHNICAL_DELIVERY_SOURCE_ROOTS = Object.freeze([
  ".github",
  "assets",
  "community",
  "definitions",
  "demo-data",
  "docs",
  "fixtures",
  "schemas",
  "scripts",
  "src",
  "tests"
]);
export const TECHNICAL_DELIVERY_SOURCE_FILES = Object.freeze([
  ".node-version",
  ".gitignore",
  "CHANGELOG.md",
  "CODE_OF_CONDUCT.md",
  "CONTRIBUTING.md",
  "Export-DefenderRbacSnapshot.ps1",
  "GOVERNANCE.md",
  "Initialize-DefenderRbacAccess.ps1",
  "LICENSE",
  "NOTICE",
  "PRIVACY.md",
  "SECURITY.md",
  "SUPPLY-CHAIN.md",
  "README.md",
  "RESEARCH.md",
  "SUPPORT.md",
  "THIRD_PARTY_NOTICES.txt",
  "index.html",
  "package-lock.json",
  "package.json",
  "playwright.bff-no-server.config.mjs",
  "playwright.config.mjs"
]);
// Repository document -> its copy in the documentation/ folder of the package.
const DOCUMENTATION_TARGETS = new Map([
  ["docs/connectors/export-defender-rbac-snapshot.md", "documentation/export-defender-rbac-snapshot.md"],
  ["docs/architecture/resilient-snapshot-import.md", "documentation/resilient-snapshot-import.md"],
  ["docs/APPLICATION-MANUAL.html", "documentation/APPLICATION-MANUAL.html"],
  ["docs/GUIDE-SNAPSHOT-AND-APPLICATION.md", "documentation/GUIDE-SNAPSHOT-AND-APPLICATION.md"],
  ["docs/GUIDE-SNAPSHOT-AND-APPLICATION.html", "documentation/GUIDE-SNAPSHOT-AND-APPLICATION.html"],
  ["docs/SETUP-AND-DEPLOYMENT-STAGES.html", "documentation/SETUP-AND-DEPLOYMENT-STAGES.html"],
  ["docs/connectors/local-live-readonly-preview.md", "documentation/local-live-readonly-preview.md"],
  ["docs/connectors/read-only-tenant.md", "documentation/read-only-tenant-reference-architecture.md"],
  ["docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md", "documentation/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md"],
  ["docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.html", "documentation/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.html"],
  ["docs/current-evidence-baseline.json", "documentation/current-evidence-baseline.json"]
]);
const forbiddenSourceName = /(?:^|\/)(?:\.env(?:\..*)?|id_rsa(?:\..*)?|id_ed25519(?:\..*)?)$|\.(?:key|pem|p12|pfx)$/iu;
const ignoredOperatingSystemArtifact = /(?:^|\/)(?:\.DS_Store|Thumbs\.db)$/iu;

export function parseTechnicalDeliveryOptions(argv) {
  const options = {
    date: null,
    sourceDateEpoch: null,
    outputDirectory: join(projectRoot, "dist"),
    force: false,
    quiet: false
  };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--date") options.date = argv[++index];
    else if (argument === "--source-date-epoch") options.sourceDateEpoch = Number(argv[++index]);
    else if (argument === "--output-directory") options.outputDirectory = resolve(argv[++index]);
    else if (argument === "--force") options.force = true;
    else if (argument === "--quiet") options.quiet = true;
    else throw new Error(`Unknown argument: ${argument}`);
  }
  if (options.sourceDateEpoch == null) {
    const result = spawnSync("git", ["show", "-s", "--format=%ct", "HEAD"], {
      cwd: projectRoot,
      encoding: "utf8"
    });
    if (result.status !== 0 || !/^\d+$/u.test(result.stdout.trim())) {
      throw new Error("Unable to derive SOURCE_DATE_EPOCH from HEAD");
    }
    options.sourceDateEpoch = Number(result.stdout.trim());
  }
  if (!Number.isSafeInteger(options.sourceDateEpoch) || options.sourceDateEpoch <= 0) {
    throw new Error("--source-date-epoch must be a positive integer");
  }
  if (options.date == null) {
    options.date = new Date(options.sourceDateEpoch * 1000).toISOString().slice(0, 10).replaceAll("-", "");
  }
  if (!/^\d{8}$/u.test(options.date)) throw new Error("--date must use YYYYMMDD");
  return options;
}

function sha256(content) {
  return createHash("sha256").update(content).digest("hex");
}

function normalizedPath(path) {
  return path.split(sep).join("/");
}

const isDeliverySourcePath = relativePath => TECHNICAL_DELIVERY_SOURCE_FILES.includes(relativePath)
  || TECHNICAL_DELIVERY_SOURCE_ROOTS.some(root => relativePath.startsWith(`${root}/`));

export function selectTrackedTechnicalDeliveryPaths(trackedPaths) {
  if (!Array.isArray(trackedPaths)) throw new TypeError("trackedPaths must be an array");
  const selected = new Set();
  for (const candidate of trackedPaths) {
    if (typeof candidate !== "string" || !candidate || candidate.includes("\0") || candidate.includes("\\") || /[\r\n]/u.test(candidate)) {
      throw new Error("Git returned an unsafe tracked path");
    }
    const path = candidate;
    if (path.startsWith("/") || /^[A-Za-z]:\//u.test(path) || path.split("/").includes("..")) {
      throw new Error(`Git returned an unsafe tracked path: ${path}`);
    }
    if (isDeliverySourcePath(path)) selected.add(path);
  }
  return [...selected].sort((left, right) => left.localeCompare(right, "en"));
}

export function assertNoUntrackedTechnicalDeliveryPaths(untrackedPaths) {
  const relevant = selectTrackedTechnicalDeliveryPaths(untrackedPaths);
  if (relevant.length > 0) {
    throw new Error(`Untracked files are not allowed in the technical delivery source scope: ${relevant.join(", ")}`);
  }
}

export function assertNoTechnicalDeliveryWorktreeChanges(statusOutput) {
  if (typeof statusOutput !== "string" && !Buffer.isBuffer(statusOutput)) {
    throw new TypeError("statusOutput must be a string or Buffer");
  }
  if (Buffer.byteLength(statusOutput) > 0) {
    throw new Error("Tracked technical delivery sources differ from the checked-out Git revision");
  }
}

export function assertBuildInputsTracked(buildManifest, trackedPaths) {
  const tracked = new Set(trackedPaths);
  const inputs = Array.isArray(buildManifest?.inputs) ? buildManifest.inputs : [];
  if (inputs.length === 0) throw new Error("Verified build manifest has no source inputs");
  const missing = inputs
    .map(input => input?.path)
    .filter(path => typeof path !== "string" || !tracked.has(path));
  if (missing.length > 0) {
    throw new Error(`Verified build inputs are not tracked for source delivery: ${missing.join(", ")}`);
  }
}

function gitPaths(args, label) {
  const result = spawnSync("git", args, { cwd: projectRoot, encoding: "buffer", stdio: "pipe" });
  if (result.status !== 0) {
    throw new Error(`${label} failed (${result.status}): ${Buffer.from(result.stderr || result.stdout).toString("utf8").trim()}`);
  }
  return Buffer.from(result.stdout).toString("utf8").split("\0").filter(Boolean);
}

function trackedTechnicalDeliveryPaths() {
  const pathspecs = [...TECHNICAL_DELIVERY_SOURCE_ROOTS, ...TECHNICAL_DELIVERY_SOURCE_FILES];
  const tracked = selectTrackedTechnicalDeliveryPaths(gitPaths(["ls-files", "-z", "--", ...pathspecs], "git ls-files"));
  const untracked = gitPaths(["ls-files", "--others", "--exclude-standard", "-z", "--", ...pathspecs], "git untracked-file check");
  assertNoUntrackedTechnicalDeliveryPaths(untracked);
  const worktreeStatus = spawnSync(
    "git",
    ["status", "--porcelain=v1", "-z", "--untracked-files=all", "--", ...pathspecs],
    { cwd: projectRoot, encoding: "buffer", stdio: "pipe" }
  );
  if (worktreeStatus.status !== 0) {
    throw new Error(`git worktree status failed (${worktreeStatus.status}): ${Buffer.from(worktreeStatus.stderr || worktreeStatus.stdout).toString("utf8").trim()}`);
  }
  assertNoTechnicalDeliveryWorktreeChanges(worktreeStatus.stdout);
  return tracked;
}

function listFiles(root) {
  if (!existsSync(root)) return [];
  const result = [];
  const visit = current => {
    for (const entry of readdirSync(current, { withFileTypes: true }).sort((left, right) => left.name.localeCompare(right.name, "en"))) {
      const absolute = join(current, entry.name);
      if (ignoredOperatingSystemArtifact.test(normalizedPath(relative(root, absolute)))) continue;
      if (entry.isSymbolicLink()) throw new Error(`Symbolic links are not allowed in a delivery: ${relative(projectRoot, absolute)}`);
      if (entry.isDirectory()) visit(absolute);
      else if (entry.isFile()) result.push(absolute);
    }
  };
  visit(root);
  return result;
}

function safeSource(relativePath) {
  const normalized = normalizedPath(relativePath);
  if (forbiddenSourceName.test(normalized)) throw new Error(`Sensitive key or environment file cannot enter delivery: ${normalized}`);
  const absolute = resolve(projectRoot, relativePath);
  if (absolute !== projectRoot && !absolute.startsWith(`${projectRoot}${sep}`)) throw new Error(`Source path escapes project root: ${relativePath}`);
  return absolute;
}

function run(command, args, cwd, env = process.env) {
  const result = spawnSync(command, args, { cwd, encoding: "utf8", env });
  if (result.status !== 0) {
    throw new Error(`${command} failed (${result.status}): ${(result.stderr || result.stdout).trim()}`);
  }
  return result.stdout.trim();
}

const relativeLink = /(\]\(|\b(?:src|href|srcset)=")([^)"\s#]+)/gu;
const isExternalLink = target => /^(?:[a-z][a-z0-9+.-]*:|\/)/iu.test(target);

// The copies under documentation/ lie flat, while their originals sit in
// subfolders of docs/. Links follow the copy, or point to the original in source/.
export function documentationCopy(content, sourcePath, documentationTargets) {
  return content.replace(relativeLink, (match, prefix, target) => {
    if (isExternalLink(target)) return match;
    const repositoryPath = posix.normalize(posix.join(posix.dirname(sourcePath), target));
    const delivered = documentationTargets.get(repositoryPath) ?? `source/${repositoryPath}`;
    return `${prefix}${posix.relative("documentation", delivered)}`;
  });
}

export function brokenDeliveryLinks(path, content, deliveredPaths) {
  return [...content.matchAll(relativeLink)]
    .map(([, , target]) => target)
    .filter(target => !isExternalLink(target)
      && !deliveredPaths.has(posix.normalize(posix.join(posix.dirname(path), target))));
}

export function deliveryReadme({ packageRootName, sourceDateEpoch }) {
  return `# Defender XDR Access Assurance Workbench – technical delivery package

Package: \`${packageRootName}\`
Version: \`${packageDocument.version}\`
License: Apache-2.0
Reproducible source time: \`${new Date(sourceDateEpoch * 1000).toISOString()}\`

## Quick start

1. Open \`documentation/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.html\`
   first. This document separates the current evidence, assumptions, Microsoft
   references and acceptance steps that are still open.
2. Then open \`documentation/SETUP-AND-DEPLOYMENT-STAGES.html\`. This
   document explains the three deployment stages and lists the exact steps,
   prerequisites and success criteria for each.
3. Open \`application/defender-xdr-rbac-studio.html\` locally in a current browser.
4. To read your own tenant, open PowerShell 7.4 or newer in \`source/\`. On
   Windows, first run
   \`Get-ChildItem -Recurse -Include *.ps1,*.psm1 | Unblock-File\` there once.
   The setup script needs the Azure CLI or the PowerShell module
   \`Microsoft.Graph.Authentication\`. It creates one read-only app
   registration, shows its plan and asks first:

   \`\`\`powershell
   az login --allow-no-subscriptions     # skip this line if you use the Microsoft Graph module instead
   ./Initialize-DefenderRbacAccess.ps1
   ./Export-DefenderRbacSnapshot.ps1 -TenantId '<tenant-guid>' -GraphClientId '<application-client-guid>' -WhatIfPermissions
   ./Export-DefenderRbacSnapshot.ps1 -TenantId '<tenant-guid>' -GraphClientId '<application-client-guid>' -OutFile snapshot.json
   \`\`\`

   The setup script ends by printing the two export commands with your IDs. The
   first one only checks the sign-in, the second one creates the snapshot.
5. If your organization blocks device code sign-in, use a Microsoft Graph
   PowerShell session instead of the commands in step 4:

   \`\`\`powershell
   Connect-MgGraph -TenantId '<tenant-guid>' -Scopes RoleManagement.Read.Defender,Directory.Read.All,RoleManagement.Read.Directory -ContextScope Process
   ./Export-DefenderRbacSnapshot.ps1 -TenantId '<tenant-guid>' -UseMgGraphSession -OutFile snapshot.json
   \`\`\`

   Roles, licenses and all options are described in the interactive full guide
   \`documentation/GUIDE-SNAPSHOT-AND-APPLICATION.html\`; a Markdown edition
   with identical content is stored next to it.
6. In the application, open **Data import and output**, choose **Refresh data
   state** and select \`snapshot.json\`. If the file is rejected, use the
   self-service error center for the diagnostic report, JSON or CSV correction
   and a renewed check. Local data recovery remains explicitly untrusted.
7. For daily work with the application, open the complete manual
   \`documentation/APPLICATION-MANUAL.html\`. It contains all twelve chapters
   of the user manual built into the application, with search, product
   screenshots and print output.
8. To practice without a real tenant, use the synthetic demo data set under
   \`source/demo-data/\`; the \`README.md\` there walks through the
   recommended import order.
9. For the permanent tenant connection (app registration, collection service
   \`npm run sync:tenant\`, application with read API
   \`npm run dev:live:connected\`), work through chapters 16 and 17 of the
   full guide.

## Contents

- \`application/\`: verified offline release including the Apache-2.0 license,
  third-party notices, SBOM, vulnerability statement (VEX) with the recorded
  dependency audit, security, privacy and supply-chain notes, manifests and
  checksums.
- \`source/\`: complete source, schema, fixture, documentation and test state
  without \`.git\`, dependencies or volatile test output.
- \`documentation/\`: entry document on the deployment stages, the full
  snapshot guide (HTML and Markdown), the complete application manual as
  HTML, collector contract, concept for the resilient snapshot import, local
  live preview, reference architecture of the live tenant connection, current
  evidence state with assumptions and open items and the machine-readable
  evidence baseline.
- \`delivery-manifest.json\`: size and SHA-256 of every included payload document.
- \`SHA256SUMS\`: portable checksums for all files except itself.

## Verify integrity

In the root directory of this extracted package:

\`shasum -a 256 -c SHA256SUMS\`

The additional file next to the ZIP (\`.sha256\`) verifies the entire archive.

## Evidence limits

The app/import contract, fixture import, hashing, data minimization, paging,
error handling and the browser regression are covered by automated checks.
Because no test tenant was provided, the complete mapping of tenant-dependent
Defender beta \`allowedResourceActions\` is not empirically complete.
Unknown actions are therefore preserved losslessly and reported fail-closed
as unknown. The collector's Pester suite is included and checks paging, retry,
hashing, set normalization, data minimization and the complete import contract
offline against fixtures. For this delivery it was run with PowerShell
${evidenceBaseline.validation.powershell.runtime} and Pester
${evidenceBaseline.validation.powershell.pester}. All
${evidenceBaseline.validation.powershell.passed} tests passed. The
Chromium baseline passed ${evidenceBaseline.validation.chromiumE2e.passed}
cases, deliberately skipped ${evidenceBaseline.validation.chromiumE2e.skipped}
artifact generators and had
${evidenceBaseline.validation.chromiumE2e.failed} failures. The core path
passed in Chromium, Firefox and WebKit with
${evidenceBaseline.validation.crossBrowserCore.passed}/3. A run against a
real tenant is still outstanding. The exact test coverage and the limits of
the statement are recorded in
\`documentation/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md\`.
`;
}

export function buildTechnicalDelivery(options) {
  if (evidenceBaseline.application.packageName !== packageDocument.name || evidenceBaseline.application.version !== packageDocument.version) {
    throw new Error("Documentation evidence baseline does not match package identity");
  }
  const releaseVerification = verifyReleaseBundle({
    directory: releaseBundleRoot,
    expectedSourceDateEpoch: options.sourceDateEpoch,
    requireLicense: true,
    matchBuildRoot: projectRoot
  });
  const trackedPaths = trackedTechnicalDeliveryPaths();
  const releaseBuildManifest = JSON.parse(readFileSync(join(releaseBundleRoot, "build-manifest.json"), "utf8"));
  assertBuildInputsTracked(releaseBuildManifest, trackedPaths);

  const packageRootName = `defender-xdr-rbac-studio-${packageDocument.version}-delivery-${options.date}`;
  const outputDirectory = resolve(options.outputDirectory);
  mkdirSync(outputDirectory, { recursive: true });
  if (lstatSync(outputDirectory).isSymbolicLink() || !lstatSync(outputDirectory).isDirectory()) {
    throw new Error(`Technical delivery output must be a real directory: ${outputDirectory}`);
  }
  const archivePath = join(outputDirectory, `${packageRootName}.zip`);
  const archiveChecksumPath = `${archivePath}.sha256`;
  if ((existsSync(archivePath) || existsSync(archiveChecksumPath)) && !options.force) {
    throw new Error(`Delivery already exists: ${basename(archivePath)} (use --force to replace generated output)`);
  }
  if (options.force) {
    rmSync(archivePath, { force: true });
    rmSync(archiveChecksumPath, { force: true });
  }

  const temporaryRoot = mkdtempSync(join(tmpdir(), "defender-xdr-delivery-"));
  try {
    const stageRoot = join(temporaryRoot, packageRootName);
    const entries = new Map();
    const register = (source, destination) => {
      const normalizedDestination = normalizedPath(destination);
      if (entries.has(normalizedDestination)) throw new Error(`Duplicate delivery path: ${normalizedDestination}`);
      if (forbiddenSourceName.test(normalizedPath(relative(projectRoot, source)))) {
        throw new Error(`Sensitive key or environment file cannot enter delivery: ${relative(projectRoot, source)}`);
      }
      const metadata = lstatSync(source);
      if (!metadata.isFile()) throw new Error(`Delivery source is not a regular file: ${source}`);
      entries.set(normalizedDestination, source);
    };

    for (const source of listFiles(releaseBundleRoot)) {
      register(source, join("application", relative(releaseBundleRoot, source)));
    }
    for (const relativePath of trackedPaths) {
      const source = safeSource(relativePath);
      register(source, join("source", relativePath));
    }
    for (const [source, destination] of DOCUMENTATION_TARGETS) register(safeSource(source), destination);

  mkdirSync(stageRoot, { recursive: true });
  const epochDate = new Date(options.sourceDateEpoch * 1000);
  for (const [destination, source] of [...entries].sort(([left], [right]) => left.localeCompare(right, "en"))) {
    const target = join(stageRoot, destination);
    mkdirSync(dirname(target), { recursive: true });
    const repositoryPath = normalizedPath(relative(projectRoot, source));
    if (destination.startsWith("documentation/") && destination.endsWith(".md")) {
      writeFileSync(target, documentationCopy(readFileSync(source, "utf8"), repositoryPath, DOCUMENTATION_TARGETS), "utf8");
    } else {
      copyFileSync(source, target);
    }
    chmodSync(target, 0o644);
    utimesSync(target, epochDate, epochDate);
  }
  const readmePath = join(stageRoot, "README-DELIVERY.md");
  writeFileSync(readmePath, deliveryReadme({ packageRootName, sourceDateEpoch: options.sourceDateEpoch }), "utf8");
  chmodSync(readmePath, 0o644);
  utimesSync(readmePath, epochDate, epochDate);

  const payloadFiles = listFiles(stageRoot)
    .map(file => ({ absolute: file, path: normalizedPath(relative(stageRoot, file)) }))
    .sort((left, right) => left.path.localeCompare(right.path, "en"));
  const deliveredPaths = new Set(payloadFiles.map(file => file.path));
  const brokenLinks = payloadFiles
    .filter(file => file.path.endsWith(".md"))
    .flatMap(file => brokenDeliveryLinks(file.path, readFileSync(file.absolute, "utf8"), deliveredPaths)
      .map(target => `${file.path} -> ${target}`));
  if (brokenLinks.length > 0) throw new Error(`Delivered documents contain broken links: ${brokenLinks.join(", ")}`);
  const artifacts = payloadFiles.map(file => {
    const content = readFileSync(file.absolute);
    return { path: file.path, bytes: content.length, sha256: sha256(content) };
  });
  const manifest = {
    kind: "defender-xdr-rbac-technical-delivery",
    schemaVersion: "1.0.0",
    package: { name: packageDocument.name, version: packageDocument.version, license: packageDocument.license },
    generatedAt: epochDate.toISOString(),
    contents: {
      application: "verified offline release bundle",
      source: "Git-tracked source, definitions, schemas, fixtures, scripts, documentation and tests",
      trackedSourceOnly: true,
      volatileOutputsExcluded: true,
      privateKeyFileTypesExcluded: true
    },
    releaseBundle: {
      sourceDateEpoch: releaseVerification.sourceDateEpoch,
      sha256: releaseVerification.bundleSha256
    },
    evidenceBaseline: {
      schemaVersion: evidenceBaseline.schemaVersion,
      statusAt: evidenceBaseline.statusAt,
      source: "documentation/current-evidence-baseline.json"
    },
    validation: evidenceBaseline.validation,
    limitations: evidenceBaseline.limitations,
    artifacts
  };
  const manifestPath = join(stageRoot, "delivery-manifest.json");
  writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  chmodSync(manifestPath, 0o644);
  utimesSync(manifestPath, epochDate, epochDate);

  const checksumFiles = listFiles(stageRoot)
    .map(file => ({ absolute: file, path: normalizedPath(relative(stageRoot, file)) }))
    .filter(file => file.path !== "SHA256SUMS")
    .sort((left, right) => left.path.localeCompare(right.path, "en"));
  const checksumText = `${checksumFiles.map(file => `${sha256(readFileSync(file.absolute))}  ${file.path}`).join("\n")}\n`;
  const checksumPath = join(stageRoot, "SHA256SUMS");
  writeFileSync(checksumPath, checksumText, "utf8");
  chmodSync(checksumPath, 0o644);
  utimesSync(checksumPath, epochDate, epochDate);
  run("shasum", ["-a", "256", "-c", "SHA256SUMS"], stageRoot);

  const archiveEntries = listFiles(stageRoot)
    .map(file => normalizedPath(relative(temporaryRoot, file)))
    .sort((left, right) => left.localeCompare(right, "en"));
  mkdirSync(dirname(archivePath), { recursive: true });
  // zip stores DOS timestamps in local time; pin the zone so the archive is
  // byte-identical on every build machine.
  run("zip", ["-X", "-q", "-9", archivePath, ...archiveEntries], temporaryRoot, { ...process.env, TZ: "UTC" });
  run("unzip", ["-tq", archivePath], projectRoot);
  const archivedEntries = run("unzip", ["-Z1", archivePath], projectRoot)
    .split("\n")
    .filter(Boolean)
    .sort((left, right) => left.localeCompare(right, "en"));
  if (JSON.stringify(archivedEntries) !== JSON.stringify(archiveEntries)) {
    throw new Error("Technical delivery archive entries differ from the closed staged file set");
  }
  const archiveContent = readFileSync(archivePath);
  const archiveHash = sha256(archiveContent);
  writeFileSync(archiveChecksumPath, `${archiveHash}  ${basename(archivePath)}\n`, "utf8");
  if (!options.quiet) {
    console.log(`technical delivery ok: ${basename(archivePath)} · ${archiveContent.length} bytes · sha256:${archiveHash} · ${checksumFiles.length} files`);
  }
  return {
    archivePath,
    archiveChecksumPath,
    archiveName: basename(archivePath),
    archiveSha256: archiveHash,
    bytes: archiveContent.length,
    files: checksumFiles.length,
    packageRootName,
    sourceDateEpoch: options.sourceDateEpoch
  };
  } finally {
    rmSync(temporaryRoot, { recursive: true, force: true });
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    buildTechnicalDelivery(parseTechnicalDeliveryOptions(process.argv.slice(2)));
  } catch (error) {
    console.error(`TECHNICAL DELIVERY FAILED: ${error.message}`);
    process.exitCode = 1;
  }
}

#!/usr/bin/env node
// Checks the workbench's Microsoft Graph requests, read fields and Graph-shaped
// fixtures against Microsoft's published $metadata (v1.0 and beta). No tenant
// and no sign-in are needed; by default the metadata is downloaded read-only.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  FAILING_SEVERITIES,
  GRAPH_METADATA_URLS,
  formatGraphContractReport,
  parseCsdl,
  runGraphContractCheck
} from "./graph-contract-check.mjs";

const USAGE = `Check Microsoft Graph requests and fixtures against Microsoft's published $metadata.

Usage:
  npm run graph:contract -- [--metadata-dir <dir>] [--save-metadata <dir>] [--json <file>] [--verbose]

Without --metadata-dir the documents ${GRAPH_METADATA_URLS["v1.0"]} and
${GRAPH_METADATA_URLS.beta} are downloaded (public, no sign-in, read-only).

Options:
  --metadata-dir <dir>   Use v1.0-metadata.xml and beta-metadata.xml from this folder instead of downloading.
  --save-metadata <dir>  Store the downloaded documents in this folder.
  --json <file>          Also write the full result as JSON.
  --verbose              List every passed check and every note.
  -h, --help             Show this help and exit.

Exit codes: 0 contract ok, 1 errors or warnings, 2 invalid invocation, 3 metadata unavailable.`;

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function parseArguments(argv) {
  const options = { verbose: false };
  const valued = new Map([["--metadata-dir", "metadataDir"], ["--save-metadata", "saveMetadata"], ["--json", "json"]]);
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "-h" || argument === "--help") return { help: true };
    if (argument === "--verbose") options.verbose = true;
    else if (valued.has(argument)) {
      const value = argv[index + 1];
      if (!value || value.startsWith("--")) throw new Error(`${argument} requires a value.`);
      options[valued.get(argument)] = value;
      index += 1;
    } else throw new Error(`Unknown option ${argument}.`);
  }
  if (options.metadataDir && options.saveMetadata) throw new Error("--metadata-dir and --save-metadata cannot be combined.");
  return options;
}

async function loadMetadata(options) {
  const documents = {};
  for (const [version, url] of Object.entries(GRAPH_METADATA_URLS)) {
    if (options.metadataDir) {
      documents[version] = readFileSync(path.join(options.metadataDir, `${version}-metadata.xml`), "utf8");
      continue;
    }
    const response = await fetch(url, { headers: { accept: "application/xml" }, signal: AbortSignal.timeout(60_000) });
    if (!response.ok) throw new Error(`${url} answered HTTP ${response.status}.`);
    documents[version] = await response.text();
    if (!documents[version].includes("<edmx:Edmx")) throw new Error(`${url} did not return a CSDL document.`);
  }
  if (options.saveMetadata) {
    mkdirSync(options.saveMetadata, { recursive: true });
    for (const [version, xml] of Object.entries(documents)) writeFileSync(path.join(options.saveMetadata, `${version}-metadata.xml`), xml);
  }
  return documents;
}

let options;
try {
  options = parseArguments(process.argv.slice(2));
} catch (error) {
  console.error(`${error.message}\n\n${USAGE}`);
  process.exit(2);
}
if (options.help) {
  console.log(USAGE);
  process.exit(0);
}

let documents;
try {
  documents = await loadMetadata(options);
} catch (error) {
  console.error(`Microsoft Graph metadata is unavailable: ${error.message}`);
  process.exit(3);
}

const models = Object.fromEntries(Object.entries(documents).map(([version, xml]) => [version, parseCsdl(xml)]));
const result = runGraphContractCheck({ models, repoRoot });
const source = options.metadataDir ? `metadata from ${options.metadataDir}` : "graph.microsoft.com $metadata (downloaded now)";
console.log(formatGraphContractReport(result, { verbose: options.verbose, metadataSource: source }));
if (options.json) {
  writeFileSync(options.json, `${JSON.stringify({ checkedAt: new Date().toISOString(), metadataSource: source, ...result }, null, 2)}\n`);
}
process.exitCode = result.findings.some(finding => FAILING_SEVERITIES.includes(finding.severity)) ? 1 : 0;

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  GUIDE_LABELS,
  assertGuideContract,
  buildMarkdownGuideDocument
} from "./html-guide-renderer.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const sourcePath = join(root, "docs", "GUIDE-SNAPSHOT-AND-APPLICATION.md");
const outputPath = join(root, "docs", "GUIDE-SNAPSHOT-AND-APPLICATION.html");
const templatePath = join(root, "src", "presentation", "user-guide-shell.html");
const stylePath = join(root, "src", "presentation", "user-guide.css");
const scriptPath = join(root, "src", "presentation", "user-guide.js");
const checkOnly = process.argv.includes("--check");
const EXPECTED_CHAPTERS = 28;

const markdown = readFileSync(sourcePath, "utf8");
const { html, total } = buildMarkdownGuideDocument({
  markdown,
  shell: readFileSync(templatePath, "utf8"),
  style: readFileSync(stylePath, "utf8"),
  script: readFileSync(scriptPath, "utf8"),
  labels: GUIDE_LABELS,
  description: "Complete guide to the Defender RBAC snapshot exporter and the local Access Assurance Workbench.",
  eyebrow: "Complete guide · Snapshot and application",
  heroCopy: "From the verified delivery package through the read-only tenant snapshot to traceable analysis, versioning and output in the local application.",
  sourceDigest: createHash("sha256").update(markdown, "utf8").digest("hex")
});

if (total !== EXPECTED_CHAPTERS) throw new Error(`Expected ${EXPECTED_CHAPTERS} chapters, received ${total}`);
assertGuideContract(html, { context: "HTML guide" });

if (checkOnly) {
  if (readFileSync(outputPath, "utf8") !== html) throw new Error("HTML guide is stale. Run: npm run guide:html");
  console.log(`HTML guide current: ${total} chapters · ${Buffer.byteLength(html)} bytes`);
} else {
  writeFileSync(outputPath, html, "utf8");
  console.log(`HTML guide built: ${total} chapters · ${Buffer.byteLength(html)} bytes`);
}

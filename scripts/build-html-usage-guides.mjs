// Renders the status and setup documentation as standalone HTML documents.
// Every document uses the same offline shell as the complete guide
// (scripts/build-html-user-guide.mjs), so readers get one consistent reading
// experience.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  GUIDE_LABELS,
  assertGuideContract,
  buildMarkdownGuideDocument
} from "./html-guide-renderer.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const checkOnly = process.argv.includes("--check");

const STATUS_CHAPTERS = 10;
const SETUP_CHAPTERS = 12;

const DOCUMENTS = Object.freeze([
  {
    id: "status",
    source: "docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md",
    output: "docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.html",
    expectedChapters: STATUS_CHAPTERS,
    description: "Authoritative status of the Defender XDR Access Assurance Workbench with assumptions, primary references, evidence and open acceptance work.",
    eyebrow: "Evidence baseline · Status and open items",
    heroCopy: "What is implemented and tested, which assumptions and Microsoft references underpin it, and what still requires acceptance before productive use."
  },
  {
    id: "setup",
    source: "docs/SETUP-AND-DEPLOYMENT-STAGES.md",
    output: "docs/SETUP-AND-DEPLOYMENT-STAGES.html",
    expectedChapters: SETUP_CHAPTERS,
    description: "Setting up the Defender XDR Access Assurance Workbench: deployment stages, prerequisites and daily workflows.",
    eyebrow: "Getting started · Setup and deployment stages",
    heroCopy: "From your first minutes with practice data through the first real data state to a permanent tenant connection: what to do, who contributes what, and how you can tell that everything works."
  }
]);

const shell = readFileSync(join(root, "src", "presentation", "user-guide-shell.html"), "utf8");
const style = readFileSync(join(root, "src", "presentation", "user-guide.css"), "utf8");
const script = readFileSync(join(root, "src", "presentation", "user-guide.js"), "utf8");

let stale = false;
for (const document of DOCUMENTS) {
  const sourcePath = join(root, document.source);
  const outputPath = join(root, document.output);
  const markdown = readFileSync(sourcePath, "utf8");
  const { html, total } = buildMarkdownGuideDocument({
    markdown,
    shell,
    style,
    script,
    labels: GUIDE_LABELS,
    description: document.description,
    eyebrow: document.eyebrow,
    heroCopy: document.heroCopy,
    sourceDigest: createHash("sha256").update(markdown, "utf8").digest("hex")
  });
  if (total !== document.expectedChapters) {
    throw new Error(`${document.source}: expected ${document.expectedChapters} chapters, received ${total}`);
  }
  assertGuideContract(html, { context: document.source });

  if (checkOnly) {
    const current = existsSync(outputPath) ? readFileSync(outputPath, "utf8") : "";
    if (current !== html) {
      console.error(`${document.output} is stale. Run: npm run usage:html`);
      stale = true;
      continue;
    }
    console.log(`${document.output} current: ${total} chapters · ${Buffer.byteLength(html)} bytes`);
  } else {
    writeFileSync(outputPath, html, "utf8");
    console.log(`${document.output} built: ${total} chapters · ${Buffer.byteLength(html)} bytes`);
  }
}
if (stale) process.exit(1);

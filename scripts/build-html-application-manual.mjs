// Renders the complete application manual as a standalone HTML document.
// The single source of truth is the in-app manual (src/application/manual-guide.mjs),
// so the delivered document can never drift from what the application shows.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { GUIDE_LABELS, applyGuideLabels } from "./html-guide-renderer.mjs";
import { MANUAL_GUIDE_SECTIONS } from "../src/application/manual-guide.mjs";

const projectRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const outputPath = join(projectRoot, "docs", "APPLICATION-MANUAL.html");
const shellPath = join(projectRoot, "src", "presentation", "user-guide-shell.html");
const stylePath = join(projectRoot, "src", "presentation", "user-guide.css");
const scriptPath = join(projectRoot, "src", "presentation", "user-guide.js");
const screenshotDirectory = join(projectRoot, "src", "presentation", "manual-screenshots");
const checkOnly = process.argv.includes("--check");

const DOCUMENT_TITLE = "Defender XDR Access Assurance Workbench · Application manual";
const PRODUCT_NAME = "Defender XDR Access Assurance Workbench";
const DOCUMENT_DESCRIPTION = `Complete manual for working with the ${PRODUCT_NAME}, identical in content to the user manual built into the application.`;
// Dates are written day-first with the month spelled out ("7 November 2026"),
// the form all project documents use. The status date and version follow the machine-readable evidence baseline
// and the package manifest, so the document cannot carry a stale stamp.
const evidenceBaseline = JSON.parse(readFileSync(join(projectRoot, "docs", "current-evidence-baseline.json"), "utf8"));
const packageDocument = JSON.parse(readFileSync(join(projectRoot, "package.json"), "utf8"));
if (!/^\d{4}-\d{2}-\d{2}$/u.test(evidenceBaseline.statusAt || "")) {
  throw new Error("docs/current-evidence-baseline.json: statusAt must be an ISO date (YYYY-MM-DD)");
}
const STATUS_DATE = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" })
  .format(new Date(`${evidenceBaseline.statusAt}T00:00:00.000Z`));
const CHAPTER_COUNT_WORDS = Object.freeze({
  10: "ten", 11: "eleven", 12: "twelve", 13: "thirteen", 14: "fourteen", 15: "fifteen", 16: "sixteen"
});
const SCREENSHOT_FILES = Object.freeze({
  overview: "overview.webp",
  access: "effective-access.webp",
  matrix: "roles-permissions.webp",
  io: "import-export.webp"
});
const SCREENSHOT_MIN_BYTES = 20 * 1024;
const ROUTE_LABELS = Object.freeze({
  overview: "Access model",
  access: "Effective access",
  matrix: "Roles × permissions",
  scopes: "Device scopes",
  entra: "Built-in Entra roles",
  plan: "Change plan",
  graph: "Relationship graph",
  io: "Data import and output",
  audit: "Versions and audit log"
});

function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function screenshotDataUrl(name) {
  const fileName = SCREENSHOT_FILES[name];
  if (!fileName) throw new Error(`Unknown manual screenshot reference: ${name}`);
  const path = join(screenshotDirectory, fileName);
  if (!existsSync(path)) throw new Error(`Required manual screenshot is missing: ${fileName}`);
  const content = readFileSync(path);
  if (content.length < SCREENSHOT_MIN_BYTES) {
    throw new Error(`Manual screenshot is too small to be a real product view: ${fileName} (${content.length} bytes)`);
  }
  return `data:image/webp;base64,${content.toString("base64")}`;
}

function renderSteps(steps) {
  const items = steps.map(step => (
    `<li><strong>${escapeHtml(step.title)}</strong><span>${escapeHtml(step.body)}</span></li>`
  )).join("");
  return `<ol class="manual-steps">${items}</ol>`;
}

function renderGlossary(glossary) {
  if (!Array.isArray(glossary) || !glossary.length) return "";
  const rows = glossary.map(entry => (
    `<tr><th scope="row">${escapeHtml(entry.term)}</th><td>${escapeHtml(entry.definition)}</td></tr>`
  )).join("");
  return `<h3 id="glossary">Glossary</h3><div class="table-wrap"><table><thead><tr><th scope="col">Term</th><th scope="col">Meaning</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

// Some product views look different depending on the operating mode. The
// captured image shows hosted operation, which the portable single file of the
// delivery can never reach, so the caption has to say so.
const HOSTED_STATE_SCREENSHOTS = Object.freeze({
  io: "The image shows hosted operation. In the portable single file, the tenant overview and direct retrieval are visibly marked “Hosted operation only” and disabled."
});

function renderScreenshot(chapter) {
  if (!chapter.screenshot) return "";
  const source = screenshotDataUrl(chapter.screenshot);
  const note = HOSTED_STATE_SCREENSHOTS[chapter.screenshot];
  const captionText = [chapter.screenshotCaption, note].filter(Boolean).join(" ");
  const caption = captionText ? `<figcaption>${escapeHtml(captionText)}</figcaption>` : "";
  return `<figure class="manual-figure"><img src="${source}" alt="${escapeHtml(chapter.screenshotAlt || chapter.title)}" loading="lazy" width="1280" height="720">${caption}</figure>`;
}

function renderChapter(chapter, total) {
  const routeLabel = chapter.route ? ROUTE_LABELS[chapter.route] || chapter.route : null;
  const where = routeLabel
    ? `<p class="chapter-route"><strong>Where in the application:</strong> “${escapeHtml(routeLabel)}” view${chapter.actionLabel ? `; in the built-in user manual, the “${escapeHtml(chapter.actionLabel)}” button leads directly there.` : ""}</p>`
    : "";
  return [
    `<section class="chapter" id="${escapeHtml(chapter.id)}" data-chapter="${escapeHtml(chapter.id)}" aria-labelledby="${escapeHtml(chapter.id)}-title">`,
    `<div class="chapter-kicker">Chapter ${chapter.index} of ${total}</div>`,
    `<h2 id="${escapeHtml(chapter.id)}-title">${escapeHtml(chapter.title)}</h2>`,
    '<div class="chapter-content">',
    `<p class="chapter-summary">${escapeHtml(chapter.summary)}</p>`,
    where,
    `<h3>Prerequisite</h3><p>${escapeHtml(chapter.prerequisites)}</p>`,
    renderScreenshot(chapter),
    "<h3>Steps</h3>",
    renderSteps(chapter.steps),
    `<h3>Interpreting status correctly</h3><p>${escapeHtml(chapter.statusInterpretation)}</p>`,
    `<h3>Safety boundary</h3><p>${escapeHtml(chapter.safetyBoundary)}</p>`,
    `<h3>Common mistake</h3><p>${escapeHtml(chapter.commonError)}</p>`,
    renderGlossary(chapter.glossary),
    "</div></section>"
  ].filter(Boolean).join("");
}

const chapters = [...MANUAL_GUIDE_SECTIONS].sort((left, right) => left.index - right.index);
const total = chapters.length;
const totalWord = CHAPTER_COUNT_WORDS[total];
if (!totalWord) throw new Error(`Unexpected number of application manual chapters: ${total}`);
const shell = readFileSync(shellPath, "utf8");
const script = readFileSync(scriptPath, "utf8");
// The shared guide stylesheet targets rendered Markdown. Structured manual
// chapters add figures and step lists, which need their own responsive rules.
const MANUAL_STYLE = `
.chapter-summary { font-size: 15px; line-height: 1.65; }
.chapter-route { margin: 10px 0 0; color: var(--text-soft); font-size: 13px; }
.manual-figure { margin: 18px 0 4px; }
.manual-figure img { display: block; width: 100%; height: auto; border-radius: var(--radius); border: 1px solid var(--line); }
.manual-figure figcaption { margin-top: 8px; color: var(--text-soft); font-size: 13px; }
.manual-steps { display: grid; gap: 14px; margin: 12px 0 0; padding-left: 22px; }
.manual-steps > li strong { display: block; margin-bottom: 3px; }
.manual-steps > li span { display: block; color: var(--text-soft); }
`;
const style = `${readFileSync(stylePath, "utf8")}\n${MANUAL_STYLE}`;

const navigation = chapters.map(chapter => (
  `<a class="chapter-link" data-chapter-link="${escapeHtml(chapter.id)}" href="#${escapeHtml(chapter.id)}"><span class="chapter-index">${chapter.index}</span><span>${escapeHtml(chapter.label)}</span></a>`
)).join("");

const metadata = [
  ["Updated", STATUS_DATE],
  ["Applies to", `${PRODUCT_NAME} ${packageDocument.version}`],
  ["Source", "User manual built into the application"],
  ["Operating modes", "Portable single file without network access, or hosted operation with the read-only retrieval service"],
  ["License", "Apache-2.0"]
].map(([label, value]) => (
  `<div class="meta-item"><span class="meta-label">${escapeHtml(label)}</span><span class="meta-value">${escapeHtml(value)}</span></div>`
)).join("");

// Read outside the running application, this document needs the context the
// application shows in place: two functions require hosted operation and are
// visibly disabled in the portable single file that ships with the delivery.
const PREAMBLE = [
  '<section class="chapter" id="before-you-begin" aria-labelledby="before-you-begin-title">',
  '<div class="chapter-kicker">Preliminary note</div>',
  '<h2 id="before-you-begin-title">Before you begin</h2>',
  '<div class="chapter-content">',
  `<p class="chapter-summary">This document is identical in content to the user manual built into the application under “Help”. It describes all ${totalWord} chapters regardless of the operating mode.</p>`,
  "<h3>What is available in which operating mode</h3>",
  "<p>The portable single file of the delivery package works entirely without network access. All chapters apply there unchanged, with one exception: the tenant overview and the read-only direct retrieval described in chapter 8 require hosted operation together with a retrieval service under the same web origin. In the single file, the application visibly marks these two functions “Hosted operation only” and disables them; every other route, in particular the file import, works identically.</p>",
  "<h3>Where the data comes from</h3>",
  "<p>The application has no write path into Microsoft Defender, Microsoft Entra or Microsoft Graph. It works on data states that you read from a file or retrieve read-only. To practice without a real tenant, the package includes a synthetic practice data set under <code>source/demo-data/</code>.</p>",
  "</div></section>"
].join("");

// The in-app manual ends with the license card; the delivered document carries
// the same information and names where the full texts are found without the app.
const LEGAL_SECTION = [
  '<section class="chapter" id="license-and-third-party-notices" aria-labelledby="license-and-third-party-notices-title">',
  '<div class="chapter-kicker">Appendix</div>',
  '<h2 id="license-and-third-party-notices-title">License and third-party notices</h2>',
  '<div class="chapter-content">',
  '<p class="chapter-summary">This application is licensed under the Apache License 2.0. It is an independent community project: not a Microsoft product, and not affiliated with, endorsed or supported by Microsoft. The complete license and attribution texts of the third-party components used are embedded in the application and require no network access.</p>',
  "<h3>Show the texts</h3>",
  "<p>In the application, the “Show license and third-party notices” button at the end of the user manual opens the complete, unchanged text. The delivery package additionally contains the same texts as the files <code>application/LICENSE</code>, <code>application/NOTICE</code> and <code>application/THIRD_PARTY_NOTICES.txt</code>.</p>",
  "</div></section>"
].join("");

const chapterMarkup = PREAMBLE + chapters.map(chapter => renderChapter(chapter, total)).join("") + LEGAL_SECTION;
const sourceDigest = createHash("sha256").update(JSON.stringify(chapters)).digest("hex");

const html = applyGuideLabels(shell
  .replaceAll("{{TITLE}}", escapeHtml(DOCUMENT_TITLE))
  .replaceAll("{{DESCRIPTION}}", escapeHtml(DOCUMENT_DESCRIPTION))
  .replaceAll("{{LABEL_SEARCH_STATUS}}", GUIDE_LABELS.searchStatus(total))
  .replaceAll("{{EYEBROW}}", "Complete manual · Working with the application")
  .replaceAll("{{HERO_COPY}}", `All ${totalWord} chapters of the user manual built into the application: from orientation in the working context through effective access, roles, device scopes and data import to findings, versions and operation.`)
  .replaceAll("{{STYLE}}", style)
  .replaceAll("{{SCRIPT}}", script)
  .replaceAll("{{NAVIGATION}}", navigation)
  .replaceAll("{{METADATA}}", metadata)
  .replaceAll("{{CHAPTERS}}", chapterMarkup)
  .replaceAll("{{CHAPTER_COUNT}}", String(total))
  .replaceAll("{{SOURCE_DIGEST}}", sourceDigest), GUIDE_LABELS);

// Contracts that keep the delivered document usable and on-brand.
if (total < 12) throw new Error(`Expected at least 12 application manual chapters, received ${total}`);
if (!html.includes(`<span class="meta-value">${STATUS_DATE}</span>`)) throw new Error("The application manual must carry the status date of the evidence baseline");
if (html.includes("—")) throw new Error("The application manual must not use em dashes");
if (!html.includes('id="guideSearch"')) throw new Error("The application manual must keep its full-text search");
for (const marker of ['viewBox="-5 30 120 90"', 'id="themeToggle"', "--action: #245846;", "--interaction: #0f6cbd;"]) {
  if (!html.includes(marker)) throw new Error(`The application manual lost a required design marker: ${marker}`);
}
const embeddedImages = [...html.matchAll(/src="data:image\/webp;base64,/gu)].length;
if (embeddedImages !== 4) throw new Error(`Expected 4 embedded product views, received ${embeddedImages}`);

if (checkOnly) {
  const current = existsSync(outputPath) ? readFileSync(outputPath, "utf8") : "";
  if (current !== html) {
    console.error("HTML application manual is stale. Run: npm run manual:html");
    process.exit(1);
  }
  console.log(`HTML application manual current: ${total} chapters · ${Buffer.byteLength(html)} bytes`);
} else {
  writeFileSync(outputPath, html, "utf8");
  console.log(`HTML application manual built: ${total} chapters · ${Buffer.byteLength(html)} bytes`);
}

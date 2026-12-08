// Contract tests for the shared Markdown-to-HTML guide renderer.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  GENERATED_GUIDE_SOURCES,
  GUIDE_LABELS,
  assertGuideContract,
  buildMarkdownGuideDocument,
  inline,
  parseGuide,
  renderBlocks,
  resolveLinkTarget
} from "../scripts/html-guide-renderer.mjs";

const projectRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = relativePath => readFileSync(join(projectRoot, relativePath), "utf8");

// Code spans and emphasis keep working and are escaped.
assert.equal(inline("Value `a<b>` and **bold**"), "Value <code>a&lt;b&gt;</code> and <strong>bold</strong>");
assert.equal(inline("in 5 minutes 0 errors"), "in 5 minutes 0 errors", "plain numbers must never be taken for inline tokens");
assert.equal(inline("<script>alert(1)</script>"), "&lt;script&gt;alert(1)&lt;/script&gt;");

// External links become safe anchors; the query string is escaped.
assert.equal(
  inline("[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)"),
  '<a href="https://www.rfc-editor.org/rfc/rfc8785" rel="noopener noreferrer">RFC 8785</a>'
);
assert.equal(
  inline("[List roleDefinitions](https://learn.microsoft.com/en-us/graph/api/x?view=graph-rest-1.0&a=b)"),
  '<a href="https://learn.microsoft.com/en-us/graph/api/x?view=graph-rest-1.0&amp;a=b" rel="noopener noreferrer">List roleDefinitions</a>'
);

// Link labels may contain code and emphasis; both are rendered inside the anchor.
assert.equal(
  inline("[`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`](STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md)."),
  '<a href="STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.html"><code>STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md</code></a>.'
);
assert.equal(inline("[**Status** `EN`](../README.md#start)"), '<a href="../README.md#start"><strong>Status</strong> <code>EN</code></a>');

// Relative links to generated guides point to their HTML rendition, including the fragment.
for (const source of GENERATED_GUIDE_SOURCES) {
  assert.equal(resolveLinkTarget(source), source.replace(/\.md$/u, ".html"));
  assert.equal(resolveLinkTarget(`${source}#chapter-1`), `${source.replace(/\.md$/u, ".html")}#chapter-1`);
}
assert.equal(resolveLinkTarget("connectors/read-only-tenant.md"), "connectors/read-only-tenant.md");

// Unsafe targets are never rendered as anchors.
for (const unsafe of [
  "javascript:alert(1)",
  "JavaScript:alert(1)",
  "data:text/html;base64,PHNjcmlwdD4=",
  "vbscript:msgbox",
  "mailto:someone@example.com",
  "//evil.example/path",
  "https://evil.example/\"onmouseover=\"x",
  "https://evil.example/<x>",
  "file:///etc/passwd",
  "C:\\Windows"
]) {
  assert.equal(resolveLinkTarget(unsafe), null, `unsafe target must be rejected: ${unsafe}`);
  const rendered = inline(`[Text](${unsafe})`);
  assert.equal(rendered.includes("<a "), false, `unsafe target must not become an anchor: ${unsafe}`);
}

// A code span that merely shows link syntax stays literal code.
assert.equal(inline("`[Text](https://example.com)`"), "<code>[Text](https://example.com)</code>");

// Links work in list items and table cells.
assert.equal(
  renderBlocks(["- [Guide](GUIDE-SNAPSHOT-AND-APPLICATION.md)"], "x"),
  '<ul><li><a href="GUIDE-SNAPSHOT-AND-APPLICATION.html">Guide</a></li></ul>'
);
assert.match(
  renderBlocks(["| Topic | Reference |", "| --- | --- |", "| RBAC | [Unified RBAC](https://learn.microsoft.com/en-us/defender-xdr/manage-rbac) |"], "x"),
  /<td><a href="https:\/\/learn\.microsoft\.com\/en-us\/defender-xdr\/manage-rbac" rel="noopener noreferrer">Unified RBAC<\/a><\/td>/u
);

// Complete documents: every Markdown link is rendered and the contract rejects leftovers.
const shell = read("src/presentation/user-guide-shell.html");
const style = read("src/presentation/user-guide.css");
const script = read("src/presentation/user-guide.js");
function buildDocument(markdown) {
  return buildMarkdownGuideDocument({
    markdown,
    shell,
    style,
    script,
    labels: GUIDE_LABELS,
    description: "Test",
    eyebrow: "Test",
    heroCopy: "Test",
    sourceDigest: "0".repeat(64)
  }).html;
}
const validMarkdown = [
  "# Test document",
  "",
  "Updated: 27 September 2026",
  "",
  "## 1. Chapter",
  "",
  "See [Status](STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md) and [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785).",
  "",
  "```text",
  "[no](link) in the code block",
  "```"
].join("\n");
const validHtml = buildDocument(validMarkdown);
assertGuideContract(validHtml, { context: "valid test document" });
assert.match(validHtml, /<a href="STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS\.html">Status<\/a>/u);
assert.equal(parseGuide(validMarkdown).chapters.length, 1);

const unsafeHtml = buildDocument(validMarkdown.replace("(https://www.rfc-editor.org/rfc/rfc8785)", "(javascript:alert)"));
assert.throws(() => assertGuideContract(unsafeHtml, { context: "unsafe test document" }), /Markdown link was not rendered/u);

// The delivered guides contain no unrendered Markdown link and only safe anchors.
for (const output of [
  "docs/GUIDE-SNAPSHOT-AND-APPLICATION.html",
  "docs/SETUP-AND-DEPLOYMENT-STAGES.html",
  "docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.html"
]) {
  assertGuideContract(read(output), { context: output });
}

console.log("html guide renderer contract ok");

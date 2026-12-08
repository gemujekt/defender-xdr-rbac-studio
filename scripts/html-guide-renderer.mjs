// Shared renderer for the standalone HTML guides. It turns a restricted
// Markdown subset into the offline document shell used by every delivered
// guide. The shell and its browser script carry {{LABEL_*}} placeholders; the
// label set must therefore be applied after the shell, script and chapter
// markup are in place.

export const GUIDE_LABELS = Object.freeze({
  lang: "en",
  locale: "en",
  chapterIdPrefix: "chapter",
  searchStatus: count => `${count} chapters available`,
  chapterKicker: (index, total) => `Chapter ${index} of ${total}`,
  strings: Object.freeze({
    LABEL_SKIP: "Skip to content",
    LABEL_BRAND_SUB: "Access Assurance Workbench",
    LABEL_THEME: "Switch appearance",
    LABEL_SEARCH_BUTTON: "Search",
    LABEL_PRINT: "Print",
    LABEL_NAV_ARIA: "Chapter navigation",
    LABEL_SEARCH_FIELD: "Full text search",
    LABEL_SEARCH_PLACEHOLDER: "Search for a term or task",
    LABEL_CLEAR_SEARCH: "Clear search",
    LABEL_CHAPTERS: "Chapters",
    LABEL_EMPTY_TITLE: "No matching chapter found",
    LABEL_EMPTY_COPY: "Check the search term or clear the search.",
    LABEL_FOOTER_OFFLINE: "Self-contained offline document. It loads no external content, fonts or analytics services.",
    LABEL_FOOTER_SOURCE: "Source binding",
    LABEL_BACK_TOP: "Back to top",
    LABEL_THEME_LIGHT: "Use the light appearance",
    LABEL_THEME_DARK: "Use the dark appearance",
    LABEL_HITS_MIDDLE: " of ",
    LABEL_HITS_SUFFIX: " chapters found",
    LABEL_CHAPTERS_SUFFIX: " chapters available",
    LABEL_COPY_ERROR: "Copying is not available in this browser context.",
    LABEL_COPIED: "Copied",
    LABEL_COPY_UNAVAILABLE: "Not available",
    LABEL_COPY_CODE: "Copy code"
  })
});

export function escapeHtml(value) {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export function slug(value, fallback = "chapter") {
  return String(value)
    .normalize("NFD")
    .replace(/[̀-ͯ]/gu, "")
    .toLowerCase()
    .replace(/\u00df/gu, "ss")
    .replace(/[^a-z0-9]+/gu, "-")
    .replace(/^-+|-+$/gu, "")
    .slice(0, 80) || fallback;
}

// Inline spans are replaced by opaque tokens before HTML escaping so that code
// and link markup can never be reinterpreted. The NUL delimiter cannot occur
// in the Markdown sources, which are validated UTF-8 text files.
const TOKEN_DELIMITER = String.fromCharCode(0);
const TOKEN_PATTERN = new RegExp(`${TOKEN_DELIMITER}(\\d+)${TOKEN_DELIMITER}`, "gu");
const MARKDOWN_LINK_PATTERN = /\[([^\]\n]+)\]\(([^()\s]+)\)/gu;
const EXTERNAL_LINK_TARGET = /^https?:\/\/[A-Za-z0-9.-]+(?::\d{1,5})?(?:[/?#][A-Za-z0-9._~!$&'()*+,;=:@%/?#-]*)?$/u;
const RELATIVE_LINK_TARGET = /^(?!\/\/)[A-Za-z0-9._~%+/#?=&-]+$/u;

/**
 * Markdown sources that are delivered as generated HTML documents next to each
 * other. A relative link to one of these sources points to its HTML rendition.
 */
export const GENERATED_GUIDE_SOURCES = Object.freeze([
  "GUIDE-SNAPSHOT-AND-APPLICATION.md",
  "SETUP-AND-DEPLOYMENT-STAGES.md",
  "STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md"
]);

/**
 * Returns the href for a Markdown link target, or null when the target is not
 * allowed. Only absolute http(s) URLs and relative paths without a scheme are
 * accepted; everything else (javascript:, data:, mailto:, protocol-relative
 * URLs, whitespace or quotes) is rejected so that the link stays unrendered and
 * the document contract fails the build.
 */
export function resolveLinkTarget(target) {
  const value = String(target);
  if (EXTERNAL_LINK_TARGET.test(value)) return value;
  if (!RELATIVE_LINK_TARGET.test(value) || value.includes(":")) return null;
  const hashIndex = value.indexOf("#");
  const path = hashIndex < 0 ? value : value.slice(0, hashIndex);
  const fragment = hashIndex < 0 ? "" : value.slice(hashIndex);
  const fileName = path.split("/").at(-1);
  if (GENERATED_GUIDE_SOURCES.includes(fileName)) {
    return `${path.slice(0, -".md".length)}.html${fragment}`;
  }
  return value;
}

function emphasis(escapedText) {
  return escapedText.replace(new RegExp("\\*\\*([^*]+)\\*\\*", "gu"), "<strong>$1</strong>");
}

function restoreTokens(text, tokens) {
  return text.replace(TOKEN_PATTERN, (_, index) => tokens[Number(index)] ?? "");
}

export function inline(value) {
  const tokens = [];
  const stash = html => {
    const token = `${TOKEN_DELIMITER}${tokens.length}${TOKEN_DELIMITER}`;
    tokens.push(html);
    return token;
  };
  let text = String(value).replaceAll(TOKEN_DELIMITER, "");
  text = text.replace(/`([^`]+)`/gu, (_, code) => stash(`<code>${escapeHtml(code)}</code>`));
  text = text.replace(MARKDOWN_LINK_PATTERN, (match, label, target) => {
    const href = resolveLinkTarget(target);
    if (!href) return match;
    const relation = /^https?:/iu.test(href) ? ' rel="noopener noreferrer"' : "";
    const content = restoreTokens(emphasis(escapeHtml(label)), tokens);
    return stash(`<a href="${escapeHtml(href)}"${relation}>${content}</a>`);
  });
  return restoreTokens(emphasis(escapeHtml(text)), tokens);
}

function listItem(line) {
  const match = /^(\s*)([-*+]|\d+\.)\s+(.+)$/u.exec(line);
  if (!match) return null;
  return {
    indent: match[1].replaceAll("\t", "  ").length,
    ordered: /\d+\./u.test(match[2]),
    content: match[3]
  };
}

function tableSeparator(line) {
  return /^\s*\|?(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$/u.test(line);
}

function blockStart(line) {
  const value = line.trim();
  return !value
    || /^#{3,4}\s+/u.test(value)
    || /^```/u.test(value)
    || Boolean(listItem(line))
    || value.startsWith("|");
}

function normalizeLines(lines) {
  const normalized = [];
  let code = false;
  for (const original of lines) {
    const line = original.replace(/\s+$/u, "");
    if (/^```/u.test(line.trim())) {
      code = !code;
      normalized.push(line);
      continue;
    }
    if (code || !line.trim()) {
      normalized.push(line);
      continue;
    }
    const previous = normalized.at(-1);
    if (
      previous
      && previous.trim()
      && !blockStart(line)
      && !previous.trim().startsWith("|")
      && !/^#{3,4}\s+/u.test(previous.trim())
    ) {
      normalized[normalized.length - 1] = `${previous} ${line.trim()}`;
    } else {
      normalized.push(line);
    }
  }
  return normalized;
}

function tableCells(line) {
  return line.trim().replace(/^\|/u, "").replace(/\|$/u, "").split("|").map(cell => cell.trim());
}

function renderList(lines, start, indent) {
  const first = listItem(lines[start]);
  const tag = first.ordered ? "ol" : "ul";
  let index = start;
  let html = `<${tag}>`;
  while (index < lines.length) {
    const item = listItem(lines[index]);
    if (!item || item.indent !== indent || item.ordered !== first.ordered) break;
    const check = /^\[([ xX])\]\s+(.+)$/u.exec(item.content);
    const itemClass = check ? ' class="checklist-item"' : "";
    const content = check
      ? `<span class="checkmark" aria-hidden="true"></span>${inline(check[2])}`
      : inline(item.content);
    index += 1;
    let nested = "";
    while (index < lines.length) {
      const next = listItem(lines[index]);
      if (!next || next.indent <= indent) break;
      const child = renderList(lines, index, next.indent);
      nested += child.html;
      index = child.index;
    }
    html += `<li${itemClass}>${content}${nested}</li>`;
  }
  return { html: `${html}</${tag}>`, index };
}

export function renderBlocks(source, prefix) {
  const lines = normalizeLines(source);
  let index = 0;
  let html = "";
  while (index < lines.length) {
    const line = lines[index];
    const value = line.trim();
    if (!value) {
      index += 1;
      continue;
    }
    if (/^```/u.test(value)) {
      const language = value.slice(3).trim() || "Text";
      const code = [];
      index += 1;
      while (index < lines.length && !/^```/u.test(lines[index].trim())) {
        code.push(lines[index]);
        index += 1;
      }
      if (index < lines.length) index += 1;
      html += `<div class="code-block"><div class="code-head"><span>${escapeHtml(language)}</span><button type="button" class="copy-code">{{LABEL_COPY_CODE}}</button></div><pre><code>${escapeHtml(code.join("\n"))}</code></pre></div>`;
      continue;
    }
    const heading = /^(#{3,4})\s+(.+)$/u.exec(value);
    if (heading) {
      const level = heading[1].length;
      html += `<h${level} id="${prefix}-${slug(heading[2])}">${inline(heading[2])}</h${level}>`;
      index += 1;
      continue;
    }
    if (value.startsWith("|") && index + 1 < lines.length && tableSeparator(lines[index + 1])) {
      const header = tableCells(line);
      const rows = [];
      index += 2;
      while (index < lines.length && lines[index].trim().startsWith("|")) {
        rows.push(tableCells(lines[index]));
        index += 1;
      }
      html += `<div class="table-wrap"><table><thead><tr>${header.map(cell => `<th scope="col">${inline(cell)}</th>`).join("")}</tr></thead><tbody>${rows.map(row => `<tr>${header.map((_, cell) => `<td>${inline(row[cell] || "")}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
      continue;
    }
    const item = listItem(line);
    if (item) {
      const list = renderList(lines, index, item.indent);
      html += list.html;
      index = list.index;
      continue;
    }
    html += `<p>${inline(value)}</p>`;
    index += 1;
  }
  return html;
}

/** Splits the document into its title, metadata rows and numbered chapters. */
export function parseGuide(markdown, { chapterIdPrefix = "chapter" } = {}) {
  const lines = markdown.replaceAll("\r\n", "\n").split("\n");
  const titleLine = lines.findIndex(line => /^#\s+/u.test(line));
  const firstChapter = lines.findIndex((line, index) => index > titleLine && /^##\s+/u.test(line));
  if (titleLine < 0 || firstChapter < 0) throw new Error("Guide structure is incomplete");
  const title = lines[titleLine].replace(/^#\s+/u, "").trim();
  const metadata = lines.slice(titleLine + 1, firstChapter).flatMap(line => {
    const match = /^([^:]+):\s+(.+?)\s*$/u.exec(line);
    return match ? [{ label: match[1].trim(), value: match[2].trim() }] : [];
  });
  const chapters = [];
  let current = null;
  for (const line of lines.slice(firstChapter)) {
    const heading = /^##\s+(.+)$/u.exec(line);
    if (heading) {
      if (current) chapters.push(current);
      current = { fullTitle: heading[1].trim(), lines: [] };
    } else if (current) {
      current.lines.push(line);
    }
  }
  if (current) chapters.push(current);
  chapters.forEach((chapter, index) => {
    chapter.number = index + 1;
    chapter.title = chapter.fullTitle.replace(new RegExp("^\\d+\\.\\s*", "u"), "");
    chapter.id = `${chapterIdPrefix}-${slug(chapter.fullTitle)}`;
    chapter.html = renderBlocks(chapter.lines, chapter.id);
  });
  return { title, metadata, chapters };
}

/** Applies the label set; call this last so embedded markup is covered. */
export function applyGuideLabels(html, labels) {
  let result = html.replaceAll("{{LANG}}", labels.lang).replaceAll("{{LOCALE}}", labels.locale);
  for (const [key, value] of Object.entries(labels.strings)) {
    result = result.replaceAll(`{{${key}}}`, value);
  }
  return result;
}

/** Renders a complete standalone guide document from Markdown. */
export function buildMarkdownGuideDocument({
  markdown,
  shell,
  style,
  script,
  labels,
  eyebrow,
  heroCopy,
  description,
  sourceDigest
}) {
  const guide = parseGuide(markdown, { chapterIdPrefix: labels.chapterIdPrefix });
  const total = guide.chapters.length;
  const navigation = guide.chapters.map(chapter =>
    `<a class="chapter-link" href="#${chapter.id}" data-chapter-link="${chapter.id}"><span>${chapter.number}</span><span>${escapeHtml(chapter.title)}</span></a>`
  ).join("");
  const metadata = guide.metadata.map(item =>
    `<div class="meta-item"><span>${escapeHtml(item.label)}</span><strong>${inline(item.value)}</strong></div>`
  ).join("");
  const chapters = guide.chapters.map(chapter =>
    `<section class="chapter" id="${chapter.id}" data-chapter="${chapter.id}" aria-labelledby="${chapter.id}-title"><div class="chapter-kicker">${escapeHtml(labels.chapterKicker(chapter.number, total))}</div><h2 id="${chapter.id}-title">${inline(chapter.title)}</h2><div class="chapter-content">${chapter.html}</div></section>`
  ).join("");
  const replacements = {
    "{{TITLE}}": escapeHtml(guide.title),
    "{{DESCRIPTION}}": escapeHtml(description),
    "{{STYLE}}": style,
    "{{SCRIPT}}": script,
    "{{NAVIGATION}}": navigation,
    "{{EYEBROW}}": eyebrow,
    "{{HERO_COPY}}": heroCopy,
    "{{METADATA}}": metadata,
    "{{CHAPTERS}}": chapters,
    "{{CHAPTER_COUNT}}": String(total),
    "{{LABEL_SEARCH_STATUS}}": escapeHtml(labels.searchStatus(total)),
    "{{SOURCE_DIGEST}}": sourceDigest
  };
  let html = shell;
  for (const [placeholder, value] of Object.entries(replacements)) {
    html = html.replaceAll(placeholder, value);
  }
  return { html: applyGuideLabels(html, labels), guide, total };
}

/** Removes script, style and code content so contracts only inspect prose. */
function proseOnly(html) {
  return html
    .replace(/<script\b[\s\S]*?<\/script>/giu, "")
    .replace(/<style\b[\s\S]*?<\/style>/giu, "")
    .replace(/<pre\b[\s\S]*?<\/pre>/giu, "")
    .replace(/<code\b[\s\S]*?<\/code>/giu, "");
}

/** Contracts every delivered guide document must satisfy. */
export function assertGuideContract(html, { context }) {
  if (html.includes("—")) throw new Error(`${context}: em dashes are not allowed`);
  if (/text-transform\s*:\s*uppercase/iu.test(html)) throw new Error(`${context}: uppercase text transformation is not allowed`);
  if (!html.includes('id="guideSearch"') || !html.includes("updateSearch")) throw new Error(`${context}: search is missing`);
  if (html.includes("{{")) throw new Error(`${context}: an unresolved template placeholder remains`);
  if (html.includes(TOKEN_DELIMITER)) throw new Error(`${context}: an unresolved inline token remains`);
  const prose = proseOnly(html);
  const unrenderedLink = /\[[^\]<>\n]*\]\([^)\s]*\)/u.exec(prose);
  if (unrenderedLink) {
    throw new Error(`${context}: Markdown link was not rendered (only http, https and relative targets are allowed): ${unrenderedLink[0]}`);
  }
  for (const [, href] of prose.matchAll(/<a\b[^>]*\shref="([^"]*)"/giu)) {
    const target = href.replaceAll("&amp;", "&");
    if (!target.startsWith("#") && !EXTERNAL_LINK_TARGET.test(target) && !(RELATIVE_LINK_TARGET.test(target) && !target.includes(":"))) {
      throw new Error(`${context}: unsafe link target: ${href}`);
    }
  }
  const designMarkers = [
    "--action: #245846;",
    "--interaction: #0f6cbd;",
    "--action: #7bc8a3;",
    "--interaction: #60a5fa;",
    'viewBox="-5 30 120 90"',
    'id="themeToggle"'
  ];
  if (designMarkers.some(marker => !html.includes(marker))) {
    throw new Error(`${context}: application design contract is incomplete`);
  }
}

import { createHash } from "node:crypto";
import { inflateRawSync } from "node:zlib";

export const WORD_DEFINITION_SOURCE_API_VERSION = "1.0.0";
export const WORD_DEFINITION_SOURCE_LIMITS = Object.freeze({
  maxArchiveBytes: 32 * 1024 * 1024,
  maxEntries: 512,
  maxEntryBytes: 16 * 1024 * 1024,
  maxTotalUncompressedBytes: 64 * 1024 * 1024,
  maxCompressionRatio: 200,
  maxXmlBytes: 16 * 1024 * 1024,
  maxBlocks: 50_000,
  maxObservations: 10_000,
  maxRawActionLength: 512,
  maxDiagnostics: 1_000
});

const EOCD_SIGNATURE = 0x06054b50;
const CENTRAL_SIGNATURE = 0x02014b50;
const LOCAL_SIGNATURE = 0x04034b50;
const ZIP64_SENTINEL_16 = 0xffff;
const ZIP64_SENTINEL_32 = 0xffffffff;
const WORD_MAIN_CONTENT_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml";
const CONTENT_TYPES_NAMESPACE = "http://schemas.openxmlformats.org/package/2006/content-types";
const RELATIONSHIPS_NAMESPACE = "http://schemas.openxmlformats.org/package/2006/relationships";
const WORDPROCESSING_NAMESPACE = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const WORD_SOURCE_LIMIT_NAMES = new Set(Object.keys(WORD_DEFINITION_SOURCE_LIMITS));
const ACTION_PREFIX = /(?<![A-Za-z0-9._-])microsoft\.xdr\/[^\s<>"'`()\[\]{}]+/giu;
const CANONICAL_ACTION = /^microsoft\.xdr\/(?:\*|[a-z0-9._-]+)(?:\/(?:\*|[a-z0-9._-]+))+$/u;
const UUID_SEGMENT = /(?:^|\/)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:\/|$)/iu;
const IPV4_SEGMENT = /(?:^|\/)(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]{1,2})){3}(?:\/|$)/u;
const EMAIL = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/iu;
const compareAscii = (left, right) => left < right ? -1 : left > right ? 1 : 0;

const crcTable = (() => {
  const table = new Uint32Array(256);
  for (let index = 0; index < 256; index += 1) {
    let value = index;
    for (let bit = 0; bit < 8; bit += 1) value = (value & 1) ? 0xedb88320 ^ (value >>> 1) : value >>> 1;
    table[index] = value >>> 0;
  }
  return table;
})();

function crc32(bytes) {
  let value = 0xffffffff;
  for (const byte of bytes) value = crcTable[(value ^ byte) & 0xff] ^ (value >>> 8);
  return (value ^ 0xffffffff) >>> 0;
}

export class WordDefinitionSourceError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "WordDefinitionSourceError";
    this.code = code;
  }
}

const fail = (code, message) => { throw new WordDefinitionSourceError(code, message); };

function bounded(buffer, offset, length, code = "word.zip-truncated") {
  if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(length) || offset < 0 || length < 0 || offset + length > buffer.length) {
    fail(code, "The DOCX ZIP structure is truncated or lies outside the archive bounds.");
  }
}

function decodeEntryName(bytes, utf8) {
  if (!utf8 && bytes.some(byte => byte > 0x7f)) {
    fail("word.zip-entry-name-encoding", "Non-ASCII ZIP names without a UTF-8 flag are rejected.");
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    fail("word.zip-entry-name-encoding", "A ZIP entry name is not valid UTF-8.");
  }
}

function assertSafeEntryName(name) {
  if (!name || name.includes("\0") || name.includes("\\") || name.startsWith("/") || /^[A-Za-z]:/u.test(name)) {
    fail("word.zip-entry-path-unsafe", "The DOCX contains an absolute or ambiguous ZIP path.");
  }
  const parts = name.split("/");
  const leafless = name.endsWith("/") ? parts.slice(0, -1) : parts;
  if (leafless.some(part => !part || part === "." || part === "..")) {
    fail("word.zip-entry-path-unsafe", "The DOCX contains a traversing or ambiguous ZIP path.");
  }
}

function findEocd(buffer) {
  const lowerBound = Math.max(0, buffer.length - 65_557);
  for (let offset = buffer.length - 22; offset >= lowerBound; offset -= 1) {
    if (buffer.readUInt32LE(offset) !== EOCD_SIGNATURE) continue;
    bounded(buffer, offset, 22);
    const commentLength = buffer.readUInt16LE(offset + 20);
    if (offset + 22 + commentLength !== buffer.length) continue;
    return offset;
  }
  fail("word.zip-eocd-missing", "The document is not a complete classic DOCX ZIP archive.");
}

function parseArchive(buffer, limits) {
  if (!Buffer.isBuffer(buffer)) fail("word.input-buffer-required", "The Word source must be passed as a local byte buffer.");
  if (buffer.length < 22 || buffer.length > limits.maxArchiveBytes) {
    fail("word.archive-size-limit", `The DOCX file must be between 22 and ${limits.maxArchiveBytes} bytes in size.`);
  }
  const eocd = findEocd(buffer);
  const disk = buffer.readUInt16LE(eocd + 4);
  const centralDisk = buffer.readUInt16LE(eocd + 6);
  const entriesOnDisk = buffer.readUInt16LE(eocd + 8);
  const entryCount = buffer.readUInt16LE(eocd + 10);
  const centralSize = buffer.readUInt32LE(eocd + 12);
  const centralOffset = buffer.readUInt32LE(eocd + 16);
  if (disk !== 0 || centralDisk !== 0 || entriesOnDisk !== entryCount) {
    fail("word.zip-multidisk-unsupported", "Multi-part ZIP archives are not accepted as DOCX.");
  }
  if (entryCount === ZIP64_SENTINEL_16 || centralSize === ZIP64_SENTINEL_32 || centralOffset === ZIP64_SENTINEL_32) {
    fail("word.zip64-unsupported", "ZIP64 is not accepted at this restricted DOCX interface.");
  }
  if (entryCount < 1 || entryCount > limits.maxEntries) fail("word.zip-entry-limit", "The number of DOCX entries exceeds the safety limit.");
  bounded(buffer, centralOffset, centralSize);
  if (centralOffset + centralSize > eocd) fail("word.zip-central-directory-invalid", "The ZIP central directory overlaps its end record.");

  const entries = new Map();
  const caseFoldedNames = new Set();
  let cursor = centralOffset;
  let totalUncompressed = 0;
  const occupied = [];
  for (let index = 0; index < entryCount; index += 1) {
    bounded(buffer, cursor, 46);
    if (buffer.readUInt32LE(cursor) !== CENTRAL_SIGNATURE) fail("word.zip-central-directory-invalid", "A ZIP central directory entry is invalid.");
    const flags = buffer.readUInt16LE(cursor + 8);
    const method = buffer.readUInt16LE(cursor + 10);
    const checksum = buffer.readUInt32LE(cursor + 16);
    const compressedSize = buffer.readUInt32LE(cursor + 20);
    const uncompressedSize = buffer.readUInt32LE(cursor + 24);
    const nameLength = buffer.readUInt16LE(cursor + 28);
    const extraLength = buffer.readUInt16LE(cursor + 30);
    const commentLength = buffer.readUInt16LE(cursor + 32);
    const diskStart = buffer.readUInt16LE(cursor + 34);
    const externalAttributes = buffer.readUInt32LE(cursor + 38);
    const localOffset = buffer.readUInt32LE(cursor + 42);
    const totalLength = 46 + nameLength + extraLength + commentLength;
    bounded(buffer, cursor, totalLength);
    if (diskStart !== 0 || compressedSize === ZIP64_SENTINEL_32 || uncompressedSize === ZIP64_SENTINEL_32 || localOffset === ZIP64_SENTINEL_32) {
      fail("word.zip64-unsupported", "ZIP64 or multi-disk entries are rejected.");
    }
    if ((flags & 0x0001) !== 0 || (flags & 0x0040) !== 0) fail("word.zip-encryption-unsupported", "Encrypted DOCX entries are rejected.");
    if ((flags & 0x0008) !== 0) fail("word.zip-data-descriptor-unsupported", "ZIP data descriptors are rejected at this strictly restricted DOCX interface.");
    if (![0, 8].includes(method)) fail("word.zip-compression-unsupported", "The DOCX uses a disallowed compression method.");
    if (uncompressedSize > limits.maxEntryBytes) fail("word.zip-entry-size-limit", "A DOCX entry exceeds the single-entry size limit.");
    if (compressedSize === 0 && uncompressedSize > 0) fail("word.zip-compression-ratio-limit", "A DOCX entry declares an invalid compression ratio.");
    if (compressedSize > 0 && uncompressedSize / compressedSize > limits.maxCompressionRatio) {
      fail("word.zip-compression-ratio-limit", "A DOCX entry exceeds the permitted compression ratio.");
    }
    totalUncompressed += uncompressedSize;
    if (!Number.isSafeInteger(totalUncompressed) || totalUncompressed > limits.maxTotalUncompressedBytes) {
      fail("word.zip-total-size-limit", "The declared total uncompressed DOCX size exceeds the safety limit.");
    }
    const nameBytes = buffer.subarray(cursor + 46, cursor + 46 + nameLength);
    const name = decodeEntryName(nameBytes, (flags & 0x0800) !== 0);
    assertSafeEntryName(name);
    const folded = name.toLowerCase();
    if (entries.has(name) || caseFoldedNames.has(folded)) fail("word.zip-entry-duplicate", "Duplicate DOCX entries, or entries that differ only in letter case, are rejected.");
    caseFoldedNames.add(folded);

    const unixType = (externalAttributes >>> 16) & 0xf000;
    if (unixType === 0xa000) fail("word.zip-symlink-unsupported", "Symbolic links are not accepted in DOCX archives.");
    bounded(buffer, localOffset, 30);
    if (buffer.readUInt32LE(localOffset) !== LOCAL_SIGNATURE) fail("word.zip-local-header-invalid", "A local ZIP header is missing.");
    const localFlags = buffer.readUInt16LE(localOffset + 6);
    const localMethod = buffer.readUInt16LE(localOffset + 8);
    const localChecksum = buffer.readUInt32LE(localOffset + 14);
    const localCompressedSize = buffer.readUInt32LE(localOffset + 18);
    const localUncompressedSize = buffer.readUInt32LE(localOffset + 22);
    const localNameLength = buffer.readUInt16LE(localOffset + 26);
    const localExtraLength = buffer.readUInt16LE(localOffset + 28);
    bounded(buffer, localOffset, 30 + localNameLength + localExtraLength + compressedSize);
    const localName = decodeEntryName(buffer.subarray(localOffset + 30, localOffset + 30 + localNameLength), (localFlags & 0x0800) !== 0);
    if (localName !== name || localMethod !== method || localFlags !== flags
        || localChecksum !== checksum || localCompressedSize !== compressedSize || localUncompressedSize !== uncompressedSize) {
      fail("word.zip-local-header-invalid", "The local and central ZIP headers contradict each other.");
    }
    const dataStart = localOffset + 30 + localNameLength + localExtraLength;
    const dataEnd = dataStart + compressedSize;
    if (dataEnd > centralOffset) fail("word.zip-entry-overlap", "A DOCX data entry overlaps the central directory.");
    if (occupied.some(range => localOffset < range.end && dataEnd > range.start)) fail("word.zip-entry-overlap", "DOCX data entries overlap each other.");
    occupied.push({ start: localOffset, end: dataEnd });
    entries.set(name, { name, method, checksum, compressedSize, uncompressedSize, dataStart });
    cursor += totalLength;
  }
  if (cursor !== centralOffset + centralSize) fail("word.zip-central-directory-invalid", "The ZIP central directory contains unexpected trailing data.");

  const readEntry = name => {
    const entry = entries.get(name);
    if (!entry) return null;
    const compressed = buffer.subarray(entry.dataStart, entry.dataStart + entry.compressedSize);
    let bytes;
    try {
      bytes = entry.method === 0
        ? Buffer.from(compressed)
        : inflateRawSync(compressed, { maxOutputLength: Math.min(limits.maxEntryBytes, entry.uncompressedSize + 1) });
    } catch {
      fail("word.zip-inflate-failed", `The DOCX entry ${name} could not be extracted safely.`);
    }
    if (bytes.length !== entry.uncompressedSize || crc32(bytes) !== entry.checksum) {
      fail("word.zip-entry-integrity-invalid", `The size or CRC of the DOCX entry ${name} is invalid.`);
    }
    return bytes;
  };
  return { entries, readEntry, totalUncompressed };
}

function decodeXmlEntities(text) {
  let output = "";
  let cursor = 0;
  while (cursor < text.length) {
    const ampersand = text.indexOf("&", cursor);
    if (ampersand < 0) {
      output += text.slice(cursor);
      break;
    }
    output += text.slice(cursor, ampersand);
    const entityMatch = /^&(#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos);/u.exec(text.slice(ampersand));
    if (!entityMatch) {
      if (/^&[^;\s]{1,64};/u.test(text.slice(ampersand))) {
        fail("word.xml-entity-unsupported", "Custom XML entities are not evaluated.");
      }
      fail("word.xml-entity-invalid", "The WordprocessingML contains an unescaped ampersand or an invalid character reference.");
    }
    const entity = entityMatch[1];
    const normalized = entity.toLowerCase();
    if (normalized === "amp") output += "&";
    else if (normalized === "lt") output += "<";
    else if (normalized === "gt") output += ">";
    else if (normalized === "quot") output += '"';
    else if (normalized === "apos") output += "'";
    else {
      const codePoint = normalized.startsWith("#x") ? Number.parseInt(normalized.slice(2), 16) : Number.parseInt(normalized.slice(1), 10);
      const validXmlCharacter = codePoint === 0x09 || codePoint === 0x0a || codePoint === 0x0d
        || (codePoint >= 0x20 && codePoint <= 0xd7ff)
        || (codePoint >= 0xe000 && codePoint <= 0xfffd)
        || (codePoint >= 0x10000 && codePoint <= 0x10ffff);
      if (!Number.isSafeInteger(codePoint) || !validXmlCharacter) {
        fail("word.xml-entity-invalid", "The WordprocessingML contains an invalid character reference.");
      }
      output += String.fromCodePoint(codePoint);
    }
    cursor = ampersand + entityMatch[0].length;
  }
  return output;
}

function xmlTokens(xml) {
  if (/<!DOCTYPE|<!ENTITY/iu.test(xml)) fail("word.xml-dtd-forbidden", "DTD and entity declarations are rejected in WordprocessingML.");
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/u.test(xml)) fail("word.xml-character-invalid", "The OOXML contains a forbidden control character.");
  const tokens = [];
  let cursor = 0;
  while (cursor < xml.length) {
    const opening = xml.indexOf("<", cursor);
    if (opening < 0) {
      tokens.push({ type: "text", value: xml.slice(cursor) });
      break;
    }
    if (opening > cursor) tokens.push({ type: "text", value: xml.slice(cursor, opening) });
    if (xml.startsWith("<!--", opening)) {
      const end = xml.indexOf("-->", opening + 4);
      if (end < 0) fail("word.xml-malformed", "An XML comment is not terminated.");
      if (xml.slice(opening + 4, end).includes("--")) fail("word.xml-malformed", "An XML comment contains a forbidden double hyphen.");
      cursor = end + 3;
      continue;
    }
    if (xml.startsWith("<![CDATA[", opening)) fail("word.xml-cdata-forbidden", "CDATA is not interpreted at the Word candidate boundary.");
    let quote = null;
    let end = opening + 1;
    for (; end < xml.length; end += 1) {
      const character = xml[end];
      if (quote) {
        if (character === quote) quote = null;
      } else if (character === '"' || character === "'") quote = character;
      else if (character === ">") break;
    }
    if (end >= xml.length || quote) fail("word.xml-malformed", "An XML tag is not terminated.");
    tokens.push({ type: "tag", value: xml.slice(opening, end + 1) });
    cursor = end + 1;
    if (tokens.length > limitsForXml.maxTokens) fail("word.xml-token-limit", "The WordprocessingML exceeds the token limit.");
  }
  return tokens;
}

const limitsForXml = Object.freeze({ maxTokens: 1_000_000 });

function tagInfo(tag) {
  if (/^<\?/u.test(tag)) {
    if (!/\?>$/u.test(tag)) fail("word.xml-malformed", "An XML processing instruction is not terminated.");
    return { ignored: true };
  }
  if (/^<!/u.test(tag)) fail("word.xml-declaration-forbidden", "Unsupported XML declarations are rejected.");
  const match = /^<\s*(\/)?\s*([A-Za-z_][A-Za-z0-9_.:-]*)/u.exec(tag);
  if (!match) fail("word.xml-malformed", "A WordprocessingML tag has no valid name.");
  const qualified = match[2];
  const nameParts = qualified.split(":");
  if (nameParts.length > 2 || nameParts.some(part => !part)) fail("word.xml-malformed", "An XML name has an invalid namespace prefix.");
  const closing = Boolean(match[1]);
  const selfClosing = /\/\s*>$/u.test(tag);
  if (closing && selfClosing) fail("word.xml-malformed", "An XML end tag must not be self-closing.");
  return {
    closing,
    selfClosing,
    qualifiedName: qualified,
    prefix: nameParts.length === 2 ? nameParts[0] : "",
    localName: nameParts.at(-1),
    nameEnd: match[0].length
  };
}

function parseTagAttributes(tag, info) {
  const closingLength = info.selfClosing ? 2 : 1;
  const body = tag.slice(info.nameEnd, tag.length - closingLength);
  if (info.closing) {
    if (body.trim()) fail("word.xml-malformed", "An XML end tag contains unexpected data.");
    return new Map();
  }
  const attributes = new Map();
  let cursor = 0;
  while (cursor < body.length) {
    if (!/\s/u.test(body[cursor])) fail("word.xml-malformed", "XML attributes must be separated by whitespace.");
    while (cursor < body.length && /\s/u.test(body[cursor])) cursor += 1;
    if (cursor >= body.length) break;
    const match = /^[A-Za-z_][A-Za-z0-9_.:-]*/u.exec(body.slice(cursor));
    if (!match || match[0].split(":").length > 2) fail("word.xml-malformed", "An XML attribute name is invalid.");
    const name = match[0];
    cursor += name.length;
    while (cursor < body.length && /\s/u.test(body[cursor])) cursor += 1;
    if (body[cursor] !== "=") fail("word.xml-malformed", "An XML attribute has no equals sign.");
    cursor += 1;
    while (cursor < body.length && /\s/u.test(body[cursor])) cursor += 1;
    const quote = body[cursor];
    if (quote !== '"' && quote !== "'") fail("word.xml-malformed", "XML attribute values must be quoted.");
    const end = body.indexOf(quote, cursor + 1);
    if (end < 0) fail("word.xml-malformed", "An XML attribute value is not terminated.");
    const rawValue = body.slice(cursor + 1, end);
    if (rawValue.includes("<")) fail("word.xml-malformed", "An XML attribute contains an unescaped less-than sign.");
    if (attributes.has(name)) fail("word.xml-attribute-duplicate", "Duplicate XML attributes are rejected.");
    attributes.set(name, decodeXmlEntities(rawValue));
    cursor = end + 1;
  }
  return attributes;
}

function walkXml(xml, { rootLocalName, rootNamespace, onStart = () => {}, onEnd = () => {}, onText = () => {} }) {
  const stack = [];
  let rootCount = 0;
  const predefinedNamespaces = new Map([["xml", "http://www.w3.org/XML/1998/namespace"]]);
  for (const token of xmlTokens(xml)) {
    if (token.type === "text") {
      if (stack.length === 0 && token.value.trim()) fail("word.xml-malformed", "Non-empty XML text appears outside the root element.");
      onText(token.value, stack.at(-1) || null);
      continue;
    }
    const info = tagInfo(token.value);
    if (info.ignored) continue;
    const attributes = parseTagAttributes(token.value, info);
    if (info.closing) {
      const frame = stack.at(-1);
      if (!frame || frame.qualifiedName !== info.qualifiedName) fail("word.xml-unbalanced", "XML start and end tags are not nested correctly.");
      onEnd(frame);
      stack.pop();
      continue;
    }

    const namespaces = new Map(stack.at(-1)?.namespaces || predefinedNamespaces);
    for (const [name, value] of attributes) {
      if (name === "xmlns") namespaces.set("", value);
      else if (name.startsWith("xmlns:")) namespaces.set(name.slice("xmlns:".length), value);
    }
    if (info.prefix && !namespaces.has(info.prefix)) fail("word.xml-namespace-unbound", "An XML namespace prefix is not bound.");
    const frame = {
      ...info,
      attributes,
      namespaces,
      namespaceUri: namespaces.get(info.prefix) || ""
    };
    if (stack.length === 0) {
      rootCount += 1;
      if (rootCount !== 1 || frame.localName !== rootLocalName || frame.namespaceUri !== rootNamespace) {
        fail("word.xml-root-invalid", "The XML root element does not match the expected OOXML contract.");
      }
    }
    onStart(frame);
    if (info.selfClosing) onEnd(frame);
    else stack.push(frame);
  }
  if (stack.length) fail("word.xml-unbalanced", "The XML ends with unclosed elements.");
  if (rootCount !== 1) fail("word.xml-root-invalid", "The XML does not have exactly one expected root element.");
}

function extractBlocks(documentBytes, limits) {
  if (documentBytes.length > limits.maxXmlBytes) fail("word.xml-size-limit", "word/document.xml exceeds the XML size limit.");
  let xml;
  try { xml = new TextDecoder("utf-8", { fatal: true }).decode(documentBytes); }
  catch { fail("word.xml-encoding-invalid", "word/document.xml is not valid UTF-8."); }
  const blocks = [];
  let currentParagraph = null;
  const cellStack = [];
  let textDepth = 0;
  const tableStack = [];
  let nextTableIndex = 0;
  let cellIndex = -1;

  const append = value => {
    if (currentParagraph !== null) currentParagraph += value;
  };
  const finishParagraph = () => {
    if (currentParagraph === null) return;
    const text = currentParagraph.replace(/\r\n?/gu, "\n").trim();
    const currentCell = cellStack.at(-1);
    if (currentCell) {
      if (text) currentCell.paragraphs.push(text);
    } else if (text) {
      blocks.push({ kind: "paragraph", blockIndex: blocks.length, tableIndex: null, cellIndex: null, text });
    }
    currentParagraph = null;
    if (blocks.length > limits.maxBlocks) fail("word.block-limit", "The Word document exceeds the block limit.");
  };
  const finishCell = () => {
    const currentCell = cellStack.pop();
    if (!currentCell) fail("word.xml-structure-invalid", "A Word table cell was closed without being opened.");
    const text = currentCell.paragraphs.join("\n").trim();
    if (text) blocks.push({ kind: "table-cell", blockIndex: blocks.length, tableIndex: currentCell.tableIndex, cellIndex: currentCell.cellIndex, text });
    if (blocks.length > limits.maxBlocks) fail("word.block-limit", "The Word document exceeds the block limit.");
  };

  walkXml(xml, {
    rootLocalName: "document",
    rootNamespace: WORDPROCESSING_NAMESPACE,
    onText(value) {
      if (textDepth > 0) append(decodeXmlEntities(value));
    },
    onStart(info) {
      if (info.namespaceUri !== WORDPROCESSING_NAMESPACE) return;
      if (info.localName === "tbl") {
        tableStack.push(nextTableIndex);
        nextTableIndex += 1;
      } else if (info.localName === "tc") {
        if (!tableStack.length) fail("word.xml-structure-invalid", "A Word table cell appears outside a table.");
        cellIndex += 1;
        cellStack.push({ tableIndex: tableStack.at(-1), cellIndex, paragraphs: [] });
      } else if (info.localName === "p") {
        if (currentParagraph !== null) fail("word.xml-structure-invalid", "Nested Word paragraphs are rejected.");
        currentParagraph = "";
      } else if (info.localName === "t") {
        if (textDepth !== 0 || currentParagraph === null) fail("word.xml-structure-invalid", "Word text appears outside an unambiguous paragraph.");
        textDepth = 1;
      }
      else if (["tab", "br", "cr"].includes(info.localName)) append(info.localName === "tab" ? "\t" : "\n");
    },
    onEnd(info) {
      if (info.namespaceUri !== WORDPROCESSING_NAMESPACE) return;
      if (info.localName === "t") textDepth = 0;
      else if (info.localName === "p") finishParagraph();
      else if (info.localName === "tc") {
        if (currentParagraph !== null) fail("word.xml-structure-invalid", "A Word table cell ends inside an open paragraph.");
        finishCell();
      } else if (info.localName === "tbl") {
        if (!tableStack.length) fail("word.xml-structure-invalid", "A Word table was closed without being opened.");
        tableStack.pop();
      }
    }
  });
  if (currentParagraph !== null || cellStack.length || tableStack.length || textDepth !== 0) {
    fail("word.xml-structure-invalid", "The WordprocessingML ends inside an open content block.");
  }
  return blocks;
}

function diagnostic(code, severity, message, details = {}) {
  return { code, severity, message, ...details };
}

function actionObservations(blocks, knownActions, limits) {
  const observations = [];
  for (const block of blocks) {
    ACTION_PREFIX.lastIndex = 0;
    for (const match of block.text.matchAll(ACTION_PREFIX)) {
      const rawAction = match[0];
      if (rawAction.length > limits.maxRawActionLength) fail("word.action-length-limit", "A raw action observation exceeds the safety limit.");
      const normalizedAction = rawAction.toLowerCase();
      const diagnosticCodes = [];
      let classification;
      let canonical = normalizedAction;
      if (/[.,;:!?]$/u.test(rawAction)) {
        canonical = null;
        classification = "rejected";
        diagnosticCodes.push("word.action-terminal-punctuation-review-required");
      } else if (!CANONICAL_ACTION.test(normalizedAction)) {
        canonical = null;
        classification = "rejected";
        diagnosticCodes.push("word.action-format-review-required");
      } else if (UUID_SEGMENT.test(normalizedAction) || IPV4_SEGMENT.test(normalizedAction) || EMAIL.test(normalizedAction)) {
        canonical = null;
        classification = "rejected";
        diagnosticCodes.push("word.action-privacy-review-required");
      } else {
        classification = knownActions.has(normalizedAction) ? "known" : "candidate";
        if (rawAction !== normalizedAction) diagnosticCodes.push("word.action-case-normalized-for-index");
      }
      observations.push({
        rawAction,
        normalizedAction: canonical,
        classification,
        location: {
          part: "word/document.xml",
          kind: block.kind,
          blockIndex: block.blockIndex,
          tableIndex: block.tableIndex,
          cellIndex: block.cellIndex
        },
        diagnosticCodes
      });
      if (observations.length > limits.maxObservations) fail("word.action-observation-limit", "The Word document contains too many action observations.");
    }
  }
  return observations;
}

function decodeBoundedXml(bytes, limits, label) {
  if (!bytes || bytes.length > limits.maxXmlBytes) fail("word.xml-size-limit", `${label} is missing or exceeds the XML size limit.`);
  try { return new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
  catch { fail("word.xml-encoding-invalid", `${label} is not valid UTF-8.`); }
}

function assertMacroFreeMainDocumentContentType(xml) {
  const mainDocumentTypes = [];
  walkXml(xml, {
    rootLocalName: "Types",
    rootNamespace: CONTENT_TYPES_NAMESPACE,
    onStart(info) {
      if (info.namespaceUri !== CONTENT_TYPES_NAMESPACE || info.localName !== "Override") return;
      const attributes = [...info.attributes].filter(([name]) => name !== "xmlns" && !name.startsWith("xmlns:"));
      const attributeNames = attributes.map(([name]) => name).sort(compareAscii);
      if (attributeNames.length !== 2 || attributeNames[0] !== "ContentType" || attributeNames[1] !== "PartName") {
        fail("word.docx-content-type-invalid", "An OOXML override does not have exactly PartName and ContentType.");
      }
      if (info.attributes.get("PartName") === "/word/document.xml") {
        mainDocumentTypes.push(info.attributes.get("ContentType"));
      }
    }
  });
  if (mainDocumentTypes.length !== 1 || mainDocumentTypes[0] !== WORD_MAIN_CONTENT_TYPE) {
    fail("word.docx-content-type-invalid", "word/document.xml muss genau einmal als makrofreies WordprocessingML-Hauptdokument deklariert sein.");
  }
}

function countExternalRelationships(xml) {
  let count = 0;
  walkXml(xml, {
    rootLocalName: "Relationships",
    rootNamespace: RELATIONSHIPS_NAMESPACE,
    onStart(info) {
      if (info.namespaceUri === RELATIONSHIPS_NAMESPACE
          && info.localName === "Relationship"
          && info.attributes.get("TargetMode") === "External") count += 1;
    }
  });
  return count;
}

/**
 * Extracts review-only action observations from a local .docx byte buffer.
 * It never starts Office, resolves relationships, evaluates macros, writes ZIP
 * members to disk or performs network requests.
 */
export function extractWordDefinitionCandidateSource({ bytes, knownActions = [], limits = {} } = {}) {
  if (!limits || typeof limits !== "object" || Array.isArray(limits)) {
    fail("word.limit-invalid", "DOCX safety limits must be passed as an object.");
  }
  for (const name of Object.keys(limits)) {
    if (!WORD_SOURCE_LIMIT_NAMES.has(name)) fail("word.limit-unknown", `The unknown DOCX limit ${name} is rejected.`);
    if (!Number.isSafeInteger(limits[name]) || limits[name] <= 0) fail("word.limit-invalid", `The limit ${name} must be a positive safe integer.`);
    if (limits[name] > WORD_DEFINITION_SOURCE_LIMITS[name]) {
      fail("word.limit-relaxation-forbidden", `The DOCX safety limit ${name} may only be lowered, not raised.`);
    }
  }
  const effectiveLimits = Object.freeze({ ...WORD_DEFINITION_SOURCE_LIMITS, ...limits });
  for (const [name, value] of Object.entries(effectiveLimits)) {
    if (!Number.isSafeInteger(value) || value <= 0) fail("word.limit-invalid", `The limit ${name} must be a positive safe integer.`);
  }
  const buffer = Buffer.isBuffer(bytes) ? bytes : bytes instanceof Uint8Array ? Buffer.from(bytes) : null;
  const archive = parseArchive(buffer, effectiveLimits);
  const contentTypes = decodeBoundedXml(archive.readEntry("[Content_Types].xml"), effectiveLimits, "[Content_Types].xml");
  assertMacroFreeMainDocumentContentType(contentTypes);
  const documentBytes = archive.readEntry("word/document.xml");
  if (!documentBytes) fail("word.document-part-missing", "word/document.xml fehlt im DOCX.");

  const diagnostics = [];
  const entryNames = [...archive.entries.keys()];
  const macroPartCount = entryNames.filter(name => /(?:^|\/)vbaProject\.bin$/iu.test(name)).length;
  const embeddedPartCount = entryNames.filter(name => /(?:^|\/)(?:embeddings|activeX|oleObject)(?:\/|\.)/iu.test(name)).length;
  let externalRelationshipCount = 0;
  for (const name of entryNames.filter(value => value.endsWith(".rels"))) {
    const xml = decodeBoundedXml(archive.readEntry(name), effectiveLimits, name);
    externalRelationshipCount += countExternalRelationships(xml);
  }
  if (macroPartCount) diagnostics.push(diagnostic("word.macro-parts-ignored", "warning", "Macro parts were not executed or evaluated.", { count: macroPartCount }));
  if (embeddedPartCount) diagnostics.push(diagnostic("word.embedded-parts-ignored", "warning", "Embedded or active content was not executed or evaluated.", { count: embeddedPartCount }));
  if (externalRelationshipCount) diagnostics.push(diagnostic("word.external-relationships-ignored", "warning", "External relationship targets were not resolved.", { count: externalRelationshipCount }));

  const blocks = extractBlocks(documentBytes, effectiveLimits);
  const known = new Set([...knownActions].filter(value => typeof value === "string").map(value => value.toLowerCase()));
  const observations = actionObservations(blocks, known, effectiveLimits);
  const digest = `sha256:${createHash("sha256").update(buffer).digest("hex")}`;
  const paragraphCount = blocks.filter(block => block.kind === "paragraph").length;
  const tableCellCount = blocks.filter(block => block.kind === "table-cell").length;
  return {
    kind: "defender-action-word-source",
    apiVersion: WORD_DEFINITION_SOURCE_API_VERSION,
    documentId: `word:${digest.slice("sha256:".length, "sha256:".length + 24)}`,
    digest,
    format: "docx",
    authenticity: { classification: "self-attested", verified: false },
    extraction: {
      archiveEntryCount: archive.entries.size,
      declaredUncompressedBytes: archive.totalUncompressed,
      paragraphCount,
      tableCellCount,
      blockCount: blocks.length,
      actionObservationCount: observations.length
    },
    observations,
    diagnostics: diagnostics.slice(0, effectiveLimits.maxDiagnostics),
    safety: {
      officeExecuted: false,
      macrosExecuted: false,
      externalRelationshipsResolved: false,
      embeddedObjectsExecuted: false,
      networkRequestsPerformed: false,
      archiveMembersWrittenToDisk: false
    }
  };
}

export default extractWordDefinitionCandidateSource;

const DEVICE_REMEDIATION_LABELS = Object.freeze({
  "No automated response": "No automated remediation",
  "Semi - approval required for all folders": "Remediation in all folders only after approval",
  "Semi - approval required for non-temporary folders": "Remediation in non-temporary folders only after approval",
  "Semi - approval required for system folders": "Remediation in system folders only after approval",
  "Full remediation": "Fully automated remediation",
  Full: "Fully automated remediation",
  "Semi - All files": "Remediation of all files only after approval"
});

const DEVICE_RULE_PROPERTY_LABELS = Object.freeze({
  tag: "Device tag",
  domain: "Domain",
  osPlatform: "Operating system",
  deviceName: "Device name",
  riskScore: "Risk score",
  machineGroup: "Device group"
});

const DEVICE_RULE_OPERATOR_LABELS = Object.freeze({
  equals: "equals",
  notEquals: "does not equal",
  contains: "contains",
  notContains: "does not contain",
  startsWith: "starts with",
  endsWith: "ends with",
  in: "is one of",
  notIn: "is none of"
});

// German audit event titles that can occur in imported project files; the
// originals stay available as source values.
const LEGACY_AUDIT_EVENT_TITLE_LABELS = Object.freeze({
  "Device Group angelegt": "Device scope created",
  "Device Group aktualisiert": "Device scope updated",
  "Device Group bearbeitet": "Device scope edited",
  "Device Group gespeichert": "Device scope saved",
  "Device Group umbenannt": "Device scope renamed",
  "Device Group gelöscht": "Device scope deleted",
  "Gerätebereich angelegt": "Device scope created",
  "Gerätebereich aktualisiert": "Device scope updated",
  "Gerätebereich bearbeitet": "Device scope edited",
  "Gerätebereich gespeichert": "Device scope saved",
  "Gerätebereich umbenannt": "Device scope renamed",
  "Gerätebereich gelöscht": "Device scope deleted"
});

const LEGACY_AUDIT_DETAIL_REPLACEMENTS = Object.freeze([
  Object.freeze({ source: /\bGeräte-Scopes\b/g, label: "device scopes" }),
  Object.freeze({ source: /\bGerätebereiche\b/g, label: "device scopes" })
]);

const normalizeSourceValue = value => String(value ?? "").trim();

function presentation(sourceValue, labels, fallbackLabel) {
  const raw = normalizeSourceValue(sourceValue);
  const known = Object.hasOwn(labels, raw);
  return Object.freeze({
    label: known ? labels[raw] : raw || fallbackLabel,
    sourceValue: raw,
    known
  });
}

export function deviceRemediationPresentation(value) {
  return presentation(value, DEVICE_REMEDIATION_LABELS, "Not specified");
}

export function deviceRulePropertyPresentation(value) {
  return presentation(value, DEVICE_RULE_PROPERTY_LABELS, "Property not specified");
}

export function deviceRuleOperatorPresentation(value) {
  return presentation(value, DEVICE_RULE_OPERATOR_LABELS, "Comparison not specified");
}

/**
 * Translates only known legacy UI phrases while retaining the original event.
 * Imported names, identifiers and source values are deliberately not rewritten.
 */
export function auditEventPresentation(event = {}) {
  const sourceTitle = String(event?.title ?? "");
  const sourceDetail = String(event?.detail ?? "");
  const detail = LEGACY_AUDIT_DETAIL_REPLACEMENTS.reduce(
    (value, replacement) => value.replace(replacement.source, replacement.label),
    sourceDetail
  );
  return Object.freeze({
    title: LEGACY_AUDIT_EVENT_TITLE_LABELS[sourceTitle] || sourceTitle,
    detail,
    sourceTitle,
    sourceDetail,
    translated: LEGACY_AUDIT_EVENT_TITLE_LABELS[sourceTitle] !== undefined || detail !== sourceDetail
  });
}

const IMPORT_CONTRACT_LABELS = Object.freeze({
  project: "Project file",
  "app-seed": "Initial state of an application file",
  "tenant-snapshot": "Tenant data state",
  "signed-snapshot": "Signed tenant data state",
  "graph-bundle": "Microsoft Graph data package",
  csv: "Portal CSV",
  normalization: "not normalized",
  unclassified: "not recognized"
});

const SCHEMA_TYPE_LABELS = Object.freeze({
  object: "an object",
  array: "a list",
  string: "a text",
  number: "a number",
  integer: "an integer",
  boolean: "a Boolean value",
  null: "an empty value"
});

// Top-level keys of every supported import contract. A JSON object without
// any of them is not a damaged project but a different kind of file.
const KNOWN_IMPORT_TOP_LEVEL_KEYS = Object.freeze([
  "kind", "project", "model", "envelopeVersion", "schemaVersion", "meta", "roles", "principals",
  "deviceGroups", "importedEntraRoles", "snapshotId", "tenant", "data", "sources", "defender",
  "entra", "directory", "provider", "roleDefinitions", "roleAssignments", "defenderRoleDefinitions",
  "defenderRoleAssignments", "entraRoleDefinitions", "entraRoleAssignments", "signature", "payload"
]);

/**
 * Human label for the classified data format of an import. The technical
 * contract value stays available as sourceValue for diagnostic reports.
 */
export function importContractPresentation(contract, { fileName = "" } = {}) {
  const raw = normalizeSourceValue(contract);
  if (/\.csv$/iu.test(String(fileName ?? "").trim())) {
    return Object.freeze({ label: IMPORT_CONTRACT_LABELS.csv, sourceValue: raw, known: true });
  }
  const known = Object.hasOwn(IMPORT_CONTRACT_LABELS, raw);
  return Object.freeze({ label: known ? IMPORT_CONTRACT_LABELS[raw] : "not recognized", sourceValue: raw, known });
}

function lineColumnAt(text, offset) {
  if (typeof text !== "string" || !Number.isSafeInteger(offset) || offset < 0) return null;
  const bounded = Math.min(offset, text.length);
  const before = text.slice(0, bounded);
  const line = (before.match(/\n/gu) || []).length + 1;
  const column = bounded - before.lastIndexOf("\n");
  return { line, column, offset: bounded };
}

/**
 * Locates a JSON syntax error from the engine message ("line 3 column 5",
 * "position 42", "character 42"). Returns null when the engine gave no
 * position; the caller then states the error without a location.
 */
export function jsonSyntaxErrorLocation(message, text = null) {
  const value = String(message ?? "");
  const lineColumn = value.match(/line\s+(\d+)\s+column\s+(\d+)/iu);
  if (lineColumn) {
    const line = Number(lineColumn[1]);
    const column = Number(lineColumn[2]);
    let offset = null;
    if (typeof text === "string") {
      const lines = text.split("\n");
      offset = lines.slice(0, Math.max(0, line - 1)).reduce((sum, entry) => sum + entry.length + 1, 0) + Math.max(0, column - 1);
    }
    return { line, column, offset };
  }
  const position = value.match(/(?:position|character|offset)\s+(\d+)/iu);
  if (position) return lineColumnAt(text, Number(position[1])) || { line: null, column: null, offset: Number(position[1]) };
  return null;
}

/**
 * Actionable wording for the import diagnostics users see most:
 * JSON syntax errors (with line and column when known), missing required
 * fields and wrong data types. Returns null for everything else so the
 * caller can fall back to its general translation.
 */
export function importDiagnosticPresentation(diagnostic, { text = null } = {}) {
  const code = normalizeSourceValue(diagnostic?.code).toLowerCase();
  const phase = normalizeSourceValue(diagnostic?.phase).toLowerCase();
  const message = String(diagnostic?.message ?? "");
  const path = normalizeSourceValue(diagnostic?.path);
  if (code === "json.value-limit") {
    const limit = Number(message.match(/more than (\d+) values/u)?.[1]);
    return Object.freeze({
      message: `The file contains more than ${limit ? limit.toLocaleString("en-US") : "the permitted number of"} data values. That is the limit of the data import.`,
      location: null
    });
  }
  if (code === "json.parse" || (phase === "parse" && !code.startsWith("json.duplicate"))) {
    const location = jsonSyntaxErrorLocation(message, text);
    const where = location?.line ? ` (line ${location.line}, column ${location.column})` : "";
    return Object.freeze({
      message: `The file is not valid JSON${where}. Check ${where ? "this position for " : ""}commas, brackets, and quotation marks, for example in the correction editor.`,
      location
    });
  }
  const csvLine = code.startsWith("csv.") ? diagnostic?.details?.line : null;
  if (Number.isSafeInteger(csvLine) && typeof text === "string") {
    const before = text.split(/\r\n?|\n/u).slice(0, csvLine - 1);
    return Object.freeze({ message, location: { line: csvLine, column: 1, offset: before.reduce((sum, line) => sum + line.length + 1, 0) } });
  }
  if (code === "schema.required") {
    const field = message.match(/required property '([^']+)'/u)?.[1] || path.split("/").filter(Boolean).at(-1) || "";
    const parent = path.split("/").filter(Boolean).slice(0, -1).join("/");
    if (field) {
      return Object.freeze({ message: `Required field “${field}” is missing${parent ? ` in “/${parent}”` : ""}.`, location: null });
    }
  }
  if (code === "schema.type") {
    const expected = message.match(/must be (\w+)/u)?.[1];
    const label = SCHEMA_TYPE_LABELS[expected];
    if (label) {
      return Object.freeze({ message: `${path ? `“${path}” must` : "The data state must"} be ${label}.`, location: null });
    }
  }
  if (code === "content-hash.mismatch") {
    return Object.freeze({ message: "The content does not match the checksum in the file.", location: null });
  }
  if (code === "canonical.node-limit") {
    const limit = Number(message.match(/the (\d+) node limit/u)?.[1]);
    return Object.freeze({
      message: `The data state contains more than ${limit ? limit.toLocaleString("en-US") : "the permitted number of"} data values. The checksum of larger data states cannot be verified.`,
      location: null
    });
  }
  return null;
}

/** True for a JSON object that carries none of the supported top-level keys. */
export function isUnsupportedImportDocument(document) {
  if (!document || typeof document !== "object" || Array.isArray(document)) return false;
  return !Object.keys(document).some(key => KNOWN_IMPORT_TOP_LEVEL_KEYS.includes(key));
}

export const UI_LABELS = Object.freeze({
  deviceRemediation: DEVICE_REMEDIATION_LABELS,
  deviceRuleProperty: DEVICE_RULE_PROPERTY_LABELS,
  deviceRuleOperator: DEVICE_RULE_OPERATOR_LABELS,
  legacyAuditEventTitle: LEGACY_AUDIT_EVENT_TITLE_LABELS,
  importContract: IMPORT_CONTRACT_LABELS
});

// Reads role lists in CSV form: the export of the Defender portal, the templates
// and the CSV export of this application. One rule applies to all functions: a
// value that is not understood is reported with its line and stays visible as
// unresolved. It is never guessed and never dropped.

export const CSV_NOTE_PREFIX = "Not understood in the CSV";

const FIELDS = Object.freeze({
  roleName: ["role name", "rollenname", "role", "name"],
  roleId: ["role id", "rollen id", "id"],
  roleExternalId: ["role external id", "external role id", "role object id"],
  roleKind: ["role kind", "rollentyp", "role type"],
  description: ["role description", "rollenbeschreibung", "description", "beschreibung"],
  permissions: ["permissions included in the role", "role permissions", "permissions", "berechtigungen", "permission"],
  permissionIds: ["permission ids"],
  unknownActions: ["unmapped resource actions", "unknown resource actions"],
  assignmentId: ["assignment id", "zuweisungs id"],
  assignmentName: ["assignment name", "zuweisungsname", "assignment"],
  assignmentType: ["assignment type", "zuweisungstyp"],
  principalIds: ["principal ids", "principal id", "assigned principal ids"],
  principalNames: ["assigned users or user groups", "assigned users groups", "assigned users", "users or groups", "principals", "principal names", "zugewiesene benutzer oder gruppen"],
  dataSourceIds: ["data source ids", "source ids", "workload ids"],
  dataSources: ["assigned data sources", "data sources", "datenquellen", "assigned workloads", "workloads"],
  futureSources: ["include future data sources", "future data sources", "kunftige datenquellen", "zukunftige datenquellen"],
  validFrom: ["valid from", "gultig ab"],
  validTo: ["valid to", "valid until", "gultig bis"],
  dataCollections: ["sentinel scopes", "data collections", "workspace scopes"],
  deviceScopes: ["device scopes", "gerate scopes"],
  identityScopes: ["identity scopes", "domain ou scopes"],
  cloudScopes: ["cloud scopes", "azure resource scopes"],
  scopeNotes: ["scope evidence", "scope notes", "scope hinweise"],
  reviewRequired: ["review required", "prufung erforderlich"]
});
// A role list has at least one of these columns beside the role name.
const TYPICAL_FIELDS = Object.freeze(["permissions", "permissionIds", "assignmentName", "principalNames", "principalIds", "dataSources", "dataSourceIds"]);
// An empty cell in these columns says that there is no limit.
const LIMIT_FIELDS = Object.freeze(["validFrom", "validTo", "dataCollections", "deviceScopes", "identityScopes", "cloudScopes"]);

const DATA_SOURCE_ALIASES = Object.freeze({
  endpoint: ["defender for endpoint", "mde", "endpoint"],
  vulnerability: ["defender vulnerability management", "vulnerability management", "mdvm", "dvm"],
  office: ["defender for office 365", "defender for office", "mdo", "office 365", "email collaboration"],
  identity: ["defender for identity", "mdi", "identity"],
  cloudApps: ["defender for cloud apps", "mda", "cloud apps"],
  cloud: ["defender for cloud", "mdc", "azure resources", "azure resource", "azure subscriptions", "azure subscription"],
  exposure: ["security exposure management", "exposure management", "secure score", "securescoreexternal"],
  sentinel: ["sentinel", "workspace", "data lake"]
});
const DATA_SOURCE_FILLERS = new Set("microsoft azure data source sources workload workloads datenquelle datenquellen and und the current existing future ones including include included aktuelle kunftige zukunftige".split(" "));

const SEPARATOR = /[\r\n|;]/u, SPACES = /[^\S\r\n]*/uy;
// Longer cells come from damaged files, for example without line breaks.
const CELL_LIMIT = 1_000_000;

const YES = /^(?:yes|y|true|1|ja|x|wahr)$/iu;
const NO = /^(?:no|n|false|0|nein|falsch)$/iu;

const text = value => String(value ?? "").trim();
const quoted = (value, limit = 300) => { const shown = text(value).replace(/\s+/gu, " "); return `“${shown.length > limit ? `${shown.slice(0, limit)}…` : shown}”`; };
// The apostrophe that the CSV export writes before a possible formula.
const unprotected = value => /^'(?:[=+\-@\t\r]|[\u0000-\u0020]+[=+\-@])/u.test(value) ? value.slice(1).trim() : value;
const unique = values => [...new Set(values)];
const nameKey = value => text(value).toLocaleLowerCase("en");
const GUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iu;
const idKey = value => GUID.test(text(value)) ? text(value).toLowerCase() : text(value);
const words = value => text(value).toLocaleLowerCase("en").normalize("NFD").replace(/[\u0300-\u036f]/gu, "").replace(/[^a-z0-9]+/gu, " ").trim();
// The entries of a list cell. An entry in double quotes can contain a separator;
// a double quote inside it is written twice. Other text stays as it is.
function listItems(value) {
  const source = text(value), items = new Set();
  const quotedEntry = start => {
    let entry = "", from = start + 1;
    for (let end = source.indexOf('"', from); end >= 0; end = source.indexOf('"', from)) {
      entry += source.slice(from, end);
      if (source[end + 1] !== '"') { SPACES.lastIndex = end + 1; const next = SPACES.exec(source)[0].length + end + 1; return next === source.length || SEPARATOR.test(source[next]) ? { entry, next } : null; }
      entry += '"';
      from = end + 2;
    }
    return null;
  };
  for (let index = 0; index < source.length; index += 1) {
    SPACES.lastIndex = index;
    index += SPACES.exec(source)[0].length;
    const read = source[index] === '"' ? quotedEntry(index) : null, start = index;
    while (!read && index < source.length && !SEPARATOR.test(source[index])) index += 1;
    const entry = read ? read.entry : source.slice(start, index).trim();
    if (entry.trim()) items.add(entry);
    if (read) index = read.next;
  }
  return [...items];
}
const counted = (count, one, many) => `${count} ${count === 1 ? one : many}`;

/**
 * Decodes the bytes of a CSV file. UTF-8 is read strictly. A file that is not
 * UTF-8 is read as Windows-1252, the encoding of “CSV” files from Excel on
 * Western European systems; the caller shows the returned encoding.
 */
export function decodeCsvBytes(bytes) {
  const starts = (...mark) => mark.every((byte, index) => bytes[index] === byte);
  const marked = starts(0xef, 0xbb, 0xbf) ? "utf-8" : starts(0xff, 0xfe) ? "utf-16le" : starts(0xfe, 0xff) ? "utf-16be" : null;
  try {
    return { text: new TextDecoder(marked || "utf-8", { fatal: true }).decode(bytes), encoding: marked || "utf-8" };
  } catch {
    if (marked) throw Object.assign(new Error(`The file is marked as ${marked.toUpperCase()} but contains other characters. Save it again as “CSV UTF-8” and choose it again.`), { code: "csv.encoding" });
    return { text: new TextDecoder("windows-1252").decode(bytes), encoding: "windows-1252" };
  }
}

function detectDelimiter(source) {
  let comma = 0, semicolon = 0, inside = false;
  for (const character of source) {
    if (character === '"') inside = !inside;
    else if (inside) continue;
    else if (character === "\n" || character === "\r") break;
    else if (character === ",") comma += 1;
    else if (character === ";") semicolon += 1;
  }
  return semicolon > comma ? ";" : ",";
}

const csvError = (code, line, message) => ({ severity: "error", phase: "file", code, path: "", message: `${line ? `Line ${line}` : "The file"}${message}`, ...(line ? { details: { line } } : {}), line });

/**
 * Splits a CSV into its header and rows. Every row knows the line it starts in and
 * how many cells it really has: spreadsheet programs can omit empty cells at the end.
 */
export function parseCsv(value) {
  const source = String(value ?? "").replace(/^\ufeff/u, ""), delimiter = detectDelimiter(source);
  const records = [], damaged = error => ({ headers: [], rows: [], errors: [error] });
  let cells = [], cell = "", inside = false, closed = false, line = 1, recordLine = 1, quoteLine = 1;
  let tooLong = 0;
  const endCell = () => { if (cell.length > CELL_LIMIT) tooLong ||= cell.length; cells.push(cell); cell = ""; closed = false; };
  const endRecord = () => { endCell(); records.push({ line: recordLine, cells }); cells = []; };
  for (let index = 0; index < source.length; index += 1) {
    const character = source[index];
    if (inside) {
      if (character === '"' && source[index + 1] === '"') { cell += '"'; index += 1; }
      else if (character === '"') { inside = false; closed = true; }
      else { if (character === "\n" || character === "\r" && source[index + 1] !== "\n") line += 1; cell += character; }
    } else if (character === delimiter) endCell();
    else if (character === "\n" || character === "\r") {
      if (character === "\r" && source[index + 1] === "\n") index += 1;
      endRecord();
      if (tooLong) break;
      line += 1; recordLine = line;
    } else if (closed) {
      if (character.trim()) return damaged(csvError("csv.text-after-quote", quoteLine, ": there is text after a closing quotation mark. Check the quotation marks in this line. Write a quotation mark inside a value twice."));
    } else if (character === '"' && !cell.trim()) { cell = ""; inside = true; quoteLine = line; }
    else cell += character;
  }
  if (!tooLong && !inside && (cell || closed || cells.length)) endRecord();
  if (tooLong) return damaged(csvError("csv.cell-too-long", recordLine, ` has a cell with ${tooLong.toLocaleString("en-US")} characters. A cell can have at most ${CELL_LIMIT.toLocaleString("en-US")}.`));
  if (inside) return damaged(csvError("csv.unclosed-quote", quoteLine, ": a quotation mark is not closed. Close it, or remove it if it does not belong there."));
  const [header, ...rest] = records;
  if (!header) return { headers: [], rows: [], errors: [] };
  const width = header.cells.length, rows = rest.filter(row => row.cells.some(item => item.trim()));
  const errors = rows.filter(row => row.cells.slice(width).some(item => item.trim())).map(row => csvError("csv.column-count", row.line, ` has ${counted(row.cells.length, "column", "columns")}, the header has ${width}. Check the separators and the quotation marks in this line.`));
  return { headers: header.cells.map(text), rows: rows.map(row => ({ line: row.line, present: Math.min(row.cells.length, width), cells: Array.from({ length: width }, (_, index) => row.cells[index] ?? "") })), errors };
}

/**
 * Reads ISO 8601 (YYYY-MM-DD, with or without a time) and DD.MM.YYYY with an
 * optional HH:MM[:SS]. Everything else returns null, because 01/02/2026 can mean
 * two different days. Without a time zone the value is local time, like the date
 * fields of the assignment dialog. A day without a time is valid from its first
 * and until its last minute.
 */
export function readCsvDate(value, { endOfDay = false } = {}) {
  const input = text(value);
  const iso = /^(?<year>\d{4})-(?<month>\d{2})-(?<day>\d{2})(?:[T ](?<hour>\d{2}):(?<minute>\d{2})(?::(?<second>\d{2})(?:[.,](?<fraction>\d{1,9}))?)?(?<zone>Z|[+-]\d{2}:?\d{2})?)?$/iu.exec(input);
  const parts = (iso || /^(?<day>\d{2})\.(?<month>\d{2})\.(?<year>\d{4})(?: (?<hour>\d{2}):(?<minute>\d{2})(?::(?<second>\d{2}))?)?$/u.exec(input))?.groups;
  if (!parts) return null;
  const [year, month, day] = [parts.year, parts.month, parts.day].map(Number), dayOnly = parts.hour === undefined;
  const hour = dayOnly ? (endOfDay ? 23 : 0) : Number(parts.hour), minute = dayOnly ? (endOfDay ? 59 : 0) : Number(parts.minute), second = Number(parts.second || 0);
  const milliseconds = Number((parts.fraction || "0").slice(0, 3).padEnd(3, "0"));
  const calendar = new Date(Date.UTC(year, month - 1, day));
  if (year < 1000 || calendar.getUTCMonth() !== month - 1 || calendar.getUTCDate() !== day || hour > 23 || minute > 59 || second > 59) return null;
  if (!parts.zone) return new Date(year, month - 1, day, hour, minute, second, milliseconds).toISOString();
  const [, sign, zoneHour, zoneMinute] = /^([+-])(\d{2}):?(\d{2})$/u.exec(parts.zone) || [null, "+", "0", "0"];
  if (Number(zoneHour) > 14 || Number(zoneMinute) > 59) return null;
  const offset = (Number(zoneHour) * 60 + Number(zoneMinute)) * (sign === "-" ? -1 : 1);
  return new Date(Date.UTC(year, month - 1, day, hour, minute - offset, second, milliseconds)).toISOString();
}

function strongestLevel(current, incoming) {
  return !current || current === incoming ? incoming : "read-manage";
}

const LEVEL_WORDS = /\b(?:read only|read|lesen|lese|les|manage|verwalten|verwaltet|verwaltung|verwalte|and|und|all permissions)\b/gu;
const withoutLevel = value => words(value).replace(LEVEL_WORDS, " ").replace(/\s+/gu, " ").trim();

/**
 * Reads the permission cells of a role. A name counts only as a whole, alone or
 * behind its own group (“Security operations \ Alerts”). An unknown name that
 * merely contains a known one is a different permission, and a name that means
 * two permissions is not guessed.
 */
function createPermissionReader(catalog) {
  const known = new Map(), levels = new Map(catalog.map(permission => [permission.id, permission.levels]));
  const labelOf = new Map(catalog.map(permission => [permission.id, permission.label || permission.names[0]]));
  for (const permission of catalog) {
    const { group = "", subgroup = "" } = permission;
    for (const name of permission.names) for (const path of ["", subgroup, group, `${group} ${subgroup}`]) {
      const key = withoutLevel(`${path} ${name}`);
      if (key && withoutLevel(name)) known.set(key, (known.get(key) || new Set()).add(permission.id));
    }
  }
  const levelOf = (fragment, id) => {
    const value = words(fragment), available = levels.get(id);
    const all = /\ball permissions\b/u.test(value), read = /\b(?:read|lesen|lese|les)\b/u.test(value), manage = all || /\b(?:manage|verwalten|verwaltet|verwaltung|verwalte)\b/u.test(value);
    const granted = [read && "read", manage && "manage"].filter(level => available.includes(level));
    if (all && !granted.length) granted.push(available.at(-1));
    if (granted.length) return { stated: true, level: granted.reduce(strongestLevel, null), open: manage && !all && !available.includes("manage") ? "level-part" : null };
    if (read || manage) return { stated: true, level: null, open: "level" };
    return { stated: false, level: available.length === 1 ? available[0] : "read", open: available.length === 1 ? null : "no-level" };
  };
  const recognize = fragment => {
    const ids = [...(known.get(withoutLevel(fragment)) || [])];
    return ids.length ? { raw: fragment, ids, ...(ids.length > 1 ? { ...levelOf(fragment, ids[0]), level: null, open: "ambiguous" } : levelOf(fragment, ids[0])) } : { raw: fragment, ids };
  };
  const entriesOf = value => text(value).split(/\r?\n|\||;\s*(?=\p{L})/u).map(text).filter(Boolean).flatMap(fragment => {
    const whole = recognize(fragment);
    if (whole.ids.length || !fragment.includes(",")) return [whole];
    // A new name can contain a comma. A list is a list only if every known
    // entry in it states its own level.
    const parts = fragment.split(",").map(text).filter(Boolean).map(recognize), names = parts.filter(entry => entry.ids.length);
    return names.length && names.every(entry => entry.stated) ? parts : [whole];
  });
  const readNames = value => {
    const permissions = {}, unknown = [];
    for (const { raw, ids, level, open } of entriesOf(value)) {
      if (level) permissions[ids[0]] = strongestLevel(permissions[ids[0]], level);
      if (!ids.length || open) unknown.push({ raw, reason: open || "name", labels: ids.map(id => labelOf.get(id)) });
    }
    return { permissions, unknown };
  };
  // “<permission id> (<level>)”, as the CSV export of the application writes it.
  const readIds = value => {
    const permissions = {}, unknown = [];
    for (const raw of text(value).split(/\r?\n|\||;/u).map(text).filter(Boolean)) {
      const [, id, level] = /^(\S+)\s*\((read|manage|read-manage)\)$/u.exec(raw) || [];
      if (id && (level === "read-manage" ? ["read", "manage"] : [level]).every(part => levels.get(id)?.includes(part))) permissions[id] = strongestLevel(permissions[id], level);
      else unknown.push({ raw, reason: "id", labels: [] });
    }
    return { permissions, unknown };
  };
  // The names beside the IDs. A name can be own or from Microsoft; a name that is
  // not known here can still belong to an ID that no other name explains.
  const compare = (value, permissions) => {
    const explained = new Set(), other = [], unrecognized = [];
    for (const { raw, ids, stated } of entriesOf(value)) {
      const matching = ids.filter(id => permissions[id] && (!stated || levelOf(raw, id).level === permissions[id]));
      matching.forEach(id => explained.add(id));
      if (!ids.length) unrecognized.push(raw);
      else if (!matching.length) other.push(raw);
    }
    const missing = Object.keys(permissions).filter(id => !explained.has(id));
    if (!other.length && missing.length === unrecognized.length) return null;
    return { names: [...other, ...unrecognized], ids: missing.map(id => `${id} (${permissions[id]})`) };
  };
  return (names, ids) => {
    const stated = readIds(ids);
    if (!Object.keys(stated.permissions).length) { const read = readNames(names); return { permissions: read.permissions, unknown: [...stated.unknown, ...read.unknown], difference: null }; }
    return { ...stated, difference: text(names) ? compare(names, stated.permissions) : null };
  };
}

function createDataSourceReader(catalog) {
  const aliases = new Map();
  for (const source of catalog) for (const name of [...source.names, ...(DATA_SOURCE_ALIASES[source.id] || [])].map(words).filter(Boolean)) aliases.set(name, (aliases.get(name) || new Set()).add(source.id));
  // One pass over the text, longer names first.
  const pattern = new RegExp(`(?<= )(?:${[...aliases.keys()].sort((left, right) => right.length - left.length).join("|")})(?= )`, "gu");
  return value => {
    const found = new Set(), unknown = [];
    for (const fragment of listItems(value)) {
      const normalized = words(fragment);
      if (normalized === "cloud") { found.add("cloud"); continue; }
      let ambiguous = false;
      const rest = ` ${normalized} `.replace(pattern, name => {
        const ids = aliases.get(name);
        if (ids.size > 1) ambiguous = true; else ids.forEach(id => found.add(id));
        return "|";
      });
      const open = new Set(rest.split(" ").filter(word => word && word !== "|" && !DATA_SOURCE_FILLERS.has(word)));
      if (open.has("all") || open.has("alle")) { catalog.forEach(source => found.add(source.id)); open.delete("all"); open.delete("alle"); }
      if (open.size || ambiguous || !normalized) unknown.push(fragment);
    }
    return { ids: catalog.map(source => source.id).filter(id => found.has(id)), unknown };
  };
}

function readFutureSources(flag, sources) {
  if (YES.test(flag)) return true;
  if (NO.test(flag)) return false;
  const value = words(flag || sources);
  if (/\b(?:future|kunftig\w*|zukunftig\w*)\b/u.test(value)) return !/\b(?:no|not|without|except|excluding|kein\w*|ohne|nicht)\b/u.test(value);
  return flag ? null : false;
}

function readColumns(headers, rows) {
  const fieldOf = new Map(Object.entries(FIELDS).flatMap(([field, names]) => names.map(name => [name, field])));
  const keys = headers.map(words), columns = Object.fromEntries(Object.keys(FIELDS).map(field => [field, []]));
  Object.entries(FIELDS).forEach(([field, names]) => names.forEach(name => keys.forEach((key, index) => { if (key === name) columns[field].push(index); })));
  const unused = headers.map((header, index) => ({ header, index })).filter(({ index }) => !fieldOf.has(keys[index]))
    .filter(({ header, index }) => header || rows.some(row => row.cells[index]?.trim()));
  return { keys, columns, unused };
}

// Objects of the file, found again by ID or, without an ID, by their name. The
// objects with IDs are known before the first name is looked up, so the order of
// the rows does not matter.
function createNameRegistry() {
  const byName = new Map(), nameOnly = new Map();
  return {
    count: name => byName.get(nameKey(name))?.size || 0,
    remember(name, item) { const key = nameKey(name); if (!byName.has(key)) byName.set(key, new Set()); byName.get(key).add(item); },
    resolve(name, create) {
      const key = nameKey(name), candidates = [...(byName.get(key) || [])];
      if (candidates.length === 1) return { item: candidates[0], candidates };
      if (!nameOnly.has(key)) nameOnly.set(key, create(candidates));
      return { item: nameOnly.get(key), candidates };
    }
  };
}

/**
 * Turns a role list into roles and assignment targets. It knows nothing about the
 * current project; linkCsvImport compares the result with it later.
 */
export function readRoleCsv(value, { permissions: permissionCatalog, dataSources: sourceCatalog, assignmentTypes = {}, createId, now = new Date().toISOString() }) {
  const parsed = parseCsv(value), notices = [], errors = [...parsed.errors];
  const failed = () => ({ errors, notices: [], roles: [], principals: [], principalLines: new Map(), rowCount: 0 });
  if (errors.length) return failed();
  const { headers, rows } = parsed, { keys, columns, unused } = readColumns(headers, rows);
  const named = headers.filter(Boolean).map(header => quoted(header)), shown = `Columns found: ${named.slice(0, 12).join(", ")}${named.length > 12 ? ` and ${named.length - 12} more` : ""}.`;
  if (named.length && !columns.roleName.length) errors.push(csvError("csv.role-column-missing", 1, ` has no column for the role name. ${shown} Use the headers of the built-in CSV template.`));
  else if (named.length && !TYPICAL_FIELDS.some(field => columns[field].length)) errors.push(csvError("csv.columns-missing", 1, ` has no column for permissions, assignments, assignment targets or data sources. This file is not a list of Defender roles. ${shown}`));
  else if (!rows.length) errors.push(csvError("csv.no-rows", null, " contains no data rows."));
  if (errors.length) return failed();

  const note = (code, message, line = null, role = null) => notices.push({ code, line, ...(role ? { role } : {}), message });
  if (unused.length) note("csv.columns-unused", `Columns not imported: ${unused.map(({ header, index }) => header ? quoted(header) : `column ${index + 1} without a header`).join(", ")}.`);
  for (const indexes of Object.values(columns)) if (indexes.length > 1) note("csv.columns-same-meaning", `The columns ${indexes.map(index => quoted(headers[index])).join(" and ")} have the same meaning. The first one with a value is used.`);
  if (!columns.permissions.length && !columns.permissionIds.length) note("csv.permissions-missing", "The file has no column for permissions. The roles are imported without permissions.");

  const entries = [], isAssignment = cell => ["assignmentName", "principalNames", "principalIds", "dataSources", "dataSourceIds"].some(cell);
  for (const row of rows) {
    const cell = field => columns[field].map(index => unprotected(text(row.cells[index]))).find(Boolean) || "";
    const missingLimits = LIMIT_FIELDS.filter(field => !cell(field)).flatMap(field => columns[field]).filter(index => index >= row.present).sort((left, right) => left - right).map(index => quoted(headers[index]));
    if (headers.slice(row.present).some(Boolean)) note("csv.columns-missing-in-line", `${row.present} of ${headers.length} columns are present. The missing columns at the end are treated as empty.${missingLimits.length && isAssignment(cell) ? ` ${missingLimits.join(", ")} ${missingLimits.length === 1 ? "is" : "are"} missing, so the assignment needs your review.` : ""}`, row.line, cell("roleName"));
    if (cell("roleName")) entries.push({ line: row.line, cell, missingLimits, raw: Object.fromEntries(keys.map((key, index) => [key, row.cells[index]])) });
    else note("csv.role-name-missing", "The role name is missing. This line was not imported.", row.line);
  }
  if (!entries.length) { errors.push(csvError("csv.no-role-name", null, " has no data row with a role name.")); return failed(); }

  const readPermissions = createPermissionReader(permissionCatalog), readSources = createDataSourceReader(sourceCatalog);
  const sourceIds = new Map(sourceCatalog.map(source => [nameKey(source.id), source.id]));
  const typeOf = new Map(Object.entries(assignmentTypes).flatMap(([id, label]) => [[words(id), id], [words(label), id]]));

  // Roles: different IDs are different roles, even with the same name.
  const roleNames = createNameRegistry(), roleById = new Map(), givenIds = new Map();
  const newRole = (name, id, externalId) => ({ id: id || createId("role"), ...(externalId ? { externalId } : {}), source: "unified", kind: "", name, description: "", permissions: {}, assignments: [], createdAt: now, updatedAt: now, rawImportRows: [], unknownResourceActions: [] });
  for (const entry of entries) {
    const id = entry.cell("roleId"), externalId = entry.cell("roleExternalId"), name = entry.cell("roleName");
    if (!id && !externalId) continue;
    const role = id && roleById.get(`id:${idKey(id)}`) || externalId && roleById.get(`external:${idKey(externalId)}`) || newRole(name, id, externalId);
    const given = givenIds.get(role) || {};
    if (id && !given.id) { role.id = id; given.id = id; }
    if (externalId && !given.externalId) { role.externalId = externalId; given.externalId = externalId; }
    givenIds.set(role, given);
    roleById.set(`id:${idKey(role.id)}`, role);
    if (role.externalId) roleById.set(`external:${idKey(role.externalId)}`, role);
    roleNames.remember(name, role);
    entry.role = role;
  }

  // Roles with the same name are told apart by the ID of their source.
  for (const role of new Set(roleById.values())) if (!role.externalId && roleNames.count(role.name) > 1) role.externalId = role.id;

  // Assignment targets: the same rule. A name alone belongs to a target with an
  // ID only if this name is unique in the file.
  const targetNames = createNameRegistry(), targetById = new Map(), principals = new Set(), principalLines = new Map();
  const newTarget = (name, id) => {
    const type = name.includes("@") ? "user" : "group";
    return { id: id || createId(type === "user" ? "usr" : "grp"), ...(id ? { externalId: id } : {}), type, displayName: name || id, ...(type === "user" ? { upn: name } : {}), imported: true };
  };
  for (const entry of entries) {
    const ids = listItems(entry.cell("principalIds")), names = listItems(entry.cell("principalNames"));
    entry.targets = Array.from({ length: Math.max(ids.length, names.length) }, (_, index) => ({ id: ids[index] || "", name: names[index] || "" }));
    entry.unevenTargets = ids.length > 0 && names.length > 0 && ids.length !== names.length ? `The line has ${counted(ids.length, "ID", "IDs")} but ${counted(names.length, "name", "names")} for the assignment targets.` : "";
    for (const target of entry.targets) if (target.id) {
      const known = targetById.get(idKey(target.id));
      if (known && target.name && known.displayName === known.id) Object.assign(known, newTarget(target.name, known.id));
      const item = known || newTarget(target.name, target.id);
      targetById.set(idKey(target.id), item);
      if (target.name) targetNames.remember(target.name, item);
    }
  }
  const useTarget = ({ id, name }, line, role) => {
    let item = targetById.get(idKey(id || name));
    if (item && id && name && nameKey(item.displayName) !== nameKey(name)) note("csv.target-renamed", `The ID ${quoted(id)} has the name ${quoted(name)} here and ${quoted(item.displayName)} before. The first name is used.`, line, role);
    if (!item) {
      const found = targetNames.resolve(name, candidates => ({ ...newTarget(name, ""), ...(candidates.length > 1 ? { unresolved: true } : {}) }));
      item = found.item;
      if (found.candidates.length > 1) note("csv.target-ambiguous", `The file has ${found.candidates.length} assignment targets with the name ${quoted(name)}, and this line has no ID. The assignment goes to a separate, unresolved target.`, line, role);
    }
    principals.add(item);
    if (!principalLines.has(item.id)) principalLines.set(item.id, new Set());
    principalLines.get(item.id).add(line);
    return item.id;
  };

  const roles = new Set(), assignmentLines = new Map(), withPermissions = new Set(), firstLine = new Map(), unknownActions = new Map();
  for (const { line, cell, raw, missingLimits, role: roleWithId, targets, unevenTargets } of entries) {
    const name = cell("roleName");
    let role = roleWithId;
    if (!role) {
      const found = roleNames.resolve(name, candidates => newRole(candidates.length > 1 ? `${name} (without ID, line ${line})` : name, "", ""));
      role = found.item;
      if (found.candidates.length > 1) note("csv.role-ambiguous", `The file has ${found.candidates.length} roles with the name ${quoted(name)}, and this line has no role ID. It is imported as the separate role ${quoted(role.name)}.`, line);
    }
    if (!roles.has(role)) { roles.add(role); firstLine.set(role, line); }
    const given = givenIds.get(role) || {};
    for (const [field, label, current, next] of [
      ["name", "name", roleWithId ? role.name : name, name],
      ["description", "description", role.description, cell("description")],
      ["kind", "type", role.kind, cell("roleKind")],
      [null, "ID", given.id, cell("roleId")],
      [null, "external ID", given.externalId, cell("roleExternalId")]
    ]) {
      if (field && !current) role[field] = next;
      else if (current && next && nameKey(current) !== nameKey(next)) note("csv.role-differs", `This role has the ${label} ${quoted(next)} here and ${quoted(current)} before. The first one is used.`, line, role.name);
    }

    const permissionText = cell("permissions") || cell("permissionIds"), read = readPermissions(cell("permissions"), cell("permissionIds"));
    if (permissionText) withPermissions.add(role);
    for (const [id, level] of Object.entries(read.permissions)) role.permissions[id] = strongestLevel(role.permissions[id], level);
    if (read.difference) {
      const { names, ids } = read.difference, list = items => items.map(item => quoted(item)).join(", ");
      note("csv.permission-names-differ", `“Role permissions” and “Permission IDs” do not match: ${!ids.length ? `only the names contain ${list(names)}` : !names.length ? `only the IDs contain ${list(ids)}` : `the names say ${list(names)}, the IDs say ${list(ids)}`}. The IDs are used.`, line, role.name);
    }
    for (const { raw: value, reason, labels } of read.unknown) note("csv.permission-unknown", {
      name: `The permission ${quoted(value)} is not known. The application derives nothing from it.`,
      id: `${quoted(value)} in “Permission IDs” is not a known permission with this level. The application derives nothing from it.`,
      ambiguous: `${quoted(value)} can mean ${labels.map(label => quoted(label)).join(" or ")}, because an own name is the same as a Microsoft name. The application does not guess.`,
      level: `${quoted(value)} names a level that this permission does not have. The application derives nothing from it.`,
      "level-part": `${quoted(value)} names a level that this permission does not have. Only “read” is used.`,
      "no-level": `${quoted(value)} has no level. Only “read” is certain.`
    }[reason], line, role.name);
    if (!unknownActions.has(role)) unknownActions.set(role, new Set());
    [...read.unknown.map(item => item.raw), ...listItems(cell("unknownActions"))].forEach(action => unknownActions.get(role).add(action));
    role.rawImportRows.push(raw);

    if (!isAssignment(cell)) continue;
    const assignmentName = cell("assignmentName"), sourceText = cell("dataSources"), sourceIdText = cell("dataSourceIds");
    const open = [], unread = (label, value) => {
      open.push(`${label} ${quoted(value, Infinity)}`);
      note("csv.value-unread", `${quoted(label)} has the value ${quoted(value)}, which was not understood.${/^Valid/u.test(label) ? " Use YYYY-MM-DD or DD.MM.YYYY." : ""}`, line, role.name);
    };
    if (missingLimits.length) open.push(`missing columns ${missingLimits.join(", ")}`);
    if (unevenTargets) { open.push(unevenTargets.replace(/\.$/u, "")); note("csv.targets-uneven", unevenTargets, line, role.name); }
    const principalIds = unique(targets.map(target => useTarget(target, line, role.name)));
    const statedIds = listItems(sourceIdText), knownIds = unique(statedIds.map(id => sourceIds.get(nameKey(id))).filter(Boolean)), sources = knownIds.length ? { ids: knownIds, unknown: [] } : readSources(sourceText);
    statedIds.filter(id => !sourceIds.has(nameKey(id))).forEach(id => unread("Data source ID", id));
    sources.unknown.forEach(item => unread("Data source", item));
    const futureText = cell("futureSources"), future = readFutureSources(futureText, sourceText);
    if (future === null) unread("Include future data sources", futureText);
    const [validFrom, validTo] = [["validFrom", "Valid from", false], ["validTo", "Valid until", true]].map(([field, label, endOfDay]) => {
      const date = readCsvDate(cell(field), { endOfDay });
      if (cell(field) && !date) unread(label, cell(field));
      return date;
    });
    if (validFrom && validTo && validFrom > validTo) errors.push(csvError("csv.period-reversed", line, `: the end date ${quoted(cell("validTo"))} is before the start date ${quoted(cell("validFrom"))}.`));
    const typeText = cell("assignmentType"), assignmentType = typeText ? typeOf.get(words(typeText)) : "local";
    if (!assignmentType) unread("Assignment type", typeText);
    const reviewText = cell("reviewRequired");
    if (reviewText && !YES.test(reviewText) && !NO.test(reviewText)) unread("Review required", reviewText);
    const assignmentId = cell("assignmentId");
    if (assignmentId && assignmentLines.has(assignmentId)) errors.push(csvError("csv.duplicate-assignment-id", line, `: the assignment ID ${quoted(assignmentId)} is already used in line ${assignmentLines.get(assignmentId)}. Every assignment needs its own ID.`));
    else if (assignmentId) assignmentLines.set(assignmentId, line);
    role.assignments.push({
      id: assignmentId || createId("as"),
      ...(assignmentId ? { externalId: assignmentId } : {}),
      name: assignmentName || `Data import ${role.assignments.length + 1}`,
      principalIds,
      dataSources: sources.ids,
      includeFutureSources: future === true,
      dataCollections: listItems(cell("dataCollections")),
      deviceScopes: listItems(cell("deviceScopes")),
      identityScopes: listItems(cell("identityScopes")),
      cloudScopes: listItems(cell("cloudScopes")),
      scopeNotes: unique([...listItems(cell("scopeNotes")), ...open.map(item => `${CSV_NOTE_PREFIX}, line ${line}: ${item}`)]),
      assignmentType: assignmentType || typeText,
      validFrom,
      validTo,
      reviewRequired: YES.test(reviewText) || open.length > 0,
      rawDataSources: sourceText,
      rawIncludeFutureSources: futureText
    });
  }
  if (errors.length) return failed();
  for (const role of roles) {
    role.kind ||= "imported";
    role.unknownResourceActions = [...unknownActions.get(role)];
    if ((columns.permissions.length || columns.permissionIds.length) && !withPermissions.has(role)) note("csv.role-without-permissions", `Role ${quoted(role.name)} has no permissions in this file.`, firstLine.get(role));
  }
  return { errors, notices, roles: [...roles], principals: [...principals], principalLines, rowCount: rows.length };
}

/**
 * Compares the assignment targets of a CSV with a project. A target without an ID
 * is a known one only if exactly one target has this name or user principal name.
 * With several, the target stays unresolved and the review asks which one is meant.
 */
export function linkCsvImport(result, current = []) {
  const notices = [...(result.csv?.notices || [])], targetFor = new Map(), principals = new Map(), byId = new Map(), byName = new Map();
  const add = (index, key, item) => { if (!key) return; if (!index.has(key)) index.set(key, new Set()); index.get(key).add(item); };
  for (const item of current) {
    [item.id, item.externalId].forEach(id => add(byId, idKey(id), item));
    [item.displayName, item.upn, item.userPrincipalName].forEach(name => add(byName, nameKey(name), item));
  }
  for (const item of result.principals) {
    const lines = [...(result.csv?.principalLines?.get(item.id) || [null])], note = (code, message) => lines.forEach(line => notices.push({ code, line, message }));
    const sameId = [item.id, item.externalId].flatMap(id => [...(byId.get(idKey(id)) || [])])[0];
    const sameName = item.externalId ? [] : [...(byName.get(nameKey(item.displayName)) || [])];
    const known = sameId || (sameName.length === 1 && !item.unresolved ? sameName[0] : null);
    if (sameId && item.externalId && item.displayName !== item.externalId && nameKey(item.displayName) !== nameKey(sameId.displayName)) {
      note("csv.target-renamed", `The file uses the name ${quoted(item.displayName)} for the ID of ${quoted(sameId.displayName)}. The name in the project is kept.`);
    }
    if (!known && sameName.length > 1 && !item.unresolved) note("csv.target-ambiguous", `The name ${quoted(item.displayName)} has no ID, and ${sameName.length} assignment targets in the project have this name. Choose the right one below.`);
    const target = known ? structuredClone(known) : { ...item, ...(sameName.length > 1 ? { unresolved: true } : {}) };
    targetFor.set(item.id, target.id);
    principals.set(target.id, target);
  }
  const roles = result.roles.map(role => ({ ...role, assignments: (role.assignments || []).map(assignment => ({ ...assignment, principalIds: unique((assignment.principalIds || []).map(id => targetFor.get(id) || id)) })) }));
  return { ...result, principals: [...principals.values()], roles, csv: { ...result.csv, notices } };
}

/** One entry per different message, first the ones about the whole file. */
export function groupCsvNotices(notices = []) {
  const groups = new Map();
  for (const { line, role, message } of notices) {
    if (!groups.has(message)) groups.set(message, { message, role, lines: new Set() });
    if (line) groups.get(message).lines.add(line);
  }
  return [...groups.values()].map(({ message, role, lines: found }) => {
    const lines = [...found].sort((left, right) => left - right);
    const where = !lines.length ? "" : lines.length === 1 ? `Line ${lines[0]}${role ? `, role ${quoted(role)}` : ""}:`
      : `Lines ${lines.slice(0, 12).join(", ")}${lines.length > 12 ? ` and ${lines.length - 12} more` : ""}:`;
    return { where, message, lines };
  }).sort((left, right) => (left.lines[0] || 0) - (right.lines[0] || 0));
}

/** A neutral project name. A CSV does not say which tenant it comes from. */
export function csvProjectName(fileName) {
  const stem = text(String(fileName ?? "").split(/[\\/]/u).at(-1).replace(/\.csv$/iu, "").replace(/[\u0000-\u001f\u007f]/gu, " ")).slice(0, 150);
  return stem ? `${stem} (CSV)` : "Imported CSV file";
}

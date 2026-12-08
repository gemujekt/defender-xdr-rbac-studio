import rawDefinitionPack from "../../definitions/microsoft-defender-actions.v3.json" with { type: "json" };

export const DEFENDER_ACTION_DEFINITION_PACK_API_VERSION = "1.0.0";

const ACTION_PATTERN = /^microsoft\.xdr\/(?:\*|[a-z0-9._-]+)(?:\/(?:\*|[a-z0-9._-]+))+$/;
const ID_PATTERN = /^[a-z0-9][a-z0-9.-]{2,127}$/;
const VERSION_PATTERN = /^\d+\.\d+\.\d+$/;
const FORBIDDEN_KEYS = new Set(["__proto__", "prototype", "constructor"]);
const ALLOWED_CLOUDS = new Set(["global", "usgov", "dod", "china"]);
const ALLOWED_API_VERSIONS = new Set(["beta", "v1.0"]);
const ALLOWED_MATURITY = new Set(["reviewed", "preview", "experimental"]);
const ALLOWED_SOURCE_KINDS = new Set(["microsoft-documentation", "sanitized-tenant-observation", "community-evidence"]);
const ALLOWED_ACTION_STATUS = new Set(["reviewed", "candidate", "deprecated"]);
const ALLOWED_LEVELS = new Set(["read", "manage"]);

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;

function exactKeys(record, allowed, path, diagnostics) {
  for (const key of Object.keys(record || {})) {
    if (FORBIDDEN_KEYS.has(key) || !allowed.has(key)) {
      diagnostics.push({ code: "definition-pack.unexpected-field", path: `${path}/${key}`, message: `Unexpected field ${key}.` });
    }
  }
}

function nonEmptyUniqueStrings(value, path, diagnostics, allowed = null) {
  if (!Array.isArray(value) || value.length === 0) {
    diagnostics.push({ code: "definition-pack.array-required", path, message: "A non-empty list is required." });
    return [];
  }
  const seen = new Set();
  const result = [];
  value.forEach((entry, index) => {
    if (typeof entry !== "string" || !entry.trim()) {
      diagnostics.push({ code: "definition-pack.string-required", path: `${path}/${index}`, message: "A non-empty text value is required." });
      return;
    }
    if (allowed && !allowed.has(entry)) diagnostics.push({ code: "definition-pack.value-unsupported", path: `${path}/${index}`, message: `Unsupported value ${entry}.` });
    if (seen.has(entry)) diagnostics.push({ code: "definition-pack.duplicate-value", path: `${path}/${index}`, message: `Duplicate value ${entry}.` });
    else {
      seen.add(entry);
      result.push(entry);
    }
  });
  return result;
}

function deepFreeze(value) {
  if (!value || typeof value !== "object" || Object.isFrozen(value)) return value;
  Object.freeze(value);
  for (const child of Object.values(value)) deepFreeze(child);
  return value;
}

export function validateDefenderActionDefinitionPack(value) {
  const diagnostics = [];
  const pack = asRecord(value);
  if (!pack) return { valid: false, diagnostics: [{ code: "definition-pack.object-required", path: "/", message: "The definition pack must be an object." }] };

  exactKeys(pack, new Set(["kind", "schemaVersion", "id", "version", "reviewedAt", "support", "sources", "actions"]), "", diagnostics);
  if (pack.kind !== "defender-action-definition-pack") diagnostics.push({ code: "definition-pack.kind-invalid", path: "/kind", message: "Unknown definition pack type." });
  if (pack.schemaVersion !== DEFENDER_ACTION_DEFINITION_PACK_API_VERSION) diagnostics.push({ code: "definition-pack.schema-version-unsupported", path: "/schemaVersion", message: `Schema ${pack.schemaVersion ?? "?"} is not supported.` });
  if (!ID_PATTERN.test(pack.id || "")) diagnostics.push({ code: "definition-pack.id-invalid", path: "/id", message: "The pack ID is invalid." });
  if (!VERSION_PATTERN.test(pack.version || "")) diagnostics.push({ code: "definition-pack.version-invalid", path: "/version", message: "The pack version must be SemVer without a pre-release suffix." });
  if (!/^\d{4}-\d{2}-\d{2}$/.test(pack.reviewedAt || "") || Number.isNaN(Date.parse(`${pack.reviewedAt}T00:00:00Z`))) diagnostics.push({ code: "definition-pack.review-date-invalid", path: "/reviewedAt", message: "reviewedAt must be a valid ISO date." });

  const support = asRecord(pack.support);
  if (!support) diagnostics.push({ code: "definition-pack.support-required", path: "/support", message: "The support contract is missing." });
  else {
    exactKeys(support, new Set(["clouds", "apiVersions", "maturity"]), "/support", diagnostics);
    nonEmptyUniqueStrings(support.clouds, "/support/clouds", diagnostics, ALLOWED_CLOUDS);
    nonEmptyUniqueStrings(support.apiVersions, "/support/apiVersions", diagnostics, ALLOWED_API_VERSIONS);
    if (!ALLOWED_MATURITY.has(support.maturity)) diagnostics.push({ code: "definition-pack.maturity-invalid", path: "/support/maturity", message: "Unknown maturity level." });
  }

  const sourceIds = new Set();
  if (!Array.isArray(pack.sources) || pack.sources.length === 0) diagnostics.push({ code: "definition-pack.sources-required", path: "/sources", message: "At least one source is required." });
  else pack.sources.forEach((sourceValue, index) => {
    const path = `/sources/${index}`;
    const source = asRecord(sourceValue);
    if (!source) {
      diagnostics.push({ code: "definition-pack.source-invalid", path, message: "The source must be an object." });
      return;
    }
    exactKeys(source, new Set(["id", "kind", "title", "reference", "observedAt", "evidenceSha256"]), path, diagnostics);
    if (!ID_PATTERN.test(source.id || "")) diagnostics.push({ code: "definition-pack.source-id-invalid", path: `${path}/id`, message: "Invalid source ID." });
    else if (sourceIds.has(source.id)) diagnostics.push({ code: "definition-pack.source-id-duplicate", path: `${path}/id`, message: `Duplicate source ID ${source.id}.` });
    else sourceIds.add(source.id);
    if (!ALLOWED_SOURCE_KINDS.has(source.kind)) diagnostics.push({ code: "definition-pack.source-kind-invalid", path: `${path}/kind`, message: "Unknown source type." });
    if (typeof source.title !== "string" || source.title.trim().length < 3) diagnostics.push({ code: "definition-pack.source-title-invalid", path: `${path}/title`, message: "A source title is required." });
    if (typeof source.reference !== "string" || source.reference.trim().length < 3) diagnostics.push({ code: "definition-pack.source-reference-invalid", path: `${path}/reference`, message: "A source reference is required." });
    if (!/^\d{4}-\d{2}-\d{2}$/.test(source.observedAt || "") || Number.isNaN(Date.parse(`${source.observedAt}T00:00:00Z`))) diagnostics.push({ code: "definition-pack.source-date-invalid", path: `${path}/observedAt`, message: "observedAt must be a valid ISO date." });
    if (source.evidenceSha256 !== undefined && !/^sha256:[a-f0-9]{64}$/.test(source.evidenceSha256)) diagnostics.push({ code: "definition-pack.evidence-hash-invalid", path: `${path}/evidenceSha256`, message: "Invalid evidence hash." });
  });

  const actions = new Set();
  if (!Array.isArray(pack.actions) || pack.actions.length === 0) diagnostics.push({ code: "definition-pack.actions-required", path: "/actions", message: "At least one action is required." });
  else pack.actions.forEach((actionValue, index) => {
    const path = `/actions/${index}`;
    const action = asRecord(actionValue);
    if (!action) {
      diagnostics.push({ code: "definition-pack.action-invalid", path, message: "The action must be an object." });
      return;
    }
    exactKeys(action, new Set(["action", "status", "sourceRefs", "grants"]), path, diagnostics);
    const actionKey = typeof action.action === "string" ? action.action.toLowerCase() : "";
    if (!ACTION_PATTERN.test(actionKey) || action.action !== actionKey) diagnostics.push({ code: "definition-pack.action-name-invalid", path: `${path}/action`, message: "Actions must be canonical lowercase Microsoft XDR keys." });
    else if (actions.has(actionKey)) diagnostics.push({ code: "definition-pack.action-duplicate", path: `${path}/action`, message: `Duplicate action ${actionKey}.` });
    else actions.add(actionKey);
    if (!ALLOWED_ACTION_STATUS.has(action.status)) diagnostics.push({ code: "definition-pack.action-status-invalid", path: `${path}/status`, message: "Unknown action status." });
    const sourceRefs = nonEmptyUniqueStrings(action.sourceRefs, `${path}/sourceRefs`, diagnostics);
    sourceRefs.forEach(sourceRef => {
      if (!sourceIds.has(sourceRef)) diagnostics.push({ code: "definition-pack.source-ref-unresolved", path: `${path}/sourceRefs`, message: `Unknown source reference ${sourceRef}.` });
    });
    if (!Array.isArray(action.grants) || action.grants.length === 0) diagnostics.push({ code: "definition-pack.grants-required", path: `${path}/grants`, message: "At least one grant is required." });
    else {
      const grants = new Set();
      action.grants.forEach((grantValue, grantIndex) => {
        const grantPath = `${path}/grants/${grantIndex}`;
        const grant = asRecord(grantValue);
        if (!grant) {
          diagnostics.push({ code: "definition-pack.grant-invalid", path: grantPath, message: "The grant must be an object." });
          return;
        }
        exactKeys(grant, new Set(["permissionId", "level"]), grantPath, diagnostics);
        if (typeof grant.permissionId !== "string" || !/^[a-z][A-Za-z0-9._-]{2,127}$/.test(grant.permissionId)) diagnostics.push({ code: "definition-pack.permission-id-invalid", path: `${grantPath}/permissionId`, message: "Invalid local permission ID." });
        if (!ALLOWED_LEVELS.has(grant.level)) diagnostics.push({ code: "definition-pack.level-invalid", path: `${grantPath}/level`, message: "Only read or manage is allowed." });
        const identity = `${grant.permissionId}\u0000${grant.level}`;
        if (grants.has(identity)) diagnostics.push({ code: "definition-pack.grant-duplicate", path: grantPath, message: "Duplicate grant." });
        else grants.add(identity);
      });
    }
  });

  return { valid: diagnostics.length === 0, diagnostics };
}

const validation = validateDefenderActionDefinitionPack(rawDefinitionPack);
if (!validation.valid) {
  throw new TypeError(`The embedded Microsoft definition pack is invalid: ${validation.diagnostics.map(item => `${item.code}@${item.path}`).join(", ")}`);
}

export const DEFENDER_ACTION_DEFINITION_PACK = deepFreeze(structuredClone(rawDefinitionPack));

export default DEFENDER_ACTION_DEFINITION_PACK;

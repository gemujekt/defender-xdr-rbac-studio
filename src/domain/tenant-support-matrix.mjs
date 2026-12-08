import rawSupportMatrix from "../../definitions/tenant-support-matrix.v1.json" with { type: "json" };

export const TENANT_SUPPORT_MATRIX_API_VERSION = "1.0.0";

const ID_PATTERN = /^[a-z0-9][a-z0-9.-]{2,127}$/u;
const PROFILE_ID_PATTERN = /^[a-z0-9][a-z0-9-]{1,63}$/u;
const VERSION_PATTERN = /^\d+\.\d+\.\d+$/u;
const HTTPS_ORIGIN_PATTERN = /^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
const ALLOWED_MATURITY = new Set(["supported", "limited", "preview", "experimental"]);
const FORBIDDEN_KEYS = new Set(["__proto__", "prototype", "constructor"]);

const asRecord = value => value && typeof value === "object" && !Array.isArray(value) ? value : null;

function exactKeys(record, allowed, path, diagnostics) {
  for (const key of Object.keys(record || {})) {
    if (FORBIDDEN_KEYS.has(key) || !allowed.has(key)) {
      diagnostics.push({
        code: "support-matrix.unexpected-field",
        path: `${path}/${key}`,
        message: `Unexpected field ${key}.`
      });
    }
  }
}

function validDate(value) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/u.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(parsed.valueOf()) && parsed.toISOString().slice(0, 10) === value;
}

function validLabel(value) {
  return typeof value === "string" && value.trim() === value && value.length >= 3 && value.length <= 160;
}

function validGraphOrigin(value) {
  return typeof value === "string" && value.length <= 255 && HTTPS_ORIGIN_PATTERN.test(value);
}

function validateProfiles(value, type, diagnostics) {
  const path = type === "cloud" ? "/clouds" : "/connectors";
  const maxItems = type === "cloud" ? 16 : 32;
  if (!Array.isArray(value) || value.length === 0 || value.length > maxItems) {
    diagnostics.push({ code: "support-matrix.profiles-invalid", path, message: "The profile list is missing or exceeds the limit." });
    return new Set();
  }
  const ids = new Set();
  value.forEach((profileValue, index) => {
    const profilePath = `${path}/${index}`;
    const profile = asRecord(profileValue);
    if (!profile) {
      diagnostics.push({ code: "support-matrix.profile-object-required", path: profilePath, message: "The profile must be an object." });
      return;
    }
    exactKeys(
      profile,
      type === "cloud" ? new Set(["id", "label", "maturity", "graphOrigin"]) : new Set(["id", "label", "maturity"]),
      profilePath,
      diagnostics
    );
    if (!PROFILE_ID_PATTERN.test(profile.id || "")) {
      diagnostics.push({ code: "support-matrix.profile-id-invalid", path: `${profilePath}/id`, message: "The profile ID is invalid." });
    } else if (ids.has(profile.id)) {
      diagnostics.push({ code: "support-matrix.profile-id-duplicate", path: `${profilePath}/id`, message: `Duplicate profile ID ${profile.id}.` });
    } else {
      ids.add(profile.id);
    }
    if (!validLabel(profile.label)) diagnostics.push({ code: "support-matrix.profile-label-invalid", path: `${profilePath}/label`, message: "A canonical profile label is required." });
    if (!ALLOWED_MATURITY.has(profile.maturity)) diagnostics.push({ code: "support-matrix.maturity-invalid", path: `${profilePath}/maturity`, message: "The maturity level is unknown." });
    if (type === "cloud" && !validGraphOrigin(profile.graphOrigin)) {
      diagnostics.push({ code: "support-matrix.graph-origin-invalid", path: `${profilePath}/graphOrigin`, message: "graphOrigin must be a canonical HTTPS origin without path, query, or credentials." });
    }
  });
  return ids;
}

function deepFreeze(value) {
  if (!value || typeof value !== "object" || Object.isFrozen(value)) return value;
  Object.freeze(value);
  for (const child of Object.values(value)) deepFreeze(child);
  return value;
}

function profileMap(profiles) {
  return Object.freeze(Object.assign(
    Object.create(null),
    Object.fromEntries(profiles.map(profile => [profile.id, profile]))
  ));
}

export function validateTenantSupportMatrix(value) {
  const diagnostics = [];
  const matrix = asRecord(value);
  if (!matrix) {
    return {
      valid: false,
      diagnostics: [{ code: "support-matrix.object-required", path: "/", message: "The support matrix must be an object." }]
    };
  }

  exactKeys(matrix, new Set(["kind", "schemaVersion", "id", "version", "reviewedAt", "defaults", "clouds", "connectors"]), "", diagnostics);
  if (matrix.kind !== "tenant-support-matrix") diagnostics.push({ code: "support-matrix.kind-invalid", path: "/kind", message: "Unknown support matrix type." });
  if (matrix.schemaVersion !== TENANT_SUPPORT_MATRIX_API_VERSION) diagnostics.push({ code: "support-matrix.schema-version-unsupported", path: "/schemaVersion", message: `Schema ${matrix.schemaVersion ?? "?"} is not supported.` });
  if (!ID_PATTERN.test(matrix.id || "")) diagnostics.push({ code: "support-matrix.id-invalid", path: "/id", message: "The matrix ID is invalid." });
  if (!VERSION_PATTERN.test(matrix.version || "")) diagnostics.push({ code: "support-matrix.version-invalid", path: "/version", message: "The matrix version must be SemVer without a pre-release suffix." });
  if (!validDate(matrix.reviewedAt)) diagnostics.push({ code: "support-matrix.review-date-invalid", path: "/reviewedAt", message: "reviewedAt must be a valid ISO date." });

  const cloudIds = validateProfiles(matrix.clouds, "cloud", diagnostics);
  const connectorIds = validateProfiles(matrix.connectors, "connector", diagnostics);
  const defaults = asRecord(matrix.defaults);
  if (!defaults) {
    diagnostics.push({ code: "support-matrix.defaults-required", path: "/defaults", message: "The default profiles are missing." });
  } else {
    exactKeys(defaults, new Set(["cloud", "connector"]), "/defaults", diagnostics);
    if (!cloudIds.has(defaults.cloud)) diagnostics.push({ code: "support-matrix.default-cloud-unresolved", path: "/defaults/cloud", message: "The default cloud does not refer to a profile." });
    if (!connectorIds.has(defaults.connector)) diagnostics.push({ code: "support-matrix.default-connector-unresolved", path: "/defaults/connector", message: "The default connector does not refer to a profile." });
  }

  return { valid: diagnostics.length === 0, diagnostics };
}

const validation = validateTenantSupportMatrix(rawSupportMatrix);
if (!validation.valid) {
  throw new TypeError(`The embedded tenant support matrix is invalid: ${validation.diagnostics.map(item => `${item.code}@${item.path}`).join(", ")}`);
}

export const TENANT_SUPPORT_MATRIX = deepFreeze(structuredClone(rawSupportMatrix));
export const TENANT_CLOUD_PROFILES = profileMap(TENANT_SUPPORT_MATRIX.clouds);
export const TENANT_CONNECTOR_PROFILES = profileMap(TENANT_SUPPORT_MATRIX.connectors);

export default TENANT_SUPPORT_MATRIX;

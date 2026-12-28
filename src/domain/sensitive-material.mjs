const SENSITIVE_KEYS = new Set([
  "accesstoken",
  "apikey",
  "authorization",
  "clientsecret",
  "cookie",
  "credential",
  "credentials",
  "idtoken",
  "password",
  "privatekey",
  "refreshtoken",
  "secret",
  "setcookie",
  "token",
  "xapikey"
]);

const SENSITIVE_VALUE_PATTERNS = Object.freeze([
  /\bbearer\s+[a-z0-9._~+/=-]{8,}/iu,
  /-----BEGIN (?:EC |OPENSSH |RSA )?PRIVATE KEY-----/u,
  /\beyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]{8,}\b/u,
  /(?:^|[?&;\s])(?:access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|api[_-]?key|password|secret)\s*=\s*[^&;\s]{4,}/iu
]);

// Microsoft Graph returns these two lists with every service principal. They are
// empty or describe a credential by ID and expiry date; the credential itself is
// only in `key` or `secretText`, which Graph leaves empty.
// Only the documented fields count; anything else in an entry blocks it.
const GRAPH_CREDENTIAL_FIELDS = Object.freeze({
  keyCredentials: new Set(["@odata.type", "customKeyIdentifier", "displayName", "endDateTime", "key", "keyId", "startDateTime", "type", "usage"]),
  passwordCredentials: new Set(["@odata.type", "customKeyIdentifier", "displayName", "endDateTime", "hint", "keyId", "secretText", "startDateTime"])
});
const GRAPH_CREDENTIAL_VALUE_FIELDS = new Set(["key", "secretText"]);

const MAX_INSPECTED_NODES = 1_000_000;

const normalizedKey = key => String(key).replace(/[^a-z0-9]/giu, "").toLowerCase();
const isEmptyValue = value => value === null || value === undefined || value === "";

export function isSensitiveMaterialKey(key) {
  const normalized = normalizedKey(key);
  return SENSITIVE_KEYS.has(normalized)
    || /(?:accesstoken|refreshtoken|idtoken|authorization|clientsecret|apikey|password|privatekey|credentials?|cookie|setcookie|secret|token)(?:value)?$/u.test(normalized);
}

function isGraphCredentialListWithoutValues(key, value) {
  const fields = Object.hasOwn(GRAPH_CREDENTIAL_FIELDS, key) ? GRAPH_CREDENTIAL_FIELDS[key] : null;
  if (!fields) return false;
  if (value === null) return true;
  return Array.isArray(value) && value.every(entry => entry && typeof entry === "object" && !Array.isArray(entry)
    && Reflect.ownKeys(entry).every(name => {
      const descriptor = fields.has(name) ? Object.getOwnPropertyDescriptor(entry, name) : null;
      if (!descriptor || !("value" in descriptor)) return false;
      return isEmptyValue(descriptor.value) || !GRAPH_CREDENTIAL_VALUE_FIELDS.has(name) && typeof descriptor.value !== "object";
    }));
}

/**
 * Conservatively detects credential-shaped keys and values before data crosses
 * a disclosure boundary. Accessors, symbols and traversal-limit exhaustion are
 * treated as unsafe instead of being evaluated or silently skipped. The only
 * exception are the credential lists of Microsoft Graph without a credential;
 * their entries are inspected like any other object.
 */
export function containsSensitiveMaterial(value) {
  const pending = [value];
  const seen = new WeakSet();
  let visited = 0;

  while (pending.length > 0) {
    const current = pending.pop();
    visited += 1;
    if (visited > MAX_INSPECTED_NODES) return true;
    if (typeof current === "string") {
      if (SENSITIVE_VALUE_PATTERNS.some(pattern => pattern.test(current))) return true;
      continue;
    }
    if (!current || typeof current !== "object") continue;
    if (seen.has(current)) continue;
    seen.add(current);

    let keys;
    try {
      keys = Reflect.ownKeys(current);
    } catch {
      return true;
    }
    for (const key of keys) {
      if (typeof key !== "string") return true;
      let descriptor;
      try {
        descriptor = Object.getOwnPropertyDescriptor(current, key);
        if (!descriptor || !("value" in descriptor)) return true;
        if (isSensitiveMaterialKey(key) && !isGraphCredentialListWithoutValues(key, descriptor.value)) return true;
      } catch {
        return true;
      }
      pending.push(descriptor.value);
    }
  }
  return false;
}

export default containsSensitiveMaterial;

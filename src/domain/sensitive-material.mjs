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

const MAX_INSPECTED_NODES = 1_000_000;

export function isSensitiveMaterialKey(key) {
  const normalized = String(key).replace(/[^a-z0-9]/giu, "").toLowerCase();
  return SENSITIVE_KEYS.has(normalized)
    || /(?:accesstoken|refreshtoken|idtoken|authorization|clientsecret|apikey|password|privatekey|credentials?|cookie|setcookie|secret|token)(?:value)?$/u.test(normalized);
}

/**
 * Conservatively detects credential-shaped keys and values before data crosses
 * a disclosure boundary. Accessors, symbols and traversal-limit exhaustion are
 * treated as unsafe instead of being evaluated or silently skipped.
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
      if (isSensitiveMaterialKey(key)) return true;
      let descriptor;
      try {
        descriptor = Object.getOwnPropertyDescriptor(current, key);
      } catch {
        return true;
      }
      if (!descriptor || !("value" in descriptor)) return true;
      pending.push(descriptor.value);
    }
  }
  return false;
}

export default containsSensitiveMaterial;

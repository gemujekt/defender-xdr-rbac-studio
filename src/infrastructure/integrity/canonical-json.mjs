export const CANONICAL_JSON_ALGORITHM = "RFC8785";
export const CANONICAL_JSON_API_VERSION = "1.0.0";

const DEFAULT_MAX_DEPTH = 256;
const DEFAULT_MAX_NODES = 1_000_000;

const pointerToken = value => String(value).replaceAll("~", "~0").replaceAll("/", "~1");
const childPath = (path, key) => `${path}/${pointerToken(key)}`;

export class CanonicalJsonError extends TypeError {
  constructor(code, path, message) {
    super(message);
    this.name = "CanonicalJsonError";
    this.code = code;
    this.path = path;
  }
}

function assertLimit(name, value) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new TypeError(`${name} must be a positive safe integer`);
  }
}

function assertUnicodeScalarString(value, path) {
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new CanonicalJsonError(
          "canonical.invalid-unicode",
          path,
          "RFC 8785 canonical JSON rejects an unpaired high surrogate"
        );
      }
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      throw new CanonicalJsonError(
        "canonical.invalid-unicode",
        path,
        "RFC 8785 canonical JSON rejects an unpaired low surrogate"
      );
    }
  }
}

function canonicalize(value, state, path, depth) {
  state.nodes += 1;
  if (state.nodes > state.maxNodes) {
    throw new CanonicalJsonError(
      "canonical.node-limit",
      path,
      `Canonical JSON input exceeds the ${state.maxNodes} node limit`
    );
  }
  if (depth > state.maxDepth) {
    throw new CanonicalJsonError(
      "canonical.depth-limit",
      path,
      `Canonical JSON input exceeds the ${state.maxDepth} level depth limit`
    );
  }

  if (value === null) return "null";

  switch (typeof value) {
    case "string":
      assertUnicodeScalarString(value, path);
      return JSON.stringify(value);
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) {
        throw new CanonicalJsonError(
          "canonical.non-finite-number",
          path,
          "RFC 8785 canonical JSON only permits finite IEEE-754 numbers"
        );
      }
      return JSON.stringify(value);
    case "object":
      break;
    default:
      throw new CanonicalJsonError(
        "canonical.unsupported-type",
        path,
        `Canonical JSON does not support values of type ${typeof value}`
      );
  }

  if (state.ancestors.has(value)) {
    throw new CanonicalJsonError(
      "canonical.cyclic-value",
      path,
      "Canonical JSON cannot serialize cyclic values"
    );
  }
  state.ancestors.add(value);

  try {
    if (Array.isArray(value)) {
      if (value.length > state.maxNodes - state.nodes) {
        throw new CanonicalJsonError(
          "canonical.node-limit",
          path,
          `Canonical JSON input exceeds the ${state.maxNodes} node limit`
        );
      }
      const ownKeys = Reflect.ownKeys(value);
      for (const key of ownKeys) {
        const numericIndex = typeof key === "string" && /^(?:0|[1-9][0-9]*)$/u.test(key)
          ? Number(key)
          : Number.NaN;
        if (typeof key === "symbol"
            || (key !== "length" && (!Number.isSafeInteger(numericIndex) || numericIndex >= value.length))) {
          throw new CanonicalJsonError(
            "canonical.non-json-array-property",
            path,
            "Canonical JSON arrays cannot contain symbol or non-index properties"
          );
        }
      }

      const elements = [];
      for (let index = 0; index < value.length; index += 1) {
        const itemPath = childPath(path, index);
        if (!Object.hasOwn(value, index)) {
          throw new CanonicalJsonError(
            "canonical.sparse-array",
            itemPath,
            "Canonical JSON rejects sparse arrays"
          );
        }
        const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
        if (!descriptor || !("value" in descriptor) || descriptor.enumerable !== true) {
          throw new CanonicalJsonError(
            "canonical.non-data-property",
            itemPath,
            "Canonical JSON only accepts enumerable data properties"
          );
        }
        elements.push(canonicalize(descriptor.value, state, itemPath, depth + 1));
      }
      return `[${elements.join(",")}]`;
    }

    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new CanonicalJsonError(
        "canonical.non-plain-object",
        path,
        "Canonical JSON only accepts plain objects, arrays, and JSON primitives"
      );
    }

    const ownKeys = Reflect.ownKeys(value);
    if (ownKeys.some(key => typeof key === "symbol")) {
      throw new CanonicalJsonError(
        "canonical.symbol-key",
        path,
        "Canonical JSON object keys must be strings"
      );
    }

    const keys = ownKeys.map(String).sort();
    const members = [];
    for (const key of keys) {
      const propertyPath = childPath(path, key);
      assertUnicodeScalarString(key, propertyPath);
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      if (!descriptor || !("value" in descriptor) || descriptor.enumerable !== true) {
        throw new CanonicalJsonError(
          "canonical.non-data-property",
          propertyPath,
          "Canonical JSON only accepts enumerable data properties"
        );
      }
      members.push(`${JSON.stringify(key)}:${canonicalize(descriptor.value, state, propertyPath, depth + 1)}`);
    }
    return `{${members.join(",")}}`;
  } finally {
    state.ancestors.delete(value);
  }
}

/**
 * Serializes JSON data according to RFC 8785 (JCS). Input outside the JSON data
 * model is rejected instead of being silently coerced or omitted.
 */
export function canonicalizeJson(value, options = {}) {
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxNodes = options.maxNodes ?? DEFAULT_MAX_NODES;
  assertLimit("maxDepth", maxDepth);
  assertLimit("maxNodes", maxNodes);
  return canonicalize(value, {
    ancestors: new WeakSet(),
    maxDepth,
    maxNodes,
    nodes: 0
  }, "", 0);
}

export function canonicalizeJsonBytes(value, options) {
  return new TextEncoder().encode(canonicalizeJson(value, options));
}

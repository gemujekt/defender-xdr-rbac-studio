export class DuplicateJsonKeyError extends SyntaxError {
  constructor(key, path, firstPath) {
    super(`Duplicate JSON object key ${JSON.stringify(key)} at ${path || "/"}`);
    this.name = "DuplicateJsonKeyError";
    this.code = "json.duplicate-key";
    this.key = key;
    this.path = path;
    this.firstPath = firstPath;
  }
}

export class ForbiddenJsonKeyError extends SyntaxError {
  constructor(key, path) {
    super(`Forbidden JSON object key ${JSON.stringify(key)} at ${path || "/"}`);
    this.name = "ForbiddenJsonKeyError";
    this.code = "json.forbidden-key";
    this.key = key;
    this.path = path;
  }
}

export class JsonValueLimitError extends SyntaxError {
  constructor(maxValues) {
    super(`JSON contains more than ${maxValues} values`);
    this.name = "JsonValueLimitError";
    this.code = "json.value-limit";
    this.path = "";
  }
}

const JSON_MAX_NESTING = 512;
const FORBIDDEN_OBJECT_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const pointerToken = value => String(value).replaceAll("~", "~0").replaceAll("/", "~1");
const childPath = (path, key) => `${path}/${pointerToken(key)}`;
const isJsonWhitespace = character => character === " " || character === "\t" || character === "\n" || character === "\r";

/**
 * Parses untrusted JSON without letting JSON.parse silently collapse duplicate
 * object members. Literal and escaped spellings of the same decoded key are
 * treated as duplicates at every nesting level. `maxValues` bounds the number
 * of values before anything is allocated for them.
 */
export function parseJsonRejectingDuplicateKeys(text, { maxValues = Number.POSITIVE_INFINITY } = {}) {
  if (typeof text !== "string") throw new TypeError("JSON input must be a string");
  let index = 0;
  let values = 0;

  const syntaxError = message => {
    const error = new SyntaxError(`${message} at character ${index}`);
    error.code = "json.parse";
    throw error;
  };
  const skipWhitespace = () => {
    while (index < text.length && isJsonWhitespace(text[index])) index += 1;
  };
  const parseString = () => {
    const start = index;
    if (text[index] !== "\"") syntaxError("Expected a JSON string");
    index += 1;
    let escaped = false;
    while (index < text.length) {
      const character = text[index];
      if (escaped) {
        escaped = false;
        index += 1;
      } else if (character === "\\") {
        escaped = true;
        index += 1;
      } else if (character === "\"") {
        index += 1;
        const token = text.slice(start, index);
        try {
          return JSON.parse(token);
        } catch (error) {
          error.code = "json.parse";
          throw error;
        }
      } else {
        index += 1;
      }
    }
    syntaxError("Unterminated JSON string");
  };
  const parsePrimitive = () => {
    const start = index;
    while (index < text.length
        && !isJsonWhitespace(text[index])
        && ![",", "]", "}"].includes(text[index])) {
      index += 1;
    }
    if (index === start) syntaxError("Expected a JSON value");
    try {
      JSON.parse(text.slice(start, index));
    } catch (error) {
      error.code = "json.parse";
      throw error;
    }
  };
  const parseValue = (path, depth) => {
    values += 1;
    if (values > maxValues) throw new JsonValueLimitError(maxValues);
    if (depth > JSON_MAX_NESTING) syntaxError(`JSON exceeds the ${JSON_MAX_NESTING} level nesting limit`);
    skipWhitespace();
    const character = text[index];
    if (character === "{") {
      index += 1;
      skipWhitespace();
      const seen = new Map();
      if (text[index] === "}") {
        index += 1;
        return;
      }
      while (index < text.length) {
        const key = parseString();
        const propertyPath = childPath(path, key);
        if (FORBIDDEN_OBJECT_KEYS.has(key)) throw new ForbiddenJsonKeyError(key, propertyPath);
        if (seen.has(key)) throw new DuplicateJsonKeyError(key, propertyPath, seen.get(key));
        seen.set(key, propertyPath);
        skipWhitespace();
        if (text[index] !== ":") syntaxError("Expected ':' after an object key");
        index += 1;
        parseValue(propertyPath, depth + 1);
        skipWhitespace();
        if (text[index] === "}") {
          index += 1;
          return;
        }
        if (text[index] !== ",") syntaxError("Expected ',' or '}' in an object");
        index += 1;
        skipWhitespace();
      }
      syntaxError("Unterminated JSON object");
    }
    if (character === "[") {
      index += 1;
      skipWhitespace();
      if (text[index] === "]") {
        index += 1;
        return;
      }
      let itemIndex = 0;
      while (index < text.length) {
        parseValue(childPath(path, itemIndex), depth + 1);
        itemIndex += 1;
        skipWhitespace();
        if (text[index] === "]") {
          index += 1;
          return;
        }
        if (text[index] !== ",") syntaxError("Expected ',' or ']' in an array");
        index += 1;
        skipWhitespace();
      }
      syntaxError("Unterminated JSON array");
    }
    if (character === "\"") {
      parseString();
      return;
    }
    parsePrimitive();
  };

  parseValue("", 0);
  skipWhitespace();
  if (index !== text.length) syntaxError("Unexpected content after the JSON value");
  return JSON.parse(text);
}

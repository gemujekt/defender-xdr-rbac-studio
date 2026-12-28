const OBJECT_ID_PATTERN = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iu;

/**
 * Key for comparing object IDs. Microsoft services write the same object ID in
 * upper or lower case and sometimes in braces. The key is only for comparisons;
 * the stored ID keeps the spelling of its source. Other IDs stay unchanged.
 */
export function objectIdKey(value) {
  const id = typeof value === "string" || typeof value === "number" ? String(value).trim() : "";
  const bare = id.startsWith("{") && id.endsWith("}") ? id.slice(1, -1).trim() : id;
  return OBJECT_ID_PATTERN.test(bare) ? bare.toLowerCase() : id;
}

export default objectIdKey;

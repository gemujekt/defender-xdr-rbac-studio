import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import {
  CANONICAL_JSON_ALGORITHM,
  CANONICAL_JSON_API_VERSION,
  CanonicalJsonError,
  canonicalizeJson,
  canonicalizeJsonBytes
} from "../src/infrastructure/integrity/canonical-json.mjs";

assert.equal(CANONICAL_JSON_API_VERSION, "1.0.0");
assert.equal(CANONICAL_JSON_ALGORITHM, "RFC8785");

// RFC 8785 section 3.2.2: serialization of literals, IEEE-754 numbers,
// control characters, Unicode, quotes, backslashes, and an unescaped slash.
const rfc8785Example = {
  numbers: [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
  string: "€$\u000f\nA'B\"\\\\/",
  literals: [null, true, false]
};
const rfc8785Expected = "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\"string\":\"€$\\u000f\\nA'B\\\"\\\\\\\\/\"}";
assert.equal(canonicalizeJson(rfc8785Example), rfc8785Expected);
assert.deepEqual(canonicalizeJsonBytes(rfc8785Example), new TextEncoder().encode(rfc8785Expected));

// RFC 8785 section 3.2.3: property names sort by raw UTF-16 code units.
const sortingExample = {
  "\u20ac": "Euro Sign",
  "\r": "Carriage Return",
  "\ufb33": "Hebrew Letter Dalet With Dagesh",
  "1": "One",
  "😀": "Emoji: Grinning Face",
  "\u0080": "Control",
  "ö": "Latin Small Letter O With Diaeresis"
};
const expectedSortingOrder = [
  "\r",
  "1",
  "\u0080",
  "ö",
  "€",
  "😀",
  "\ufb33"
];
const expectedSortingJson = `{${expectedSortingOrder.map(key => `${JSON.stringify(key)}:${JSON.stringify(sortingExample[key])}`).join(",")}}`;
assert.equal(canonicalizeJson(sortingExample), expectedSortingJson);

assert.equal(
  canonicalizeJson({ z: 0, nested: { b: 2, a: 1 }, a: -0 }),
  canonicalizeJson({ a: 0, nested: { a: 1, b: 2 }, z: 0 })
);
assert.notEqual(canonicalizeJson("é"), canonicalizeJson("e\u0301"), "JCS must not normalize Unicode");

const shared = { value: 1 };
assert.equal(canonicalizeJson({ left: shared, right: shared }), "{\"left\":{\"value\":1},\"right\":{\"value\":1}}");

const cyclic = {};
cyclic.self = cyclic;
const sparse = [];
sparse.length = 1;
const withExtraArrayProperty = [];
withExtraArrayProperty.extra = true;
const withGetter = {};
Object.defineProperty(withGetter, "value", { enumerable: true, get: () => 1 });

for (const [value, code] of [
  [Number.NaN, "canonical.non-finite-number"],
  [Number.POSITIVE_INFINITY, "canonical.non-finite-number"],
  [undefined, "canonical.unsupported-type"],
  [1n, "canonical.unsupported-type"],
  ["\ud800", "canonical.invalid-unicode"],
  [cyclic, "canonical.cyclic-value"],
  [sparse, "canonical.sparse-array"],
  [withExtraArrayProperty, "canonical.non-json-array-property"],
  [withGetter, "canonical.non-data-property"],
  [new Date("2026-07-17T00:00:00Z"), "canonical.non-plain-object"]
]) {
  assert.throws(
    () => canonicalizeJson(value),
    error => error instanceof CanonicalJsonError && error.code === code,
    `expected ${code}`
  );
}

assert.throws(
  () => canonicalizeJson({ nested: { value: true } }, { maxDepth: 1 }),
  error => error instanceof CanonicalJsonError && error.code === "canonical.depth-limit" && error.path === "/nested/value"
);

// The PowerShell exporter must hash exactly the same bytes. Its suite
// (tests/powershell/CanonicalJsonParity.Tests.ps1) checks the same vectors, so
// neither side can drift alone.
const sharedVectorText = readFileSync(new URL("../fixtures/canonical-json/rfc8785-vectors.json", import.meta.url), "utf8");
assert.match(sharedVectorText, /^[\n\r\x20-\x7e]*$/u, "The shared vectors must stay pure ASCII.");
const sharedVectors = JSON.parse(sharedVectorText);
assert.ok(sharedVectors.vectors.length > 0 && sharedVectors.rejected.length > 0);
for (const { name, input, canonical, sha256 } of sharedVectors.vectors) {
  assert.equal(canonicalizeJson(input), canonical, name);
  assert.equal(createHash("sha256").update(canonicalizeJsonBytes(input)).digest("hex"), sha256, name);
  assert.equal(canonicalizeJson(JSON.parse(canonical)), canonical, `${name}: canonical text must be stable`);
}
for (const { name, json } of sharedVectors.rejected) {
  assert.throws(() => canonicalizeJson(JSON.parse(json)), CanonicalJsonError, name);
}

console.log("canonical JSON tests ok");

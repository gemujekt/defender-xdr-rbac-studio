# Evidence bundle fixtures

`valid/community-policy-review.json` is the deterministic unsigned reference bundle for contract `1.0.0`. It is generated from the fixed source data in `tests/evidence-bundle-fixture-data.mjs` and compared byte for byte as a JSON data structure in `tests/evidence-bundle.test.mjs`.

The fixture contains no private or public signing keys. Signature tests generate short-lived Ed25519 test keys and check schema, external trust, bundle hash, source bindings and tamper detection separately.

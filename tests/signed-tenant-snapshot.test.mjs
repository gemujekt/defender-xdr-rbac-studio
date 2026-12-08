import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  deriveEd25519KeyId,
  generateEd25519SigningKeyPair
} from "../src/infrastructure/integrity/ed25519-key-material.mjs";
import {
  createSignedTenantSnapshotEnvelope,
  SIGNED_TENANT_SNAPSHOT_KIND,
  SignedTenantSnapshotError,
  verifySignedTenantSnapshotEnvelope
} from "../src/infrastructure/integrity/signed-tenant-snapshot-envelope.mjs";
import { validateSignedTenantSnapshotEnvelopeSchema } from "../src/infrastructure/integrity/signed-tenant-snapshot-schema-validation.mjs";
import {
  computeTenantSnapshotContentHash,
  verifyTenantSnapshotContentHash,
  withRecomputedTenantSnapshotContentHash
} from "../src/infrastructure/integrity/tenant-snapshot-content-hash.mjs";

const fixtureUrl = new URL("../fixtures/tenant-snapshots/valid/complete-canonical.json", import.meta.url);
const sourceSnapshot = JSON.parse(readFileSync(fixtureUrl, "utf8"));
const signedAt = "2026-07-17T10:01:00.000Z";
const verificationNow = Date.parse("2026-07-17T10:02:00.000Z");

const sourceBeforeHashing = structuredClone(sourceSnapshot);
const expectedContentHash = "sha256:20ad290a08a72267c4b852af850e7bfbcf04ee3b27be3000ebe31edb71a32afe";
assert.equal(computeTenantSnapshotContentHash(sourceSnapshot), expectedContentHash);
assert.deepEqual(sourceSnapshot, sourceBeforeHashing, "content hashing must not mutate input");

const reordered = Object.fromEntries(Object.entries(sourceSnapshot).reverse());
assert.equal(computeTenantSnapshotContentHash(reordered), expectedContentHash, "object member order must not affect the hash");
const changedArrayOrder = structuredClone(sourceSnapshot);
changedArrayOrder.requiredCollections.reverse();
assert.notEqual(computeTenantSnapshotContentHash(changedArrayOrder), expectedContentHash, "array order remains significant");

const hashedSnapshot = withRecomputedTenantSnapshotContentHash(sourceSnapshot);
assert.equal(hashedSnapshot.contentHash, expectedContentHash);
assert.equal(sourceSnapshot.contentHash, sourceBeforeHashing.contentHash, "hash recomputation must return a copy");
assert.equal(verifyTenantSnapshotContentHash(hashedSnapshot).valid, true);
const hashTamper = structuredClone(hashedSnapshot);
hashTamper.tenant.displayName = "Tampered tenant";
assert.equal(verifyTenantSnapshotContentHash(hashTamper).valid, false);
assert.equal(verifyTenantSnapshotContentHash(hashTamper).diagnostics[0].code, "content-hash.mismatch");

const signingKey = generateEd25519SigningKeyPair();
const wrongKey = generateEd25519SigningKeyPair();
assert.equal(deriveEd25519KeyId(signingKey.privateKey), signingKey.keyId);
assert.equal(deriveEd25519KeyId(signingKey.publicKeyPem), signingKey.keyId);
assert.throws(
  () => createSignedTenantSnapshotEnvelope(sourceSnapshot, {
    privateKey: signingKey.privateKey,
    keyId: wrongKey.keyId,
    recomputeContentHash: true,
    signedAt
  }),
  error => error instanceof SignedTenantSnapshotError && error.code === "signature.key-id-mismatch"
);

assert.throws(
  () => createSignedTenantSnapshotEnvelope(sourceSnapshot, { privateKey: signingKey.privateKey, signedAt }),
  error => error instanceof SignedTenantSnapshotError && error.code === "content-hash.invalid",
  "signing must not silently replace an existing incorrect hash"
);

for (const [field, value, diagnosticCode] of [
  ["capturedAt", "2016-12-31T23:59:60Z", "timestamp.invalid-captured-at"],
  ["publishedAt", "2016-12-31T23:59:60Z", "timestamp.invalid-published-at"]
]) {
  const invalidTimestampSnapshot = structuredClone(sourceSnapshot);
  invalidTimestampSnapshot[field] = value;
  assert.throws(
    () => createSignedTenantSnapshotEnvelope(invalidTimestampSnapshot, {
      privateKey: signingKey.privateKey,
      recomputeContentHash: true,
      signedAt
    }),
    error => error instanceof SignedTenantSnapshotError
      && error.code === "snapshot.invalid-timestamp"
      && error.diagnostics.some(item => item.code === diagnosticCode),
    `${field} must be representable by Date.parse before signing`
  );
}
assert.throws(
  () => createSignedTenantSnapshotEnvelope(sourceSnapshot, {
    privateKey: signingKey.privateKey,
    recomputeContentHash: true,
    signedAt: "2016-12-31T23:59:60Z"
  }),
  error => error instanceof SignedTenantSnapshotError && error.code === "signature.invalid-signed-at"
);

const envelope = createSignedTenantSnapshotEnvelope(sourceSnapshot, {
  privateKey: signingKey.privateKey,
  recomputeContentHash: true,
  signedAt
});
assert.equal(envelope.kind, SIGNED_TENANT_SNAPSHOT_KIND);
assert.equal(envelope.tenantId, sourceSnapshot.tenant.id);
assert.equal(envelope.snapshotId, sourceSnapshot.snapshotId);
assert.equal(envelope.contentHash, expectedContentHash);
assert.equal(envelope.signature.keyId, signingKey.keyId);
assert.equal(envelope.signature.value.length, 86);
assert.equal(Object.hasOwn(envelope.signature, "publicKey"), false);
assert.equal(JSON.stringify(envelope).includes("PRIVATE KEY"), false);
assert.equal(validateSignedTenantSnapshotEnvelopeSchema(envelope).valid, true);

const repeatedEnvelope = createSignedTenantSnapshotEnvelope(sourceSnapshot, {
  privateKey: signingKey.privateKey,
  recomputeContentHash: true,
  signedAt
});
assert.equal(repeatedEnvelope.signature.value, envelope.signature.value, "Ed25519 and canonical input must be deterministic");

const trustedKeys = new Map([[signingKey.keyId, signingKey.publicKey]]);
const verified = verifySignedTenantSnapshotEnvelope(envelope, {
  trustedKeys,
  expectedTenantId: sourceSnapshot.tenant.id.toUpperCase(),
  expectedSnapshotId: sourceSnapshot.snapshotId,
  now: verificationNow
});
assert.equal(verified.valid, true);
assert.equal(verified.authentic, true);
assert.equal(verified.trusted, true);
assert.equal(verified.contentHashValid, true);
assert.equal(verified.snapshotValid, true);
assert.equal(verified.authoritative, true);
assert.deepEqual(verified.diagnostics, []);

for (const [target, diagnosticCode] of [
  ["signedAt", "timestamp.invalid-signed-at"],
  ["capturedAt", "timestamp.invalid-captured-at"],
  ["publishedAt", "timestamp.invalid-published-at"]
]) {
  const leapSecondEnvelope = structuredClone(envelope);
  if (target === "signedAt") leapSecondEnvelope.signedAt = "2016-12-31T23:59:60Z";
  else leapSecondEnvelope.snapshot[target] = "2016-12-31T23:59:60Z";
  assert.equal(
    validateSignedTenantSnapshotEnvelopeSchema(leapSecondEnvelope).valid,
    true,
    "test setup guards the Ajv leap-second acceptance that requires a runtime clock check"
  );
  const leapSecondResult = verifySignedTenantSnapshotEnvelope(leapSecondEnvelope, {
    trustedKeys,
    now: verificationNow
  });
  assert.equal(leapSecondResult.valid, false);
  assert.ok(leapSecondResult.diagnostics.some(item => item.code === diagnosticCode));
}

const callbackVerified = verifySignedTenantSnapshotEnvelope(envelope, {
  resolveTrustedKey: keyId => keyId === signingKey.keyId ? signingKey.publicKeyPem : undefined,
  now: verificationNow
});
assert.equal(callbackVerified.valid, true);

const untrusted = verifySignedTenantSnapshotEnvelope(envelope, {
  trustedKeys: new Map(),
  now: verificationNow
});
assert.equal(untrusted.valid, false);
assert.equal(untrusted.authentic, false);
assert.ok(untrusted.diagnostics.some(item => item.code === "trust.key-not-found"));

const resolverFailure = verifySignedTenantSnapshotEnvelope(envelope, {
  resolveTrustedKey: () => {
    throw new Error("trust store unavailable");
  },
  now: verificationNow
});
assert.equal(resolverFailure.valid, false);
assert.equal(resolverFailure.trusted, false);
assert.equal(resolverFailure.authentic, false);
assert.deepEqual(
  resolverFailure.diagnostics.filter(item => item.phase === "trust").map(item => item.code),
  ["trust.key-resolution-failed"],
  "a resolver failure must produce one deterministic trust diagnostic"
);

const wronglyTrusted = verifySignedTenantSnapshotEnvelope(envelope, {
  trustedKeys: new Map([[signingKey.keyId, wrongKey.publicKey]]),
  now: verificationNow
});
assert.equal(wronglyTrusted.valid, false);
assert.equal(wronglyTrusted.trusted, false);
assert.equal(wronglyTrusted.authentic, false);
assert.ok(wronglyTrusted.diagnostics.some(item => item.code === "trust.key-id-mismatch"));
assert.ok(wronglyTrusted.diagnostics.some(item => item.code === "signature.invalid"));

const tampered = structuredClone(envelope);
tampered.snapshot.tenant.displayName = "Tampered after signing";
const tamperedResult = verifySignedTenantSnapshotEnvelope(tampered, { trustedKeys, now: verificationNow });
assert.equal(tamperedResult.valid, false);
assert.equal(tamperedResult.contentHashValid, false);
assert.equal(tamperedResult.authentic, false);
assert.ok(tamperedResult.diagnostics.some(item => item.code === "content-hash.mismatch"));
assert.ok(tamperedResult.diagnostics.some(item => item.code === "signature.invalid"));

const rebound = structuredClone(envelope);
rebound.tenantId = "99999999-9999-4999-8999-999999999999";
const reboundResult = verifySignedTenantSnapshotEnvelope(rebound, { trustedKeys, now: verificationNow });
assert.equal(reboundResult.valid, false);
assert.ok(reboundResult.diagnostics.some(item => item.code === "binding.tenant-mismatch"));
assert.ok(reboundResult.diagnostics.some(item => item.code === "signature.invalid"));

const reboundSnapshot = structuredClone(envelope);
reboundSnapshot.snapshotId = "99999999-9999-4999-8999-999999999998";
const reboundSnapshotResult = verifySignedTenantSnapshotEnvelope(reboundSnapshot, {
  trustedKeys,
  now: verificationNow
});
assert.equal(reboundSnapshotResult.valid, false);
assert.ok(reboundSnapshotResult.diagnostics.some(item => item.code === "binding.snapshot-mismatch"));
assert.ok(reboundSnapshotResult.diagnostics.some(item => item.code === "signature.invalid"));

const reboundHash = structuredClone(envelope);
reboundHash.contentHash = "sha256:9999999999999999999999999999999999999999999999999999999999999999";
const reboundHashResult = verifySignedTenantSnapshotEnvelope(reboundHash, { trustedKeys, now: verificationNow });
assert.equal(reboundHashResult.valid, false);
assert.ok(reboundHashResult.diagnostics.some(item => item.code === "binding.content-hash-mismatch"));
assert.ok(reboundHashResult.diagnostics.some(item => item.code === "signature.invalid"));

const nonCanonicalSignature = structuredClone(envelope);
const canonicalLastCharacter = nonCanonicalSignature.signature.value.at(-1);
const nonCanonicalLastCharacters = { A: "B", Q: "R", g: "h", w: "x" };
nonCanonicalSignature.signature.value = `${nonCanonicalSignature.signature.value.slice(0, -1)}${nonCanonicalLastCharacters[canonicalLastCharacter]}`;
assert.deepEqual(
  Buffer.from(nonCanonicalSignature.signature.value, "base64url"),
  Buffer.from(envelope.signature.value, "base64url"),
  "test setup must preserve decoded signature bytes while changing padding bits"
);
const nonCanonicalSignatureResult = verifySignedTenantSnapshotEnvelope(nonCanonicalSignature, {
  trustedKeys,
  now: verificationNow
});
assert.equal(nonCanonicalSignatureResult.authentic, false);
assert.equal(nonCanonicalSignatureResult.valid, false);
assert.ok(nonCanonicalSignatureResult.diagnostics.some(item => item.code === "signature.non-canonical-encoding"));

const wrongExpectedTenant = verifySignedTenantSnapshotEnvelope(envelope, {
  trustedKeys,
  expectedTenantId: "99999999-9999-4999-8999-999999999999",
  now: verificationNow
});
assert.equal(wrongExpectedTenant.authentic, true, "an authentic envelope can still violate an expected-tenant constraint");
assert.equal(wrongExpectedTenant.valid, false);
assert.ok(wrongExpectedTenant.diagnostics.some(item => item.code === "binding.unexpected-tenant"));

const futureEnvelope = createSignedTenantSnapshotEnvelope(sourceSnapshot, {
  privateKey: signingKey.privateKey,
  recomputeContentHash: true,
  signedAt: "2026-07-17T11:00:00.000Z"
});
const futureResult = verifySignedTenantSnapshotEnvelope(futureEnvelope, {
  trustedKeys,
  now: verificationNow,
  maxFutureSkewMs: 0
});
assert.equal(futureResult.authentic, true);
assert.equal(futureResult.valid, false);
assert.ok(futureResult.diagnostics.some(item => item.code === "signature.signed-in-future"));

const staleResult = verifySignedTenantSnapshotEnvelope(envelope, {
  trustedKeys,
  now: verificationNow,
  maxAgeMs: 1
});
assert.equal(staleResult.authentic, true);
assert.equal(staleResult.valid, false);
assert.ok(staleResult.diagnostics.some(item => item.code === "signature.too-old"));

const embeddedKey = structuredClone(envelope);
embeddedKey.signature.publicKey = signingKey.publicKeyPem;
const embeddedKeyResult = verifySignedTenantSnapshotEnvelope(embeddedKey, { trustedKeys, now: verificationNow });
assert.equal(embeddedKeyResult.valid, false);
assert.ok(embeddedKeyResult.diagnostics.some(item => item.code === "schema.additionalProperties" && item.path === "/signature/publicKey"));

const partialSnapshot = structuredClone(sourceSnapshot);
partialSnapshot.status = "partial";
assert.throws(
  () => createSignedTenantSnapshotEnvelope(partialSnapshot, {
    privateKey: signingKey.privateKey,
    recomputeContentHash: true,
    signedAt
  }),
  error => error instanceof SignedTenantSnapshotError && error.code === "snapshot.non-authoritative"
);
const signedPartial = createSignedTenantSnapshotEnvelope(partialSnapshot, {
  privateKey: signingKey.privateKey,
  recomputeContentHash: true,
  signedAt,
  requireAuthoritative: false
});
const partialDefaultVerification = verifySignedTenantSnapshotEnvelope(signedPartial, {
  trustedKeys,
  now: verificationNow
});
assert.equal(partialDefaultVerification.authentic, true);
assert.equal(partialDefaultVerification.valid, false);
assert.ok(partialDefaultVerification.diagnostics.some(item => item.code === "snapshot.non-authoritative"));
const partialEvidenceVerification = verifySignedTenantSnapshotEnvelope(signedPartial, {
  trustedKeys,
  now: verificationNow,
  requireAuthoritative: false
});
assert.equal(partialEvidenceVerification.valid, true, "explicit evidence-only verification may accept an authentic partial snapshot");
assert.equal(partialEvidenceVerification.authoritative, false);

console.log("signed tenant snapshot tests ok");

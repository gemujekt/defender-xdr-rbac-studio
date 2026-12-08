import assert from "node:assert/strict";

import { generateEd25519SigningKeyPair } from "../src/infrastructure/integrity/ed25519-key-material.mjs";
import { computeEvidenceBundleHash } from "../src/infrastructure/integrity/evidence-bundle.mjs";
import { validateSignedEvidenceBundleEnvelopeSchema } from "../src/infrastructure/integrity/evidence-bundle-schema-validation.mjs";
import {
  createSignedEvidenceBundleEnvelope,
  SIGNED_EVIDENCE_BUNDLE_KIND,
  SignedEvidenceBundleError,
  verifySignedEvidenceBundleEnvelope
} from "../src/infrastructure/integrity/signed-evidence-bundle-envelope.mjs";
import {
  buildFixtureEvidenceBundle,
  evidenceProject,
  evidenceTrust
} from "./evidence-bundle-fixture-data.mjs";

const bundle = buildFixtureEvidenceBundle();
const signingKey = generateEd25519SigningKeyPair();
const wrongKey = generateEd25519SigningKeyPair();
const signedAt = "2026-07-19T12:06:00.000Z";
const now = Date.parse("2026-07-19T12:07:00.000Z");

assert.throws(
  () => createSignedEvidenceBundleEnvelope(bundle, { privateKey: signingKey.privateKey }),
  error => error instanceof SignedEvidenceBundleError && error.code === "signature.signed-at-required"
);
assert.throws(
  () => createSignedEvidenceBundleEnvelope(bundle, {
    privateKey: signingKey.privateKey,
    signedAt: "2026-07-19T12:04:59.999Z"
  }),
  error => error instanceof SignedEvidenceBundleError && error.code === "signature.signed-before-generation"
);
assert.throws(
  () => createSignedEvidenceBundleEnvelope(bundle, {
    privateKey: signingKey.privateKey,
    keyId: wrongKey.keyId,
    signedAt
  }),
  error => error instanceof SignedEvidenceBundleError && error.code === "signature.key-id-mismatch"
);
const invalidBundle = structuredClone(bundle);
invalidBundle.summary.findingCount = 999;
assert.throws(
  () => createSignedEvidenceBundleEnvelope(invalidBundle, { privateKey: signingKey.privateKey, signedAt }),
  error => error instanceof SignedEvidenceBundleError && error.code === "bundle.invalid"
);

const envelope = createSignedEvidenceBundleEnvelope(bundle, {
  privateKey: signingKey.privateKey,
  signedAt
});
assert.equal(envelope.kind, SIGNED_EVIDENCE_BUNDLE_KIND);
assert.equal(envelope.tenantId, bundle.tenant.id);
assert.equal(envelope.projectId, bundle.project.id);
assert.equal(envelope.bundleHash, computeEvidenceBundleHash(bundle));
assert.equal(envelope.signature.keyId, signingKey.keyId);
assert.equal(envelope.signature.value.length, 86);
assert.equal(Object.hasOwn(envelope.signature, "publicKey"), false);
assert.equal(JSON.stringify(envelope).includes("PRIVATE KEY"), false);
assert.equal(validateSignedEvidenceBundleEnvelopeSchema(envelope).valid, true);

const repeated = createSignedEvidenceBundleEnvelope(structuredClone(bundle), {
  privateKey: signingKey.privateKey,
  signedAt
});
assert.equal(repeated.signature.value, envelope.signature.value, "Ed25519 signature must be deterministic for canonical input");

const trustedKeys = new Map([[signingKey.keyId, signingKey.publicKey]]);
const verified = verifySignedEvidenceBundleEnvelope(envelope, {
  trustedKeys,
  project: evidenceProject,
  trust: evidenceTrust,
  expectedTenantId: bundle.tenant.id,
  expectedProjectId: bundle.project.id,
  now
});
assert.equal(verified.valid, true);
assert.equal(verified.authentic, true);
assert.equal(verified.trusted, true);
assert.equal(verified.bundleHashValid, true);
assert.equal(verified.bundleValid, true);
assert.equal(verified.projectHashValid, true);
assert.equal(verified.trustHashValid, true);
assert.equal(verified.sourceBindingsVerified, true);
assert.deepEqual(verified.diagnostics, []);

const signatureOnly = verifySignedEvidenceBundleEnvelope(envelope, { trustedKeys, now });
assert.equal(signatureOnly.valid, true);
assert.equal(signatureOnly.projectHashValid, null, "source binding is unassessed without external project evidence");
assert.equal(signatureOnly.trustHashValid, null, "source binding is unassessed without external trust evidence");
assert.equal(signatureOnly.sourceBindingsVerified, false);

const untrusted = verifySignedEvidenceBundleEnvelope(envelope, { trustedKeys: new Map(), now });
assert.equal(untrusted.valid, false);
assert.equal(untrusted.authentic, false);
assert.equal(untrusted.trusted, false);
assert.ok(untrusted.diagnostics.some(item => item.code === "trust.key-not-found"));

const resolverFailure = verifySignedEvidenceBundleEnvelope(envelope, {
  resolveTrustedKey: () => { throw new Error("trust store unavailable"); },
  now
});
assert.equal(resolverFailure.valid, false);
assert.deepEqual(
  resolverFailure.diagnostics.filter(item => item.phase === "trust").map(item => item.code),
  ["trust.key-resolution-failed"]
);

const wrongTrust = verifySignedEvidenceBundleEnvelope(envelope, {
  trustedKeys: new Map([[envelope.signature.keyId, wrongKey.publicKey]]),
  now
});
assert.equal(wrongTrust.valid, false);
assert.equal(wrongTrust.trusted, false);
assert.ok(wrongTrust.diagnostics.some(item => item.code === "trust.key-id-mismatch"));

const tampered = structuredClone(envelope);
tampered.bundle.findings[0].message = "Tampered after signing";
const tamperedResult = verifySignedEvidenceBundleEnvelope(tampered, { trustedKeys, now });
assert.equal(tamperedResult.valid, false);
assert.equal(tamperedResult.bundleHashValid, false);
assert.equal(tamperedResult.authentic, false);
assert.ok(tamperedResult.diagnostics.some(item => item.code === "content-hash.mismatch"));
assert.ok(tamperedResult.diagnostics.some(item => item.code === "signature.invalid"));

const headerTamper = structuredClone(envelope);
headerTamper.tenantId = "22222222-2222-4222-8222-222222222222";
const headerTamperResult = verifySignedEvidenceBundleEnvelope(headerTamper, { trustedKeys, now });
assert.equal(headerTamperResult.valid, false);
assert.equal(headerTamperResult.authentic, false);
assert.ok(headerTamperResult.diagnostics.some(item => item.code === "binding.tenant-mismatch"));

const changedProject = structuredClone(evidenceProject);
changedProject.meta.tenantName = "Changed";
const externalMismatch = verifySignedEvidenceBundleEnvelope(envelope, {
  trustedKeys,
  project: changedProject,
  trust: evidenceTrust,
  now
});
assert.equal(externalMismatch.valid, false);
assert.equal(externalMismatch.authentic, true, "authentic declaration remains distinguishable from a source-binding mismatch");
assert.equal(externalMismatch.projectHashValid, false);

const stale = verifySignedEvidenceBundleEnvelope(envelope, {
  trustedKeys,
  now: Date.parse("2026-07-19T13:06:00.001Z"),
  maxAgeMs: 60 * 60 * 1000
});
assert.equal(stale.valid, false);
assert.ok(stale.diagnostics.some(item => item.code === "signature.too-old"));

const malformed = structuredClone(envelope);
malformed.signature.value = "invalid";
const malformedResult = verifySignedEvidenceBundleEnvelope(malformed, { trustedKeys, now });
assert.equal(malformedResult.valid, false);
assert.equal(malformedResult.schema.valid, false);

console.log("signed evidence bundle integrity tests ok");

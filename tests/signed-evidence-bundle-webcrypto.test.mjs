import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";

import { generateEd25519SigningKeyPair } from "../src/infrastructure/integrity/ed25519-key-material.mjs";
import { validateSignedEvidenceBundleEnvelopeSchema } from "../src/infrastructure/integrity/evidence-bundle-schema-validation.mjs";
import { createSignedEvidenceBundleEnvelope } from "../src/infrastructure/integrity/signed-evidence-bundle-envelope.mjs";
import {
  createSignedEvidenceVerificationReceiptId,
  signedEvidenceVerificationReceiptFingerprint
} from "../src/domain/signed-evidence-bundle.mjs";
import { createSignedEvidenceBundleWebCryptoVerifier } from "../src/infrastructure/integrity/signed-evidence-bundle-webcrypto.mjs";
import {
  buildFixtureEvidenceBundle,
  evidenceProject,
  evidenceTrust
} from "./evidence-bundle-fixture-data.mjs";

const verify = createSignedEvidenceBundleWebCryptoVerifier({
  validateEnvelopeSchema: validateSignedEvidenceBundleEnvelopeSchema
});
const signingKey = generateEd25519SigningKeyPair();
const wrongKey = generateEd25519SigningKeyPair();
const bundle = buildFixtureEvidenceBundle();
const envelope = createSignedEvidenceBundleEnvelope(bundle, {
  privateKey: signingKey.privateKey,
  signedAt: "2026-07-19T12:06:00.000Z"
});
const baseOptions = {
  cryptoProvider: webcrypto,
  publicKey: signingKey.publicKeyPem,
  project: evidenceProject,
  currentProject: evidenceProject,
  trust: evidenceTrust,
  expectedTenantId: bundle.tenant.id,
  expectedProjectId: bundle.project.id,
  now: Date.parse("2026-07-19T12:07:00.000Z")
};

const verified = await verify(structuredClone(envelope), baseOptions);
assert.equal(verified.valid, true);
assert.equal(verified.authentic, true);
assert.equal(verified.trusted, true);
assert.equal(verified.bundleHashValid, true);
assert.equal(verified.bundleValid, true);
assert.equal(verified.projectHashValid, true);
assert.equal(verified.trustHashValid, true);
assert.equal(verified.sourceBindingsVerified, true);
assert.equal(verified.currentProjectMatch, true);
assert.match(verified.reviewStateHash, /^sha256:[a-f0-9]{64}$/u);
assert.equal(verified.currentReviewStateHash, verified.reviewStateHash);
assert.deepEqual(verified.diagnostics, []);

const tampered = structuredClone(envelope);
tampered.bundle.findings[0].message = "Tampered after signing";
const tamperedResult = await verify(tampered, baseOptions);
assert.equal(tamperedResult.valid, false);
assert.equal(tamperedResult.authentic, false);
assert.equal(tamperedResult.bundleHashValid, false);
assert.ok(tamperedResult.diagnostics.some(item => item.code === "content-hash.mismatch"));
assert.ok(tamperedResult.diagnostics.some(item => item.code === "signature.invalid"));

const wrongKeyResult = await verify(envelope, { ...baseOptions, publicKey: wrongKey.publicKeyPem });
assert.equal(wrongKeyResult.valid, false);
assert.equal(wrongKeyResult.authentic, false);
assert.equal(wrongKeyResult.trusted, false);
assert.ok(wrongKeyResult.diagnostics.some(item => item.code === "trust.key-id-mismatch"));

const wrongProject = structuredClone(evidenceProject);
wrongProject.meta.tenantName = "Changed after export";
const wrongProjectResult = await verify(envelope, { ...baseOptions, project: wrongProject });
assert.equal(wrongProjectResult.valid, false);
assert.equal(wrongProjectResult.authentic, true, "source mismatch must remain distinguishable from signature authenticity");
assert.equal(wrongProjectResult.projectHashValid, false);
assert.equal(wrongProjectResult.sourceBindingsVerified, false);
assert.ok(wrongProjectResult.diagnostics.some(item => item.code === "binding.project-hash-mismatch"));

const changedCurrentProject = structuredClone(evidenceProject);
changedCurrentProject.roles[0].assignments[0].principalIds = [];
changedCurrentProject.meta.updatedAt = evidenceProject.meta.updatedAt;
const changedCurrentResult = await verify(envelope, { ...baseOptions, currentProject: changedCurrentProject });
assert.equal(changedCurrentResult.valid, false, "semantic drift must fail even when meta.updatedAt is unchanged or forged");
assert.equal(changedCurrentResult.authentic, true);
assert.equal(changedCurrentResult.sourceBindingsVerified, true);
assert.equal(changedCurrentResult.currentProjectMatch, false);
assert.notEqual(changedCurrentResult.currentReviewStateHash, changedCurrentResult.reviewStateHash);
assert.ok(changedCurrentResult.diagnostics.some(item => item.code === "binding.current-review-state-mismatch"));

const futureContractProject = structuredClone(evidenceProject);
futureContractProject.xFutureAccessContract = { denyUnknownScopes: true };
const futureContractResult = await verify(envelope, { ...baseOptions, currentProject: futureContractProject });
assert.equal(futureContractResult.valid, false, "unknown future semantic top-level fields must conservatively stale the review subject");
assert.equal(futureContractResult.currentProjectMatch, false);

const receiptIdentity = createSignedEvidenceVerificationReceiptId(envelope.bundleHash, envelope.signature.keyId);
assert.equal(receiptIdentity, `${envelope.bundleHash}:${envelope.signature.keyId}`);
const receiptRecord = { id: receiptIdentity, bundleHash: envelope.bundleHash, keyId: envelope.signature.keyId, reviewStateHash: verified.reviewStateHash };
const receiptFingerprint = signedEvidenceVerificationReceiptFingerprint(receiptRecord);
assert.equal(signedEvidenceVerificationReceiptFingerprint({ ...receiptRecord }), receiptFingerprint);
assert.notEqual(signedEvidenceVerificationReceiptFingerprint({ ...receiptRecord, signedAt: envelope.signedAt }), receiptFingerprint, "every persisted receipt field must participate in the session proof");

const wrongTrust = structuredClone(evidenceTrust);
wrongTrust.authority.authoritative = false;
const wrongTrustResult = await verify(envelope, { ...baseOptions, trust: wrongTrust });
assert.equal(wrongTrustResult.valid, false);
assert.equal(wrongTrustResult.trustHashValid, false);
assert.ok(wrongTrustResult.diagnostics.some(item => item.code === "binding.trust-hash-mismatch"));

const missingSources = await verify(envelope, {
  cryptoProvider: webcrypto,
  publicKey: signingKey.publicKeyPem,
  now: baseOptions.now
});
assert.equal(missingSources.valid, false, "browser review completion requires both external source documents");
assert.equal(missingSources.projectHashValid, null);
assert.equal(missingSources.trustHashValid, null);
assert.deepEqual(
  missingSources.diagnostics.filter(item => item.code.endsWith("source-required") || item.code === "binding.current-project-required").map(item => item.code).sort(),
  ["binding.current-project-required", "binding.project-source-required", "binding.trust-source-required"]
);

const unexpectedEnvelopeMember = structuredClone(envelope);
unexpectedEnvelopeMember.publicKey = signingKey.publicKeyPem;
const unexpectedResult = await verify(unexpectedEnvelopeMember, baseOptions);
assert.equal(unexpectedResult.valid, false, "closed envelope schema must reject self-asserted key material");
assert.equal(unexpectedResult.schema.valid, false);

await assert.rejects(
  () => verify(envelope, { ...baseOptions, cryptoProvider: {} }),
  error => error?.code === "evidence-signature.webcrypto-unavailable"
);

console.log("signed evidence bundle WebCrypto verification tests ok");

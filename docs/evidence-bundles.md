# Evidence bundle (Evidence Bundle 1.0.0)

Updated: 14 December 2026

Current evidence status and boundaries:
[`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`](STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md)

The evidence bundle (technical name: Evidence Bundle) is a versioned, presentation-neutral review report. It bundles tenant and project identity, evidence quality (technical: Evidence Health), findings, the associated finding reviews and, optionally, a scenario diff. It is explicitly **not a tenant snapshot**, not a restore source and not proof that a change was applied in Microsoft Defender.

## Evidence bundle in the browser

The browser app offers the export as a local ZIP **evidence bundle** in **Data import and output** and **Versions and audit log**. Web Crypto computes the domain-separated RFC 8785 / SHA-256 bindings compatibly with the Node implementation. The archive contains:

- `evidence-bundle.json`: the deliberately unsigned report,
- `source-project.json`: exactly the project whose hash is bound in the bundle,
- `source-trust.json`: exactly the trust source whose hash is bound in the bundle,
- `README.txt`: instructions for signing, verification and security.

This makes the originals needed for external source verification transportable without embedding them in the report itself. An open draft can additionally be documented as a scenario diff against its baseline. The browser app holds no private key and therefore labels the export unambiguously as **unsigned**; signing and verification then take place outside the browser with the reference CLI.

## Secure browser return path

After `evidence:sign`, **Versions and audit log** can classify the completion locally again. The user explicitly selects four files:

- the signed evidence envelope,
- the Ed25519 SPKI public key obtained through an independent channel,
- the exactly bound `source-project.json`,
- the exactly bound `source-trust.json`.

The app reads no private keys and has no remote or tenant write connection for this flow. JSON is read with duplicate-key detection and size limits. The bundled, exact JSON schema validator and the domain semantics check the contract; WebCrypto then verifies Ed25519, the key ID fingerprint derived from the external SPKI, the canonical bundle hash, tenant/project identity, time limits and both domain-separated source bindings. A private key PEM, a wrong key, a tampered envelope, a wrong source, an unknown contract or missing WebCrypto capability ends fail-closed.

In addition, the signed source project must belong to the currently **saved business state**. For this, a domain-separated `defender-rbac-evidence-review-state/v1` hash is formed. By default it contains the complete normalized project, including unknown future top-level fields, and removes only clearly non-business or self-referential values: the receipt list, local audit, navigation/settings, appearance and `meta.createdAt`/`meta.updatedAt`. Roles, assignments, principals, device scopes and scopes, workloads, packs, finding reviews, sync/trust, Graph evidence and future business extensions remain included. Saving the verification note therefore does not itself make the state just confirmed outdated; any relevant change does, even with an unchanged or tampered `meta.updatedAt`.

A success is logged locally as a minimal, optimistic project revision: bundle/source/review-state hashes, key ID, signing/verification time and summary, but neither public nor private key. This note and the local audit log are themselves modifiable and **not a cryptographic trust anchor**. Only the current runtime session additionally holds a non-persisted fingerprint of the fully generated receipt. Therefore:

- directly after the real four-file WebCrypto check: workflow and plan gate `Signature confirmed`,
- after a reload with an unchanged business state: `Re-check required`,
- after a business change: `Evidence outdated`.

An imported or tampered receipt can thus never produce a green signature status on its own. Without a pinned external trust store and a renewed full check, automatic re-verification after a reload is explicitly not claimed.

The bundle includes community findings and built-in review findings with a stable ID, structured evidence and an explicit `origin`. Matching finding reviews stay assigned through the finding ID and carry review status, owner, decision, evidence, exception expiry, re-review and the chronological attestation sequence. The browser app shows both kinds of finding in the same origin-transparent working list and opens the same detail/review path for both; the origin is neither unified nor obscured in the process.

`tests/e2e/evidence-bundle-export.spec.mjs` validates the real browser download in two cases: the saved state and an open draft with a scenario diff. It checks the four ZIP entries, CRCs, the signature boundary and both externally recomputed source bindings. `tests/e2e/assurance-workflow.spec.mjs` additionally demonstrates the shared built-in/community working list and a review attestation that is visible in the audit log after a reload. The origin-independent review assignment in the bundle is checked by the evidence bundle contract tests and fixtures.

The Chromium suite covers the evidence bundle download, the complete return path of signed evidence bundles with negative cases, the gated change plan and the snapshot import regression with synthetic data. The results of the most recent run are in [`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`](STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md); they are a technical as-built evidence record and not a statement about external exchange, retention, portal parity or manual acceptance.

## Contracts and API

- `schemas/evidence-bundle.schema.json` describes the unsigned bundle `defender-rbac-evidence-bundle` in version `1.0.0`.
- `schemas/signed-evidence-bundle-envelope.schema.json` describes the separate Ed25519 envelope `defender-rbac-signed-evidence-bundle`.
- `src/domain/evidence-bundle.mjs` provides `buildEvidenceBundle()` and `validateEvidenceBundleSemantics()`. The domain builder receives already computed hashes and reads no clock.
- `src/infrastructure/integrity/evidence-bundle.mjs` provides the public high-level API `createEvidenceBundle()`, `validateEvidenceBundleDocument()`, `verifyEvidenceBundleBindings()` and the hash functions.
- `src/infrastructure/integrity/evidence-bundle-webcrypto.mjs` provides the browser adapter `createEvidenceBundleWebCrypto()` and the WebCrypto hash functions. With identical inputs, the browser and Node builders produce the same serialized bundle.
- `src/infrastructure/integrity/signed-evidence-bundle-envelope.mjs` provides `createSignedEvidenceBundleEnvelope()` and `verifySignedEvidenceBundleEnvelope()`.
- `src/infrastructure/integrity/signed-evidence-bundle-webcrypto.mjs` provides the injectable, schema-validated browser verifier, the fail-closed review-state projection and the domain-separated business-state hash. The browser facade wires it exclusively to the exact schema validator generated at build time.

A minimal creation pattern:

```js
import { createEvidenceBundle } from "./src/infrastructure/integrity/evidence-bundle.mjs";
import { createSignedEvidenceBundleEnvelope } from "./src/infrastructure/integrity/signed-evidence-bundle-envelope.mjs";

const bundle = createEvidenceBundle({
  generatedAt: "2026-07-19T12:05:00.000Z",
  tenant: { id: tenantId, displayName: tenantName },
  projectIdentity: { id: projectId, name: projectName, schemaVersion: project.schemaVersion },
  project,
  trust: importTrustAssessment,
  evidenceHealth,
  findings,
  reviews,
  scenarioDiff
});

const envelope = createSignedEvidenceBundleEnvelope(bundle, {
  privateKey,
  signedAt: "2026-07-19T12:06:00.000Z"
});
```

## Reference CLI

The reference CLI remains separate from the snapshot and restore tools. `evidence:create` expects exactly the object for `createEvidenceBundle()` as input; project and trust are bound only through their domain-separated hashes and not copied into the report.

```bash
npm run evidence:create -- \
  --input bundle-input.json \
  --output evidence-bundle.json

npm run evidence:keygen -- \
  --private-key evidence-signing-private.pem \
  --public-key evidence-signing-public.pem

npm run evidence:sign -- \
  --input evidence-bundle.json \
  --private-key evidence-signing-private.pem \
  --output evidence-bundle.signed.json \
  --signed-at 2026-07-19T12:06:00.000Z

npm run evidence:verify -- \
  --input evidence-bundle.signed.json \
  --public-key evidence-signing-public.pem \
  --project source-project.json \
  --trust source-trust.json \
  --tenant-id 11111111-1111-4111-8111-111111111111 \
  --project-id project-contoso-baseline \
  --json
```

Verification strictly requires the external source project and the external trust assessment input. Without both successful source bindings, the CLI returns no valid overall status. The key ID can be specified with `--key-id` from an externally maintained trust store; otherwise it is derived from the explicitly supplied public key. A key from the envelope is never accepted as a trust anchor.

For an evidence bundle generated in the browser, `evidence-bundle.json`, `source-project.json` and `source-trust.json` from the ZIP are used directly as `--input`, `--project` and `--trust`. The tenant and project IDs must match the identities in the bundle. A successful check reports “VALID · authentic · trusted key · sources bound”. The private key belongs neither in the ZIP nor in the repository; the public key is distributed through an independent trust channel.

File outputs are published atomically through a temporary file in the target directory and are not overwritten by default; an existing output file is a usage error with exit code 2. `--force` is available only for bundle and envelope files, not for keys. Each tool explains its options with `npm run <command> -- --help`. Private keys or embedded evidence are not printed in status and verification output. All JSON inputs reject duplicate object keys, including Unicode-equivalent spellings, before schema or signature checks.

`generatedAt` and `signedAt` must be supplied by the caller. Identical JSON inputs, time values and keys produce byte-identical canonicalizable bundle data and the same Ed25519 signature. The builder sorts findings by severity and stable ID, the six health dimensions by their contract, and known set arrays such as tags and finding observations.

## Source bindings

The bundle deliberately does not embed the complete project and the raw trust assessment input. Instead it contains two RFC 8785 / SHA-256 bindings with domain separation:

- `integrity.projectHash`: `defender-rbac-evidence-project/v1`
- `integrity.trustHash`: `defender-rbac-evidence-trust/v1`

`verifyEvidenceBundleBindings(bundle, { project, trust })` recomputes both bindings against externally supplied originals. If a source is missing, the respective result is `null` and not falsely `true`. RFC 8785 sorts object keys but does not change array order; the order in external source documents is therefore part of their binding.

## Signature and trust

The envelope binds bundle, bundle hash, tenant ID, project ID, signing time and key ID in its own signature context. The public key is not accepted as trusted from within the artifact. Verification requires an external trust store through `trustedKeys` or `resolveTrustedKey`.

```js
const result = verifySignedEvidenceBundleEnvelope(envelope, {
  trustedKeys,
  project,
  trust,
  expectedTenantId: tenantId,
  expectedProjectId: projectId,
  now: Date.parse("2026-07-19T12:07:00.000Z")
});
```

`authentic` answers whether the signature cryptographically matches the externally resolved key. `trusted` answers whether its SPKI fingerprint matches the declared key ID. `projectHashValid` and `trustHashValid` stay `null` without external originals; only when both are `true` is `sourceBindingsVerified` set. A valid signature confirms the origin of the declared bundle data; it neither declares a finding decision to be correct on the merits nor evidence quality (technical: Evidence Health) to be current.

The WebCrypto return path is deliberately stricter than a pure artifact check: `project`, `trust` and `currentProject` are mandatory. `valid:true` is impossible without both source bindings and a match of the current review-state hash. The public key never comes from the envelope; its organizational trustworthiness must still be assessed through the independent distribution channel.

## MVP limits

- The signed envelope is authenticated but not encrypted. The bundle, findings, subjects, reviews and attestations can contain personal or organizational data and need suitable access control and a retention rule.
- The bundle generated by the browser is initially unsigned. Only the separately generated Ed25519 envelope provides a cryptographic proof of origin; the ZIP alone does not.
- The locally persisted verification note is not a signed receipt. After a reload, a real four-file re-verification is required, even if its business-state hash still matches. A permanently green status requires an externally pinned trust store and a renewed full check, which this offline MVP does not have.
- The schema and semantics check verifies the embedded health report. An independent recomputation of evidence quality (technical: Evidence Health) additionally requires the original trust input, the same policy and the same evaluation time.
- A maximum of 5,000 findings is supported. Finding reviews keep their chronological attestation/audit order. The scenario diff is optional and limited to at most 100,000 changes.
- The envelope authorizes no writes, contains no apply operation and cannot be used as a Defender RBAC restore artifact.
- Only contract `1.0.0`, RFC 8785, SHA-256 and Ed25519 are permitted. Unknown contract or algorithm versions are rejected fail-closed.

The reference fixture is at `fixtures/evidence-bundles/valid/community-policy-review.json` and contains one policy finding with a linked review, one built-in finding and one scenario diff.

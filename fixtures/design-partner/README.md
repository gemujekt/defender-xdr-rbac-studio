# Synthetic design partner study fixtures

This directory contains only deterministic, synthetic starting data for the
technical preflight of the design partner protocol. The files are neither real
tenant exports nor observations, assessments or success evidence of a test
participant. A green fixture test must therefore never be reported as a passed
design partner round, usability evidence or manual accessibility review.

`generated/manifest.json` binds each artifact with SHA-256 and the complete set
with a separate set hash. All JSON files are written as RFC 8785 canonical JSON
followed by exactly one trailing LF byte. As a result, two generations from the
same source state are byte-identical.

## S1–S7

| Setup | Artifact | Binding purpose |
| --- | --- | --- |
| S1 | `S1-reference-analysis.project.json` | Small reference project with explainable built-in and community findings; no previous reviews. |
| S2 | `S2-partial-import.snapshot.json` | Valid partial snapshot without deletion authority; derived canonically from the existing synthetic snapshot corpus. |
| S3 | `S3-recovery.setup.json` | Moderator instruction for reproducibly preparing a damaged head with intact A/B revisions. |
| S4 | `S4-migration.project.json` | Observed Entra source role without a local target role; plan-only and without a tenant write path. |
| S5 | `S5-finding-review.project.json` | One built-in and one community finding with stable IDs and open, not yet attested review records. |
| S6 | `S6-evidence-continuity.setup.json` | Continuity contract: in the final run, S6 must be the follow-up state of S5 that the participant produced themselves. |
| S7 | `S7-scale.project.json` | 20,000 principals, 2,000 device groups, complete assignment/ACL sets and collision-safe scope references. |

S3 and S6 are deliberately descriptors instead of simulated project results.
In particular, the S6 descriptor must not replace a participant-produced S5
follow-up state in the final 15-minute run. A separate S6 preset is permitted
only for a pilot, re-test or accessibility matrix and must stay labeled as such.

For S2, the static corpus marker in `contentHash` is deliberately replaced by
the RFC 8785 / SHA-256 hash of the exact study artifact. The manifest
additionally binds the path, byte count and raw hash of the unchanged source
fixture. This keeps the derivation traceable, while browser and CLI accept the
S2 input in the same integrity chain as valid, but still partial and
non-authoritative evidence.

S7 contains the deliberate name/external-ID collision
`/DeviceGroup/synthetic-collision`. The device group key
`group:device-group-scale-0001` and the exact scope key
`exact:/DeviceGroup/synthetic-collision` must stay separate. In addition,
`deviceScopes`, `deviceScopeRefs`, `scopeRefs` and `rawAppScopeIds` are
populated with synthetic provenance.

## Generate and verify

From the repository root:

```bash
node scripts/build-design-partner-fixtures.mjs
node scripts/build-design-partner-fixtures.mjs --check
```

For an isolated technical comparison, a separate target can be specified:

```bash
node scripts/build-design-partner-fixtures.mjs \
  --output-directory /tmp/design-partner-fixtures
```

The generator refuses the filesystem root and the repository root as targets,
as well as directories with unknown entries. `--check` writes nothing; it
compares all eight files byte for byte with a fresh in-memory generation and
additionally checks project/snapshot schema, semantics, artifact hashes and the
set hash.

## Hash binding

The manifest values `fixtures.S1.sha256` through `fixtures.S7.sha256` are each
the SHA-256 over the exact artifact bytes including the final LF. The
`setSha256` is the SHA-256 over an RFC 8785 canonical binding of set identity,
version, fixed time, S2 source provenance, and the file name, contract, byte
count and hash of every S1–S7 artifact. The manifest file itself is not part of
this set hash because the dependency would otherwise be circular.

`validationRunBinding` contains the eight hash values to copy directly into a
private run manifest. These hashes freeze only the input. Times, scores,
participant data and evidence references arise exclusively in a round that was
actually conducted and documented separately, and do not belong in this public
fixture package.

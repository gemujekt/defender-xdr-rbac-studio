# Tenant snapshot fixture corpus

This corpus defines representative inputs for schema validation, semantic
validation, canonicalization, and provider-contract drift handling. Every JSON
file is a complete import input; fixtures do not inherit from one another.

`manifest.json` is the machine-readable index. Its expected outcomes deliberately
separate five concerns:

- `schema`: validation against `schemas/tenant-snapshot.schema.json`.
- `semantic`: cross-record and state invariants that JSON Schema cannot express.
- `authority` and `authoritativeCollections`: whether the input may advance a
  collection baseline or imply deletions, and exactly which collections qualify.
- `contract`: compatibility of the embedded Microsoft Graph payload with the
  pinned provider contract.
- `migration`: legacy-only expectation for conversion into the current snapshot
  contract before validation and import.

## Directory layout

- `valid/`: schema- and semantics-valid snapshots, including a non-authoritative
  partial run, canonicalization pairs, and provider payload shapes adapted from
  current Microsoft documentation.
- `invalid-schema/`: one isolated JSON-Schema violation per fixture.
- `invalid-semantic/`: structurally valid documents that violate state,
  provenance, uniqueness, or cross-reference rules.
- `contract-drift/`: provider payloads that exercise additive and breaking
  Microsoft contract changes. Breaking changes can intentionally fail the typed
  payload portion of the snapshot schema and must be quarantined as contract
  drift rather than interpreted as tenant deletion.
- `legacy/`: inputs in an older template shape (schema version `1.1.0`, no
  discriminator) that intentionally do not satisfy the current schema and must
  pass through a fail-closed migration step.

## Collection authority

Authority is collection-scoped, never implied for the entire `data` object.
`requiredCollections` names the collections a snapshot promises to cover, while
each `sources[].collections` entry records what that source attempted to collect.
Only a complete read-only source can make one of its declared collections
authoritative. The manifest's `authoritativeCollections` expectation therefore
contains only covered required collections; an empty but fully collected array is
authoritative, while a missing or partial collection is not.

The Defender source fixtures declare the three Unified-RBAC collections together:
role definitions, role assignments, and custom app scopes. Entra source fixtures
declare only `principals`, because that is the only Entra collection represented
by those examples. Empty unrelated arrays satisfy the stable envelope shape but
do not gain authority merely by being present.

Complete source coverage is also gated by the exported, versioned source
contract. `sources[].apiVersion` and `sources[].endpoint` are collector
attestations: they must match the allowlisted source-kind/collection combination
before an empty collection can imply deletion. This metadata does not record or
prove an HTTP method. Relative Microsoft Graph paths and absolute
`https://graph.microsoft.com/{version}/...` URLs normalize to the same contract
path; foreign origins, queries/fragments, encoded path manipulation, unsupported
versions, and collection/path mismatches fail closed. `portal-evidence` remains
non-authoritative regardless of its declared coverage.

## Producer provenance

Every current-contract snapshot must carry a top-level `producer` with a stable
collector `name`, its deployed `release`, and the `normalizerVersion` that mapped
provider payloads into this envelope. This provenance is required independently
of the tenant and source-run metadata so that interpretation changes can be
distinguished from tenant drift. The current fixtures use a deterministic test
collector identity.

The raw legacy fixture intentionally has no `producer`, matching the older
template shape. Its review-only migration supplies a neutral legacy producer and
`normalizerVersion: legacy-snapshot-1.1@1`; that synthesized provenance must never
make the migrated snapshot authoritative.

## Canonicalization expectations

`valid/complete-canonical.json` and
`valid/complete-reordered-set-arrays.json` intentionally describe the same tenant
state. A semantic canonicalizer must sort set-like arrays such as
`allowedResourceActions`, `principalIds`, and `appScopeIds`, so both inputs produce
the same semantic state hash. Raw/wire hashes may differ.

Unknown properties inside a provider `payload` must be preserved in raw evidence.
The only exception are service principals, which both collectors reduce to a fixed
field list.
An additive field is not a reason to discard an otherwise valid snapshot. Unknown
resource actions are likewise preserved and surfaced for review rather than
silently removed.

`valid/microsoft-docs-defender-shapes.json` adapts the documented Defender list
responses for role definitions, role assignments and custom app scopes into
the snapshot envelope. The custom scopes carry type and ID separately
(`"type": "DeviceGroups", "id": "00567"`), while the assignments name them as
`/DeviceGroup/00567` and `/UserGroupId/00123`. In particular, the Defender role example does not contain
`isBuiltIn`, so the contract treats that field as typed when present but not as a
required wire property. The fixture contains no tenant export or production data.
Source shapes: [Defender role definitions](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roledefinitions?view=graph-rest-beta),
[Defender role assignments](https://learn.microsoft.com/en-us/graph/api/rbacapplicationmultiple-list-roleassignments?view=graph-rest-beta),
[Defender custom app scopes](https://learn.microsoft.com/en-us/graph/api/unifiedrbacapplicationmultiple-list-customappscopes?view=graph-rest-beta).

Every current-contract fixture contains a syntactically valid `contentHash` value.
In the corpus it is a deterministic test marker: schema validation checks the
`sha256:<64 lowercase hex characters>` representation, while integrity and CLI
tests explicitly recompute RFC-8785/SHA-256 before signing. Static signed fixtures
and private test keys are deliberately not committed; signature tests generate
ephemeral Ed25519 key pairs in an isolated temporary directory. The legacy fixture
retains a placeholder hash so migration cannot accidentally bypass
the explicit hash-upgrade step.

## Partial-state expectations

`valid/partial-next-link-failure.json` is valid evidence but is not authoritative.
The failed page is represented by the snapshot/source statuses and structured
source error because the snapshot envelope never stores an unresolved
`@odata.nextLink`. In contrast,
`invalid-semantic/complete-with-partial-source.json` claims a complete snapshot
despite the same unfinished collection and must be rejected semantically.

## Legacy migration expectation

`legacy/legacy-1.1-template.json` represents an older template shape:
it has no discriminator, uses schema version `1.1.0`, lacks explicit
collection coverage, and carries a placeholder hash. It is invalid against
the current schema by design. The combined validator first runs the explicit
`legacy-template-to-1.0-review-only` migration and then validates the migrated
document, so the manifest's `schema: valid` expectation refers to that migrated
result. Migration must produce a `1.0.0` snapshot that is semantically valid but
non-authoritative; inferred legacy coverage must never silently authorize
deletions or advance a last-complete collection baseline.

## Test guidance

Tests should enumerate `manifest.json`, assert the expected layer outcome and
exact `authoritativeCollections`, and ensure a fixture that fails one layer is not
accidentally treated as an authoritative empty state. Schema-invalid fixtures may
fail before semantic or contract validation; those later outcomes are therefore
marked `not-run`. A fixture with `expected.migration` is migrated first; its
schema, semantic, and authority expectations apply to the migrated document.

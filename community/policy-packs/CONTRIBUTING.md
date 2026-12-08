# Contributing to community policy packs

## Prepare a contribution

1. Add a new JSON file under `packs/` or change an existing file with a matching SemVer bump.
2. Use only existing targets and data paths. A rule must be justifiable with minimal synthetic evidence; production tenant data belongs neither in a pack nor in a test.
3. Finding text and recommendation must separate observable evidence from interpretation. No rule may trigger a deletion, a Microsoft write or an automatic remediation.
4. Run the JSON schema, domain, publication and starter kit verifiers locally.
5. In the review, explain for every rule at least its purpose, expected matches, expected non-matches, false-positive risk and version decision.

## ID and publisher rules

- The pack ID starts with a stable namespace that the contributor is responsible for and ends with a descriptive slug. A published ID is neither renamed nor recycled for a different pack.
- New files in this source-controlled starter set use the prefix `community.defender-xdr.` only after maintainer review. This is a repository convention, not a public reservation.
- `publisher.name` names the responsible source. A URL is optional but must use HTTPS. These fields are metadata, not an identity check, signature or maintainer endorsement.
- Rule IDs stay stable across compatible versions. A substantively new check gets a new rule ID.

## Versioning

- **Patch:** editorial metadata of existing rules only; no new rule and no change to evaluation.
- **Minor:** additive rules; existing targets, conditions, severity and evidence paths stay unchanged.
- **Major:** removed rules, changed matching logic, target, severity, evidence contract or unknown extension semantics. Major versions require an explicit upgrade review.
- Published versions are immutable. Changed content under the same version and downgrades are rejected fail-closed.

## Test rules

Every change must update or preserve the following evidence:

- validity against `schemas/community-policy-pack.schema.json` and the domain validator,
- at least one deterministic match and one justified non-match in the synthetic project,
- identical finding IDs regardless of file or object key order,
- preservation of unknown harmless metadata without executing it,
- an upgrade decision that matches the chosen SemVer level.

Run:

```bash
node scripts/verify-community-policy-packs.mjs
node tests/community-policy-pack-starter-kit.test.mjs
```

## Security

- Do not commit tokens, keys, cookies, tenant IDs, UPNs, customer names, internal URLs or real evidence.
- Do not embed fields or payloads for scripts, code, modules, functions or evaluation. Policy packs remain pure data.
- Conditions must stay bounded; the domain limits for rules, expression depth, nodes, pointers and membership lists must not be circumvented.
- A rule must never claim authenticity, completeness, authority or freshness solely from freely set pack metadata.
- Do not post security problems together with sensitive reproduction data in a public contribution. Report them only through the private channel named in the root [`SECURITY.md`](../../SECURITY.md) (GitHub Private Vulnerability Reporting).

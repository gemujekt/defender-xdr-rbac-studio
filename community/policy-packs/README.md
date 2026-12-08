# Community policy pack starter kit

This directory contains three small, code-free starter packs for the JSON schema contract `1.0.0`:

- `identity-least-privilege.json`: direct user identities, unknown provider actions, broad assignment surfaces and privileged Entra roles,
- `device-scope-hygiene.json`: empty access groups, missing membership rules and large device scopes,
- `change-evidence-hygiene.json`: context, completeness, freshness, audit and review hygiene.

The rules are deliberately conservative findings. A finding does not prove a misconfiguration; it requires an object-level review and a traceable decision. Evaluation is local and declarative. Neither JavaScript nor any other foreign code from a pack is executed.

## Trust boundary

`publisher` is only a readable, not cryptographically verified attribution. This starter kit is not a public registry, does not confirm namespace ownership and does not claim a publisher signature. The source, review status and transport integrity of a downloaded pack must be verified outside the pack document.

Source files must not contain tenant data, identities, tokens, keys, confidential URLs or real evidence. Examples and tests use synthetic values only. Fields that suggest executable content are rejected fail-closed by the starter kit verifier, even though the general `1.0.0` schema extensibility preserves unknown, harmless metadata.

## Stable contract

- `kind` is always `defender-rbac-community-policy-pack`.
- `schemaVersion` is exactly `1.0.0` for this starter kit.
- `id` is immutable, lowercase and namespaced: `<publisher-namespace>.<pack-slug>`. The built-in starters use `community.defender-xdr.*`.
- `version` strictly follows Semantic Versioning. Leading zeros and ambiguous versions with the same SemVer precedence are rejected.
- `publisher.name` is required for published source files. An optional `publisher.url` must use HTTPS. A change of the publisher attribution is not an automatic upgrade.
- Rule IDs are stable and unique within a pack. They are not reused for a different substantive meaning.
- Conditions use only the targets, RFC 6901 JSON pointers and operators documented in the schema. Additional fields are never interpreted as executable code.

## Compatibility and upgrades

`assessCommunityPolicyPackUpgrade` from `src/domain/community-policy-pack-compatibility.mjs` returns a deterministic, fail-closed decision:

| Change | Required version | Automatic compatibility |
| --- | --- | --- |
| identical, unchanged content | same version | yes (`same-version`) |
| title, description, message, recommendation or tags | patch | yes |
| new rule without changes to existing rules | minor | yes |
| target, condition, severity or evidence paths changed; rule removed; unknown extension semantics changed | major | no, explicit review |
| downgrade, changed content under the same version, schema/ID/publisher change | not permitted | no |
| pre-release | any | no, explicit review |

A major upgrade can be installed as a file but is never automatically compatible. Opaque extension changes are treated as potentially breaking. Build metadata must not be used to overwrite an immutable published version.

## Verify

From the repository root:

```bash
node scripts/verify-community-policy-packs.mjs
node tests/community-policy-pack-starter-kit.test.mjs
```

The verifier loads every JSON file under `packs/`, checks the JSON schema and the domain contract, the stricter publication contract, code-free fields and an evaluation that is identical on two runs against an exclusively synthetic project.

Contribution, versioning and security rules are in [CONTRIBUTING.md](CONTRIBUTING.md).

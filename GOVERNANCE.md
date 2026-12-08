# Governance

Updated: 14 December 2026 · Model: maintainer-led, currently a sole maintainer

Release-Owners: @gemujekt

## Roles and current state

The project is explicitly run as a one-person project: Patrick Thoma is currently
the sole maintainer, release owner and Code of Conduct moderator. This
concentration is deliberate and recorded in the owner decision record
(`docs/product/community-release-owner-decision-record.md`); it is not meant as a
permanent state: as soon as a second maintainer is admitted, four-eyes approvals
for releases and separate moderation responsibility become mandatory.

## Decision model

- Everyday decisions (bug fixes, documentation, non-breaking changes) are made by
  the maintainer directly through pull requests and commits.
- An RFC is required for: breaking changes to import, snapshot or signature
  contracts, any change to trust, authority, read-only or write-path boundaries,
  license and governance changes, and the addition of new runtime dependencies. An
  RFC is a public issue with the label `rfc`, a comment period of at least 14 days
  and a written decision with reasoning. Security fixes may shorten the period; the
  reasoning is supplied afterwards.
- With several maintainers, consensus applies; if no consensus is reached, a simple
  majority decides, and in a tie the longest-serving maintainer. Conflicts of
  interest lead to recusal from one's own vote.

## Maintainer lifecycle

- Admission: after several substantial merged contributions and demonstrated
  understanding of the security and trust boundaries; the existing maintainers
  decide unanimously.
- Departure: at one's own request at any time; after more than six months of
  inactivity and an unsuccessful contact attempt, the status can be withdrawn.
- Succession and bus factor: if the sole maintainer is demonstrably unreachable for
  more than 90 days, a maintained fork is expressly a legitimate way to continue the
  project; the Apache-2.0 license deliberately allows this.

## Release process

- Releases follow the repository's build-once contract: reproducible artifacts,
  SHA-256 manifests, immutable tags. A tag, once published, is never overwritten.
- Rollback means a new patch release with documented reasoning, never deleting or
  rewriting an existing release.
- Before every public tag, `npm run release:check`, `npm run verify` and the E2E
  suite must be green on exactly the frozen candidate.
- As long as only one maintainer exists, a documented self-approval replaces the
  four-eyes approval; this ends with the admission of a second maintainer.

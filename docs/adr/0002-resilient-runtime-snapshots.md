# ADR 0002: Resilient runtime data states and guided import resolution

- Status: Accepted
- Date: 2026-07-17

## Context

Role, assignment, and scope data come from Microsoft endpoints of varying stability, portal exports, and older project states. A single faulty object or a new schema version must not block the rest of the data that is otherwise usable. At the same time, a published tenant data state must remain immutable.

## Decision

1. Project files are exported in a versioned envelope with producer, release, and schema version. Raw legacy projects remain readable.
2. Import adapters always return a normalized intermediate result with `issues`, `availableCollections`, source metadata, and preserved raw data.
3. Individual invalid records are isolated. The import is aborted only for syntactically unreadable files or a completely unknown format.
4. The import review classifies entities as `added`, `updated`, `unchanged`, `removed`, `conflict`, or `rejected`. Conflicts and foreign major schema versions require an explicit user decision.
5. Only collections that the snapshot explicitly assigns to a complete read-only source, declares as required, checks against the versioned source contract, and validates for schema and semantics are authoritative. `readOnly` is a collector attestation; the HTTP allowlist remains a separate technical barrier. The standalone browser file adapter does not create deletion authority without this shared pipeline. Missing collections and partial snapshots do not delete existing data.
6. A runtime refresh creates a local recovery point before the atomic takeover and sets the operating mode to `snapshot-readonly`.
7. Editing a read-only snapshot creates a local scenario. There is no tenant write path.

## Consequences

- Partial sources remain visible and exportable.
- Older and newer minor versions can be migrated in a controlled way.
- Differing major versions are not silently compatible, but usable areas are not lost.
- The standalone HTML file temporarily contains a runtime copy of the pure contract logic. The later build replaces this duplication with bundled modules.

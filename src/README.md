# Target source structure

The current production browser state lives in `src/presentation/index.template.html`. `npm run build` deterministically generates the root development file, the website copy and the standalone offline file from it. Further splitting proceeds evolutionarily and not as a big-bang rewrite.

```text
src/
  app/                 Bootstrap, routing and composition root
  domain/              Pure RBAC entities, normalization and rules
  application/         Use cases, store, commands and queries
  infrastructure/
    persistence/       Browser, file and later API persistence
    importers/         JSON, CSV and Microsoft Graph adapters
    exporters/         JSON, CSV, XLSX, reports, SVG, PNG and draw.io
    connectors/        Read-only tenant snapshot clients
  presentation/
    components/        Reusable UI components
    views/             Overview, matrix, graph, scopes, Entra, I/O, audit
    styles/            Design tokens, base components and responsive rules
```

## Dependency rule

`domain` knows neither the DOM nor LocalStorage nor Microsoft APIs. `application` depends only on domain contracts. `infrastructure` implements these contracts. `presentation` talks exclusively to application use cases. The composition root wires everything together.

In a later live mode, the browser must never access the tenant directly with an app secret or certificate. It reads only normalized snapshots from its own read API/BFF.

## Contracts already extracted

- `domain/import-review.mjs` classifies new, changed, removed, unchanged, conflicting and isolated entities without a DOM dependency.
- `domain/tenant-snapshot-semantics.mjs` checks identities, references, provenance, set duplicates and a versioned source contract before a schema-valid snapshot receives collection authority.
- `application/apply-import-plan.mjs` applies confirmed changes atomically, preserves local IDs and remaps principal references.
- `application/run-tenant-snapshot-sync.mjs` orchestrates a bounded read-only poll with lease lock, CAS publication, partial preservation, hash and high-water checks, and externally verified optional signature artifacts.
- `domain/tenant-snapshot-drift.mjs` separates functional tenant changes from collector, schema, endpoint and per-entity captured provider payload drift.
- `domain/defender-rbac-restore-planner.mjs` creates a pure dry run for custom Defender roles and assignments; the module contains neither HTTP nor a write executor.
- `infrastructure/importers/project-envelope.mjs` reads current project envelopes and raw legacy projects and creates the versioned export contract.
- `infrastructure/importers/import-schema-validation.mjs` runs the JSON schemas with Ajv Draft 2020-12; `tenant-snapshot-validation.mjs` chains schema and semantics fail-closed.
- `infrastructure/integrity/` implements RFC 8785 canonicalization, SHA-256 content hashes, Ed25519 key fingerprints, and creation and external verification of signed snapshot envelopes.

The modules are the testable reference. The deterministic build verifies that the root, website and offline artifacts are created byte-identically from the same presentation source; functional inline copies are then replaced seam by seam by the modules.

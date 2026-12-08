# ADR 0001: Evolutionary modularization with a standalone HTML release

- Status: Accepted
- Date: 2026-07-17

## Context

The current prototype is a working single HTML file of about 371 KB. It is easy to share and usable offline, but it couples the domain model, store, renderer, dialogs, persistence, imports, and exports in one global runtime block.

## Decision

The application is split step by step into ES modules with clear domain, application, infrastructure, and presentation boundaries. `index.html` remains the approved reference until a reproducible build exists. The later build must continue to be able to produce a fully standalone HTML file.

Live tenant mode uses a separate, strictly read-only collector and a read API/BFF. Tenant tokens and application credentials never reach the SPA.

## Consequences

- The current state stays runnable and comparable at all times.
- Extractions require characterization and contract tests.
- Offline/design mode and live/read-only mode share one canonical snapshot model.
- Connectors are replaced through adapters and can be hardened separately against Microsoft API changes.
- The single file later requires a deterministic bundling step.

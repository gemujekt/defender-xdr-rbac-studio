# Modularization plan

Updated: 28 December 2026

Binding evidence base and current open work:
[`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`](../STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md)

## Goal and guardrails

The application is modularized evolutionarily along tested seams. The standalone offline HTML remains a deliberate product format; modularity arises in the sources and in the build, not through a framework change for its own sake.

```text
Presentation
  └─ Views and components
        ↓ Commands / Queries
Application
  ├─ ProjectStore and EditSession
  ├─ ImportAssessment and ImportReview
  ├─ Scenario / Assurance use cases
  └─ ExportUseCases
        ↓ Ports
Domain
  ├─ Project / Roles / Grants / Principals
  ├─ Scope and Effective Access
  ├─ Evidence / Drift / Scenario Diff
  ├─ Policy Findings / Review
  └─ Snapshot / Restore Planning
        ↑ Adapters
Infrastructure
  ├─ BrowserProjectRepository
  ├─ File and snapshot importers
  ├─ Format exporters
  ├─ Integrity / Signing
  └─ read-only BFF and TenantSnapshotClient (reference)
```

## Binding module contracts

### Domain

- Inputs and outputs are serializable values.
- No DOM, storage, network, or implicit time dependency.
- Time is passed explicitly as a clock or `now`.
- Diagnostics and findings are sorted deterministically and have stable codes/paths.
- Unknown source fields are preserved in `raw` or `extensions`. Exception: service principals keep a fixed field list.
- Permissions keep `functionId + level + source + provenance`.

### Application

- Commands are the only path for project mutations.
- Queries return immutable read models for the UI and export.
- Operating mode and capabilities authorize use cases in addition to the UI state.
- Import assessment, review, and apply are separate steps.
- Tenant snapshots remain immutable; local scenarios are derived.
- Recovery and authority gates must not be bypassed by presentation code.

### Infrastructure

- Adapters have versioned contracts and structured errors.
- Network adapters define timeout, pagination, retry/backoff, and observability.
- No Microsoft API payload shape leaks unchecked into the UI.
- Connectors declare API version, source status, and supported capabilities.
- Persistence publishes a new state only after a successful write/read-back/verify.

### Presentation

- Components receive read models and send semantic actions.
- No new business calculation in template strings.
- Status is recognizable by text or icon in addition to color.
- Modal, focus, dirty, and recovery behavior remains covered by E2E tests.
- Users see source, time, partial state, authority, and scenario context.

## Progress against the target architecture

| Phase | Status | Evidence | Still open |
|---|---|---|---|
| 0 – Baseline | complete | Git, ADRs, project check, CI foundation | – |
| 1 – Characterization and contracts | largely complete | versioned schemas, positive/negative fixtures, layout and import tests | more real anonymized provider history, property tests |
| 2 – Domain extraction | well advanced | graph, project/snapshot semantics, drift, evidence quality, scenario diff, policy packs, finding reviews, restore planner | project factory, grant/scope evaluation, remaining catalog rules |
| 3 – Application | partially complete | shared import assessment, apply plan, snapshot sync, structural undo/redo history (`src/app/edit-history.mjs`) | ProjectStore, complete command/query layer, assurance orchestration |
| 4 – Infrastructure | well advanced | import adapters, integrity/signature, A/B browser repository, same-origin BFF client, app-only token provider, bounded Microsoft collector, lease, and file-based snapshot repository | export adapters; not pursued (scope frozen): production OIDC/proxy adapter and HA snapshot/attestation repository |
| 5 – Presentation | started | shared runtime integrated, trust/evidence/scenario/assurance UI, Playwright | extract views/components from the template, tighten CSP against inline script |
| 6 – Deterministic build | complete for base artifacts | esbuild, precompiled validators, byte-identical double build, SHA-256 manifest, tag release with SBOM/checksums | release signature, provenance attestation, deterministic seed export |
| 7 – Live read-only | local vertical slice implemented | snapshot model, polling, drift, freshness, partial overlay, token operation, Graph/MDE collector, durable file store, lease, and reference BFF | live tenant/design partner acceptance; not pursued (scope frozen): production OIDC/HTTPS composition, HA, and tenant isolation |
| 8 – Managed write | deliberately not started | restore planner reports `writeImplemented: false` | not pursued; scope frozen |

## Prioritized technical migration sequence

### 1. ProjectStore and command boundary

First, `state`, edit session, undo/redo, commit/discard, and capability checks are moved behind an application port.

Acceptance:

- No new UI handler mutates project arrays or metadata directly.
- Commands validate operating mode, recovery latch, and read-only capability.
- Existing edit, dirty-guard, undo/redo, and reload E2E tests stay green.
- Every saved command produces a deterministic audit draft.

### 2. Project, access, and scope domain

`createEmptyState`, `createDemoState`, normalization, role permissions, assignment validity, scope resolution, and effective grants are extracted from the template.

Acceptance:

- Domain tests need no DOM and no `localStorage`.
- Unknown actions and additive Microsoft fields are preserved.
- Entra, Defender, and device group provenance remain distinguishable.
- Scenario diff and community policies use the same canonical read models.

### 3. Fully separate import adapters

The already shared trust use case remains the center; CSV, project, Graph bundle, and tenant snapshot get separate parsers/mappers. Review and conflict resolution become application use cases.

Acceptance:

- For the same fixture, browser and CLI return the same six trust dimensions and diagnostic codes.
- Duplicate keys are rejected in every JSON path before migration.
- Signed envelopes remain fail-closed without an external verifier.
- No import deletes without explicitly evidenced collection authority.

### 4. Exporters behind an immutable `ExportContext`

JSON, CSV, XLSX, Markdown, HTML, SVG, PNG, draw.io, and app export are extracted one by one.

Acceptance:

- Each exporter is separately testable and does not change the project state.
- Golden files cover Unicode, long names, unknown actions, and large scope counts.
- All formats consistently include source, time, mode, and provenance.
- The HTML app seed and the release base are deterministically separated.

### 5. Presentation in vertical slices

Do not split the entire UI at once. Order by functional stability:

1. Recovery and global status surfaces
2. Overview with evidence/scenario/assurance
3. Import review and policy/finding dialogs
4. Audit/versions
5. Graph and scopes
6. Matrix and complex editors

Acceptance per slice:

- semantic component interface without direct domain access,
- focus, keyboard, breakpoint, and dark mode E2E,
- no serious or critical axe violation,
- no loss of the offline single file.

### 6. Read-only BFF as a new infrastructure adapter

Reference slice implemented; hosted operation is not pursued.

The BFF first replaces only the file transport for the existing tenant snapshot contract. The browser app receives no Graph tokens.

Acceptance:

- only documented read permissions; no tenant write permission,
- tenant partition and server-side authorization on every access,
- pagination, 401/403, 429, 5xx, timeout, and partial sources as integration tests,
- signed snapshot publication with an atomic latest pointer,
- freshness, provenance, and errors per collection in the UI,
- local scenarios do not change the source snapshot.

## Assignment of remaining template functions

| Current responsibility block | Target module |
|---|---|
| `createEmptyState`, `createDemoState`, `normalizeProjectState` | `domain/project` |
| `rolePermissionLevel`, grant and scope helpers | `domain/access`, `domain/scopes` |
| `beginEditMode`, `commit`, undo/redo, save | `application/project-store`, `application/edit-session` |
| Import conflicts and review dialog | `application/import-review` |
| Repository initialization and recovery UI binding | `application/project-recovery` plus the existing infrastructure port |
| `export*`, `buildDrawioXml` | `infrastructure/exporters/*` |
| `renderOverview`, `renderMatrix`, `renderGraph` | `presentation/views/*` |
| Dialog, drawer, toast, and focus helpers | `presentation/components/*` |

## Test pyramid as an architecture gate

- **Unit:** pure domain and application rules including deterministic time.
- **Contract:** schemas and stored provider payload fixtures against each adapter.
- **Property/mutation:** long names, unknown actions, empty/partial data, order independence, and gate-bypass attempts.
- **Fault injection:** storage quota, aborted slot write, damaged head, hash error, 429/timeout, and partial publish.
- **Golden files:** all export formats and release manifests.
- **Browser E2E:** core jobs, keyboard, 320–1440 px, light/dark, reload, recovery, and read-only boundaries.
- **Accessibility:** automated axe plus a manual WCAG 2.2 AA audit before 1.0.
- **Connector integration:** tenant isolation, pagination, auth errors, backoff, and source provenance.

## Definition of done for new features

- Business logic lives outside the view and has deterministic tests.
- Source ID, timestamp, mode, and provenance are visible.
- Read-only and recovery prevent actions both in the UI and in the use case.
- Missing data appears as `unknown` or `partial`, never as empty or good.
- Export, diff, policy evaluation, and snapshot use the same immutable state.
- Schema/migration impact and backward compatibility are documented.
- E2E, accessibility, and an error scenario are included in proportion to risk.
- No new tenant write capability is introduced as a side effect.

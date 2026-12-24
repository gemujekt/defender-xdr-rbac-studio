# Strategic product roadmap

Updated: 24 December 2026

Binding evidence basis, assumptions and open acceptances:
[`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`](../STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md)

## Scope note

The feature scope has been frozen since 7 November 2026. The project stays a
local, single-user, read-only view of Defender XDR Unified RBAC. Hosted
multi-user operation, multi-tenant or MSSP operation, OIDC sign-in, any write
path into the tenant ("managed write"), internationalization and telemetry are
not pursued. This roadmap keeps the corresponding sections so that the
reasoning stays traceable; each of them is marked "not pursued". The
read-only BFF, the browser client and the RAM-only portfolio described below
exist as tested reference code and are not developed into a hosted service.

## Product ambition

The Defender XDR Access Assurance Workbench is meant to become the most trustworthy tool of a professional community for understanding, reviewing, safely simulating and traceably documenting complex Defender XDR permissions. Package, storage and artifact identifiers use `defender-xdr-rbac-studio`.

“Excellent” here does not mean the maximum number of features. Above all, the product must:

- make uncertainty visible instead of presenting missing data as healthy,
- protect against data loss and unintended authority,
- make complex impacts understandable faster,
- keep local and community extensions safe and reproducible,
- deliver high value without tenant write permissions.

## Baseline

Version `0.4.0` has:

- a deterministic, self-contained browser build with a SHA-256 manifest,
- a shared browser/CLI import assessment across six trust dimensions with byte-exactly compared result parity on a five-part contract corpus, and the same assessment use case in the reference BFF,
- CSP-compatible schema validators precompiled at build time,
- an authoritative IndexedDB A/B project repository with checksum, read-back, verified byte-faithful LocalStorage migration path and fail-closed backend selection, as well as an IndexedDB A/B version repository isolated from it, with a closed document contract, strict project validation, verified legacy array migration and its own recovery gate,
- transactional optimistic concurrency control for both IndexedDB repositories: visible two-tab project conflict with lossless export and deliberate loading of the newer revision, base-bound atomic resets, and stable-ID/record preconditions for versions that preserve parallel records and block a stale bulk delete; the cross-namespace full purge is secured by an exclusive origin-wide Web Lock, a monotonic persistent deletion generation with revision/SHA-256 binding to the empty project, phase tracking and fresh final verification, and expressly does not declare itself a global transaction,
- a complete Chromium Playwright suite including axe and eight visual regressions, as well as an automated semantic core journey in Chromium, Firefox and WebKit in CI,
- evidence quality (technically: evidence health) and a canonical `#/plan` workspace with a real scenario diff/blast radius, risk-sorted drill-downs, conservative restore/dry run and technically unwired tenant apply,
- declarative community policy packs, three code-free starter packs with a publication/SemVer upgrade contract, and a shared, provenance-transparent working list of built-in and community findings with review attestations,
- an identity-centric effective access explorer with explainable principal/group/assignment/role paths, conservative uncertainty display and graph handoff,
- a visible six-phase review path from import/sync through data trust, effective access, finding decision and real scenario diff to the deliberately unsigned evidence bundle and the optional return path of an external signature; project, trust, review, scenario, evidence and audit state supply the persisted functional states, while “Signature confirmed” only comes from the real four-file WebCrypto check plus a non-persisted session fingerprint. The local verification note alone results in “Reverification required” after a reload and in “Evidence outdated” after a functional change,
- a recovery center with expandable diagnostic codes, verified candidate/head comparison, byte-faithful raw data export and separate project/version reset paths,
- a scalable import review with search, collection/status filters, “open decisions only”, live progress, 50-item pagination and exclusively non-destructive bulk action,
- scalable assignment, working context and device group ACL selection: compact summaries show at most twelve entries and the exact remainder as `+n more`; detail views and pickers render at most 50 rows or options respectively, but search the full set and preserve off-page selections,
- a bounded relationship graph with semantic `+n more` overflow nodes and handoff into the complete assignment or scope detail view, as well as an assignment device scope picker tested with 2,000 device groups, with collision-safe separation of group and exact scope values,
- fail-closed six-dimension diagnostics for readable but schema-invalid imports, a versioned exact mapping for Defender Graph actions and a tested snapshot→project provenance roundtrip,
- six task-oriented functional desktop navigation areas plus Help across nine functional leaf routes and a directly addressable user manual, and on mobile exactly four primary destinations plus a keyboard-operable `More` menu,
- an explicitly persisted context state for demo, local model, file snapshot, live read-only and scenario instead of heuristic derivation from example data,
- a central query-first inventory across roles, assignments, principals, data sources, device groups and findings with type filter, stable IDs, canonical entity deep links and browser history,
- semantic mobile card/list alternatives for matrix, graph and scopes,
- Evidence Bundle 1.0 with browser WebCrypto export as an unsigned ZIP evidence bundle, exactly bound project/trust sources, a separate CLI for create, keygen, sign and external verification, and a fail-closed local browser return path from signed envelope, external public key and both original sources,
- guided Unified RBAC migration as a read-only plan with explicit mappings, gaps, gates, activation/acceptance sequence, a non-executable rollback plan and JSON export,
- an automated domain and browser import budget for 20,000 principals and 2,000 device groups with a P95 contract of under 5 seconds; the 20-sample Chromium run of the 4,550,116-byte S7 fixture from the validation run of 7 November 2026 reached P95 2,827.83 ms,
- axe acceptance of all ten directly addressable views including `#/plan` in light/dark, as well as keyboard/axe cases for selected opened evidence, import, scenario, finding, dirty, recovery, role, filter, graph search, migration and inline error states; additional E2E tests check inline validation, branding contrasts and drawer/filter/migration/finding/import review at 320 px,
- signed snapshot envelopes, polling/drift core and read-only restore planner,
- a fail-closed read-only BFF reference slice with a fixed GET allowlist, mandatory auth port, cross-tenant IDOR protection before the store, six-dimension shared trust reassessment, security/no-store headers and credential leak protection,
- a fixed same-origin BFF browser client without token/endpoint configuration, with cookie session, 15-second overall limit and renewed browser trust assessment without deletion authority, as well as an immediately operable, progressively hydrated RAM-only MSSP portfolio (reference code; MSSP operation is not pursued) that carries tenant switches into a fresh functional project state and marks non-authoritatively missing same-tenant objects object by object as safely retained,
- a tag-based release workflow with exactly pinned runtime, CycloneDX SBOM, checksums and a fail-closed owner/governance check (`npm run release:check`).

The biggest gaps are not further diagram types, but product maturity: central command boundaries, research-based validation of the new information architecture and guided workflows, a complete Firefox/WebKit all-states matrix beyond the delivered core journey, manual real browser/touch/screen reader evidence, robust quota/eviction and fallback/merge coordination and community governance in day-to-day operation. Hosted operation of the read-only BFF vertical slice, hosted tenant isolation and server-side verified identity are not pursued.

## Evidenced implementation status

The following classification describes existing source and concrete test cases. Technical evidence is maintained through `npm run verify`, the reproducible double build and named browser suites. The Playwright configuration runs all specifications in Chromium and `cross-browser-core.spec.mjs` additionally in Firefox and WebKit. The last complete Chromium run actually executed, of 24 December 2026, completed 208 Chromium cases successfully, deliberately skipped 2 manual artifact generators activated exclusively through their own commands, and had 0 failures. The portable core path additionally passed in Chromium, Firefox and WebKit with 3/3. The Chromium suite comprises in particular `app`, `accessibility`, `assignment-scope-picker`, `effective-access`, `entity-inventory-deeplinks`, `assurance-workflow`, `community-policy-pack-upgrade`, `branding-contrast`, `evidence-bundle-export`, `signed-evidence-roundtrip`, `guided-core-workflow`, `graph-interaction`, `indexeddb-large-project`, `inline-validation`, `import-recovery`, `import-review-scale`, `import-trust-and-scope-pagination`, `live-demo-import-data`, `mobile-semantic-alternatives`, `multitab-persistence-conflict`, `multitab-version-persistence`, `principal-scale-settings`, `snapshot-import-regression`, `read-only-bff-live`, `snapshot-repair-and-replace`, `visual-regression` and `unified-rbac-migration`. The runs without a local read service (successful portfolio/tenant path, fail-closed assessment deviation and error states) passed separately from this with 4/4; the automated accessibility checks passed with 9/9. This is not a statement about complete Firefox/WebKit all-states, portal or hosted tenant functions.

| Building block | Status | Evidence and deliberate limit |
|---|---|---|
| Effective access | implemented, browser E2E present | `src/domain/effective-access-explorer.mjs`, `tests/effective-access-explorer.test.mjs` and `tests/e2e/effective-access.spec.mjs`; direct and modeled group paths, time/activity status, grant/scope explanation, unknown actions, search, status filter, graph handoff and 320 px path. No live resolution of transitive Graph memberships; incomplete evidence remains marked as incomplete. |
| Guided core workflow | implemented, continuous browser E2E present | The overview review path connects import/sync → six trust dimensions → effective access → finding decision → real scenario diff → deliberately unsigned evidence bundle → optionally externally signed return path. Statuses are state-based; only the real check in the running session is green, a reload requires reverification and a functional change marks the note as outdated. `#/plan` is canonical; there is no Microsoft write path. `tests/e2e/guided-core-workflow.spec.mjs` and `tests/e2e/signed-evidence-roundtrip.spec.mjs` test the journey including 320 px and axe; human design partner acceptance remains open. |
| Evidence quality and scenario diff/blast radius | implemented, domain and browser cases present | six independent trust dimensions and drill-down; the canonical `#/plan` workspace shows real baseline/draft diffs, five-dimension blast radius, risk-sorted changes, restore/dry run and approval gates. Tenant apply is disabled, has no action key and no handler. |
| Community policy packs and finding review | implemented, domain and browser cases present | declarative, validated packs without code execution; three source-controlled starter packs produce 12 deterministic synthetic findings and have a fail-closed publication/SemVer upgrade contract. Built-in analyses and community findings appear with stable ID, structured evidence and visible origin in a shared sorted working list and use the same review path. Review, owner, decision, evidence, exception and re-review remain bound in audit and evidence bundle. No public registry, no publicly reserved namespace ownership and no cryptographically verified publishers. |
| Product north star | implemented locally, real partner values open | `src/domain/north-star-metrics.mjs` counts exclusively fully valid terminal review attestations with owner, decision and substantive evidence per active UTC project month. The overview shows only aggregates and transmits no project, tenant, person, finding or evidence data. Domain and browser tests evidence UTC boundaries, re-review cycles, fail-closed diagnostics and the complete review path. This does not replace a real design partner measurement or cross-organization telemetry. |
| Import trust, graph mapping and provenance | implemented, contract and browser cases present | Browser and CLI deliver identical assessments in the five-part corpus. Readable schema-invalid imports show all six dimensions and diagnostics in a fail-closed manner; actions are mapped only exactly and versioned, unknown values remain without loss; entity provenance survives the snapshot→project export. |
| Information architecture and mobile semantics | implemented, browser E2E present | six functional desktop areas plus Help group nine functional leaf routes and the user manual. On mobile, four primary destinations plus a keyboard-operable `More` menu remain; matrix, graph and scopes have semantic alternatives. Design partner and screen reader acceptance remain open. |
| Central entity inventory and deep links | implemented, browser E2E present | Query-first search and type filter across roles, assignments, principals, data sources, device groups and findings; hits show stable IDs and open the responsible workspace. Canonical hash routes contain only type and stable IDs, support copying as well as back/forward, and fall back fail-closed to the responsible leaf route for missing objects. `tests/e2e/entity-inventory-deeplinks.spec.mjs` evidences all six types, history, unknown IDs, the separate `#/plan` workspace, 390 px and the four-plus-`More` IA. |
| Evidence Bundle 1.0 | implemented, domain/CLI and browser E2E evidence present | The browser exports an unsigned ZIP evidence bundle via Web Crypto from the bundle and exactly bound project/trust sources; the real download, ZIP content, both bindings and the optional scenario diff are E2E-tested. The separate CLI creates, signs and verifies against an external public key and external sources. The safe return path checks the signed envelope, the separately obtained public key and both original sources via Web Crypto against the currently stored functional project state. The persisted note contains only bindings and result, is locally changeable and not green after a reload without reverification. No private key, upload, backup, restore or apply; no server-side revision-safe storage. |
| Large import budget, principal UX and local persistence | implemented, reproducible tests | 20,000 principals and 2,000 device groups: five domain assessments as well as 20 fresh browser contexts keep P95 under 5 seconds; the local Chromium run of the validation run of 7 November 2026 reached median 2,657.55 ms, P95 2,827.83 ms and maximum 2,847.81 ms, 20/20 fully initialized reviews and zero page errors. It measures review readiness, not adoption/persistence or human TTFI, and shares the browser process and host file cache. Role, matrix, ACL and drawer summaries show at most twelve values plus an exact `+n more`; the associated read-only details render at most 50 rows, but search across the full set up to the last off-page entry. The graph likewise limits assignment principals and scopes to twelve, presents the remainder as a semantic overflow node and hands over into the complete searchable assignment or 50-item scope detail view. Settings, assignment and device group ACL pickers limit the DOM to 50 hits and preserve invisible draft data and selections. The assignment device scope picker has been tested with 2,000 groups, at most 50 DOM options, full-set search, pagination and preserved off-page selection; typed keys such as `group:<id>` and `exact:<scope>` prevent collisions between groups and case-sensitive exact scopes. `tests/e2e/principal-scale-settings.spec.mjs` and `tests/e2e/assignment-scope-picker.spec.mjs` additionally evidence that `deviceScopes`, `deviceScopeRefs`, `scopeRefs` and `rawAppScopeIds` are preserved after edit, IndexedDB save/reload and export without silent reduction. `tests/e2e/indexeddb-large-project.spec.mjs` tests save, reload and export of a 20,000-principal project larger than 5 MB as well as byte-faithful LocalStorage migration and later fail-closed outage. `tests/e2e/multitab-persistence-conflict.spec.mjs` evidences transactional project CAS, visible two-tab conflict, local export and deliberate loading of the winning revision. `tests/e2e/multitab-version-persistence.spec.mjs` evidences lossless rebase, same-ID conflicts, fail-closed stale bulk deletion, the abort of a stale full purge before any deletion, cross-tab purge/reload without re-export of old tenant data, native copy lock without advisory signals, legacy migration to `cancelled`, relationally invalid markers and gate-before-seed parsing of the generated offline app. `tests/browser-project-repository.test.mjs` and `tests/browser-version-repository.test.mjs` evidence base-bound save/reset CAS, mutation preconditions, strict validation, read-back, recovery-only reopen and recovery. Quota/eviction, complete fault injection of every purge sub-phase, automatic project merge and the atomic project fallback contract remain open. |
| Recovery center | implemented, action paths covered by E2E | Candidate/head comparison, diagnostic codes, byte-faithful project/version export, verified candidate adoption and separately confirmed reset paths in `tests/e2e/import-recovery.spec.mjs`; the version repository blocks all writes on structurally or functionally invalid A/B data until export/reset. A complete quota/crash fault injection matrix remains open. |
| Scalable import review | implemented, E2E with 61 conflicts present | Search, filters, open decisions, progress, at most 50 entries per page and safe bulk action in `tests/e2e/import-review-scale.spec.mjs`; even at the injected authoritative runtime boundary, removal is never preselected. |
| Guided Unified RBAC migration | implemented, domain and browser E2E present | deterministic read-only plan for observed Entra source roles with explicit copy provenance, mapping gaps, trust/assignment/principal/action/scenario/finding/evidence gates, activation and acceptance sequence, external cutover, non-executable rollback plan and JSON export in `tests/unified-rbac-migration-plan.test.mjs` and `tests/e2e/unified-rbac-migration.spec.mjs`. `tenantWriteAvailable` remains `false`; no apply. |
| Read-only BFF and MSSP portfolio | secure browser/query/HTTP vertical slice and GET-only Microsoft transport implemented as reference code; hosted and MSSP operation not pursued | `src/application/read-only-bff-browser-client.mjs`, `src/application/read-only-bff-query-service.mjs` and `src/infrastructure/http/read-only-bff-http-server.mjs` provide exclusively fixed same-origin GET routes. `src/infrastructure/http/microsoft-get-transport.mjs` adds the external boundary with fixed global cloud hosts and collection paths, body/redirect prohibition, tenant-bound `nextLink` check, shared deadline and disclosure limits. Auth is mandatory, unauthorized tenant IDs are ended with `404` before `repository.read`, stored evidence is reassessed on the server and browser side and credentials are not disclosed. The SPA uses exclusively the cookie session, has no token/endpoint configuration, limits the overall operation to 15 seconds, keeps the portfolio in RAM and replaces the functional state on a cross-tenant switch. Browser/query/HTTP and adversarial transport tests are part of `npm run verify`; the Chromium BFF flows are included in the baseline with 208 passed Chromium cases and passed separately from this without a local read service with 4/4. OIDC, a durable hosted repository and deployment are not part of the project. |
| Cross-browser, responsive and accessibility | broadly automated technically, manual acceptance open | Chromium runs the complete E2E, axe/keyboard and visual suite. `tests/e2e/all-views-responsive-a11y.spec.mjs` additionally checks all ten main views together at 320 px in light/dark with long content, contrast-checked branding, active draft, mobile draft bar and dirty guard; scrollable tables have named keyboard regions. `tests/e2e/cross-browser-core.spec.mjs` checks start, edit, IndexedDB save/reload, project download, mobile scopes, axe and page errors in Chromium, Firefox and WebKit. Pixel baselines remain Chromium-only. The complete Firefox/WebKit all-states matrix and the manual WCAG/screen reader/real browser audit remain open. |
| Release supply chain | technically implemented; first workflow run on GitHub open | Tag/version gate, pinned actions/runtime, reproducible build, SHA-256 manifests, CycloneDX SBOM and portable checksums are present. License, contribution model, contacts and release owner are decided, and `npm run release:check` passes. Artifacts are not signed. |

Window virtualization is deliberately not used: for the current local sizes, searchable
query-first pagination limited to 50 DOM rows is the more accessible product
contract. Data and selection sets remain complete. The
[architecture decision on large lists](../architecture/large-list-rendering-decision.md)
names evidence and hard thresholds at which virtualization or server-side
incrementality must again be evaluated as mandatory.

## North-star workflow

The primary success chain is:

```text
Open source
  → understand trust
  → explain effective access in an identity-centric way
  → capture access model and findings
  → simulate a change as a scenario
  → check blast radius
  → attest decision
  → export traceable evidence
```

The product metric should therefore not be “number of features” but **time to first reliable insight**: from opening a source to a finding or scenario result whose schema, semantics, origin, completeness, authority and currency are understandably stated.

The application collects no telemetry, and none is planned (not pursued). Reference fixture and test hardware for usability measurements are still to be determined; until then, no usage values are claimed. Recommended target metrics:

| Outcome | Target for 1.0 |
|---|---:|
| successful first analysis of a valid reference project without help | at least 90% in usability tests |
| median “open source → first understood finding” | at most 5 minutes |
| C1 “open source → reliable first insight” per design partner | 5/5 independently under 10 minutes |
| start finding review → create evidence bundle and classify it correctly | 5/5 independently under 15 minutes |
| correct classification of `partial`/`non-authoritative` in comprehension tests | at least 90% |
| recovery of a simulated damaged head without loss of the last valid state | 100% of fault injection cases |
| severe or critical axe findings in primary views | 0 |
| reproducible artifacts with identical inputs | 100% byte-identical |
| browser/CLI deviations in the trust fixture corpus | 0 |

The technical large import already has an automated contract for 20,000 principals and 2,000 device groups with P95 under 5 seconds. Design partner results, task success rates and an actually measured time to first insight, by contrast, are not yet available and must not be derived from this run.

The [design partner, usability and manual accessibility acceptance contract](design-partner-validation-protocol.md) makes the outstanding evidence executable: five independent partners on a frozen build, six safety-relevant core tasks, a TTFI median together with a strict 5/5 under-10-minutes gate, a contiguous C5→C6 under-15-minutes path, P0/P1 triage and a separate VoiceOver/NVDA/JAWS matrix. The [machine-readable gate contract](design-partner-validation-data-contract.md) checks hash equality, counters, time limits, A01–A12, preflight, scale probe and sign-offs in a fail-closed manner. Even a green validator is not a usage result until real, referenced evidence has been collected.

## Strategic pillars

### 1. Trustworthy by construction

Trust dimensions, provenance, partial state, recovery and read-only capabilities are product features, not hidden technical details. Critical decisions must be protected functionally in the use case and not only by disabled buttons.

### 2. Explainable assurance

Findings need a stable identity, evidence, traceable recommendations and an explicit decision chain. Evidence quality and blast radius become the shared context of every analysis, not separate expert tools.

### 3. Safe community extensibility

Community policy packs remain declarative and execute no foreign code. Versioning, compatibility, namespace, review, signature and revocation are settled before a public catalog.

### 4. Local-first, connected when valuable

File and offline use remain first-class. The local collection service and read service add currency for a single user on `127.0.0.1`. A hosted BFF with server-side signatures and revision-capable attestation is not pursued.

### 5. Read-only

The product reads, reviews and documents. Managed write is not pursued.

## Prioritized release sequence

### Delivered with 0.4.0 – trusted local foundation

**Outcome:** The local app is reliable enough that community members can review real models without having to fear silent data loss or ambiguous trust claims.

Implementation status of the priorities:

1. **Open:** extract `ProjectStore`, commands/queries and capability gates from the large presentation template.
2. **Implemented and E2E-validated:** recovery diagnosis, candidate comparison as well as project/version export, restore and reset paths. The complete quota/crash fault injection matrix remains open.
3. **Implemented and E2E-validated:** large import reviews with fixed controls, search, filters, progress, pagination and exclusively safe bulk action.
4. **Implemented and E2E-validated:** built-in and community findings have stable IDs, structured evidence and visible origin, appear in a shared sorted working list and use the same detail/review path; review and audit remain bound in the evidence bundle.
5. **Implemented in extended form:** selected opened role, filter, graph search, migration, branding, inline error, dirty, finding, import and recovery states are contained in the complete Chromium keyboard/axe/320 px suite; an automated core journey additionally covers Chromium, Firefox and WebKit. The complete Firefox/WebKit all-states and manual real browser/screen reader matrix remains open.
6. **Technically implemented:** the domain and browser import contract test 20,000 principals and 2,000 device groups with P95 under 5 seconds; the 20-sample browser run of the validation run of 7 November 2026 evidences P95 2,827.83 ms up to the visible, initialized review. **Open:** approved render/interaction budgets beyond this import path, CI/reference hardware profile and real TTFI measurement.
7. **Additionally implemented and E2E-validated:** effective access as an explainable local explorer including expressly labeled membership evidence, principal search, status filter, graph handoff and semantic 320 px path.
8. **Additionally implemented and E2E-validated:** six grouped functional desktop areas plus Help across nine functional leaf routes and the user manual, four mobile primary destinations plus keyboard-operable `More`, and semantic mobile alternatives for matrix, graph and scopes.
9. **Additionally implemented, E2E- and contract-validated:** Evidence Bundle 1.0 with browser WebCrypto evidence bundle, separate create/keygen/sign/verify CLI including external key and source binding, and a safe local browser return path. The local verification note replaces neither reverification nor revision-safe attestation.
10. **Additionally implemented, E2E- and contract-validated:** authoritative IndexedDB A/B repository with byte-faithfully verified LocalStorage migration path, authority marker, conflict abort and fail-closed behavior when IndexedDB becomes unavailable later; save/reload/export path with 20,000 principals larger than 5 MB.
11. **Additionally implemented, E2E- and contract-validated:** guided Unified RBAC migration as a local read-only plan with explicit mapping, gaps, gates, external cutover/rollback boundary and JSON export; no apply.
12. **Additionally implemented and E2E-validated:** central query-first inventory across six entity types with stable IDs, canonical entity deep links, copyable links, browser history and fail-closed unknown targets; the separate canonical change plan adds `#/plan` without extending the mobile four-plus-`More` IA.
13. **Additionally implemented, contract- and E2E-validated:** local GET-only BFF vertical slice with a fixed query allowlist, tenant/actor boundary, IDOR protection before repository access, six-dimension snapshot reassessment, credential redaction, security/no-store headers, hard request/response limits and a fixed same-origin browser client. The reference browser client uses exclusively the cookie session, keeps the multi-tenant portfolio in RAM, replaces the functional state on tenant switch and grants no deletion authority. Two associated Playwright flows passed in the overall matrix and separately without a server. This is reference code; hosted and MSSP operation is not pursued.
14. **Additionally implemented and E2E-validated:** stale IndexedDB saves and base-foreign resets are blocked transactionally; two real browser pages evidence persistent project conflict display, lossless export and deliberate loading of the winning revision. The extended multi-tab E2E evidences stable and same-ID-protected version mutations, preservation of parallel records on stale bulk deletion, the abort of a stale full purge before any deletion, successful purge/reload without old tenant export, native copy lock, legacy preservation after `cancelled`, relationally fail-closed markers, gate-before-seed parsing and race-safe legacy migration. Before the confirmation dialog, operation chains are drained and fresh project/version bases are loaded under a shared lock; under an exclusive lock, the pre-conflict preflight takes place before the `active` generation is published. Two tabs confirming at the same time thereby converge on the same verified `purged` generation instead of wrongly marking the already completed purge as `cancelled`. The full purge is phase-safe through an exclusive Web Lock, monotonic generation and final verification, but not atomic across both namespaces. Automatic merge and the atomic cross-tab guarantee of the project LocalStorage fallback remain open; without Web Locks, the purge is disabled.
15. **Additionally automated:** Chromium runs the complete suite including eight versioned image baselines; the selected effective access path, the active gated change plan and the 320 px review path have been added. Firefox and WebKit receive the same semantic core journey for editing, IndexedDB persistence/reload, download, 320 px scopes, axe and page errors. The final three-engine closing run and the manual real browser/screen reader acceptance remain separate gates.

Release gates:

- `npm run verify`, release double build, Playwright and axe must be green against exactly the same candidate; the live BFF flows must remain part of this evidence.
- 100% byte-identical artifacts with identical inputs; no outdated generated artifact.
- The shared browser/CLI fixture corpus delivers identical trust statuses and diagnostic codes.
- Duplicate key, schema, semantics, hash, freshness and authority negative cases are E2E- or contract-tested.
- Abort in any A/B storage phase does not overwrite a last verified state; raw bytes remain exportable until the decision.
- No severe or critical axe finding in light/dark across all primary views.
- All core jobs can be performed with keyboard and at 320 px width.
- 20 consecutive CI runs need no flaky rerun for the same E2E test.
- Security and product boundaries are worded consistently in the UI and documentation.

Current evidence: The reproducible double build and fixture corpus cover, among other things, trust parity, graph mapping, evidence bundle/CLI, guided migration, IndexedDB migration/persistence and the large import budget. The Chromium suite additionally tests entity inventory/deep links, core journeys, recovery, import, snapshot import regression, assurance, community pack upgrades, signed evidence return path, accessibility, branding, inline validation, live BFF, eight versioned image baselines and selected mobile overlay states. The closing Chromium run of 24 December 2026 passed 208 Chromium cases, deliberately skipped 2 artifact generators and had 0 failures; the portable core path additionally passed in Chromium, Firefox and WebKit with 3/3. The BFF flows without a local read service passed separately from this with 4/4. Still open are the 20 consecutive CI runs, the complete Firefox/WebKit all-states matrix, the controlled live tenant and portal acceptance, manual WCAG/screen reader/real browser results, design partner/TTFI results, cross-browser quota/eviction guarantees and the first run of the CI, release and GitHub Pages workflows on GitHub.

Not part of this, and not pursued: an operated BFF, server-side isolated multi-tenant hosting or tenant write. Browser client and local MSSP portfolio are tested reference building blocks, but not an operational proof.

The technical release workflow is present and `npm run release:check` passes. The project license is Apache-2.0 (`LICENSE`, `NOTICE`, SPDX identifier in `package.json`); `CODEOWNERS` and the `Release-Owners:` marker in the governance file name the maintainer `@gemujekt`. DCO, the private security contact and the code of conduct with its enforcement contact are recorded in the [owner decision record](community-release-owner-decision-record.md).

### 0.4.x – Community preview (0.4.0 is the first public release)

**Outcome:** External contributors can contribute policies, fixtures, documentation and product improvements in a traceable way.

Priority:

1. Publish the policy pack specification, starter kit, linter/validator and example corpus.
2. Define a compatibility matrix for schema, pack and application versions.
3. Stabilize Evidence Bundle 1.0 including the browser evidence bundle, signature CLI and safe local verification return path as a documented community workflow; the evidence files are already portable. Still open are a collaborative review contract with conflict-resistant re-import/merge of decisions, externally verified actors as well as a retention and revision service, and also trustworthy key storage/revocation and a server-side signed, revision-safe attestation.
4. Offer guided onboarding with demo, own file and “Why is this not authoritative?”.
5. Conduct UX tests for import review, recovery, blast radius and finding decisions.
6. Try out and refine in community operation the contribution, release and security governance decided before the first public release.

Release gates:

- The decisions that gated the first public release (see “Community and governance decisions”) are decided and published.
- At least three versioned example packs cover baseline, scoping and mandatory review, each with positive/negative fixtures.
- A pack can neither execute code nor bypass disallowed paths/operators or resource limits.
- Stable finding IDs remain byte-identical for an identical pack and project; version changes are intentionally traceable.
- Pack install, upgrade, incompatibility and removal have tested, lossless UX flows.
- A new contributor can reproduce build, verify and an example pack from the documentation alone.
- Usability tests show at least 80% successful core tasks without moderation help; observed P0/P1 problems are closed.
- No public pack registry before namespace, review, signature and revocation rules have been decided.

### Connected read-only as a hosted service – not pursued

Not pursued. The local collection service and read service for a single user exist and stay; the hosted, multi-user variant described below is kept for reference only.

**Outcome:** The app can safely read current tenant snapshots without holding Graph tokens or write permissions in the browser.

Delimitation of the current state: signature, polling/drift and restore planners as well as the GET-only BFF browser/query/HTTP boundary are local reference building blocks. The reference browser client can read a cookie session, an authorized tenant list and snapshots via fixed same-origin routes, present them in RAM and adopt them separated by tenant. The collection service with app-only sign-in, page-by-page Graph pagination including retry of transient errors, lease and durable file storage as well as the local read service are composed locally (`npm run sync:tenant`, `npm run dev:live:connected`). There is no operated multi-user BFF, no hosted storage and no OIDC session, and none is planned.

Priority:

1. Integrate the existing browser/BFF contract for session/tenant list, tenant, latest/last-complete/snapshot by ID, sync status and health with a production OIDC, tenant repository, reverse proxy and operations adapter.
2. Add OIDC/app identity, server-side Graph adapters, pagination, backoff and capability probes.
3. Publish snapshots atomically, tenant-bound and signed.
4. Show source freshness, partial errors, request/correlation IDs and contract drift completely.
5. Derive local scenarios strictly from the immutable source snapshot.
6. Integrate the restore plan as a read-only drill against verified backup/current snapshots.

Release gates:

- The browser receives neither Graph access nor refresh tokens.
- The app registration has exclusively documented read permissions; an automated check blocks additional write scopes.
- 401, 403, 429, 5xx, timeout, pagination, expired tokens and partial collections are covered in connector integration tests.
- Snapshot publication is atomic; a failed run does not replace a last healthy state.
- Tenant, snapshot, content hash and signature binding are verified before publication.
- For partial/forbidden sources, the UI adds no demo data and never wrongly shows `healthy` or authoritative.
- Threat model, privacy/retention concept and incident runbook are reviewed.
- Restore remains a dry run; no BFF endpoint performs tenant mutations.

### Multi-tenant read-only operations – not pursued

Not pursued. The RAM-only portfolio exists as reference code; the section is kept for reference only.

**Outcome:** Several organizations or tenants can be operated safely without mixing data, identity or authority boundaries.

Priority:

1. Back the existing RAM-only tenant switch with a production tenant partition, server-side authorization and robust isolation tests.
2. Model roles for viewer, analyst, reviewer and administrator as product capabilities.
3. Introduce revision-capable snapshot, review and attestation storage with OIDC-confirmed actors.
4. Implement retention, export and deletion per tenant.
5. Make drift timeline, review due dates and evidence bundles available organization-wide.

Release gates:

- Every data row, cache ID, queue message and object storage is tenant-partitioned.
- Automated negative tests attempt cross-tenant IDOR across all endpoints and return no foreign record.
- Authorization is enforced server-side; UI roles alone grant no capability.
- Actor, tenant, app, request ID and before/after hash are bound in revision-capable audit events.
- Backup, restore dry run, export, retention and deletion have been rehearsed per tenant.
- Load/soak tests evidence the agreed SLOs; limits and test profile are published.
- External security review has no open critical or high findings.

### 1.0 – Excellent community product (target release)

**Outcome:** The product is stable, documented, accessible, maintainable and approved for lasting community use.

Priority:

1. Finalize information architecture and guided workflows based on the preview research.
2. Stabilize API/schema compatibility, migrations and support windows.
3. Connect release provenance, SBOM, signed artifacts and reproducible builds.
4. Secure cross-browser, screen reader and performance quality. Internationalization is not pursued; the interface and documentation are English only.
5. Demonstrate maintainer, triage, security and release processes in day-to-day operation.

Release gates:

- No open P0/P1 defects; published criteria for P2 residual items.
- Manual WCAG 2.2 AA audit for core jobs passed; axe remains without severe/critical findings.
- Chromium, Firefox and WebKit pass the approved complete core job matrix; the single core journey delivered at present is a reliable basis for this, but not yet the entire 1.0 gate.
- Migration tests open all supported project/snapshot versions without silent data loss.
- Releases contain verifiable hashes, SBOM and publisher attestation; the double build remains byte-identical.
- Documented support, deprecation, security and release processes have been practically run through at least once.
- Usability goals for first analysis, trust understanding and recovery are met.
- Offline use and the local read service apply the same functional trust and assurance rules.

## Managed write – not pursued

Not pursued. The project has no write path into the tenant and plans none. The prerequisites below are kept for reference only; they describe what a write path would have required:

- Microsoft documents a supported write contract for the specific resource type; no assumption from a beta read endpoint.
- separate app registration and just-in-time write capability instead of upgrading the read-only BFF,
- dry run with signed input, freshness, ETag/precondition and a renewed current-state comparison immediately before apply,
- explicit human approval; four-eyes approval for high risk,
- idempotent operations, bounded batches, canary and stop-on-drift,
- immutable audit evidence with actor, tenant, request ID, before/after hash and Microsoft correlation ID,
- tested rollback or documented irreversibility per operation,
- separate kill switches per tenant and resource type,
- security review and pilot only with volunteer test tenants.

A pilot would have excluded built-in roles, objects not reliably evidenced functionally as custom, portal-only device group configuration and any operation without a documented Microsoft write contract. The product remains read-only; that is the intended end product.

## Community and governance decisions

The first six decisions gated the first public release (0.4.0) and are decided;
the files named in the first table are the binding source. The second table lists
the decisions that are still open, with the latest point at which each must be
made.

The decisions, their binding files and the GitHub repository settings that make
them effective are in the
[owner decision record for the community release](community-release-owner-decision-record.md).

| Decision | Why it gated the release | Decided |
|---|---|---|
| Open-source license | determines lawful use, contributions and pack distribution | Apache-2.0 (`LICENSE`, `NOTICE`) |
| Security contact and private reporting channel | required for responsible disclosure | GitHub Private Vulnerability Reporting (`SECURITY.md`) |
| Maintainers, CODEOWNERS and release authorization | clarifies responsibility and bus factor | sole maintainer `@gemujekt` (`.github/CODEOWNERS`, `GOVERNANCE.md`) |
| DCO or CLA | governs origin and rights to contributions | DCO 1.1 (`CONTRIBUTING.md`) |
| Governance/RFC model | makes architecture and product interfaces traceable | maintainer-led with public RFC issues (`GOVERNANCE.md`) |
| Code of conduct and moderation path | prerequisite for safe community participation | Contributor Covenant 2.1, reports through GitHub **Report content** (`CODE_OF_CONDUCT.md`) |

| Open decision | Why it blocks | Latest gate |
|---|---|---|
| Policy pack namespaces | prevents name takeover and confusion | before public registry |
| Pack review, signature, revocation and publisher verification | separates validity from trust | before public registry |
| Release signature and provenance owner | makes artifact origin verifiable | before 1.0 |
| Support, deprecation and release cadence | sets reliable expectations | before 1.0 |
| Responsible privacy role for hosted operation | the documented local zero-telemetry baseline must not silently become tracking | not pursued |
| Hosting/data residency model | affects BFF, keys and multi-tenant operation | not pursued |

## UX/functional backlog by impact

### P0 – trust and lossless operation

- **Delivered:** recovery center with verified candidate comparison, diagnostic codes, byte-faithful export and separate confirmed reset paths,
- **Delivered:** authoritative IndexedDB A/B project repository with verified LocalStorage migration path, authority marker, backend conflict abort, base-bound atomic reset and fail-closed boundary after authority adoption, as well as an isolated IndexedDB A/B/CAS version repository with a strict document contract, stable record preconditions, base-bound reset, recovery gate, recovery-only reopen and verified legacy array migration; the combined full purge drains operations, loads fresh bases under a shared lock before the confirmation dialog, runs exclusively under the shared Web Lock, checks both bases before publishing the monotonic `active` generation and only completes it as `purged` after freshly verified empty versions, empty project and removed legacy keys; a tab confirming in parallel adopts the verified completion of the same generation,
- **Open:** complete quota/eviction/crash fault injection matrix for all IndexedDB, migration, A/B and cross-namespace purge phases as well as automatic project merge; both IndexedDB repositories block outdated saves via transactional CAS, only the project LocalStorage fallback has no equivalent atomic multi-tab guarantee, and there is no global transaction across the project and version namespaces,
- move all remaining state mutations behind the same authority, recovery and capability gates,
- allow no silent data reduction on import, quota, migration or future contract versions.

### P1 – decision and collaboration

- **Delivered:** effective access with explainable direct/modeled paths, evidence status, search, status filter and graph handoff,
- **Delivered:** scalable import review with 50-item pagination, filters, live progress and a safe “keep” bulk action,
- **Delivered:** evidence quality, scenario diff/blast radius, declarative policy packs and a shared, provenance-transparent working list of built-in and community findings with a uniform review path,
- **Delivered:** Evidence Bundle 1.0 as a browser WebCrypto ZIP evidence bundle with a separate CLI signature path and a local fail-closed browser return path against an external public key, both original sources and the current functional project state; a local note is not a revision-safe attestation and requires reverification after a reload,
- **Delivered:** guided Unified RBAC migration as an exportable read-only plan with explicit mapping, gaps, gates, external cutover/rollback boundary and without apply,
- **Delivered:** six grouped desktop areas, four mobile primary destinations plus keyboard-operable `More`, and semantic mobile alternatives for matrix, graph and scopes,
- **Delivered:** central query-first inventory across roles, assignments, principals, data sources, device groups and findings with stable, copyable entity deep links and browser history,
- **Partially delivered:** complete Chromium axe/keyboard/visual suite for the named views and states as well as an automated Firefox/WebKit core journey; complete Firefox/WebKit all-states and manual real browser/screen reader acceptance remain open,
- **Delivered:** visible six-phase review path from import/sync through data trust, access explanation, finding decision and scenario/blast radius to the unsigned evidence bundle and optional externally signed return path; research-based validation of this guidance remains open,
- validate the delivered grouped information architecture through preview research and design partners; it is not called final before usage evidence,
- finding filters by severity, policy, status, owner and re-review due date,
- comparison of several scenarios as well as secure exchange and retention UX for the existing evidence bundle,
- **Delivered:** policy pack diff, upgrade preview, atomic replacement by stable ID and fail-closed compatibility statement including explicit major/pre-release review,
- understandable empty, partial and unauthorized states,
- collaborative review exchange with conflict-resistant re-import/merge of review decisions, externally verified actors and a server-side retention and revision contract; the already portable evidence files alone do not meet this gate.

### P2 – connected read-only and operations

Hosted, OIDC and multi-tenant items in this list are not pursued.

- **Partially delivered:** secure GET-only BFF browser/route, auth, IDOR, trust, header and disclosure contract including RAM-only MSSP portfolio and cross-tenant reset; hosted OIDC/store composition, deployment and server-side evidenced isolation are not pursued,
- status, source latency, pagination/retry diagnostics and correlation IDs of the local collection service,
- tenant-bound snapshot timeline and drift subscriptions,
- OIDC-confirmed review actors: not pursued,
- server-side evidence/audit storage: not pursued,
- multi-tenant isolation and role-based product capabilities: not pursued.

### P3 – controlled automation

- scheduled read-only reports and review reminders,
- CI policy check for project/snapshot artifacts,
- signed release/policy provenance,
- managed write pilot: not pursued.

## Stop rules

- The project does not write to the tenant.
- If pack governance is missing, community packs remain locally installable, but there is no registry that asserts trust.
- If recovery or import authority remains ambiguous, new convenience features have lower priority.
- Severe accessibility or data loss findings block a release regardless of the schedule.

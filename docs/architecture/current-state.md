# Current state and technical assessment

Updated: 28 December 2026, version `0.5.1`

Authoritative evidence baseline, assumptions, and open acceptance items:
[`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`](../STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md)

## Overview

The Defender XDR Access Assurance Workbench is currently a locally executed browser application with an already modular trust, persistence, and review layer. Package, storage, and artifact identifiers use `defender-xdr-rbac-studio`. The user interface and part of the application logic still live in one large HTML template; however, essential security decisions are no longer made exclusively there.

The current maturity level is "trustworthy local product foundation", not "production tenant service":

- The browser can model projects, read snapshots, derive identity-centric access paths conservatively, compare scenarios, and manage assurance evidence.
- Build, import assessment, and core domain functions are tested together and bundled reproducibly.
- A GET-only reference BFF with a mandatory auth port, tenant-bound authorization, and a shared trust assessment is implemented. For it, the hosted SPA has a fixed same-origin browser client and a RAM-only portfolio of authorized tenants with a cross-tenant reset. An app-only token provider, a bounded Graph/MDE collector, a lease, and a file-based store are composed for local read-only operation. There is no production OIDC/reverse-proxy adapter, no hosted multi-tenant storage, and no Microsoft tenant write path; none of these is pursued, because the feature scope has been frozen since 7 November 2026 as a local, single-user view.

## Executable inventory

| Component | Implemented purpose | Maturity |
|---|---|---|
| `src/presentation/index.template.html` | Production browser source for shell, CSS, views, dialogs, exports, and use cases that have not yet been extracted | feature-rich, still the largest coupling point |
| `src/app/browser-runtime.mjs` | Stable browser facade for import, fixed read-only BFF client, graph, effective access, evidence quality, scenario diff, policy packs, finding reviews, signed evidence verification, guided migration, and persistence | bundled for production and used in E2E tests |
| `src/app/node-import-trust.mjs` | Node composition of the same import assessment logic for CLI and tests | used in production |
| `src/application/` | Import assessment, CSV reading (`csv-import.mjs`), import plan application, joining of review decisions and evidence (`import-merge.mjs`), the rows of all exports and reports (`export-rows.mjs`), snapshot sync orchestration, authorized read-only BFF queries, and a closed same-origin browser client | partly extracted; BFF query, HTTP, and browser client boundaries are unit-tested |
| `src/domain/` | Pure, deterministic domain modules for semantics, drift, graph, effective access, evidence quality, scenarios, policies, reviews, evidence signature contracts, and Unified RBAC migration and restore planning | broadly unit-tested |
| `src/infrastructure/` | Import adapters, canonical integrity/signatures including fail-closed Ed25519 WebCrypto verification, authoritative IndexedDB selection, asynchronous A/B browser repository, bounded Microsoft read transport, app-only token provider, Graph collector, lease lock, and a file store protected by fencing and durability guarantees | local read-only composition implemented and tested without network access; production OIDC, hosting, and multi-tenant isolation are not part of the project (scope frozen) |
| `schemas/` and `fixtures/` | Versioned project, snapshot, signature, policy, and review contracts with positive and negative test data | executable contract baseline |
| `scripts/build.mjs` | Deterministic bundling, precompiled validators, minification of the stylesheet and application runtime, atomic artifact writes, and a hash manifest | implemented |
| `scripts/check-environment.mjs` | Local environment diagnosis `npm run doctor` for Node.js, npm, dependencies, build artifacts, port, working directories, and optional tools | implemented, unit suite part of the verification chain |
| `tests/e2e/` | Playwright flows, axe checks, and visual regressions against the generated release artifact | executed in CI and locally; the most recently measured results are in the status document; manual acceptance with real browsers and screen readers pending |
| `index.html` and `dist/` | Deterministically generated website and offline artifacts with identical functionality; hosted with `connect-src 'self'`, offline with `connect-src 'none'` | do not edit manually |

## Build and runtime chain

```text
JSON Schemas ── Ajv standalone ──┐
                                 ├─ esbuild IIFE ─ sharedRuntime
src/app/browser-runtime.mjs ─────┘
                                           │
src/presentation/index.template.html ─ CSS + appRuntime minify ─ marker replacement
                                           │
              index.html + dist/site/index.html        Offline HTML
                   connect-src 'self'                connect-src 'none'
                                           │
                              build-manifest.json + SHA256SUMS
```

At build time, the build compiles the project, tenant snapshot, finding review, evidence bundle, and signed evidence envelope schemas with Ajv. A virtual esbuild module provides the validators to the browser runtime. The same JSON Schema contracts therefore remain authoritative, without the browser having to compile Ajv dynamically or allow `unsafe-eval`.

The template marker is replaced exactly once by the minified IIFE bundle. The stylesheet and the application runtime (`<script id="appRuntime">`), which is maintained in readable form in the template, are condensed deterministically with the same esbuild settings; `tests/layout-e2e.mjs` reconstructs the source form from the template, checks it, and requires byte equality between the delivered script and `minifyApplicationRuntime`. An ES5 startup guard script (`<script id="startupGuard">`) placed before them shows a startup error card if one of the runtimes fails before the interface is built; after startup, the application takes over reporting unhandled errors. Artifacts are written through temporary files and rename. `build --check` detects stale generations; the reproducibility check builds in two isolated directories and compares each result byte for byte.

A tag-based workflow checks the candidate again, runs the full Chromium suite including visual regressions as well as the Firefox/WebKit core journey, enforces tag/package version equality, and publishes the offline artifact, manifests, release checksums, and a CycloneDX SBOM. Still open are the release signature, the provenance attestation, and decoupling the HTML app seed export from DOM/runtime IDs. Hashes and the SBOM are integrity and supply chain metadata, but not yet a publisher attestation.

## Shared import and trust pipeline

Browser and CLI call the same use case `assessImportText`. Only the environment adapters differ: the browser receives precompiled schema functions and Web Crypto helpers; Node uses its own schema, hash, and signature adapters.

For stored tenant snapshots, the read-only BFF calls the same Node assessment composition with enforced `externallyTrusted=false` and `allowDeletionAuthority=false`. Its contract test compares the complete projected assessment, including the six trust dimensions and diagnostics, against `nodeImportTrust`; a transport or BFF route therefore cannot upgrade a stored status without verification. If an existing top-level object is missing from a non-authoritative collection, the shared import plan produces a non-deletable `retained` entry. For this, the application persists only local `sourcePresence` evidence (`observed` or `absent-non-authoritative`) and shows the absence and last-observed timestamps in the review and in the inventory views.

The browser client adds no second trust logic. It knows only fixed `GET` methods under `/api/v1` on the same origin, uses the cookie session with `credentials: same-origin`, accepts neither tokens nor endpoint configuration, and fails closed on redirects, foreign origins, unexpected response contracts, sensitive material, and operations exceeding 15 seconds. The received snapshot is additionally assessed with `browserImportTrust`; here too, `externallyTrusted=false` and `allowDeletionAuthority=false` remain immutable.

```text
strict JSON without duplicate keys
  → document classification and migration
  → JSON Schema Draft 2020-12
  → domain semantics and references
  → hash/signature or integrity status
  → completeness and collection authority
  → freshness
  → review and explicit import plan
```

The result always contains exactly six mutually independent trust dimensions:

| Dimension | Statement | Fail-closed rule |
|---|---|---|
| Schema | structural contract and version | invalid blocks the import |
| Semantics | IDs, references, provenance, and domain invariants | invalid blocks the import |
| Integrity | content hash and, where applicable, external authenticity | unknown is not verified; a matching checksum of an unsigned file is shown as origin not verified |
| Completeness | required collections and declared run status | `partial` stays partial |
| Authority | suitability for baseline and deletion decisions | only external trust + explicit request + semantic suitability |
| Freshness | collection time against an explicit age/skew policy | stale, future-dated, or unsupported stays visible; a project file keeps the capture time of its data state, a CSV has none |

Raw graph bundles, normal project files, and manually loaded snapshots receive no deletion authority. A signed snapshot envelope is not upgraded to authentic in the browser without an external verifier. A transport or UI path therefore cannot delete missing records merely on the basis of apparent completeness.

### Scalable import review

The domain import plan remains the source for all object decisions; the browser interface presents it as a bounded working set. Search, collection and status filters, "open decisions only", live progress, at most 50 entries per page, and pagination are covered by E2E tests even with more than 60 conflicts. The bulk action sets only the visible rows to "keep existing state". Potential removals are not preselected and remain blocked without an object-specific decision. An unchanged export of the application's own is recognized on re-import without a model change.

### Scalable selection, evidence, and graph surfaces

Large embedded sets are not written to the DOM in full. Read-only summaries show at most twelve values plus an exact `+n more` counter; complete role assignments, matrix evidence, and device group ACL details remain reachable through whole-set search, pagination, and at most 50 simultaneously rendered records. The work context, assignment target, and ACL pickers use the same lossless 50-item contract for up to 20,000 principals. Searching or changing pages alters neither off-page selections nor unknown IDs or metadata.

The relationship graph keeps the complete index but limits its visible node set to twelve assignment targets per assignment and twelve scopes per assignment and data source. A semantic overflow node names the remainder and leads to the complete searchable assignment or device scope view; the project model, the JSON project file, and the XLSX file are not truncated. SVG, PNG, and draw.io contain only the drawn nodes.

The assignment device scope picker handles 2,000 device groups with at most 50 DOM options, full search, pagination, and preserved off-page selection. Its typed `group:`/`exact:` identities separate device groups from identically named exact custom scope values. The browser round trip preserves `deviceScopes`, `deviceScopeRefs`, `scopeRefs`, and `rawAppScopeIds` losslessly through editing, authoritative IndexedDB storage, reload, and export.

## Persistence and recovery model

`BrowserProjectRepository` still holds the active project state as
checksum-protected A/B revisions, but now works against an asynchronous
string storage port. On normal HTTP/HTTPS origins, IndexedDB is the
authoritative backend adapter:

1. Canonicalize the project, compute SHA-256, and carry the loaded base revision/checksum as a write precondition.
2. In an IndexedDB readwrite transaction, read the current head again and abort a stale save with `revision-conflict`.
3. Write the next monotonic revision to the inactive slot and the new head within the same transaction.
4. Then read slot and head back exactly and validate structure, revision, and checksum again.
5. In the UI, a conflict remains persistent; the local state can be exported, and the newer verified head can be loaded only deliberately.

`tests/indexeddb-project-storage.test.mjs` tests two competing writers at the storage level. `tests/e2e/multitab-persistence-conflict.spec.mjs` uses two real browser pages with the same IndexedDB and demonstrates the winning revision, the conflict gate, local export, and explicit reload. The LocalStorage context fallback still has no equivalently atomic cross-tab CAS guarantee.

A normal project reset is also a base-bound mutation: it requires `expectedRevision` and `expectedChecksum`, publishes an exact head lock by CAS, and removes head and slots only through a guarded compare-and-remove. A competing save before or during the deletion produces `revision-conflict` or `reset-raced` instead of removing the new state. The `force` path is permitted only while a recovery latch is active and compares the current raw bytes with the previously displayed recovery base before the reset. The same reset contract applies to the version repository.

Backend selection follows its own fail-closed authority boundary:

1. On a new origin, IndexedDB is opened and a small canonical
   authority marker is stored in `localStorage`. It names the database, store,
   namespace, and contract version; project data is not mirrored there.
2. If a valid LocalStorage A/B repository already exists, head and
   both slots are copied to IndexedDB as unchanged raw bytes, read back there
   byte for byte, and additionally loaded as the same revision and checksum.
   Only then is the authority marker written.
3. The previous LocalStorage bytes initially remain unchanged as a
   non-authoritative recovery copy. Subsequent revisions are written only
   to IndexedDB; a reset also removes this retained copy and
   verifies the removal.
4. A damaged LocalStorage repository is not migrated. Its existing
   recovery latch and raw data export remain active until a person decides.
5. Once the marker designates IndexedDB as authoritative, a temporarily
   unavailable database never leads to loading the potentially stale
   LocalStorage copy. Initialization stops with
   `authoritative-storage-unavailable`, and further changes remain in the
   session only.

LocalStorage is a context fallback only **before** an authority marker exists, when
IndexedDB is clearly unavailable in this browser context. An
ambiguous open failure or two different, still unmarked
repositories are not resolved by an assumed priority but
aborted fail-closed.

On load, head and both slots are checked independently. An intact alternative slot can be offered as a last-known-good candidate. Any inconsistency activates a recovery latch and with it the global Recovery Center, preserves head and slot raw bytes unchanged, and blocks further saves until the person explicitly:

- exports the raw data,
- accepts the verifiable candidate or deliberately continues with a baseline state, or
- resets the storage.

The Recovery Center shows diagnostic codes and raw data sizes, compares the candidate revision with the claimed head, and shows the tenant and object count of the verified candidate. Recovery writes this candidate only as a new, re-verified revision. Playwright covers the byte-exact download of the recovery documents, candidate acceptance including reload, and the separately confirmed project and version reset paths.

A damaged legacy project value and damaged named versions are also not silently overwritten. Named versions no longer live in a mutable LocalStorage array but in an isolated IndexedDB repository with its own namespace, two A/B slots, monotonic revisions, SHA-256 checksums, and atomic compare-and-set on head and inactive slot. The browser path requires an adapter with transactional CAS and does not silently fall back to non-atomic LocalStorage for versions.

The internal version document has a closed, versioned envelope. The version loader fully checks the envelope and every record, including allowed fields, stable and unique IDs, names, canonical UTC timestamps, count, and byte budget. Each contained project must additionally pass schema and semantics. A state that is formally checksum-valid but structurally or semantically invalid therefore likewise activates its own recovery gate and preserves the A/B raw data for export or confirmed reset.

The former LocalStorage array value is adopted only into an empty version repository. The migration parses it with duplicate-key rejection, validates the complete target document, writes it CAS-protected, and compares revision, checksum, and canonical content after reload. The app removes the legacy value only after this exact round trip; invalid legacy bytes are preserved behind the version recovery gate. If the LocalStorage repository is opened exceptionally because of a deferred IndexedDB migration, its facade is explicitly `recoveryOnly`: save and mutation remain blocked, the confirmed reset uses `force: true`, and only a subsequent reopening of the atomic IndexedDB repository may make the version path writable again.

A separate audit action, after a checkbox and an exact deletion phrase, removes
the IndexedDB project head, both A/B slots, a retained LocalStorage migration copy,
the legacy project value, and all local versions, and writes only a new
empty, verified project. Downloaded files and the baseline state
of an already exported HTML app are outside this browser deletion.
The project and version namespaces have no shared transaction boundary. The
full purge therefore drains local operation chains, loads the project and
version base fresh from the repositories under the jointly held origin-wide Web Lock,
and only then opens the confirmation dialog. After confirmation, it
acquires the same lock exclusively. Before a generation is published or a
reset is executed, a preflight compares both fresh CAS bases again;
a base that has changed in the meantime ends the operation without deletion and without a
persistent marker. Migration, save, rebase, copy, print, and export use the
lock jointly during normal operation.

Only after the preflight passes does the full purge publish a non-sensitive,
monotonic generation as `active`. Other tabs replace the project,
edit session, and versions with an empty RAM state, block all
data actions including native copy/cut/drag, close their handles, and do not
reload yet. Only after fresh proof of an exactly empty
version repository, the stored empty project, and both removed
legacy keys is the same generation persistently completed as `purged`; a
conflict after publication remains `cancelled` or, in the case of an ambiguous
partial state, `active` fail-closed.

If two tabs have confirmed the full deletion at the same time, only the
winner of the exclusive lock creates the generation. The closed marker v3 binds
the `purged` completion to the revision and SHA-256 checksum of the verified
empty project. The waiting tab reopens both repositories and adopts the
result idempotently only if exactly this project base, an empty
version repository, removed legacy keys, and the unchanged marker are verified again
together. A project that was changed afterwards is not accepted as a
deletion success but requires a new deliberate generation. The tab
creates no second generation and does not revive old data. Only
`purged` permanently blocks legacy migration; after `cancelled`,
unchanged valid legacy project and version data are permitted again. Token,
generation, and time references of the marker are checked relationally;
impossible chains remain in the invalid gate. The tombstone is not deleted or
reset and therefore also protects tabs that miss broadcasts. A generated
offline app reads only the non-sensitive app ID from
HTML metadata before this boundary and parses its tenant seed only after the gate. Without Web Locks, the
full deletion is deliberately disabled.
Named versions still have a deliberately bounded local budget,
but now their own transactional IndexedDB A/B/CAS contract. When
adding, renaming, and deleting individual versions, the UI addresses stable IDs and
additionally binds rename/delete to the observed name and
bulk deletion to the observed ordered ID list. After a
revision conflict, it can reapply once on the freshly loaded state without replacing other
records. A stale "Delete all" is aborted
without rebase so that versions added in parallel are
preserved. Oldest versions removed because of the limit are explicitly reported.

A browser E2E imports, saves, and loads a project with more than 5 MB and
20,000 principals from the authoritative IndexedDB A/B repository. A second
case tests the byte-exact migration and the blocked fallback when IndexedDB
later goes missing. This is not an unlimited long-term retention contract: browsers
can remove IndexedDB because of quota, profile cleanup, or storage eviction.
Competing tabs are not serialized through a global lock. The
IndexedDB repository does, however, check the expected revision and checksum atomically in
the same readwrite transaction and rejects stale saves with
`revision-conflict`. A real two-page E2E demonstrates the conflict block,
export of the local state, and deliberate loading of the newer verified head.
The separate version repository uses the same atomic CAS boundary; a
stale writer therefore cannot cause an independently added version to be
lost. `tests/e2e/multitab-version-persistence.spec.mjs` uses two real
pages to demonstrate the rebase of a stably addressed rename, same-ID rename/delete
conflicts, the fail-closed abort of a stale bulk delete and of a stale
full purge in the preflight before publishing a generation, the
purge/reload of a second tab without re-export or save of old tenant data,
native copy block without advisory signals, valid legacy migration after
`cancelled`, semantically invalid markers, and the gate-before-seed parsing of a
generated offline app, as well as a concurrent legacy array migration that completes without a false recovery
gate. An additional two-tab case confirms
two deletion dialogs simultaneously and demonstrates exactly one completed generation,
the verified idempotent adoption by the waiting tab, and the absence of
old tenant data after reload. The targeted stress run executed this case and
the stale preflight ten times each and passed 20/20 executions in total. The
shared origin-wide Web Lock serializes the
full purge against migration, save, version mutation, recovery adoption, and
local data output; the persistent generation additionally protects against missed
signals. Automatic semantic project merge and an equivalently atomic
project LocalStorage fallback are still missing. Both repositories are
origin-bound, locally modifiable state and neither a server repository nor a
compliance archive or backup. In particular, the audit remains outside an
append-only, signed, and identity-bound evidence contract.

## Implemented domain and product capabilities

### Identity-centric effective access

`exploreEffectiveAccess` derives deterministic, stable paths for a principal from the canonical project model and an explicit query. Each path connects the principal, an optional group route, assignment, and role with classified functions, scopes, activity period, provenance, and stable IDs. Direct and transitive memberships are used only from the supplied edges; the current time and membership completeness are never assumed implicitly.

The result status separates `confirmed`, `modeled`, `possible`, `inactive`, and `indeterminate`. A missing path can count as absence only within the captured model: sources must be reviewed and current, memberships complete, and the derivation free of errors or warnings. Partial, stale, or purely modeled data as well as retained objects that were last not observed are downgraded. Unsupported portal activation must not be inferred from an assignment. Provider actions with an unknown classification or unknown permission level are preserved in a separate list; without a classified function, no confirmed access is claimed.

`assessAssignmentActivity` provides the same pure
PIM time check for explorer and graph with the half-open validity interval
`[start, end)`. The graph explicitly names time-active model paths;
the matrix shows permissions in the role model. The explorer uses the current,
explicitly passed evaluation time and shows the collection time separately. The
identity list paginates all matches with at most 50 options. The existing
user/group contract is preserved; known service objects are not confirmed as
a group effect because type support is still incomplete.
The limits are listed in the status document.

Device groups are correlated exclusively through explicit device scopes or traceable ACL references. The domain report explicitly marks these links as not proof of effectiveness, because rule rank, device matching, and portal effect require separate evidence. The UI offers principal search, status filters, semantic path cards, diagnostics, and a handoff to the relationship graph; a dedicated Playwright flow tests deep link, keyboard switching, indirect path, and 320 px layout without inner horizontal overflow.

### Reverse access search and data state comparison

`findAccessHolders` answers the reverse question: who holds a permission or reaches a device scope. It starts at the matching assignments and follows the memberships down, so that people without a matching assignment are never evaluated. `prepareAccessModel` supplies both directions with the same indexes and rules; a test compares every path and status with `exploreEffectiveAccess`. Assigned groups without known members, roles with unmapped actions, and incomplete memberships are part of the result, because they can hide people. Access to a device scope is a correlation by scope or access list, as in the identity view; only Global and Security Administrators are listed as reaching every device, other Entra roles are at most possible. Roles with an unknown effect, unknown members of access groups, unresolved scopes, and data sources that are switched off are part of the result as well. The documented rules (effect of Entra roles, included permissions) are in `src/domain/defender-access-rules.mjs`.

`buildProjectChangeReport` compares two states of one tenant. It evaluates each state at its own capture time and reports per person what was gained or lost and through which membership, assignment, role, or scope. It uses the same evaluation per permission as effective access, so that a role with an unknown effect appears as not certain instead of no change. Provider IDs decide whether two objects are the same. An object that a source without deletion authority does not contain is `unobserved`, and data that only one state contains is `first-captured` or `no-longer-captured`; neither counts as a change of rights. A randomized test uses `exploreEffectiveAccess` as an independent reference. The comparison is a review aid in the local application and does not replace the command-line comparison of two signed snapshots.

### Evidence quality (technically: Evidence Health)

`evaluateEvidenceHealth` condenses schema, semantics, authenticity, completeness, authority, and freshness deterministically into `healthy`, `degraded`, `unhealthy`, or `unknown`. Each dimension delivers status, metrics, and sorted findings; `readyForAuthoritativeUse` is set only when all dimensions have passed. The overview shows this assessment for imported evidence. Each dimension opens an accessible drill-down with source, measured values, diagnostic code and path, and recommended action.

### Guided core workflow

The visible overview review path connects import/sync, the six trust dimensions, effective access, finding decision, a real scenario diff, the deliberately unsigned evidence bundle, and the optional return path of an external signature. The six status values are derived exclusively from the existing project, sync/trust, finding review, scenario, evidence, and audit state; "Explain access" is conservatively labeled only as ready, not as already reviewed. A real signature verification is green only in the running session; after reload the workflow requests a new verification, and after a domain change to the project it labels the local note as superseded. Links lead to the canonical workspaces including `#/plan`; trust and findings focus the real overview sections. `tests/e2e/guided-core-workflow.spec.mjs` demonstrates the continuous journey as well as the overflow-free 320 px/axe state; `tests/e2e/signed-evidence-roundtrip.spec.mjs` demonstrates the signature return path. There is no Microsoft write path; real design partner, screen reader, and touch acceptance are separate open gates.

### Evidence bundle: external signature round trip

The browser still exports only an unsigned, locally generated evidence bundle; private key material is neither accepted nor retained. After an external CLI signature, **Versions and audit log** can check four explicit local files: the signed envelope, the separately retained Ed25519 SPKI public key, the hash-bound source project, and the hash-bound trust source. The browser uses the exact precompiled evidence schemas, RFC 8785/SHA-256, and Web Crypto. It rejects fail-closed unknown contracts, duplicate keys, private keys, non-canonical signatures, wrong key fingerprints, tenant/project/time deviations, manipulated content, wrong sources, and a deviation from the currently stored domain project state.

After a successful check, exactly one local verification note is persisted through the base-bound project repository. It contains only hashes, IDs, timestamp, result, and counters – neither the public key nor source documents. This note is a mutable local workflow pointer, not a signed or tamper-evident attestation. Therefore only a WebCrypto check executed successfully immediately in the same browser session sets the workflow and `#/plan` to "Signature confirmed". After reload, the domain-matching note remains visible but requires re-verification; every relevant domain change makes it superseded. Without successful CAS persistence, no note and no audit event is published. There is neither upload nor restore, apply, or tenant write.

### Scenario diff and blast radius

`buildScenarioDiff` compares the baseline and the local draft across principals, Unified/Entra roles, assignments, derived scopes, and device groups. The result contains add/change/remove, affected direct and indirect objects, stable totals, and a justified risk level. The canonical `#/plan` workspace shows the scenario impact only with an active local draft, opens object changes sorted by risk with stable ID, changed paths, before/after, risk factors, and a five-dimensional blast radius, and adds a conservative restore/dry run. Trust, a computable diff, open findings, and the external signature verified in this session are explicit gates. Read-only snapshots remain unchanged; tenant apply is visibly disabled and has neither an action key nor a handler.

### Guided Unified RBAC migration

`buildUnifiedRbacMigrationPlan` produces a deterministic, exportable
read-only plan from observed Entra source roles and
explicit `copiedFrom` provenance. It separates source evidence, mapping coverage, assignment/scope
reviews, principal resolution, unknown provider actions, scenario validation,
finding attestation, evidence export, and external cutover as separate gates.
Missing target roles, unresolved principals, or unknown actions remain
visible gaps or blockers; a local copy does not claim
semantic equality.

The graph view shows status and gaps, can create a local custom role as a
planning target, and exports the plan as well as a non-executable
rollback frame. Entra effect remains additive until an authorized external
operator ends it outside the app. `mode` remains `read-only-plan`, all
cutover/rollback steps are `executable: false`, `tenantWriteAvailable` is
`false`; there is no apply path.

### Community policy packs

Policy packs are versioned, declarative JSON documents. Validator and schema limit targets, operators, expression depth, rule count, and JSON pointers. Evaluation executes no foreign JavaScript code and produces stable finding IDs from pack, version, rule, and target object. A built-in baseline and validated local community packs are usable in the interface. Under `community/policy-packs/` there are additionally three code-free starter packs for identity and least privilege, device scope hygiene, and change and evidence hygiene. The verifier checks them against the schema, domain, and publication contract, produces 12 deterministic findings against a purely synthetic project, and assesses identical versions, patch/minor/major upgrades, downgrades, pre-releases, and opaque changes fail-closed. The browser UX shows publication diagnostics and change classes, treats identical re-imports idempotently, replaces compatible patch/minor versions atomically based on the stable pack ID, refuses drift, downgrade, and insufficient version jumps without a state change, and requires an explicit review confirmation for major/pre-release candidates. Installation, upgrade, export, and removal remain a management task separate from the actual finding work list.

Publisher fields are currently metadata only. Namespaced IDs and strict SemVer are a source convention, not a public namespace reservation. Signature, registry, and cryptographically verified maintainer identity are still missing and must not be implicitly presented as trust before an open catalog.

### Unified finding work list, review, and attestation

Deterministic built-in analyses and community policy findings appear in
a shared work list sorted by severity and review status.
Each row shows its origin, stable ID, affected subject, and evidence
scope. Both finding kinds use the same details/review path; the
origin is neither unified nor hidden in the process.

Finding reviews have the controlled states `open`, `triaged`, `accepted-risk`, `remediated`, and `exception`. Permitted actions atomically produce an attestation and the corresponding audit event. Owner, decision, evidence, exceptions, expiry, and re-review are validated for domain correctness. The UI integrates triage and persists reviews in the project model.

The attestation is currently a structured local record, not a cryptographically signed identity attestation. Actor IDs are entered and not yet confirmed by an identity provider.

### Signed snapshots and restore planner

The CLI supports RFC 8785 canonicalization, SHA-256, Ed25519 key generation, signing, and verification against tenant, snapshot, content, key fingerprint, and optional signature age. The restore planner computes deterministic steps for supported custom Defender roles and assignments, checks cross-tenant, authority, freshness, principal, scope, and contract gates, and reports risk and human approval.

The planner is intentionally read-only: `writeImplemented` is `false`; no HTTP client or write executor exists. Built-ins and objects not established as custom in the domain are not released for change.

### Snapshot sync and drift

The application and domain layer has a testable polling core with a distributed lock, backoff/jitter, hash verification, high-water/future-skew protection, partial overlay, and atomic publication. Tenant drift and Microsoft contract drift are modeled separately. The local server path composes an app-only token provider, a fixed Microsoft read transport, a Graph/MDE collector, the same trust pipeline, a lease, and a tenant-partitioned file store. Monotonic fences, immutable commits, POSIX file/directory fsync, and fault injection secure the authority; only one program version may run against a store, and Windows namespace durability is explicitly best effort only. In addition, there is a reference BFF with a fixed GET route set, mandatory authentication, IDOR protection before the store, repeated shared snapshot assessment, six trust dimensions, and credential leak protection. The reference browser client can read health, session, authorized tenant list, tenant detail, sync status, and snapshot variants through this fixed same-origin contract. The multi-tenant portfolio view of the reference client (reference code only) lives only in RAM, opens after the session/allowlist check without a tenant detail wait cascade, and hydrates at most twelve details progressively with four workers; on tenant switch, the domain baseline state is replaced after a local restore point and not mixed. The collection service also stores failed runs with cause, failed attempts, and backoff, retries transient errors page by page while honoring `Retry-After`, treats HTTP 403 on individual Defender endpoints or groups as a partial state, treats HTTP 404 on the device inventory as an empty inventory, and requests the MDE token for the resource `https://api.securitycenter.microsoft.com`. The local read service selects only data states that pass the trust assessment and reports rejected files through the synchronization state. Production OIDC/reverse-proxy operation, hosted tenant isolation, and a concrete HA repository are not part of the project and not pursued.

## Quality baseline

| Layer | Covered today | Next expansion |
|---|---|---|
| Unit/domain | Semantics, graph, effective access, import plan, evidence including browser WebCrypto verification and the domain review state hash, scenarios, Unified RBAC migration, policies including publication/upgrade contract, reviews, drift, sync, restore | property and mutation tests |
| Contract/fixture | Project including local evidence verification note, tenant snapshot, signed snapshot, and signed evidence envelope, provider drift | curated real, anonymized payload history |
| Persistence | authoritative IndexedDB A/B project repository plus isolated IndexedDB A/B version repository; additionally tenant-partitioned server file store with CAS, lease ID, monotonic fence, immutable commits, POSIX file/directory fsync, crash fault injection, permanent mixed-version marker, and fail-closed legacy writer detection | browser quota/eviction, automatic project merge, atomic project fallback contract; a production HA/object store repository is not pursued (scope frozen); Windows directory fsync remains `unavailable-best-effort` due to the platform |
| Regression | Layout, edit protection, Unicode, draw.io up to 2,000 scopes, and eight versioned Playwright image baselines evaluated only in Chromium for the light base state, draft, dark error overlay, dark file snapshot, mobile read-only scopes, selected effective access path, active gated change plan, and 320 px review path | further view/overlay/theme combinations; engine-specific visual strategy only where there is a robust need; golden files for all export formats |
| Browser E2E | full Chromium suite and core journey in Chromium, Firefox, and WebKit; included are `#/plan`, guided review flow, snapshot import regression, community pack update, signed evidence return path, storage errors and session-only operation, notices and header, as well as the browser start-time SLO for the large synthetic profile (S7) with 20 fresh Chromium contexts against a budget of 5,000 ms. The most recently measured values are in the status document. All package E2E entry points are serialized before build and browser start by an atomic working tree lock. | full Firefox/WebKit all-states matrix, manual acceptance with real browsers and touch devices, and a controlled live tenant acceptance run |
| Accessibility | full axe/keyboard states in Chromium: no serious/critical findings in light/dark across primary views as well as selected opened import, evidence, scenario, finding, dirty, recovery, role drawer, filter, graph search, migration, and branding error states; the three-engine core additionally checks mobile scopes for serious/critical axe findings | full manual WCAG 2.2 AA/VoiceOver/NVDA/JAWS acceptance and all-states in Firefox/WebKit |
| CI/release | exactly pinned Node/npm runtime, verify, full Chromium suite with visual regressions as well as Firefox/WebKit core journey, minimal permissions, pinned actions, tag workflow with SBOM and checksums | publisher signature, provenance attestation, dependency/secret scanning, and documented manual browser matrix |

## Remaining coupling points and risks

| Area | Current state | Risk | Target seam |
|---|---|---|---|
| Presentation | large template strings and central event delegation | wide blast radius for changes, focus and XSS defects hard to isolate | semantic views and small components |
| State | global mutable `state` plus edit session | implicit side effects and inconsistent command gates | `ProjectStore` with commands/queries |
| Remaining domain | model factory, catalogs, parts of graph path evaluation and normalization inline | a UI change can affect domain logic | `domain/project`, `domain/scopes`, and clearer graph queries |
| Import UI | trust assessment and import plan modular, scalable review implemented, dialog composition partly inline | shared trust is strong, application of the source adapters still coupled | per source parser/mapper plus an extracted `ImportReview` component |
| Export | many formats access state/DOM helpers directly | golden and security regressions hard to separate | immutable `ExportContext`, one adapter per format |
| local persistence | project and named versions live in separate IndexedDB A/B repositories; both use transactional CAS, strict read-back verification, and their own recovery gates. A shared Web Lock serializes the cross-namespace full purge against normal data operations; LocalStorage additionally holds the non-sensitive monotonic purge generation, the authority/recovery copy, and, before a successful migration, the legacy version value | quota/eviction remain platform-dependent; no backend, no automatic project merge, and no equivalently atomic CAS guarantee in the project LocalStorage fallback; without Web Locks the full purge remains disabled | further storage/crash fault injection, merge strategy, and later a server-side revision-capable repository |
| local reviews | structured but browser-local actor/audit data | no proof of identity or immutability | Not pursued (scope frozen): BFF attestation service with OIDC and hash chain |
| Live data | contracts, sync core, app-only token provider, bounded Graph/MDE collector, file store, lease, secure read-only BFF reference slice, and fixed same-origin SPA client composed locally | no real live tenant acceptance; no production OIDC/reverse-proxy, HA, or hosted isolation operation | controlled design partner acceptance; not pursued (scope frozen): OIDC/HTTPS, operational secret/certificate management, HA repository, and tenant isolation |
| Multi-tenancy | RAM-only portfolio of the server-authorized tenant list; switching adopts a tenant into a fresh domain state, no hosted isolation | the UI boundary prevents local mixing but proves neither a server-side tenant partition nor operational isolation | Not pursued (scope frozen): tenant partition, authorization, cache/repository keys, and isolation tests |
| Managed write | only dry run and explicit non-support | Microsoft beta/portal limits, irreversible scope | none planned; not pursued (scope frozen) |

## Architecture decisions that should be retained

1. Modularize evolutionarily; no framework rewrite on account of file size alone.
2. Keep Microsoft payloads at the adapter edge and preserve unknown additive fields in `raw`/`extensions`, except for service principals, which keep a fixed field list.
3. Show missing evidence as `unknown` or `partial`, never as empty or healthy.
4. Treat design, read-only snapshot, read-only live, and scenario as explicit capabilities.
5. Check collection authority and cryptographic authenticity separately.
6. Stabilize read-only, provenance, diff, and recovery before any managed-write attempt.
7. Do not unify Entra, Defender, and Azure RBAC into one undifferentiated role.
8. After IndexedDB authority is set, never silently fall back to an older LocalStorage copy.

Automated accessibility and 320 px coverage is not manual
usability or conformance evidence. The still open procedure for five independent
design partners and the VoiceOver/NVDA/JAWS matrix is defined in the
[design partner, usability, and manual accessibility acceptance contract](../product/design-partner-validation-protocol.md).
The supplementary [machine-readable gate contract](../product/design-partner-validation-data-contract.md)
checks five identical candidate hashes, TTFI, and the coherent
review-to-bundle path, A01–A12, P0/P1, preflight, and sign-offs, but produces no
human evidence. As long as the result template and referenced raw observations
are not complete, no TTFI, task success, or manual
WCAG results are claimed.

The product North Star is computed without telemetry egress directly from the local
project model. `src/domain/north-star-metrics.mjs` accepts an
explicit UTC measurement period, deduplicates local projects, and counts only valid
terminal finding review attestations with owner, decision, and
substantive evidence. Any invalid input suppresses the entire result;
the output contains only monthly and total aggregates. The browser app
currently evaluates exactly the active local project. A later
cross-organization aggregation requires a separately approved,
data-minimizing product contract and is not implicitly enabled.

## Owner and release decisions

The project is published as open source under Apache-2.0, with the matching `LICENSE` and `NOTICE` files; 0.4.0 is the first public release. Contributions follow DCO 1.1, vulnerabilities are reported through GitHub Private Vulnerability Reporting, and the sole maintainer `@gemujekt` is code and release owner. The Code of Conduct and governance documents record these decisions, and the [owner decision record](../product/community-release-owner-decision-record.md) summarizes them. `npm run release:check` treats missing machine-readable markers or files as a hard failure and passes. The CI, release and GitHub Pages workflows have run successfully on GitHub. Still open is a complete acceptance run against a real tenant.

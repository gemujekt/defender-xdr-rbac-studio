# Build, deployment and release contract

Updated: 23 December 2026 · version `0.4.2`

Binding evidence base, assumptions and open acceptance items:
[`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`](STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md)

## Supported modes of operation

The app remains deliverable as a single browser artifact and supports three clearly separated modes of operation:

1. local preview through the bundled Node servers (`npm run dev` without, `npm run dev:live` and `npm run dev:live:connected` with a read-only retrieval service),
2. hosting `dist/site/index.html` under an HTTPS origin, used either purely locally or with a same-origin read-only BFF under `/api/v1`,
3. distributing `dist/defender-xdr-rbac-studio.html` as a standalone
   offline file.

The source contains a fixed GET-only BFF vertical slice for auth, tenant,
trust and disclosure boundaries, the matching browser client and a
RAM-only MSSP portfolio. It also contains the local collection service
(`npm run sync:tenant`) with app-only sign-in, a Microsoft Graph and
MDE collector, lease locking and durable file storage, as well as the local
single-origin composition `npm run dev:live:connected`. The browser code is part
of the hosted artifacts; the collection service and servers are Node processes and not
part of static hosting. A production OIDC adapter, concrete
operating infrastructure, proven multi-tenant isolation and a
tenant write path are not part of this deployment and are not pursued: the
feature scope has been frozen since 7 November 2026 as a local, single-user
view. The hosted and MSSP passages below describe the contract of the existing
reference code only; the project neither provides nor maintains a hosted
service.

A durable local working state requires a normal HTTP/HTTPS origin
with IndexedDB available. The offline artifact remains portable, but
browsers may restrict persistence and Web Crypto differently under `file://`.

## Environment diagnostics before the first start

```bash
npm run doctor
```

`scripts/check-environment.mjs` checks the local prerequisites of the
documented commands without installing or changing anything or contacting a
tenant: Node.js and npm versions against `.node-version` and
`packageManager`, installed project dependencies, existing build artifacts
within the size budget, the free preview port `8765`,
writable working directories under `var/`, and the optional tools
PowerShell 7.4+, Poppler, Playwright Chromium and Git. Each finding names the
command that needs it and the remedy. `ERROR` means that a required command from the guide
would fail on this machine (exit code 1);
`NOTICE` concerns optional tools or later setup stages. `--json`
provides the report in machine-readable form for a ticket or support bundle, `--strict`
also treats notices as errors, for example for a reference machine.

## Reproducible build

The reference runtime is pinned to Node.js `24.14.1` in `.node-version` and to
npm `11.11.0` in `package.json`.

```bash
npm ci --ignore-scripts
npm run doctor
npm run build
npm run verify
npm test
npm run test:e2e
npm run test:e2e:chromium
npm run test:e2e:cross-browser
npm run test:a11y
```

`npm test` is an alias for the complete Playwright browser matrix. For quick local structure and
layout regressions without a browser, `npm run test:static` is explicitly available.

Among other things, `npm run verify` checks that the generated artifacts are current and
that two isolated builds are byte-identical. The result is in:

- `dist/site/index.html` for static hosting,
- `dist/defender-xdr-rbac-studio.html` for offline use,
- `dist/THIRD_PARTY_NOTICES.txt` with the license texts of production dependencies,
- `dist/build-manifest.json` with artifact metadata,
- `dist/SHA256SUMS` with SHA-256 checksums.

With an explicit, source-bound time,
`npm run verify:release-reproducible` additionally produces `dist/release-bundle/`. The
verifier builds the complete bundle twice in separate temporary
directories, requires identical file sets and byte-identical content, and only then
promotes exactly one of the two verified states. The directory
contains the offline HTML, build manifest, internal hash manifest,
third-party notices, the normalized runtime SBOM, the closed
`release-bundle-manifest.json`, `RELEASE-SHA256SUMS`, the project `LICENSE`
(Apache-2.0) and the project `NOTICE`. `dist/` is ignored build output and therefore leaves no
untracked release files behind during local verification.

`index.html` and `dist/site/index.html` contain `connect-src 'self'`; only these
hosted variants may address the fixed read API of the same origin. The
standalone offline file contains `connect-src 'none'`. The differing CSP is
part of the deterministic build contract and not artifact drift.

Generated HTML files are not edited manually. The product source is
`src/presentation/index.template.html`; shared business logic is bundled from
`src/`. The build deterministically compacts three components with
esbuild: the stylesheet, the bundled shared runtime module and the application runtime
maintained in readable form in the template. The static contract
`npm run test:static` reconstructs the readable source form from the template,
requires byte equality between the delivered script and deterministic
minification in the site and offline artifacts, and keeps the standalone file under
2,800,000 bytes. A start guard script placed before it and deliberately written in ES5
shows an explained start-failure card if a browser cannot run the ES2022
runtimes or if startup fails before the interface is built;
after startup, the application reports unhandled runtime errors as an
error message with diagnostics. The build copies the Apache-2.0 `LICENSE` and the
project `NOTICE` to `dist/` and `dist/site/` and additionally embeds the project license and
third-party notices in every HTML artifact.

## Local preview

```bash
npm run dev
```

The server binds exclusively to `127.0.0.1:8765`, disables caching and
delivers the same security header contract that is recommended for static hosting.
On startup it reports “Static server ready: http://127.0.0.1:8765/”. If the
port is in use, it ends with exit code 1 and the message “Static
server: port 8765 is already in use. …”; `npm run doctor` shows the state
beforehand. After `npm run build`, a different port can be chosen directly with
`node scripts/serve-static.mjs --port 8766 --root .`; the static server
knows only `--port` and `--root`, and other or invalid parameters end it with
exit code 2. For the live preview, the equivalent is
`node scripts/serve-live-readonly.mjs --port 8766 --root . --snapshot-dir var/live-snapshots`
or `--store-dir var/live-store`
([Local live read-only preview](connectors/local-live-readonly-preview.md)).
For an unreadable file, or one that disappeared while being served, the
server answers only that request with 500 or 404 and keeps running.
It is a preview and test server, not a hardened internet server. It delivers
`connect-src 'self'` for root/site HTML and `connect-src 'none'` for the
standalone offline file; this server provides no production BFF.

## Required HTTP headers

An HTTPS host should set at least the following headers for `index.html` or
`dist/site/index.html`:

```text
Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-src 'none'; frame-ancestors 'none'; worker-src 'none'
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Origin-Agent-Cluster: ?1
Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()
Referrer-Policy: no-referrer
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
X-Permitted-Cross-Domain-Policies: none
```

Because of the embedded runtime, the current standalone file still needs
`'unsafe-inline'` for script and style. `unsafe-eval`, external scripts and
cross-origin connects are not required. For
`dist/defender-xdr-rbac-studio.html`, the same contract must be delivered with
`connect-src 'none'`; this stricter directive is already embedded in the
document. A change to this shared contract must be tested with
browser E2E, exports and offline operation.

## Hosted live read-only BFF

Reference only, not planned: hosted multi-user and MSSP operation is outside the
scope frozen on 7 November 2026. This section documents the boundary the
existing browser client enforces, for readers who study or reuse the code.

The browser client is not configurable: it uses only the
current origin, the fixed prefix `/api/v1`, known GET routes and
`credentials: same-origin`. Tokens, alternative endpoints, generic URLs and
write methods are neither UI nor client options. A production deployment
must therefore publish the SPA and the BFF behind the same HTTPS origin, for
example through a reverse proxy:

```text
https://rbac.example.org/         → dist/site/index.html
https://rbac.example.org/api/v1/  → hardened read-only BFF
```

CORS is not required for this contract and should not be enabled as a
workaround. The session is set server-side; for production, at least
`HttpOnly`, `Secure` and a deliberately chosen `SameSite` attribute are
required. BFF responses must meet the implemented `no-store`/security
header contract, the JSON content type and the closed response contracts.
The client limits response sizes and the entire operation, including the
local trust assessment, to 15 seconds by default.

The MSSP portfolio holds the session, tenant list and tenant summaries in memory only.
When another tenant is loaded, a local restore point is created before the switch
and the business project state is replaced;
tenant data is not merged. A snapshot that is locally assessed again
never receives deletion authority. These client boundaries do not replace a production
OIDC integration, tenant-partitioned repository and cache keys,
server-side authorization, rate limits, auditing, retention, backup or
isolation tests. Corresponding server and infrastructure adapters are not
deployed in this repository.

## Path, cache and browser state

The app has no external runtime assets and can therefore be served under a
subpath. The HTML should be replaced atomically with every release. For the HTML,
`no-store` is recommended during preview and controlled rollouts;
immutable file names only make sense once assets are versioned separately.

On normal supported browser origins, the active project state is in
IndexedDB. The head and both slots keep the canonical A/B contract with a
monotonic revision, SHA-256 checksum and read-back. A small canonical
authority marker in `localStorage` names the database, object store, namespace and
contract version; it does not contain the current project state.

On the first start of an updated app on the same origin, an existing valid
LocalStorage A/B repository is copied as unchanged head/slot bytes
to IndexedDB, read back byte-exactly there and loaded as the same revision
and checksum. Only after these checks is IndexedDB marked as authoritative.
The old LocalStorage bytes initially remain unchanged as a
non-authoritative recovery copy; later project writes change only
IndexedDB. A damaged LocalStorage state is not migrated automatically
but keeps its recovery gate.

Named local versions use an IndexedDB namespace isolated from it
with its own head, two A/B slots, monotonic revisions, SHA-256 checksums and
transactional compare-and-set. The browser path requires the atomic
IndexedDB adapter and has no LocalStorage fallback for versions.
The earlier LocalStorage array value is only a migration source: it is parsed with
duplicate-key rejection, strictly validated as a closed version document including all
contained projects, written exclusively into an empty repository
and then read back exactly. Only after a successful round trip
is the legacy value removed. On errors, the raw data remains exportable and
all version writes are blocked until a confirmed reset. If a
deferred IndexedDB migration opens the LocalStorage adapter only for recovery,
save and mutation are technically blocked there. After the confirmed
`force` reset, the app must reopen the repository and obtain the atomic
IndexedDB adapter before version writes are allowed again.

Once the project marker is set, falling back to the now outdated
LocalStorage copy is forbidden. If IndexedDB is then unavailable, the app starts
without verified durable persistence, reports the error and treats further
changes as session-only; the old state is not overwritten. Before a
project marker exists, LocalStorage is a context fallback only if IndexedDB is
clearly unavailable in that context. Ambiguous open errors or
contradictory unmarked repositories end fail-closed.

IndexedDB and `localStorage` are bound to scheme, host and port. A change
from HTTP to HTTPS, or of host name or port, therefore appears like a new empty
origin. A mere subpath change on the same origin does not change the storage
space. Before any origin change, required projects, evidence and local
versions must be exported and the import on the target origin tested with a copy;
neither the project migration nor the version migration can read data from another
origin.

A Chromium E2E saves and loads more than 5 MB of project data with 20,000
principals through the IndexedDB A/B repository and additionally checks the byte-exact
migration and the blocked authority fallback. This does not imply an
unlimited storage guarantee: browser quotas, profile cleanup and storage eviction
can affect IndexedDB as well. The app currently does not request guaranteed
persistent browser storage and has no server-side backup.

Two further Chromium cases check the assignment device scope picker with 2,000
device groups, at most 50 simultaneously mounted DOM options, complete
search, pagination and preserved off-page selection. Typed `group:`/`exact:`
identities prevent confusing identically named device groups with
exact custom scope values. The round trip through editing,
authoritative IndexedDB A/B persistence, reload and project export preserves
`deviceScopes`, `deviceScopeRefs`, `scopeRefs` and `rawAppScopeIds` losslessly.

Further scaling cases demonstrate read-only summaries with at most twelve
values and an exact `+n more` counter, as well as complete, searchable and paginated
assignment, matrix evidence and ACL details with at most 50 simultaneously
rendered records. The graph renders at most twelve
assignment targets per assignment and at most twelve scopes per assignment/data source;
semantic summary nodes hand over to the complete searchable source without
truncating project or export data.

The authoritative IndexedDB repository publishes slot and head in one
transaction and compares the expected revision and checksum in the process. If a
stale tab saves, the operation ends with `revision-conflict`; the interface blocks
further writes and offers to export the local state and to deliberately load the
newer verified head. A jointly held Web Lock coordinates
these operations with the exclusive full deletion, but replaces neither the
transactional CAS contract nor an automatic merge. The LocalStorage fallback, intended only for
restricted browser contexts, has no equivalent cross-tab atomic
CAS guarantee.

Normal project and version resets also require the previously loaded revision
and checksum. An atomic head lock plus guarded compare-and-remove prevents
a stale delete dialog from removing a state saved in parallel; a race
ends as a conflict. `force: true` is reserved for the already active recovery path
and checks the displayed raw bytes again before removal.

The separate version repository enforces the same revision/checksum CAS.
The UI addresses add, rename and single delete through stable IDs
and additionally binds rename/delete to the observed name. A
bulk delete contains the ordered list of observed IDs. After a conflict, the UI can apply a stable
single operation once to the newly loaded state;
a stale “Delete all” is aborted without a rebase. This means a tab cannot
silently remove a version that was added or changed in parallel.
`tests/e2e/multitab-version-persistence.spec.mjs` uses two real pages to check
exactly this rebase/abort path, same-ID rename/delete conflicts and, in addition,
the concurrent migration of a valid legacy array without a false
recovery gate. This is still not a collaborative backend: for production
local project work, one
editing tab per origin remains the safe way to operate; before profile cleanup,
browser change, origin change or larger updates, a project/evidence
and version export must be created. Local audit data is not append-only, not
signed and not bound to a verified identity.

Named versions occupy at most 32 MiB or 990,000 JSON values
and at most ten versions. If there is not enough space for a new version,
the version store removes older versions, oldest first; the new
version is always kept. The “Save version” dialog shows the usage
and announces such removals in advance. A single version over the budget
is rejected with `snapshot-too-large`; the interface then recommends
exporting as a JSON file.

A full LocalStorage no longer prevents IndexedDB persistence: if
writing the authority marker fails, the app removes a byte-identical legacy
LocalStorage copy and writes the marker again; otherwise persistence
continues without a marker and the interface reports “Part of the browser storage is full”. Only a differing or non-removable
LocalStorage copy stays fail-closed. If the browser itself denies storage access,
the app deliberately starts in session-only operation (“Browser storage unavailable”, header “Session only · browser storage blocked”) without any
storage access; a temporarily unreadable project results in “Saved
project currently unreadable” with “Reload page”, without any data being
written.

The “Delete all local data” action spans two separate
repository namespaces and is therefore not a global IndexedDB transaction. It
drains all local operation chains beforehand and freshly loads the project and version base
from both repositories under the jointly held origin-wide Web Lock.
Only then does it open the confirmation dialog. After confirmation,
it acquires the lock exclusively; normal migrations, saves, version mutations,
copy, print and exports hold it only jointly. A preflight compares both
fresh CAS bases once more before any deletion generation is published or
a reset is executed. A changed base ends the operation without a marker
and without deletion.

After a passed preflight, the app publishes a monotonic `active`
generation, uses the base-bound resets and tracks
phase progress. Other tabs immediately clear the visible RAM, block all
data actions including native copy/cut/drag, close their handles and
wait without a reload. Only after fresh proof of an exactly empty
version repository, the verified saved empty project and both
removed legacy keys is the generation persistently completed as `purged`.
A conflict after publication ends persistently as `cancelled`; only
`purged` permanently suppresses legacy migration, while `cancelled` allows valid
unchanged legacy data again on a safe restart.

If two tabs confirm the purge at the same time, only the winner of the
exclusive lock creates a generation. The closed marker v3 binds `purged` to the
revision and SHA-256 checksum of the verified empty project. The waiting tab
reopens both repositories after the lock and adopts the generation
idempotently only if exactly this project base, an empty
version repository, removed legacy keys and the unchanged marker are again
jointly verified. Subsequent project drift is rejected and
requires a new deliberate deletion generation. The tab creates no second
generation. Relationally impossible marker chains stay in the
invalid gate; an ambiguous reset outcome stays `active`, fail-closed. The
tombstone is preserved monotonically and therefore also blocks a stale tab without
a broadcast before save, rebase or export. Generated offline apps expose only their non-sensitive app ID before the gate
and parse the embedded tenant seed
only afterwards. Without Web Locks, full deletion is disabled and
the browser's storage management is the safe fallback. The multi-tab E2E demonstrates
generation-free preflight abort, successful reload without re-export or
save of old tenant data, native clipboard blocking, legacy migration after
`cancelled`, gate-before-seed parsing and the idempotent convergence of simultaneous
confirmations. The targeted stress run executed the simultaneous confirmation and the
stale preflight ten times each and passed 20/20 executions in total.

Opening directly via `file://` is a convenience option. Persistence and Web Crypto
may be restricted depending on the browser; for reliable local work,
the HTTP preview is preferable.

The automated browser contract is deliberately two-tiered:

- `npm run test:e2e:chromium` runs the complete Chromium suite against the
  release artifact. This includes, among others, the large IndexedDB project,
  20,000-principal summaries and detail browsers, the assignment device scope
  picker with 2,000 device groups, the bounded graph display with semantic
  summary nodes, the lossless scope/IndexedDB/export round trip, recovery,
  the origin-transparent built-in/community findings list, guided Unified RBAC
  migration, selected open accessibility states and eight versioned
  visual regressions. Each of them has one reference image per platform
  (`-darwin` for macOS, `-linux` for Ubuntu CI), because font rasterization
  differs between the two by more than the comparison tolerates. After an
  intended visual change, record both sets: on macOS with
  `node scripts/run-playwright-e2e.mjs tests/e2e/visual-regression.spec.mjs --project=chromium --update-snapshots=all`,
  and for Linux with the same command inside the
  `mcr.microsoft.com/playwright` container image that matches the installed
  Playwright version.
- `npm run test:e2e:cross-browser` runs `cross-browser-core.spec.mjs` in
  Chromium, Firefox and WebKit. The core journey checks startup and context,
  activation of editing mode, change and save, IndexedDB reload,
  project download, mobile scope cards at 320 px, the absence of serious or
  critical axe findings and of unhandled page errors.
- `npm run test:e2e` joins both tiers through the Playwright projects:
  Chromium receives all E2E specifications; Firefox and WebKit receive only
  the semantic core journey. Pixel baselines remain reserved for Chromium and
  are not treated as a rendering reference that is identical across engines.

CI and the tag workflow install the Playwright engines Chromium, Firefox
and WebKit for this. The numbers of the most recent complete run are kept in the
status document `STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`. The
Chromium suite includes `tests/e2e/read-only-bff-live.spec.mjs` with
portfolio/tenant adoption, fail-closed assessment deviation, unchanged
direct retrieval and stale tenants. The same BFF flows additionally run through
`npm run test:e2e:bff:no-server` against a synthetic same-origin app without a
local web server. This baseline is a reproducible technical record
and not a substitute for the manual real-browser or live tenant acceptance.

This automated coverage is neither a complete all-states contract in
Firefox/WebKit nor a manual WCAG 2.2 AA proof or a VoiceOver,
NVDA, JAWS or design partner acceptance. Manual runs in really installed
browsers, real touch devices and the complete view/overlay/theme matrix
remain additional gates for a broader support or usability statement. The executable open contract
is in [Design partner, usability and manual accessibility acceptance](product/design-partner-validation-protocol.md);
its empty templates are not test results.

## Tag-based release

The workflow file `.github/workflows/release.yml` reacts to tags in the format
`vX.Y.Z`. It:

1. requires equality of the stable `vX.Y.Z` tag and the `package.json` version and
   derives `SOURCE_DATE_EPOCH` exclusively from the commit time of
   `GITHUB_SHA`,
2. checks the tagged source state with `npm audit --omit=dev --audit-level=high`,
   `npm run verify`, the complete Chromium suite and the
   Firefox/WebKit core journey,
3. generates the release bundle twice and checks file set, bytes,
   build manifest, portable payload digest and all checksums; likewise the
   technical delivery package `*-delivery-<YYYYMMDD>.zip` with its `.sha256`
   through `npm run verify:technical-delivery-reproducible`, whose name and
   SHA-256 are bound to the publish job as job outputs,
4. normalizes the CycloneDX runtime SBOM generated with `npm sbom --omit=dev`:
   `metadata.timestamp` equals the source epoch exactly, and the UUID is
   derived deterministically from the SHA-256 of the RFC 8785 canonical release inputs,
5. uploads exactly this bundle with the SHA-pinned GitHub artifact action
   and passes artifact ID, transport digest, manifest hash and payload digest on as
   job outputs,
6. in the publish job, binds artifact ID and digest again to the server-side
   artifact record and `GITHUB_SHA`, downloads with a fail-closed digest check
   and publishes exactly these bytes after a closed file list and checksum check;
   the delivery package is checked against its own
   `.sha256` file and published as an additional release asset.

The publish job checks out no source state, installs no dependencies
and executes neither build nor package code. Its only write permission
is `contents: write` for creating the GitHub release; the preceding
verify/bundle job stays at `contents: read`.

The project license is Apache-2.0 (`LICENSE` and `NOTICE` are in the repository). The security contact,
maintainer and release rights, the DCO contribution model, the code of conduct including the moderation path,
and the governance model are decided. `npm run release:check` enforces the associated
files, the SPDX choice `Apache-2.0` or `MIT`, a matching license signature and
machine-readable security, enforcement, release-owner and contribution markers
fail-closed, and passes. The [owner decision record](product/community-release-owner-decision-record.md)
lists the decisions, their file assignment and the GitHub repository settings
they depend on. The current pipeline produces hashes, SBOM and
third-party notices, but not yet a cryptographic publisher signature or
provenance attestation. The workflow has been statically verified locally; its first run on GitHub
is still open.

## Verification, update and rollback

Before a release tag, at least `npm run build`, `npm run verify`,
`npm run test:e2e`, `npm run test:a11y` and, with a source-bound epoch,
`npm run verify:release-reproducible -- --require-license --match-build-root .`
must be run against exactly the candidate. Recipients can download all assets into the same
directory and run
`sha256sum -c RELEASE-SHA256SUMS` there. The file uses portable
basenames and covers the offline HTML, build manifest, internal hash manifest,
project license, third-party notices, SBOM and release bundle manifest; an
existing `NOTICE` is included as well. The checksum file itself is, as the
only file, not contained in itself for reasons of circularity. The canonical
manifest records every public payload with file name, byte count and SHA-256
and rejects missing, additional, duplicate or tampered files in a closed fashion.

The GitHub artifact digest proves transport integrity within the
workflow run. The canonical payload digest proves the reproducible content
independent of the GitHub archive format. Without a signature or
attestation, neither kind of hash proves the publisher identity yet. GitHub releases are technically mutable without an
additional repository policy; enabling
immutable releases and protecting `v*` tags is therefore part of the
repository settings checklist in the owner decision record.

A rollback atomically restores a previously verified complete artifact.
Because newer project contracts may not be understood by older app versions,
an export must be created before a downgrade and compatibility tested with
a copy. Never silently delete a damaged browser state through deployment
scripts.

Data storage, deletion and the boundary of embedded seed data are described in
[`PRIVACY.md`](../PRIVACY.md).

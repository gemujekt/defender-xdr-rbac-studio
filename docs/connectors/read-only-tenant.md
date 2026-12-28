# Live tenant connection in read-only mode

Updated: 28 December 2026

Binding evidence base, assumptions and open acceptance items:
[`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`](../STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md)

## Result

A continuously running collection must **not** run directly from the browser SPA against Microsoft APIs. An unattended process needs app-only tokens; credentials such as certificates or secrets must not live in the browser. The SPA therefore talks exclusively to a same-origin read API. This browser-to-BFF path, the collection service (`npm run sync:tenant`) and the durable file store are implemented and composed locally (`npm run dev:live:connected`); production multi-user sign-in and HTTPS deployment remain the host's responsibility and are not pursued by the project:

```text
Browser SPA
  └─ fixed same-origin HTTPS read API / BFF
       ├─ last consistent tenant snapshot
       ├─ freshness, partial state and provenance
       └─ exclusively its own read endpoints
            ↑
       Collection service (npm run sync:tenant) with durable storage
       ├─ Microsoft Graph beta: Defender Unified RBAC
       ├─ Microsoft Graph v1.0: Entra roles, PIM, groups, directory objects
       └─ Microsoft Defender for Endpoint API: device inventory
            (token resource https://api.securitycenter.microsoft.com)
```

For continuously running processes, Microsoft describes the OAuth 2.0 client credentials flow with application permissions. For production, a certificate, workload identity or managed identity is preferred over a client secret.

The credential-neutral transport building block of this chain is implemented in
`src/infrastructure/http/microsoft-get-transport.mjs`. It has
no generic request or proxy function: only built-in
HTTPS hosts and collection paths for `GET` are permitted, plus exactly the internally
generated semantic read operation `POST /v1.0/directoryObjects/getByIds` without
a freely selectable URL, method, header or body. Redirects are not permitted.
Pagination may be continued only for collection GETs with an `@odata.nextLink`
that keeps the origin, collection path, stable query and tenant context
of the first request unchanged. A
shared deadline and page, single and total size limits apply across
authorization and all pages. Provider bodies, tokens and original
error causes are never carried into serializable errors.

The transport retries transient errors page by page: HTTP 429, 503 and
504, network aborts, timeouts and aborted responses, with
at most four attempts per page. Pagination is resumed at the
failed page. `Retry-After` (seconds or HTTP date,
capped at one hour) is honored exactly; otherwise the transport waits
exponentially from 1 to 60 seconds with jitter. If the wait time no longer fits
within the runtime limit, it aborts. The timeout applies per HTTP request
or page (60 seconds by default in the collection service).

The building blocks on top of the transport are likewise implemented and
composed: the app-only token provider with client credentials
(`src/infrastructure/auth/entra-client-credentials-token-provider.mjs`), the
collector with normalization into the snapshot contract and reference-bound
principal resolution via `getByIds`
(`src/infrastructure/collector/graph-tenant-snapshot-collector.mjs`), the
durable tenant-partitioned repository with revision- and
fencing-protected CAS publication
(`src/infrastructure/persistence/file-tenant-snapshot-store.mjs`), the
lease lock (`src/infrastructure/locks/file-lease-lock.mjs`) and the
collection service `scripts/run-tenant-snapshot-sync.mjs` (`npm run sync:tenant`).
Production multi-user sign-in (OIDC session at the reverse proxy) and a concrete
HTTPS deployment are outside the repository and not pursued (scope frozen on 7 November 2026).

The token provider preferably signs in with a certificate. The
client assertion is signed with PS256 (RSA-PSS, SHA-256) and carries the
SHA-256 fingerprint of the certificate as `x5t#S256`. At startup, it checks that
the PEM file contains an RSA key and a matching, currently valid
certificate; otherwise the collection service does not start (exit code 2).
A client secret is possible as a fallback through the name of an
environment variable. The token audience is fixed:
`https://graph.microsoft.com/.default` for Microsoft Graph and
`https://api.securitycenter.microsoft.com/.default` for Defender for Endpoint,
even though the device list is read from `https://api.security.microsoft.com/api/machines`. If Entra rejects the sign-in, the message names the
`AADSTS` error code, the correlation ID and instructions on what to do;
the description text of the Microsoft response is never adopted.

Sources: [Application types and daemon apps](https://learn.microsoft.com/en-us/entra/identity-platform/v2-app-types), [Daemon app quickstart](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-daemon-app-call-api), [Manage application credentials](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials)

## Data sources and supported read paths

The endpoints, API versions and minimum permissions in this table were compared
with the Microsoft Learn reference pages on 5 December 2026 and are unchanged.
The Defender provider still exists only in Graph beta. The result is recorded in
`docs/product/defender-coverage-validation-2026-12.md`, section 4.

| Source | Endpoint | API | Minimum permission | Assessment |
|---|---|---|---|---|
| Defender role definitions | `/roleManagement/defender/roleDefinitions` | Graph beta | `RoleManagement.Read.Defender` | documented read path; beta contract, monitor for changes |
| Defender assignments | `/roleManagement/defender/roleAssignments` | Graph beta | `RoleManagement.Read.Defender` | contains principals and app scopes |
| Defender custom app scopes | `/roleManagement/defender/customAppScopes` | Graph beta | `RoleManagement.Read.Defender` | documented for Global cloud only |
| Entra role definitions | `/roleManagement/directory/roleDefinitions` | Graph v1.0 | `RoleManagement.Read.Directory` | stable |
| Entra assignments | `/roleManagement/directory/roleAssignments` | Graph v1.0 | `RoleManagement.Read.Directory` | stable, `$select/$expand/$filter` |
| PIM active instances | `/roleManagement/directory/roleAssignmentScheduleInstances` | Graph v1.0 | `RoleAssignmentSchedule.Read.Directory` or `RoleManagement.Read.Directory`; license Entra ID P2 or Entra ID Governance | store separately from direct assignments |
| PIM eligible instances | `/roleManagement/directory/roleEligibilityScheduleInstances` | Graph v1.0 | `RoleEligibilitySchedule.Read.Directory` or `RoleManagement.Read.Directory`; license as above | eligibility is not active access |
| Referenced directory objects | `POST /directoryObjects/getByIds` | Graph v1.0 | `Directory.Read.All` | only already referenced IDs, at most 1,000 per batch; typed fallback only for unresolved IDs, at last as partner references (`directoryObjectPartnerReference`); objects that were not requested are discarded |
| Transitive group members | `/groups/{id}/transitiveMembers?$top=999` | Graph v1.0 | `GroupMember.Read.All` or `Directory.Read.All`; additionally `Member.Read.Hidden` for groups with hidden membership | resolve nested groups completely; fall back to no `$top` on HTTP 400 |
| Tenant metadata | `/organization` | Graph v1.0 | `Organization.Read.All` or `Directory.Read.All` | name and verified domains; also serves as read evidence for the `entra-directory` source, even for a tenant without assignments |
| MDE devices | `https://api.security.microsoft.com/api/machines` | Defender for Endpoint API (WindowsDefenderATP), token resource `https://api.securitycenter.microsoft.com` | `Machine.Read.All` | returns `rbacGroupId` and `rbacGroupName`, among others; HTTP 404 on the first page counts as an empty inventory |

Defender Unified RBAC is still beta in Microsoft Graph; Microsoft explicitly points out that beta APIs are subject to change and must not be treated as an immutable production contract. A production adapter would therefore need a capability probe, a payload schema, raw backup and a version alert.

Sources: [Defender role definitions](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roledefinitions?view=graph-rest-beta), [Defender assignments](https://learn.microsoft.com/en-us/graph/api/rbacapplicationmultiple-list-roleassignments?view=graph-rest-beta), [Defender custom app scopes](https://learn.microsoft.com/en-us/graph/api/unifiedrbacapplicationmultiple-list-customappscopes?view=graph-rest-beta), [Entra assignments](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0), [PIM eligibility](https://learn.microsoft.com/en-us/graph/api/rbacapplication-list-roleeligibilityscheduleinstances?view=graph-rest-1.0), [transitive group members](https://learn.microsoft.com/en-us/graph/api/group-list-transitivemembers?view=graph-rest-1.0), [MDE device inventory](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines)

## Device groups: current critical boundary

The MDE device inventory returns the observed assignment through `rbacGroupId` and `rbacGroupName`. This makes it possible to show the real device count, unassigned devices and deviations.

It does not, however, automatically return the complete device group definition with:

- matching rules,
- rank,
- remediation level,
- Entra access groups.

The current Microsoft page describes these fields in the Defender portal. Its link “Get list of tenant device groups using Graph API” currently leads to the Entra API `/devices/{id}/memberOf`; this returns Entra group memberships of a device object and is not a documented MDE device group configuration interface. Until Microsoft publishes a supported contract, definitions must be treated as portal/file evidence or a manually maintained target state and reconciled with the observed `rbacGroupId` inventory.

Sources: [MDE device groups](https://learn.microsoft.com/en-us/defender-endpoint/machine-groups), [Graph device memberships](https://learn.microsoft.com/en-us/graph/api/device-list-memberof?view=graph-rest-1.0)

## Permission profile

### Core profile

- `RoleManagement.Read.Defender` as an **application permission** for the three Defender RBAC lists
- `Directory.Read.All` as an **application permission** for `/organization`, the bounded principal resolution via `getByIds` and the transitive memberships of assigned groups; tenant-wide `/users`, `/groups` or `/servicePrincipals` listings are not used

### Extensions as needed

- `RoleManagement.Read.Directory` for Entra roles and PIM instances (`--include-entra-roles`, `--include-pim`); PIM additionally requires a license for Entra ID P2 or Entra ID Governance
- `Member.Read.Hidden` for groups with hidden membership
- `Machine.Read.All` of the **WindowsDefenderATP** API for the device inventory (`--include-mde-machines`)
- as an alternative to `Directory.Read.All` for the memberships: `GroupMember.Read.All`

All application permissions require admin consent. **No** `ReadWrite` permissions are deliberately requested. On HTTP 403, the error message names the required permission per source.

### Error and partial-state behavior of the collector

| Situation | Result |
| --- | --- |
| HTTP 403 on one of the three Defender RBAC lists | Source `defender-rbac` becomes `partial`, the remaining lists are kept |
| HTTP 403 on all three Defender RBAC lists | Run aborts with `graph.http-403` (`failed`) |
| HTTP 403 for individual groups | remaining groups continue to be read; the source becomes `forbidden` only when all groups return HTTP 403 |
| Token rejection or HTTP 401 at Microsoft Graph | Run aborts with instructions on what to do |
| Token, 401 or 403 error at Defender for Endpoint | Graph part is kept; source `mde-machines` becomes `forbidden` or `failed`, the data state `partial` |
| HTTP 404 of the MDE API on the first page | empty, complete device inventory; a 404 after pages have already been read remains an error |
| Tenant without role assignments | valid, complete data state; `/organization` proves read access |
| incomplete assignment lists | Source `entra-directory` receives `graph.principal-references-incomplete` (`partial`) |
| Runtime limit reached | skipped lists receive `collection-deadline-exceeded`; sources without a page read become `unavailable` |
| Data state larger than 28 MiB | controlled drop in the order device inventory, group memberships, Entra/PIM, each `partial` with `mde.snapshot-size-limit` or `graph.snapshot-size-limit`; `snapshot-too-large` only if the required data alone is too large |

Source statuses are `complete`, `partial`, `forbidden`, `unavailable` and `failed`.
The collector stores device data only with the fields evaluated for RBAC and device assignment
(`MDE_MACHINE_SNAPSHOT_FIELDS`, without IP addresses and
VM metadata), group members in `members[]` only as `{ "@odata.type", id }`
and Entra and PIM assignments with an embedded `roleDefinition`
(`$expand=roleDefinition`, fall back to none on HTTP 400). It removes duplicate or empty
actions in Defender role definitions like the PowerShell exporter
and documents every repair under `_defenderRbacCollector.repairs`.

## Technically enforcing read-only

Read-only must not just be a disabled button:

1. The app registration has read permissions only.
2. The connector allowlist contains only known collection GETs and exactly the semantic read POST `POST /v1.0/directoryObjects/getByIds`.
3. The HTTP client generates the bounded `getByIds` body internally and hard-rejects any other `POST` as well as `PUT`, `PATCH` and `DELETE` to Microsoft targets.
4. The BFF exposes no generic proxy route.
5. A live snapshot is immutable; local what-if changes are stored as a separate scenario.
6. The UI capability `tenantWrite=false` is additionally checked in the application layer.
7. Every run logs app object ID, tenant ID, API version, request ID, time, hash and result – no tokens.

## Synchronization model

Because the documented Defender RBAC lists show no delta or change-notification capability, a controlled snapshot poll is required. Recommended starting values:

- Defender and Entra RBAC: every 15 minutes
- PIM instances: every 15 minutes
- MDE device inventory: every 30 to 60 minutes, depending on volume; the collection service reads all enabled sources in the same run, so for large inventories, increase the polling interval
- additional manual refresh with a distributed lock

Every connector must:

- follow `@odata.nextLink` to the end,
- respect `429`, `503` and `504` with `Retry-After`,
- back off exponentially with jitter if `Retry-After` is missing,
- have timeouts and a maximum runtime,
- assess source runs separately,
- publish a new snapshot atomically only after complete validation,
- on partial errors, deliver the last complete state plus a visible `partial` status.

Microsoft recommends `@odata.nextLink` for complete pagination and warns against continuous polling; change tracking is to be used where the specific endpoint supports it. The MDE machine list is limited to 100 calls per minute and 1,500 per hour.

Sources: [Graph paging](https://learn.microsoft.com/en-us/graph/paging), [Graph throttling](https://learn.microsoft.com/en-us/graph/throttling), [MDE device limits](https://learn.microsoft.com/en-us/defender-endpoint/api/get-machines)

The testable polling core already implements these state rules without a network adapter: lease lock, CAS-protected atomic publication, 15-minute default, backoff/jitter, evidence-based freshness, hash and high-water checks, future-skew protection and an optional `preparePublication` for an externally verified signed artifact. The local production adapter binds every store write to the lease ID and a monotonic fencing token. Immutable revision commits prevent an old process that continues after a lease takeover from overwriting a newer state; for the same follow-up revision, only the higher fence wins. The `record.json` cache is not authoritative, and superseded full snapshots are cleaned up race-safely. The shared runtime limit covers collection, validation and artifact preparation; alternative lock and store adapters must guarantee equivalent transport deadlines and fencing. Tenant values are logged separately from collector, schema, endpoint and provider payload drift. New, removed or type-changed Microsoft payload paths are registered per stable entity as a contract change and not misclassified as tenant configuration.

### Operating rules of the collection service

The collection service `npm run sync:tenant` implements these rules with the following default values:

- **Polling interval:** 15 minutes (`--poll-interval-ms`), maximum runtime 8 minutes (`--max-run-duration-ms`).
- **Freshness:** A data state counts as fresh until the polling interval plus the maximum runtime plus 5 minutes after its capture, so 28 minutes with the default values.
- **Failed runs:** Every failed run is recorded in the store (`lastOutcome: "failure"`, `consecutiveFailures`, `lastError` with code and message, `nextAttemptAt`). The delay starts at 30 seconds, doubles with each further failure up to at most one hour and spreads by ±20%. If a failed run cannot be stored, for example because the store or the lock is unavailable, the running service waits locally with a growing delay up to the polling interval.
- **Partial states:** A partial state is published but carries no deletion authority. `lastError` names the incomplete sources, for example “Partial state without deletion authority. Incomplete sources: mde-machines: access denied (mde.http-403).” The first retry follows after `--partial-retry-ms` (default 1 minute). If the cause stays the same (`partialSignature`), the delay doubles up to the polling interval; `consecutivePartialRuns` counts these runs. An unchanged replay in between does not reset the escalation; a complete or failed run does. An assignment whose target has no directory object (`graph.principal-not-found`) keeps every run partial until the assignment is removed in the tenant; the last complete state then no longer advances.
- **Results:** `published` (new state), `unchanged` (identical replay), `not-due`, `busy` (another run holds the lock) and `failed`. The exit code is 0 for a run that was executed or not due, 1 for a failed run and 2 for a usage or configuration error.

The store keeps per tenant only the last state and the last complete state, plus the deviation from the previous run; superseded revisions are cleaned up. It writes compactly and stores structurally identical data states only once (encoding `snapshot-refs-v1`).

### Crash durability and one program version per store

A successful publication is reported only after the new
authoritative file has been written and confirmed by a file fsync, atomically linked
or renamed, and the affected directory namespace has been synchronized.
Only then does the adapter remove predecessors and transition markers and
synchronize the directories again. Injected errors in each of these
phases must neither roll back a newer authority nor claim a success. On POSIX, this order is the strong
power-loss durability boundary. Windows retains file fsync and atomic
link/rename operations; however, Node offers no reliable
directory fsync there. The reported namespace guarantee is therefore explicitly
`unavailable-best-effort` and not POSIX-equivalent.

Run only one version of the collection service against a given store and
lock directory (`lockDir`). Stop all service instances, workers, cron/timer
runs as well as CLI and recovery jobs before updating. If acquire, assert or
release abort fail-closed with `legacy-lock-writer-detected`, a process of a
different program version is writing to the lock directory: identify and stop
it before continuing, and never delete lock files while it might still be
running.

Partial sources produce no removal events. Invalid, older or not cryptographically bound candidates do not replace a valid state; only quarantine metadata, diagnostics and a `snapshot-contract` drift are published. An identical replay remains idempotent and does not refresh the evidence freshness. The exact chain and the restore dry run are described in [Versioned backup and assisted restore](../backup-and-restore.md).

## Snapshot and API contract

The collector writes a versioned envelope according to `schemas/tenant-snapshot.schema.json`. Important elements are:

- `snapshotId`, `capturedAt`, `publishedAt`
- tenant ID and display name
- producer release and `normalizerVersion` to separate tenant changes from adapter changes
- status `complete`, `partial`, `stale` or `failed`
- explicit `requiredCollections` and, per source, the collections actually collected
- per source: API version, endpoint, start/end, pages, retries and errors
- normalized entities plus original source IDs
- raw payloads; a hosted operation would need a separate, access-protected evidence store for them
- hash of the canonical snapshot for diff and traceability

API version and endpoint are normalized and checked against a versioned source contract before the authority assessment. It is a verifiable collector attestation, but because no request method is recorded, it does not itself prove that the connector actually used `GET`; the read-only HTTP adapter must enforce this technical boundary separately.

Implemented read-only BFF reference contract:

```text
GET /api/v1/health
GET /api/v1/session
GET /api/v1/tenants
GET /api/v1/tenants/{tenantId}
GET /api/v1/tenants/{tenantId}/snapshots/latest
GET /api/v1/tenants/{tenantId}/snapshots/last-complete
GET /api/v1/tenants/{tenantId}/snapshots/{snapshotId}
GET /api/v1/tenants/{tenantId}/sync/status
```

`src/infrastructure/http/read-only-bff-http-server.mjs` rejects all non-GET methods and every request body before authentication and application dispatch. A manual synchronization start is deliberately not part of this read API.

`src/application/read-only-bff-browser-client.mjs` maps the same fixed route in the browser. The client:

- offers the product interface neither a target URL nor tokens or freely composable routes; an origin injected for tests or composition must match the current page origin exactly,
- resolves only `/api/v1` at this origin and uses `GET`, `credentials: same-origin` and `redirect: error`,
- expects JSON and the complete BFF security/`no-store` header contract,
- limits response size and total runtime; the 15-second default covers fetch, body reading and local trust assessment,
- rejects redirects, origin changes, unexpected content types, duplicate JSON keys, closed contract violations and sensitive material fail-closed,
- reassesses snapshots with the same browser import pipeline and enforces `externallyTrusted=false` and `allowDeletionAuthority=false`.

The cookie session is thus purely a host responsibility. For production, it must be set as `HttpOnly`, `Secure` and with a `SameSite` attribute suitable for the deployment; JavaScript never receives the cookie content.

## UI operating modes

| Mode | Source | Edit | Export | Marking in the header |
|---|---|---:|---:|---|
| Local model | local project, also after “Read file” in editing mode | yes | yes | “LOCAL MODEL”, with an open draft “Unsaved draft” |
| File data state | saved tenant snapshot, read in through “Update data state” | no | yes | “FILE DATA STATE”, mode “File data state, read-only” |
| Direct retrieval | same-origin BFF, last published snapshot | no | yes | “DIRECT RETRIEVAL (READ ONLY)” with status and capture age, mode “Direct retrieval, read-only” |
| Scenario | local copy of a data state | locally yes | yes | “SCENARIO”; the change plan shows “No changes in the tenant” |

Live mode must not add demo data. Missing or unauthorized sources are shown as `unknown`, `forbidden` or `partial`.

## Implementation state and multi-user reference

Implemented: tenant-partitioned repository, token provider,
Graph/Entra/PIM/group/MDE collector including retry, partial-state rules and
snapshot normalization, persisted failed runs with backoff, and the local
single-origin composition
(`npm run dev:live:connected`). Setting up the app registration with the
core profile is described in chapter 16 of the complete guide
(`docs/GUIDE-SNAPSHOT-AND-APPLICATION.md`).

Hosted multi-user operation is not pursued (scope frozen on 7 November 2026). The following list is kept as a
reference for readers who operate the reference code themselves; the project
neither provides nor maintains such an operation:

1. Operate the existing BFF query/HTTP/browser contract with a production OIDC adapter (session at the TLS reverse proxy) and an HTTPS reverse proxy composition.
2. Prove the Defender beta capability probe and payload contract test against a real tenant.
3. Feed source latency and correlation ID from production collector operation into the existing freshness/partial-state drill-down.
4. Prove tenant partitioning, authorization and session rotation with real isolation tests.
5. A write architecture is not part of this list; the project has no write path and plans none.

## Implemented vertical slice in version 0.4.0

The SPA has a file adapter and a secure same-origin browser client for the same tenant snapshot contract. `src/application/read-only-bff-browser-client.mjs`, `src/application/read-only-bff-query-service.mjs` and `src/infrastructure/http/read-only-bff-http-server.mjs` form an executable BFF vertical slice. Locally it is composed with the collection service and durable store (`npm run dev:live:connected`); a production OIDC adapter is not part of the project (not pursued):

- `health` is public; all other endpoints require an explicitly injected auth port.
- The normalized actor session contains a tenant-related allowlist. Unauthorized tenant IDs return `404` before `repository.read` is called and do not become an existence oracle.
- Stored snapshots are reassessed on every retrieval by the same schema/semantics/integrity/completeness/authority/freshness pipeline as the Node CLI; invalid, foreign-tenant or incorrectly bound data returns `503`, fail-closed.
- The query service distinguishes typed, non-transient repository errors (`stored-record-invalid`, for example for a damaged store record) from `repository-unavailable` for transient read errors. The browser interface offers “Try again” only for transient errors.
- The HTTP adapter optionally accepts an observer `onResult`, which receives one frozen event per request with request ID, method, sanitized path, status, code, duration and a non-enumerable server diagnosis. The local preview uses it to write every response with status 400 or higher to the terminal. None of this reaches the HTTP response; the response contract is unchanged.
- Responses carry `no-store` and further security headers. Tokens, cookies, secrets, internal error texts and signature material are not passed through.
- URL, request body and response sizes are limited; a generic proxy route or a Microsoft target URL as user input does not exist.
- The browser client has only fixed methods for health, session, tenant list, tenant detail, sync status and the three snapshot variants. It uses the cookie session of the current origin; token and endpoint fields do not exist.
- The live interface loads the authorized tenant list as a RAM-only tenant list (reference client). It persists neither session nor portfolio responses. Search works across the complete tenant list, the view shows at most 50 tenants per page and keeps an off-page selection. After session and allowlist, the dialog opens immediately; at most twelve tenant detail summaries are then added progressively with at most four parallel GETs. Switching to another BFF tenant first creates the existing local restore point and adopts the new snapshot into a fresh business project state instead of merging tenant data.
- Every BFF snapshot runs through the same browser trust assessment as a file import again. The adoption stays without deletion authority and explicitly shows incomplete or unverified publication. On a same-tenant refresh, existing objects missing from non-authoritative collections are planned individually as `retained`, shown in the review as not deletable, and marked locally with `sourcePresence.status = "absent-non-authoritative"`, `absentAt` and the last confirmed `observedAt`. Reappearance resets the status to `observed`.
- `tests/read-only-bff-query-service.test.mjs` compares the complete BFF assessment with `nodeImportTrust`; `tests/read-only-bff-http-server.test.mjs` checks the method gate, auth, headers, limits and credential-leak protection. `tests/read-only-bff-browser-client.test.mjs` covers the same-origin/GET/cookie/timeout/response/trust gates.

The Microsoft Graph collector, token provider and durable repository are composed with this vertical slice through `npm run sync:tenant`. A production OIDC adapter and a concrete BFF/reverse proxy deployment deliberately remain outside. The file and BFF paths use the same local adoption contract:

- Runtime data states are updated outside editing mode.
- Source, schema version, release, snapshot ID, capture time and partial state are kept in the project.
- The browser file adapter uses the same precompiled Ajv/semantics/trust pipeline as the CLI and BFF and, without externally verified trust, in principle creates no deletion authority; new and changed records remain reviewable, missing records are retained.
- Faulty individual objects and source errors are isolated as structured notices.
- A local restore point is created before the atomic adoption.
- Every edit derives a local scenario; the read-only source state remains unchanged.
- After adoption, the same lossless scaling contracts apply as for file imports: compact summaries show at most twelve values plus `+n more`, details at most 50 DOM rows with whole-set search, and graph overflow nodes hand over to the complete assignment/scope view.
- The assignment device scope picker supports 2,000 groups with at most 50 DOM options, complete search and preserved off-page selection. Typed `group:<id>`/`exact:<scope>` identities prevent collisions; `deviceScopes`, `deviceScopeRefs`, `scopeRefs` and `rawAppScopeIds` are preserved through IndexedDB save/reload and export.

For live read-only, the implemented browser client merely replaces the file transport with the fixed route `GET /api/v1/tenants/{tenantId}/snapshots/latest`; review, normalization, trust gates and local scenario derivation remain the same. `tests/e2e/read-only-bff-live.spec.mjs` checks in Chromium the successful portfolio/tenant switch, the fail-closed assessment deviation, the repeated retrieval of an unchanged data state without phantom changes, and the assessment of stale tenants with fallback to the last complete state. `npm run test:e2e:bff:no-server` additionally runs the BFF flows without a local web server against a synthetic same-origin app. The numbers of the last complete run are given in the status document. Production OIDC, Graph and tenant operation cannot be derived from this and are not pursued.

## Executable validation basis

The snapshot contract has a version `1.0.0` separate from the project model. Before any business evaluation, the complete document is checked with Ajv against JSON Schema Draft 2020-12 and the date/UUID formats. The provider payload contract for Defender role definitions, role assignments and custom app scopes is strict for known required fields and types, but remains open for additive Microsoft fields. Service principals are the exception: both collectors store only a fixed list of their fields ([exporter document](export-defender-rbac-snapshot.md#what-the-collector-reads)).

Only after a successful schema check does the semantics layer verify:

- unique source and entity IDs,
- agreement of `sourceId` and payload ID,
- tenant and source provenance,
- role, principal and scope references,
- duplicate values in set arrays,
- contradictions between snapshot and source status,
- time windows of source run, entity and publication,
- authority for deletion and baseline decisions.

Authority is collection- and provenance-related: only explicitly required collections from complete API sources with a matching source contract attestation can form a baseline. Portal/file evidence may be checked and shown as `partial`, but can create deletion authority neither alone nor mixed with API data.

The corpus under `fixtures/tenant-snapshots/` contains valid complete and partial runs, structural errors, semantic errors, and additive and breaking Microsoft payload changes. It is run completely by `npm run verify`. Individual files can be checked with `npm run validate:import -- <file.json> [--json]`.

The `contentHash` can be reproducibly recomputed and checked over an RFC 8785 canonicalized, domain-separated snapshot payload. The signed envelope binds, with Ed25519, tenant ID, snapshot ID, content hash, complete snapshot, signing time and the SPKI fingerprint of an externally trusted key. Optionally, `maxAgeMs` limits the accepted signature age. The browser, CLI and reference BFF use the same business assessment composition; the browser receives the validators deterministically precompiled in the shared build.

`authoritative` continues to denote exclusively the functionally proven completeness of a collection. Cryptographic origin is an additional, separately checked gate. A restore plan needs both: a signed and externally trusted verified backup as well as complete collection authority. Manually read files continue to receive no deletion authority in the SPA.

The snapshot template downloadable in the SPA therefore remains explicitly `partial` and non-authoritative. Its zero hash is only a format placeholder to be filled in. A signed envelope is rejected fail-closed in the browser until it has been verified outside the browser against the externally held public key.

The restore planner, which is also implemented, stays purely read-only. For custom Defender roles and assignments, it produces deterministic create/delete/recreate/noop steps, risks, approvals, dependencies and blockers, but contains neither Microsoft HTTP calls nor a write executor.

# Local live read-only preview

Updated: 23 December 2026

Binding evidence base, assumptions and open acceptance items:
[`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`](../STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md)

The local preview connects the existing, individually tested building blocks into
a runnable, strictly read-only chain on a single
workstation. `scripts/serve-live-readonly.mjs` serves the built
browser application and the GET-only reference BFF under the same
`127.0.0.1` origin. The data states come from one of two sources:

| Mode | Command | Source of the data states | Sync state |
| --- | --- | --- | --- |
| Directory mode | `npm run dev:live` | JSON files in `var/live-snapshots/`, for example from the PowerShell exporter | derived from the files (see below) |
| Store mode | `npm run dev:live:connected` | durable store `var/live-store/` of the collection service (`npm run sync:tenant`) | actual, persisted state of the collection service |

The application shows an adopted state in the working context
`DIRECT RETRIEVAL · READ ONLY` with all six trust dimensions, freshness and
deviations.

This is explicitly **not a production deployment**: there is no
sign-in (the process assigns a fixed local session) and no
tenant isolation between users. In directory mode, the server
itself holds no durable state; in store mode, it reads the durable
store of the collection service but does not write to it. The process binds
exclusively to `127.0.0.1`. Hosted multi-user operation (OIDC session, hosted
collection service and store, HTTPS hosting) is not pursued (scope frozen on 7 November 2026);
[Read-only live tenant architecture](read-only-tenant.md) lists what it would
require.

## Procedure

```bash
npm ci
npm run doctor
npm run dev:live
```

`npm run doctor` reports beforehand whether port `8765` is free, whether `var/` is writable
and whether `var/live-snapshots/` already contains JSON files.
`npm run dev:live` builds the artifacts and starts the preview on
`http://127.0.0.1:8765/`. On startup, the lines
“Live read-only preview ready: …”, “Snapshot directory: …” (in store mode
“Durable snapshot store: …”) and “Local preview only: no sign-in,
no tenant isolation, not for production use.” appear.

## Parameters and exit codes

`scripts/serve-live-readonly.mjs` knows exactly these parameters:

| Parameter | Meaning | Default |
| --- | --- | --- |
| `--port <n>` | Port on `127.0.0.1` (integer from 1 to 65535); without the parameter, the environment variable `PORT` applies | `8765` |
| `--root <directory>` | Root containing the built application | `.` |
| `--snapshot-dir <directory>` | Directory mode: location of the data states | `var/live-snapshots` |
| `--store-dir <directory>` | Store mode: durable store of the collection service | not set |
| `--max-age-ms <n>` | Maximum age for the freshness assessment, integer of at least 60000 | `86400000` (24 hours) |

`--snapshot-dir` and `--store-dir` are mutually exclusive. Unknown or duplicate
parameters, parameters without a value and invalid values are rejected with a
single-line message, for example “Unknown parameter “--x”. Allowed
parameters are: …”; the process then ends with exit code 2. Startup errors such as an
occupied port end with exit code 1 and the message “Live preview:
port 8765 is already in use. Stop the process that is using it or
choose a free port with --port.”

The npm scripts already fix `--port 8765`. For a different port,
call the server directly after the build:

```bash
npm run build
node scripts/serve-live-readonly.mjs --port 8766 --root . --snapshot-dir var/live-snapshots
# or in store mode
node scripts/serve-live-readonly.mjs --port 8766 --root . --store-dir var/live-store
```

If the built application (`index.html`) is missing under `--root`, the server warns at
startup and recommends `npm run build`.

## Placing data states (directory mode)

Generate and place a data state, repeatable for example through a task scheduler:

```powershell
./Export-DefenderRbacSnapshot.ps1 `
  -TenantId '<tenant-guid>' `
  -GraphClientId '<application-client-guid>' `
  -GraphEnvironment Global `
  -AnalysisProfile EffectiveAccess `
  -OutFile var/live-snapshots/tenant.json
```

The server detects new or replaced files without a restart. Parallel
requests share one common directory scan, whose result is cached for two
seconds. Each file version (size, modification time,
inode) is read and assessed only once; warnings about a file
therefore appear once per file version. Ignored are symbolic
links, files over 32 MiB, files without valid JSON and JSON files that are
not a tenant snapshot with a UUID tenant ID; a UTF-8 BOM is tolerated.
A missing, empty or unreadable directory is reported by the server at startup
and on every state change in the terminal.

### Selection rule for `latest` and `last-complete`

- Only data states that pass the trust assessment (schema, semantics,
  checksum, disclosure safety and binding to the tenant) are
  eligible. Each delivered state additionally goes through the same
  six-dimension assessment on every request as in the file import;
  `externallyTrusted` and deletion authority remain off.
- For each tenant ID, the newest eligible state is delivered as `latest`,
  and the newest eligible state with status `complete` additionally as
  `last-complete`. The order follows `capturedAt`, and for a tie
  `publishedAt` and then the file name (lexicographic, the last one
  wins).
- Identical copies of the same data state are harmless. If copies
  of the same `snapshotId` carry different content checksums, none of them is
  delivered (`stored-evidence-conflict`); the server names the affected
  files and asks you to remove the wrong copy.
- A data state whose `capturedAt` or `publishedAt` is more than five minutes in
  the future is held back and counts as an error
  (`stored-evidence-invalid`). It is taken into account automatically as soon as the
  system time reaches it. In this case, check the clock of the exporting
  system.
- A rejected, contradictory or held-back file that is at least
  as new as the delivered state does not lock the tenant: the
  older valid state is delivered, together with the quarantine marker
  and the sync result `failure` including the error code. The application shows this in
  the tenant overview as a failed attempt with an understandable cause.
- Without a valid state, the tenant stays listed without a display name;
  `/snapshots/latest` then answers with `404 snapshot-not-found`, and the
  tenant overview shows “No valid data state” or
  “Data state rejected”.
- Data states whose age exceeds the freshness window are not
  discarded but flagged as `stale`.

### Derived sync state

In directory mode there is no scheduler. `/sync/status` is therefore derived from
the files:

- `lastAttemptAt` and `nextAttemptAt` are `null`.
- Freshness comes from the last complete state on the same
  time basis as the trust assessment: `freshUntil` is
  `publishedAt` (alternatively `capturedAt`) plus `--max-age-ms`. Without a
  complete state, freshness is `unknown`.
- `consecutiveFailures` counts the rejected newer files; `lastError`
  names the cause, for example `stored-evidence-invalid`,
  `stored-evidence-conflict`, `stored-evidence-sensitive`,
  `stored-evidence-tenant-mismatch`, `stored-evidence-assessment-failed` or
  `collection-failed` for a valid data state with status `failed`.
- The revision is a process-local counter per tenant that starts at 1,
  only increases and starts again at 1 after a restart.

## Store mode with the collection service

The preview deliberately has no scheduler of its own. The recommended
`-GraphClientId` path of the PowerShell exporter is an interactive
device code flow and is therefore suitable for controlled single runs, not for
an unattended schedule. The same applies to `-UseMgGraphSession`, which uses an
existing `Connect-MgGraph` session. The local read service itself uses neither.

The expert interface `-GraphAccessToken <securestring>` can be used with a token
obtained externally and with organizational approval; however, the
exporter deliberately manages neither a refresh credential nor a secret
token store. An operational scheduler would have to solve this responsibility securely and
short-lived outside the project.

For continuous unattended refresh, the
built-in Node collection service therefore handles sign-in and scheduling itself, including
app-only sign-in and durable storage: `npm run sync:tenant` collects into
the store `var/live-store/`, and `npm run dev:live:connected` serves the
application directly from this store with the actual, persisted sync state
(parameter `--store-dir`). Failed attempts, backoff, partial states and the
next attempt then come from the collection service. Setup and operation are
described in chapters 16 and 17 of the complete guide
(`docs/GUIDE-SNAPSHOT-AND-APPLICATION.md`).

In store mode, the following also applies:

- The display name of a tenant is taken only from a state that has passed the
  trust check. If a stored state has not passed it,
  the name stays empty, and the terminal reports the cause.
- An unreadable or damaged store record does not make the tenant
  disappear: it stays listed, and detail retrievals answer with
  `503 stored-record-invalid`. This error is not transient; a
  retry helps only after the store has been repaired.
  `repository-unavailable` is reserved for genuine, transient read errors.
- If the store is missing or does not yet contain a tenant, the server reports
  this at startup and refers to `npm run sync:tenant`.

For controlled manual repetitions, the same device code call of the
exporter can be run again as often as needed. Token and device code are held only in
process memory and are not carried on as an SDK session after the process
ends.

## Checking and troubleshooting

```bash
curl -s http://127.0.0.1:8765/api/v1/health
curl -s http://127.0.0.1:8765/api/v1/tenants
curl -s http://127.0.0.1:8765/api/v1/tenants/<tenant-id>/sync/status
```

The server writes every BFF response with a status of 400 or higher to the terminal with request ID,
path, status, error code and the evaluated file or
store record, for example
“Live preview: request <request-ID> GET <path> → 503 stored-evidence-invalid (…)”.
The request ID that the application shows in the error dialog under “Technical details”
can be searched for there directly. Bearer tokens and JWT-like
strings are redacted in these lines.

Typical terminal messages in directory mode:

- “File “X.json” is ignored: not valid JSON (…).” with a description
  such as “Syntax error at character N” or “duplicate key
  “kind” at /kind”;
- “Snapshot “X.json” (tenant …) did not pass the trust check and
  is not delivered: …”;
- “Tenant …: The newest file “X.json” was rejected; the older valid
  state “Y.json” is delivered. …”;
- “Warning: The snapshot directory “…” does not exist. …” or “… contains
  no tenant snapshot; the tenant list stays empty. …”.

To try it out without a real tenant, the synthetic demo data state
can be used:

```bash
mkdir -p var/live-snapshots
cp demo-data/02-nordlicht-werke-valid-tenant-snapshot.json var/live-snapshots/
```

Its fixed capture time is in the past; the preview
therefore deliberately shows the `stale` state of the freshness dimension, and the
tenant overview marks the tenant as “Stale”.

## Limits

- Non-GET methods and request bodies are rejected before any processing;
  there is no write path to the Microsoft tenant. The
  preview always delivers `connect-src 'self'`.
- The fixed local session authorizes all tenants present in the directory or
  the store. The directory and store are thus the
  security boundary; they may contain only data states that the local
  person is allowed to see.
- Older snapshot IDs outside `latest`/`last-complete` are not
  delivered; older files in the directory are assessed once and
  cached, but serve only as storage.
- Device group rules and ranks still have no public
  API path and reach the preview only as portal evidence
  (`-DeviceGroupCsv`).

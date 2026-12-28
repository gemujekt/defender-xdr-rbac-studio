# Reference: data collection, commands and guarantees

This page is the compact technical reference behind the [README](../README.md):
how to collect a data state, how to keep a tenant connected, what every command
does, and what the import check, the local storage, the evidence bundles and the
build guarantee. For a guided walk through the same topics, with click paths and
troubleshooting, use the
[complete guide](GUIDE-SNAPSHOT-AND-APPLICATION.md).

- [Data state with PowerShell](#data-state-with-powershell)
- [Permanent connection to the tenant](#permanent-connection-to-the-tenant)
- [Command overview](#command-overview)
- [Trustworthy data import](#trustworthy-data-import)
- [Local storage](#local-storage)
- [Evidence bundles and signatures](#evidence-bundles-and-signatures)
- [Quality and reproducible releases](#quality-and-reproducible-releases)

## Data state with PowerShell

Prerequisites are PowerShell 7.4 or newer, an operator-owned public client app in
Microsoft Entra ID with the option **Allow public client flows** enabled, and
administrator consent for the read-only delegated permissions
`RoleManagement.Read.Defender`, `Directory.Read.All` and
`RoleManagement.Read.Directory`. The optional setup script creates exactly this
app registration and prints the exporter commands with your IDs filled in:

```powershell
./Initialize-DefenderRbacAccess.ps1 -WhatIf   # show the plan, change nothing
./Initialize-DefenderRbacAccess.ps1           # create app registration and consent
```

It signs in through the Azure CLI or the Microsoft Graph PowerShell module,
asks once before it changes anything, touches only the app registration it
created itself and deletes it again with `-Remove`.
`Get-Help ./Initialize-DefenderRbacAccess.ps1 -Full` lists all parameters and
the required Entra roles. With device code sign-in, the exporter itself needs neither a Microsoft Graph
PowerShell module nor a project-wide central app. `Directory.Read.All` is needed because
Microsoft Graph requires this permission for `POST /directoryObjects/getByIds`.

```powershell
./Export-DefenderRbacSnapshot.ps1 `
  -TenantId '<tenant-guid>' `
  -GraphClientId '<application-client-guid>' `
  -GraphEnvironment Global `
  -OutFile snapshot.json
```

If Conditional Access blocks device code sign-in, use a Microsoft Graph PowerShell
session in the same window (module `Microsoft.Graph.Authentication`):

```powershell
Connect-MgGraph -TenantId '<tenant-guid>' -Scopes RoleManagement.Read.Defender,Directory.Read.All,RoleManagement.Read.Directory -ContextScope Process
./Export-DefenderRbacSnapshot.ps1 -TenantId '<tenant-guid>' -UseMgGraphSession -OutFile snapshot.json
```

With `-GraphClientId`, the exporter performs the device code sign-in itself, binds it to tenant and cloud,
and verifies the tenant through `/organization` before every capture. With
`-WhatIfPermissions` it ends after this probe without writing a file. For the
initial setup of Defender permission management, Microsoft names at least the Entra
role **Security Administrator** or an equivalent Unified RBAC permission.

| Profile | Content |
| --- | --- |
| `-AnalysisProfile Core` | Defender roles, assignments, scopes and directly referenced assignment targets |
| `-AnalysisProfile EffectiveAccess` (default) | additionally Entra roles, PIM and transitive members of assigned groups |
| `-AnalysisProfile Full` | additionally device inventory and observed device groups from Defender for Endpoint |

Important variants:

- **Without Entra ID P2:** The default profile writes a partial state with the PIM
  sources marked `unavailable`; `-ExcludePim` produces a complete data state
  without PIM.
- **Device inventory:** With `Full`, the exporter requests a second device code
  sign-in for Defender for Endpoint. The operator app needs the delegated
  permission `Machine.Read` of the `WindowsDefenderATP` API for this; alternatively,
  pass a token for the resource `https://api.securitycenter.microsoft.com` with
  `-MdeAccessToken`. With `-UseMgGraphSession`, the token is always needed.
- **Device groups from the portal:** Rules, rank, remediation level and access list
  have no public API path. Read them in the Defender portal under **Settings >
  Endpoints > Permissions > Device groups** and add them with `-DeviceGroupCsv`.
  Comma, semicolon and tab are recognized as delimiters; separate multiple
  `accessGroupIds` with `|`.
- **Sharing:** `-MinimizePersonalData` pseudonymizes user principal names, email
  addresses and the names of devices and managed identities, and shortens
  personal display names. Free text such as group names stays readable.
  `-PseudonymizationSalt` with at least 16 secret bytes produces reproducible HMAC
  pseudonyms; without a salt, the pseudonyms remain linkable across exports.
- **Assignments without a directory object:** They do not stop the export. The
  console lists them, and the data state is marked `partial`.
- **Large tenants:** The application reads files up to 32 MB with at most 1,000,000
  data values and 20,000 assignment targets and group members.
  `-AnalysisProfile Core` leaves group members out.
- **Partial states:** By default, the exporter writes no file if a source could not
  be read completely.
  After source errors, `-AllowPartial` explicitly produces a non-authoritative
  partial state; national clouds (`USGov`, `USGovDoD`, `China`) can only be
  exported this way.

The exporter ends with exit code `0` on success and `1` on any error. It writes the
file exclusively, verifies it again after writing and only then publishes it
atomically; on Linux and macOS with mode `0600`. Then open **Data import and
output** and select the file with **Refresh data state** on the **Current data
state** card. To use it as the starting point of a local model, import it in
editing mode ("Edit" in the header) in the **Read file** card. The freshness assessment uses a 24-hour window; create the data state right
before the review. The full contract is described in
[Export Defender RBAC snapshot](connectors/export-defender-rbac-snapshot.md);
`Get-Help ./Export-DefenderRbacSnapshot.ps1 -Full` shows the parameter help.

## Permanent connection to the tenant

The collection service reads from Microsoft Graph, and optionally Defender for
Endpoint, at fixed intervals in read-only mode, checks every data state with the
same trust assessment as the application and stores it permanently under
`var/live-store/`. It needs its own app registration with a certificate
(recommended) or client secret and the application permissions
`RoleManagement.Read.Defender` and `Directory.Read.All`, optionally
`RoleManagement.Read.Directory` (Entra roles, PIM) and `Machine.Read.All` of the
`WindowsDefenderATP` API (device inventory).

```bash
npm run sync:tenant -- --tenant-id <tenant-guid> --client-id <client-guid> \
  --certificate-file /secure/path/collection-service.pem \
  --include-entra-roles --include-pim --once
npm run dev:live:connected
```

The two `--include` options give the same scope as the exporter's default
profile; without Microsoft Entra ID P2, leave out `--include-pim`.

`./Initialize-DefenderRbacAccess.ps1 -Mode CollectionService` creates this app
registration, its application permissions, the admin consent and a certificate
whose private key stays on the machine, and prints the first command above
with your values. `-RenewCertificate` replaces the certificate before it
expires. The setup script never creates a client secret; the secret remains a
fallback for app registrations you set up by hand.

- **Operation:** Without `--once`, the collection service schedules its own runs
  (default every 15 minutes, `--poll-interval-ms`). A data state counts as fresh
  until poll interval + maximum run time + 5 minutes after capture.
  `npm run sync:tenant -- --help` lists all options and value ranges.
- **Error behavior:** Transient errors (HTTP 429, 503, 504, network, timeout) are
  retried page by page, and `Retry-After` is honored. An HTTP 403 on a single
  Defender endpoint or a single group results in a partial state; recurring partial
  states are retried at increasing intervals (`--partial-retry-ms`). Failed runs
  are stored with cause and wait time and shown in the application.
- **Output:** Every run ends with the line "Run finished: …" and detail lines per
  source. Exit codes: `0` run executed or not due, `1` run failed, `2` usage or
  configuration error.
- **Application:** `npm run dev:live:connected` starts the application and the
  read-only read service at `http://127.0.0.1:8765/` directly on this store. Under
  **Data import and output**, **Open tenant overview** leads to all available
  tenants with freshness and collection service state. Alternatively,
  `npm run dev:live` reads individual data states from `var/live-snapshots/`, for
  example from the PowerShell exporter.

The local composition binds exclusively to `127.0.0.1` and assigns a fixed session
without sign-in. Operation for several people requires a same-origin HTTPS
composition with OIDC sign-in in front, at the reverse proxy; it is not part of the
repository and is not pursued. Chapters 16 and 17 of the
[complete guide](GUIDE-SNAPSHOT-AND-APPLICATION.md) describe setup,
permissions and operation, and the reference architecture
[Live tenant connection](connectors/read-only-tenant.md) the design.

## Command overview

All data tools explain themselves with `npm run <command> -- --help` and use the
same exit codes: `0` success, `1` check failed or processing error, `2` usage
error. An existing output file is only overwritten with `--force`.

| Command | Purpose |
| --- | --- |
| `npm run dev`, `npm run dev:live`, `npm run dev:live:connected` | Start the application locally, without or with the read service |
| `npm run sync:tenant` | Collection service for the permanent connection |
| `npm run doctor` | Check the environment (`--json` for GitHub issues) |
| `npm run validate:import` | Check a project file or data state beforehand (`VALID`/`INVALID`, `--json`) |
| `npm run snapshot:diff` | Compare two data states of the same tenant over time |
| `npm run snapshot:impact` | Functional impact between two verified data states |
| `npm run tenant:preflight` | Assess the functional readiness of a data state for a cloud and connection |
| `npm run support:bundle` | Data-minimizing support bundle without direct tenant identifiers |
| `npm run contract:lab`, `npm run definitions:candidates` | Contract lab and local review of unverified action texts |
| `npm run snapshot:keygen`, `snapshot:sign`, `snapshot:verify`, `restore:plan` | Sign and verify data states and create a restore plan |
| `npm run evidence:create`, `evidence:keygen`, `evidence:sign`, `evidence:verify` | Create, sign and verify evidence bundles |
| `npm run validation:check` | Evaluate a collected design partner run |

Examples:

```bash
npm run validate:import -- fixtures/tenant-snapshots/valid/complete-canonical.json --json
npm run snapshot:diff -- --before may-audit-snapshot.json --after current-snapshot.json --expected-tenant-id <tenant-guid>
npm run tenant:preflight -- --input snapshot.json --cloud global --connector file-snapshot
npm run support:bundle -- --input snapshot.json --output support-bundle.json
```

The path without a production tenant, with support matrix, action catalog and
release readiness, is described in
[Tenant-free development, support and release readiness](product/TENANT-FREE-DEVELOPMENT-AND-RELEASE.md).

## Trustworthy data import

Browser and command line use the same import check. JSON is read strictly;
duplicate object keys are rejected before any further processing. The check
reports six independent dimensions: schema, semantics, authenticity and integrity,
completeness, deletion authority and freshness.

- A complete, valid document is not automatically authoritative. Deletion
  authority arises only with semantic suitability, explicitly requested authority
  and externally confirmed trust. Files and retrieved data states therefore must
  never silently delete missing records.
- If the check fails, the **Correct data import** dialog opens with diagnostics,
  concrete next steps, a correction editor for JSON and CSV and a re-check, without
  changing the project state.
- Narrowly bounded deviations can be fixed on a working copy: duplicate set values
  are removed, unresolvable assignment targets and missing role definitions are kept
  as reviewable placeholders or deliberately mapped or excluded. Unknown technical
  actions remain raw data. All decisions are logged; the original and its content
  hash remain unchanged.
- Before the import, choose between additive merging and **Create new local
  project from this file**. Replacing the project saves the previous state as a
  local version and does not claim any deletion in the Microsoft tenant.

Details: [Resilient snapshot import](architecture/resilient-snapshot-import.md).

## Local storage

The project state and named versions live in two separate IndexedDB stores of the
browser. Every write goes to an inactive slot, is read back, confirmed by checksum
and only then activated; damaged raw data stays unchanged until an explicit
decision. A revision and a checksum prevent a stale tab from overwriting a newer
state. The version store holds 32 MiB or 990,000 JSON values and removes the
oldest versions when space runs out.

If the browser blocks storage, the application works in "Session only" mode;
drafts can be saved as a JSON file. Under **Versions and audit log** → **Delete all
local data**, the application removes project, versions and backup copies in this
browser after confirmation.

This mechanism protects against typical browser and storage failures, but it does
not replace a server repository, a backup or a compliance archive. The local audit
log is neither immutable nor signed. Details:
[Privacy and local data processing](../PRIVACY.md).

## Evidence bundles and signatures

The application creates an evidence bundle locally as a ZIP with
`evidence-bundle.json`, the bound sources `source-project.json` and
`source-trust.json`, and signing instructions. Signing deliberately happens outside
the browser:

```bash
npm run evidence:keygen -- --private-key evidence-private.pem --public-key evidence-public.pem
npm run evidence:sign -- --input evidence-bundle.json --private-key evidence-private.pem --output evidence-bundle.signed.json --signed-at 2026-09-27T12:00:00.000Z
npm run evidence:verify -- --input evidence-bundle.signed.json --public-key evidence-public.pem --project source-project.json --trust source-trust.json --tenant-id <tenant-id> --project-id <project-id>
```

Under **Versions and audit log**, the application verifies the signed file, the
separately obtained public key and both sources locally with Web Crypto. Only this
check yields "Signature confirmed" in the running session; after a reload the
status is "Recheck required", and after a functional change "Evidence superseded".

Complete data states can be signed and verified in the same way (`snapshot:keygen`,
`snapshot:sign`, `snapshot:verify`). `npm run restore:plan` creates an assisted
restore plan from them with blockers, dependencies, risk and approval points; it
has no write path. Details: [Evidence bundle](evidence-bundles.md) and
[Versioned backup and assisted restore](backup-and-restore.md).

## Quality and reproducible releases

```bash
npm run verify
npm test
npm run test:e2e:chromium
npm run test:e2e:cross-browser
npm run test:a11y
npm run test:live-sync
npm run test:powershell
npm run verify:reproducible
SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD)" npm run verify:release-reproducible
```

- `npm run verify` checks build freshness, project structure, import contracts, the
  equality of the trust assessment in browser, command line and retrieval service,
  the exact action mapping, fixtures, hashes, signatures, evidence bundles, storage
  and restore, all registered Node test suites, and the sync and evidence baseline
  of the documentation.
- `npm test` runs the Playwright suite in Chromium and the core flow in Firefox and
  WebKit; `npm run test:a11y` checks all main views with axe.
- `npm run test:live-sync` tests token provider, transport, lock, store, collector,
  collection service and the whole chain against simulated Microsoft responses.
- `npm run test:powershell` runs the network-free Pester 5 suite of the exporter
  and of the setup script, including end-to-end runs against a tenant stub.
- `npm run manual:screenshots` creates the four product images of the user manual
  (captured at 1440 × 810 with double pixel density, delivered as WebP at
  2560 × 1440 pixels);
  `npm run manual:pdf:check` creates the manual as a PDF and needs the Poppler tools
  `pdfinfo` and `pdftoppm`.
- `npm run verify:reproducible` builds twice and compares all artifacts byte for
  byte; `npm run verify:release-reproducible` creates the complete release bundle
  with a CycloneDX SBOM twice and verifies it; `npm run delivery:package` creates
  the technical delivery package from a committed state.

The measured test results are not in this file but in the
[status document](STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md) and in
`docs/current-evidence-baseline.json`.

From `src/presentation/index.template.html`, the build creates three functionally
identical artifacts: `index.html` and `dist/site/index.html` for operation with a
same-origin retrieval service (`connect-src 'self'`), and the portable single file
`dist/defender-xdr-rbac-studio.html` without any runtime connection
(`connect-src 'none'`). The application loads nothing from a CDN and needs neither
`eval` nor `new Function`. The reference environment for development and CI is
Node.js `24.14.1` and npm `11.11.0`. The full contract is described in
[Build, deployment and release](deployment.md).

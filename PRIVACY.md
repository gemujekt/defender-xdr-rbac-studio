# Privacy and local data processing

Updated: 28 December 2026, applies to version `0.5.1`

This document describes the technically implemented behavior of the Defender XDR
Access Assurance Workbench. It does not replace the legal privacy notice of an
operator who provides the application to others.

## Principle: local processing

The application contains no telemetry. It loads no runtime libraries from a CDN and
does not itself send usage, project or diagnostic data to the maintainers or to
third parties.

The repository knows four operating modes with different data flows:

| Operating mode | Start | Data flow |
| --- | --- | --- |
| Portable single file | `dist/defender-xdr-rbac-studio.html` or `application/defender-xdr-rbac-studio.html` in the delivery package | No runtime connection; the Content Security Policy sets `connect-src 'none'`. |
| Local static server | `npm run dev` | Serves only the application at `127.0.0.1`; there is no retrieval service. |
| Local read service | `npm run dev:live` or `npm run dev:live:connected` | Serves the application and the read-only retrieval service exclusively at `127.0.0.1`; the data comes from local files or from the permanent store of the collection service. |
| Collection service | `npm run sync:tenant` | Reads from Microsoft Graph, and optionally Defender for Endpoint, in read-only mode with its own service identity and stores the data states permanently on disk. |

The optional setup script `Initialize-DefenderRbacAccess.ps1` is not an operating
mode. It runs once, with your own administrator sign-in, and creates the read-only
app registration in your tenant; for the collection service it also writes a
certificate with its private key to a protected file on your machine. It reads the
tenant name and the app registrations of its own name, stores nothing else and
sends nothing to the maintainers or to third parties.

The hosted artifacts (`index.html`, `dist/site/index.html`) allow
`connect-src 'self'` for the same-origin retrieval service. Without such a service,
direct retrieval stays inactive. Productive multi-user operation with sign-in is not
part of this repository and must not be equated with local operation.

Depending on the project, the application processes tenant and object IDs, roles,
assignment targets (users, groups, service identities), assignments, scopes, device
scopes, device inventory, findings, review decisions and local log entries.

## Storage in the browser

Where browser storage is available, the active project state and named versions live
in two separate IndexedDB stores bound to the web origin. Project and review data,
appearance, details of editors and owners, log entries and minimal verification
records for signed evidence bundles are part of this local model. A verification
record contains hashes, key identifier, timestamps and a summary, but neither the
selected public key nor private key material nor the re-selected source files.
Revisions, SHA-256 checksums and read-back protect against damaged or stale writes;
however, they make the browser storage neither encrypted nor immutable nor
tamper-proof.

The version store is limited to 32 MiB or 990,000 JSON values. If space does not
suffice, the application removes the oldest versions and names them; a single
version that is too large is rejected.

`localStorage` holds the marker of the completed transfer to IndexedDB, the
non-sensitive deletion generation and, where applicable, retained legacy data as a
non-authoritative recovery copy. If `localStorage` is full, the application keeps
saving to IndexedDB and says so. Only in a browser context without IndexedDB may the
project fall back to `localStorage` before the transfer; named versions have no such
fallback.

If the browser blocks access to website data, the application starts in "Session
only" mode: nothing is stored in the browser, import and output remain possible, and
a draft can be saved as a JSON file.

Anyone who can use the same browser profile or operating system account may, depending
on the device configuration, also gain access to this data. For sensitive tenant
data, a protected user account, device encryption and a suitable browser profile are
required.

## Collection service and permanent store

The collection service (`npm run sync:tenant`) is the only component that reads data
from a tenant and stores it permanently without a person's involvement.

- **Data categories:** Defender roles, assignments and scopes, referenced assignment
  targets with their directory attributes (for example display name, user principal
  name, email address), memberships of assigned groups, optionally Entra roles, PIM
  instances and the device inventory. For the device inventory, the collection
  service takes over only a fixed selection of fields, without IP addresses and
  without virtual machine metadata. The same applies to service principals: only
  type, IDs, name, status, owner organization and tags are kept, no credential
  metadata and no notes. Group memberships contain only object type and
  ID, and the remaining details are stored once with the assignment targets.
- **Storage location:** by default `var/live-store/`, configurable with
  `--store-dir`. On Linux and macOS, the collection service creates directories with
  mode `0700` and files with mode `0600`. On Windows, the inherited access rights of
  the target directory apply; the operator must restrict the directory to the service
  account there.
- **Retention:** For each tenant, the most recently published and the last complete
  data state are kept; older revisions are removed after every successful
  publication. The store additionally holds the synchronization state (timestamps,
  result, error cause, number of failed attempts), but no access tokens.
- **Credentials:** The certificate and private key (recommended) or the client secret
  belong exclusively on the system of the collection service. The secret is passed
  by the name of an environment variable (`--client-secret-env`) and never printed;
  the service reports a certificate file readable by other users as a warning at
  startup. Access tokens exist only in the memory of the process.
- **Logging:** Console messages name tenant ID, sources, status and error codes, but
  neither tokens nor secrets.
- **Deletion:** Stop the collection service and remove the store directory (by
  default `var/live-store/`). Then revoke the app registration or its credentials in
  the tenant when operation ends.

## Local read service

The read service (`npm run dev:live`, `npm run dev:live:connected`) binds
exclusively to `127.0.0.1` and assigns a fixed session without sign-in. It reads
data states from `var/live-snapshots/` or from the store of the collection service,
checks them again and delivers them only through fixed, read-only interfaces. It
stores no data itself. Every response with an error status appears in the terminal
with a request ID; bearer tokens and similar strings are redacted in these messages.
Anyone who wants to make the read service reachable for others needs their own
same-origin HTTPS composition with a sign-in in front; the obligations in the
section "Hosting and operation for others" apply to it.

## Exports and files

JSON, CSV, XLSX, Markdown, HTML, PDF, image, draw.io, data state and restore exports
are created locally. After download, retention, sharing, encryption and secure
deletion are outside the control of the application. Files and screenshots should be
anonymized before they are shared.

A data state created with the PowerShell exporter contains personal directory
details. `-MinimizePersonalData` pseudonymizes user principal names and email
addresses, shortens personal display names and pseudonymizes the names of devices and
managed identities; without
`-PseudonymizationSalt`, the pseudonyms remain linkable across exports. Free text such
as the names of groups and assignments stays readable and can contain names of persons.
Even a minimized data state remains confidential security evidence.

The support bundle (`npm run support:bundle`) removes direct tenant identifiers and
by default also redacts unknown action values. On Linux and macOS, the file is
created with mode `0600`; on Windows, the target path must already be protected by
suitable access rights. Only the explicit option `--include-unassessed-action-text`
takes over the exact action values; such a file is not intended for sharing.

Verifying an externally signed evidence bundle reads the signed file, public key,
source project and trust source exclusively locally with Web Crypto. The source files
can contain personal or organization-sensitive evidence and are not stored. The local
verification record is itself not signed and does not count as renewed cryptographic
proof after a reload; the four files must deliberately be selected again.

## Complete local deletion

Under **Versions and audit log** → **Delete all local data**, the application
removes the project, local versions and backup copies in this browser after explicit
confirmation. Beforehand, the project can be downloaded with **Save project as file
first**. Afterwards, the application stores exclusively a new, empty and verified
project; other open tabs cannot save the deleted data again.

The action cannot delete exports that were already downloaded, browser backups,
file system copies or synchronization states of the operating system. For an exported
standalone HTML application, its embedded initial state also remains part of the
file; local deletion removes only the changes stored in the browser. If the initial
state is also to disappear, the HTML file must be deleted along with every copy or
replaced by a newly built empty artifact. The permanent store of the collection
service is not affected by this action; it is deleted as described above.

## Hosting and operation for others

Anyone who provides the static artifacts or the read service to others is
responsible for their own server logs, cookies, access controls, retention periods
and a suitable legal notice. The recommended technical hosting contract is in
[`docs/deployment.md`](https://github.com/gemujekt/defender-xdr-rbac-studio/blob/main/docs/deployment.md), the reference architecture with sign-in
in [`docs/connectors/read-only-tenant.md`](https://github.com/gemujekt/defender-xdr-rbac-studio/blob/main/docs/connectors/read-only-tenant.md).

If the hosted application is operated with a same-origin retrieval service, the
browser uses exclusively fixed read-only routes and the cookie session of the host.
It can list the available tenants and, after renewed local verification, take over a
selected data state. This data then passes through the service controlled by the
operator and is afterwards stored locally in the browser like other project data. The
browser client accepts no tokens and no freely configurable addresses, request bodies
or writing methods; however, this does not amount to a finished privacy or operations
guarantee for a specific host.

Before operating for others, or adding telemetry, a hosted multi-tenant store or
further services, purpose, data categories, legal basis, retention, deletion, storage
location, processors, server logs and data subject rights must be documented and
reviewed separately. Such features must not be activated silently. A responsible
privacy role must be named at the latest before this operation.

## Privacy-friendly reports

Public issues must not contain real tenant data, tokens, keys or non-anonymized
exports. Guidance on reporting safely is in [`SUPPORT.md`](https://github.com/gemujekt/defender-xdr-rbac-studio/blob/main/SUPPORT.md). Security
reports go exclusively through the private channel in [`SECURITY.md`](SECURITY.md). A
dedicated privacy contact becomes necessary as soon as an operator processes personal
data through server logs or operation for others.

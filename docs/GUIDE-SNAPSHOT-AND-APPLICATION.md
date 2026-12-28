# Guide: Create a Defender RBAC snapshot and work with it in the assurance workbench

Updated: 28 December 2026  
Valid for: Defender XDR Access Assurance Workbench 0.5.1  
Export script: `Export-DefenderRbacSnapshot.ps1`  
Collection service: `scripts/run-tenant-snapshot-sync.mjs`  
License: Apache-2.0

## 1. What this guide enables you to do

After completing this guide, you will be able to:

1. verify the integrity of the delivery package;
2. establish a strictly read-only connection to Microsoft Graph;
3. produce an importable Defender XDR RBAC snapshot;
4. pseudonymize personal values for controlled distribution;
5. load the snapshot into the local assurance workbench;
6. review data trust, roles, assignments, permissions and access paths;
7. output a local project state and an evidence bundle;
8. classify common connection, permission and import problems;
9. optionally connect the application to a tenant continuously, so that data
   refreshed at fixed intervals is available without any manual file handover
   (chapters 16 and 17).

This guide is written for Microsoft 365 and security administrators, RBAC
owners, internal audit, and data protection and compliance functions. Analysis
work inside the application requires no programming knowledge.

The guide uses the terms of the interface: **tenant**, **tenant ID**,
**assignment target** for the users, groups and service identities of a role
assignment, **technical action** for an entry in `allowedResourceActions`, and
**data state** for a verified state of the tenant data. **Snapshot** refers to
the file produced by the exporter or the collection service.

## 2. The security model in one sentence

The PowerShell script and the optional collection service read role and
directory data; the application processes this data locally. Neither the
script, nor the collection service, nor the application has any function for
writing to Microsoft Defender, Microsoft Entra or Microsoft Graph, and the
browser application never receives Microsoft access tokens.

Important:

- `RoleManagement.Read.Defender` and `Directory.Read.All` are read permissions.
- `Directory.Read.All` is nevertheless far-reaching and requires admin consent.
- A snapshot can contain user, group, role and organizational data and must be
  treated as confidential security information.
- `-MinimizePersonalData` pseudonymizes values, but it does not fully anonymize
  the snapshot. Role and organizational structures remain recognizable.
- The file import function never grants deletion authority automatically.
- Unknown technical actions are not guessed: they are preserved as raw data and
  flagged as unknown.

## 3. Structure of the delivery package

After unpacking, you will find the following main directories:

| Path | Use |
| --- | --- |
| `application/defender-xdr-rbac-studio.html` | Offline application, ready to use directly |
| `application/LICENSE`, `application/NOTICE` | Apache-2.0 project license and attribution notice |
| `application/THIRD_PARTY_NOTICES.txt` | Licenses of production dependencies |
| `application/sbom.cdx.json` | CycloneDX software bill of materials |
| `application/VEX.cdx.json`, `application/NPM-AUDIT-SUMMARY.json` | Vulnerability statement for the dependencies and the dated `npm audit` result it is based on |
| `application/SECURITY.md`, `application/PRIVACY.md`, `application/SUPPLY-CHAIN.md` | Reporting vulnerabilities, local data processing, and how the release is built and can be checked |
| `source/Export-DefenderRbacSnapshot.ps1` | Entry point of the snapshot exporter |
| `source/src/powershell/DefenderRbacSnapshot.psm1` | Functions of the exporter |
| `source/scripts/run-tenant-snapshot-sync.mjs` | Collection service for the continuous tenant connection (chapters 16 and 17) |
| `source/scripts/serve-live-readonly.mjs` | Local hosting of the application together with the read-only retrieval service |
| `source/fixtures/graph/` | Network-free Graph test data |
| `source/demo-data/` | Synthetic practice data set “Nordlicht Werke” |
| `source/tests/powershell/` | Pester 5 tests, including network-free end-to-end runs of the exporter |
| `documentation/APPLICATION-MANUAL.html` | Complete manual for working with the application |
| `documentation/` | Operating and implementation documentation |
| `delivery-manifest.json` | Size and SHA-256 of all payload files |
| `SHA256SUMS` | Checksums of all package files except itself |

For normal use you only need `application/`, the exporter under `source/` and
this guide. The remaining source and test content supports technical review and
further development.

If you cloned the repository from GitHub instead of unpacking a delivery
package, the root of your clone takes the place of `source/`: run every command
this guide places in `source/` from the repository root. The finished
application is the file `index.html` in that folder; you can open it directly.
`npm run build` additionally creates the offline variant without any network
permission as `dist/defender-xdr-rbac-studio.html`. The documents of
`documentation/` are in `docs/`.

## 4. Verifying the package before use

### 4.1 Verifying the complete ZIP

A file with the extension `.zip.sha256` is delivered alongside the ZIP.
Replace `YYYYMMDD` in the examples below with the eight-digit date from the
actual delivered package name, for example `20260927`.

macOS or Linux:

```bash
shasum -a 256 -c defender-xdr-rbac-studio-0.5.1-delivery-YYYYMMDD.zip.sha256
```

Expected output:

```text
defender-xdr-rbac-studio-0.5.1-delivery-YYYYMMDD.zip: OK
```

Windows PowerShell:

```powershell
$expected = (Get-Content .\defender-xdr-rbac-studio-0.5.1-delivery-YYYYMMDD.zip.sha256).Split(' ')[0]
$actual = (Get-FileHash .\defender-xdr-rbac-studio-0.5.1-delivery-YYYYMMDD.zip -Algorithm SHA256).Hash.ToLowerInvariant()
$actual -eq $expected
```

The result must be `True`.

### 4.2 Verifying the files in the unpacked package

macOS or Linux, in the root directory of the unpacked package:

```bash
shasum -a 256 -c SHA256SUMS
```

Every line must end with `OK`. If a check fails, do not use the package and
obtain an unaltered copy.

## 5. Technical prerequisites

### For the snapshot export

- PowerShell 7.4 or newer on Windows, Linux or macOS;
- an operator-owned, tenant-specific public-client app with **Allow public
  client flows** enabled; no Graph PowerShell module and no client secret;
- network access to the Microsoft identity and Graph origins of the selected
  cloud, for `Global`: `https://login.microsoftonline.com` and
  `https://graph.microsoft.com`; for the device inventory, additionally
  `https://api.security.microsoft.com`;
- the Microsoft Entra tenant ID;
- admin consent for the delegated Microsoft Graph permissions:
  - `RoleManagement.Read.Defender` and `Directory.Read.All` (all profiles);
  - `RoleManagement.Read.Directory` for the default `EffectiveAccess` profile
    and for `Full`, because both read Entra roles and PIM;
  - optionally `Member.Read.Hidden` if groups with hidden membership are
    assigned;
- for the `Full` profile or `-IncludeMdeMachines` only: the delegated
  permission **Machine.Read** of the **WindowsDefenderATP** API with admin
  consent (chapter 10.4). The device path is enabled only for the global
  commercial cloud; tenants in Microsoft 365 GCC, GCC High and DoD are not
  supported for it;
- for PIM data, a Microsoft Entra ID P2 or Microsoft Entra ID Governance
  license. Without that license, use `-ExcludePim` (chapter 10.2);
- an account with access to Defender permissions management. For the initial
  setup, Microsoft names at least the Entra role **Security Administrator**;
  alternatively, a suitable organization-wide authorization permission in
  Defender Unified RBAC is sufficient.

### For the application

- a current desktop browser (Chrome, Edge, Firefox or Safari);
- JavaScript, downloads and local browser storage must be permitted;
- sufficient local storage for the project. Large projects are stored in
  IndexedDB;
- no web server and no internet connection for the offline file.

Some browsers restrict local storage and Web Crypto for files opened directly
(`file://`). If saving or signature verification is unavailable, start the
application from the `source/` directory with `npm run dev` and open
`http://127.0.0.1:8765/`. This requires Node.js and `npm ci` (see below).

### For the continuous tenant connection (optional)

- Node.js 24.14.1 or newer, plus `npm ci` in the `source/` directory;
- an app registration with application permissions and granted admin consent
  according to chapter 16;
- a certificate with an RSA key (recommended) or a client secret as the
  sign-in credential;
- network access to `https://login.microsoftonline.com`,
  `https://graph.microsoft.com` and, for device data, additionally
  `https://api.security.microsoft.com`.

## 6. Determining the tenant ID

The tenant ID is a GUID, for example:

```text
11111111-2222-3333-4444-555555555555
```

You will find it in the Microsoft Entra admin center under **Entra ID** >
**Overview** > **Properties**, field **Tenant ID** (German portal: Entra ID >
Übersicht > Eigenschaften, field Mandanten-ID). Do not use the display name or
the primary domain.

Note down the tenant ID without any additional spaces. The scripts reject a
domain name such as `contoso.com` and name what they expect. The exporter also rejects the
empty GUID `00000000-0000-0000-0000-000000000000` before any network call.

## 7. Preparing PowerShell

Open PowerShell 7 and check the version:

```powershell
$PSVersionTable.PSVersion
```

The displayed version must be 7.4 or higher.

Then change to the source directory of the unpacked package:

```powershell
Set-Location '<path-to-unpacked-package>\source'
```

Example on Windows:

```powershell
Set-Location 'C:\RBAC-Review\defender-xdr-rbac-studio-0.5.1-delivery-YYYYMMDD\source'
```

Record the Application (client) ID of your operator-owned public-client app. It
is configuration, not a secret:

```powershell
$tenantId = '<tenant-guid>'
$graphClientId = '<application-client-guid>'
```

Set up the app once. The short route is the setup script in the same
directory; it needs the Azure CLI or the Microsoft Graph PowerShell module for
its own sign-in and an account with the Entra role **Cloud Application
Administrator** or higher:

```powershell
.\Initialize-DefenderRbacAccess.ps1 -WhatIf
.\Initialize-DefenderRbacAccess.ps1
```

The first line signs in, reads the tenant name and shows the plan without
changing anything. The second line asks once and then creates the
single-tenant public-client app with the three delegated read permissions and
the admin consent. It ends by printing the tenant ID, the application ID and
the commands of chapters 9 and 10 with both values filled in.
`-IncludeDeviceInventory` adds `Machine.Read` for the `Full` profile,
`-SkipAdminConsent` leaves the consent to an administrator, and `-Remove`
deletes the app registration again. The script creates no client secret and no
write permission and changes only the app registration it created itself. It
is the only part of the package that changes anything in a tenant. It has been
tested against a simulated tenant; a complete run in a real tenant is not
confirmed yet.

If the script signs in through the Microsoft Graph PowerShell module, that
sign-in needs write permissions for app registrations and consent. The script
names them, keeps the session in the current PowerShell window and closes it at
the end. A Graph PowerShell sign-in that you saved earlier has to be renewed
afterwards.

On Windows, a script from a ZIP download must be unblocked once with
`Get-ChildItem -Recurse -Include *.ps1,*.psm1 | Unblock-File`; otherwise PowerShell refuses to run it as
“not digitally signed”.

If you prefer the portal, or scripts that change the tenant are not allowed,
set up the same app by hand:

1. Register the app as a single-tenant app in the target tenant and in the same
   cloud (chapter 16.2 describes the click path).
2. Under **Authentication** > **Advanced settings**, enable **Allow public
   client flows**. The device-code flow does not require a client secret.
3. Add delegated permissions only: for `Core`, `RoleManagement.Read.Defender`
   and `Directory.Read.All`; for `EffectiveAccess` and `Full`, additionally
   `RoleManagement.Read.Directory`. For `Full` without `-MdeAccessToken`, add
   the delegated permission **Machine.Read** under **APIs my organization
   uses** > **WindowsDefenderATP**.
4. Grant admin consent. Add neither write permissions nor a client secret.

At the token endpoint, Microsoft returns every scope already consented for a
resource, not only the requested ones. The exporter therefore accepts
additional scopes only if they are provably read-only, for example `User.Read`
or `openid`, and lists them on the console. An additionally consented scope
with write or management rights, such as `User.ReadWrite.All`, stops the run
before any tenant collection. Remove it from the app's API permissions.

The exporter implements the documented device-code flow directly. For this
path, it does not require `Microsoft.Graph.Authentication`, `Az.Accounts`, a private SDK token
cache or a central project app. Every organization can therefore use the same
unmodified file with its own client ID.

## 8. Establish a read-only Graph connection

The recommended invocation starts device sign-in automatically. The client app
must be registered in the same cloud as the tenant:

```powershell
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -WhatIfPermissions
```

Follow the displayed Microsoft URL and enter the device code only in your
managed administration session. Device code, access token and refresh token
are neither stored nor logged. The process binds sign-in to the tenant-specific
authority, requests only the scopes of the selected profile and then verifies
the tenant through `/organization`.

| Environment | Authority | Graph origin | Status |
| --- | --- | --- | --- |
| `Global` | `login.microsoftonline.com` | `graph.microsoft.com` | supported; also applies to Microsoft 365 GCC |
| `USGov` | `login.microsoftonline.us` | `graph.microsoft.us` | experimental; export only with `-AllowPartial` |
| `USGovDoD` | `login.microsoftonline.us` | `dod-graph.microsoft.us` | experimental; export only with `-AllowPartial` |
| `China` | `login.chinacloudapi.cn` | `microsoftgraph.chinacloudapi.cn` | experimental; export only with `-AllowPartial` |

Microsoft documents the Defender custom application scopes (`customAppScopes`)
for the global service only. A complete snapshot therefore cannot be produced
in the national clouds: without `-AllowPartial`, the export stops there before
any tenant call; `-WhatIfPermissions` remains available. If the endpoint
returns no data, the source receives the error code
`graph.endpoint-unavailable-in-cloud`.

For the deliberately reduced `Core` profile, the permission
`RoleManagement.Read.Directory` can be omitted and the invocation additionally
uses `-AnalysisProfile Core`.

### 8.1 If your organization blocks device code sign-in

Many organizations block the device-code flow through Conditional Access; the
browser then reports that access is blocked. In this case, let the exporter use
a session of the Microsoft Graph PowerShell module. `Connect-MgGraph` signs in
through your browser or the Windows account picker. Run both commands in the
same PowerShell window:

```powershell
Connect-MgGraph -TenantId $tenantId -Scopes RoleManagement.Read.Defender,Directory.Read.All,RoleManagement.Read.Directory -ContextScope Process
.\Export-DefenderRbacSnapshot.ps1 -TenantId $tenantId -UseMgGraphSession -OutFile '.\snapshot.json'
```

- If the module is missing, install it with
  `Install-Module Microsoft.Graph.Authentication -Scope CurrentUser`.
- `-ContextScope Process` limits the sign-in to this PowerShell window. For the
  `Core` profile, omit `RoleManagement.Read.Directory`.
- An administrator must have consented to the three scopes for the app that
  `Connect-MgGraph` uses. By default, this is Microsoft's own app for Graph
  PowerShell, "Microsoft Graph Command Line Tools". If the sign-in asks for
  administrator approval, a Cloud Application Administrator or higher runs the
  same `Connect-MgGraph` command once and selects **Consent on behalf of your
  organization**. Afterwards, an account that may read the Defender permissions
  can sign in. For your own app registration, add `-ClientId $graphClientId` to
  `Connect-MgGraph`; the app then needs the redirect URI `http://localhost`
  and, for the Windows account picker,
  `ms-appx-web://Microsoft.AAD.BrokerPlugin/<application-client-guid>` under
  **Authentication** > **Mobile and desktop applications**. The setup script
  does not add these addresses.
- Tenant and cloud of the session must match `-TenantId` and
  `-GraphEnvironment`. Otherwise the exporter stops before the first request and
  prints the matching `Connect-MgGraph` command.
- Missing scopes and scopes with write rights only cause a warning, because
  Microsoft Graph decides on every request. Use a session with read scopes only.
- The session does not cover Defender for Endpoint. For the `Full` profile and
  `-IncludeMdeMachines`, also pass `-MdeAccessToken` (chapter 10.4).
- `-WhatIfPermissions` works with this path as well (chapter 9).

The exporter neither opens nor closes the session and does not read its token.
End it with `Disconnect-MgGraph` when you are done.

### 8.2 Expert interface for an existing token

You can also pass a token obtained through an approved public-client flow
(bring your own token, BYOT):

```powershell
$graphToken = Read-Host -AsSecureString 'Microsoft Graph access token'
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphAccessToken $graphToken `
  -GraphEnvironment Global `
  -WhatIfPermissions
```

Exactly one of `-GraphClientId`, `-UseMgGraphSession` and `-GraphAccessToken`
must be given. Microsoft
Graph access tokens are treated as opaque, as required by Microsoft, and are
not interpreted through unverified JWT claims. The fixed cloud origin, the
tenant-specific authority, the minimal tenant probe and Graph's own
authorization form the security boundary.

## 9. Verify the connection and permissions without RBAC business data

Run the safe preliminary check first:

```powershell
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -WhatIfPermissions
```

Expected key message:

```text
Authentication and tenant binding passed. Only the minimal organization probe was read; no RBAC business data and no output file.
```

The command checks the PowerShell version, sign-in, cloud origin and tenant
with exactly one minimal `/organization` probe. On the recommended device-code
path, it additionally verifies the scopes returned by the token endpoint: every
required scope must be present, and additional scopes must be read-only. The
output lists them under “Additional read-only scopes”.

An opaque BYOT token cannot be inspected reliably for claims or scopes. In that
mode, the preliminary check only lists the required scopes; the relevant RBAC
endpoints are the first proof that they were actually granted. With
`-UseMgGraphSession`, the check compares the scopes that the session lists and
names missing ones.

The preliminary check retrieves no role, assignment, assignment target, PIM or
device data and writes no file. It does not perform the second sign-in for
Defender for Endpoint, and it neither uses nor verifies a supplied
`-MdeAccessToken`. With `Full`, only the actual MDE read proves the audience,
permission and functionality of that access.

If an error message appears, do not continue with the actual export.

## 10. Create a snapshot

### 10.1 Recommended standard run

```powershell
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -OutFile '.\snapshot.json'
```

The exporter reads:

- Defender role definitions including `allowedResourceActions`;
- Defender role assignments;
- custom application scopes;
- the users, groups and service identities referenced in assignments;
- Entra role definitions and assignments, each with the linked role
  definition;
- active and eligible PIM instances;
- transitive members of assigned groups;
- the tenant display name and its verified domains.

The default is equivalent to `-AnalysisProfile EffectiveAccess` and is intended
for the role matrix and effective access paths. The exporter resolves relative
paths for `-OutFile` and `-DeviceGroupCsv` against the current PowerShell
location (`Get-Location`).

### 10.2 Select an analysis profile explicitly

| Profile | Content | Suitable for |
| --- | --- | --- |
| `Core` | Defender roles, assignments, application scopes and directly referenced assignment targets | Technical role review without the claim of complete user paths |
| `EffectiveAccess` | `Core` plus Entra roles, PIM and transitive members of assigned groups | Recommended default for the role matrix and effective access paths |
| `Full` | `EffectiveAccess` plus the MDE device inventory and observed device groups | Extended device observation (chapter 10.4) |

For a role-only review without complete indirect user paths:

```powershell
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -AnalysisProfile Core `
  -OutFile '.\snapshot-core.json'
```

`Core` is not intended to confirm indirect user paths through groups.
`EffectiveAccess` enables `-IncludeGroupMembers`, `-IncludeEntraRoles` and
`-IncludePim`. Large or deeply nested groups increase both runtime and file
size.

**Tenants without Microsoft Entra ID P2:** PIM schedule instances require a
Microsoft Entra ID P2 or Microsoft Entra ID Governance license. Without it, the
export does not stop in the default profile or in `Full`: the sources
`pim-active-instances` and `pim-eligible-instances` receive the status
`unavailable` with the error code `graph.pim-license-required`, the snapshot is
written with `status:"partial"`, and the console points this out. Use
`-ExcludePim` to obtain a complete snapshot without PIM:

```powershell
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -ExcludePim `
  -OutFile '.\snapshot.json'
```

If you request PIM explicitly with `-IncludePim`, the run ends without a file
when the license is missing, unless `-AllowPartial` is set. The console then
recommends a run without `-IncludePim` for `Core`, and a run with `-ExcludePim`
for `EffectiveAccess` or `Full`, which already include PIM. `-ExcludePim` and
`-IncludePim` cannot be combined.

### 10.3 For sharing with audit or consulting teams

```powershell
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -MinimizePersonalData `
  -OutFile '.\snapshot-minimized.json'
```

`-MinimizePersonalData`:

- deterministically replaces email and UPN patterns with shortened pseudonyms,
  including guest names (`…#EXT#@…`) and addresses inside free text such as
  descriptions;
- shortens personal display names;
- replaces the names of devices with a pseudonym and removes their IP and MAC
  addresses and the details of virtual machines;
- replaces the names of managed identities in the same way, because the managed
  identity of an Azure virtual machine has the name of the machine, and removes
  the tags of service principals;
- replaces the mail address of a group and removes its mail nickname;
- treats organizational contacts like persons;
- preserves the structure of every list, including empty and single-item
  lists;
- re-checks the complete finished snapshot for any remaining email or UPN
  patterns;
- aborts the file output fail-closed if such a pattern remains;
- recalculates the content hash afterwards.

Without a salt, the exporter uses unsalted SHA-256 pseudonyms for compatibility.
They stay the same across exports and can therefore be correlated between
different snapshots. For repeated sharing with stable pseudonyms that others
cannot recompute, pass a secret salt of at least 16 bytes; the exporter then derives
the pseudonyms with HMAC-SHA-256:

```powershell
$salt = [IO.File]::ReadAllBytes('C:\protected\snapshot-pseudonymization-salt.bin')
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -MinimizePersonalData `
  -PseudonymizationSalt $salt `
  -OutFile '.\snapshot-minimized.json'
```

Keep the salt separate from the snapshot and never share it together with the
file. The exporter rejects `-PseudonymizationSalt` without
`-MinimizePersonalData`, as well as salts shorter than 16 bytes, before any
tenant access.

Minimized files from versions 0.4.0 and 0.4.1 can still contain readable guest
names in free text. Check such files if you have shared them, and create them
again.

**Free text stays readable.** Check it before you share the file. This concerns
the names and descriptions of groups, roles, assignments, scopes and
applications, the device tags (`machineTags`) and all columns of the device
group CSV. A group name such as “Anna Mueller Team” still contains the name of
the person.

Minimized files from version 0.5.0 and earlier can also contain the names of
Azure virtual machines, notes and tags of service principals, and the mail
nicknames of groups.

With and without this option, the exporter keeps only a fixed list of fields of
a service principal: type, ID, application ID, name, service principal type,
status, owner organization and tags. Microsoft Graph also returns credential
metadata and notes, which no analysis needs.

The option is recommended for controlled sharing. Even so, review the
recipients, the storage location and the retention period.

### 10.4 Include the device inventory with the Full profile

The `Full` profile extends `EffectiveAccess` with the Microsoft Defender for
Endpoint (MDE) device inventory. The exporter retrieves the devices from
`https://api.security.microsoft.com/api/machines`. The MDE API, however,
expects access tokens for the resource `https://api.securitycenter.microsoft.com`
(**WindowsDefenderATP** API); Microsoft rejects a token for any other audience
with HTTP 403.

The recommended path is a second device sign-in with the same operator app:

```powershell
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -AnalysisProfile Full `
  -OutFile '.\snapshot-full.json'
```

After the Graph sign-in, the exporter requests a second device sign-in for
Defender for Endpoint. The app needs the delegated permission **Machine.Read**
of the **WindowsDefenderATP** API with admin consent (chapter 7), and the
signed-in account must be allowed to view device data in Defender for
Endpoint. If Microsoft rejects the second sign-in, for example because consent
is missing, the error message names exactly this permission.

Alternatively, pass a separately obtained token. It must be issued for
`https://api.securitycenter.microsoft.com`, delegated with `Machine.Read` or in
the application context with `Machine.Read.All`:

```powershell
$mdeToken = Read-Host -AsSecureString 'Defender for Endpoint access token (resource https://api.securitycenter.microsoft.com)'
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -AnalysisProfile Full `
  -MdeAccessToken $mdeToken `
  -OutFile '.\snapshot-full.json'
```

A delegated token returns only devices from device groups that the signed-in
account may view. The `mde-machines` source can therefore report `complete`
even though the tenant has further devices. For a complete inventory, use an
account with access to all device groups or an application token with
`Machine.Read.All`. The console and `-WhatIfPermissions` point this out.

A failed device retrieval does not discard Graph evidence that has already
been read. The `mde-machines` source receives error codes with the prefix
`mde.`, for example `mde.http-403` with a note on the token resource. Without
`-AllowPartial`, no file is written; with the switch, a snapshot with
`status:"partial"` is produced. Device groups observed from the device
inventory carry their device count, but they contain no rules, no rank, no
remediation level and no access list. These details have no public API path and
remain portal evidence as described in chapter 12.

Graph and MDE are streamed without redirects. With `-UseMgGraphSession`,
Microsoft's module sends the Graph requests: it repeats throttled requests
itself, which counts against the limits below, and follows a redirect before
the exporter can check it; an answer from another address is discarded. Each request is limited to 60
seconds, a 64 MiB response body and 64 KiB of headers. The exporter retries HTTP
429, 503 and 504 as well as connection failures up to five times; it honors a
`Retry-After` header (seconds or HTTP date) in full as long as the budget
permits. During the collection phase after successful sign-in, Graph, MDE and
the portal CSV share at most 5,000 tenant requests, 64 MiB of admitted bytes,
100,000 entities and 900 seconds. On the device-code path, the time budget ends
no later than 120 seconds before an access token expires. Canonical output is
limited to 128 MiB. Only a 404 on the exact first `GET /api/machines` means “no
recently seen machines” according to Microsoft and yields an empty, complete
inventory; every other 404 remains an error.

`-DeviceGroupCsv` additionally requires strict UTF-8 and is limited to 16 MiB,
10,000 data rows, 64 columns and 16,384 characters per field. The file is read
through one stable file descriptor; symbolic links and reparse points are
rejected. Its bytes and rows also count against the run budget.

Without a real tenant, you can examine what such a run produces using the
included file
`source/demo-data/05-nordlicht-werke-extended-tenant-snapshot.json`.

### 10.5 Automatically generated file name

If you omit `-OutFile`, the script uses the following name in the current
PowerShell location:

```text
defender-rbac-snapshot-<tenant-id>-<yyyyMMdd-HHmm>.json
```

For repeatable workflows, an explicit output path is easier to document. The
exporter checks the path before the sign-in. If the file already exists, it says
so; only a successful export replaces it.

The exporter creates the temporary file exclusively in the target directory,
flushes file data and metadata with `Flush(true)`, verifies the content hash
again and only then publishes it atomically. On POSIX, both file and target path
are verified as `0600`; newly created directory entries and the target directory
must also pass directory fsync before success is reported. If the final sync
fails after the rename, the run fails closed even though the complete target
file may already be visible. On Windows, file flush and atomic move remain
available, while durability on power loss and the inherited access rights
(ACLs) are explicitly best effort only. Therefore, use an output directory that
is already protected by suitable ACLs.

### 10.6 Allow partial evidence only as an explicit recovery operation

By default, the exporter writes no file if a source could not be read
completely. Three findings about the tenant itself are not read failures. The file
is written without `-AllowPartial`, with `status:"partial"`:

- assignments whose assignment target has no directory object, usually because
  the account or group was deleted, and access groups of the device group CSV
  without a directory object (`graph.principal-not-found`; the console lists
  them, chapter 13);
- groups with hidden membership for which Microsoft Graph returned no members
  (`graph.group-members-hidden`; the console lists them, chapter 13);
- the implicit PIM part of the default profile in a tenant without a suitable
  license (chapter 10.2).

The following rules apply:

- **Required sources** are Defender RBAC (`defender-rbac`) as well as the
  organization probe and the resolution of assignment targets
  (`entra-directory`). An HTTP 401, an HTTP 403 or persistent throttling there
  always ends the run with exit code 1, even with `-AllowPartial`.
- **Optional Graph sources** are Entra roles, PIM and group members. An HTTP 401
  always ends the run. An HTTP 403 or persistent throttling ends it without
  `-AllowPartial`; with the switch, the source is recorded as `forbidden` or
  `partial`.
- The separately authenticated **MDE inventory** never discards the Graph
  evidence. Its 401, 403, 429 or transport failure prevents the file without
  `-AllowPartial`; with the switch, only a non-authoritative partial state is
  produced.
- Other transport, serialization or source failures also prevent file output
  by default.

Use the following only when incomplete evidence must deliberately be recovered
for local review:

```powershell
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -AllowPartial `
  -OutFile '.\snapshot-partial.json'
```

The application marks this data state as limited for analysis and without
deletion authority. Missing data must not be interpreted as deletion or as a
complete effective access result.

## 11. Parameter overview

`Get-Help .\Export-DefenderRbacSnapshot.ps1 -Full` shows the complete help with
examples. Only `-TenantId` may be passed by position without its parameter
name.

| Parameter | Required | Meaning |
| --- | --- | --- |
| `-TenantId <guid>` | Yes | Entra tenant to be read; binds authority and tenant probe |
| `-GraphClientId <guid>` | One of these three | Recommended: client ID of the operator-owned public-client app for device sign-in |
| `-UseMgGraphSession` | One of these three | Uses the session of `Connect-MgGraph` in the same PowerShell window; for organizations that block device code sign-in (chapter 8.1) |
| `-GraphAccessToken <securestring>` | One of these three | Expert interface for an opaque Graph token acquired externally through an approved flow |
| `-GraphEnvironment <cloud>` | No | `Global` (default), `USGov`, `USGovDoD` or `China`; binds identity and Graph origins |
| `-GraphSignInTimeoutSeconds <60 to 1800>` | No | Maximum window per device sign-in (default 900), additionally bounded by the server expiry |
| `-OutFile <path>` | No | Target path of the JSON file; relative to the current PowerShell location |
| `-AnalysisProfile <profile>` | No | `Core`, `EffectiveAccess` (default) or `Full`; controls the data scope |
| `-ExcludePim` | No | Removes PIM from `EffectiveAccess` or `Full`, for example for tenants without Entra ID P2; cannot be combined with `-IncludePim` |
| `-MinimizePersonalData` | No | Pseudonymizes email and UPN values and shortens names; for devices, it additionally pseudonymizes host names and removes IP addresses |
| `-PseudonymizationSalt <byte[]>` | No, only with `-MinimizePersonalData` | Secret salt (at least 16 bytes) for reproducible HMAC-SHA-256 pseudonyms; keep it separate from the snapshot |
| `-IncludeGroupMembers` | No | Extends a profile with transitive members of assigned groups; hidden memberships additionally require `Member.Read.Hidden` |
| `-IncludeEntraRoles` | No | Extends a profile with Entra role definitions and assignments; requires `RoleManagement.Read.Directory` |
| `-IncludePim` | No | Extends a profile with active and eligible PIM instances and Entra role definitions; requires `RoleManagement.Read.Directory` and an Entra ID P2 or Entra ID Governance license |
| `-IncludeMdeMachines` | No | Reads the MDE device inventory including the observed device groups; with `-GraphClientId` through a second device sign-in, otherwise with `-MdeAccessToken` |
| `-MdeAccessToken <securestring>` | No | Separate token for the resource `https://api.securitycenter.microsoft.com` (`Machine.Read` or `Machine.Read.All`); required for MDE together with `-GraphAccessToken` or `-UseMgGraphSession` |
| `-DeviceGroupCsv <path>` | No | Adds manually captured device groups as portal evidence (chapter 12) |
| `-AllowPartial` | No | Explicitly permits a non-authoritative snapshot after non-security-critical source failures; a prerequisite for exports in national clouds; not needed for assignments without a directory object |
| `-WhatIfPermissions` | No | Checks sign-in, cloud and tenant with the minimal `/organization` probe; on device sign-in, it also verifies the returned Graph scopes, with `-UseMgGraphSession` it compares them with the scopes the session lists, with BYOT it only lists them; no RBAC collection, no file, no MDE sign-in |

## 12. Optional device group evidence

There is no public API path for the rules, rank, remediation level and access
list of Defender for Endpoint device groups. Without a CSV file,
`deviceGroupObservations` remains empty unless a device inventory was read,
and the script prints a corresponding note.

You read the values in the Microsoft Defender portal under **Settings** >
**Endpoints** > **Permissions** > **Device groups** (German portal:
Einstellungen > Endpunkte > Berechtigungen > Gerätegruppen; direct link:
`https://security.microsoft.com/securitysettings/endpoints/machine_groups`) and
attach them as a CSV file:

```powershell
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -DeviceGroupCsv '.\device-groups.csv' `
  -OutFile '.\snapshot.json'
```

Recommended format:

```csv
id,name,rank,remediation,rules,accessGroupIds,notes
dg-tier0,Tier 0 systems,1,Semi - approval required for all folders,DeviceTag Equals Tier0,44444444-4444-4444-8444-444444444444|66666666-6666-4666-8666-666666666666,Checked in the portal
```

- **Encoding:** strict UTF-8, with or without BOM. In Excel, save as “CSV UTF-8
  (Comma delimited) (*.csv)”.
- **Delimiter:** comma, semicolon or tab; the exporter detects it from the
  header line. A semicolon CSV saved by an Excel installation with European
  regional settings is therefore read unchanged.
- **Columns:** the recommended columns are `id`, `name`, `rank`,
  `remediation`, `rules`, `accessGroupIds` and `notes`. Further columns are
  retained as unchanged portal evidence. The exporter recognizes `id` in any
  casing, `deviceGroupId` or `Group ID` as the identifier. Without an
  identifier, each row receives the stable ID `portal-device-group-row-<n>`.
- **List columns:** `accessGroupIds` (object IDs of Microsoft Entra groups) and
  `deviceIds` (MDE device IDs) are imported as lists. Separate multiple values
  in one cell with a vertical bar (`|`). Semicolon, comma and space are also
  recognized as list separators, but they must be quoted if they are also the
  column delimiter. Every entry in `accessGroupIds` must be a GUID.
- **Access groups:** the exporter looks up every group in `accessGroupIds` in
  the directory and, if the profile reads group members, reads its members. A
  group that the directory does not know stays in the access list and is
  reported (`graph.principal-not-found`). In the application it appears as an
  assignment target to resolve. A user, contact, device or service principal
  in this column makes the CSV invalid.
- **All or nothing:** one invalid row discards the entire CSV file. The source
  `defender-device-groups-portal` then receives the error code
  `portal.csv-invalid`; without `-AllowPartial`, no file is written. The
  message names the row, column and value, for example “Device-group CSV data
  row 2, column accessGroupIds: … is not the object ID (GUID) of a Microsoft
  Entra group.”

The CSV file is not a Graph authority. The application's import check reports
the note `non-authoritative-entity-provenance` for every portal device group;
this is intended and not an error. Document the capture date, the person who
captured the data and the portal path outside the file or in the `notes`
column.

## 13. Understanding the console result

Among other information, a successful run displays:

```text
[Snapshot] Snapshot created.
  File: ...\snapshot.json
  Roles: <count>
  Assignments: <count>
  Principals: <count>
  Entra roles: <count> definitions, <count> assignments
  PIM (Entra directory roles): <count> active, <count> eligible
  Status: complete
  Analysis profile: EffectiveAccess
  Export budget: <requests>/5000 requests, ...
  Content hash: sha256:<64 hex>
```

With `Full`, the line “MDE: … devices, … observed device groups” follows; with
`-DeviceGroupCsv`, the line “Portal device groups: …”. Incomplete sources
appear in the line “Incomplete sources”. The last line names the next step:

```text
Next: open the application, go to "Data import and output", choose "Refresh data state" on the card "Current data state" and select this file.
```

**Assignments without a directory object.** If Microsoft Graph knows no object
for an assignment target, the console lists it after the summary:

```text
[Snapshot] 1 assigned principal has no directory object. Every assignment stays in the snapshot for review.
  - 55555555-5555-4555-8555-555555555555
      Defender assignment "SOC EU responders", role "SOC Incident Responder"
  Usually the object was deleted while its assignment stayed; it is also possible that the account used for this export cannot see it.
  Such an assignment is a typical cleanup candidate. Verify it in the Microsoft Defender portal or the Microsoft Entra admin center before you remove it.
```

The list shows at most 50 IDs with 10 assignments each; all IDs are in
`sources[].errors` of the file. The snapshot is then `partial`, although every
source was read.

**Groups with hidden membership.** Without the permission `Member.Read.Hidden`,
Microsoft Graph can return an empty list for such a group instead of an error.
The export then records the members as unknown, not as empty, and lists the
groups:

```text
[Snapshot] Microsoft Graph returned no members for 1 group with hidden membership. The members are recorded as unknown, not as empty.
```

Grant `Member.Read.Hidden` and repeat the export. If the permission is already
granted, the group really has no members.

**Size of the file.** If the file exceeds the limits of the application or comes
close to them, a warning names the limit; see “The file is too large or contains
too many entries” in chapter 24.

**Version of the scripts.** The field `producer.release` of the file names the
version of the scripts that created it, for example `0.5.1`. Up to version 0.4.1,
it always contained `1.0.0`. Mention the value when you report a problem.

Exit codes: `0` when the snapshot was written or `-WhatIfPermissions` passed;
`1` when the export failed. A failed export writes no file; its error message
starts with “Snapshot export failed:” and names the cause.

### `status: "complete"`

All mandatory collections were captured without a recorded partial failure.
This does not automatically mean that the file is externally signed, or that it
is authorized to delete missing objects.

### `status: "partial"`

At least one source or collection has a partial failure. Each source carries
its own status:

| Source status | Meaning |
| --- | --- |
| `complete` | Source read completely and without errors |
| `partial` | At least one page read, but an error was recorded |
| `forbidden` | No page read, HTTP 403 only |
| `unavailable` | No page read because the feature is not available in the tenant, for example when the PIM license is missing |
| `failed` | No page read, other error |

The file may still be suitable for a controlled import and review, but:

- missing objects are not proof of deletion;
- “no access found” is not a reliable negative proof;
- `sources[].errors` must be reviewed before you make any access
  decisions;
- the run should be repeated once the cause has been resolved.

A partial state is not automatically unusable. The application separates
importability from deletion authority. It can correct repairable duplicate list
values in a derived working copy and retain missing directory objects as
reviewable placeholders. The verified original and its content hash remain
unchanged. This never grants deletion authority to the partial state.

### Abort with exit code 1

An HTTP 401, a missing scope, an HTTP 403 or persistent throttling on a
required source are deliberate hard failures, even with `-AllowPartial`.
Resolve the error and start the run again. The message names the affected
endpoint as well as the required scope and role. On the separately
authenticated MDE path, the same status is recorded in the errors of the
`mde-machines` source instead; no file is created without `-AllowPartial`, and
with the switch only a non-authoritative partial state.

## 14. End the process and credentials

If you used `-UseMgGraphSession`, end the session with `Disconnect-MgGraph`; it
belongs to you, and the exporter leaves it open.

The exporter stores no SDK context. Device code and tokens remain only in
process memory and are not retained as a session after the process ends. Close
the PowerShell session after export and remove any SecureString variables you
created when using the expert interface.

Then move the snapshot to a controlled storage location. Do not leave it
permanently in a generally accessible download or temp directory.

## 15. Start the application

Open:

```text
application/defender-xdr-rbac-studio.html
```

The file is a self-contained offline application. It loads no runtime
libraries from the internet, and its Content Security Policy contains
`connect-src 'none'`.

Recommendations:

- Store the HTML file in a stable location.
- Use a dedicated browser profile.
- Do not clear browser data during an ongoing review.
- Also output important project states as files; local browser storage is not
  a backup.
- If your browser restricts storage or Web Crypto for `file://`, start the
  application with `npm run dev` (chapter 5).

On first start, you see the demo model. A notice “You are viewing the demo
model …” explains that all content is sample data. It offers **Import your own
data**, **Open quick start** and **Hide notice**. Check the context label in
the header area, for example `DEMO`, `LOCAL MODEL`, `FILE DATA STATE` or
`DIRECT RETRIEVAL (READ ONLY)`, before making any statement about a tenant. The browser tab title names the view, the
tenant and the application.

On first start, the application adopts the light or dark appearance of your
operating system. On small screens, you switch it in the **More** menu
under **Appearance** with **Dark appearance**.

If the browser cannot open local storage, the application deliberately starts
in session-only mode. A banner then shows one of three notices:
**Browser storage unavailable** when site
data is blocked, for example in a private window or by a corporate policy;
**Project in this session only** when project
storage cannot be used; or **Saved project currently not readable** after a temporary read failure. In the last case,
the saved data remains unchanged, and **Reload page** tries
again. Import and output continue to work; secure your work with
**Export project as JSON file** or **Export draft as JSON file**. The header
then shows “Session only, browser storage blocked” or “Session only, not
saved permanently”.

To practice all of the following steps safely without a real tenant, the
synthetic practice data set “Nordlicht Werke” is available under
`source/demo-data/`: a project file with seven individual roles, two tenant
snapshots and a Microsoft Graph bundle with four Defender roles each (the
extended snapshot additionally with Entra roles, PIM instances, group
memberships and a device inventory), a portal CSV with three roles and a
deliberately invalid negative case. The `README.md` there describes the
recommended import order; the import route is identical to chapter 18.

## 16. Prepare the continuous tenant connection: setup in the Microsoft tenant

Chapters 16 and 17 describe the optional continuous operation: a local
collection service retrieves the current role and directory state of your
tenant at fixed intervals and places it in a durable store. The application
reads this store through the local, read-only retrieval service (read API) and
displays the state as a direct retrieval. If you only review occasionally,
stay with the file route from chapter 10 and chapter 18; both routes use the
same data format and the same trust check.

### 16.1 What needs to be provided

| Component | Who provides it | Purpose |
| --- | --- | --- |
| Microsoft Entra tenant ID | Your organization | Target of the connection (chapter 6) |
| App registration with read permissions | Entra administration; consent is granted by a Global Administrator or a Privileged Role Administrator | The collection service's own identity in the tenant |
| Certificate (recommended) or client secret | IT security or operations | Sign-in credential of the app registration |
| Workstation or server with Node.js 24.14.1 or newer | Operations | Running the collection service and the application |

The collection service signs in without a user account (app-only). Neither a
permanently signed-in administration account nor an interactive PowerShell
session is required.

### 16.2 Create the app registration

**Short route.** The setup script performs chapters 16.2 to 16.4 in one run.
Start it on the machine that will run the collection service, in the `source/`
directory, signed in with the Azure CLI (`az login --allow-no-subscriptions`)
or the Microsoft Graph PowerShell module:

```powershell
.\Initialize-DefenderRbacAccess.ps1 -Mode CollectionService -WhatIf
.\Initialize-DefenderRbacAccess.ps1 -Mode CollectionService
```

After a single confirmation it creates the app registration, assigns the
application permissions `RoleManagement.Read.Defender`, `Directory.Read.All`
and `RoleManagement.Read.Directory`, grants the admin consent and creates a
certificate (RSA 3072, valid for one year). The private key is generated
locally and written to
`.defender-rbac-studio/collection-service-<tenant-id>.pem` in your home
directory; on Linux and macOS with mode `0600`, on Windows with the access
rights of your user profile. Only the public certificate is uploaded. The
script ends by printing the complete command for chapter 17.2.

| Switch | Effect |
| --- | --- |
| `-IncludeDeviceInventory` | adds `Machine.Read.All` of the WindowsDefenderATP API |
| `-IncludeHiddenMembership` | adds `Member.Read.Hidden` |
| `-CertificateDirectory <path>` | another location for the PEM file |
| `-RenewCertificate` | creates a new certificate and replaces the old one in the tenant and on disk |
| `-SkipAdminConsent` | creates everything except the consent and names the portal page for the administrator |
| `-Remove` | deletes the app registration again |

Granting application permissions of Microsoft Graph requires the Entra role
**Privileged Role Administrator** or **Global Administrator**. With a lesser
role the script creates the app registration and the certificate and hands the
consent over. The script has been tested against a simulated tenant, not yet
against a real one. If you used it, continue with chapter 16.5.

**Manual route.**

1. Open the Microsoft Entra admin center (`https://entra.microsoft.com`).
2. Select **Entra ID** > **App registrations**.
3. Select **New registration**.
4. Enter a descriptive name, for example
   `defender-rbac-studio-collection-service`.
5. Under **Supported account types**, select the single-tenant option
   (**Single tenant only**).
6. Leave the redirect URI empty and complete the registration.
7. On the overview page, note down the **Application (client) ID** and the
   **Directory (tenant) ID**. You will need both values in chapter 17.

### 16.3 Assign read permissions and grant consent

In the app registration, open **API permissions**, select **Add a permission**
and add only **Application permissions** according to the following table:

| API | Permission | What it is needed for | Required |
| --- | --- | --- | --- |
| Microsoft Graph | `RoleManagement.Read.Defender` | Defender roles, assignments and scopes | always |
| Microsoft Graph | `Directory.Read.All` | Users, groups, service identities, group memberships, tenant name | always |
| Microsoft Graph | `Member.Read.Hidden` | Members of groups with hidden membership | only for such groups |
| Microsoft Graph | `RoleManagement.Read.Directory` | Entra roles and PIM schedules | only for `--include-entra-roles` or `--include-pim` |
| WindowsDefenderATP | `Machine.Read.All` | Device list and observed device groups | only for `--include-mde-machines` |

You find the **WindowsDefenderATP** API under **Add a permission** on the
**APIs my organization uses** tab. The collection service requests the token
for the audience `https://api.securitycenter.microsoft.com` and retrieves the
device list from `https://api.security.microsoft.com/api/machines`, as
Microsoft requires for this API. PIM schedules additionally require a
Microsoft Entra ID P2 or Microsoft Entra ID Governance license.

Afterwards:

1. Select **Grant admin consent for <organization>** and confirm. The status of
   every permission must then be displayed as granted.
2. Optionally remove the delegated permission `User.Read` that was created
   automatically during registration; the collection service does not need it.

All permissions in the table are read-only permissions. The delivery package
contains no function that writes to Defender, Entra or Graph; an app
registration that has accidentally been scoped too broadly nevertheless remains
your risk. Do not assign any further permissions.

### 16.4 Create and upload a certificate

The preferred sign-in credential for the app registration is a certificate.
This is how you create a self-signed certificate with an RSA private key
(macOS, Linux or Windows with OpenSSL):

```bash
openssl req -x509 -newkey rsa:4096 -sha256 -days 365 -nodes -subj "/CN=defender-rbac-studio-collection-service" -keyout collector-key.pem -out collector-cert.pem
cat collector-key.pem collector-cert.pem > collector.pem
```

1. In the app registration, upload the file `collector-cert.pem` (only the
   public part) under **Certificates & secrets**.
2. Keep the combined file `collector.pem` outside the delivery package in a
   protected location and restrict access to the service account, for example
   with `chmod 600 collector.pem`. If other users can read the file, the
   collection service warns at startup.
3. Note down the expiry date and plan the renewal; after a change, it is
   sufficient to upload the new certificate and replace the file.

The collection service signs the sign-in assertion with PS256 (RSA-PSS with
SHA-256). At startup, it verifies that the PEM file contains an RSA key and the
matching certificate and that the certificate is currently valid. Otherwise, it
exits with an error message and exit code 2 before contacting Microsoft.

A client secret is also supported, but it is only the fallback: it ends up in
logs or history files more easily. If you use it nevertheless, pass it
exclusively through an environment variable (chapter 17.2) and never as a
command-line parameter.

### 16.5 Checklist before the first run

- [ ] Tenant ID and application (client) ID noted.
- [ ] Application permissions assigned exactly according to the table.
- [ ] Admin consent granted and displayed as granted.
- [ ] Certificate uploaded; `collector.pem` stored in a protected location.
- [ ] Decision on the optional switches documented.

## 17. Operate the continuous tenant connection: collection service and application

### 17.1 One-time preparation on the operations machine

In the `source/` directory of the unpacked package:

```bash
npm ci
npm run doctor
```

`npm run doctor` then checks, without network access and without changing the
machine, whether Node.js, npm, the installed dependencies, the build artifacts,
the preview port `8765` and the writable working directory `var/` are
sufficient for the following commands. Each line names the affected command and
the remedy; `ERROR` means that a mandatory command would fail,
`NOTICE` concerns optional tools such as PowerShell, Poppler,
Playwright or Git. For a GitHub issue, `npm run doctor -- --json` delivers
the same report in machine-readable form.

The commands `npm run sync:tenant` (collection service) and
`npm run dev:live:connected` (application with retrieval service) are then
available. `npm run sync:tenant -- --help` shows all options of the collection
service.

### 17.2 Connection test with a single run

If a `var/live-store` directory from a pre-release build exists, delete it
before the first run.

First run exactly one collection and replace the placeholders with the values
you noted down. With `npm run`, the options must be preceded by `--`:

```bash
npm run sync:tenant -- --tenant-id 00000000-0000-0000-0000-000000000000 --client-id 11111111-1111-1111-1111-111111111111 --certificate-file /secure/path/collector.pem --once
```

With a client secret instead of a certificate, pass the name of the environment
variable, not the secret itself:

```bash
export COLLECTOR_SECRET='...'
npm run sync:tenant -- --tenant-id 00000000-0000-0000-0000-000000000000 --client-id 11111111-1111-1111-1111-111111111111 --client-secret-env COLLECTOR_SECRET --once
```

The service first reports its configuration and, after the run, the result,
followed by indented detail lines per source:

```text
[2026-09-27T10:00:00.000Z] Collection service started: tenant 00000000-0000-0000-0000-000000000000, store /path/to/package/source/var/live-store, sign-in by certificate, scope: Defender RBAC, assignment targets, group memberships.
[2026-09-27T10:00:31.000Z] Run finished: status=published outcome=complete revision=1 freshness=fresh
[2026-09-27T10:00:31.000Z]   Source defender-rbac: complete · 3 pages · 0 retries
```

The detail lines name the status, the pages read, the retries and up to three
errors with code and message for each source. After a failed run, “Message:”,
where applicable “Cause:” and diagnostic lines follow. Depending on the run,
the result line additionally contains `error=<code>`, `cause=<code>`,
`reason=<code>` and `next-run=<time>`.

How to read the result:

| Output | Meaning | Your response |
| --- | --- | --- |
| `status=published outcome=complete` | All sources read completely, data state published | none |
| `status=published outcome=partial` | Data state published, at least one source incomplete or denied | Check the detail lines and the source notes in the application; often a permission or consent from chapter 16.3 is missing |
| `status=unchanged` | The tenant delivered the same state as in the previous run | none |
| `status=not-due` | The last state is still current; the service deliberately did not collect again | none; use `--force` to trigger an immediate run |
| `status=busy` | Another run holds the lock for this tenant | none; the run ends without changes |
| `status=failed` | Run failed; the previous state remains unchanged | Classify the code from `error=` using chapter 24 |

`freshness=fresh` means that the last complete state is more recent than the
poll interval plus the maximum run duration plus five minutes (28 minutes with
the default values). `freshness=stale` indicates that no complete state has been
added within this period; `freshness=unknown` means that no complete state exists
yet.

Exit codes of the collection service: `0` = run completed or not due,
`1` = run failed, `2` = invocation or configuration error. The service reports
unknown or repeated options, missing values, invalid GUIDs and values outside
the permitted range with “Error: …” and the hint
“Help: npm run sync:tenant -- --help”; for typos, it suggests the intended
option.

The data state is then stored under `source/var/live-store/`, in a separate
subdirectory per tenant. This store also contains the protection against
replaying older states; delete it only deliberately.

### 17.3 Set up continuous operation

You have two equivalent options:

1. **Continuous process:** keep the command from chapter 17.2 running without
   `--once`. The service schedules the next run itself based on the stored
   state and reports “Next run in … seconds.”
2. **System scheduler:** call the command with `--once` every 15 minutes
   through Windows Task Scheduler, `launchd` or `cron`. Example for `cron`:

```text
*/15 * * * * cd /path/to/package/source && npm run sync:tenant -- --tenant-id 00000000-0000-0000-0000-000000000000 --client-id 11111111-1111-1111-1111-111111111111 --certificate-file /secure/path/collector.pem --once
```

The service schedules as follows:

- **Normal case:** every 15 minutes (`--poll-interval-ms`).
- **After a partial state:** first retry after one minute
  (`--partial-retry-ms`). If the cause stays the same, the interval doubles up
  to the poll interval.
- **After a failed run:** the failure is stored with its cause and the number of
  failed attempts; the interval starts at 30 seconds and doubles up to at most
  60 minutes. If a failed run cannot be stored, the continuous process also
  waits with an increasing interval instead of retrying immediately.

Concurrent runs are not a problem: a lock ensures that only one run collects
per tenant at any time; further runs report `status=busy` and exit. `Ctrl+C`
aborts the current step; a second `Ctrl+C` terminates the service immediately.

Optionally, extend every invocation with `--include-entra-roles`,
`--include-pim` or `--include-mde-machines`, provided that the associated
permissions from chapter 16.3 have been granted. The remaining options:

| Option | Default | Permitted range | Effect |
| --- | --- | --- | --- |
| `--store-dir <directory>` | `var/live-store` | – | Durable store of the data states |
| `--once` | off | – | Run exactly once and exit |
| `--force` | off | – | Skip the due check and collect immediately |
| `--poll-interval-ms <n>` | 900000 (15 minutes) | 60000 to 86400000 | Interval between complete runs |
| `--partial-retry-ms <n>` | 60000 (1 minute) | 10000 to 86400000, at most the poll interval | First retry after a partial state |
| `--max-run-duration-ms <n>` | 480000 (8 minutes) | 30000 to 3600000 | Maximum duration of a run |
| `--max-age-ms <n>` | 86400000 (24 hours) | 60000 to 2592000000 | Maximum age of a data state for the trust assessment |
| `--transport-timeout-ms <n>` | 60000 | 1000 to 120000 | Time limit per HTTP request or page |
| `--max-total-response-bytes <n>` | 67108864 (64 MiB) | 1 MiB to 512 MiB | Total budget per endpoint retrieval |

### 17.4 One program version per store

Run only one version of the collection service against a given `var/live-store`
and lock directory. Stop all running collection processes (continuous
processes, workers, Task Scheduler, `cron` and timer runs, command-line and
recovery runs) before updating.

If `legacy-lock-writer-detected` appears, a process of a different program
version is writing to the lock directory. The service then deliberately blocks
acquiring, checking and releasing the lock. Stop that process before
continuing, and never delete lock files while it might still be running.

The store keeps identical snapshots only once and references the stored copy
when a snapshot recurs.

On POSIX, the adapter synchronizes commit files and affected directories before
reporting success. On Windows, file fsync and atomic rename and link operations
are available, but no reliable directory fsync through Node.js. Durability on
power loss is therefore explicitly marked as `unavailable-best-effort` there and
is not equivalent to POSIX.

### 17.5 Start the application with the live store

```bash
npm run dev:live:connected
```

Then open `http://127.0.0.1:8765/` in the browser. In the application:

1. On the left, open **Data import and output**.
   The jump bar **Sections of this page** leads
   directly to **Read file**, **Current data state** and **Tenant overview**.
2. On the card **Read-only data retrieval and tenant overview**, the label **Protected read call prepared** must be shown. If
   it says **Hosted operation only** instead, the
   application was opened as a file; use the address from the terminal. The
   notice **No retrieval service at this address** means that the page is served without the retrieval service,
   for example through `npm run dev`.
3. Select **Open tenant overview**. The overview
   shows a status for each tenant: **Complete**, **Partial**, **Stale**, **Failed**, **No valid data state** or **Data state rejected**, together
   with “Captured <date> (… ago)”. The metric **With notice** counts tenants with
   a stale or incomplete state and collection failures. A further line
   summarizes the collection service, for example “Last collection run 5 minutes ago, complete”; after
   failures, it also shows the number of consecutive failed attempts, the cause
   and the next attempt.
4. Select your tenant. Review the guided import just as with the file import
   (chapters 18 and 19) and accept the data state. If the latest state is
   incomplete or rejected and an older complete state exists, the application
   offers **Review last complete state**
   together with its age.
5. The context label in the header area then shows **DIRECT RETRIEVAL (READ ONLY)**, and the header shows the freshness, for
   example “Stale, captured 3 days ago”. The
   card **Current data state** additionally shows the
   status of the collection service: last run, result and, where applicable,
   failed attempts with their cause.
6. You pull later runs of the collection service into the application with
   **Retrieve current data**. If the state has not
   changed, the dialog reports **No new data state**;
   **Open review anyway** lets you inspect the state
   nevertheless.

The import deliberately remains a manual, reviewed decision: the application
never accepts a new data state automatically, and the collection service
receives no deletion or write rights over your local working state. While a
draft is open, **Open tenant overview** and **Retrieve current data** are
locked; save or discard the draft first.

### 17.6 Which calls the collection service performs in the tenant

For sign-in, the service calls the token endpoint of your tenant under
`https://login.microsoftonline.com`: for Graph with the audience
`https://graph.microsoft.com`, and for the device inventory with
`https://api.securitycenter.microsoft.com`. Data retrieval follows a hard-coded
target and method list. In addition to the listed HTTP GET requests, exactly
one non-mutating read POST to
`graph.microsoft.com/v1.0/directoryObjects/getByIds` is allowed; other targets,
methods or redirects are refused technically:

| Target | Purpose |
| --- | --- |
| `graph.microsoft.com/beta/roleManagement/defender/roleDefinitions` | Defender roles |
| `graph.microsoft.com/beta/roleManagement/defender/roleAssignments` | Defender assignments |
| `graph.microsoft.com/beta/roleManagement/defender/customAppScopes` | Defender scopes |
| `graph.microsoft.com/v1.0/organization` | Display name and domains of the tenant |
| `POST graph.microsoft.com/v1.0/directoryObjects/getByIds` | Resolution of already referenced users, groups and service identities; at most 1,000 IDs per request, typed follow-up only for IDs still unresolved afterwards, at last as objects of a partner organization (CSP/GDAP) |
| `graph.microsoft.com/v1.0/groups/<group-id>/transitiveMembers` | Members of referenced groups, up to 999 per page |
| `graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions` | Entra roles (only with switch) |
| `graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments` | Entra assignments with the linked role definition (only with switch) |
| `graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances` | Active PIM assignments (only with switch) |
| `graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances` | PIM eligibilities (only with switch) |
| `api.security.microsoft.com/api/machines` | Device list (only with switch, separate token audience) |

Data minimization: tenant-wide listings of users, groups or service identities
are not retrieved. Only assignment targets that actually appear in assignments,
PIM schedules or group memberships are carried over into the stored data state.
Group memberships contain only the type and ID of each member. From the
devices and the service principals, the service keeps only the fields required
for the analysis, no IP addresses, no VM metadata and no credential metadata.

Robustness:

- The service retries transient failures (HTTP 429, 503, 504, network errors,
  timeouts) page by page with up to four attempts per page; pagination resumes
  at the failed page. It honors a `Retry-After` header and otherwise waits with
  an increasing interval. If the waiting time no longer fits into the run
  duration, it aborts the retrieval.
- A rejected sign-in or an HTTP 401 from Graph ends the run. The message names
  the Microsoft error code (`AADSTS…`), a recommended action and the
  correlation ID.
- An HTTP 403 on a single Defender endpoint makes the `defender-rbac` source
  incomplete; the other endpoints are kept. Only when all three Defender
  endpoints return 403 does the run abort with `graph.http-403`. The resolution
  of assignment targets aborts on the first 403.
- An HTTP 403 for Entra roles, PIM or MDE makes the respective source
  `forbidden`. For groups, this applies only when all groups return 403;
  otherwise, the source becomes `partial`, and the remaining groups continue to
  be read. The message names the required permission.
- Failures of the device inventory never abort the Graph part. A 404 on the
  first device page is the documented answer “no recently seen machines” and
  yields an empty, complete inventory.
- A tenant without any role assignment yields a valid, complete data state.
- If the maximum run duration is insufficient, skipped requests are recorded as
  `collection-deadline-exceeded`; the source becomes incomplete or, without any
  page read, `unavailable`.
- If the data state exceeds 28 MiB, the service drops optional details in the
  order devices, group memberships, Entra and PIM, and marks each affected
  source as incomplete. Only when the mandatory data alone is too large does
  the run fail with `snapshot-too-large`.
- If partial states with the same cause persist, the collection status reports
  the partial state with the affected sources, for example “Partial state without
  deletion authority. Incomplete sources: mde-machines: access denied
  (mde.http-403).”

### 17.7 Security boundaries of local continuous operation

- The retrieval service binds exclusively to `127.0.0.1` and issues a fixed
  local session without sign-in. This mode of operation is intended for a
  single workstation, not for a multi-user server.
- Shared operation for a team is not provided or maintained by the project
  (the feature scope has been frozen since 7 November 2026). For reference
  only: the application and the retrieval service would belong behind a TLS
  reverse proxy with upstream sign-in under the same address, as described in
  `documentation/read-only-tenant-reference-architecture.md` (in the
  repository: `docs/connectors/read-only-tenant.md`).
- The browser never receives Microsoft access tokens; the certificate and the
  secret remain with the collection service.
- Stop the collection service and the retrieval service with `Ctrl+C`; the
  stored data state is retained and continues to be used at the next start.

### 17.8 Retrieval service: selection of data states, messages and startup errors

The retrieval service is started in two forms:

- `npm run dev:live:connected` reads the durable store of the collection
  service (`--store-dir var/live-store`).
- `npm run dev:live` reads snapshot files from a directory
  (`--snapshot-dir var/live-snapshots`), for example exports from chapter 10.
  Store the files there as regular files; symbolic links and files larger than
  32 MiB are ignored.

In directory mode, the service selects only files that pass the trust check
(schema, semantics, checksum, disclosure safety and binding to the tenant) for
the latest and the last complete state. The capture time decides first, then
the publication time and finally the file name. Further rules:

- If the latest file is corrupt, the service delivers the older valid state and
  at the same time reports a failure in the collection status
  (`stored-evidence-invalid`). The application shows this failure in the tenant
  overview.
- If divergent copies of the same snapshot exist, none of them is delivered
  (`stored-evidence-conflict`); remove the wrong copy.
- Files whose timestamps lie more than five minutes in the future are held back
  until the system time reaches them. Check the clock of the exporting system.
- If no valid state exists for a tenant, it remains listed without a display
  name; a retrieval then reports that no matching data state exists.

The terminal names every rejected file once per file version together with the
reason, for example “File “x.json” is ignored: not valid JSON (syntax error at
character 120).” At startup and on every change, it warns if the directory is
missing, empty or contains no deliverable snapshot. Every response of the
retrieval service with an error status appears in the terminal with its request
ID; the request ID from **Technical details** in an error
dialog of the application can be found there.

In store mode, the service takes the display name only from a verified state. A
corrupt record remains visible in the tenant overview; a retrieval is rejected
with the code `stored-record-invalid`.

The service reports startup errors in a single line without a technical stack
trace:

- Parameter errors, such as an invalid value for `--port`, an unknown parameter
  or `--snapshot-dir` together with `--store-dir`, end it with exit code 2.
- Startup errors such as an occupied port end it with exit code 1, for example
  “Live preview: Port 8765 is already in use. Stop the process using it or
  choose a free port with --port.” `npm run doctor` shows whether the default port is occupied.

## 18. Import a snapshot

1. Open the application.
2. In the header area, select **Edit**.
3. In the dialog **Activate editing mode?**,
   confirm with **Activate editing**.
4. On the left, open **Data import and output**.
   On small screens, this area is located in the **More** menu under
   **Data and settings**. If editing mode is not yet
   active, the button **Go to the “Edit” button** on
   the card **Read file** leads directly to the switch in the
   header and highlights it.
5. On the card **Read file**, select **Choose file** or drop the file onto the card. The application
   reads files up to 32 MB with at most 1,000,000 data values and 20,000
   assignment targets and group members. For larger tenants, see “The file is
   too large or contains too many entries” in chapter 24.
6. Select `snapshot.json` or the minimized variant.
7. If the file cannot yet be processed safely, the application opens
   **Correct data import**. The subtitle names the
   detected data format, for example “Tenant data state” or “Project file”.
   The dialog first shows the error message, for a JSON syntax error with line
   and column and the button **Show location in correction editor**. This is
   followed by the button for the correction editor, the numbered list **What
   you can do next**, the data trust summary and the diagnostics. Search the
   diagnostics with **Search diagnostics** or filter by **Severity** for
   errors, warnings or notices. The code, check step and data path appear
   below each message. Download the diagnostic report when required.
8. For JSON or CSV structure errors, open the built-in correction editor
   (**Open JSON in correction editor** or **Open CSV in correction editor**).
   Download the working copy when
   required and select **Check changed file again**. The complete validation is not weakened.
9. Use local data recovery (**Review local data recovery**) only when a fresh export is unavailable and the dialog identifies
   usable records. In the dialog **Confirm local data recovery**, confirm that neither trust status nor deletion
   authority is carried over. A signed snapshot cannot be recovered by bypassing
   its signature.
10. If the application detects controlled, reviewable deviations, it opens
    **Prepare data import**. Review automatic
    corrections, unresolved assignment targets, missing role definitions,
    unknown technical actions and unresolved application scopes.
11. For each unresolved assignment target, choose a group placeholder, a user
    placeholder, a mapping to an existing local target or the exclusion of the
    affected assignments. Access groups of a device scope without a directory
    object appear in the same list. For them, only a group placeholder or an
    existing group is offered, and the access list keeps its entry. All entries are preselected as placeholders, so you
    can accept them in one step. Later, they carry the label **Missing object**
    in the views.
12. Keep assignments without a role definition in a placeholder role, map them
    to an existing role, or exclude them explicitly. No permission is assumed
    for a missing role.
13. Preserve unknown technical actions as raw evidence by default. Map an
    action to a local function group only when the decision is supported by
    evidence. The decision is recorded separately and does not alter the hash
    of the original.
14. Preserve an unknown application scope as technical evidence, additionally
    map it to a data source, or exclude it explicitly.
15. Select **Apply corrections and continue**.
16. In the dialog **Review data import**, select the
    import target: **Create new local project from this file** completely replaces the previous local
    object inventory. **Add file to the existing local project** merges the data and keeps
    objects that are not included. It is not available for a file of another tenant.
    Adding a file never removes review decisions or policy packs. Fewer group
    members replace the stored ones only after a confirmation.
    If the project and the file decided differently on a finding, the newer
    decision is kept, and the dialog names it. If a project file uses its own
    names for permissions or data sources, the dialog lists them next to the
    Microsoft names.
17. Check all six trust dimensions and diagnostics. The indicators **With repairs** and **Original checksum matches, not signed** mean that the hash of the original matches and
    that only the working copy was changed in a controlled way.
18. For a local data recovery, schema, integrity, completeness and deletion
    authority must remain visibly unconfirmed. Use this state only as a local
    recovery project.
19. Decide open import conflicts on a per-object basis. If several existing
    assignment targets fit the one in the file, choose the target that is meant
    (**Use existing target: …**). **Keep existing state, the target stays
    unresolved** keeps the assignment with a placeholder. While conflicts remain
    open, the dialog footer states “… still open – please decide”; selecting it jumps to the first open conflict.
20. Select **Apply to draft**.
21. Review the imported draft in the specialist views.
22. In the header area, select **Save**. The dialog **Save changes?** summarizes the difference (“… new, … changed,
    … removed. Risk: …”) and offers
    **Open change plan**. For a critical risk, a yellow
    notice recommends reviewing the change plan before saving. Confirm with
    **Save changes**.

Until the last step, the import remains a local draft. **Discard**
restores the most recently saved project state.

In the mode **Create new local project from this file**, the
application creates a verified local version of the previous state before the
replacement. If the previous state no longer fits into the version store, the
dialog offers **Save current state as JSON file and continue**. Roles, assignment targets, device
scopes and imported Entra roles that are not part of the new working state do
not survive as residue in the new project. This local replacement explicitly
grants no deletion authority for the Microsoft tenant.

## 19. Reading the six trust dimensions correctly

| Dimension | Question | Typical assessment for a fresh, complete file snapshot |
| --- | --- | --- |
| Schema | Does the file match the supported data format? | Confirmed |
| Semantics | Are references, statuses and source relationships consistent? | Confirmed |
| Authenticity and integrity | Does the content hash match the content? | Checksum matches, not signed: the content is unchanged since the checksum was calculated, the origin is not verified |
| Completeness | Are the mandatory collections complete according to the source status? | Confirmed for `complete`, limited for `partial` |
| Deletion authority | May the absence of an object count as a confirmed deletion? | Deliberately not confirmed for a normal file import |
| Freshness | Does the capture fall within the permitted time window? | Confirmed if the snapshot is less than 24 hours old |

The line “Freshness: As of <date>, age …, maximum allowed …” in the review
dialog
names the capture time, the age and the maximum permitted age. A project file
keeps the capture time of its data state; the time at which the file was saved
follows as “File saved on …”. A CSV and a local model state no capture time. The
line then says “Capture time not in this file”, and freshness is **Unchecked**.

Important rules:

- A green dimension does not automatically make the entire data state
  authoritative.
- Unconfirmed deletion authority is expected security behavior for a normal
  file import, not a hash error.
- An outdated snapshot can be structurally correct and still be unsuitable for
  a current access decision.
- Unknown technical actions may only be mapped with evidence from the tenant.

## 20. Recommended review sequence in the application

### Step 1: Overview and working context

Open **Access model**.

Check:

- tenant name and tenant ID;
- the context label, for example `FILE DATA STATE` or `LOCAL MODEL`;
- the save status and freshness in the header; a stale or incomplete data
  state appears there as “Data state stale” or “Data state incomplete”.
  “Not confirmed” means a complete project file, which carries no checksum, and
  “Completeness unknown” a CSV, which does not say whether it is complete;
- data trust and the card **Evidence quality**;
- the metrics, for example **Unified RBAC roles and assignments**, **Data sources** and
  **Device scopes without an access group**;
- highlighted review notes.

Do not make any statement about a tenant while the demo model is still
displayed. **Refresh data state** with a data state of another tenant replaces
the demo model or the previous tenant completely; the dialog then shows **Tenant
switch without data mixing**. Data of the same tenant is updated instead, and
objects that a partial data state does not contain are kept and marked. If the
file lacks PIM, Entra assignment or membership data that the current data state
has, the dialog names it and asks for a confirmation. The same applies to a file
that is older than the current data state: the dialog names both capture times.
Before you confirm, the dialog also shows **Groups with changed members** and how
many people gain or lose access.

After an update with a newer data state of the same tenant, **What changed?** on
the card **Current data state** compares the new state with the previous one. It
shows who gained or lost access and why, and which roles, assignments, group
members and device scopes changed. The overview offers the same comparison with
**Show changes**, and **Versions and audit log** offers **Compare** for every
saved version. An object that is missing in the file is **No longer observed**,
not removed. **First captured** and **No longer captured** mean that only one of
the two states contains this kind of data; this is no change of rights.
**Undetermined** names a role that a person gained or lost without the data
stating what it allows, for example a role with unknown actions.

The list of findings is divided into pages of 50. The finding “Review user
identity in the model” appears only for users with a direct assignment, not for
every imported member of an assigned group.

### Step 2: Roles and permissions

Open **Roles × permissions**.

Use:

- the full-text search;
- the role sources “Unified RBAC” and “Built-in Entra roles”;
- role and workload filters;
- the role profile for stable IDs, assignments and raw actions.

The matrix marks permissions with “R” (read), “M” (manage) and “R+M”; the legend also explains **Not granted** and
**Inherited through Entra**.

Pay particular attention to:

- unusually broad management rights;
- direct user assignments;
- roles with many data sources;
- unknown technical actions;
- additive Entra roles that can extend a narrower Unified RBAC role.

An unknown technical action is neither an automatically granted nor an
automatically denied right. It is an open mapping question that needs a
documented decision.

Below the matrix and its legend you find **Central inventory**. Search across all object types by name, stable ID, scope,
provenance or review status and open the matching result directly.

### Step 3: Effective access

Open **Effective access**.

1. Search for a user, group, UPN or stable ID. The list shows at most 50
   identities per page; use **Next** and **Back** to page
   through all matches.
2. Select exactly the assignment target you want.
3. Read the **Time basis and limits of the statement** notice. It shows the evaluation time and the data capture time
   separately. Time-bound assignments are checked at the evaluation time.
   The number **Permissions** counts each permission once and only if it applies
   at the evaluation time. Permissions of eligible, ended or future assignments
   are named below it as **not active now**, for example `+19 not active now`.
   **Scopes** counts every data source, device scope or other scope once in the
   same way, even if several assignments name it. Neither number changes with
   the filter. The technical scope values of a path are listed under **Show
   evidence, activity, and stable IDs**.
4. If needed, narrow the result using the **Path status**
   selection. It offers four options: `All paths`,
   `Confirmed, modeled, or possible`, `Inactive only` and `Undetermined only`. The
   five individual statuses confirmed, modeled, possible, inactive and
   undetermined appear as labels on every path; they cannot be filtered
   individually.
5. Open the individual access paths. If an identity has more than 25 paths,
   page on below the path list; the count at the top of the list always covers
   all paths.
6. Review the group path, assignment, role, function, data source, scope and
   provenance together.

`Undetermined` does not mean “no access”. Transitive group
memberships or complete sources are often missing. Create the snapshot again
with the default `EffectiveAccess` profile and check `sources[].errors`.

The buttons above the list turn the question around:

- **By permission** answers “Who can do this?”. Select a permission; the result
  lists every person with the group, assignment and role that lead to it. The
  role matrix opens the same answer with **Who can do this?** in the information
  window of a permission and in the details of a matrix cell.
- **By device scope** answers “Who can access this device scope?”. The result can
  be narrowed to one permission. The details of a device scope open it as well.

The number **Active** counts only access that applies at the evaluation time.
Assignments that are only eligible in PIM, have ended or start later are listed
as **Not active**. **No matching data source** means that the role contains the
permission but is assigned only for data sources where it has no effect.
**Only in** names the data sources if the permission applies in fewer of them
than usual: Security Reader, for example, has “Response” only in Microsoft
Defender for Office 365. **Documented for** says the same for Entra roles that
also have built-in access in Defender for Cloud Apps, which the documented
mapping does not describe. **Included in** names the stronger permission that
contains this one.

Global Administrators and Security Administrators reach every device. Every
other Entra role counts at most as **Possible** for a device scope, because
Microsoft requires more configuration for access to device data.

Always read the box above the list. It names what can keep a person out of it:
an assigned group without known members, a group on an access list whose members
are not known, a role with actions that are not mapped to a permission, a role
of which it is not known what it allows in Defender, or a data state that is
partial or stale. **Not assessed** names Entra roles whose built-in access in
Defender for Cloud Apps is outside the documented mapping, for example Security
Operator; the answer stays complete for Unified RBAC. **Assigned groups** shows
the groups whose members all have the access.

### Step 4: Device scopes

Open **Device scopes**. In the Defender portal, they are
called device groups. A device belongs exactly to the first matching device
scope with the lowest rank.

Check:

- rank order;
- assignment rule;
- remediation level;
- Entra access list;
- the default group “Ungrouped devices”;
- scopes without a restricting access group.

Without `-DeviceGroupCsv`, this area may be incomplete. This gap in the public
API must remain visible in the review report.

Device scopes that are known only from the device inventory (`Full`) have no
portal settings. Rank, assignment rule, remediation level and access groups are
then shown as **Not in this data state**. This means that the value is unknown,
not that it is empty, and it causes no finding. To add the values, export again
with `-DeviceGroupCsv` (chapter 12). The same device group from the inventory and
from the CSV file appears only once, and the rule text of the CSV file is shown
as written.

### Step 5: Built-in Entra roles

Open **Built-in Entra roles**.

These roles act additively. Pay particular attention to:

- built-in security roles;
- direct and PIM-based assignments, if contained in the data state;
- documentation conflicts;
- broad roles such as Global Reader or Security Administrator in combination
  with product-specific roles.

Microsoft Graph lists a permanent assignment also among the active PIM
assignments. The application joins the two records, so the assignment appears
only once. If a complete data state no longer contains an assignment, the access
it gave ends with **Refresh data state**.

Below the role cards, **Workload role mappings** lists what an existing workload
role becomes when its workload is activated in Unified RBAC, as published by
Microsoft Learn for Defender for Endpoint, Email & collaboration, Exchange Online
permissions, Defender for Identity, SaaS Security, Defender for Cloud and
Microsoft Sentinel. The search field filters these tables as well.

### Step 6: Relationship graph

Open **Relationship graph**.

The graph helps you navigate between roles, assignments, assignment targets,
data sources and scopes. Point at an object to trace its complete path; the
graph opens fitted to the window, and **Fit** or the F key fits it again. Large data volumes are summarized; the navigation
takes you to the complete, searchable specialist view. The visual limit
shortens neither the project nor the JSON and XLSX files; SVG, PNG and draw.io
contain only the drawn objects. An object shows only the scopes of its own
assignments, even where several assignments share a data source.

### Step 7: Change plan

Open **Change plan** when a local draft exists.

The view shows:

- **Scenario comparison**: before/after differences and
  affected objects with their risk;
- **Scope of impact**;
- **Approval conditions**;
- **Conservative restore plan (trial run)**;
- **Product boundary**.

The plan performs no change in the tenant; the view states this with “No
changes in the tenant”. The application has no
function for applying a plan.

## 21. Edit, undo and save

Changes to the model are possible only in the protected editing mode.

- **Edit** starts a draft.
- **Undo** and **Redo** apply only within the open
  draft.
- At most 40 undo steps are kept; the counter “Undo …/40” appears in the
  header and is hidden on narrower screens.
- **Discard** removes all changes of the open draft.
- **Save** writes a new, checksum-protected local project revision.
  The dialog first names the difference and the risk (chapter 18, step 22).
- Pure navigation, appearance, search, filter and selection do not create a
  project revision.

Locked actions in the header remain visible with a dashed border. Selecting one
or pressing Enter explains why the action is currently unavailable.

If the browser cannot save the draft, the dialog stays open and names the
reason, for example under “Draft not saved”. Your
changes are retained; secure them with **Export draft as JSON file** and try saving again. If no durable browser storage
is available, the dialog is titled **Apply changes for this session?**; **Apply in this session** keeps the state only until the page is closed.

Do not close or reload the page while “Backup in progress…” or “Unsaved draft” is displayed.

Notices appear at the bottom right. Success messages disappear after a few
seconds; errors and warnings remain until you close them with **Close
notice**. While a dialog is open, errors and warnings appear
inside the dialog.

## 22. Versions and local restore points

With **Save version** in the header, you create a named local
restore point. You manage the versions under **Versions and audit log**.

- At most ten versions are kept. When an eleventh version is saved, the oldest
  one is removed after a visible notice.
- The local version store holds 32 MiB, which the dialog labels “32 MB”. The dialog shows the usage as
  “Version storage: … of 32 MB used (…%)” and announces when older versions must make room for the new one. The new
  version is always kept; afterwards, a notice “Older versions removed”
  appears.
- If a single version is larger than the entire version store, the application
  rejects it and recommends saving the state as a JSON file.
- Versions are stored separately from the active project in a local,
  checksum-protected store.
- An open draft must be saved or discarded first.
- Local versions are neither an external backup nor an immutable compliance
  archive.

Recommendation: create a version before and after each review decision,
and additionally output the relevant project state as JSON.

## 23. Project and evidence outputs

Under **Data import and output**, the section
**Output formats** provides, among other things:

- versioned project as JSON;
- CSV and XLSX analyses;
- Markdown and HTML documentation;
- PDF print view;
- SVG, PNG and draw.io for visualizations;
- a local ZIP package that the application consistently labels as
  **Evidence bundle**.

The Markdown, HTML and print reports begin with the source, age and status of
the data, name the scopes of every assignment, and list the holders of Entra
roles with active and eligible assignments apart. The XLSX file additionally
contains every assignment target and all source notices (sheet **Data state**).

The evidence bundle created in the browser contains bound project and trust
sources, but is deliberately unsigned at first. An external Ed25519 signature
is a separate command-line workflow. Never store private keys in the project,
snapshot or evidence bundle.

Before any distribution:

1. check that the tenant and context are correct;
2. check freshness and `partial` notes;
3. define the recipients;
4. minimize personal and organizational data;
5. document the transport route and the retention period;
6. transmit the SHA-256 of the transferred file separately.

## 24. Common errors and solutions

### PowerShell refuses to run the script because version 7.4 is required

The script starts with `#requires -Version 7.4`. PowerShell therefore refuses
to run it and reports the required version if you are using Windows
PowerShell 5.1 or an older PowerShell 7 version. Start or
install PowerShell 7.4 or newer and check `$PSVersionTable.PSVersion` again.

### Public client ID is missing or public client flows are disabled

Run `.\Initialize-DefenderRbacAccess.ps1` (chapter 7); it creates the
public-client app with the required delegated read scopes and the admin
consent and prints the Application (client) ID for `-GraphClientId`. By hand:
register a public-client app in the target tenant, enable **Allow public
client flows**, configure only the required delegated read scopes and grant
admin consent. The exporter itself needs no Graph PowerShell module.

### The setup script cannot sign in or may not grant consent

- `No sign-in tool was found`: install the Azure CLI or the module
  `Microsoft.Graph.Authentication`, or use Azure Cloud Shell, as the message
  describes.
- `The Azure CLI has no usable sign-in for Microsoft Graph`: run the `az login`
  line from the message. `--allow-no-subscriptions` is required for tenants
  without an Azure subscription.
- `Almost done. One step is left for an administrator`: your account may not
  grant admin consent. Forward the printed portal address; after **Grant admin
  consent**, continue with the printed commands.
- An app registration of the same name is `left untouched`: the script only
  changes app registrations that carry its own tag. Choose another name with
  `-DisplayName`.
- `Microsoft Entra is still replicating the new object`: normal directly after
  creation; the script waits and retries on its own.

### Sign-in stops with `unsafe device verification URI`

Up to version 0.4.1, the message reads “Microsoft identity returned an unsafe
device verification URI. Authentication was stopped.” These versions did not
know the Microsoft address `login.microsoft.com`. Get the current scripts.

From version 0.4.2 on, the message also names the host. Do not open the address.
Report the host name in a GitHub issue; until then, sign in with
`Connect-MgGraph` and use `-UseMgGraphSession` (chapter 8.1).

### Device code sign-in is blocked

The browser reports that access is blocked, or the exporter reports a rejected
or expired sign-in, often with a number such as `AADSTS53003`. Conditional
Access probably blocks the device-code flow in your organization. Use
`Connect-MgGraph` and `-UseMgGraphSession` as described in chapter 8.1.

### `-UseMgGraphSession` stops before the first request

| Message contains | What helps |
| --- | --- |
| `is not loaded in this PowerShell session` | run `Connect-MgGraph` and the exporter in the same window; if needed, install the module `Microsoft.Graph.Authentication` first |
| `is too old for -UseMgGraphSession` | run `Update-Module Microsoft.Graph.Authentication` and open a new PowerShell window |
| `There is no active Microsoft Graph PowerShell session` | run the printed `Connect-MgGraph` command |
| `belongs to tenant` or `uses the cloud environment` | the session belongs to another tenant or cloud; run the printed command |
| the browser asks for administrator approval | consent for Microsoft's Graph PowerShell app is missing; see chapter 8.1 |
| `cannot supply a Defender for Endpoint token` | add `-MdeAccessToken` or use the profile `EffectiveAccess` |

### Tenant does not match

With device code sign-in, check whether `-TenantId`, `-GraphClientId` and `-GraphEnvironment` belong to
the same target tenant and the same cloud. Then run `-WhatIfPermissions` again;
the `/organization` probe stops before any RBAC collection if the tenant does
not match.

### Missing scope or HTTP 403

Possible causes:

- admin consent is missing;
- consent was granted for a different tenant;
- the account does not hold the required Entra or Defender role;
- Conditional Access blocks the session;
- Defender Unified RBAC is not available or not activated in the tenant.

Have the responsible administrators confirm the app permissions, admin consent
and roles. The script names missing scopes verbatim and stops. For groups
with hidden membership, it additionally names `Member.Read.Hidden`.

### Additional scope with write rights detected

Besides the read scopes, the operator app holds a consented permission with
write or management rights. The exporter therefore stops before any tenant
collection. Remove the permission from the app's API permissions and revoke the
consent for it. Additional read-only scopes such as `User.Read`, in contrast,
are permitted and only listed.

### HTTP 401 or expired token

Start the exporter again so that a new device sign-in takes place:

```powershell
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -WhatIfPermissions
```

### HTTP 429, 503 or 504 (throttling)

The exporter retries such responses and connection failures up to five times,
honors `Retry-After` and otherwise waits with an exponentially increasing
interval. If the waiting time would exceed the time budget, the run ends with a
budget message. Wait, reduce parallel Graph runs and then start a new complete
export.

### MDE reports HTTP 403 (`mde.http-403`)

The token for Defender for Endpoint was issued for the wrong audience, or the
permission is missing. The token must be issued for
`https://api.securitycenter.microsoft.com`, not for
`https://api.security.microsoft.com`. For the second device sign-in, the
operator app needs the delegated permission **Machine.Read** of the
**WindowsDefenderATP** API with admin consent; for the collection service, it
needs the application permission `Machine.Read.All`. The Graph evidence is kept
in both cases.

### PIM sources are `unavailable` (`graph.pim-license-required`)

The tenant has no Microsoft Entra ID P2 or Microsoft Entra ID Governance
license. Repeat the export with `-ExcludePim` to obtain a complete snapshot
without PIM (chapter 10.2). For the collection service, omit `--include-pim`.

### Export in a national cloud stops immediately

In `USGov`, `USGovDoD` and `China`, the Defender custom application scopes are
unavailable; a complete snapshot cannot be produced there. Start the export
deliberately with `-AllowPartial`. The result is explicitly a non-authoritative
partial state. The exporter does not support the device path there.

### Device group CSV is rejected (`portal.csv-invalid`)

The message names the column and value and, if known, the data row. Common
causes are a group name instead of a GUID in `accessGroupIds`, the ID of a user
instead of a group, a file not saved as UTF-8, or a list
separator that is also the column delimiter and is not quoted. Separate
multiple groups with `|` and, in Excel, save as “CSV UTF-8 (Comma delimited)
(*.csv)” (chapter 12). If the file is missing, the message reads “The
device-group CSV "…" does not exist or is not a file.”

### Export, transport or CSV limit reached

The diagnostic names the limit that was reached. A reached limit means missing
evidence, never an empty source. Without `-AllowPartial`, no file is therefore written; with the
option, at most an explicitly non-authoritative partial state is produced.
Check unusual page, response or CSV volumes and repeat the run in a controlled
manner. The 128 MiB output limit prevents publication even with
`-AllowPartial`.

### Snapshot has `status: "partial"`

A partial state produced by the exporter has one of three causes: an assignment
without a directory object, a missing PIM license in the default profile, or the
deliberate `-AllowPartial` option. The console names the cause. In the first
case, the file stays `partial` as long as the leftover assignment exists in the
tenant; the data is otherwise read completely. Do not
modify the original file. Check `sources[].errors`, resolve the cause and create
a new snapshot if a complete baseline is required. For a controlled review, the
partial state can still be imported. The built-in correction editor works only
on a working copy and then fully revalidates it. Missing objects must not be
interpreted as deletions, and missing access paths must not be interpreted as a
reliable negative proof.

### `duplicate-set-value` in `allowedResourceActions`

Microsoft Graph or a merged export delivered the same technical action more than
once. The exporter and the collection service already remove duplicate and
empty actions before the hash is computed and record this under
`_defenderRbacCollector.repairs`. For files from other sources, the application removes the
repeated action from a derived working copy and shows the correction in the
assistant. The original, its content hash and the removed position remain
traceable in the correction report. An invalid content hash cannot be bypassed
this way and continues to block the import.

### `unresolved-reference` in `principalIds`

A role assignment refers to an ID for which the export could not deliver a
directory object. Possible causes are a deleted or outdated object, an object
from another tenant, restricted visibility or a divergent Graph response. The
exporter and the collection service first attempt resolution generically,
then typed for users, groups and service identities, and finally as an object of
a partner organization (CSP/GDAP). If the ID remains unknown,
the application does not silently accept the assignment as complete. The
assistant requires a deliberate placeholder, mapping or exclusion decision.

Distinguish the export diagnostics: `graph.principal-not-found` means that Graph
responded successfully but returned no object. The file is written and is
`partial`. Up to version 0.4.1, the export stopped here with “Snapshot collection
is incomplete (entra-directory: …, graph.principal-not-found). No file was
written.”; get the current scripts. `graph.principal-unchecked`
means that the call itself failed and the exporter explicitly makes no
statement about whether the object exists.
`graph.principal-resolution-systemic-failure` marks a complete failure of the
resolution. In these two cases, no file is written without `-AllowPartial`.

### Unexpected residual objects remain visible after the import

In the import dialog, select **Create new local project from this file**. The
mode **Add file to the existing local project** is deliberately additive and keeps local objects that were not
observed. A project replacement saves the previous state as a local version and
then rebuilds the local object inventory exclusively from the file and the
decisions made in the assistant.

### Integrity is rejected during import (`content-hash.mismatch`)

The message reads “The content does not match the checksum in the file.” Up to
version 0.4.1, it reads “contentHash does not match the canonical tenant snapshot
content” with the advice “Do not bypass integrity”. There are two common causes:

- **The file comes from the exporter of version 0.4.0 or 0.4.1.** These versions
  calculate a wrong checksum as soon as a text contains certain characters, for
  example a narrow no-break space or an emoji. This affects practically every
  export with the default profile. Get the current scripts and export again; a
  new version of the application alone does not help.
- **The file was modified** after the export or transferred incompletely. Use
  the unedited file or export again.

The exporter reads the written file back and verifies it
before publication. Do not edit `contentHash` by hand. The dialog
**Correct data import** offers the diagnostic
report and, for readable data, an explicitly untrusted local data recovery. This
recovery confirms neither the hash nor the provenance and must not be used as
evidence for the tenant.

### **Correct data import** is displayed

The current project state has not been changed. Proceed in this order:

1. read the error message and the detected data format in the subtitle; for a
   JSON syntax error, use **Show location in correction editor** to jump directly to the reported line;
2. search the diagnostics with **Search diagnostics** by
   code, check step, data path or message, or filter by **Severity**;
3. download the diagnostic report for support or documentation;
4. correct JSON or CSV files up to 2 MB in the correction editor;
5. select **Check changed file again**;
6. confirm a local data recovery only as a last fallback.

The diagnostic report contains trust dimensions and diagnostics, but
deliberately not the complete file content. If the dialog reports
that the file has no supported format, check whether you selected a project
file, a tenant data state, a Microsoft Graph bundle or a portal CSV.

### The file is too large or contains too many entries

The data import reads files up to 32 MB (33,554,432 bytes) with at most
1,000,000 data values. A project holds at most 20,000 assignment targets and
group members. The message names the limit that was exceeded. Group members need
the most space. Export again without them and add the other data of the default
profile:

```powershell
.\Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -AnalysisProfile Core `
  -IncludeEntraRoles `
  -IncludePim `
  -OutFile '.\snapshot-without-members.json'
```

Access through groups is then shown only up to the group. Without a PIM license,
omit `-IncludePim`. The exporter warns after
the export if the file exceeds these limits or comes close to them.

### Assignment refers to a missing role definition

The application does not discard the assignment. It creates a placeholder role
without assumed permissions. In the correction assistant, you can keep the
placeholder role, map its assignments to an existing role or explicitly exclude
the assignments. Every decision is stored in the project. The exporter and the
collection service additionally request the linked `roleDefinition` for direct
Entra and PIM assignments. During import, both the tenant-specific `id` and the
Microsoft `templateId` are accepted as a valid role reference.

### The relationship graph shows a large number of unassigned Entra roles

Through `roleDefinitions`, Microsoft Graph delivers the general Entra role
catalog. This catalog is larger than the role inventory that is actually
assigned, and it must not be treated in full as an effective access source or
as a migration task. The application keeps the delivered catalog as source
information, but activates only role definitions that are referenced by a
direct assignment, an active PIM instance or a PIM eligibility. The migration
plan therefore counts only observed source roles with an assignment.

### `membership-evidence-empty` for an empty group

A successfully retrieved membership record with an empty `memberIds` list is
valid evidence that the group had no transitive members at the time of capture.
The application creates no validation notice for it. If
the record for an assigned group is missing entirely, or if the associated
source is partial, the effective access analysis remains limited.

### `appScopeId` or `appScopeIds` cannot be resolved

The application knows the scope formats that Microsoft documents, for example
`/DeviceGroup/10`, `/DeviceGroups/10` and `/UserGroupId/00123`, also with the
prefix `/MicrosoftDefenderForEndpoint` or `/Mde`. It reads the name of the scope
from `customAppScopes`. The assistant opens if this list does not contain the
scope or if the scope type is unknown. No data source is guessed.

The technical reference remains visible. In the assistant, choose whether to
keep it as raw evidence, additionally map it to a local data source, or exclude
it from the working copy. A mapping does not replace the raw data; it adds a
recorded local interpretation step.

### CSV contains no usable role

Open the CSV correction editor and compare the delimiter and column headings
with the built-in CSV template (**Role and assignment template** under
**Data import and output**). At least one data row needs a recognizable role
name. The file also needs a column for permissions, assignments, assignment
targets or data sources. Then select **Check changed file again**.

### CSV is rejected with a line number

A quotation mark is not closed, or the line has more values than the header has
columns. Select **Show location in correction editor**, correct the line and
select **Check changed file again**. Nothing is imported before that. A line with
fewer columns is read, because spreadsheet programs can omit empty cells at the
end. The review names it. If a validity or scope column is among the missing
ones, the assignment is marked **Review required**.

### CSV values were not understood

The review shows them under **… points to check in this file**, with the line and
the value. The application does not guess:

- **Dates** are read as `YYYY-MM-DD`, with or without a time, or as `DD.MM.YYYY`
  with an optional `HH:MM`. A value such as `01/02/2026` can mean two days and is
  not used. A day without a time counts from its first to its last minute in the
  time zone of the browser.
- **Permissions** that are not known, or a level that a permission does not have,
  stay at the role as unmapped actions and grant nothing.
- **Assignments** with a value that was not understood are marked **Review
  required**. Access views show them as **Undetermined**. Open and confirm each of
  them; the draft cannot be saved before.
- **Names without an ID** are matched to an existing assignment target only if
  exactly one has this name. Otherwise, choose the target in the review. The same
  applies to a role name that several existing roles have. If the file itself has
  several roles with the name and an ID, a line without an ID becomes a separate
  role, for example “SOC (without ID, line 6)”.
- **Permission names** can be your own names. If the file has the column
  “Permission IDs”, as the roles CSV of the application does, the IDs decide.
  Without IDs, a name that is your own name for one permission and the Microsoft
  name of another one is not used.

A CSV does not say whether Unified RBAC is activated for a data source. Access
views therefore show its ways as **Possible** and name the data sources. To
record what you know, select the tenant name in the header in editing mode and
open the tab **Data sources**.

In a list, separate entries with `;`. Put an entry that contains a `;` in double
quotes.

A file that is not UTF-8 is read as Windows-1252, and the review says so. Check
names with special characters then, or save the file as “CSV UTF-8”.

### Freshness is rejected

The snapshot is older than 24 hours or carries an implausible future timestamp.
Create a new export immediately before the review and check the system time of
the export machine.

### Deletion authority is not confirmed

This is intended for a normal local file import. Missing objects are retained
conservatively. An integrity check or a complete snapshot alone does not
replace an externally verified basis of trust.

### Unknown `microsoft.xdr/...` actions are displayed

The beta API can deliver technical actions for which no empirically verified
catalog mapping exists yet. The application preserves them without loss. Do not
map them based on similar names alone. In the import assistant, you can
deliberately map a verified action to a local function group and permission
level. Role ID, exact technical action, tenant and run date as well as the
manual decision are kept as evidence. The aggregate actions
`microsoft.xdr/secops/securitydata/*/manage` and
`microsoft.xdr/configuration/*/manage` are included as exact catalog keys in
mapping 3.0.0. The asterisk is not applied as a general pattern to other
technical actions.

The permission catalog follows the Microsoft Learn permission reference as of
27 December 2026 and contains 35 permissions. Microsoft publishes no technical
action for 15 of them, among them the automation permissions (automation
rules, playbooks, integrations), the permissions to execute and approve query,
soft and hard actions, the AI code scan permissions and the data operations
permissions. A role that uses one of these permissions therefore arrives with
an unknown action. This is expected and not a defect of the snapshot. Compare
the role with the Defender portal and map the action deliberately, as described
above. The complete list is in
`docs/product/defender-coverage-validation-2026-12.md`.

The same applies to scopes. An assignment that selects only the data source
Microsoft Threat Intelligence, a Microsoft Sentinel scope or a remote tenant
group arrives with a scope or assignment target that the application cannot
resolve. The value is preserved and marked for review.

### Collection service reports `status=failed`

The previous data state is kept. The code appears in the result line under
`error=`; the line “Message:” below it names the cause and the remedy. The
application shows the same failure in the tenant overview as a failed attempt
with its cause.

| Code | Cause | Remedy |
| --- | --- | --- |
| `graph.token-request-rejected` | Microsoft Entra rejected the app's sign-in; the message names the `AADSTS` code, guidance and the correlation ID | Check the client ID, tenant ID, certificate or secret and admin consent |
| `graph.token-request-failed`, `graph.token-request-timeout` | Token endpoint unreachable | Check network, proxy and firewall access to `https://login.microsoftonline.com` |
| `graph.token-tenant-mismatch`, `graph.tenant-binding-failed` | Token or Graph response does not belong to the specified tenant | Check `--tenant-id` |
| `graph.http-401` | Graph rejected the access token | Check the tenant ID, client ID and admin consent |
| `graph.http-403` | All three Defender endpoints or the resolution of assignment targets were denied | Grant `RoleManagement.Read.Defender` or `Directory.Read.All` as an application permission with consent (chapter 16.3) |
| `run-deadline-exceeded`, `collector-timeout` | The maximum run duration was insufficient | Increase `--max-run-duration-ms` or check throttling and network latency |
| `snapshot-too-large` | The mandatory data alone exceeds the size budget | Review the scope; open a GitHub issue |
| `snapshot-validation-failed`, `snapshot-content-hash-invalid`, `snapshot-tenant-mismatch` | The captured state failed the check; the diagnostic lines give details | Evaluate the diagnostics; the state was not accepted |
| `lease-fenced` | Another run took over the lock; this run stored nothing | none; check for parallel schedules |
| `legacy-lock-writer-detected` | A process of a different program version writes to the lock directory | Follow chapter 17.4 |

The service reports invocation and configuration errors, such as an unreadable
certificate file, a certificate without a matching RSA key or an empty
environment variable, before any network call with exit code 2. With
`--client-secret-env`, pass the name of the variable; for security reasons, the
service never prints a secret value passed by mistake.

### Tenant overview reports an error

Error dialogs of the direct retrieval state the cause in plain language; the
local data state is not changed. The error code, HTTP status and request ID
appear under **Technical details**. With the request ID,
you can find the request in the terminal of the retrieval service
(chapter 17.8).

- **Retrieval service not reachable** or
  **Retrieval service not responding**: the
  retrieval service is not running, or the page was opened without it. Start
  `npm run dev:live:connected` or `npm run dev:live`.
- **Sign-in required**: the session has expired; sign
  in and open the tenant overview again.
- **Stored data state rejected**: the
  stored state failed the trust check of the retrieval service or is corrupt.
  Collect the tenant again. If an older complete state exists, the dialog offers
  **Review last complete state**.

**Try again** appears only for transient causes. The empty
overview **No tenants available** means that the
retrieval service does not yet know a valid tenant data state.

### Saving in the browser fails

The notice “Saving in the browser failed” remains until you close it. Your
draft stays open; output it with **Export draft as JSON file** and try saving
again. If
browser storage is blocked or temporarily unreadable, the application continues
in session-only mode (chapter 15). If only a small part of the browser storage
is full, it reports “Part of the browser storage is full”; your project continues to be saved in IndexedDB.

### Lock card “Browser storage not readable”

The application cannot read the local protection marker of an earlier deletion
and therefore changes no data. Close other tabs of the application and select
**Check again**.

### Local data is missing after a browser restart

Possible causes are cleared browser data, private mode, a storage limit or
eviction by the browser, or a different browser or file context. Use a stable
browser context and regularly output important project states as files.

### Storage conflict between browser tabs

The application rejects an outdated revision instead of overwriting newer data;
the header shows “Save conflict, file export required”. If required, output the local state as a file
and then load the newer verified browser revision. Normally, edit in only one
tab per browser profile.

### Card “The application could not be started”

The browser could not run the application runtime before the user interface was
built; the card states the technical reason under **Diagnosis:**.
Common causes are an outdated browser without ES2022 support or an incompletely
transferred file. Reload the page, use a current browser (Chrome, Edge, Firefox
or Safari) and check the file against the checksums supplied next to it in
`RELEASE-SHA256SUMS`.
Saved data is not deleted by the startup failure. Include the diagnosis line when
you open a GitHub issue.

### Message “Unexpected error”

An operation was aborted by an unhandled exception. The message appears at the
bottom right once per cause, remains until it is closed and states the technical
diagnosis. Repeat the step; if the message persists, reload the page and include
the diagnosis line in a GitHub issue. Already saved states and versions are
not affected.

### Checking the environment of the operations machine

For the Node.js-based commands from chapters 17 and 25, `npm run doctor` in the
`source/` directory produces a local diagnosis of the prerequisites with a
remedy for each finding; `npm run doctor -- --json` generates the same report for
a GitHub issue. All command-line tools of the package show their help with
`npm run <command> -- --help`; they exit with code `0` on success, `1` when a
check fails or processing fails, and `2` for an invocation error.

## 25. Run the automated tests

### PowerShell tests

In the `source/` directory:

```powershell
Install-Module Pester -MinimumVersion 5.7.1 -Scope CurrentUser
Invoke-Pester -Path .\tests\powershell -CI
```

The tests use no real Graph connection. Among other things, they check hashing,
paging, retries with `Retry-After`, the scope check, empty responses, source
statuses, UTF-8 output, pseudonymization and the application's import
contract. Network-free end-to-end runs execute the unmodified exporter against a
tenant mock, among others with `Core`, `EffectiveAccess`, `Full`, comma and
semicolon CSV files, a missing PIM license and assignments without a directory
object; shared test vectors ensure that exporter and application calculate the
same checksum; every generated file must pass
the import check. This additionally requires Node.js and `npm ci`.

### Complete verification of the Node.js part and the application

For development or technical acceptance, Node.js and the package dependencies
are required:

```bash
cd source
npm ci
npm run verify
```

You can check the chain of sign-in, transport, collection service, trust check,
durable store and lock specifically with `npm run test:live-sync`. The offline
application that has already been delivered does not require `npm ci`.

## 26. Recommended final checklist

### Before the export

- [ ] Correct tenant ID documented.
- [ ] Operator-owned public-client app registered in the correct cloud, public
      client flows enabled and client ID documented.
- [ ] Administration account and purpose approved.
- [ ] Admin consent granted for the three read scopes of the default profile;
      for `Full`, additionally `Machine.Read` of the WindowsDefenderATP API.
- [ ] PIM licensing clarified; `-ExcludePim` planned if the license is missing.
- [ ] `-WhatIfPermissions` successful; reported additional read-only scopes
      deliberately accepted.
- [ ] Analysis profile `Core`, `EffectiveAccess` or `Full` chosen deliberately.
- [ ] For `Full`, taken into account that `-WhatIfPermissions` does not perform
      the second MDE sign-in; the actual MDE read remains required.
- [ ] Decision on `-MinimizePersonalData` and `-PseudonymizationSalt` made.
- [ ] `-AllowPartial` intended only for an explicitly limited recovery.
- [ ] Controlled output path prepared.

### After the export

- [ ] Exit code 0.
- [ ] Number of roles, assignments and assignment targets plausible.
- [ ] `status` and `sources[].errors` checked.
- [ ] Feature readiness for the role matrix, assignment targets, effective
      access and device scopes checked.
- [ ] Content hash present.
- [ ] PowerShell session ended.
- [ ] Snapshot stored in a protected location.

### After the import

- [ ] Tenant and working context correct.
- [ ] Six trust dimensions checked individually.
- [ ] `partial`, freshness and deletion authority understood.
- [ ] Import target **Create new local project from this file** or
      **Add file to the existing local project** chosen deliberately.
- [ ] Automatic repairs and original hash checked.
- [ ] Unresolved assignment targets decided individually.
- [ ] Unknown technical actions documented.
- [ ] At least one role reviewed in detail.
- [ ] At least one path under **Effective access**
      traced.
- [ ] Gap in the device scopes documented.
- [ ] Draft deliberately saved or discarded.
- [ ] Named version and project file created as restore points.
- [ ] Distribution and data protection decision documented.

## 27. Limits of the confirmed functionality

Automated tests confirm the application's schema, semantics and content hash,
pseudonymization, paging, retry and error logic, the import of the test data,
the review in the browser, persistence and the central workflows of the user
interface. The PowerShell exporter is additionally verified by network-free
end-to-end runs against a tenant mock.

Automated tests also confirm the time-series comparison of two data states
(`npm run snapshot:diff`) and the transfer of device observations and
membership evidence into the project model.

For the continuous tenant connection (chapters 16 and 17), the entire chain of
sign-in, transport, collection service, trust check, durable store, lock and
retrieval service is confirmed end to end by automated tests against simulated
Microsoft responses (`npm run test:live-sync`), including throttling with
`Retry-After`, denied sources, tenants without assignments, an empty device
inventory and run-duration limits. The generated data state uses the same data
format as the PowerShell export.

The project has no access to a real test tenant. An external tester reported a
first run with version 0.4.1; the problems found there are fixed in 0.4.2, but a
complete run is not confirmed yet. The following have therefore not been
confirmed empirically against a real Microsoft tenant:

- all tenant-dependent Defender beta `allowedResourceActions`;
- special cases of Conditional Access and consent in a specific organization;
- the runtime and object volumes of a specific tenant;
- the actual Microsoft Graph retrieval of Entra roles, PIM, group memberships and
  the optional MDE device inventory, including the token audience
  `https://api.securitycenter.microsoft.com`, the second device sign-in and the
  behavior without a PIM license. Serialization, paging, error classification,
  model building and browser import are tested automatically with synthetic
  responses and a regression test with synthetic data that covers unresolvable
  assignment targets, unknown and wildcard action strings, duplicate set
  values, partial data states and unassigned catalog roles;
- the collection service's certificate sign-in with PS256 against Microsoft
  Entra;
- the first run of the collection service against a real tenant of a specific
  organization. Therefore, run the connection test from chapter 17.2 in a test
  tenant first and check the result against the final checklist.

Eligible members of a group that is managed with Privileged Identity Management
(PIM for Groups) are not read. They appear only while their membership is active.
Microsoft Graph may also leave out service principals that are members of a group.

Local continuous operation deliberately binds only to `127.0.0.1` and issues no
sign-in; multi-user operation is not provided by the project (see chapter
17.7).

This limit does not prevent snapshot creation. New or unknown technical actions
are deliberately not misclassified, but are preserved unchanged with a warning.

## 28. Further documents

Paths are given for the delivery package and, in parentheses, for the
repository.

- `documentation/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.html`
  (`docs/STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`): authoritative
  current evidence status, assumptions, Microsoft references and open
  acceptance items
- `documentation/SETUP-AND-DEPLOYMENT-STAGES.html`
  (`docs/SETUP-AND-DEPLOYMENT-STAGES.md`): entry point through the deployment
  stages, from the practice data to the continuous connection
- `documentation/APPLICATION-MANUAL.html` (`docs/APPLICATION-MANUAL.html`):
  complete manual for working with the application, identical in content to
  the built-in user manual
- `documentation/local-live-readonly-preview.md`
  (`docs/connectors/local-live-readonly-preview.md`): local read-only retrieval
  service and live preview
- `documentation/read-only-tenant-reference-architecture.md`
  (`docs/connectors/read-only-tenant.md`): reference architecture of the tenant
  connection; its passages on shared operation are reference only
- `documentation/export-defender-rbac-snapshot.md`
  (`docs/connectors/export-defender-rbac-snapshot.md`): technical reference for
  the PowerShell exporter
- `documentation/resilient-snapshot-import.md`
  (`docs/architecture/resilient-snapshot-import.md`): resilient snapshot import
  and correction assistant
- `source/README.md` (`README.md`): project, build and security overview
- built-in view **User manual** (on small screens in the
  **More** menu under **Help**): contextual explanations and
  screenshots for the work areas

# Export a Defender RBAC snapshot

Updated: 28 December 2026

Binding evidence base, assumptions, Microsoft references and open acceptance items:
[`STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md`](../STATUS-ASSUMPTIONS-REFERENCES-AND-OPEN-ITEMS.md)

`Export-DefenderRbacSnapshot.ps1` closes the read-only path between a real Microsoft 365 tenant and the local Access Assurance Workbench. It produces tenant snapshots of app schema `1.0.0`; the script contains no tenant write access. PowerShell 7.4 or later on Windows, Linux or macOS is required.

The complete parameter help with examples is shown by:

```powershell
Get-Help ./Export-DefenderRbacSnapshot.ps1 -Full
```

## Snapshot in 2 minutes

```powershell
$tenantId = '<tenant-guid>'
$graphClientId = '<application-client-guid>'
./Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -OutFile snapshot.json
```

`$graphClientId` is the application ID (client ID) of an operator-owned,
tenant-specific public client app. In Microsoft Entra, the option **Allow public client flows**
must be enabled under **Authentication > Advanced settings**. The app needs no secret and no write permission.
For the default profile, only the delegated Graph
permissions `RoleManagement.Read.Defender`, `Directory.Read.All` and
`RoleManagement.Read.Directory` are configured and
granted through administrator consent. The unmodified script then performs the device sign-in
(device code) itself; `Microsoft.Graph.Authentication`, `Az.Accounts` and
a central project app are not required for this path. If your organization blocks device code
sign-in, use [an existing Microsoft Graph PowerShell session](#using-an-existing-microsoft-graph-powershell-session).

`RoleManagement.Read.Defender` reads Defender role definitions and
assignments. The current Microsoft Graph documentation requires the delegated scope
`Directory.Read.All` for
`POST /v1.0/directoryObjects/getByIds`; the combination
`User.Read.All`/`Group.Read.All` is not the
documented permission contract for exactly this endpoint. The default analysis profile
`EffectiveAccess` additionally reads Entra roles and PIM and therefore needs
`RoleManagement.Read.Directory`. For first-time access to Defender
permission management, Microsoft names at least **Security Administrator**;
alternatively, the account must hold the Defender Unified RBAC
authorization permission that is appropriate organization-wide.

Relative paths for `-OutFile` and `-DeviceGroupCsv` are resolved against the current
PowerShell path (`Get-Location`), even after `Set-Location`. Without
`-OutFile`, `defender-rbac-snapshot-<tenant>-<yyyyMMdd-HHmm>.json` is created in the
current path. Only `-TenantId` may be given without a parameter name in first
position; the empty GUID `00000000-0000-0000-0000-000000000000` is rejected for
`-TenantId` and `-GraphClientId` before any network call.

### Scope check at device sign-in

At the token endpoint, Microsoft returns all scopes that have
already been granted for this resource, not just the requested ones. The exporter
therefore requires that **every required scope is included** and accepts
additional scopes only if they are demonstrably read-only, such as
`User.Read`, `openid`, `profile` or `email`. The console names these additional scopes;
the exporter does not use them. An additionally granted scope with
write or management rights (for example `User.ReadWrite.All`) or a
scope that cannot be classified unambiguously ends the run before any
tenant collection; it must be removed from the API permissions of the operator app.

### Checking only sign-in and tenant binding

On the recommended device code path, the exporter checks the scopes returned by the token endpoint
as described above. With an opaque BYOT token, by contrast, it can
only list the required scopes; whether the token actually has them is proven only by the respective RBAC endpoints. With
`-UseMgGraphSession`, it compares the scopes the session lists and warns about missing ones. In every case,
`-WhatIfPermissions` reads exactly the minimal `/organization` probe, starts no
RBAC collection and writes no file. The second sign-in for Defender for
Endpoint is not performed in the process, and a supplied `-MdeAccessToken`
is neither used nor checked. Its audience, permission and
functionality are proven only by an actual `Full` or
MDE run.

```powershell
./Export-DefenderRbacSnapshot.ps1 `
  -TenantId $tenantId `
  -GraphClientId $graphClientId `
  -GraphEnvironment Global `
  -WhatIfPermissions
```

### Using an existing Microsoft Graph PowerShell session

Many organizations block device code flow through Conditional Access. The switch
`-UseMgGraphSession` then uses the session that `Connect-MgGraph` opened in the same
PowerShell window. `Connect-MgGraph` signs in through a browser or the Windows account picker:

```powershell
Connect-MgGraph -TenantId <tenant-guid> -Scopes RoleManagement.Read.Defender,Directory.Read.All,RoleManagement.Read.Directory -ContextScope Process
./Export-DefenderRbacSnapshot.ps1 -TenantId <tenant-guid> -UseMgGraphSession -OutFile snapshot.json
```

- The module `Microsoft.Graph.Authentication` is required
  (`Install-Module Microsoft.Graph.Authentication -Scope CurrentUser`). `-ContextScope Process` limits the
  sign-in to this PowerShell window. For `Core`, the scope
  `RoleManagement.Read.Directory` can be omitted; for a national cloud, add
  `-Environment USGov`, `USGovDoD` or `China` to `Connect-MgGraph`.
- By default, `Connect-MgGraph` uses Microsoft's own app for Graph PowerShell. An administrator
  must have consented to the scopes for that app. With `-ClientId`, it uses your own app
  registration, which then needs the redirect URI `http://localhost` and, for the Windows account
  picker, `ms-appx-web://Microsoft.AAD.BrokerPlugin/<application-client-guid>` under **Mobile and desktop applications**.
  The app registration created by `Initialize-DefenderRbacAccess.ps1` has no redirect URI; add them there first.
- The session must belong to `-TenantId` and `-GraphEnvironment`. If not, or if there is no session, the
  exporter stops before the first request and prints the matching `Connect-MgGraph` command.
- The exporter never opens, changes or closes the session and never reads its access token.
- Scopes that the session does not list and scopes with write rights cause a warning only, because Microsoft Graph decides on every
  request. A session with read scopes only is recommended.
- The session covers Microsoft Graph only. For `-IncludeMdeMachines` and `Full`, also supply `-MdeAccessToken`.

Differences to the device code path: Microsoft's module sends the allowlisted requests. It repeats
throttled requests itself, which counts against the limits of the export, and it follows a
redirect before the exporter can reject the answer; an answer from any other address is discarded.

### Expert interface for an existing token

`-GraphAccessToken <securestring>` accepts a token obtained through
an approved public client flow for the chosen Graph cloud. Access tokens are deliberately treated as
opaque; the fixed cloud origin and the tenant probe limit their use.

Exactly one of `-GraphClientId`, `-UseMgGraphSession` and `-GraphAccessToken` must be given. Client ID and
token are neither stored nor logged.

### Clouds

| `-GraphEnvironment` | Authority | Graph origin | Evidence status |
| --- | --- | --- | --- |
| `Global` | `login.microsoftonline.com` | `graph.microsoft.com` | supported contract state; also applies to Microsoft 365 GCC |
| `USGov` | `login.microsoftonline.us` | `graph.microsoft.us` | experimental, only with `-AllowPartial`, live acceptance open |
| `USGovDoD` | `login.microsoftonline.us` | `dod-graph.microsoft.us` | experimental, only with `-AllowPartial`, live acceptance open |
| `China` | `login.chinacloudapi.cn` | `microsoftgraph.chinacloudapi.cn` | experimental, only with `-AllowPartial`, live acceptance open |

The app registration must be in the same cloud as the tenant. Microsoft
documents `GET /roleManagement/defender/customAppScopes` for the global service only.
Because `defenderCustomAppScopes` is a required collection,
no complete snapshot can be produced in the national clouds: the export
requires `-AllowPartial` there and aborts without this switch before any
tenant call; `-WhatIfPermissions` remains available. If the
endpoint responds with an error in a national cloud, the exporter records the
source with the error code `graph.endpoint-unavailable-in-cloud`.

The MDE device path (`-IncludeMdeMachines`, `Full`) is approved only for the global
commercial cloud. Tenants in Microsoft 365 GCC, GCC High and DoD
use their own Defender for Endpoint endpoints and are not supported for this.

## Analysis profiles

| Profile | Content | Suitable for |
| --- | --- | --- |
| `Core` | Defender roles, assignments, application scopes and directly referenced assignment targets | Technical role review without a claim to complete user paths |
| `EffectiveAccess` | `Core` plus Entra roles, PIM and transitive members of assigned groups | Recommended default for the role matrix and effective access paths |
| `Full` | `EffectiveAccess` plus MDE device inventory and observed device groups | Extended device observation; requires a second device sign-in or `-MdeAccessToken`; with `-UseMgGraphSession` always `-MdeAccessToken` |

`EffectiveAccess` is the default. `Full` does not mean that Microsoft Graph returns all device group rules. Rules, rank, remediation level and access list must still be added as portal evidence.

### Tenants without Microsoft Entra ID P2

PIM schedule instances require a license for Microsoft Entra ID P2 or
Microsoft Entra ID Governance; without it, Graph responds with
`AadPremiumLicenseRequired`. In the default profile `EffectiveAccess` and in `Full`,
the export does not abort in this case: the sources `pim-active-instances` and
`pim-eligible-instances` receive the status `unavailable` with the error code
`graph.pim-license-required`, the snapshot is written with `status:"partial"`,
and the console points this out. `-ExcludePim` delivers a complete snapshot
without PIM. If PIM is explicitly requested with `-IncludePim`, the run
without a license ends without a file unless `-AllowPartial`
is set. The console then recommends a run without `-IncludePim` for `Core`
and `-ExcludePim` for `EffectiveAccess` or `Full`, which already contain PIM.

```powershell
# Deliberately reduced role run
./Export-DefenderRbacSnapshot.ps1 -TenantId $tenantId -GraphClientId $graphClientId -GraphEnvironment Global -AnalysisProfile Core -OutFile snapshot-core.json

# Recommended default, equivalent to the call without -AnalysisProfile
./Export-DefenderRbacSnapshot.ps1 -TenantId $tenantId -GraphClientId $graphClientId -GraphEnvironment Global -AnalysisProfile EffectiveAccess -OutFile snapshot.json

# Default without PIM for tenants without Entra ID P2 or Entra ID Governance
./Export-DefenderRbacSnapshot.ps1 -TenantId $tenantId -GraphClientId $graphClientId -GraphEnvironment Global -ExcludePim -OutFile snapshot.json

# Extended run: second device sign-in for Defender for Endpoint with the same operator app
./Export-DefenderRbacSnapshot.ps1 -TenantId $tenantId -GraphClientId $graphClientId -GraphEnvironment Global -AnalysisProfile Full -OutFile snapshot-full.json
```

### Defender for Endpoint: token resource and visibility

The device inventory is retrieved from `https://api.security.microsoft.com/api/machines`.
According to Microsoft Learn, however, the MDE API expects access tokens for
the resource **`https://api.securitycenter.microsoft.com`** (API
`WindowsDefenderATP`); Microsoft rejects a token for a different audience with
HTTP 403.

- **Device sign-in (recommended):** With `-GraphClientId`, the exporter requests, after
  the Graph sign-in, a second device sign-in for
  `https://api.securitycenter.microsoft.com/Machine.Read`. For this, the operator app
  needs the delegated permission `Machine.Read` with
  administrator consent under **API permissions > APIs my organization uses >
  WindowsDefenderATP**; the signed-in account needs the right in Defender for
  Endpoint to view device data. If Microsoft Identity rejects the
  second sign-in (for example with `invalid_scope` or because of missing
  consent), the error message names exactly this permission.
- **BYOT:** `-MdeAccessToken` must be issued for
  `https://api.securitycenter.microsoft.com`, delegated with
  `Machine.Read` or in application context with `Machine.Read.All`. It is required
  for the device inventory with `-GraphAccessToken` and `-UseMgGraphSession`.

A delegated token returns only devices from device groups that the signed-in
account may see. The source `mde-machines` can therefore report `complete`
although the tenant has further devices. For a complete inventory, use an
account with access to all device groups or an application token with
`Machine.Read.All`. The console and `-WhatIfPermissions` point this out.

```powershell
# Expert BYOT with a separately obtained MDE token
$graphToken = Read-Host -AsSecureString 'Microsoft Graph access token'
$mdeToken = Read-Host -AsSecureString 'Defender for Endpoint access token (resource https://api.securitycenter.microsoft.com)'
./Export-DefenderRbacSnapshot.ps1 -TenantId $tenantId -GraphAccessToken $graphToken -GraphEnvironment Global -AnalysisProfile Full -MdeAccessToken $mdeToken -OutFile snapshot-full.json
```

## Variants

```powershell
# For controlled sharing: pseudonymize UPN/email, shorten names
./Export-DefenderRbacSnapshot.ps1 -TenantId $tenantId -GraphClientId $graphClientId -GraphEnvironment Global -MinimizePersonalData -OutFile snapshot-minimized.json

# For reproducible comparison exports: secret salt of at least 16 bytes
$salt = [IO.File]::ReadAllBytes("C:\protected\snapshot-pseudonymization-salt.bin")
./Export-DefenderRbacSnapshot.ps1 -TenantId $tenantId -GraphClientId $graphClientId -GraphEnvironment Global -MinimizePersonalData -PseudonymizationSalt $salt -OutFile snapshot-minimized.json

# Add device group observations captured manually from the portal
./Export-DefenderRbacSnapshot.ps1 -TenantId $tenantId -GraphClientId $graphClientId -GraphEnvironment Global -DeviceGroupCsv ./device-groups.csv -OutFile snapshot.json

# Only Core plus Entra roles and assignments (scope RoleManagement.Read.Directory)
./Export-DefenderRbacSnapshot.ps1 -TenantId $tenantId -GraphClientId $graphClientId -GraphEnvironment Global -AnalysisProfile Core -IncludeEntraRoles -OutFile snapshot.json

# Only Core plus active and eligible PIM instances. Strictly requires
# RoleManagement.Read.Directory: the run always also reads the
# Entra role definitions as the reference target of the PIM instances, and according to the Microsoft
# documentation the same scope also covers the schedule instances.
# The finer scopes RoleAssignmentSchedule.Read.Directory and
# RoleEligibilitySchedule.Read.Directory are therefore not sufficient on their own.
./Export-DefenderRbacSnapshot.ps1 -TenantId $tenantId -GraphClientId $graphClientId -GraphEnvironment Global -AnalysisProfile Core -IncludePim -OutFile snapshot.json

# Deliberate data recovery run: after non-fatal source errors, write an explicitly
# incomplete, non-authoritative snapshot
./Export-DefenderRbacSnapshot.ps1 -TenantId $tenantId -GraphClientId $graphClientId -GraphEnvironment Global -AllowPartial -OutFile snapshot-partial.json
```

### Device group CSV from the portal

Rules, rank, remediation level and access list of the device groups have no
public API path. They are read in the Microsoft Defender portal under
**Settings > Endpoints > Permissions > Device groups**
(`https://security.microsoft.com/securitysettings/endpoints/machine_groups`)
and added as CSV.

```csv
id,name,rank,remediation,rules,accessGroupIds,notes
dg-tier0,Tier 0 systems,1,Semi - approval required for all folders,DeviceTag Equals Tier0,44444444-4444-4444-8444-444444444444|66666666-6666-4666-8666-666666666666,Verified in portal
```

- **Encoding:** strict UTF-8, with or without BOM. In Excel, save as
  “CSV UTF-8 (Comma delimited) (*.csv)”.
- **Delimiter:** comma, semicolon or tab; the exporter detects it from
  the header row. A semicolon CSV saved with a German-locale Excel
  is therefore read unchanged.
- **Columns:** recommended are `id`, `name`, `rank`, `remediation`, `rules`,
  `accessGroupIds` and `notes`. Further columns are kept as portal evidence.
  Without an `id` column, each row receives the stable ID
  `portal-device-group-row-<n>`.
- **List columns:** `accessGroupIds` (object IDs of Microsoft Entra groups)
  and `deviceIds` (MDE device IDs) are taken over as arrays. Separate multiple values
  in one cell with `|`; semicolon, comma and space are
  also recognized as list separators, but must be in quotation marks
  if they are at the same time the column delimiter. Each entry in
  `accessGroupIds` must be a GUID.
- **Access groups:** the exporter looks up the groups in `accessGroupIds` like
  assignment targets, and reads their members if the profile reads group members.
  A group without a directory object is the finding `graph.principal-not-found`. A user,
  contact, device or service principal makes the CSV invalid.
- **All or nothing:** One invalid row discards the entire CSV. The
  source `defender-device-groups-portal` then receives the error code
  `portal.csv-invalid`; without `-AllowPartial`, no file is written.

Portal evidence is explicitly non-authoritative in the app. The import check
therefore reports the notice
`non-authoritative-entity-provenance` for every portal device group; this is intended and not an error.

## Error behavior and source status

Every source in the snapshot carries a status:

| Status | Meaning |
| --- | --- |
| `complete` | Source read completely and without errors |
| `partial` | at least one page read, but an error logged |
| `forbidden` | no page read, HTTP 403 only |
| `unavailable` | no page read because the function is not available in the tenant (missing PIM license, endpoint not available in the cloud) |
| `failed` | no page read, other error |

**Required sources** are Defender RBAC (`defender-rbac`), the organization probe
and the principal resolution (`entra-directory`). An HTTP 401, 403 or persistent
throttling there always aborts the export with exit code 1, even with
`-AllowPartial`. **Optional Graph sources** (Entra roles, PIM, group members)
always abort on 401; on 403 or persistent throttling, they abort without
`-AllowPartial` and with `-AllowPartial` are recorded as `forbidden`
or `partial`. The error message names the affected
endpoint as well as the necessary scope and role; for groups with
hidden membership, additionally `Member.Read.Hidden`.

The separately authenticated MDE inventory is distinct from this: its 401, 403,
429 or transport error never discards the Graph evidence already read. The
source `mde-machines` then receives error codes with the prefix `mde.` (for
example `mde.http-403`, with a pointer to the token resource). Without
`-AllowPartial`, no file is written; with the switch, a
snapshot with `status:"partial"` is produced.

**Findings about the tenant do not prevent the file.** These source errors describe the
tenant and not a failed read, and need no `-AllowPartial`. The snapshot is then written with
`status:"partial"`, without deletion authority:

- `graph.principal-not-found` and `graph.principal-id-invalid`: an assignment, or an access list
  from `-DeviceGroupCsv`, refers to an ID for which Microsoft Graph returned no directory object,
  or an assignment refers to a value that is no object ID. The assignment and the access list stay
  in the snapshot.
- `graph.pim-license-required` in the implicit PIM part of the default profile and `Full`.
- `graph.group-members-hidden`: Microsoft Graph returned no members for a group with hidden
  membership. The members are recorded as unknown; `Member.Read.Hidden` can make them readable.

After the summary, the console lists the affected IDs with their assignments, roles and device groups, at most 50 IDs with 10 entries each:

```text
[Snapshot] 1 assigned principal has no directory object. Every assignment stays in the snapshot for review.
  - 55555555-5555-4555-8555-555555555555
      Defender assignment "SOC EU responders", role "SOC Incident Responder"
  Usually the object was deleted while its assignment stayed; it is also possible that the account used for this export cannot see it.
  Such an assignment is a typical cleanup candidate. Verify it in the Microsoft Defender portal or the Microsoft Entra admin center before you remove it.
```

If an access list of the CSV is affected as well, the first line reads “1 referenced principal has no directory object. Every assignment and access list stays in the snapshot for review.”

If other errors prevent the file, the console first prints `These errors prevent the export:` with
source, code and message, and then the final error with the same codes.

Exit codes: `0` if the snapshot was written or `-WhatIfPermissions`
passed; `1` if the export failed. A failed
export writes no file; its error message contains
“Snapshot export failed:” and the cause.

## Fixed transport and run limits

The exporter uses its own bounded `HttpClient` path for Graph and MDE with `ResponseHeadersRead`, disabled redirects and
strict UTF-8/JSON parsing. With `-UseMgGraphSession`, Microsoft's module sends the Graph requests instead;
the limits below still apply, with the differences described
[above](#using-an-existing-microsoft-graph-powershell-session). Every Graph or MDE call is limited to 60
seconds, 64 MiB response body and 64 KiB response headers. MDE is addressed only
through the fixed global origin `https://api.security.microsoft.com`;
an MDE redirect or an MDE call in a different
cloud profile is rejected fail-closed.

HTTP 429, 503 and 504 as well as connection aborts before a complete response
are retried up to five times. `Retry-After` is honored as a number of seconds or as an
HTTP date and is not shortened; without the header, an exponential
backoff of at most 60 seconds applies. If the wait time would exceed the collection or the
export time budget, the run ends cleanly with a budget message
instead of requesting again prematurely.

In addition, after a successful sign-in, all Graph/MDE responses
and the optional local CSV share a single budget for the collection phase: at most
5,000 submitted tenant calls, 64 MiB of response/CSV bytes read,
100,000 recorded entities and 900 seconds. On the device code path, the
time budget ends earlier when the expiry of one of the access tokens minus 120 seconds
is reached. Wait times, retries and individual request timeouts are
shortened to the remaining monotonic run time. The canonical
output file is limited to 128 MiB independently of this.

The portal CSV is read through exactly one opened file descriptor;
symbolic links/reparse points and invalid UTF-8 are rejected. The limits are
16 MiB per CSV, at most 10,000 data rows, 64 columns and 16,384 characters per
field; the CSV also counts against the global byte and entity budget. A
404 counts as an authoritatively empty MDE inventory only on the exact first `GET /api/machines`,
because Microsoft documents this status for a tenant without
recently seen devices. Graph 404 as well as MDE 404 on subsequent pages
remain errors.

An exceeded transport, run or CSV limit is never evidence of an
empty source. Without `-AllowPartial`, no file is published. With
`-AllowPartial`, only a data recovery snapshot marked as `partial` and non-authoritative
may be produced; exceeding the 128 MiB output limit
prevents publication in every case.

`-MinimizePersonalData` replaces email/UPN patterns deterministically with a
shortened pseudonym value. This includes names of guests (`…#EXT#@…`) and addresses inside free text. Exports
from versions 0.4.0 and 0.4.1 could keep guest names readable in free text; check such files before sharing them. With `-PseudonymizationSalt`, HMAC-SHA-256 is
used for this; the same secret salt keeps pseudonyms stable between permitted
comparison exports. The salt does not belong in the export directory and
must not be shared together with the snapshot. Without a salt, the exporter uses an unsalted SHA-256
pseudonym, which is
correlatable across exports. `-PseudonymizationSalt` without
`-MinimizePersonalData` as well as salts under 16 bytes are rejected before any
tenant access. The minimization preserves the structure of all arrays,
including empty and single-element ones; before publication, the exporter checks the
required arrays of the snapshot. Nevertheless, the snapshot remains a security record that must be
handled in a controlled way: roles, groups, tenant metadata and
organizational structures can still be confidential.

## What the collector reads

| Collection | Read-only endpoint |
| --- | --- |
| `defenderRoleDefinitions` | `GET /beta/roleManagement/defender/roleDefinitions` |
| `defenderRoleAssignments` | `GET /beta/roleManagement/defender/roleAssignments` |
| `defenderCustomAppScopes` | `GET /beta/roleManagement/defender/customAppScopes` (according to Microsoft only in the global service) |
| `principals` | `POST /v1.0/directoryObjects/getByIds`, batches of up to 1,000 IDs; missing IDs are additionally queried typed for users, groups and service identities, and IDs still not found once more as `directoryObjectPartnerReference` (objects of a partner organization, CSP/GDAP); objects in the response that were not requested are discarded (`graph.principal-unrequested`); also contains principals from Entra/PIM assignments and the access groups from `-DeviceGroupCsv` |
| `groupMemberships` | optional `GET /v1.0/groups/{id}/transitiveMembers` |
| `entraRoleDefinitions` | optional (`-IncludeEntraRoles`/`-IncludePim`) `GET /v1.0/roleManagement/directory/roleDefinitions` |
| `entraRoleAssignments` | optional (`-IncludeEntraRoles`) `GET /v1.0/roleManagement/directory/roleAssignments?$expand=roleDefinition` |
| `pimActiveInstances` | optional (`-IncludePim`) `GET /v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$expand=roleDefinition` |
| `pimEligibleInstances` | optional (`-IncludePim`) `GET /v1.0/roleManagement/directory/roleEligibilityScheduleInstances?$expand=roleDefinition` |
| `devices` | optional (`-IncludeMdeMachines`) `GET https://api.security.microsoft.com/api/machines` with a token for `https://api.securitycenter.microsoft.com` |
| `deviceGroupObservations` | optional: aggregation from `devices` (`rbacGroupId`/`rbacGroupName`) or `-DeviceGroupCsv` portal evidence |

In the app's attestation contract, the Entra and PIM collections share no common endpoint prefix. The collector therefore produces its own source per collection with exactly the collection endpoint (`entra-role-definitions`, `entra-role-assignments`, `pim-active-instances`, `pim-eligible-instances`, `mde-machines`); only this keeps the sources authority-capable.

The `roleDefinition` expansion is an additional safeguard. It returns the definition belonging to an assignment directly, in case the general definition list does not contain it or contains it under a different tenant-specific ID. On import, `id` and `templateId` are checked as equal stable references. The general Entra role catalog is kept in the snapshot as a source record. The application activates from it only roles with a direct, active or eligible assignment. Unassigned catalog roles therefore produce neither nodes in the production effect model nor migration tasks.

`-MinimizePersonalData` additionally records `computerDnsName` for MDE devices (deterministic `device-…` pseudonym) and removes `ipAddresses`, `macAddress`, `lastIpAddress`, `lastExternalIpAddress` and `vmMetadata`. Names of directory devices and of managed identities become the same kind of pseudonym, because the managed identity of an Azure virtual machine has the name of the machine. Organizational contacts are treated like persons. The `tags` of service principals and the `mailNickname` of groups are removed. Further device-related fields are kept, including the free text in `machineTags`. Other free text is kept as well: names and descriptions of groups, roles, assignments, scopes and applications, and all columns of the portal CSV. A group name such as “Anna Mueller Team” therefore stays readable. Even when minimized, the snapshot remains a record that must be handled in a controlled way.

**Service principals keep a fixed field list**, with and without `-MinimizePersonalData`: `@odata.type`, `id`, `appId`, `displayName`, `servicePrincipalType`, `accountEnabled`, `appOwnerOrganizationId` and `tags`. This applies to assignment targets and to group members, and it is the documented exception to the rule that unknown source fields are preserved. Microsoft Graph also returns credential metadata, Azure resource paths and free text with a service principal, which no analysis needs. The collection service keeps the same fields. The first snapshot after an update from version 0.5.0 or older therefore shows changed raw data for service principals.

All collection responses follow `@odata.nextLink` without changing the cloud origin,
the API version or the endpoint path. `request-id` is logged
deduplicated per source run.

The `getByIds` request body is serialized into canonical JSON before sending. This keeps GUIDs real JSON strings, and PowerShell properties such as `Chars` or `PSParameterizedProperty` cannot get into the request recursively. Missing assignment targets are classified as `graph.principal-not-found` only after Graph has returned a successful check call. On a failed call, the exporter uses `graph.principal-unchecked`; a systemic outage additionally receives `graph.principal-resolution-systemic-failure`. The partner check is an addition: if Graph rejects it, the ID stays `graph.principal-not-found`, and message and console say that this check was not possible.

For Defender role definitions, the collector removes empty or repeated
values from `allowedResourceActions` and `excludedResourceActions` before the
snapshot is hashed. The corrections appear in the affected payload under
`_defenderRbacCollector.repairs`; the console names only roles in which something
was actually removed. Unknown Graph fields are kept completely
in the respective `payload`. The content hash uses exactly the app contract:

1. Remove `contentHash` from the snapshot.
2. Form `{ "context": "defender-rbac-tenant-snapshot-content-v1", "snapshot": ... }`.
3. Canonicalize according to RFC 8785. Only control characters (U+0000 to U+001F), the quotation mark and the backslash are escaped; every other character is written unchanged as UTF-8. Versions 0.4.0 and 0.4.1 also escaped, for example, no-break spaces and emoji, so the application rejects their files with `content-hash.mismatch`; export such data states again. Property names such as `Keys`, `Values` or `Count` are treated like any other name.
4. Write SHA-256 as `sha256:<64 lowercase hex>`.
5. Canonicalize numbers with the ECMAScript limits required by RFC 8785. In particular, `1e-6` is output in decimal and `1e21` in exponential notation.
6. First write the whole file as a temporary UTF-8 file without BOM, read it back and check the content hash.
7. Create the temporary file exclusively on all platforms, secure it with
   `Flush(true)` and publish it atomically only after the successful content check. On POSIX, it is
   restricted to `0600` at creation; the mode is checked before and after the
   rename. Newly created directory entries are synchronized from the outside in, and the
   target directory handle held across the rename must pass a directory fsync before the success message. On Linux, the exporter selects the
   `O_DIRECTORY` value valid for the process architecture (x64 and other
   asm-generic architectures on the one hand, arm, arm64 and ppc64le on the other);
   an unverified architecture is rejected. If this last
   step fails, the function reports no success, even though the completely
   written target path may already be visible. On Windows, the
   inherited ACLs of the target directory apply; file flush and atomic move are
   present, but namespace power-loss durability and ACL protection remain explicitly best effort for lack of
   portable confirmation.

**Size in the application:** the exporter can write larger files than the application reads. The data import accepts at most 32 MB per file, 1,000,000 data values and 20,000 assignment targets and group members. Group members need the most space; `-AnalysisProfile Core` leaves them out, and `-IncludeEntraRoles` and `-IncludePim` add the other data of the default profile. After the export, the exporter warns if the file exceeds these limits or comes close to them.

**Version of the scripts:** `producer.release` names the version of the scripts that created the file, for example `0.5.1`. Up to version 0.4.1, it always contained `1.0.0`.

The six import dimensions **Schema**, **Semantics**, **Integrity**, **Completeness**, **Deletion authority** and **Freshness** can thus be assessed independently. An unsigned file import can pass schema, semantics, integrity, completeness and freshness; deletion authority stays deliberately blocked without externally verified trust.

## Import into the Access Assurance Workbench

To only look at the tenant, choose **Refresh data state** on the **Current data state** card under **Data import and output** and select `snapshot.json`; editing mode is not needed. To use the data state as the starting point of a local model:

1. Open the application, for example with `npm run dev` at `http://127.0.0.1:8765/` or as the portable standalone file.
2. Choose **Edit** in the header to start editing mode.
3. Open **Data import and output**.
4. In the **Read file** card, select `snapshot.json`.
5. If **Prepare data import** appears, review the automatic corrections.
   For unknown principals and missing role definitions, decide between a
   reviewable placeholder, a local assignment or exclusion.
   Keep unknown actions without a business-side evidence record as raw data.
6. Choose **Create new local project from this file** if no remainder of the
   existing project is to be kept. For an additive
   adoption, choose **Add file to the existing local project**.
7. In the guided import review, check at least schema, semantics and integrity;
   do not interpret partial errors as confirmed tenant deletions.

The application first checks the unmodified original including the
content hash. Repairable duplicate set values are removed exclusively in a
derived working copy. Unresolvable principals remain visible as a
deliberate user decision. Parse errors, schema errors, an
invalid content hash and semantic errors that have not been approved still block the
import. A missing role definition alone does not block it:
the assignment is kept in a visible placeholder role, and its
permissions remain explicitly unknown until manually assigned.

The app assesses `capturedAt`/`publishedAt` against a 24-hour window. Therefore run the export immediately before a review.

## Evidencing technical actions for the mapping

The collector preserves the original `rolePermissions[].allowedResourceActions` of every built-in and custom role definition under `defenderRoleDefinitions[].payload`. This makes it possible to produce the tenant evidence required for the local action mapping without deriving permissions from display names or action fragments:

```powershell
$snapshot = Get-Content -Raw ./snapshot.json | ConvertFrom-Json -Depth 100
$actions = foreach ($role in @($snapshot.data.defenderRoleDefinitions)) {
  foreach ($permission in @($role.payload.rolePermissions)) {
    foreach ($resourceAction in @($permission.allowedResourceActions)) {
      [PSCustomObject]@{
        roleId = $role.payload.id
        roleName = $role.payload.displayName
        allowedResourceAction = $resourceAction
      }
    }
  }
}
$actions |
  Sort-Object roleId, allowedResourceAction -Unique |
  Export-Csv -NoTypeInformation -Encoding utf8NoBOM ./defender-role-actions.csv
```

`src/domain/graph-action-mapping.mjs` may subsequently be extended only on the basis of this raw data export. For each new row, tenant/run date, role ID, technical action string and the business-reviewed local target permission belong in the review evidence. Unevidenced or new actions remain `unknown` through the existing fail-closed contract. Mapping 3.0.0 contains the collective actions `microsoft.xdr/secops/securitydata/*/manage` and `microsoft.xdr/configuration/*/manage` as exact keys. The asterisk is not evaluated as a runtime pattern.

## Functional testing

### Unit, contract and end-to-end tests without a network

Run Pester 5.7.1:

```powershell
Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser
Invoke-Pester -Path ./tests/powershell -CI
```

The suite opens no network connection. It uses `fixtures/graph/*.json` and checks, among other things:

- envelope and wrapper;
- RFC 8785 canonicalization against the vectors in `fixtures/canonical-json/rfc8785-vectors.json`, which the Node.js suite checks as well, the ECMAScript number limits and property names such as `Keys`;
- empty and overlapping paging responses;
- 429, 503 and 504 with `Retry-After` (seconds and HTTP date) as well as the hard retry limit;
- the scope check of the device sign-in (superset of read-only scopes, abort on write scopes);
- source status `partial`, `forbidden`, `unavailable` and `failed`;
- logged normalization of duplicate and empty resource actions;
- UTF-8 without BOM and the architecture-dependent `O_DIRECTORY` value;
- a recursive regex scan that `-MinimizePersonalData` leaves no UPN/email patterns behind, including guest names and addresses at the end of a sentence, and preserves the array structure;
- the sign-in: accepted and rejected Microsoft addresses, rejected device code sign-ins and `-UseMgGraphSession` against a stand-in module;
- the help (`Get-Help`) and the parameter validation of the exporter;
- an **offline end-to-end run** of the unmodified exporter against a
  tenant mock (`tests/powershell/OfflineTenantFixture.ps1`,
  `tests/powershell/Invoke-OfflineExporterRun.ps1`): `Core`, `EffectiveAccess`,
  `Full` with device sign-in and BYOT, `-MinimizePersonalData`, comma and
  semicolon CSV, missing PIM license, 403 on required and optional sources,
  transient 503 responses, assignments without a directory object, partner
  objects, texts with invisible characters and emoji, relative paths, national cloud, write scope
  and exit codes. Every generated file must pass the dimensions `schema`, `semantics` and `integrity`
  with `node scripts/validate-import.mjs`; this requires
  Node.js with installed runtime dependencies.

The mock replaces only the HTTP dispatch through the hidden
test parameter `-TestHttpInvoker`, after cloud, method and URI have
passed the allowlist. The exporter explicitly reports this test mode on the
console; it is not intended for real tenants.

CI runs the suite on Windows Server 2025, Linux x64, Linux arm64 and
macOS with checksum-pinned PowerShell 7.4.16. macOS has its own workflow,
`macos.yml`, and is not a condition for a merge or a release, because GitHub does not always assign a macOS runner;
in that case, run the suite on a Mac before the release. The run over real HTTPS
exists on Linux only. Locally, without an installed PowerShell, a container with
PowerShell 7.4 or later, Pester 5.7.1 and Node.js is suitable.

### Manual browser contract test

1. Run the Pester contract test and, if needed, have the `exporter-contract-snapshot.json` generated there written from `$TestDrive` to a known path.
2. Open the app, choose **Edit** and select the file under **Data import and output**.
3. Expected: the import review opens. **Schema**, **Semantics** and **Integrity** show “passed”; there is no diagnostic from `schema` or `integrity`.
4. Expected: a deliberately damaged JSON as well as a schema-invalid snapshot open the same rejected review view with complete diagnostics.

The automated counterpart is in `tests/e2e/import-trust-and-scope-pagination.spec.mjs`: it imports the snapshot contract used by the Pester suite through the real browser interface and explicitly requires “Confirmed” for each of **Schema**, **Semantics** and **Authenticity and integrity**. The missing external signature remains separate from this and grants no deletion authority.

### Live acceptance in the test tenant

- [ ] Operator-owned public client app registered in the correct cloud; public client flows enabled, no write permission and no client secret added.
- [ ] Administrator consent granted for `RoleManagement.Read.Defender`, `Directory.Read.All` and `RoleManagement.Read.Directory`; for `Full` additionally `WindowsDefenderATP` > `Machine.Read`.
- [ ] Executing account holds the required Entra/Defender authorization.
- [ ] If device code flow is blocked: `-UseMgGraphSession` tested with a session that holds only the read scopes.
- [ ] `-WhatIfPermissions` succeeds; any additional read-only scopes reported were deliberately accepted.
- [ ] For `Full`/MDE, it was taken into account that `-WhatIfPermissions` does not perform the
      second MDE sign-in and does not check an MDE token; the
      actual MDE read call with a token for
      `https://api.securitycenter.microsoft.com` is part of the acceptance.
- [ ] Runtime with at most 500 directly/optionally transitively resolved principals is under five minutes.
- [ ] Console summary and JSON show `status:"complete"`, or a `partial` status is explained by a missing PIM license (cross-checked with `-ExcludePim`) or by the listed assignments without a directory object.
- [ ] `contentHash` is confirmed by `npm run validate:import -- snapshot.json --json` as `integrity.status:"pass"`.
- [ ] Import shows real roles under **Roles × permissions**.
- [ ] Any `_defenderRbacCollector.repairs` and unresolvable principals were reviewed from a business perspective.
- [ ] Under **Effective access**, at least one access path can be explained from a business perspective.
- [ ] `defender-role-actions.csv` was generated from the built-in roles and new mapping rows are individually evidenced from a business perspective.
- [ ] Without `-DeviceGroupCsv`, the documented portal gap was deliberately accepted.

## Limits

- `/beta/roleManagement/defender` is a changeable beta contract. The collector preserves unknown fields and technical actions, except for service principals, whose fields are limited to a fixed list. It cannot prevent API removal or permission changes.
- There is no public API path for Defender for Endpoint device group rules and ranks. CSV data is manual portal evidence and not API authority. Without it, the application shows these values as **Not in this data state**.
- Eligible members of a group managed with PIM for Groups are not read; they appear only while their membership is active.
- For lack of `customAppScopes`, national clouds deliver only incomplete snapshots; the MDE path is restricted to the global commercial cloud.
- A snapshot is not a signature. For deletion authority or evidentiary external handover, the separate signature and trust contracts of the app apply.
- `Directory.Read.All` is a far-reaching read scope. Use it only in controlled admin contexts and review the administrator consent regularly. The script holds tokens only in process memory; after the process ends, there is no SDK context that would need to be disconnected separately. A session used with `-UseMgGraphSession` belongs to you; end it with `Disconnect-MgGraph`.

## Source state 2026-09-27

- [OAuth 2.0 Device Authorization Grant](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-device-code)
- [Register a desktop/public client app](https://learn.microsoft.com/entra/identity-platform/scenario-desktop-app-registration)
- [Microsoft identity platform access tokens](https://learn.microsoft.com/entra/identity-platform/access-tokens)
- [Conditional Access: authentication flows](https://learn.microsoft.com/entra/identity/conditional-access/concept-authentication-flows) (reviewed 2026-12-22)
- [Microsoft Graph PowerShell authentication commands](https://learn.microsoft.com/powershell/microsoftgraph/authentication-commands) (reviewed 2026-12-22)
- [Microsoft Graph national cloud deployments](https://learn.microsoft.com/graph/deployments)
- [Microsoft Graph throttling](https://learn.microsoft.com/graph/throttling)
- [Microsoft Graph permissions reference – RoleManagement.Read.Defender](https://learn.microsoft.com/graph/permissions-reference#rolemanagementreaddefender)
- [List customAppScopes (availability per cloud)](https://learn.microsoft.com/graph/api/unifiedrbacapplicationmultiple-list-customappscopes?view=graph-rest-beta)
- [directoryObject: getByIds](https://learn.microsoft.com/graph/api/directoryobject-getbyids?view=graph-rest-1.0)
- [List group transitive members](https://learn.microsoft.com/graph/api/group-list-transitivemembers?view=graph-rest-1.0)
- [List role assignments](https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignments?view=graph-rest-1.0)
- [List role assignment schedule instances](https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignmentscheduleinstances?view=graph-rest-1.0)
- [Defender for Endpoint: access in user context (token resource `https://api.securitycenter.microsoft.com`)](https://learn.microsoft.com/defender-endpoint/api/exposed-apis-create-app-nativeapp)
- [Defender for Endpoint: access in application context](https://learn.microsoft.com/defender-endpoint/api/exposed-apis-create-app-webapp)
- [Defender for Endpoint: List machines](https://learn.microsoft.com/defender-endpoint/api/get-machines)
- [Defender for Endpoint: device groups](https://learn.microsoft.com/defender-endpoint/machine-groups)
- [Microsoft Defender unified RBAC](https://learn.microsoft.com/defender-xdr/manage-rbac)
- [Defender unified RBAC permissions](https://learn.microsoft.com/defender-xdr/custom-permissions-details)

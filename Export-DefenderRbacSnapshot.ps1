#requires -Version 7.4

<#
.SYNOPSIS
Exports a read-only Microsoft Defender XDR Unified RBAC tenant snapshot.

.DESCRIPTION
Reads Defender XDR Unified RBAC role definitions, role assignments and custom
app scopes from Microsoft Graph beta, resolves the assigned directory
principals and writes the schema 1.0.0 tenant snapshot that the Defender XDR
access assurance workbench imports. Depending on the analysis profile, the
export adds Microsoft Entra roles, PIM schedule instances, transitive group
members and the Microsoft Defender for Endpoint (MDE) machine inventory.

The script sends only allowlisted read requests: GET requests plus the
read-only POST /v1.0/directoryObjects/getByIds. It never requests or performs
tenant writes, never follows redirects and never parses unverified token
claims. With -UseMgGraphSession, Microsoft's own module sends these requests;
see that parameter for the differences.

After successful authentication, every collection phase has one fail-closed
budget across all Graph, MDE and local CSV sources: at most 5,000 dispatched
tenant requests, 64 MiB of admitted input bytes, 100,000 received entities and
900 seconds. Canonical output is limited to 128 MiB before publication.
Device-code exports are shortened further to the OAuth expires_in window minus
a two-minute safety margin. Existing per-request limits (60 seconds, 64 MiB
body, 64 KiB headers) and per-collection limits remain active. HTTP 429, 503
and 504 as well as connection failures are retried up to five times; the
Retry-After header (seconds or HTTP date) is honored as long as the remaining
budget permits it.

An assigned principal that Microsoft Graph does not know, typically a deleted
object, does not stop the export. The assignment is kept, the principal is
listed on the console and the snapshot is marked partial. The same applies to a
group with hidden membership for which Microsoft Graph returns no members.

Without -AllowPartial, exceeding any limit prevents publication. With
-AllowPartial, the result remains explicitly partial and non-authoritative.

Exit codes: 0 when the snapshot was written or -WhatIfPermissions passed,
1 when the export failed. A failed export writes no snapshot file.

Microsoft references used for this collector contract:
- https://learn.microsoft.com/entra/identity-platform/v2-oauth2-device-code
- https://learn.microsoft.com/entra/identity-platform/scenario-desktop-app-registration
- https://learn.microsoft.com/entra/identity-platform/access-tokens
- https://learn.microsoft.com/entra/identity/conditional-access/concept-authentication-flows
- https://learn.microsoft.com/powershell/microsoftgraph/authentication-commands
- https://learn.microsoft.com/graph/deployments
- https://learn.microsoft.com/graph/throttling
- https://learn.microsoft.com/graph/permissions-reference#rolemanagementreaddefender
- https://learn.microsoft.com/graph/api/unifiedrbacapplicationmultiple-list-customappscopes?view=graph-rest-beta
- https://learn.microsoft.com/graph/api/directoryobject-getbyids?view=graph-rest-1.0
- https://learn.microsoft.com/graph/api/group-list-transitivemembers?view=graph-rest-1.0
- https://learn.microsoft.com/graph/api/rbacapplication-list-roledefinitions?view=graph-rest-1.0
- https://learn.microsoft.com/graph/api/rbacapplication-list-roleassignmentscheduleinstances?view=graph-rest-1.0
- https://learn.microsoft.com/defender-endpoint/api/exposed-apis-create-app-nativeapp
- https://learn.microsoft.com/defender-endpoint/api/get-machines
- https://learn.microsoft.com/defender-endpoint/machine-groups

.PARAMETER TenantId
The Microsoft Entra tenant ID. Authentication and the first Graph probe are
both bound to this exact tenant. The empty GUID is rejected. This is the only
parameter that may be passed by position.

.PARAMETER OutFile
Output path. A relative path is resolved against the current PowerShell
location. Defaults to defender-rbac-snapshot-<tenant>-<yyyyMMdd-HHmm>.json in
the current location. The exporter checks before the sign-in that the file can
be written. An existing file is replaced only after a successful export.

.PARAMETER AnalysisProfile
Core reads Defender roles and the directly referenced principals.
EffectiveAccess, the default, also reads Entra roles, PIM and transitive group
memberships. Full additionally reads the MDE machine inventory. Individual
Include switches can still extend a profile.

.PARAMETER ExcludePim
Removes the PIM schedule instances from EffectiveAccess or Full. Use it in
tenants without a Microsoft Entra ID P2 or Microsoft Entra ID Governance
license to obtain a complete snapshot without PIM. Cannot be combined with
-IncludePim.

.PARAMETER MinimizePersonalData
Recursively pseudonymizes UPN and email values, shortens the names of users and
organizational contacts, pseudonymizes the names of devices (MDE host names and
directory devices) and removes the IP and MAC addresses of MDE devices.

.PARAMETER PseudonymizationSalt
Optional secret salt for reproducible HMAC pseudonyms when
-MinimizePersonalData is active. It must contain at least 16 bytes. Store the
salt separately from exported snapshots. Without a salt, the exporter uses an
unsalted deterministic pseudonym format, whose pseudonyms can be linked
across snapshots.

.PARAMETER IncludeGroupMembers
Reads transitive members for assigned group principals. Groups with hidden
membership additionally require the delegated scope Member.Read.Hidden. Without
it, Microsoft Graph can return an empty list instead of an error. The exporter
therefore records such a group as unknown, not as empty, and marks the snapshot
partial. Only current members are read; see -IncludePim for eligible members.

.PARAMETER IncludeEntraRoles
Reads Entra role definitions and role assignments (Graph v1.0). Requires the
RoleManagement.Read.Directory scope.

.PARAMETER IncludePim
Reads active and eligible PIM schedule instances (Graph v1.0) and, as their
reference target, always the Entra role definitions. Requires
RoleManagement.Read.Directory: it is mandatory for those role definitions and
per Microsoft documentation also covers the schedule instances, so the narrower
RoleAssignmentSchedule/RoleEligibilitySchedule scopes alone are not sufficient.
This covers Microsoft Entra directory roles only: eligible members of groups
that are enabled for PIM (PIM for Groups) are not read. They appear as group
members only while their membership is activated.
PIM needs a Microsoft Entra ID P2 or Microsoft Entra ID Governance license.
Without that license, an explicit -IncludePim run stops unless -AllowPartial is
set, while the implicit PIM part of EffectiveAccess or Full is recorded as
unavailable and yields an explicitly partial snapshot with a warning.

.PARAMETER IncludeMdeMachines
Reads the Defender for Endpoint machine inventory including rbacGroupId and
rbacGroupName and aggregates observed device groups. Requests go to
https://api.security.microsoft.com, but the MDE API expects tokens for the
resource https://api.securitycenter.microsoft.com (API WindowsDefenderATP).
With -GraphClientId the exporter performs a second device sign-in for the
delegated permission Machine.Read; with -UseMgGraphSession or -GraphAccessToken
supply -MdeAccessToken. Supported only for the global commercial cloud; Microsoft 365
GCC, GCC High and DoD tenants use separate MDE endpoints and are not supported.

.PARAMETER MdeAccessToken
Optional bearer token for the Defender for Endpoint API, passed as
SecureString. It must be issued for the resource
https://api.securitycenter.microsoft.com with the delegated permission
Machine.Read or the application permission Machine.Read.All; Microsoft rejects
a token for any other audience with HTTP 403. A delegated token returns only
the devices of the device groups that the signed-in account may view. A
failing MDE call never discards the already collected Graph evidence. The
source is recorded as incomplete; by default no file is written, while
-AllowPartial permits an explicitly non-authoritative recovery snapshot.

.PARAMETER GraphAccessToken
Expert/BYOT option: bearer token for the selected Microsoft Graph cloud, passed
as SecureString. The collector uses it only after the cloud and every request
URI have passed the fixed read-endpoint allowlist. It is never sent on
redirects. Its scopes cannot be verified before the RBAC reads succeed.

.PARAMETER GraphClientId
Recommended sign-in path: application (client) ID of an operator-owned
Microsoft Entra public-client app registration. Device-code authentication runs
directly against the documented Microsoft identity OAuth endpoints. The client
ID is configuration, not a secret; no shared project app registration is used.
For MDE without -MdeAccessToken, the same app also needs the delegated
WindowsDefenderATP permission Machine.Read.

.PARAMETER UseMgGraphSession
Sign-in path for organizations that block device code flow: reuses the current
session of Connect-MgGraph (module Microsoft.Graph.Authentication) in the same
PowerShell window. The session must belong to -TenantId and -GraphEnvironment;
otherwise the exporter stops before the first request and prints the matching
Connect-MgGraph command. It never opens, changes or closes the session and
never reads its access token.

The exporter hands only its allowlisted read requests to Invoke-MgGraphRequest;
the size, time and retry limits stay active. Two details are decided by the
module of Microsoft: it repeats throttled requests itself (these repetitions
count against the limits), and it follows a redirect before the exporter can
reject the answer. An answer from any other address is discarded.

Scopes that the session does not list and write-capable scopes only cause a
warning, because Microsoft Graph decides on every request and a shared session
often holds more scopes than this export needs. A session with read scopes only
is recommended. The session covers Microsoft Graph only: for
-IncludeMdeMachines or -AnalysisProfile Full, also supply -MdeAccessToken.

.PARAMETER GraphEnvironment
Cloud for both Microsoft identity and Graph. Global is the default and also
applies to Microsoft 365 GCC tenants. USGov, USGovDoD and China select their
documented national-cloud authority and Graph origins. Register the public
client in the same cloud as the tenant. Microsoft documents
/roleManagement/defender/customAppScopes as available only in the global
service, so these national clouds cannot produce a complete snapshot: the
export requires -AllowPartial there, while -WhatIfPermissions stays available.

.PARAMETER GraphSignInTimeoutSeconds
Maximum device sign-in window per sign-in. The effective deadline is also
bounded by the shorter expiry returned by Microsoft identity.

.PARAMETER DeviceGroupCsv
Optional manual portal evidence for Defender for Endpoint device groups from
Settings > Endpoints > Permissions > Device groups in the Microsoft Defender
portal. The file must be strict UTF-8 (with or without BOM) and may use a
comma, semicolon or tab as the delimiter; the delimiter is detected from the
header line. Recommended columns: id, name, rank, remediation, rules,
accessGroupIds, notes. accessGroupIds lists Microsoft Entra group object IDs
(GUIDs), and deviceIds lists MDE machine IDs. Separate multiple values in one
cell with a vertical bar (|); semicolons, commas and spaces are also accepted,
but a cell must be quoted if its separator is also the column delimiter. One
invalid row rejects the entire file. A relative path is resolved against the
current PowerShell location.

.PARAMETER WhatIfPermissions
Uses the selected Graph authentication path and reads only the minimal
organization probe to verify the tenant before reporting the requested scopes.
No RBAC business collection or output file is started. A supplied MDE token is
neither used nor verified, and the second MDE sign-in is not performed; only a
real Full/MDE collection can prove the MDE access.

.PARAMETER AllowPartial
Writes an explicitly partial, non-authoritative snapshot after source failures
that are not fatal. Without this switch, every incomplete source aborts before
a file is written. Findings about the tenant itself do not count as incomplete
reads and need no switch: assigned principals without a directory object and
groups with hidden membership and no returned members, which are both listed on
the console, and the implicit PIM part of EffectiveAccess or Full in a tenant
without the required license. The snapshot is then partial and
non-authoritative as well. An invalid
or expired Graph token (HTTP 401) and missing permissions or persistent
throttling on the required Defender RBAC and directory sources always abort.
With -AllowPartial, HTTP 403 or persistent throttling on an optional source
(Entra roles, PIM, group members) marks that source as forbidden or partial.

.PARAMETER TestHttpInvoker
Test seam for offline contract tests only. Receives each fully validated
HttpRequestMessage instead of the built-in HTTP handler, after every URI,
method and cloud check has passed. Never use it with production credentials.

.NOTES
Recommended one-time operator setup (no project-owned application and no code
change):

1. In the target tenant and cloud, register a single-tenant application and
   record its Application (client) ID.
2. Under Authentication > Advanced settings, enable "Allow public client
   flows". Device code flow does not use or require a client secret.
3. Configure only delegated permissions. Core needs the Microsoft Graph
   permissions RoleManagement.Read.Defender and Directory.Read.All.
   EffectiveAccess (the default) and Full additionally need
   RoleManagement.Read.Directory. Full without -MdeAccessToken also needs
   WindowsDefenderATP > Machine.Read (under APIs my organization uses). Do not
   add write permissions.
4. Grant administrator consent and pass the client ID through -GraphClientId.
   Every operator can therefore configure the same unmodified exporter.

Microsoft returns every scope previously consented for a resource, not only the
requested ones. The device flow therefore accepts the token only if every
required scope is present and every additional scope is provably read-only,
such as User.Read or openid; additional read-only scopes are listed on the
console. A consented write-capable scope stops the export before any tenant
collection. Microsoft Graph access tokens themselves remain opaque as required
by Microsoft; the collector does not parse unverified JWT claims. The
tenant-specific token authority and the subsequent /organization probe bind
the credential to the selected tenant before any RBAC business collection
starts.

Some organizations block device code flow through Conditional Access. In that
case sign in with Connect-MgGraph, which opens a browser or the Windows account
picker instead, and pass -UseMgGraphSession. Its delegated scopes need the same
administrator consent as an operator app; -ClientId of Connect-MgGraph selects
your own app registration. The expert -GraphAccessToken path accepts a token
obtained by another approved public-client flow. The same cloud-origin allowlist
and tenant probe apply to every path. Tokens are held only in process memory and
are never written to the snapshot or diagnostics.

.EXAMPLE
./Export-DefenderRbacSnapshot.ps1 -TenantId 11111111-1111-4111-8111-111111111111 -GraphClientId aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa -OutFile snapshot.json

Recommended default run (EffectiveAccess): device sign-in with the operator app,
Defender roles, Entra roles, PIM and transitive group members.

.EXAMPLE
./Export-DefenderRbacSnapshot.ps1 -TenantId 11111111-1111-4111-8111-111111111111 -GraphClientId aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa -WhatIfPermissions

Verifies sign-in, tenant binding and the returned scopes without reading RBAC
data or writing a file.

.EXAMPLE
Connect-MgGraph -TenantId 11111111-1111-4111-8111-111111111111 -Scopes RoleManagement.Read.Defender,Directory.Read.All,RoleManagement.Read.Directory -ContextScope Process
./Export-DefenderRbacSnapshot.ps1 -TenantId 11111111-1111-4111-8111-111111111111 -UseMgGraphSession -OutFile snapshot.json

Default run with an existing Microsoft Graph PowerShell session, for example
where Conditional Access blocks device code flow. Run both commands in the same
PowerShell window; -ContextScope Process keeps the sign-in out of the token
cache on disk.

.EXAMPLE
./Export-DefenderRbacSnapshot.ps1 -TenantId 11111111-1111-4111-8111-111111111111 -GraphClientId aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa -AnalysisProfile Core -OutFile snapshot-core.json

Deliberately reduced role run: Defender roles and directly referenced
principals only; needs RoleManagement.Read.Defender and Directory.Read.All.

.EXAMPLE
./Export-DefenderRbacSnapshot.ps1 -TenantId 11111111-1111-4111-8111-111111111111 -GraphClientId aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa -ExcludePim -OutFile snapshot.json

Complete EffectiveAccess snapshot without PIM for tenants without a Microsoft
Entra ID P2 or Microsoft Entra ID Governance license.

.EXAMPLE
./Export-DefenderRbacSnapshot.ps1 -TenantId 11111111-1111-4111-8111-111111111111 -GraphClientId aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa -AnalysisProfile Full -OutFile snapshot-full.json

Full run with two device sign-ins: Microsoft Graph first, then Defender for
Endpoint with the delegated permission Machine.Read of the same operator app.

.EXAMPLE
$graphToken = Read-Host -AsSecureString 'Microsoft Graph access token'
$mdeToken = Read-Host -AsSecureString 'Defender for Endpoint access token (resource https://api.securitycenter.microsoft.com)'
./Export-DefenderRbacSnapshot.ps1 -TenantId 11111111-1111-4111-8111-111111111111 -GraphAccessToken $graphToken -AnalysisProfile Full -MdeAccessToken $mdeToken -OutFile snapshot-full.json

Expert BYOT run with tokens obtained through an approved public-client flow.
The Graph token needs the delegated scopes of the selected profile; the MDE
token must be issued for https://api.securitycenter.microsoft.com with
Machine.Read or Machine.Read.All.

.EXAMPLE
./Export-DefenderRbacSnapshot.ps1 -TenantId 11111111-1111-4111-8111-111111111111 -GraphClientId aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa -DeviceGroupCsv ./device-groups.csv -OutFile snapshot.json

Adds portal evidence for device groups. Example CSV content:

id,name,rank,remediation,rules,accessGroupIds,notes
dg-tier0,Tier 0 systems,1,Semi - approval required for all folders,DeviceTag Equals Tier0,44444444-4444-4444-8444-444444444444|66666666-6666-4666-8666-666666666666,Checked in the portal

.EXAMPLE
./Export-DefenderRbacSnapshot.ps1 -TenantId 11111111-1111-4111-8111-111111111111 -GraphClientId aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa -AllowPartial -OutFile snapshot-partial.json

Deliberate recovery run: writes an explicitly partial, non-authoritative
snapshot after non-fatal source failures instead of aborting.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory, Position = 0)]
    [ValidateScript({ [guid]::TryParse($_, [ref] [guid]::Empty) }, ErrorMessage = "'{0}' is not a tenant ID. Use the tenant ID (a GUID such as 11111111-1111-4111-8111-111111111111), not a domain name. It is shown in the Microsoft Entra admin center under Entra ID > Overview.")]
    [string] $TenantId,

    [string] $OutFile,

    [ValidateSet('Core', 'EffectiveAccess', 'Full')]
    [string] $AnalysisProfile = 'EffectiveAccess',

    [switch] $ExcludePim,

    [switch] $MinimizePersonalData,

    [AllowNull()]
    [AllowEmptyCollection()]
    [byte[]] $PseudonymizationSalt = @(),

    [switch] $IncludeGroupMembers,

    [switch] $IncludeEntraRoles,

    [switch] $IncludePim,

    [switch] $IncludeMdeMachines,

    [ValidateSet('Global', 'USGov', 'USGovDoD', 'China')]
    [string] $GraphEnvironment = 'Global',

    [guid] $GraphClientId,

    [securestring] $GraphAccessToken,

    [switch] $UseMgGraphSession,

    [ValidateRange(60, 1800)]
    [int] $GraphSignInTimeoutSeconds = 900,

    [securestring] $MdeAccessToken,

    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf }, ErrorMessage = 'The device-group CSV "{0}" does not exist or is not a file.')]
    [string] $DeviceGroupCsv,

    [switch] $AllowPartial,

    [switch] $WhatIfPermissions,

    [Parameter(DontShow)]
    [AllowNull()]
    [scriptblock] $TestHttpInvoker
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$effectiveGraphAccessToken = $null
$effectiveMdeAccessToken = $null
$exportBudget = $null
$exportMaxElapsedSeconds = 900
$mdeMachinesUri = 'https://api.security.microsoft.com/api/machines'
$mdeTokenResource = 'https://api.securitycenter.microsoft.com'
$mgGraphSession = $null

$modulePath = Join-Path $PSScriptRoot 'src/powershell/DefenderRbacSnapshot.psm1'
try {
    Import-Module $modulePath -Force
}
catch {
    # Import-Module can wrap the PSSecurityException, so the category decides.
    if ($_.CategoryInfo.Category -ne [System.Management.Automation.ErrorCategory]::SecurityError) { throw }
    # Windows marks every file of a downloaded ZIP archive, also in subfolders.
    Write-Error -ErrorAction Continue -Message "Snapshot export failed: the PowerShell execution policy blocks a script file of this project. $($_.Exception.Message)"
    # Not part of the error text: PowerShell can wrap that in the middle of the command.
    Write-Host "Files from a downloaded ZIP archive are often blocked until you allow them. Run this command in the folder of this script ($PSScriptRoot) and repeat the export:"
    Write-Host '    Get-ChildItem -Recurse -Include *.ps1,*.psm1 | Unblock-File'
    exit 1
}

function Write-CollectorInfo {
    param(
        [Parameter(Mandatory)]
        [string] $Message
    )

    Write-Host "[Snapshot] $Message"
}

function Write-CollectorWarning {
    param(
        [Parameter(Mandatory)]
        [string] $Message
    )

    Write-Warning $Message
}

function Get-ExceptionStatusCode {
    param(
        [Parameter(Mandatory)]
        [System.Exception] $Exception
    )

    if ($Exception.Data.Contains('StatusCode')) {
        return [int] $Exception.Data['StatusCode']
    }
    return $null
}

function Test-FatalGraphException {
    param(
        [Parameter(Mandatory)]
        [System.Exception] $Exception
    )

    $statusCode = Get-ExceptionStatusCode -Exception $Exception
    if ($null -ne $statusCode) {
        return $statusCode -in @(401, 403, 429)
    }
    return $Exception.Data.Contains('FailureKind') -and [string] $Exception.Data['FailureKind'] -in @('serialization', 'transport')
}

function Test-AuthorizationGraphException {
    param(
        [Parameter(Mandatory)]
        [System.Exception] $Exception
    )

    return (Get-ExceptionStatusCode -Exception $Exception) -in @(401, 403, 429)
}

function Test-CollectionFailureIsFatal {
    # Required sources (Defender RBAC, organization and getByIds) cannot become
    # complete without authorization, so 401/403/429 always abort. Optional
    # sources abort on 401 only; with -AllowPartial their 403 or persistent
    # throttling is recorded as a forbidden or partial source instead.
    param(
        [Parameter(Mandatory)]
        [System.Exception] $Exception,

        [Parameter(Mandatory)]
        [ValidateSet('Required', 'Optional')]
        [string] $Criticality
    )

    $statusCode = Get-ExceptionStatusCode -Exception $Exception
    if ($statusCode -eq 401) {
        return $true
    }
    if ($statusCode -in @(403, 429)) {
        return $Criticality -eq 'Required' -or -not $AllowPartial
    }
    return (Test-FatalGraphException -Exception $Exception) -and -not $AllowPartial
}

function Test-RetryableCollectionException {
    param(
        [Parameter(Mandatory)]
        [System.Exception] $Exception
    )

    $statusCode = Get-ExceptionStatusCode -Exception $Exception
    if ($null -ne $statusCode) {
        return $statusCode -eq 429 -or ($statusCode -ge 500 -and $statusCode -le 599)
    }
    return [string] $Exception.Data['BoundaryKind'] -in @(
        'graph-http-failed',
        'graph-response-read-failed',
        'mde-http-failed',
        'mde-response-read-failed'
    )
}

function Test-ExportBudgetException {
    param(
        [Parameter(Mandatory)]
        [System.Exception] $Exception
    )

    return $Exception.Data.Contains('BoundaryKind') -and
        [string] $Exception.Data['BoundaryKind'] -match '^export-(request|byte|entity|time)-limit-exceeded$'
}

function Test-ToleratedPartnerCheckException {
    # A rejected token and an exhausted export budget affect the whole export.
    # An exception without a failure kind did not come from a request.
    param(
        [Parameter(Mandatory)]
        [System.Exception] $Exception
    )

    return $Exception.Data.Contains('FailureKind') -and
        (Get-ExceptionStatusCode -Exception $Exception) -ne 401 -and
        -not (Test-ExportBudgetException -Exception $Exception)
}

function Get-CollectionErrorCode {
    param(
        [Parameter(Mandatory)]
        [System.Exception] $Exception,

        [Parameter(Mandatory)]
        [string] $Fallback,

        [ValidateSet('graph', 'mde')]
        [string] $Prefix = 'graph'
    )

    $statusCode = Get-ExceptionStatusCode -Exception $Exception
    if ($null -ne $statusCode) {
        return "$Prefix.http-$statusCode"
    }
    if (Test-ExportBudgetException -Exception $Exception) {
        return "export.$([string] $Exception.Data['BoundaryKind'])"
    }
    return $Fallback
}

function Add-CollectionFailureToSource {
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Source,

        [Parameter(Mandatory)]
        [System.Exception] $Exception,

        [Parameter(Mandatory)]
        [string] $Fallback,

        [Parameter(Mandatory)]
        [string] $Message,

        [ValidateSet('graph', 'mde')]
        [string] $Prefix = 'graph'
    )

    Add-SnapshotSourceError `
        -Source $Source `
        -Code (Get-CollectionErrorCode -Exception $Exception -Fallback $Fallback -Prefix $Prefix) `
        -Message $Message `
        -Retryable (Test-RetryableCollectionException -Exception $Exception) | Out-Null
}

function Get-ProtectedPayload {
    param(
        [Parameter(Mandatory)]
        [object] $Payload
    )

    if ($MinimizePersonalData) {
        return Protect-SnapshotPersonalData -InputObject $Payload -PseudonymizationSalt $PseudonymizationSalt
    }
    return $Payload
}

function ConvertTo-ConsoleText {
    # Tenant-supplied text can carry terminal escape sequences, line breaks or
    # bidirectional overrides that would forge console output.
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $Text,

        [ValidateRange(4, 2000)]
        [int] $MaxLength = 120
    )

    $safeText = [regex]::Replace([string] $Text, '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]', '?')
    if ($safeText.Length -le $MaxLength) {
        return $safeText
    }
    $length = $MaxLength - 3
    if ([char]::IsHighSurrogate($safeText[$length - 1])) { $length -= 1 }
    return $safeText.Substring(0, $length) + '...'
}

function Get-AssignmentPrincipalIds {
    param(
        [AllowNull()]
        [object] $Payload
    )

    foreach ($principalId in @(Get-RecordPropertyValue -InputObject $Payload -Name 'principalIds')) {
        if (-not [string]::IsNullOrWhiteSpace([string] $principalId)) {
            [string] $principalId
        }
    }
    $singlePrincipalId = [string] (Get-RecordPropertyValue -InputObject $Payload -Name 'principalId')
    if (-not [string]::IsNullOrWhiteSpace($singlePrincipalId)) {
        $singlePrincipalId
    }
}

function ConvertTo-PrincipalKey {
    # Assignments may spell the same object ID differently (casing, braces).
    param(
        [Parameter(Mandatory)]
        [string] $Id
    )

    $parsedId = [guid]::Empty
    if ([guid]::TryParse($Id, [ref] $parsedId)) {
        return $parsedId.ToString()
    }
    return $Id
}

function Write-PrincipalFindingSummary {
    # Lists the principals without a directory object together with the
    # assignments and device-group access lists that reference them. All names
    # come from the collected payloads, which -MinimizePersonalData has already
    # pseudonymized.
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Findings,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Data,

        [AllowNull()]
        [string] $PartnerCheckFailureCode
    )

    $maximumPrincipals = 50
    $maximumAssignments = 10
    $assignmentLabels = [ordered]@{
        defenderRoleAssignments = 'Defender assignment'
        entraRoleAssignments = 'Entra assignment'
        pimActiveInstances = 'PIM active assignment'
        pimEligibleInstances = 'PIM eligible assignment'
    }
    $shownIds = @($Findings.Keys | Sort-Object | Select-Object -First $maximumPrincipals)
    $references = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($id in $shownIds) {
        $references[$id] = [System.Collections.Generic.List[string]]::new()
    }

    $roleNames = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($collection in @('defenderRoleDefinitions', 'entraRoleDefinitions')) {
        foreach ($definition in @($Data[$collection])) {
            $payload = Get-RecordPropertyValue -InputObject $definition -Name 'payload'
            $roleName = [string] (Get-RecordPropertyValue -InputObject $payload -Name 'displayName')
            foreach ($field in @('id', 'templateId')) {
                $roleId = [string] (Get-RecordPropertyValue -InputObject $payload -Name $field)
                if ($roleId -and $roleName) { [void] $roleNames.TryAdd($roleId, $roleName) }
            }
        }
    }

    foreach ($collection in $assignmentLabels.Keys) {
        foreach ($assignment in @($Data[$collection])) {
            $payload = Get-RecordPropertyValue -InputObject $assignment -Name 'payload'
            $line = $null
            foreach ($principalId in @(Get-AssignmentPrincipalIds -Payload $payload)) {
                $key = ConvertTo-PrincipalKey -Id $principalId
                if (-not $references.ContainsKey($key)) { continue }
                if ($null -eq $line) {
                    $assignmentName = [string] (Get-RecordPropertyValue -InputObject $payload -Name 'displayName')
                    $line = if ([string]::IsNullOrWhiteSpace($assignmentName)) {
                        "$($assignmentLabels[$collection]) $(ConvertTo-ConsoleText -Text (Get-RecordPropertyValue -InputObject $payload -Name 'id'))"
                    }
                    else {
                        '{0} "{1}"' -f $assignmentLabels[$collection], (ConvertTo-ConsoleText -Text $assignmentName)
                    }
                    $roleName = [string] (Get-RecordPropertyValue -InputObject (Get-RecordPropertyValue -InputObject $payload -Name 'roleDefinition') -Name 'displayName')
                    $roleId = [string] (Get-RecordPropertyValue -InputObject $payload -Name 'roleDefinitionId')
                    if (-not $roleName -and $roleNames.ContainsKey($roleId)) { $roleName = $roleNames[$roleId] }
                    if ($roleName) { $line += ', role "{0}"' -f (ConvertTo-ConsoleText -Text $roleName) }
                }
                if (-not $references[$key].Contains($line)) { $references[$key].Add($line) }
            }
        }
    }

    $inAssignment = @($references.Values | Where-Object { $_.Count -gt 0 }).Count -gt 0
    $inAccessList = $false
    foreach ($observation in @($Data['deviceGroupObservations'])) {
        $payload = Get-RecordPropertyValue -InputObject $observation -Name 'payload'
        foreach ($accessGroupId in @(Get-RecordPropertyValue -InputObject $payload -Name 'accessGroupIds' | Where-Object { $_ })) {
            if ($Findings.ContainsKey($accessGroupId)) { $inAccessList = $true }
            if (-not $references.ContainsKey($accessGroupId)) { continue }
            $groupName = @(@('name', 'displayName', 'id') | ForEach-Object { [string] (Get-RecordPropertyValue -InputObject $payload -Name $_) } | Where-Object { $_ })[0]
            $references[$accessGroupId].Add(('Device group "{0}", access list' -f (ConvertTo-ConsoleText -Text $groupName)))
        }
    }

    Write-Host ''
    $kind = if ($inAccessList) { 'referenced' } else { 'assigned' }
    $retained = if ($inAccessList) { 'assignment and access list' } else { 'assignment' }
    $subject = if ($Findings.Count -eq 1) { "1 $kind principal has" } else { "$($Findings.Count) $kind principals have" }
    Write-CollectorInfo -Message "$subject no directory object. Every $retained stays in the snapshot for review."
    foreach ($id in $shownIds) {
        $suffix = if ($Findings[$id] -eq 'graph.principal-id-invalid') { ' (not a valid object ID, not sent to Microsoft Graph)' } else { '' }
        Write-Host "  - $(ConvertTo-ConsoleText -Text $id)$suffix"
        $lines = @($references[$id] | Sort-Object)
        foreach ($line in @($lines | Select-Object -First $maximumAssignments)) {
            Write-Host "      $line"
        }
        if ($lines.Count -gt $maximumAssignments) {
            Write-Host "      ... and $($lines.Count - $maximumAssignments) more assignments"
        }
    }
    if ($Findings.Count -gt $maximumPrincipals) {
        Write-Host "  ... and $($Findings.Count - $maximumPrincipals) more; all are in sources[].errors of the file."
    }
    $remainder = @(if ($inAssignment -or -not $inAccessList) { 'assignment' }; if ($inAccessList) { 'access list entry' }) -join ' or '
    Write-Host "  Usually the object was deleted while its $remainder stayed; it is also possible that the account used for this export cannot see it."
    if ($PartnerCheckFailureCode) {
        Write-Host "  The additional check for partner-organization objects (CSP/GDAP) was not possible ($PartnerCheckFailureCode), so a listed principal can also belong to a partner."
    }
    if ($inAssignment) {
        Write-Host '  Such an assignment is a typical cleanup candidate. Verify it in the Microsoft Defender portal or the Microsoft Entra admin center before you remove it.'
    }
}

function New-GroupReadRequest {
    param(
        [Parameter(Mandatory)]
        [object] $Payload,

        [switch] $Nested
    )

    return [pscustomobject]@{
        Id = [string] (Get-RecordPropertyValue -InputObject $Payload -Name 'id')
        Name = [string] (Get-RecordPropertyValue -InputObject $Payload -Name 'displayName')
        HiddenMembership = [string] (Get-RecordPropertyValue -InputObject $Payload -Name 'visibility') -eq 'HiddenMembership'
        Nested = [bool] $Nested
    }
}

function Test-GroupPayload {
    param(
        [AllowNull()]
        [object] $Payload
    )

    return [string] (Get-RecordPropertyValue -InputObject $Payload -Name '@odata.type') -match '(?i)\.group$'
}

function Add-HiddenGroupFinding {
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Source,

        [Parameter(Mandatory)]
        [object] $Group
    )

    Add-SnapshotSourceError -Source $Source -Code 'graph.group-members-hidden' -Message "Group $($Group.Id) `"$($Group.Name)`" has hidden membership and Microsoft Graph returned no members. Without Member.Read.Hidden its members stay unknown, so no membership is recorded." | Out-Null
    $hiddenGroups.Add($Group)
}

function Write-HiddenGroupSummary {
    param(
        [Parameter(Mandatory)]
        [object[]] $Groups
    )

    $maximumGroups = 50
    Write-Host ''
    $subject = if ($Groups.Count -eq 1) { '1 group with hidden membership' } else { "$($Groups.Count) groups with hidden membership" }
    Write-CollectorInfo -Message "Microsoft Graph returned no members for $subject. The members are recorded as unknown, not as empty."
    foreach ($group in @($Groups | Select-Object -First $maximumGroups)) {
        Write-Host "  - $($group.Id) `"$(ConvertTo-ConsoleText -Text $group.Name)`""
    }
    if ($Groups.Count -gt $maximumGroups) {
        Write-Host "  ... and $($Groups.Count - $maximumGroups) more; all are in sources[].errors of the file."
    }
    Write-Host '  Without the permission Member.Read.Hidden, Microsoft Graph can return an empty list for such a group instead of an error.'
    Write-Host '  Grant Member.Read.Hidden and repeat the export. If it is already granted, the group really has no members.'
}

function Write-BlockingSourceErrors {
    param(
        [Parameter(Mandatory)]
        [object[]] $BlockingSources
    )

    $maximumMessagesPerCode = 5
    Write-CollectorInfo -Message 'These errors prevent the export:'
    foreach ($blocking in $BlockingSources) {
        foreach ($group in @($blocking.Errors | Group-Object -Property { $_.code })) {
            $messages = @($group.Group | ForEach-Object { [string] $_.message } | Select-Object -Unique)
            foreach ($message in @($messages | Select-Object -First $maximumMessagesPerCode)) {
                Write-Host "  $($blocking.Id), $($group.Name): $(ConvertTo-ConsoleText -Text (Get-ProtectedPayload -Payload $message) -MaxLength 500)"
            }
            if ($messages.Count -gt $maximumMessagesPerCode) {
                Write-Host "  $($blocking.Id), $($group.Name): ... and $($messages.Count - $maximumMessagesPerCode) more"
            }
        }
    }
}

function Assert-ExportProcessingTime {
    param(
        [Parameter(Mandatory)]
        [long] $Index,

        [Parameter(Mandatory)]
        [string] $Uri
    )

    if (($Index % 256L) -eq 0L) {
        Assert-SnapshotExportBudgetTime -Budget $exportBudget -Uri $Uri
    }
}

function Get-TokenExportWindowSeconds {
    param(
        [Parameter(Mandatory)]
        [DateTimeOffset] $ExpiresAt
    )

    return [int] [Math]::Floor(($ExpiresAt - [DateTimeOffset]::UtcNow).TotalSeconds) - 120
}

function Read-GraphCollectionIntoSource {
    # Shared per-collection fetch pattern: page the URI, book pages/retries and
    # duplicates into the source, wrap every payload with an id into an entity.
    # Criticality decides whether authorization failures abort the export:
    # Required always escalates, Optional only on 401 or without
    # -AllowPartial, and Isolated (the separately authenticated MDE source)
    # never, so it cannot discard the already collected Graph evidence.
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Source,

        [Parameter(Mandatory)]
        [string] $Collection,

        [Parameter(Mandatory)]
        [string] $Uri,

        [Parameter(Mandatory)]
        [string] $SourceKind,

        [scriptblock] $RequestInvoker,

        [ValidateSet('Required', 'Optional', 'Isolated')]
        [string] $Criticality = 'Required',

        [ValidateSet('graph', 'mde')]
        [string] $ErrorPrefix = 'graph',

        # Microsoft documents the endpoint as unavailable in the selected
        # cloud; an HTTP status other than 401 is recorded as unavailable.
        [switch] $UnavailableInCloud
    )

    try {
        $effectiveRequestInvoker = if ($RequestInvoker) { $RequestInvoker } else { $graphRequestInvoker }
        $result = Invoke-GraphCollection -Uri $Uri -RequestInvoker $effectiveRequestInvoker -ExportBudget $exportBudget
        Add-GraphResultToSource -Source $Source -Result $result -CollectionName $Collection
        $transformationIndex = 0L
        foreach ($payload in @($result.Items)) {
            Assert-ExportProcessingTime -Index $transformationIndex -Uri $Uri
            $transformationIndex += 1L
            $id = [string] (Get-RecordPropertyValue -InputObject $payload -Name 'id')
            if ([string]::IsNullOrWhiteSpace($id)) {
                Add-SnapshotSourceError -Source $Source -Code "$ErrorPrefix.entity-id-missing" -Message "$Collection returned an object without id; it was omitted." | Out-Null
                continue
            }
            $normalizedPayload = $payload
            if ($Collection -eq 'defenderRoleDefinitions') {
                $normalizedPayload = ConvertTo-NormalizedDefenderRoleDefinition -Payload $payload
                $normalization = Get-RecordPropertyValue -InputObject $normalizedPayload -Name '_defenderRbacCollector'
                $repairCount = if ($null -eq $normalization) {
                    0
                }
                else {
                    @(Get-RecordPropertyValue -InputObject $normalization -Name 'repairs' | Where-Object { $null -ne $_ }).Count
                }
                if ($repairCount -gt 0) {
                    Write-CollectorInfo `
                        -Message "$repairCount duplicate or empty resource actions were removed from role $id and recorded under _defenderRbacCollector.repairs."
                }
            }
            $data[$Collection].Add(
                (New-SnapshotEntity -SourceId $id -SourceKind $SourceKind -CapturedAt ([datetime]::UtcNow) -Payload (Get-ProtectedPayload -Payload $normalizedPayload))
            )
        }
    }
    catch {
        $exception = $_.Exception
        if ($exception.Data.Contains('LicenseRequired') -and $exception.Data['LicenseRequired'] -eq $true) {
            Add-SnapshotSourceError -Source $Source -Code 'graph.pim-license-required' -Message "${Collection}: $($exception.Message)" | Out-Null
            return
        }
        $statusCode = Get-ExceptionStatusCode -Exception $exception
        if ($UnavailableInCloud -and $null -ne $statusCode -and $statusCode -ne 401) {
            Add-SnapshotSourceError `
                -Source $Source `
                -Code 'graph.endpoint-unavailable-in-cloud' `
                -Message "${Collection}: Microsoft documents this endpoint as unavailable in cloud $GraphEnvironment." | Out-Null
            return
        }
        if ($Criticality -ne 'Isolated' -and (Test-CollectionFailureIsFatal -Exception $exception -Criticality $Criticality)) {
            throw
        }
        Add-CollectionFailureToSource `
            -Source $Source `
            -Exception $exception `
            -Fallback "$ErrorPrefix.collection-failed" `
            -Message "${Collection}: $($exception.Message)" `
            -Prefix $ErrorPrefix
    }
}

try {
    $TenantId = ([guid] $TenantId).ToString()
    if ([guid] $TenantId -eq [guid]::Empty) {
        throw [System.ArgumentException]::new('-TenantId must be the ID of a Microsoft Entra tenant, not the empty GUID.')
    }
    $pseudonymizationSaltLength = @($PseudonymizationSalt).Count
    if ($pseudonymizationSaltLength -gt 0 -and -not $MinimizePersonalData) {
        throw [System.ArgumentException]::new('-PseudonymizationSalt may only be used together with -MinimizePersonalData.')
    }
    if ($pseudonymizationSaltLength -gt 0 -and $pseudonymizationSaltLength -lt 16) {
        throw [System.ArgumentException]::new('Pseudonymization salt must contain at least 16 bytes when supplied.')
    }
    if ($ExcludePim -and $IncludePim) {
        throw [System.ArgumentException]::new('-ExcludePim and -IncludePim contradict each other; choose one.')
    }
    $pimRequestedExplicitly = [bool] $IncludePim
    if ($AnalysisProfile -in @('EffectiveAccess', 'Full')) {
        $IncludeGroupMembers = $true
        $IncludeEntraRoles = $true
        if (-not $ExcludePim) {
            $IncludePim = $true
        }
    }
    if ($AnalysisProfile -eq 'Full') {
        $IncludeMdeMachines = $true
    }

    $graphClientIdSupplied = $PSBoundParameters.ContainsKey('GraphClientId')
    if ($graphClientIdSupplied -and $GraphClientId -eq [guid]::Empty) {
        throw [System.ArgumentException]::new('-GraphClientId must be the application (client) ID of the operator app, not the empty GUID.')
    }
    $hasGraphClientId = $graphClientIdSupplied
    $authenticationPathCount = @(@($hasGraphClientId, [bool] $GraphAccessToken, [bool] $UseMgGraphSession) | Where-Object { $_ }).Count
    if ($authenticationPathCount -gt 1) {
        throw [System.ArgumentException]::new('Choose exactly one Microsoft Graph authentication path: -GraphClientId for device sign-in (recommended), -UseMgGraphSession for an existing Connect-MgGraph session or -GraphAccessToken for an expert BYOT token.')
    }
    if ($authenticationPathCount -eq 0) {
        throw [System.ArgumentException]::new('Microsoft Graph authentication is required. Supply the operator-owned public-client ID with -GraphClientId (recommended; no secret), reuse an existing Connect-MgGraph session with -UseMgGraphSession, or pass an existing SecureString token with -GraphAccessToken (expert BYOT).')
    }

    $mdeAuthenticationMode = $null
    if ($IncludeMdeMachines) {
        if ($GraphEnvironment -ne 'Global') {
            throw [System.InvalidOperationException]::new('The MDE machine collector is bound to the global commercial endpoint api.security.microsoft.com and is not enabled for national clouds. Use Core or EffectiveAccess for this cloud.')
        }
        if ($MdeAccessToken) {
            $mdeAuthenticationMode = 'access-token-byot'
        }
        elseif ($hasGraphClientId) {
            $mdeAuthenticationMode = 'device-code'
        }
        elseif ($UseMgGraphSession) {
            throw [System.ArgumentException]::new("The Microsoft Graph PowerShell session cannot supply a Defender for Endpoint token. For -IncludeMdeMachines and -AnalysisProfile Full, also supply -MdeAccessToken (resource $mdeTokenResource), or use -AnalysisProfile EffectiveAccess for an export without the machine inventory.")
        }
        else {
            throw [System.ArgumentException]::new("-IncludeMdeMachines and -AnalysisProfile Full need a Defender for Endpoint token for the resource $mdeTokenResource. Use -GraphClientId for a second device sign-in (delegated Machine.Read) or supply -MdeAccessToken.")
        }
    }
    elseif ($MdeAccessToken) {
        Write-CollectorWarning -Message '-MdeAccessToken is ignored because neither -IncludeMdeMachines nor -AnalysisProfile Full is selected.'
    }

    if ($GraphEnvironment -ne 'Global' -and -not $AllowPartial -and -not $WhatIfPermissions) {
        throw [System.InvalidOperationException]::new("Microsoft documents GET /roleManagement/defender/customAppScopes as unavailable in cloud $GraphEnvironment. defenderCustomAppScopes is a required collection, so no complete snapshot can be produced there. Repeat with -AllowPartial to create an explicitly non-authoritative snapshot, or use -WhatIfPermissions to verify only the sign-in.")
    }

    if ($DeviceGroupCsv) {
        $resolvedCsv = Resolve-Path -LiteralPath $DeviceGroupCsv
        if (-not [string]::Equals($resolvedCsv.Provider.Name, 'FileSystem', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw [System.ArgumentException]::new('-DeviceGroupCsv must refer to a file in the file system.')
        }
        $DeviceGroupCsv = $resolvedCsv.ProviderPath
    }
    if (-not [string]::IsNullOrWhiteSpace($OutFile)) {
        # Resolve against the PowerShell location; .NET would use the process
        # working directory, which Set-Location does not change.
        $OutFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
    }
    else {
        $stamp = Get-Date -Format 'yyyyMMdd-HHmm'
        $OutFile = Join-Path (Get-Location).ProviderPath "defender-rbac-snapshot-$($TenantId.ToString())-$stamp.json"
    }
    if (-not $WhatIfPermissions -and (Assert-SnapshotOutputPath -Path $OutFile)) {
        Write-CollectorInfo -Message "The file $OutFile already exists. A successful export replaces it."
    }

    $httpInvokerParameters = @{}
    if ($null -ne $TestHttpInvoker) {
        $httpInvokerParameters['HttpInvoker'] = $TestHttpInvoker
        Write-CollectorWarning -Message 'Test mode: every HTTP request is routed through -TestHttpInvoker instead of the built-in transport. Use it for offline contract tests only.'
    }

    $requiredScopes = [System.Collections.Generic.List[string]]::new()
    $requiredScopes.Add('RoleManagement.Read.Defender')
    $requiredScopes.Add('Directory.Read.All')
    if ($IncludeEntraRoles -or $IncludePim) {
        $requiredScopes.Add('RoleManagement.Read.Directory')
    }
    $graphEndpoint = Get-SnapshotGraphEndpoint -Environment $GraphEnvironment
    $graphAuthenticationMode = 'access-token-byot'
    $graphTokenExpiresAt = $null
    $additionalGraphScopes = @()
    if ($hasGraphClientId) {
        Write-CollectorInfo -Message "Preparing device sign-in for tenant $TenantId in cloud $GraphEnvironment."
        $deviceAuthentication = Get-SnapshotGraphDeviceCodeToken `
            -TenantId $TenantId `
            -ClientId $GraphClientId `
            -Environment $GraphEnvironment `
            -RequiredScopes $requiredScopes.ToArray() `
            -SignInTimeoutSeconds $GraphSignInTimeoutSeconds `
            @httpInvokerParameters
        $effectiveGraphAccessToken = $deviceAuthentication.AccessToken
        $graphTokenExpiresAt = [DateTimeOffset] $deviceAuthentication.ExpiresAt
        $additionalGraphScopes = @($deviceAuthentication.AdditionalScopes)
        $deviceAuthentication = $null
        if ((Get-TokenExportWindowSeconds -ExpiresAt $graphTokenExpiresAt) -lt 60) {
            throw [System.InvalidOperationException]::new('The device-code access token does not leave a safe export window. No tenant collection was started.')
        }
        $graphAuthenticationMode = 'device-code'
        if ($additionalGraphScopes.Count -gt 0) {
            Write-CollectorInfo `
                -Message "Microsoft additionally returned the read-only scopes $($additionalGraphScopes -join ', '). The exporter does not use them."
        }
    }
    elseif ($UseMgGraphSession) {
        $mgGraphSession = Get-SnapshotMgGraphSession -TenantId $TenantId -Environment $GraphEnvironment -RequiredScopes $requiredScopes.ToArray()
        $graphAuthenticationMode = 'mg-graph-session'
        Write-CollectorInfo -Message "Using the existing Microsoft Graph PowerShell session for tenant $TenantId in cloud $GraphEnvironment (module version $($mgGraphSession.ModuleVersion))."
        if (-not $mgGraphSession.ScopesReported) {
            Write-CollectorWarning -Message "The Microsoft Graph PowerShell session reports no scopes, so they cannot be checked in advance. This export needs $($requiredScopes -join ', ')."
        }
        elseif ($mgGraphSession.MissingScopes.Count -gt 0) {
            Write-CollectorWarning -Message "The Microsoft Graph PowerShell session does not list the scopes $($mgGraphSession.MissingScopes -join ', '). Microsoft Graph decides on every request; if it denies access, sign in with: $($mgGraphSession.ConnectCommand)"
        }
        if ($mgGraphSession.WriteCapableScopes.Count -gt 0) {
            $shownScopes = @($mgGraphSession.WriteCapableScopes | Select-Object -First 10 | ForEach-Object { ConvertTo-ConsoleText -Text $_ }) -join ', '
            if ($mgGraphSession.WriteCapableScopes.Count -gt 10) {
                $shownScopes += " and $($mgGraphSession.WriteCapableScopes.Count - 10) more"
            }
            Write-CollectorWarning -Message "The Microsoft Graph PowerShell session holds scopes that are not provably read-only: $shownScopes. The exporter sends only its allowlisted read requests, but a session with read scopes only is recommended."
        }
    }
    else {
        $effectiveGraphAccessToken = $GraphAccessToken
    }
    $graphRequestInvoker = if ($null -ne $mgGraphSession) {
        New-GraphRequestInvoker -SessionRequestCommand $mgGraphSession.RequestCommand -GraphEndpoint $graphEndpoint
    }
    else {
        New-GraphRequestInvoker -AccessToken $effectiveGraphAccessToken -GraphEndpoint $graphEndpoint @httpInvokerParameters
    }

    # The tenant probe runs on its own budget so that an interactive MDE
    # sign-in does not consume the collection time. Its consumption is
    # carried over into the export budget below.
    $probeBudget = New-SnapshotExportBudget -MaxElapsedSeconds 300
    $organizationProbeResult = Invoke-GraphCollection `
        -Uri "$graphEndpoint/v1.0/organization?`$select=id,displayName,verifiedDomains" `
        -RequestInvoker $graphRequestInvoker `
        -ExportBudget $probeBudget
    $organization = @($organizationProbeResult.Items | Where-Object {
            [string]::Equals(
                [string] (Get-RecordPropertyValue -InputObject $_ -Name 'id'),
                $TenantId.ToString(),
                [System.StringComparison]::OrdinalIgnoreCase
            )
        }) | Select-Object -First 1
    if ($null -eq $organization) {
        $exception = [System.UnauthorizedAccessException]::new('The supplied Microsoft Graph token does not resolve the requested tenant. No tenant collection was started.')
        $exception.Data['FailureKind'] = 'authentication'
        $exception.Data['Uri'] = "$graphEndpoint/v1.0/organization"
        throw $exception
    }

    if ($WhatIfPermissions) {
        Write-CollectorInfo -Message 'Authentication and tenant binding passed. Only the minimal organization probe was read; no RBAC business data and no output file.'
        Write-Host "  Tenant: $($TenantId.ToString())"
        Write-Host "  Analysis profile: $AnalysisProfile"
        Write-Host "  Authentication: $graphAuthenticationMode"
        Write-Host "  Graph cloud: $GraphEnvironment ($graphEndpoint)"
        Write-Host "  Required scopes: $($requiredScopes -join ', ')"
        if ($graphAuthenticationMode -eq 'device-code') {
            Write-Host '  Scope verification: every required scope is present in the Microsoft identity token response.'
            if ($additionalGraphScopes.Count -gt 0) {
                Write-Host "  Additional read-only scopes: $($additionalGraphScopes -join ', ')"
            }
        }
        elseif ($graphAuthenticationMode -eq 'mg-graph-session') {
            if (-not $mgGraphSession.ScopesReported) {
                Write-Host '  Scope verification: the session reports no scopes; the scopes above remain unverified until the RBAC reads succeed.'
            }
            elseif ($mgGraphSession.MissingScopes.Count -gt 0) {
                Write-Host "  Scope verification: the session does not list $($mgGraphSession.MissingScopes -join ', '); these scopes remain unverified until the RBAC reads succeed."
            }
            else {
                Write-Host '  Scope verification: the session lists every required scope or a documented higher-privileged one; the RBAC reads themselves were not tested.'
            }
        }
        else {
            Write-Host '  Scope verification: not available for an opaque BYOT access token; the scopes above are requirements and remain unverified until the RBAC reads succeed.'
        }
        if ($IncludeGroupMembers) {
            Write-Host '  Group members: groups with hidden membership additionally require Member.Read.Hidden.'
        }
        if ($AnalysisProfile -ne 'Core' -and $ExcludePim) {
            Write-Host '  PIM: excluded on request (-ExcludePim)'
        }
        if ($IncludeMdeMachines) {
            if ($mdeAuthenticationMode -eq 'device-code') {
                Write-Host "  MDE: The real run requests a second device sign-in for $mdeTokenResource/Machine.Read; it is not performed here."
            }
            else {
                Write-Host "  MDE: The separate -MdeAccessToken must be issued for the resource $mdeTokenResource (Machine.Read or Machine.Read.All); it is not checked here."
            }
            Write-Host '  MDE: A delegated token returns only devices from device groups that the signed-in account may view. Microsoft 365 GCC, GCC High and DoD tenants are not supported.'
        }
        exit 0
    }

    if ($mdeAuthenticationMode -eq 'device-code') {
        Write-CollectorInfo -Message 'A second sign-in follows for the machine inventory: Defender for Endpoint uses its own token resource.'
        $mdeAuthentication = Get-SnapshotMdeDeviceCodeToken `
            -TenantId $TenantId `
            -ClientId $GraphClientId `
            -Environment $GraphEnvironment `
            -SignInTimeoutSeconds $GraphSignInTimeoutSeconds `
            @httpInvokerParameters
        $effectiveMdeAccessToken = $mdeAuthentication.AccessToken
        $mdeTokenExpiresAt = [DateTimeOffset] $mdeAuthentication.ExpiresAt
        $additionalMdeScopes = @($mdeAuthentication.AdditionalScopes)
        $mdeAuthentication = $null
        $exportMaxElapsedSeconds = [Math]::Min($exportMaxElapsedSeconds, (Get-TokenExportWindowSeconds -ExpiresAt $mdeTokenExpiresAt))
        if ($additionalMdeScopes.Count -gt 0) {
            Write-CollectorInfo `
                -Message "Microsoft additionally returned the read-only Defender for Endpoint scopes $($additionalMdeScopes -join ', '). The exporter does not use them."
        }
    }
    elseif ($mdeAuthenticationMode -eq 'access-token-byot') {
        $effectiveMdeAccessToken = $MdeAccessToken
    }
    if ($null -ne $graphTokenExpiresAt) {
        $exportMaxElapsedSeconds = [Math]::Min($exportMaxElapsedSeconds, (Get-TokenExportWindowSeconds -ExpiresAt $graphTokenExpiresAt))
    }
    if ($exportMaxElapsedSeconds -lt 60) {
        throw [System.InvalidOperationException]::new('The device-code access tokens do not leave a safe export window. No tenant collection was started.')
    }
    $exportBudget = New-SnapshotExportBudget -MaxElapsedSeconds $exportMaxElapsedSeconds
    $exportBudget['Requests'] = [long] $probeBudget['Requests']
    $exportBudget['ResponseBytes'] = [long] $probeBudget['ResponseBytes']
    $exportBudget['Entities'] = [long] $probeBudget['Entities']
    $probeBudget = $null

    if ($GraphEnvironment -ne 'Global') {
        Write-CollectorWarning -Message "Microsoft documents the Defender custom app scopes (customAppScopes) as unavailable in cloud $GraphEnvironment. If the endpoint returns no data, the snapshot remains partial and non-authoritative."
    }

    $snapshotStarted = [datetime]::UtcNow
    $data = New-EmptySnapshotData
    $sources = [System.Collections.Generic.List[object]]::new()

    Write-CollectorInfo -Message 'Reading Defender XDR RBAC in read-only mode.'
    $defenderSource = New-SnapshotSource `
        -Id 'defender-rbac' `
        -Kind 'graph-defender' `
        -Collections @('defenderRoleDefinitions', 'defenderRoleAssignments', 'defenderCustomAppScopes') `
        -ApiVersion 'beta' `
        -Endpoint '/roleManagement/defender' `
        -StartedAt ([datetime]::UtcNow)
    $sources.Add($defenderSource)

    $defenderRequests = @(
        [ordered]@{ Collection = 'defenderRoleDefinitions'; Uri = "$graphEndpoint/beta/roleManagement/defender/roleDefinitions"; GlobalOnly = $false },
        [ordered]@{ Collection = 'defenderRoleAssignments'; Uri = "$graphEndpoint/beta/roleManagement/defender/roleAssignments"; GlobalOnly = $false },
        [ordered]@{ Collection = 'defenderCustomAppScopes'; Uri = "$graphEndpoint/beta/roleManagement/defender/customAppScopes"; GlobalOnly = $true }
    )

    foreach ($request in $defenderRequests) {
        Read-GraphCollectionIntoSource `
            -Source $defenderSource `
            -Collection $request.Collection `
            -Uri $request.Uri `
            -SourceKind 'graph-defender' `
            -Criticality Required `
            -UnavailableInCloud:($request.GlobalOnly -and $GraphEnvironment -ne 'Global')
    }
    Complete-SnapshotSource -Source $defenderSource -CompletedAt ([datetime]::UtcNow) | Out-Null

    # The Entra role and PIM contracts allow no shared endpoint prefix, so every
    # collection needs its own attested source with its exact endpoint path.
    if ($IncludeEntraRoles -or $IncludePim) {
        Write-CollectorInfo -Message 'Reading Entra role definitions in read-only mode.'
        $entraDefinitionSource = New-SnapshotSource `
            -Id 'entra-role-definitions' `
            -Kind 'graph-entra' `
            -Collections @('entraRoleDefinitions') `
            -ApiVersion 'v1.0' `
            -Endpoint '/roleManagement/directory/roleDefinitions' `
            -StartedAt ([datetime]::UtcNow)
        $sources.Add($entraDefinitionSource)
        Read-GraphCollectionIntoSource -Source $entraDefinitionSource -Collection 'entraRoleDefinitions' -Uri "$graphEndpoint/v1.0/roleManagement/directory/roleDefinitions" -SourceKind 'graph-entra' -Criticality Optional
        Complete-SnapshotSource -Source $entraDefinitionSource -CompletedAt ([datetime]::UtcNow) | Out-Null
    }

    if ($IncludeEntraRoles) {
        Write-CollectorInfo -Message 'Reading Entra role assignments in read-only mode.'
        $entraAssignmentSource = New-SnapshotSource `
            -Id 'entra-role-assignments' `
            -Kind 'graph-entra' `
            -Collections @('entraRoleAssignments') `
            -ApiVersion 'v1.0' `
            -Endpoint '/roleManagement/directory/roleAssignments' `
            -StartedAt ([datetime]::UtcNow)
        $sources.Add($entraAssignmentSource)
        Read-GraphCollectionIntoSource -Source $entraAssignmentSource -Collection 'entraRoleAssignments' -Uri "$graphEndpoint/v1.0/roleManagement/directory/roleAssignments?`$expand=roleDefinition" -SourceKind 'graph-entra' -Criticality Optional
        Complete-SnapshotSource -Source $entraAssignmentSource -CompletedAt ([datetime]::UtcNow) | Out-Null
    }

    $pimSources = @()
    if ($IncludePim) {
        Write-CollectorInfo -Message 'Reading active and eligible PIM instances in read-only mode.'
        $pimActiveSource = New-SnapshotSource `
            -Id 'pim-active-instances' `
            -Kind 'graph-pim' `
            -Collections @('pimActiveInstances') `
            -ApiVersion 'v1.0' `
            -Endpoint '/roleManagement/directory/roleAssignmentScheduleInstances' `
            -StartedAt ([datetime]::UtcNow)
        $sources.Add($pimActiveSource)
        Read-GraphCollectionIntoSource -Source $pimActiveSource -Collection 'pimActiveInstances' -Uri "$graphEndpoint/v1.0/roleManagement/directory/roleAssignmentScheduleInstances?`$expand=roleDefinition" -SourceKind 'graph-pim' -Criticality Optional
        Complete-SnapshotSource -Source $pimActiveSource -CompletedAt ([datetime]::UtcNow) | Out-Null

        $pimEligibleSource = New-SnapshotSource `
            -Id 'pim-eligible-instances' `
            -Kind 'graph-pim' `
            -Collections @('pimEligibleInstances') `
            -ApiVersion 'v1.0' `
            -Endpoint '/roleManagement/directory/roleEligibilityScheduleInstances' `
            -StartedAt ([datetime]::UtcNow)
        $sources.Add($pimEligibleSource)
        Read-GraphCollectionIntoSource -Source $pimEligibleSource -Collection 'pimEligibleInstances' -Uri "$graphEndpoint/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?`$expand=roleDefinition" -SourceKind 'graph-pim' -Criticality Optional
        Complete-SnapshotSource -Source $pimEligibleSource -CompletedAt ([datetime]::UtcNow) | Out-Null
        $pimSources = @($pimActiveSource, $pimEligibleSource)
    }
    $pimLicenseMissing = @($pimSources | Where-Object {
            @($_.errors | Where-Object { $_.code -eq 'graph.pim-license-required' }).Count -gt 0
        }).Count -gt 0
    if ($pimLicenseMissing) {
        if ($pimRequestedExplicitly) {
            # EffectiveAccess and Full include PIM implicitly, so only
            # -ExcludePim (not merely dropping -IncludePim) avoids it there.
            if ($AnalysisProfile -eq 'Core') {
                Write-CollectorWarning -Message 'The tenant has no Microsoft Entra ID P2 or Microsoft Entra ID Governance license; PIM instances cannot be read. Repeat the export without -IncludePim for a complete snapshot.'
            }
            else {
                Write-CollectorWarning -Message "The tenant has no Microsoft Entra ID P2 or Microsoft Entra ID Governance license; PIM instances cannot be read. The $AnalysisProfile profile already includes PIM; repeat the export with -ExcludePim instead of -IncludePim for a complete snapshot."
            }
        }
        else {
            Write-CollectorWarning -Message 'The tenant has no Microsoft Entra ID P2 or Microsoft Entra ID Governance license; PIM instances cannot be read. The PIM sources are recorded as unavailable and the snapshot stays partial. Repeat the export with -ExcludePim for a complete snapshot without PIM.'
        }
    }

    Write-CollectorInfo -Message 'Resolving tenant and assigned principals.'
    $entraSource = New-SnapshotSource `
        -Id 'entra-directory' `
        -Kind 'graph-entra' `
        -Collections @('principals') `
        -ApiVersion 'v1.0' `
        -Endpoint '/directoryObjects/getByIds' `
        -StartedAt ([datetime]::UtcNow)
    $sources.Add($entraSource)

    $tenantDisplayName = $TenantId.ToString()
    $verifiedDomains = @()
    try {
        Add-GraphResultToSource -Source $entraSource -Result $organizationProbeResult -CollectionName 'tenant'
        $candidateName = [string] (Get-RecordPropertyValue -InputObject $organization -Name 'displayName')
        if (-not [string]::IsNullOrWhiteSpace($candidateName)) {
            $tenantDisplayName = $candidateName
        }
        $verifiedDomains = @(
            @(Get-RecordPropertyValue -InputObject $organization -Name 'verifiedDomains') |
                ForEach-Object {
                    $name = [string] (Get-RecordPropertyValue -InputObject $_ -Name 'name')
                    if ($name) { $name }
                }
        )
    }
    catch {
        if ((Test-AuthorizationGraphException -Exception $_.Exception) -or
            ((Test-FatalGraphException -Exception $_.Exception) -and -not $AllowPartial)) {
            throw
        }
        Add-SnapshotSourceError -Source $entraSource -Code (Get-CollectionErrorCode -Exception $_.Exception -Fallback 'graph.organization-failed') -Message $_.Exception.Message | Out-Null
    }

    # The access groups of the portal CSV are directory objects like every
    # assignment target, so the file is read before the principals are resolved.
    $portalSource = $null
    $portalRows = [System.Collections.Generic.List[object]]::new()
    if ($DeviceGroupCsv) {
        Write-CollectorInfo -Message 'Adding manual device-group observations.'
        $portalSource = New-SnapshotSource `
            -Id 'defender-device-groups-portal' `
            -Kind 'portal-evidence' `
            -Collections @('deviceGroupObservations') `
            -ApiVersion $null `
            -Endpoint $null `
            -StartedAt ([datetime]::UtcNow)
        try {
            $rowIndex = 0
            foreach ($row in @(Read-BoundedDeviceGroupCsv `
                        -Path $DeviceGroupCsv `
                        -ExportBudget $exportBudget `
                        -BudgetUri "$graphEndpoint/v1.0/organization")) {
                Assert-ExportProcessingTime -Index $rowIndex -Uri "$graphEndpoint/v1.0/organization"
                $rowIndex += 1
                $portalRows.Add((ConvertTo-PortalDeviceGroupPayload -Row $row -RowNumber $rowIndex))
            }
        }
        catch {
            # The CSV is admitted as a whole or not at all, so an invalid row can
            # never leave a silently truncated set of portal observations.
            $portalRows.Clear()
            Add-SnapshotSourceError -Source $portalSource -Code 'portal.csv-invalid' -Message $_.Exception.Message | Out-Null
        }
    }
    $accessGroupIds = @(
        foreach ($portalRow in $portalRows) {
            Get-RecordPropertyValue -InputObject $portalRow.Payload -Name 'accessGroupIds' | Where-Object { $_ }
        }
    )

    $assignedPrincipalKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $allPrincipalIds = @(
        @(
            $accessGroupIds
            foreach ($assignmentCollection in @('defenderRoleAssignments', 'entraRoleAssignments', 'pimActiveInstances', 'pimEligibleInstances')) {
                foreach ($assignment in @($data[$assignmentCollection])) {
                    foreach ($principalId in @(Get-AssignmentPrincipalIds -Payload (Get-RecordPropertyValue -InputObject $assignment -Name 'payload'))) {
                        [void] $assignedPrincipalKeys.Add((ConvertTo-PrincipalKey -Id $principalId))
                        $principalId
                    }
                }
            }
        ) | Sort-Object -Unique
    )

    $principalIds = [System.Collections.Generic.List[string]]::new()
    $principalIdSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $principalFindings = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($principalId in $allPrincipalIds) {
        $parsedPrincipalId = [guid]::Empty
        if (-not [guid]::TryParse([string] $principalId, [ref] $parsedPrincipalId)) {
            Add-SnapshotSourceError -Source $entraSource -Code 'graph.principal-id-invalid' -Message "Principal ID $principalId is not a GUID and was not sent to Microsoft Graph." | Out-Null
            $principalFindings[[string] $principalId] = 'graph.principal-id-invalid'
            continue
        }
        if ($principalIdSet.Add($parsedPrincipalId.ToString())) {
            $principalIds.Add($parsedPrincipalId.ToString())
        }
    }

    $resolvedPrincipalIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $checkedPrincipalIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $partnerCheckedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $partnerCheckFailureCode = $null
    $principalTransportFailures = 0
    foreach ($batchPass in @('untyped', 'typed', 'partner')) {
        # An if statement unrolls its output, so the array is rebuilt with @().
        # Some tenants contain principal types that Graph returns incompletely
        # from an untyped getByIds call. The typed pass retries only the missing
        # IDs with the documented user, group and servicePrincipal types before
        # placeholders are recorded. Graph excludes references to partner
        # organizations (CSP, GDAP) from every search that does not name their
        # type, so the last pass asks for them before an ID counts as not found.
        $passIds = @(
            switch ($batchPass) {
                'untyped' { $principalIds }
                'typed' { $principalIds | Where-Object { -not $resolvedPrincipalIds.Contains($_) } }
                'partner' { $principalIds | Where-Object { $checkedPrincipalIds.Contains($_) -and -not $resolvedPrincipalIds.Contains($_) } }
            }
        )
        for ($offset = 0; $offset -lt $passIds.Count; $offset += 1000) {
            $last = [Math]::Min($offset + 999, $passIds.Count - 1)
            $batch = @($passIds[$offset..$last])
            $batchSet = [System.Collections.Generic.HashSet[string]]::new([string[]] $batch, [System.StringComparer]::OrdinalIgnoreCase)
            $requestBody = if ($batchPass -eq 'untyped') {
                [ordered]@{ ids = $batch }
            }
            else {
                [ordered]@{
                    ids = $batch
                    types = if ($batchPass -eq 'typed') { @('user', 'group', 'servicePrincipal') } else { , @('directoryObjectPartnerReference') }
                }
            }
            try {
                $principalResult = Invoke-GraphCollection `
                    -Uri "$graphEndpoint/v1.0/directoryObjects/getByIds" `
                    -Method POST `
                    -Body $requestBody `
                    -RequestInvoker $graphRequestInvoker `
                    -ExportBudget $exportBudget
                foreach ($checkedId in $batch) { [void] $checkedPrincipalIds.Add([string] $checkedId) }
                if ($batchPass -eq 'partner') {
                    foreach ($checkedId in $batch) { [void] $partnerCheckedIds.Add([string] $checkedId) }
                }
                $resultName = switch ($batchPass) {
                    'untyped' { 'principals' }
                    'typed' { 'principals-typed-fallback' }
                    'partner' { 'principals-partner-references' }
                }
                Add-GraphResultToSource -Source $entraSource -Result $principalResult -CollectionName $resultName
                $principalTransformationIndex = 0L
                foreach ($payload in @($principalResult.Items)) {
                    Assert-ExportProcessingTime -Index $principalTransformationIndex -Uri "$graphEndpoint/v1.0/directoryObjects/getByIds"
                    $principalTransformationIndex += 1L
                    $id = [string] (Get-RecordPropertyValue -InputObject $payload -Name 'id')
                    if ([string]::IsNullOrWhiteSpace($id)) {
                        if ($batchPass -eq 'untyped') {
                            Add-SnapshotSourceError -Source $entraSource -Code 'graph.principal-id-missing' -Message 'getByIds returned an object without id; it was omitted.' | Out-Null
                        }
                        continue
                    }
                    if (-not $batchSet.Contains($id)) {
                        # getByIds must return only requested objects; anything
                        # else is not evidence for this snapshot.
                        Add-SnapshotSourceError -Source $entraSource -Code 'graph.principal-unrequested' -Message "getByIds returned object $id, which was not requested; it was omitted." | Out-Null
                        continue
                    }
                    if (-not $resolvedPrincipalIds.Add($id)) {
                        continue
                    }
                    $data.principals.Add(
                        (New-SnapshotEntity -SourceId $id -SourceKind 'graph-entra' -CapturedAt ([datetime]::UtcNow) -Payload (Get-ProtectedPayload -Payload (ConvertTo-SnapshotDirectoryObject -Payload $payload)))
                    )
                }
            }
            catch {
                if ($batchPass -eq 'partner' -and (Test-ToleratedPartnerCheckException -Exception $_.Exception)) {
                    # The directory already answered for these IDs; the partner
                    # check only refines that finding. A tenant or cloud that
                    # rejects it once rejects every batch.
                    $partnerCheckFailureCode = Get-CollectionErrorCode -Exception $_.Exception -Fallback 'graph.request-failed'
                    break
                }
                if ((Test-AuthorizationGraphException -Exception $_.Exception) -or
                    ((Test-FatalGraphException -Exception $_.Exception) -and -not $AllowPartial)) {
                    throw
                }
                $principalTransportFailures += 1
                if ($batchPass -ne 'typed') {
                    Add-CollectionFailureToSource -Source $entraSource -Exception $_.Exception -Fallback 'graph.principal-batch-failed' -Message $_.Exception.Message
                }
                else {
                    Add-SnapshotSourceError -Source $entraSource -Code 'graph.principal-typed-fallback-failed' -Message "Typed getByIds fallback failed: $($_.Exception.Message)" -Retryable (Test-RetryableCollectionException -Exception $_.Exception) | Out-Null
                }
                if (Test-ExportBudgetException -Exception $_.Exception) { break }
            }
        }
    }

    foreach ($missingId in @($principalIds | Where-Object { -not $resolvedPrincipalIds.Contains($_) })) {
        if ($checkedPrincipalIds.Contains([string] $missingId)) {
            $retained = if ($assignedPrincipalKeys.Contains([string] $missingId)) { 'The assignment is retained for review.' } else { 'The device-group access list is retained for review.' }
            $partnerCheckNote = if ($partnerCheckFailureCode -and -not $partnerCheckedIds.Contains([string] $missingId)) {
                " The additional check for partner-organization objects was not possible ($partnerCheckFailureCode)."
            }
            Add-SnapshotSourceError -Source $entraSource -Code 'graph.principal-not-found' -Message "Principal $missingId was checked successfully but Graph returned no directory object. $retained$partnerCheckNote" | Out-Null
            $principalFindings[[string] $missingId] = 'graph.principal-not-found'
        }
        else {
            Add-SnapshotSourceError -Source $entraSource -Code 'graph.principal-unchecked' -Message "Principal $missingId could not be checked because every applicable request failed before a Graph result was available. No not-found claim is made." | Out-Null
        }
    }
    if ($principalIds.Count -gt 0 -and $resolvedPrincipalIds.Count -eq 0 -and $principalTransportFailures -gt 0) {
        Add-SnapshotSourceError -Source $entraSource -Code 'graph.principal-resolution-systemic-failure' -Message "0 of $($principalIds.Count) requested principals were resolved and $principalTransportFailures request path(s) failed. This snapshot is not suitable for effective-access analysis." | Out-Null
    }
    Complete-SnapshotSource -Source $entraSource -CompletedAt ([datetime]::UtcNow) | Out-Null

    if ($accessGroupIds.Count -gt 0) {
        $accessGroupKeys = [System.Collections.Generic.HashSet[string]]::new([string[]] $accessGroupIds, [System.StringComparer]::OrdinalIgnoreCase)
        foreach ($principal in @($data.principals)) {
            $id = [string] (Get-RecordPropertyValue -InputObject $principal -Name 'sourceId')
            if (-not $accessGroupKeys.Contains($id)) { continue }
            $payload = Get-RecordPropertyValue -InputObject $principal -Name 'payload'
            $objectType = ([string] (Get-RecordPropertyValue -InputObject $payload -Name '@odata.type')).Split('.')[-1]
            if ($objectType -in @('user', 'orgContact', 'device', 'servicePrincipal')) {
                $portalRows.Clear()
                Add-SnapshotSourceError -Source $portalSource -Code 'portal.csv-invalid' -Message "Device-group CSV, column accessGroupIds: $id is not a Microsoft Entra group ($objectType). Correct the CSV." | Out-Null
            }
        }
    }

    $hiddenGroups = [System.Collections.Generic.List[object]]::new()
    if ($IncludeGroupMembers) {
        $groups = [System.Collections.Generic.List[object]]::new()
        $queuedGroupIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($group in @(
                foreach ($principal in @($data.principals)) {
                    $payload = Get-RecordPropertyValue -InputObject $principal -Name 'payload'
                    if (Test-GroupPayload -Payload $payload) { New-GroupReadRequest -Payload $payload }
                }
            ) | Sort-Object -Property Id) {
            if ($group.Id -and $queuedGroupIds.Add($group.Id)) { $groups.Add($group) }
        }

        if ($groups.Count -gt 0) {
            Write-CollectorInfo -Message 'Reading transitive group members.'
            $groupSource = New-SnapshotSource `
                -Id 'entra-groups' `
                -Kind 'graph-groups' `
                -Collections @('principals', 'groupMemberships') `
                -ApiVersion 'v1.0' `
                -Endpoint '/groups' `
                -StartedAt ([datetime]::UtcNow)
            $sources.Add($groupSource)
            $knownPrincipalIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($known in @($data.principals)) {
                [void] $knownPrincipalIds.Add([string] (Get-RecordPropertyValue -InputObject $known -Name 'sourceId'))
            }

            # A nested group with hidden membership joins the list while it is
            # read: the members that its parent group reports can lack its own.
            for ($groupIndex = 0; $groupIndex -lt $groups.Count; $groupIndex += 1) {
                $group = $groups[$groupIndex]
                $groupId = $group.Id
                try {
                    $memberUri = "$graphEndpoint/v1.0/groups/$groupId/transitiveMembers"
                    $memberResult = Invoke-GraphCollection -Uri $memberUri -RequestInvoker $graphRequestInvoker -ExportBudget $exportBudget
                    Add-GraphResultToSource -Source $groupSource -Result $memberResult -CollectionName 'groupMemberships' -IgnoreDuplicateIds
                    if ($group.HiddenMembership -and $memberResult.Items.Count -eq 0) {
                        Add-HiddenGroupFinding -Source $groupSource -Group $group
                        continue
                    }
                    $memberIds = [System.Collections.Generic.List[string]]::new()
                    $rawMembers = [System.Collections.Generic.List[object]]::new()
                    $memberTransformationIndex = 0L
                    foreach ($member in @($memberResult.Items)) {
                        Assert-ExportProcessingTime -Index $memberTransformationIndex -Uri $memberUri
                        $memberTransformationIndex += 1L
                        $memberId = [string] (Get-RecordPropertyValue -InputObject $member -Name 'id')
                        if (-not $memberId) { continue }
                        $protectedMember = Get-ProtectedPayload -Payload (ConvertTo-SnapshotDirectoryObject -Payload $member)
                        $memberIds.Add($memberId)
                        $rawMembers.Add($protectedMember)
                        if (Test-GroupPayload -Payload $protectedMember) {
                            $nestedGroup = New-GroupReadRequest -Payload $protectedMember -Nested
                            if ($nestedGroup.HiddenMembership -and $queuedGroupIds.Add($nestedGroup.Id)) { $groups.Add($nestedGroup) }
                        }
                        if ($knownPrincipalIds.Add($memberId)) {
                            $data.principals.Add(
                                (New-SnapshotEntity -SourceId $memberId -SourceKind 'graph-groups' -CapturedAt ([datetime]::UtcNow) -Payload $protectedMember)
                            )
                        }
                    }
                    $membershipPayload = [ordered]@{
                        id = $groupId
                        groupId = $groupId
                        memberIds = @($memberIds | Sort-Object -Unique)
                        members = @($rawMembers)
                        relationship = 'transitive'
                    }
                    $data.groupMemberships.Add(
                        (New-SnapshotEntity -SourceId $groupId -SourceKind 'graph-groups' -CapturedAt ([datetime]::UtcNow) -Payload $membershipPayload)
                    )
                }
                catch {
                    if ($group.Nested -and (Get-ExceptionStatusCode -Exception $_.Exception) -eq 403) {
                        # The assigned parent group was read; only this detail is hidden.
                        Add-HiddenGroupFinding -Source $groupSource -Group $group
                        continue
                    }
                    if (Test-CollectionFailureIsFatal -Exception $_.Exception -Criticality Optional) {
                        throw
                    }
                    Add-CollectionFailureToSource -Source $groupSource -Exception $_.Exception -Fallback 'graph.group-members-failed' -Message "Group ${groupId}: $($_.Exception.Message)"
                    if (Test-ExportBudgetException -Exception $_.Exception) { break }
                }
            }
            Complete-SnapshotSource -Source $groupSource -CompletedAt ([datetime]::UtcNow) | Out-Null
        }
    }

    if ($IncludeMdeMachines) {
        Write-CollectorInfo -Message 'Reading the MDE machine inventory in read-only mode.'
        $mdeSource = New-SnapshotSource `
            -Id 'mde-machines' `
            -Kind 'mde-machines' `
            -Collections @('devices', 'deviceGroupObservations') `
            -ApiVersion 'v1' `
            -Endpoint '/api/machines' `
            -StartedAt ([datetime]::UtcNow)
        $sources.Add($mdeSource)
        # The MDE token is a separate credential; its failure must never abort
        # the already collected Graph evidence, so the source stays isolated.
        Read-GraphCollectionIntoSource `
            -Source $mdeSource `
            -Collection 'devices' `
            -Uri $mdeMachinesUri `
            -SourceKind 'mde-machines' `
            -RequestInvoker (New-MdeRequestInvoker -AccessToken $effectiveMdeAccessToken @httpInvokerParameters) `
            -Criticality Isolated `
            -ErrorPrefix mde
        $machinePayloads = @(
            foreach ($device in @($data.devices)) {
                Get-RecordPropertyValue -InputObject $device -Name 'payload'
            }
        )
        $observationIndex = 0L
        foreach ($observation in @(ConvertTo-MdeDeviceGroupObservations -Machines $machinePayloads -ExportBudget $exportBudget)) {
            Assert-ExportProcessingTime -Index $observationIndex -Uri $mdeMachinesUri
            $observationIndex += 1L
            $data.deviceGroupObservations.Add(
                (New-SnapshotEntity -SourceId ([string] $observation.id) -SourceKind 'mde-machines' -CapturedAt ([datetime]::UtcNow) -Payload $observation)
            )
        }
        Complete-SnapshotSource -Source $mdeSource -CompletedAt ([datetime]::UtcNow) | Out-Null
    }

    if ($DeviceGroupCsv) {
        $sources.Add($portalSource)
        foreach ($portalRow in $portalRows) {
            $data.deviceGroupObservations.Add(
                (New-SnapshotEntity -SourceId $portalRow.SourceId -SourceKind 'portal-evidence' -CapturedAt ([datetime]::UtcNow) -RawRef ([System.IO.Path]::GetFileName($DeviceGroupCsv)) -Payload (Get-ProtectedPayload -Payload $portalRow.Payload))
            )
        }
        Complete-SnapshotSource -Source $portalSource -CompletedAt ([datetime]::UtcNow) | Out-Null
    }

    # Account for processing time after the final response as well. The Entra
    # directory source is always present and records a final budget breach so
    # -AllowPartial can only publish an honestly partial snapshot.
    try {
        Assert-SnapshotExportBudgetTime -Budget $exportBudget -Uri "$graphEndpoint/v1.0/organization"
    }
    catch {
        if (-not $AllowPartial) { throw }
        if (@($entraSource.errors | Where-Object { $_.code -eq 'export.budget-exhausted' }).Count -eq 0) {
            Add-SnapshotSourceError `
                -Source $entraSource `
                -Code 'export.budget-exhausted' `
                -Message $_.Exception.Message | Out-Null
        }
    }

    $publishedAt = [datetime]::UtcNow
    $snapshot = New-TenantSnapshotEnvelope `
        -TenantId $TenantId `
        -TenantDisplayName $tenantDisplayName `
        -VerifiedDomains $verifiedDomains `
        -Sources $sources.ToArray() `
        -Data $data `
        -CapturedAt $snapshotStarted `
        -PublishedAt $publishedAt
    # Some error entries are findings about the tenant, not failed reads, and do
    # not block the file: an assigned principal that the directory does not know
    # (or whose ID cannot name a directory object at all), a group that hides
    # its members and, in the implicit PIM part of EffectiveAccess/Full, a missing
    # PIM license. The snapshot stays explicitly partial and the console says so.
    $acceptedFindingCodes = @{
        'entra-directory' = @('graph.principal-not-found', 'graph.principal-id-invalid')
        'entra-groups' = @('graph.group-members-hidden')
    }
    if ($pimLicenseMissing -and -not $pimRequestedExplicitly) {
        foreach ($pimSource in $pimSources) {
            $acceptedFindingCodes[[string] $pimSource.id] = @('graph.pim-license-required')
        }
    }
    $blockingSources = @(
        foreach ($source in $sources) {
            $acceptedCodes = @($acceptedFindingCodes[[string] $source.id])
            $sourceErrors = @($source.errors)
            $blockingErrors = @($sourceErrors | Where-Object { $_.code -notin $acceptedCodes })
            if ($blockingErrors.Count -gt 0 -or ($source.status -ne 'complete' -and $sourceErrors.Count -eq 0)) {
                [pscustomobject]@{ Id = [string] $source.id; Status = [string] $source.status; Errors = $blockingErrors }
            }
        }
    )
    if ($blockingSources.Count -gt 0 -and -not $AllowPartial) {
        Write-BlockingSourceErrors -BlockingSources $blockingSources
        $failedSources = @($blockingSources | ForEach-Object {
                $codes = @($_.Errors | Group-Object -Property { $_.code } | ForEach-Object {
                        if ($_.Count -gt 1) { "$($_.Name) x$($_.Count)" } else { $_.Name }
                    })
                "$($_.Id): $(@($_.Status) + $codes -join ', ')"
            }) -join '; '
        throw [System.InvalidOperationException]::new("Snapshot collection is incomplete ($failedSources). No file was written. Fix the source failures or repeat with -AllowPartial to create an explicitly non-authoritative recovery snapshot.")
    }
    if ($MinimizePersonalData) {
        # Run once over the complete envelope as a final boundary. This also covers
        # source errors, raw references and CSV file names outside Graph payloads.
        $snapshot = Protect-SnapshotPersonalData -InputObject $snapshot -PseudonymizationSalt $PseudonymizationSalt
        $snapshot.contentHash = Get-TenantSnapshotContentHash -Snapshot $snapshot
        Assert-SnapshotPersonalDataMinimized -Snapshot $snapshot | Out-Null
    }
    try {
        Assert-SnapshotExportBudgetTime -Budget $exportBudget -Uri "$graphEndpoint/v1.0/organization"
    }
    catch {
        if (-not $AllowPartial) { throw }
        $finalEntraSource = @($snapshot.sources | Where-Object { $_.id -eq 'entra-directory' }) | Select-Object -First 1
        if (@($finalEntraSource.errors | Where-Object { $_.code -eq 'export.budget-exhausted' }).Count -eq 0) {
            # The source keeps its completedAt, which must not follow publishedAt.
            Add-SnapshotSourceError `
                -Source $finalEntraSource `
                -Code 'export.budget-exhausted' `
                -Message $_.Exception.Message | Out-Null
        }
        $snapshot.status = 'partial'
        $snapshot.contentHash = Get-TenantSnapshotContentHash -Snapshot $snapshot
    }
    $writtenPath = Write-TenantSnapshotFile -Snapshot $snapshot -Path $OutFile

    Write-Host ''
    Write-CollectorInfo -Message 'Snapshot created.'
    Write-Host "  File: $writtenPath"
    Write-Host "  Roles: $(@($data.defenderRoleDefinitions).Count)"
    Write-Host "  Assignments: $(@($data.defenderRoleAssignments).Count)"
    Write-Host "  Principals: $(@($data.principals).Count)"
    if ($IncludeEntraRoles -or $IncludePim) {
        Write-Host "  Entra roles: $(@($data.entraRoleDefinitions).Count) definitions, $(@($data.entraRoleAssignments).Count) assignments"
    }
    if ($IncludePim) {
        Write-Host "  PIM (Entra directory roles): $(@($data.pimActiveInstances).Count) active, $(@($data.pimEligibleInstances).Count) eligible"
    }
    if ($IncludeMdeMachines) {
        $mdeObservationCount = @($data.deviceGroupObservations | Where-Object { $_.sourceKind -eq 'mde-machines' }).Count
        Write-Host "  MDE: $(@($data.devices).Count) devices, $mdeObservationCount observed device groups"
    }
    if ($DeviceGroupCsv) {
        Write-Host "  Portal device groups: $($portalRows.Count)"
    }
    Write-Host "  Status: $($snapshot.status)"
    $incompleteSources = @($snapshot.sources | Where-Object { $_.status -ne 'complete' } | ForEach-Object { "$($_.id)=$($_.status)" })
    if ($incompleteSources.Count -gt 0) {
        Write-Host "  Incomplete sources: $($incompleteSources -join ', ')"
    }
    Write-Host "  Analysis profile: $AnalysisProfile"
    Write-Host "  Export budget: $($exportBudget.Requests)/$($exportBudget.MaxRequests) requests, $($exportBudget.ResponseBytes)/$($exportBudget.MaxResponseBytes) Bytes"
    Write-Host "  Content hash: $($snapshot.contentHash)"
    if ($principalFindings.Count -gt 0) {
        Write-PrincipalFindingSummary -Findings $principalFindings -Data $data -PartnerCheckFailureCode $partnerCheckFailureCode
    }
    if ($hiddenGroups.Count -gt 0) {
        Write-HiddenGroupSummary -Groups $hiddenGroups.ToArray()
    }
    Write-Host ''
    $importLimitWarning = Get-SnapshotImportLimitWarning -Path $writtenPath -PrincipalCount (@($data.principals).Count + $principalFindings.Count)
    if ($importLimitWarning) {
        Write-CollectorWarning -Message $importLimitWarning
    }
    if ($snapshot.status -ne 'complete') {
        Write-CollectorWarning -Message 'The snapshot is partial and non-authoritative. Missing entries must not be treated as deletions.'
    }
    if ($IncludeMdeMachines) {
        Write-CollectorInfo -Message 'Note: a delegated MDE token returns only devices from device groups that the signed-in account may view.'
    }
    if (-not $DeviceGroupCsv) {
        Write-CollectorWarning -Message 'Device-group rules, rank, remediation level and access list have no public API path. Capture them in the Microsoft Defender portal under Settings > Endpoints > Permissions > Device groups (https://security.microsoft.com/securitysettings/endpoints/machine_groups) and add them with -DeviceGroupCsv.'
    }
    Write-Host 'Next: open the application, go to "Data import and output", choose "Refresh data state" on the card "Current data state" and select this file.'
}
catch {
    # Write-Error would itself become a terminating error under
    # $ErrorActionPreference = 'Stop' and skip the documented exit code.
    $failureMessage = $_.Exception.Message
    if ($null -ne $mgGraphSession -and (Get-ExceptionStatusCode -Exception $_.Exception) -in @(401, 403)) {
        $connectCommand = $mgGraphSession.ConnectCommand
        if ($failureMessage.Contains('Member.Read.Hidden')) {
            $connectCommand = $connectCommand -replace '(?<= -Scopes )\S+', '$0,Member.Read.Hidden'
        }
        $failureMessage += " Sign in again with: $connectCommand"
    }
    Write-Error -Message "Snapshot export failed: $failureMessage" -ErrorAction Continue
    exit 1
}
finally {
    $effectiveGraphAccessToken = $null
    $effectiveMdeAccessToken = $null
}

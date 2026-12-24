#requires -Version 7.4

<#
.SYNOPSIS
Sets up the Microsoft Entra app registration that the Defender XDR access
assurance workbench reads your tenant with. Optional, one-time, and the only
script in this project that changes anything in a tenant.

.DESCRIPTION
The exporter (Export-DefenderRbacSnapshot.ps1) and the collection service
(npm run sync:tenant) only read. Both need an app registration in your tenant
that carries the read permissions. This script creates exactly that app
registration, so that you do not have to click through the Microsoft Entra
admin center:

  -Mode Exporter (default)
      A public-client app for the device-code sign-in of the exporter, with
      the delegated read permissions RoleManagement.Read.Defender,
      Directory.Read.All and RoleManagement.Read.Directory.

  -Mode CollectionService
      An app-only registration for the continuous connection, with the same
      three permissions as application permissions and a self-signed
      certificate. The private key is created on this machine, is written to
      a protected PEM file and never leaves it.

What the script does in the tenant, and nothing else: it creates or updates
one app registration that carries the tag "defender-xdr-rbac-studio", creates
its service principal and grants admin consent for the read permissions
listed above. It never assigns a write permission, never creates a client
secret and refuses to touch an app registration that it did not create.

An app registration of the same name is reused only when it is safe: it must
carry the tag of this script, and nobody else may be able to sign in as it.
The script stops before any change when the app has an owner other than the
signed-in account, a client secret, a federated credential or (for the
exporter) a certificate. For the collection service, the local certificate
becomes the only registered one on every run.

The script shows its plan and asks once before it changes anything. -WhatIf
shows the plan only. -Remove deletes the app registration again.

Sign-in uses what you already have: the Azure CLI ("az login"), the Microsoft
Graph PowerShell module, or an access token that you pass yourself. Only the
global Microsoft cloud is supported.

With the Microsoft Graph PowerShell module, the sign-in asks for temporary
write scopes, because this script creates an app registration and grants
consent: Application.ReadWrite.All and, unless -SkipAdminConsent or -Remove is
set, DelegatedPermissionGrant.ReadWrite.All (-Mode Exporter) or
AppRoleAssignment.ReadWrite.All (-Mode CollectionService). The new app
registration never receives them. The session lives only in this PowerShell
process and is closed at the end. A consent that you give in this sign-in
belongs to Microsoft's application "Microsoft Graph Command Line Tools" and
remains until an administrator revokes it under Enterprise applications.

Required Microsoft Entra role of the person who runs the script:
  -Mode Exporter           Cloud Application Administrator or higher
  -Mode CollectionService  Privileged Role Administrator or Global Administrator
With -SkipAdminConsent, Application Developer is sufficient; an administrator
then grants the consent in the portal.

Exit codes: 0 when the setup, removal or dry run succeeded, 1 on any error.

Microsoft references:
- https://learn.microsoft.com/graph/api/application-post-applications
- https://learn.microsoft.com/graph/api/serviceprincipal-post-serviceprincipals
- https://learn.microsoft.com/graph/api/oauth2permissiongrant-post
- https://learn.microsoft.com/graph/api/serviceprincipal-post-approleassignments
- https://learn.microsoft.com/graph/permissions-grant-via-msgraph

.PARAMETER Mode
Exporter prepares the sign-in of Export-DefenderRbacSnapshot.ps1.
CollectionService prepares the continuous connection (npm run sync:tenant).

.PARAMETER TenantId
Optional safety check. When given, the script stops unless the signed-in
session belongs to exactly this tenant.

.PARAMETER DisplayName
Name of the app registration. Defaults to a descriptive name per mode.

.PARAMETER IncludeDeviceInventory
Also grants the read permission for the Defender for Endpoint device list:
Machine.Read (delegated, Exporter) or Machine.Read.All (application,
CollectionService) of the WindowsDefenderATP API.

.PARAMETER IncludeHiddenMembership
Also grants Member.Read.Hidden for groups with hidden membership.

.PARAMETER SkipAdminConsent
Creates the app registration without granting consent and prints the portal
page on which an administrator grants it.

.PARAMETER CertificateDirectory
CollectionService only. Directory for the PEM file with private key and
certificate. Defaults to ".defender-rbac-studio" in your home directory.

.PARAMETER CertificateValidityDays
CollectionService only. Validity of a newly created certificate (30 to 730
days, default 365).

.PARAMETER RenewCertificate
CollectionService only. Creates a new certificate, replaces the one on the
app registration and overwrites the PEM file.

.PARAMETER Remove
Deletes the app registration that this script created for the selected mode.

.PARAMETER SignIn
Auto (default) uses the Azure CLI when "az" is installed and the Microsoft
Graph PowerShell module otherwise. AzureCli and MicrosoftGraph force one.

.PARAMETER GraphAccessToken
Expert option: a Microsoft Graph access token as SecureString instead of a
sign-in through the Azure CLI or the Microsoft Graph module.

.PARAMETER PassThru
Returns the result (tenant, application ID, certificate file, consent state)
as an object in addition to the console output.

.PARAMETER TestGraphInvoker
Test hook: routes every Microsoft Graph request through this script block
instead of the network. For the offline test suite only.

.EXAMPLE
./Initialize-DefenderRbacAccess.ps1 -WhatIf

Signs in, reads the tenant name and shows what would be created.

.EXAMPLE
./Initialize-DefenderRbacAccess.ps1

Creates the public-client app for the exporter and prints the next command.

.EXAMPLE
./Initialize-DefenderRbacAccess.ps1 -Mode CollectionService -IncludeDeviceInventory

Creates the app-only registration with certificate for the continuous
connection, including the device inventory.

.EXAMPLE
./Initialize-DefenderRbacAccess.ps1 -Mode CollectionService -Remove

Deletes the app registration of the collection service again.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [ValidateSet('Exporter', 'CollectionService')]
    [string] $Mode = 'Exporter',

    [ValidateScript({ [guid]::TryParse($_, [ref] [guid]::Empty) }, ErrorMessage = "'{0}' is not a tenant ID. Use the tenant ID (a GUID such as 11111111-1111-4111-8111-111111111111), not a domain name. It is shown in the Microsoft Entra admin center under Entra ID > Overview.")]
    [string] $TenantId,

    [ValidateLength(1, 120)]
    [string] $DisplayName,

    [switch] $IncludeDeviceInventory,

    [switch] $IncludeHiddenMembership,

    [switch] $SkipAdminConsent,

    [string] $CertificateDirectory,

    [ValidateRange(30, 730)]
    [int] $CertificateValidityDays = 365,

    [switch] $RenewCertificate,

    [switch] $Remove,

    [ValidateSet('Auto', 'AzureCli', 'MicrosoftGraph')]
    [string] $SignIn = 'Auto',

    [securestring] $GraphAccessToken,

    [switch] $PassThru,

    [Parameter(DontShow)]
    [AllowNull()]
    [scriptblock] $TestGraphInvoker
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($TenantId) { $TenantId = ([guid] $TenantId).ToString() }
$GraphRoot = 'https://graph.microsoft.com/v1.0'
$GraphResourceAppId = '00000003-0000-0000-c000-000000000000'
$DefenderEndpointResourceAppId = 'fc780465-2017-40d4-a0c5-307022471b92'
$MarkerTag = 'defender-xdr-rbac-studio'
$ModeTag = "defender-xdr-rbac-studio:$($Mode.ToLowerInvariant())"
$GraphSessionOpened = $false
$ReplicationAttempts = 6
$ReplicationDelaySeconds = if ($null -ne $TestGraphInvoker) { 0 } else { 5 }

function Write-Step {
    param([Parameter(Mandatory)][string] $Message)
    Write-Host "  - $Message"
}

function ConvertTo-PlainText {
    param([Parameter(Mandatory)][securestring] $Value)
    return [System.Net.NetworkCredential]::new('', $Value).Password
}

function New-BearerGraphInvoker {
    # One code path for the Azure CLI token and a token passed by the caller.
    # Requests go to the fixed Microsoft Graph v1.0 origin only and never
    # follow redirects, so the token cannot be forwarded anywhere else.
    param([Parameter(Mandatory)][securestring] $AccessToken)
    $root = $GraphRoot
    return {
        param([string] $Method, [string] $Uri, $Body)
        if (-not $Uri.StartsWith("$root/", [System.StringComparison]::Ordinal)) {
            throw "Refusing to send a request outside ${root}: $Uri"
        }
        $parameters = @{
            Method = $Method
            Uri = $Uri
            Headers = @{ Authorization = "Bearer $([System.Net.NetworkCredential]::new('', $AccessToken).Password)" }
            SkipHttpErrorCheck = $true
            MaximumRedirection = 0
            TimeoutSec = 60
            ErrorAction = 'Stop'
        }
        if ($null -ne $Body) {
            $parameters['Body'] = [System.Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 12 -Compress))
            $parameters['ContentType'] = 'application/json; charset=utf-8'
        }
        $response = Invoke-WebRequest @parameters
        $text = if ($response.Content -is [byte[]]) { [System.Text.Encoding]::UTF8.GetString($response.Content) } else { [string] $response.Content }
        $parsed = $null
        if (-not [string]::IsNullOrWhiteSpace($text)) {
            try { $parsed = $text | ConvertFrom-Json -AsHashtable } catch { $parsed = @{ raw = $text } }
        }
        return @{ StatusCode = [int] $response.StatusCode; Body = $parsed }
    }.GetNewClosure()
}

function New-AzureCliGraphInvoker {
    $arguments = @('account', 'get-access-token', '--resource-type', 'ms-graph', '--output', 'json', '--only-show-errors')
    if ($script:TenantId) { $arguments += @('--tenant', $script:TenantId.ToString()) }
    $output = & az @arguments 2>&1
    if ($LASTEXITCODE -ne 0) {
        $hint = if ($script:TenantId) { "az login --tenant $($script:TenantId) --allow-no-subscriptions" } else { 'az login --allow-no-subscriptions' }
        throw "The Azure CLI has no usable sign-in for Microsoft Graph. Sign in first and run this script again:`n    $hint`nAzure CLI said: $(($output | Out-String).Trim())"
    }
    $token = (($output | Out-String) | ConvertFrom-Json).accessToken
    if ([string]::IsNullOrWhiteSpace($token)) { throw 'The Azure CLI returned no access token for Microsoft Graph.' }
    return New-BearerGraphInvoker -AccessToken (ConvertTo-SecureString -String $token -AsPlainText -Force)
}

function New-MicrosoftGraphModuleInvoker {
    param([Parameter(Mandatory)][string[]] $Scopes)
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    $command = Get-Command Invoke-MgGraphRequest
    if (-not $command.Parameters.ContainsKey('SkipHttpErrorCheck') -or -not $command.Parameters.ContainsKey('StatusCodeVariable')) {
        throw 'The installed Microsoft.Graph.Authentication module is too old. Update it (Update-Module Microsoft.Graph.Authentication) or use the Azure CLI with -SignIn AzureCli.'
    }
    Write-Step "This sign-in asks for temporary write scopes to create the app registration: $($Scopes -join ', ')"
    Write-Step 'The new app registration does not receive these scopes, and the session is closed at the end'
    $connect = @{ Scopes = $Scopes; NoWelcome = $true; ContextScope = 'Process' }
    if ($script:TenantId) { $connect['TenantId'] = $script:TenantId.ToString() }
    Connect-MgGraph @connect | Out-Null
    $script:GraphSessionOpened = $true
    return {
        param([string] $Method, [string] $Uri, $Body)
        $parameters = @{
            Method = $Method
            Uri = $Uri
            OutputType = 'Hashtable'
            SkipHttpErrorCheck = $true
            StatusCodeVariable = 'graphStatusCode'
            ErrorAction = 'Stop'
        }
        if ($null -ne $Body) {
            $parameters['Body'] = ($Body | ConvertTo-Json -Depth 12 -Compress)
            $parameters['ContentType'] = 'application/json'
        }
        $parsed = Invoke-MgGraphRequest @parameters
        return @{ StatusCode = [int] $graphStatusCode; Body = $parsed }
    }
}

function Close-MicrosoftGraphSession {
    # Closes only the session that New-MicrosoftGraphModuleInvoker has opened.
    if (-not $script:GraphSessionOpened) { return }
    $script:GraphSessionOpened = $false
    try {
        Disconnect-MgGraph | Out-Null
        Write-Host 'The Microsoft Graph PowerShell session of this script is closed.'
    }
    catch {
        Write-Warning 'The Microsoft Graph PowerShell session could not be closed. Run Disconnect-MgGraph or close this window.'
    }
    Write-Host 'A consent that you gave in this sign-in remains on the Microsoft application "Microsoft Graph Command Line Tools".'
    Write-Host 'To revoke it: Microsoft Entra admin center > Enterprise applications > Microsoft Graph Command Line Tools > Permissions.'
    Write-Host ''
}

function Resolve-GraphInvoker {
    if ($null -ne $TestGraphInvoker) {
        Write-Warning 'Test mode: every Microsoft Graph request is routed through -TestGraphInvoker instead of the network. Use it for offline tests only.'
        return $TestGraphInvoker
    }
    if ($null -ne $GraphAccessToken) { return New-BearerGraphInvoker -AccessToken $GraphAccessToken }

    $scopes = [System.Collections.Generic.List[string]]::new()
    $scopes.Add('Application.ReadWrite.All')
    if (-not $Remove -and -not $SkipAdminConsent) {
        $scopes.Add($(if ($Mode -eq 'Exporter') { 'DelegatedPermissionGrant.ReadWrite.All' } else { 'AppRoleAssignment.ReadWrite.All' }))
    }

    $hasAzureCli = $null -ne (Get-Command az -ErrorAction SilentlyContinue)
    $hasGraphModule = $null -ne (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication | Select-Object -First 1)
    $choice = $SignIn
    if ($choice -eq 'Auto') {
        $choice = if ($hasAzureCli) { 'AzureCli' } elseif ($hasGraphModule) { 'MicrosoftGraph' } else { 'None' }
    }
    switch ($choice) {
        'AzureCli' {
            if (-not $hasAzureCli) { throw 'The Azure CLI ("az") is not installed. Install it from https://aka.ms/azure-cli or use -SignIn MicrosoftGraph.' }
            Write-Step 'Sign-in: Azure CLI'
            return New-AzureCliGraphInvoker
        }
        'MicrosoftGraph' {
            if (-not $hasGraphModule) { throw 'The module Microsoft.Graph.Authentication is not installed. Install it with "Install-Module Microsoft.Graph.Authentication -Scope CurrentUser" or use -SignIn AzureCli.' }
            Write-Step 'Sign-in: Microsoft Graph PowerShell (a browser window or device code may appear)'
            return New-MicrosoftGraphModuleInvoker -Scopes $scopes.ToArray()
        }
        default {
            throw @'
No sign-in tool was found. Use one of these and run the script again:
    1. Azure CLI:        install from https://aka.ms/azure-cli, then "az login --allow-no-subscriptions"
    2. Microsoft Graph:  Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
    3. Azure Cloud Shell (https://shell.azure.com) already has the Azure CLI and is signed in.
'@
        }
    }
}

function Get-GraphErrorText {
    param($Response)
    $body = $Response.Body
    if ($body -is [System.Collections.IDictionary] -and $body['error'] -is [System.Collections.IDictionary]) {
        return "$($body['error']['code']): $($body['error']['message'])"
    }
    return "HTTP $($Response.StatusCode)"
}

function Invoke-Graph {
    # Returns the response; throws on every status that is not listed in
    # -Accept, with the Microsoft error text and a hint for the common causes.
    param(
        [Parameter(Mandatory)][ValidateSet('GET', 'POST', 'PATCH', 'DELETE')][string] $Method,
        [Parameter(Mandatory)][string] $Path,
        $Body = $null,
        [int[]] $Accept = @(200, 201, 204),
        [Parameter(Mandatory)][string] $Purpose
    )
    $response = & $script:GraphInvoker $Method "$GraphRoot$Path" $Body
    if ($Accept -contains $response.StatusCode) { return $response }
    throw (New-GraphFailure -Response $response -Purpose $Purpose)
}

function New-GraphFailure {
    param([Parameter(Mandatory)] $Response, [Parameter(Mandatory)][string] $Purpose)
    $response = $Response
    $detail = Get-GraphErrorText -Response $response
    $hint = switch ($response.StatusCode) {
        401 { ' The sign-in has expired or is not valid for Microsoft Graph. Sign in again.' }
        403 { ' Your account lacks the Microsoft Entra role for this step; see "Get-Help ./Initialize-DefenderRbacAccess.ps1" for the required roles.' }
        default { '' }
    }
    $exception = [System.InvalidOperationException]::new("Could not $Purpose (HTTP $($response.StatusCode)). $detail$hint")
    $exception.Data['StatusCode'] = $response.StatusCode
    return $exception
}

function Invoke-GraphWithReplicationRetry {
    # A new application or service principal needs a few seconds until every
    # Microsoft Entra replica knows it. Until then, a follow-up call can
    # answer 400 or 404. Those two are retried; everything else fails at once.
    param(
        [Parameter(Mandatory)][string] $Method,
        [Parameter(Mandatory)][string] $Path,
        $Body = $null,
        [Parameter(Mandatory)][string] $Purpose
    )
    for ($attempt = 1; $attempt -le $ReplicationAttempts; $attempt += 1) {
        $response = & $script:GraphInvoker $Method "$GraphRoot$Path" $Body
        if (@(200, 201, 204) -contains $response.StatusCode) { return $response }
        if (@(400, 404) -notcontains $response.StatusCode -or $attempt -eq $ReplicationAttempts) {
            throw (New-GraphFailure -Response $response -Purpose $Purpose)
        }
        Write-Step "Microsoft Entra is still replicating the new object; waiting $ReplicationDelaySeconds seconds (attempt $attempt of $ReplicationAttempts)"
        if ($ReplicationDelaySeconds -gt 0) { Start-Sleep -Seconds $ReplicationDelaySeconds }
    }
}

function Get-GraphCollection {
    param([Parameter(Mandatory)][string] $Path, [Parameter(Mandatory)][string] $Purpose)
    $response = Invoke-Graph -Method GET -Path $Path -Accept @(200) -Purpose $Purpose
    $value = if ($response.Body -is [System.Collections.IDictionary]) { $response.Body['value'] } else { $null }
    return , @($value | Where-Object { $null -ne $_ })
}

function ConvertTo-ODataLiteral {
    param([Parameter(Mandatory)][string] $Value)
    return [uri]::EscapeDataString("'" + $Value.Replace("'", "''") + "'")
}

function Get-ResourceServicePrincipal {
    param([Parameter(Mandatory)][string] $AppId, [Parameter(Mandatory)][string] $Name)
    $filter = [uri]::EscapeDataString("appId eq '$AppId'")
    $found = Get-GraphCollection -Path "/servicePrincipals?`$filter=$filter&`$select=id,appId,displayName,appRoles,oauth2PermissionScopes" -Purpose "read the service principal of $Name"
    if ($found.Count -eq 0) { return $null }
    return $found[0]
}

function Resolve-PermissionId {
    param(
        [Parameter(Mandatory)] $Resource,
        [Parameter(Mandatory)][string] $ResourceName,
        [Parameter(Mandatory)][string] $Value,
        [Parameter(Mandatory)][ValidateSet('Scope', 'Role')][string] $Type
    )
    $list = if ($Type -eq 'Scope') { $Resource['oauth2PermissionScopes'] } else { $Resource['appRoles'] }
    $match = @($list | Where-Object { $null -ne $_ -and $_['value'] -ceq $Value })
    if ($match.Count -ne 1) {
        $kind = if ($Type -eq 'Scope') { 'delegated permission' } else { 'application permission' }
        throw "$ResourceName does not offer the $kind '$Value' in this tenant. Nothing was changed."
    }
    return [string] $match[0]['id']
}

function New-CollectorCertificate {
    param([Parameter(Mandatory)][int] $ValidityDays)
    $rsa = [System.Security.Cryptography.RSA]::Create(3072)
    try {
        $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=defender-rbac-collection-service',
            $rsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $now = [System.DateTimeOffset]::UtcNow
        $certificate = $request.CreateSelfSigned($now.AddMinutes(-5), $now.AddDays($ValidityDays))
        $pem = $rsa.ExportPkcs8PrivateKeyPem() + "`n" + $certificate.ExportCertificatePem() + "`n"
        return @{
            Pem = $pem
            PublicCertificate = [System.Convert]::ToBase64String($certificate.RawData)
            NotAfter = $certificate.NotAfter.ToUniversalTime()
            Thumbprint = $certificate.Thumbprint
        }
    }
    finally { $rsa.Dispose() }
}

function Read-CollectorCertificate {
    # Reads only the public certificate from an existing PEM file.
    param([Parameter(Mandatory)][string] $Path)
    $text = [System.IO.File]::ReadAllText($Path)
    $block = [regex]::Match($text, '-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----')
    if (-not $block.Success) { throw "The file $Path contains no certificate. Use -RenewCertificate to create a new one." }
    $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($block.Value)
    return @{
        PublicCertificate = [System.Convert]::ToBase64String($certificate.RawData)
        NotAfter = $certificate.NotAfter.ToUniversalTime()
        Thumbprint = $certificate.Thumbprint
    }
}

function Write-ProtectedFile {
    # Writes the PEM file through a temporary name and moves it into place.
    # On Linux and macOS the file is created with mode 0600. On Windows it
    # inherits the access rights of its directory.
    param([Parameter(Mandatory)][string] $Path, [Parameter(Mandatory)][string] $Content)
    $directory = [System.IO.Path]::GetDirectoryName($Path)
    if (-not [System.IO.Directory]::Exists($directory)) {
        [void] [System.IO.Directory]::CreateDirectory($directory)
        if (-not $IsWindows) {
            [System.IO.File]::SetUnixFileMode($directory, [System.IO.UnixFileMode] 'UserRead, UserWrite, UserExecute')
        }
    }
    $temporary = "$Path.$([guid]::NewGuid().ToString('N')).tmp"
    $options = [System.IO.FileStreamOptions]::new()
    $options.Mode = [System.IO.FileMode]::CreateNew
    $options.Access = [System.IO.FileAccess]::Write
    $options.Share = [System.IO.FileShare]::None
    if (-not $IsWindows) { $options.UnixCreateMode = [System.IO.UnixFileMode] 'UserRead, UserWrite' }
    try {
        $stream = [System.IO.FileStream]::new($temporary, $options)
        try {
            $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($Content)
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Flush($true)
        }
        finally { $stream.Dispose() }
        [System.IO.File]::Move($temporary, $Path, $true)
    }
    finally {
        if ([System.IO.File]::Exists($temporary)) { [System.IO.File]::Delete($temporary) }
    }
}

function Get-ExistingApplicationConcern {
    # Lists every reason why an existing app registration must not be given
    # permissions and consent. An empty result means: only the signed-in
    # account owns it and it carries no credential this script did not create.
    param([Parameter(Mandatory)] $Application)
    $objectId = [string] $Application['id']

    if (@($Application['passwordCredentials'] | Where-Object { $null -ne $_ }).Count -gt 0) {
        'it has a client secret; this script never creates one'
    }
    if ($Mode -eq 'Exporter' -and @($Application['keyCredentials'] | Where-Object { $null -ne $_ }).Count -gt 0) {
        'it has a certificate; the exporter app registration needs none'
    }

    $federated = Get-GraphCollection -Path "/applications/$objectId/federatedIdentityCredentials?`$select=id" -Purpose 'read the federated credentials of the existing app registration'
    if ($federated.Count -gt 0) {
        'it has a federated credential; this script never creates one'
    }

    $owners = Get-GraphCollection -Path "/applications/$objectId/owners?`$select=id" -Purpose 'read the owners of the existing app registration'
    if ($owners.Count -gt 0) {
        # An app-only sign-in has no "me"; then every owner counts as foreign.
        $me = & $script:GraphInvoker 'GET' "$GraphRoot/me?`$select=id" $null
        $myId = if ($me.StatusCode -eq 200 -and $me.Body -is [System.Collections.IDictionary]) { [string] $me.Body['id'] } else { '' }
        $foreign = @($owners | Where-Object { -not $myId -or -not [string]::Equals([string] $_['id'], $myId, [System.StringComparison]::OrdinalIgnoreCase) })
        if ($foreign.Count -gt 0) {
            "it has $($foreign.Count) owner(s) other than the signed-in account (object ID $(@($foreign | ForEach-Object { $_['id'] }) -join ', ')); an owner can add a credential at any time"
        }
    }
}

function Format-QuotedPath {
    param([Parameter(Mandatory)][string] $Path)
    if ($Path -match '\s') { return '"' + $Path + '"' }
    return $Path
}

function Invoke-Setup {
    Write-Host ''
    Write-Host 'Defender XDR access assurance workbench: tenant access setup'
    Write-Host ''

    $script:GraphInvoker = Resolve-GraphInvoker

    # --- 1. Which tenant is this? -----------------------------------------
    $organizations = Get-GraphCollection -Path '/organization?$select=id,displayName' -Purpose 'read the tenant name'
    if ($organizations.Count -ne 1) { throw 'Microsoft Graph did not return exactly one organization for this sign-in.' }
    $tenant = [string] $organizations[0]['id']
    $tenantName = [string] $organizations[0]['displayName']
    if ($script:TenantId -and -not [string]::Equals($tenant, $script:TenantId.ToString(), [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "You are signed in to the tenant '$tenantName' ($tenant), but -TenantId names $($script:TenantId). Sign in to the right tenant. Nothing was changed."
    }
    $tenantLabel = "$tenantName ($tenant)"
    Write-Step "Tenant: $tenantLabel"

    # --- 2. Is there already an app registration from this script? ---------
    $name = if ($DisplayName) { $DisplayName } elseif ($Mode -eq 'Exporter') { 'Defender RBAC Workbench - snapshot export (read-only)' } else { 'Defender RBAC Workbench - collection service (read-only)' }
    $existing = Get-GraphCollection -Path "/applications?`$filter=displayName eq $(ConvertTo-ODataLiteral -Value $name)&`$select=id,appId,displayName,tags,passwordCredentials,keyCredentials" -Purpose 'look for an existing app registration'
    if ($existing.Count -gt 1) {
        throw "There are $($existing.Count) app registrations named '$name'. Choose another name with -DisplayName or clean up in the Microsoft Entra admin center. Nothing was changed."
    }
    $application = if ($existing.Count -eq 1) { $existing[0] } else { $null }
    if ($null -ne $application -and @($application['tags']) -notcontains $ModeTag) {
        throw "An app registration named '$name' exists, but this script did not create it for -Mode $Mode (the tag '$ModeTag' is missing). It is left untouched. Choose another name with -DisplayName."
    }

    # --- Remove -----------------------------------------------------------
    if ($Remove) {
        if ($null -eq $application) {
            Write-Step "No app registration named '$name' exists. Nothing to remove."
            return @{ Tenant = $tenant; Removed = $false }
        }
        Write-Host ''
        Write-Host "Plan: delete the app registration '$name' (application ID $($application['appId']))."
        Write-Host 'Microsoft Entra keeps a deleted app registration for 30 days under "Deleted applications".'
        if (-not $PSCmdlet.ShouldProcess($tenantLabel, "Delete the app registration '$name'")) {
            Write-Host 'Nothing was changed.'
            return @{ Tenant = $tenant; Removed = $false }
        }
        [void] (Invoke-Graph -Method DELETE -Path "/applications/$($application['id'])" -Accept @(204) -Purpose 'delete the app registration')
        Write-Host ''
        Write-Host "Done. The app registration '$name' is deleted."
        if ($Mode -eq 'CollectionService') { Write-Host 'Delete the local PEM file of the collection service yourself; it is useless now.' }
        return @{ Tenant = $tenant; Removed = $true }
    }

    # --- 2b. Is the existing app registration safe to reuse? ----------------
    # Name and tag can be set by anyone who may register applications. Before
    # the app receives permissions and consent, nobody else may hold a way to
    # sign in as it: no foreign owner, no client secret, no federated
    # credential and, for the exporter, no certificate.
    if ($null -ne $application) {
        $concerns = @(Get-ExistingApplicationConcern -Application $application)
        if ($concerns.Count -gt 0) {
            throw @"
The app registration '$name' (application ID $($application['appId'])) exists, but it is not safe to reuse:
$(($concerns | ForEach-Object { "    - $_" }) -join [Environment]::NewLine)
Granting consent now could give someone else read access to this tenant through that app. Review it in the Microsoft Entra admin center (Owners, Certificates & secrets) and remove what you do not recognize, or delete the app registration, or choose another name with -DisplayName. Nothing was changed.
"@
        }
    }

    # --- 3. Resolve the read permissions from the tenant itself ------------
    $permissionType = if ($Mode -eq 'Exporter') { 'Scope' } else { 'Role' }
    $graphPermissions = [System.Collections.Generic.List[string]]::new()
    $graphPermissions.AddRange([string[]] @('RoleManagement.Read.Defender', 'Directory.Read.All', 'RoleManagement.Read.Directory'))
    if ($IncludeHiddenMembership) { $graphPermissions.Add('Member.Read.Hidden') }

    $graphResource = Get-ResourceServicePrincipal -AppId $GraphResourceAppId -Name 'Microsoft Graph'
    if ($null -eq $graphResource) { throw 'The Microsoft Graph service principal was not found in this tenant.' }
    $resources = [System.Collections.Generic.List[hashtable]]::new()
    $resources.Add(@{
        Name = 'Microsoft Graph'
        AppId = $GraphResourceAppId
        ObjectId = [string] $graphResource['id']
        Permissions = @($graphPermissions | ForEach-Object { @{ Value = $_; Id = (Resolve-PermissionId -Resource $graphResource -ResourceName 'Microsoft Graph' -Value $_ -Type $permissionType) } })
    })
    if ($IncludeDeviceInventory) {
        $deviceResource = Get-ResourceServicePrincipal -AppId $DefenderEndpointResourceAppId -Name 'WindowsDefenderATP'
        if ($null -eq $deviceResource) {
            throw 'The API "WindowsDefenderATP" (Microsoft Defender for Endpoint) does not exist in this tenant, so the device inventory cannot be read. Run the script again without -IncludeDeviceInventory. Nothing was changed.'
        }
        $deviceValue = if ($Mode -eq 'Exporter') { 'Machine.Read' } else { 'Machine.Read.All' }
        $resources.Add(@{
            Name = 'WindowsDefenderATP'
            AppId = $DefenderEndpointResourceAppId
            ObjectId = [string] $deviceResource['id']
            Permissions = @(@{ Value = $deviceValue; Id = (Resolve-PermissionId -Resource $deviceResource -ResourceName 'WindowsDefenderATP' -Value $deviceValue -Type $permissionType) })
        })
    }
    $requiredResourceAccess = @($resources | ForEach-Object {
        @{
            resourceAppId = $_.AppId
            resourceAccess = @($_.Permissions | ForEach-Object { @{ id = $_.Id; type = $permissionType } })
        }
    })

    # --- 4. Certificate plan (collection service only) ---------------------
    $certificatePath = $null
    $certificate = $null
    $certificateAction = 'none'
    if ($Mode -eq 'CollectionService') {
        $directory = if ($CertificateDirectory) { $CertificateDirectory } else { Join-Path $HOME '.defender-rbac-studio' }
        $directory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($directory)
        $certificatePath = Join-Path $directory "collection-service-$tenant.pem"
        $fileExists = [System.IO.File]::Exists($certificatePath)
        if ($fileExists -and -not $RenewCertificate) {
            $certificate = Read-CollectorCertificate -Path $certificatePath
            if ($certificate.NotAfter -le [System.DateTime]::UtcNow) {
                $certificate = $null
                $certificateAction = 'create'
            }
            elseif ($null -eq $application) { $certificateAction = 'upload-existing' }
            else { $certificateAction = 'keep' }
        }
        else { $certificateAction = 'create' }
    }

    # --- 5. Show the plan and ask once -------------------------------------
    $permissionKind = if ($Mode -eq 'Exporter') { 'delegated' } else { 'application' }
    Write-Host ''
    Write-Host 'Plan:'
    if ($null -eq $application) { Write-Step "Create the app registration '$name' (single tenant$(if ($Mode -eq 'Exporter') { ', public client flows allowed' }))" }
    else { Write-Step "Update the existing app registration '$name' (application ID $($application['appId']))" }
    foreach ($resource in $resources) {
        Write-Step "Read permissions ($permissionKind) of $($resource.Name): $(@($resource.Permissions | ForEach-Object { $_.Value }) -join ', ')"
    }
    if ($SkipAdminConsent) { Write-Step 'Admin consent: skipped, an administrator grants it in the portal' }
    else { Write-Step 'Grant admin consent for exactly these permissions' }
    switch ($certificateAction) {
        'create' { Write-Step "Create a certificate (RSA 3072, valid $CertificateValidityDays days), upload its public part and write the private key to $certificatePath" }
        'upload-existing' { Write-Step "Upload the public part of the existing certificate in $certificatePath" }
        'keep' { Write-Step "Keep the existing certificate in $certificatePath (valid until $($certificate.NotAfter.ToString('yyyy-MM-dd'))) as the only registered certificate" }
    }
    Write-Step 'The app registration gets no write permission and no client secret; the script changes no other object in the tenant'
    Write-Host ''

    if (-not $PSCmdlet.ShouldProcess($tenantLabel, "Set up the read-only app registration '$name'")) {
        Write-Host 'Nothing was changed.'
        return @{ Tenant = $tenant; Changed = $false }
    }

    # --- 6. Application ----------------------------------------------------
    $applicationBody = @{
        displayName = $name
        signInAudience = 'AzureADMyOrg'
        isFallbackPublicClient = ($Mode -eq 'Exporter')
        tags = @($MarkerTag, $ModeTag)
        requiredResourceAccess = $requiredResourceAccess
    }
    $temporaryCertificatePath = $null
    if ($certificateAction -eq 'create') {
        $certificate = New-CollectorCertificate -ValidityDays $CertificateValidityDays
        # The key is on disk before the certificate is registered, so that a
        # registered certificate can never exist without its private key.
        $temporaryCertificatePath = "$certificatePath.pending"
        Write-ProtectedFile -Path $temporaryCertificatePath -Content $certificate.Pem
        $certificate.Remove('Pem')
    }
    try {
        # Also on 'keep': PATCH replaces the whole list, so a certificate that
        # is not the local one cannot stay registered.
        if ($certificateAction -in @('create', 'upload-existing', 'keep')) {
            $applicationBody['keyCredentials'] = @(@{
                type = 'AsymmetricX509Cert'
                usage = 'Verify'
                key = $certificate.PublicCertificate
                displayName = 'defender-rbac-collection-service'
            })
        }
        if ($null -eq $application) {
            $created = Invoke-Graph -Method POST -Path '/applications' -Body $applicationBody -Accept @(201) -Purpose 'create the app registration'
            $application = $created.Body
            Write-Step "App registration created: application ID $($application['appId'])"
        }
        else {
            [void] (Invoke-Graph -Method PATCH -Path "/applications/$($application['id'])" -Body $applicationBody -Accept @(204) -Purpose 'update the app registration')
            Write-Step 'App registration updated'
        }
        if ($null -ne $temporaryCertificatePath) {
            [System.IO.File]::Move($temporaryCertificatePath, $certificatePath, $true)
            $temporaryCertificatePath = $null
            Write-Step "Certificate written: $certificatePath (valid until $($certificate.NotAfter.ToString('yyyy-MM-dd')))"
        }
    }
    finally {
        if ($null -ne $temporaryCertificatePath -and [System.IO.File]::Exists($temporaryCertificatePath)) { [System.IO.File]::Delete($temporaryCertificatePath) }
    }
    $appId = [string] $application['appId']

    # --- 7. Service principal ---------------------------------------------
    $principalFilter = [uri]::EscapeDataString("appId eq '$appId'")
    $principals = Get-GraphCollection -Path "/servicePrincipals?`$filter=$principalFilter&`$select=id" -Purpose 'look for the service principal'
    if ($principals.Count -gt 0) { $principalId = [string] $principals[0]['id'] }
    else {
        $principal = Invoke-GraphWithReplicationRetry -Method POST -Path '/servicePrincipals' -Body @{ appId = $appId } -Purpose 'create the service principal'
        $principalId = [string] $principal.Body['id']
        Write-Step 'Service principal created'
    }

    # --- 8. Admin consent --------------------------------------------------
    $consent = 'granted'
    if ($SkipAdminConsent) { $consent = 'pending' }
    else {
        try {
            foreach ($resource in $resources) {
                $values = @($resource.Permissions | ForEach-Object { $_.Value })
                if ($Mode -eq 'Exporter') {
                    $grantFilter = [uri]::EscapeDataString("clientId eq '$principalId' and resourceId eq '$($resource.ObjectId)'")
                    $allGrants = Get-GraphCollection -Path "/oauth2PermissionGrants?`$filter=$grantFilter" -Purpose 'read the existing consent'
                    $grants = @($allGrants | Where-Object { $_['consentType'] -eq 'AllPrincipals' })
                    if ($grants.Count -eq 0) {
                        [void] (Invoke-GraphWithReplicationRetry -Method POST -Path '/oauth2PermissionGrants' -Body @{
                            clientId = $principalId
                            consentType = 'AllPrincipals'
                            resourceId = $resource.ObjectId
                            scope = ($values -join ' ')
                        } -Purpose "grant admin consent for $($resource.Name)")
                    }
                    else {
                        # The app registration belongs to this script, so the
                        # consent is set to exactly the planned read scopes.
                        $current = @(([string] $grants[0]['scope']).Split(' ', [System.StringSplitOptions]::RemoveEmptyEntries) | Sort-Object)
                        if (($current -join ' ') -cne (@($values | Sort-Object) -join ' ')) {
                            [void] (Invoke-Graph -Method PATCH -Path "/oauth2PermissionGrants/$($grants[0]['id'])" -Body @{ scope = ($values -join ' ') } -Accept @(204) -Purpose "update the admin consent for $($resource.Name)")
                        }
                    }
                }
                else {
                    $assigned = Get-GraphCollection -Path "/servicePrincipals/$principalId/appRoleAssignments" -Purpose 'read the existing consent'
                    foreach ($permission in $resource.Permissions) {
                        $already = @($assigned | Where-Object { $_['resourceId'] -eq $resource.ObjectId -and $_['appRoleId'] -eq $permission.Id })
                        if ($already.Count -gt 0) { continue }
                        [void] (Invoke-GraphWithReplicationRetry -Method POST -Path "/servicePrincipals/$principalId/appRoleAssignments" -Body @{
                            principalId = $principalId
                            resourceId = $resource.ObjectId
                            appRoleId = $permission.Id
                        } -Purpose "grant admin consent for $($permission.Value)")
                    }
                }
                Write-Step "Admin consent granted: $($values -join ', ')"
            }
        }
        catch {
            if ($_.Exception.Data['StatusCode'] -ne 403) { throw }
            $consent = 'pending'
            Write-Warning 'The app registration exists, but your account may not grant admin consent. Ask an administrator to grant it (see below).'
        }
    }

    # --- 9. What to do next ------------------------------------------------
    $consentUrl = "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationMenuBlade/~/CallAnAPI/appId/$appId"
    Write-Host ''
    if ($consent -eq 'granted') { Write-Host 'Done. Your tenant is ready.' }
    else {
        Write-Host 'Almost done. One step is left for an administrator:'
        Write-Host "    Open $consentUrl"
        Write-Host "    and choose `"Grant admin consent for $tenantName`"."
        Write-Host "    (Microsoft Entra admin center > App registrations > $name > API permissions)"
    }
    Write-Host ''
    Write-Host "    Tenant ID:       $tenant"
    Write-Host "    Application ID:  $appId"
    if ($null -ne $certificatePath) { Write-Host "    Certificate:     $certificatePath" }
    Write-Host ''
    if ($Mode -eq 'Exporter') {
        $profileArgument = if ($IncludeDeviceInventory) { ' -AnalysisProfile Full' } else { '' }
        Write-Host 'Next, check the sign-in. This reads the tenant name and nothing else:'
        Write-Host ''
        Write-Host "    ./Export-DefenderRbacSnapshot.ps1 -TenantId $tenant -GraphClientId $appId -WhatIfPermissions"
        Write-Host ''
        Write-Host 'Then create the data state:'
        Write-Host ''
        Write-Host "    ./Export-DefenderRbacSnapshot.ps1 -TenantId $tenant -GraphClientId $appId$profileArgument -OutFile snapshot.json"
        Write-Host ''
        Write-Host 'Both commands show a Microsoft address and a code. Open the address in your browser,'
        Write-Host 'enter the code and sign in with an account that may read the Defender permissions'
        Write-Host '(usually Security Administrator).'
        Write-Host 'If the browser reports that access is blocked, your organization may not allow the sign-in'
        Write-Host 'with a code. Then press Ctrl+C, run the following command in the same window and use'
        Write-Host '-UseMgGraphSession instead of -GraphClientId in both commands:'
        Write-Host ''
        Write-Host "    Connect-MgGraph -TenantId $tenant -Scopes $($graphPermissions -join ',') -ContextScope Process"
        Write-Host ''
        if ($IncludeDeviceInventory) {
            Write-Host 'In that case the device inventory (-AnalysisProfile Full) also needs -MdeAccessToken.'
            Write-Host ''
        }
        Write-Host 'No Microsoft Entra ID P2 license? Add -ExcludePim to the second command.'
        Write-Host ''
        Write-Host 'Finally open the application, go to "Data import and output", choose "Refresh data state"'
        Write-Host 'on the card "Current data state" and select snapshot.json.'
        Write-Host ''
        Write-Host 'To undo this setup later: ./Initialize-DefenderRbacAccess.ps1 -Remove'
    }
    else {
        $deviceArgument = if ($IncludeDeviceInventory) { ' --include-mde-machines' } else { '' }
        Write-Host 'Next, run the collection service once. This needs Node.js 24.14.1 or newer and,'
        Write-Host 'once, "npm ci" in the directory of this script:'
        Write-Host ''
        Write-Host "    npm run sync:tenant -- --tenant-id $tenant --client-id $appId --certificate-file $(Format-QuotedPath -Path $certificatePath) --include-entra-roles --include-pim$deviceArgument --once"
        Write-Host ''
        Write-Host 'Then start the application and choose "Open tenant overview" under "Data import and output":'
        Write-Host ''
        Write-Host '    npm run dev:live:connected'
        Write-Host ''
        Write-Host 'For continuously current data, leave the first command running without --once'
        Write-Host 'in a second terminal.'
        Write-Host 'No Microsoft Entra ID P2 license? Leave out --include-pim.'
        Write-Host ''
        Write-Host 'To undo this setup later: ./Initialize-DefenderRbacAccess.ps1 -Mode CollectionService -Remove'
    }
    Write-Host 'A fresh consent can take a minute to arrive everywhere. If the first sign-in reports a missing permission, wait briefly and repeat.'
    Write-Host ''

    return @{
        Tenant = $tenant
        TenantName = $tenantName
        Mode = $Mode
        ApplicationId = $appId
        DisplayName = $name
        CertificateFile = $certificatePath
        AdminConsent = $consent
        Changed = $true
    }
}

try {
    $result = Invoke-Setup
    if ($PassThru) { [pscustomobject] $result }
}
catch {
    Write-Host ''
    Write-Host "Setup failed: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host ''
    exit 1
}
finally {
    Close-MicrosoftGraphSession
}

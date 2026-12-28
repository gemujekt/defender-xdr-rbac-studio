Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ContentHashContext = 'defender-rbac-tenant-snapshot-content-v1'
$script:SnapshotSchemaVersion = '1.0.0'
# Written to producer.release of every snapshot, so that a file shows which
# version of the scripts created it.
$script:ExporterRelease = '0.5.1'
$script:SnapshotCollections = @(
    'defenderRoleDefinitions',
    'defenderRoleAssignments',
    'defenderCustomAppScopes',
    'entraRoleDefinitions',
    'entraRoleAssignments',
    'pimActiveInstances',
    'pimEligibleInstances',
    'principals',
    'groupMemberships',
    'devices',
    'deviceGroupObservations'
)
$script:RequiredCollections = @(
    'defenderRoleDefinitions',
    'defenderRoleAssignments',
    'defenderCustomAppScopes',
    'principals'
)
$script:Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
$script:StrictUtf8NoBom = [System.Text.UTF8Encoding]::new($false, $true)
$script:JsonStringSpecialPattern = [regex]::new('[\x00-\x1F"\\\uD800-\uDFFF]', 'CultureInvariant, Compiled')
$script:UnpairedSurrogatePattern = [regex]::new('[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]', 'CultureInvariant')
# Import limits of the application: src/application/import-text-assessment.mjs
# and PROJECT_PRINCIPAL_LIMIT in src/presentation/index.template.html.
$script:ApplicationImportMaxBytes = 33554432L
$script:ApplicationImportMaxValues = 1000000L
$script:ApplicationProjectMaxPrincipals = 20000
$script:JsonControlPattern = [regex]::new('[\x00-\x1F]', 'CultureInvariant')
$script:DefaultCollectionMaxPages = 1000
$script:DefaultCollectionMaxTotalBytes = 268435456
$script:DefaultCollectionMaxElapsedSeconds = 1800
$script:DefaultGraphRequestTimeoutSeconds = 300
$script:DefaultHttpRequestTimeoutSeconds = 60
$script:DefaultHttpResponseMaxBytes = 67108864
$script:DefaultHttpResponseMaxHeaderBytes = 65536
$script:DefaultIdentityRequestTimeoutSeconds = 30
$script:DefaultIdentityResponseMaxBytes = 1048576
$script:DefaultDeviceCodeTimeoutSeconds = 900
$script:DefaultExportMaxRequests = 5000
$script:DefaultExportMaxResponseBytes = 67108864
$script:DefaultExportMaxEntities = 100000
$script:DefaultExportMaxElapsedSeconds = 900
$script:DefaultSnapshotOutputMaxBytes = 134217728
$script:MaximumCollectionUriLength = 8192
# Microsoft Graph and MDE status codes that are retried with Retry-After or an
# exponential backoff. Matches the Microsoft Graph SDK retry handler.
$script:RetryableHttpStatusCodes = @(429, 503, 504)
# Transport boundaries that indicate a transient connection failure before a
# complete response was available. They are retried like 503/504.
$script:RetryableTransportBoundaryKinds = @(
    'graph-http-failed',
    'graph-response-read-failed',
    'mde-http-failed',
    'mde-response-read-failed'
)
# Source errors that describe a tenant capability that is not available
# (licensing or national-cloud availability) instead of a failed read.
$script:UnavailableSourceErrorCodes = @(
    'graph.pim-license-required',
    'graph.endpoint-unavailable-in-cloud'
)
# Microsoft Graph error codes that report a missing Microsoft Entra ID P2 or
# Microsoft Entra ID Governance license for PIM endpoints.
$script:PimLicenseErrorCodes = @('AadPremiumLicenseRequired')
$script:MdeTokenResourceOrigin = 'https://api.securitycenter.microsoft.com'
# Domains that Microsoft documents for its own sign-in pages. Their subdomains
# are accepted as well because Microsoft changes the host per tenant and cloud.
$script:MicrosoftSignInDomains = @(
    'microsoft.com',
    'microsoftonline.com',
    'microsoftonline.us',
    'cloud.microsoft',
    'partner.microsoftonline.cn'
)
# chinacloudapi.cn also hosts customer machines, so only this host is trusted.
$script:MicrosoftSignInHosts = @('login.chinacloudapi.cn')
# Documented OAuth errors that describe the app registration or the protocol.
# Every other rejection can be a policy decision such as Conditional Access.
$script:OAuthConfigurationErrorCodes = @(
    'invalid_request',
    'invalid_client',
    'invalid_scope',
    'invalid_resource',
    'unauthorized_client',
    'unsupported_grant_type',
    'bad_verification_code',
    'temporarily_unavailable'
)
$script:MgGraphModuleName = 'Microsoft.Graph.Authentication'
$script:MgGraphRequestParameters = @(
    'Method', 'Uri', 'Headers', 'Body', 'ContentType', 'OutputType', 'SkipHttpErrorCheck', 'StatusCodeVariable'
)
# Permissions that the Microsoft Graph reference documents as higher-privileged
# alternatives for the requests of this collector.
$script:MgGraphScopeAlternatives = @{
    'RoleManagement.Read.Defender' = @('RoleManagement.ReadWrite.Defender', 'RoleManagement.Read.All')
    'Directory.Read.All' = @('Directory.ReadWrite.All')
    'RoleManagement.Read.Directory' = @('RoleManagement.ReadWrite.Directory')
}
# Device-group observation fields that the snapshot contract requires as arrays.
$script:PortalDeviceGroupListColumns = @('accessGroupIds', 'deviceIds')
# Payload fields that the app validates as set arrays (tenant-snapshot-semantics.mjs).
$script:SnapshotSetArrayFields = @{
    defenderRoleAssignments = @('principalIds', 'appScopeIds', 'directoryScopeIds')
    entraRoleAssignments = @('principalIds', 'appScopeIds', 'directoryScopeIds')
    pimActiveInstances = @('principalIds', 'appScopeIds', 'directoryScopeIds')
    pimEligibleInstances = @('principalIds', 'appScopeIds', 'directoryScopeIds')
    groupMemberships = @('memberIds', 'principalIds', 'groupIds', 'members')
    deviceGroupObservations = @('accessGroupIds', 'deviceIds')
}
$script:PersonalRecordPropertyAllowlist = [System.Collections.Generic.HashSet[string]]::new(
    [string[]] @(
        '@odata.type',
        'id',
        'displayName',
        'givenName',
        'surname',
        'userPrincipalName',
        'mail',
        'email',
        'emailAddress',
        'accountEnabled',
        'userType',
        'deletedDateTime',
        'createdDateTime',
        'externalUserState',
        'externalUserStateChangeDateTime',
        'onPremisesSyncEnabled',
        'objectType',
        'externalPartnerTenantId'
    ),
    [System.StringComparer]::OrdinalIgnoreCase
)
# Fields kept of a service principal, wherever it occurs. This is a deliberate
# exception to the rule that unknown source fields are preserved: Graph also
# returns credential metadata, Azure resource paths and free text, which no
# analysis needs. graph-tenant-snapshot-collector.mjs keeps the same fields.
$script:ServicePrincipalPropertyAllowlist = [System.Collections.Generic.HashSet[string]]::new(
    [string[]] @(
        '@odata.type',
        'id',
        'appId',
        'displayName',
        'servicePrincipalType',
        'accountEnabled',
        'appOwnerOrganizationId',
        'tags'
    ),
    [System.StringComparer]::OrdinalIgnoreCase
)
$script:DroppedPersonalDataProperties = [System.Collections.Generic.HashSet[string]]::new(
    [string[]] @(
        'businessPhones',
        'mobilePhone',
        'faxNumber',
        'streetAddress',
        'city',
        'state',
        'postalCode',
        'country',
        'officeLocation',
        'employeeId',
        'employeeHireDate',
        'identities',
        'imAddresses',
        'otherMails',
        'proxyAddresses',
        # The part of a group address before the @.
        'mailNickname',
        'onPremisesDistinguishedName',
        'onPremisesSamAccountName',
        'onPremisesUserPrincipalName',
        'preferredLanguage',
        'phones',
        'addresses',
        'ipAddresses',
        'macAddress',
        'lastIpAddress',
        'lastExternalIpAddress',
        # resourceId contains the name of an Azure virtual machine.
        'vmMetadata'
    ),
    [System.StringComparer]::OrdinalIgnoreCase
)
# These names are personal data only in the record of a person.
$script:PersonalRecordOnlyDroppedProperties = @('city', 'state', 'country', 'preferredLanguage')

function Get-RecordPropertyValue {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $InputObject,

        [Parameter(Mandatory)]
        [string] $Name
    )

    if ($null -eq $InputObject) {
        return $null
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        # get_Keys() bypasses PowerShell's member adapter: an entry named
        # 'Keys' (case-insensitive) would otherwise shadow the key collection.
        foreach ($key in $InputObject.get_Keys()) {
            if ([string]::Equals([string] $key, $Name, [System.StringComparison]::Ordinal)) {
                return $InputObject[$key]
            }
        }
        return $null
    }

    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $null
    }
    return $property.Value
}

function Get-RecordPropertyRawValue {
    <#
    .SYNOPSIS
    Returns a property value without unrolling an array.

    .DESCRIPTION
    Get-RecordPropertyValue returns through the pipeline, which turns an empty
    array into $null and a single-item array into its item. Structural checks
    need the exact value, so this variant emits it with the unary comma.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $InputObject,

        [Parameter(Mandatory)]
        [string] $Name
    )

    if ($null -eq $InputObject) {
        return $null
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        foreach ($key in $InputObject.get_Keys()) {
            if ([string]::Equals([string] $key, $Name, [System.StringComparison]::Ordinal)) {
                return , $InputObject[$key]
            }
        }
        return $null
    }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $null
    }
    return , $property.Value
}

function Test-RecordPropertyExists {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $InputObject,

        [Parameter(Mandatory)]
        [string] $Name
    )

    if ($null -eq $InputObject) {
        return $false
    }
    if ($InputObject -is [System.Collections.IDictionary]) {
        foreach ($key in $InputObject.get_Keys()) {
            if ([string]::Equals([string] $key, $Name, [System.StringComparison]::Ordinal)) {
                return $true
            }
        }
        return $false
    }
    return $null -ne $InputObject.PSObject.Properties[$Name]
}

function Test-CollectionValueIsArray {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $InputObject
    )

    $value = $null
    if ($InputObject -is [System.Collections.IDictionary]) {
        $matchingKey = $null
        foreach ($key in $InputObject.get_Keys()) {
            if ([string]::Equals([string] $key, 'value', [System.StringComparison]::Ordinal)) {
                $matchingKey = $key
                break
            }
        }
        if ($null -eq $matchingKey) {
            return $false
        }
        $value = $InputObject[$matchingKey]
    }
    elseif ($null -ne $InputObject) {
        $property = $InputObject.PSObject.Properties['value']
        if ($null -eq $property) {
            return $false
        }
        $value = $property.Value
    }
    else {
        return $false
    }

    return $value -is [System.Collections.IEnumerable] -and
        $value -isnot [string] -and
        $value -isnot [System.Collections.IDictionary]
}

function Get-RecordEntries {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object] $InputObject
    )

    $entries = [System.Collections.Generic.List[object]]::new()
    if ($InputObject -is [System.Collections.IDictionary]) {
        foreach ($key in $InputObject.get_Keys()) {
            if ($key -isnot [string]) {
                throw [System.ArgumentException]::new('Canonical JSON object keys must be strings.')
            }
            $entries.Add([pscustomobject]@{ Name = [string] $key; Value = $InputObject[$key] })
        }
        return $entries.ToArray()
    }

    foreach ($property in $InputObject.PSObject.Properties) {
        if ($property.MemberType -notin @('NoteProperty', 'Property', 'AliasProperty')) {
            continue
        }
        $entries.Add([pscustomobject]@{ Name = $property.Name; Value = $property.Value })
    }
    return $entries.ToArray()
}

function ConvertTo-JsonStringLiteral {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Value
    )

    # The .NET JSON encoders escape many more characters than RFC 8785 permits
    # (no-break spaces, emoji, U+2028, ...). The app would then calculate a
    # different content hash and reject the snapshot.
    if (-not $script:JsonStringSpecialPattern.IsMatch($Value)) {
        return '"' + $Value + '"'
    }

    $unpaired = $script:UnpairedSurrogatePattern.Match($Value)
    if ($unpaired.Success) {
        $kind = if ([char]::IsHighSurrogate($unpaired.Value[0])) { 'high' } else { 'low' }
        throw [System.ArgumentException]::new("RFC 8785 rejects an unpaired $kind surrogate.")
    }

    $escaped = $Value.Replace('\', '\\').Replace('"', '\"')
    if ($script:JsonControlPattern.IsMatch($escaped)) {
        $escaped = $escaped.Replace("`r", '\r').Replace("`n", '\n').Replace("`t", '\t').Replace("`b", '\b').Replace("`f", '\f')
        foreach ($control in $script:JsonControlPattern.Matches($escaped)) {
            $escaped = $escaped.Replace($control.Value, '\u{0:x4}' -f [int] $control.Value[0])
        }
    }
    return '"' + $escaped + '"'
}

function ConvertTo-CanonicalNumber {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object] $Value
    )

    $number = [double] $Value
    if ([double]::IsNaN($number) -or [double]::IsInfinity($number)) {
        throw [System.ArgumentException]::new('RFC 8785 only permits finite IEEE-754 numbers.')
    }
    if ($number -eq 0) {
        return '0'
    }

    # .NET and ECMAScript use the same shortest round-trip IEEE-754 value, but
    # they choose decimal and exponent notation at different boundaries. RFC 8785
    # requires the ECMAScript representation. Rebuild that notation from the
    # shortest .NET digit sequence without changing its value.
    $serialized = $number.ToString('R', [System.Globalization.CultureInfo]::InvariantCulture)
    $match = [regex]::Match($serialized, '^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$')
    if (-not $match.Success) {
        throw [System.InvalidOperationException]::new("Cannot convert '$serialized' to an RFC 8785 number.")
    }

    $sign = $match.Groups[1].Value
    $integerDigits = $match.Groups[2].Value
    $fractionDigits = $match.Groups[3].Value
    $sourceExponent = if ($match.Groups[4].Success) { [int] $match.Groups[4].Value } else { 0 }
    $digits = $integerDigits + $fractionDigits
    $decimalPosition = $integerDigits.Length + $sourceExponent

    $leadingZeroCount = 0
    while ($leadingZeroCount -lt $digits.Length -and $digits[$leadingZeroCount] -eq '0') {
        $leadingZeroCount += 1
    }
    if ($leadingZeroCount -ge $digits.Length) {
        return '0'
    }
    if ($leadingZeroCount -gt 0) {
        $digits = $digits.Substring($leadingZeroCount)
        $decimalPosition -= $leadingZeroCount
    }
    while ($digits.Length -gt 1 -and $digits[$digits.Length - 1] -eq '0') {
        $digits = $digits.Substring(0, $digits.Length - 1)
    }

    # ECMAScript uses decimal notation for 1e-6 through values below 1e21.
    if ($decimalPosition -gt -6 -and $decimalPosition -le 21) {
        if ($decimalPosition -le 0) {
            return $sign + '0.' + ('0' * (-$decimalPosition)) + $digits
        }
        if ($decimalPosition -lt $digits.Length) {
            return $sign + $digits.Substring(0, $decimalPosition) + '.' + $digits.Substring($decimalPosition)
        }
        return $sign + $digits + ('0' * ($decimalPosition - $digits.Length))
    }

    $coefficient = $digits.Substring(0, 1)
    if ($digits.Length -gt 1) {
        $coefficient += '.' + $digits.Substring(1)
    }
    $exponent = $decimalPosition - 1
    $exponentText = if ($exponent -ge 0) { "+$exponent" } else { [string] $exponent }
    return $sign + $coefficient + 'e' + $exponentText
}

function ConvertTo-CanonicalJsonValue {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $Value,

        [Parameter(Mandatory)]
        [int] $Depth
    )

    if ($Depth -gt 256) {
        throw [System.ArgumentException]::new('Canonical JSON input exceeds the 256-level depth limit.')
    }
    if ($null -eq $Value) {
        return 'null'
    }
    if ($Value -is [string] -or $Value -is [char]) {
        return ConvertTo-JsonStringLiteral -Value ([string] $Value)
    }
    if ($Value -is [bool]) {
        if ($Value) { return 'true' }
        return 'false'
    }

    $typeCode = [System.Type]::GetTypeCode($Value.GetType())
    if ($typeCode -in @(
            [System.TypeCode]::Byte,
            [System.TypeCode]::SByte,
            [System.TypeCode]::Int16,
            [System.TypeCode]::UInt16,
            [System.TypeCode]::Int32,
            [System.TypeCode]::UInt32,
            [System.TypeCode]::Int64,
            [System.TypeCode]::UInt64,
            [System.TypeCode]::Single,
            [System.TypeCode]::Double,
            [System.TypeCode]::Decimal
        )) {
        return ConvertTo-CanonicalNumber -Value $Value
    }

    # "-is [pscustomobject]" is also true for an array or .NET object that a
    # cmdlet returned, because PowerShell wraps its output. Only a real record
    # is an object; everything else would serialize its .NET properties.
    if ($Value -is [System.Collections.IDictionary] -or
        $Value.GetType() -eq [System.Management.Automation.PSCustomObject]) {
        $entries = @(Get-RecordEntries -InputObject $Value)
        $names = [string[]] @($entries | ForEach-Object { $_.Name })
        [Array]::Sort($names, [System.StringComparer]::Ordinal)
        $entryByName = @{}
        foreach ($entry in $entries) {
            if ($entryByName.ContainsKey($entry.Name)) {
                throw [System.ArgumentException]::new("Duplicate object property '$($entry.Name)' cannot be canonicalized.")
            }
            $entryByName[$entry.Name] = $entry.Value
        }
        $members = foreach ($name in $names) {
            $nameJson = ConvertTo-JsonStringLiteral -Value $name
            $valueJson = ConvertTo-CanonicalJsonValue -Value $entryByName[$name] -Depth ($Depth + 1)
            "$nameJson`:$valueJson"
        }
        return '{' + ($members -join ',') + '}'
    }

    if ($Value -is [System.Collections.IEnumerable]) {
        $items = foreach ($item in $Value) {
            ConvertTo-CanonicalJsonValue -Value $item -Depth ($Depth + 1)
        }
        return '[' + ($items -join ',') + ']'
    }

    throw [System.ArgumentException]::new("Canonical JSON does not support values of type $($Value.GetType().FullName).")
}

function ConvertTo-CanonicalJson {
    <#
    .SYNOPSIS
    Serializes a PowerShell JSON value according to RFC 8785/JCS.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [AllowNull()]
        [object] $InputObject
    )

    process {
        ConvertTo-CanonicalJsonValue -Value $InputObject -Depth 0
    }
}

function Copy-RecordWithoutContentHash {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object] $Snapshot
    )

    $copy = [ordered]@{}
    foreach ($entry in (Get-RecordEntries -InputObject $Snapshot)) {
        if ($entry.Name -ceq 'contentHash') {
            continue
        }
        $copy[$entry.Name] = $entry.Value
    }
    return $copy
}

function Get-TenantSnapshotContentHash {
    <#
    .SYNOPSIS
    Computes the app-compatible SHA-256 content hash for a tenant snapshot.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object] $Snapshot
    )

    $payload = [ordered]@{
        context = $script:ContentHashContext
        snapshot = Copy-RecordWithoutContentHash -Snapshot $Snapshot
    }
    $canonical = ConvertTo-CanonicalJson -InputObject $payload
    $bytes = $script:Utf8NoBom.GetBytes($canonical)
    $digest = [System.Security.Cryptography.SHA256]::HashData($bytes)
    return 'sha256:' + [Convert]::ToHexString($digest).ToLowerInvariant()
}

function New-SnapshotEntity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $SourceId,

        [Parameter(Mandatory)]
        [ValidateSet('graph-defender', 'graph-entra', 'graph-pim', 'graph-groups', 'mde-machines', 'portal-evidence')]
        [string] $SourceKind,

        [Parameter(Mandatory)]
        [datetime] $CapturedAt,

        [AllowNull()]
        [string] $RawRef = $null,

        [Parameter(Mandatory)]
        [object] $Payload
    )

    return [ordered]@{
        sourceId = $SourceId
        sourceKind = $SourceKind
        capturedAt = $CapturedAt.ToUniversalTime().ToString('o')
        rawRef = $RawRef
        payload = $Payload
    }
}

function Set-RecordPropertyValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object] $InputObject,

        [Parameter(Mandatory)]
        [string] $Name,

        [AllowNull()]
        [object] $Value
    )

    if ($InputObject -is [System.Collections.IDictionary]) {
        $InputObject[$Name] = $Value
        return
    }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -ne $property) {
        $property.Value = $Value
        return
    }
    $InputObject | Add-Member -NotePropertyName $Name -NotePropertyValue $Value
}

function Test-SnapshotServicePrincipal {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $Value
    )

    if ($Value -isnot [System.Collections.IDictionary] -and $Value -isnot [pscustomobject]) {
        return $false
    }
    # The two agent identity types inherit from servicePrincipal.
    return [string] (Get-RecordPropertyValue -InputObject $Value -Name '@odata.type') -match '(?i)\.(?:servicePrincipal|agentIdentity|agentIdentityBlueprintPrincipal)$' -or
        (Test-RecordPropertyExists -InputObject $Value -Name 'servicePrincipalType')
}

function ConvertTo-SnapshotDirectoryObject {
    <#
    .SYNOPSIS
    Reduces a service principal to the fixed field list of the snapshot.

    .DESCRIPTION
    Every other directory object is returned unchanged.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object] $Payload
    )

    if (-not (Test-SnapshotServicePrincipal -Value $Payload)) {
        return $Payload
    }
    $copy = [ordered]@{}
    foreach ($entry in (Get-RecordEntries -InputObject $Payload)) {
        if ($script:ServicePrincipalPropertyAllowlist.Contains($entry.Name)) {
            $copy[$entry.Name] = $entry.Value
        }
    }
    return $copy
}

function ConvertTo-NormalizedDefenderRoleDefinition {
    <#
    .SYNOPSIS
    Removes empty and repeated Graph resource actions from a derived payload.

    .DESCRIPTION
    Microsoft Graph payload fields unknown to this collector are preserved. The
    original object is never mutated. Every removed action is documented inside
    _defenderRbacCollector so the app can retain the normalization evidence.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object] $Payload
    )

    $copy = ConvertFrom-VerbatimJson -Json (ConvertTo-CanonicalJson -InputObject $Payload)
    $repairs = [System.Collections.Generic.List[object]]::new()
    $permissions = @(Get-RecordPropertyValue -InputObject $copy -Name 'rolePermissions')
    for ($permissionIndex = 0; $permissionIndex -lt $permissions.Count; $permissionIndex += 1) {
        $permission = $permissions[$permissionIndex]
        if ($null -eq $permission) { continue }
        foreach ($field in @('allowedResourceActions', 'excludedResourceActions')) {
            $values = Get-RecordPropertyValue -InputObject $permission -Name $field
            if ($null -eq $values) { continue }
            $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $normalized = [System.Collections.Generic.List[object]]::new()
            $valueIndex = 0
            foreach ($value in @($values)) {
                if ($value -isnot [string]) {
                    $normalized.Add($value)
                    $valueIndex += 1
                    continue
                }
                $canonical = $value.Trim()
                $path = "/rolePermissions/$permissionIndex/$field/$valueIndex"
                if ([string]::IsNullOrWhiteSpace($canonical)) {
                    $repairs.Add([ordered]@{
                            code = 'empty-set-value-removed'
                            path = $path
                            value = $value
                        })
                }
                elseif (-not $seen.Add($canonical)) {
                    $repairs.Add([ordered]@{
                            code = 'duplicate-set-value-removed'
                            path = $path
                            value = $value
                        })
                }
                else {
                    $normalized.Add($value)
                }
                $valueIndex += 1
            }
            Set-RecordPropertyValue -InputObject $permission -Name $field -Value $normalized.ToArray()
        }
    }

    if ($repairs.Count -gt 0) {
        Set-RecordPropertyValue -InputObject $copy -Name '_defenderRbacCollector' -Value ([ordered]@{
                normalizationVersion = '1.0.0'
                repairs = $repairs.ToArray()
            })
    }
    return $copy
}

function New-SnapshotSource {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Id,

        [Parameter(Mandatory)]
        [ValidateSet('graph-defender', 'graph-entra', 'graph-pim', 'graph-groups', 'mde-machines', 'portal-evidence')]
        [string] $Kind,

        [Parameter(Mandatory)]
        [string[]] $Collections,

        [AllowNull()]
        [string] $ApiVersion,

        [AllowNull()]
        [string] $Endpoint,

        [Parameter(Mandatory)]
        [datetime] $StartedAt
    )

    return [ordered]@{
        id = $Id
        kind = $Kind
        collections = @($Collections)
        apiVersion = $ApiVersion
        endpoint = $Endpoint
        readOnly = $true
        status = 'complete'
        startedAt = $StartedAt.ToUniversalTime().ToString('o')
        completedAt = $null
        pages = 0
        retries = 0
        requestIds = @()
        errors = @()
    }
}

function Add-SnapshotSourceError {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Source,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Code,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Message,

        [bool] $Retryable = $false
    )

    $Source.status = 'partial'
    $Source.errors = @($Source.errors) + @([ordered]@{
            code = $Code
            message = $Message
            retryable = $Retryable
        })
    return $Source
}

function Complete-SnapshotSource {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Source,

        [Parameter(Mandatory)]
        [datetime] $CompletedAt
    )

    $Source.status = Get-SnapshotSourceStatus -Source $Source
    $Source.completedAt = $CompletedAt.ToUniversalTime().ToString('o')
    return $Source
}

function Get-SnapshotSourceStatus {
    <#
    .SYNOPSIS
    Derives the schema source status from admitted pages and recorded errors.

    .DESCRIPTION
    Mirrors the Node collector contract: a source without errors is complete.
    A source that admitted at least one page but recorded an error is partial.
    A source without any admitted page is forbidden or unavailable when every
    error carries that meaning, and failed otherwise.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Source
    )

    $errors = @($Source.errors | Where-Object { $null -ne $_ })
    if ($errors.Count -eq 0) {
        return 'complete'
    }
    if ([int] $Source.pages -gt 0) {
        return 'partial'
    }
    $codes = @($errors | ForEach-Object { [string] (Get-RecordPropertyValue -InputObject $_ -Name 'code') })
    if (@($codes | Where-Object { $_ -notmatch '\.http-403$' }).Count -eq 0) {
        return 'forbidden'
    }
    if (@($codes | Where-Object { $_ -notin $script:UnavailableSourceErrorCodes }).Count -eq 0) {
        return 'unavailable'
    }
    return 'failed'
}

function Merge-GraphPages {
    <#
    .SYNOPSIS
    Merges Graph value pages and reports stable-ID duplicates without mutating payloads.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [object[]] $Pages = @()
    )

    $items = [System.Collections.Generic.List[object]]::new()
    $duplicates = [System.Collections.Generic.List[string]]::new()
    $seenIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($page in $Pages) {
        $values = Get-RecordPropertyValue -InputObject $page -Name 'value'
        if ($null -eq $values) {
            continue
        }
        foreach ($item in @($values)) {
            $id = [string] (Get-RecordPropertyValue -InputObject $item -Name 'id')
            if ($id -and -not $seenIds.Add($id)) {
                $duplicates.Add($id)
                continue
            }
            $items.Add($item)
        }
    }

    return [pscustomobject]@{
        Items = $items.ToArray()
        DuplicateIds = $duplicates.ToArray()
    }
}

function ConvertTo-NormalizedHeaders {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $Headers
    )

    $result = [ordered]@{}
    if ($null -eq $Headers) {
        return $result
    }
    if ($Headers -is [System.Collections.IDictionary]) {
        foreach ($key in $Headers.get_Keys()) {
            $value = $Headers[$key]
            $result[[string] $key] = if ($value -is [System.Collections.IEnumerable] -and $value -isnot [string]) {
                (@($value) -join ',')
            }
            else {
                [string] $value
            }
        }
        return $result
    }
    foreach ($property in $Headers.PSObject.Properties) {
        $result[$property.Name] = [string] $property.Value
    }
    return $result
}

function Get-HeaderValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Headers,

        [Parameter(Mandatory)]
        [string] $Name
    )

    foreach ($key in $Headers.get_Keys()) {
        if ([string]::Equals([string] $key, $Name, [System.StringComparison]::OrdinalIgnoreCase)) {
            return [string] $Headers[$key]
        }
    }
    return $null
}

function Convert-JsonElementToObject {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Text.Json.JsonElement] $Element
    )

    switch ($Element.ValueKind) {
        ([System.Text.Json.JsonValueKind]::Object) {
            $result = [ordered]@{}
            $exactNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            $caseFoldedNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($property in $Element.EnumerateObject()) {
                if (-not $exactNames.Add($property.Name) -or -not $caseFoldedNames.Add($property.Name)) {
                    throw [System.Text.Json.JsonException]::new('JSON object contains a duplicate or case-colliding property name.')
                }
                $result[$property.Name] = Convert-JsonElementToObject -Element $property.Value
            }
            return $result
        }
        ([System.Text.Json.JsonValueKind]::Array) {
            $items = [System.Collections.Generic.List[object]]::new()
            foreach ($item in $Element.EnumerateArray()) {
                $items.Add((Convert-JsonElementToObject -Element $item))
            }
            return , $items.ToArray()
        }
        ([System.Text.Json.JsonValueKind]::String) { return $Element.GetString() }
        ([System.Text.Json.JsonValueKind]::Number) {
            $integerValue = 0L
            if ($Element.TryGetInt64([ref] $integerValue)) { return $integerValue }
            return $Element.GetDouble()
        }
        ([System.Text.Json.JsonValueKind]::True) { return $true }
        ([System.Text.Json.JsonValueKind]::False) { return $false }
        default { return $null }
    }
}

function ConvertFrom-VerbatimJson {
    <#
    .SYNOPSIS
    Parses JSON without coercing timestamp strings into DateTime. Both the
    PowerShell SDK deserializer and ConvertFrom-Json rewrite ISO timestamps,
    which would silently break the RFC 8785 content hash of raw payloads.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $Json
    )

    if ([string]::IsNullOrWhiteSpace($Json)) { return $null }
    $documentOptions = [System.Text.Json.JsonDocumentOptions]::new()
    $documentOptions.MaxDepth = 256
    $document = [System.Text.Json.JsonDocument]::Parse($Json, $documentOptions)
    try {
        return Convert-JsonElementToObject -Element $document.RootElement
    }
    finally {
        $document.Dispose()
    }
}

function New-CollectionBoundaryException {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Message,

        [Parameter(Mandatory)]
        [string] $BoundaryKind,

        [AllowNull()]
        [string] $Uri
    )

    $exception = [System.InvalidOperationException]::new($Message)
    # Existing exporter versions already treat transport failures as fatal unless
    # the operator explicitly requested an AllowPartial recovery snapshot. Keep
    # that public contract while providing a more precise boundary classification.
    $exception.Data['FailureKind'] = 'transport'
    $exception.Data['BoundaryKind'] = $BoundaryKind
    if (-not [string]::IsNullOrWhiteSpace($Uri)) {
        $parsedDiagnosticUri = $null
        $safeBoundaryUri = if ([uri]::TryCreate($Uri, [System.UriKind]::Absolute, [ref] $parsedDiagnosticUri)) {
            Get-SafeUriDiagnostic -Uri $parsedDiagnosticUri
        }
        elseif ($Uri -cmatch '^\[[A-Za-z -]+ omitted\]$') {
            $Uri
        }
        else {
            '[URI omitted]'
        }
        $exception.Data['Uri'] = $safeBoundaryUri
    }
    return $exception
}

function Test-UriAuthorityHasExplicitPort {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [uri] $Uri
    )

    $match = [regex]::Match(
        $Uri.OriginalString,
        '^[A-Za-z][A-Za-z0-9+.-]*://(?<authority>[^/?#]*)',
        [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    )
    if (-not $match.Success) {
        return $true
    }
    $authority = $match.Groups['authority'].Value
    $hostAndPort = if ($authority.Contains('@')) {
        $authority.Substring($authority.LastIndexOf('@') + 1)
    }
    else {
        $authority
    }
    # The endpoint allowlist below contains DNS names only. Any colon in this
    # authority therefore represents an explicitly supplied port and is rejected,
    # including an otherwise-default :443 spelling.
    return $hostAndPort.Contains(':')
}

function Test-UriHasAmbiguousRawPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [uri] $Uri
    )

    $raw = $Uri.OriginalString
    $schemeIndex = $raw.IndexOf('://', [System.StringComparison]::Ordinal)
    if ($schemeIndex -lt 0) {
        return $true
    }
    $pathStart = $raw.IndexOf('/', $schemeIndex + 3)
    if ($pathStart -lt 0) {
        return $true
    }
    $queryStart = $raw.IndexOfAny([char[]] @('?', '#'), $pathStart)
    $rawPath = if ($queryStart -ge $pathStart) {
        $raw.Substring($pathStart, $queryStart - $pathStart)
    }
    else {
        $raw.Substring($pathStart)
    }
    return [string]::IsNullOrEmpty($rawPath) -or
        $rawPath.Contains('%') -or
        $rawPath.Contains('\') -or
        $rawPath.Contains('//') -or
        $rawPath -match '(?:^|/)\.{1,2}(?:/|$)'
}

function ConvertTo-NormalizedQueryName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Name
    )

    return [regex]::Replace($Name.ToLowerInvariant(), '[$@._-]', '')
}

function Get-UriQueryEntries {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [uri] $Uri
    )

    $entries = [ordered]@{}
    if ([string]::IsNullOrEmpty($Uri.Query)) {
        return , $entries
    }
    $tenantKeys = @('tenant', 'tenantid', 'tenantcontext', 'directorytenant', 'organizationid', 'tid')
    $credentialKeys = @('accesstoken', 'apikey', 'clientassertion', 'clientsecret', 'code', 'password', 'sig')
    foreach ($pair in $Uri.Query.TrimStart('?').Split('&', [System.StringSplitOptions]::RemoveEmptyEntries)) {
        $separatorIndex = $pair.IndexOf('=')
        $rawKey = if ($separatorIndex -ge 0) { $pair.Substring(0, $separatorIndex) } else { $pair }
        $rawValue = if ($separatorIndex -ge 0) { $pair.Substring($separatorIndex + 1) } else { '' }
        try {
            $key = [uri]::UnescapeDataString($rawKey.Replace('+', ' '))
            $value = [uri]::UnescapeDataString($rawValue.Replace('+', ' '))
        }
        catch {
            throw (New-CollectionBoundaryException `
                    -Message 'Collection URI contains an invalid query encoding.' `
                    -BoundaryKind 'uri-query-invalid' `
                    -Uri (Get-SafeUriDiagnostic -Uri $Uri))
        }
        $foldedKey = $key.ToLowerInvariant()
        if ([string]::IsNullOrEmpty($key) -or
            $key -match '[\u0000-\u001f\u007f]' -or
            $value -match '[\u0000-\u001f\u007f]' -or
            $entries.Contains($foldedKey)) {
            throw (New-CollectionBoundaryException `
                    -Message 'Collection URI contains an empty, repeated or invalid query parameter.' `
                    -BoundaryKind 'uri-query-invalid' `
                    -Uri (Get-SafeUriDiagnostic -Uri $Uri))
        }
        $normalizedKey = ConvertTo-NormalizedQueryName -Name $key
        if ($normalizedKey -in $tenantKeys) {
            throw (New-CollectionBoundaryException `
                    -Message 'Collection URI must not override tenant context in the query.' `
                    -BoundaryKind 'uri-tenant-query-forbidden' `
                    -Uri (Get-SafeUriDiagnostic -Uri $Uri))
        }
        if ($normalizedKey -in $credentialKeys) {
            throw (New-CollectionBoundaryException `
                    -Message 'Collection URI must not contain credential-bearing query parameters.' `
                    -BoundaryKind 'uri-credential-query-forbidden' `
                    -Uri (Get-SafeUriDiagnostic -Uri $Uri))
        }
        $entries[$foldedKey] = $value
    }
    return , $entries
}

function Get-StableUriQueryEntries {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [uri] $Uri
    )

    $stable = [ordered]@{}
    $paginationKeys = @('skip', 'skiptoken', 'top')
    $entries = Get-UriQueryEntries -Uri $Uri
    foreach ($key in $entries.get_Keys()) {
        if ((ConvertTo-NormalizedQueryName -Name $key) -notin $paginationKeys) {
            $stable[$key] = $entries[$key]
        }
    }
    return , $stable
}

function Test-StableUriQueryMatches {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [uri] $Expected,

        [Parameter(Mandatory)]
        [uri] $Actual
    )

    $expectedEntries = Get-StableUriQueryEntries -Uri $Expected
    $actualEntries = Get-StableUriQueryEntries -Uri $Actual
    # A query parameter named 'count' or 'keys' must not shadow the dictionary
    # members, so the collection accessors are invoked explicitly.
    if ($expectedEntries.get_Count() -ne $actualEntries.get_Count()) {
        return $false
    }
    foreach ($key in $expectedEntries.get_Keys()) {
        if (-not $actualEntries.Contains($key) -or
            -not [string]::Equals([string] $expectedEntries[$key], [string] $actualEntries[$key], [System.StringComparison]::Ordinal)) {
            return $false
        }
    }
    return $true
}

function Get-SafeUriDiagnostic {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [uri] $Uri
    )

    if ($null -eq $Uri -or -not $Uri.IsAbsoluteUri) {
        return '[non-absolute URI omitted]'
    }
    # Query values can contain opaque paging state. User info, explicit ports,
    # queries and fragments are therefore never copied into diagnostics.
    return "$($Uri.Scheme)://$($Uri.IdnHost)$($Uri.AbsolutePath)"
}

function Get-SnapshotEndpointContract {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [uri] $Uri
    )

    if (-not $Uri.IsAbsoluteUri) {
        throw (New-CollectionBoundaryException `
                -Message 'Collection URI must be absolute.' `
                -BoundaryKind 'uri-not-absolute' `
                -Uri '[non-absolute URI omitted]')
    }
    $safeDiagnosticUri = Get-SafeUriDiagnostic -Uri $Uri
    if ($Uri.AbsoluteUri.Length -gt $script:MaximumCollectionUriLength) {
        throw (New-CollectionBoundaryException `
                -Message "Collection URI exceeds the $($script:MaximumCollectionUriLength)-character limit." `
                -BoundaryKind 'uri-too-long' `
                -Uri $safeDiagnosticUri)
    }
    if (-not [string]::Equals($Uri.Scheme, 'https', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw (New-CollectionBoundaryException `
                -Message 'Collection URI must use HTTPS.' `
                -BoundaryKind 'uri-scheme-invalid' `
                -Uri $safeDiagnosticUri)
    }
    if (-not [string]::IsNullOrEmpty($Uri.UserInfo)) {
        throw (New-CollectionBoundaryException `
                -Message 'Collection URI must not contain user information.' `
                -BoundaryKind 'uri-userinfo-forbidden' `
                -Uri $safeDiagnosticUri)
    }
    if (Test-UriAuthorityHasExplicitPort -Uri $Uri) {
        throw (New-CollectionBoundaryException `
                -Message 'Collection URI must not contain an explicit port.' `
                -BoundaryKind 'uri-port-forbidden' `
                -Uri $safeDiagnosticUri)
    }
    if (Test-UriHasAmbiguousRawPath -Uri $Uri) {
        throw (New-CollectionBoundaryException `
                -Message 'Collection URI contains an encoded, repeated or traversing raw path.' `
                -BoundaryKind 'uri-path-ambiguous' `
                -Uri $safeDiagnosticUri)
    }
    if (-not [string]::IsNullOrEmpty($Uri.Fragment)) {
        throw (New-CollectionBoundaryException `
                -Message 'Collection URI must not contain a fragment.' `
                -BoundaryKind 'uri-fragment-forbidden' `
                -Uri $safeDiagnosticUri)
    }
    [void] (Get-UriQueryEntries -Uri $Uri)

    $uriHost = $Uri.IdnHost
    $path = $Uri.AbsolutePath
    $graphOrigins = @{
        'graph.microsoft.com' = 'https://graph.microsoft.com'
        'graph.microsoft.us' = 'https://graph.microsoft.us'
        'dod-graph.microsoft.us' = 'https://dod-graph.microsoft.us'
        'microsoftgraph.chinacloudapi.cn' = 'https://microsoftgraph.chinacloudapi.cn'
    }
    $normalizedHost = $uriHost.ToLowerInvariant()
    if ($graphOrigins.ContainsKey($normalizedHost)) {
        $allowedGraphRoute = $path -cmatch '^/beta/roleManagement/defender/(roleDefinitions|roleAssignments|customAppScopes)/?$' -or
            $path -cmatch '^/v1\.0/organization/?$' -or
            $path -cmatch '^/v1\.0/directoryObjects/getByIds/?$' -or
            $path -cmatch '^/v1\.0/roleManagement/directory/(roleDefinitions|roleAssignments|roleAssignmentScheduleInstances|roleEligibilityScheduleInstances)/?$' -or
            $path -cmatch '^/v1\.0/groups/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/transitiveMembers/?$'
        if (-not $allowedGraphRoute) {
            throw (New-CollectionBoundaryException `
                    -Message "Microsoft Graph path '$path' is outside the collector allowlist." `
                    -BoundaryKind 'uri-path-forbidden' `
                    -Uri $safeDiagnosticUri)
        }
        $apiVersion = if ($path.StartsWith('/beta/', [System.StringComparison]::Ordinal)) { 'beta' } else { 'v1.0' }
        return [pscustomobject]@{
            Origin = $graphOrigins[$normalizedHost]
            Host = $normalizedHost
            ApiVersion = $apiVersion
            Path = $path
            AllowsPost = $path -ceq '/v1.0/directoryObjects/getByIds'
        }
    }

    if ([string]::Equals($uriHost, 'api.security.microsoft.com', [System.StringComparison]::OrdinalIgnoreCase)) {
        if ($path -cnotmatch '^/api/machines/?$') {
            throw (New-CollectionBoundaryException `
                    -Message "MDE path '$path' is outside the collector allowlist." `
                    -BoundaryKind 'uri-path-forbidden' `
                    -Uri $safeDiagnosticUri)
        }
        return [pscustomobject]@{
            Origin = 'https://api.security.microsoft.com'
            Host = 'api.security.microsoft.com'
            ApiVersion = 'v1'
            Path = $path
            AllowsPost = $false
        }
    }

    throw (New-CollectionBoundaryException `
            -Message "Collection host '$uriHost' is outside the collector allowlist." `
            -BoundaryKind 'uri-host-forbidden' `
            -Uri $safeDiagnosticUri)
}

function Assert-SnapshotCollectionUri {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [uri] $Uri,

        [Parameter(Mandatory)]
        [uri] $InitialUri,

        [ValidateSet('GET', 'POST')]
        [string] $Method = 'GET',

        [switch] $NextLink
    )

    $initialContract = Get-SnapshotEndpointContract -Uri $InitialUri
    $currentContract = Get-SnapshotEndpointContract -Uri $Uri
    $safeDiagnosticUri = Get-SafeUriDiagnostic -Uri $Uri
    if (-not [string]::Equals($currentContract.Origin, $initialContract.Origin, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw (New-CollectionBoundaryException `
                -Message 'Pagination URI changed origin.' `
                -BoundaryKind 'pagination-origin-changed' `
                -Uri $safeDiagnosticUri)
    }
    if (-not [string]::Equals($currentContract.ApiVersion, $initialContract.ApiVersion, [System.StringComparison]::Ordinal)) {
        throw (New-CollectionBoundaryException `
                -Message 'Pagination URI changed API version.' `
                -BoundaryKind 'pagination-api-version-changed' `
                -Uri $safeDiagnosticUri)
    }
    if (-not [string]::Equals($currentContract.Path, $initialContract.Path, [System.StringComparison]::Ordinal)) {
        throw (New-CollectionBoundaryException `
                -Message 'Pagination URI changed the endpoint path.' `
                -BoundaryKind 'pagination-path-changed' `
                -Uri $safeDiagnosticUri)
    }
    if ($NextLink -and -not (Test-StableUriQueryMatches -Expected $InitialUri -Actual $Uri)) {
        throw (New-CollectionBoundaryException `
                -Message 'Pagination URI changed a non-pagination query parameter.' `
                -BoundaryKind 'pagination-query-changed' `
                -Uri $safeDiagnosticUri)
    }
    if ($Method -eq 'POST' -and (-not $initialContract.AllowsPost -or $NextLink)) {
        throw (New-CollectionBoundaryException `
                -Message 'POST is allowed only for the initial v1.0 directoryObjects/getByIds request.' `
                -BoundaryKind 'method-forbidden' `
                -Uri $safeDiagnosticUri)
    }
    return $Uri
}

function Get-CollectionResponseByteCount {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object] $Response,

        [AllowNull()]
        [object] $Body,

        [Parameter(Mandatory)]
        [string] $Uri
    )

    $declaredValue = Get-RecordPropertyValue -InputObject $Response -Name 'ContentLengthBytes'
    if ($null -ne $declaredValue) {
        $declaredBytes = 0L
        if (-not [long]::TryParse([string] $declaredValue, [ref] $declaredBytes) -or $declaredBytes -lt 0) {
            throw (New-CollectionBoundaryException `
                    -Message 'Transport returned an invalid response byte count.' `
                    -BoundaryKind 'response-size-invalid' `
                    -Uri $Uri)
        }
        return $declaredBytes
    }
    try {
        $serialized = if ($null -eq $Body) { 'null' } else { ConvertTo-CanonicalJson -InputObject $Body }
        return [long] $script:Utf8NoBom.GetByteCount($serialized)
    }
    catch {
        throw (New-CollectionBoundaryException `
                -Message 'Response size could not be measured safely.' `
                -BoundaryKind 'response-size-unmeasurable' `
                -Uri $Uri)
    }
}

function Get-CollectionElapsedSeconds {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [DateTimeOffset] $StartedAt,

        [Parameter(Mandatory)]
        [scriptblock] $Clock,

        [Parameter(Mandatory)]
        [string] $Uri
    )

    try {
        $now = [DateTimeOffset] (& $Clock)
    }
    catch {
        throw (New-CollectionBoundaryException `
                -Message 'Collection clock returned an invalid value.' `
                -BoundaryKind 'clock-invalid' `
                -Uri $Uri)
    }
    # A time synchronization can set the wall clock back during an export. That
    # is no reason to discard the run: the export budget also measures with a
    # monotonic clock, which still enforces the global time limit.
    return [double] [Math]::Max(0.0, ($now - $StartedAt).TotalSeconds)
}

function New-SnapshotExportBudget {
    <#
    .SYNOPSIS
    Creates the single fail-closed resource budget shared by every collection
    in one exporter run. Per-request and per-collection limits remain active in
    addition to these export-wide limits.
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(1, 1000000)]
        [long] $MaxRequests = $script:DefaultExportMaxRequests,

        [ValidateRange(1, 1099511627776)]
        [long] $MaxResponseBytes = $script:DefaultExportMaxResponseBytes,

        [ValidateRange(1, 100000000)]
        [long] $MaxEntities = $script:DefaultExportMaxEntities,

        [ValidateRange(1, 86400)]
        [int] $MaxElapsedSeconds = $script:DefaultExportMaxElapsedSeconds,

        [scriptblock] $Clock = { [DateTimeOffset]::UtcNow },

        [AllowNull()]
        [scriptblock] $MonotonicClock
    )

    $ownedStopwatch = $null
    if ($null -eq $MonotonicClock) {
        $ownedStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        $MonotonicClock = { [double] $ownedStopwatch.Elapsed.TotalSeconds }.GetNewClosure()
    }
    try {
        $startedAt = [DateTimeOffset] (& $Clock)
        $monotonicStartedAt = [double] (& $MonotonicClock)
        if ([double]::IsNaN($monotonicStartedAt) -or [double]::IsInfinity($monotonicStartedAt)) {
            throw [System.InvalidOperationException]::new('invalid monotonic clock')
        }
    }
    catch {
        throw (New-CollectionBoundaryException `
                -Message 'Export budget clock returned an invalid initial value.' `
                -BoundaryKind 'export-clock-invalid' `
                -Uri $null)
    }

    return [ordered]@{
        MaxRequests = [long] $MaxRequests
        MaxResponseBytes = [long] $MaxResponseBytes
        MaxEntities = [long] $MaxEntities
        MaxElapsedSeconds = [int] $MaxElapsedSeconds
        Requests = 0L
        ResponseBytes = 0L
        Entities = 0L
        StartedAt = $startedAt
        Clock = $Clock
        MonotonicStartedAt = $monotonicStartedAt
        MonotonicClock = $MonotonicClock
        LastMonotonicElapsedSeconds = 0.0
        ExhaustedKind = $null
        ExhaustedMessage = $null
    }
}

function Get-SnapshotExportBudgetElapsedSeconds {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Budget,

        [Parameter(Mandatory)]
        [uri] $Uri
    )

    $wallElapsed = Get-CollectionElapsedSeconds `
        -StartedAt ([DateTimeOffset] $Budget['StartedAt']) `
        -Clock ([scriptblock] $Budget['Clock']) `
        -Uri (Get-SafeUriDiagnostic -Uri $Uri)
    try {
        $monotonicNow = [double] (& ([scriptblock] $Budget['MonotonicClock']))
    }
    catch {
        throw (New-CollectionBoundaryException `
                -Message 'Export monotonic clock returned an invalid value.' `
                -BoundaryKind 'export-clock-invalid' `
                -Uri (Get-SafeUriDiagnostic -Uri $Uri))
    }
    $monotonicElapsed = $monotonicNow - [double] $Budget['MonotonicStartedAt']
    if ([double]::IsNaN($monotonicElapsed) -or
        [double]::IsInfinity($monotonicElapsed) -or
        $monotonicElapsed -lt [double] $Budget['LastMonotonicElapsedSeconds']) {
        throw (New-CollectionBoundaryException `
                -Message 'Export monotonic clock moved backwards or became invalid.' `
                -BoundaryKind 'export-clock-invalid' `
                -Uri (Get-SafeUriDiagnostic -Uri $Uri))
    }
    $Budget['LastMonotonicElapsedSeconds'] = $monotonicElapsed
    return [Math]::Max($wallElapsed, $monotonicElapsed)
}

function Throw-SnapshotExportBudgetExceeded {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Budget,

        [Parameter(Mandatory)]
        [string] $BoundaryKind,

        [Parameter(Mandatory)]
        [string] $Message,

        [Parameter(Mandatory)]
        [uri] $Uri
    )

    $Budget['ExhaustedKind'] = $BoundaryKind
    $Budget['ExhaustedMessage'] = $Message
    throw (New-CollectionBoundaryException `
            -Message $Message `
            -BoundaryKind $BoundaryKind `
            -Uri (Get-SafeUriDiagnostic -Uri $Uri))
}

function Assert-SnapshotExportBudgetTime {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Budget,

        [Parameter(Mandatory)]
        [uri] $Uri
    )

    if (-not [string]::IsNullOrWhiteSpace([string] $Budget['ExhaustedKind'])) {
        throw (New-CollectionBoundaryException `
                -Message ([string] $Budget['ExhaustedMessage']) `
                -BoundaryKind ([string] $Budget['ExhaustedKind']) `
                -Uri (Get-SafeUriDiagnostic -Uri $Uri))
    }

    $elapsed = Get-SnapshotExportBudgetElapsedSeconds -Budget $Budget -Uri $Uri
    if ($elapsed -ge [int] $Budget['MaxElapsedSeconds']) {
        Throw-SnapshotExportBudgetExceeded `
            -Budget $Budget `
            -BoundaryKind 'export-time-limit-exceeded' `
            -Message "Export exceeded the $($Budget['MaxElapsedSeconds'])-second global time limit. No further tenant requests were dispatched." `
            -Uri $Uri
    }
}

function Enter-SnapshotExportBudgetRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Budget,

        [Parameter(Mandatory)]
        [uri] $Uri
    )

    Assert-SnapshotExportBudgetTime -Budget $Budget -Uri $Uri
    if ([long] $Budget['Requests'] -ge [long] $Budget['MaxRequests']) {
        Throw-SnapshotExportBudgetExceeded `
            -Budget $Budget `
            -BoundaryKind 'export-request-limit-exceeded' `
            -Message "Export reached the $($Budget['MaxRequests'])-request global limit. No further tenant requests were dispatched." `
            -Uri $Uri
    }

    $elapsed = Get-SnapshotExportBudgetElapsedSeconds -Budget $Budget -Uri $Uri
    $remainingSeconds = [double] $Budget['MaxElapsedSeconds'] - $elapsed
    if ($remainingSeconds -lt 1) {
        Throw-SnapshotExportBudgetExceeded `
            -Budget $Budget `
            -BoundaryKind 'export-time-limit-exceeded' `
            -Message "Export has less than one second left in its $($Budget['MaxElapsedSeconds'])-second global time limit. No further tenant request was dispatched." `
            -Uri $Uri
    }
    $Budget['Requests'] = [long] $Budget['Requests'] + 1L
    return [int] [Math]::Max(1, [Math]::Floor($remainingSeconds))
}

function Add-SnapshotExportBudgetResponse {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Budget,

        [ValidateRange(0, 2147483647)]
        [long] $ResponseBytes,

        [ValidateRange(0, 100000000)]
        [long] $EntityCount,

        [Parameter(Mandatory)]
        [uri] $Uri
    )

    Assert-SnapshotExportBudgetTime -Budget $Budget -Uri $Uri
    if ($ResponseBytes -gt ([long] $Budget['MaxResponseBytes'] - [long] $Budget['ResponseBytes'])) {
        Throw-SnapshotExportBudgetExceeded `
            -Budget $Budget `
            -BoundaryKind 'export-byte-limit-exceeded' `
            -Message "Export exceeds the $($Budget['MaxResponseBytes'])-byte global response limit." `
            -Uri $Uri
    }
    $Budget['ResponseBytes'] = [long] $Budget['ResponseBytes'] + $ResponseBytes

    if ($EntityCount -gt ([long] $Budget['MaxEntities'] - [long] $Budget['Entities'])) {
        Throw-SnapshotExportBudgetExceeded `
            -Budget $Budget `
            -BoundaryKind 'export-entity-limit-exceeded' `
            -Message "Export exceeds the $($Budget['MaxEntities'])-entity global limit." `
            -Uri $Uri
    }
    $Budget['Entities'] = [long] $Budget['Entities'] + $EntityCount
}

function Get-SnapshotGraphEndpoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Environment
    )

    switch ($Environment.Trim().ToLowerInvariant()) {
        'global' { return 'https://graph.microsoft.com' }
        'usgov' { return 'https://graph.microsoft.us' }
        'usgovdod' { return 'https://dod-graph.microsoft.us' }
        'china' { return 'https://microsoftgraph.chinacloudapi.cn' }
        default {
            throw [System.InvalidOperationException]::new(
                "Microsoft Graph environment '$Environment' is not supported by the bounded collector transport."
            )
        }
    }
}

function Get-SnapshotIdentityEndpoint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Environment
    )

    switch ($Environment.Trim().ToLowerInvariant()) {
        'global' { return 'https://login.microsoftonline.com' }
        'usgov' { return 'https://login.microsoftonline.us' }
        'usgovdod' { return 'https://login.microsoftonline.us' }
        'china' { return 'https://login.chinacloudapi.cn' }
        default {
            throw [System.InvalidOperationException]::new(
                "Microsoft identity environment '$Environment' is not supported by the bounded collector authentication."
            )
        }
    }
}

function Get-SnapshotGraphDelegatedScopes {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [uri] $GraphEndpoint,

        [Parameter(Mandatory)]
        [string[]] $RequiredScopes
    )

    $expectedOrigin = $GraphEndpoint.AbsoluteUri.TrimEnd('/')
    if ($expectedOrigin -notin @(
            'https://graph.microsoft.com',
            'https://graph.microsoft.us',
            'https://dod-graph.microsoft.us',
            'https://microsoftgraph.chinacloudapi.cn'
        )) {
        throw [System.ArgumentException]::new("Graph endpoint '$expectedOrigin' is outside the collector cloud allowlist.")
    }

    $allowedScopes = [System.Collections.Generic.HashSet[string]]::new(
        [string[]] @(
            'RoleManagement.Read.Defender',
            'Directory.Read.All',
            'RoleManagement.Read.Directory'
        ),
        [System.StringComparer]::OrdinalIgnoreCase
    )
    $uniqueScopes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $qualified = [System.Collections.Generic.List[string]]::new()
    foreach ($scope in $RequiredScopes) {
        $normalized = [string] $scope
        if (-not $allowedScopes.Contains($normalized)) {
            throw [System.ArgumentException]::new("Microsoft Graph scope '$normalized' is outside the collector delegated-scope allowlist.")
        }
        if ($uniqueScopes.Add($normalized)) {
            $qualified.Add("$expectedOrigin/$normalized")
        }
    }
    if ($qualified.Count -eq 0) {
        throw [System.ArgumentException]::new('At least one Microsoft Graph delegated scope is required.')
    }
    return $qualified.ToArray()
}

function Assert-SnapshotIdentityUri {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [uri] $Uri,

        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [string] $Environment,

        [Parameter(Mandatory)]
        [ValidateSet('devicecode', 'token')]
        [string] $EndpointKind
    )

    $authority = [uri] (Get-SnapshotIdentityEndpoint -Environment $Environment)
    $expectedPath = "/$($TenantId.ToString())/oauth2/v2.0/$EndpointKind"
    if (-not $Uri.IsAbsoluteUri -or
        -not [string]::Equals($Uri.Scheme, 'https', [System.StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals($Uri.IdnHost, $authority.IdnHost, [System.StringComparison]::OrdinalIgnoreCase) -or
        (Test-UriAuthorityHasExplicitPort -Uri $Uri) -or
        -not [string]::IsNullOrEmpty($Uri.UserInfo) -or
        -not [string]::IsNullOrEmpty($Uri.Query) -or
        -not [string]::IsNullOrEmpty($Uri.Fragment) -or
        -not [string]::Equals($Uri.AbsolutePath, $expectedPath, [System.StringComparison]::Ordinal)) {
        throw [System.InvalidOperationException]::new('Microsoft identity request URI does not match the selected tenant, cloud and OAuth endpoint. No credential was sent.')
    }
    return $Uri
}

function Invoke-SnapshotIdentityFormRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [string] $Environment,

        [Parameter(Mandatory)]
        [ValidateSet('devicecode', 'token')]
        [string] $EndpointKind,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $FormFields,

        [ValidateRange(1, 120)]
        [int] $TimeoutSeconds = $script:DefaultIdentityRequestTimeoutSeconds,

        [ValidateRange(1, 1048576)]
        [long] $MaxResponseBytes = $script:DefaultIdentityResponseMaxBytes,

        [scriptblock] $HttpInvoker
    )

    $authority = (Get-SnapshotIdentityEndpoint -Environment $Environment).TrimEnd('/')
    $uri = [uri] "$authority/$($TenantId.ToString())/oauth2/v2.0/$EndpointKind"
    [void] (Assert-SnapshotIdentityUri -Uri $uri -TenantId $TenantId -Environment $Environment -EndpointKind $EndpointKind)

    $expectedFields = if ($EndpointKind -eq 'devicecode') {
        @('client_id', 'scope')
    }
    else {
        @('grant_type', 'client_id', 'device_code')
    }
    $expectedFieldSet = [System.Collections.Generic.HashSet[string]]::new([string[]] $expectedFields, [System.StringComparer]::Ordinal)
    if ($FormFields.get_Count() -ne $expectedFieldSet.Count) {
        throw [System.ArgumentException]::new('OAuth form fields do not match the fixed device-code protocol contract.')
    }
    $encodedFields = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
    foreach ($entry in $FormFields.GetEnumerator()) {
        $key = [string] $entry.Key
        $value = [string] $entry.Value
        if (-not $expectedFieldSet.Contains($key) -or [string]::IsNullOrWhiteSpace($value) -or $value.Length -gt 16384) {
            throw [System.ArgumentException]::new('OAuth form fields do not match the fixed device-code protocol contract.')
        }
        $encodedFields.Add($key, $value)
    }

    $handler = $null
    $client = $null
    $request = $null
    $response = $null
    $contentStream = $null
    $buffer = $null
    $responseBytes = $null
    $rawBody = $null
    $cancellation = [System.Threading.CancellationTokenSource]::new()
    try {
        $cancellation.CancelAfter([TimeSpan]::FromSeconds($TimeoutSeconds))
        $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, $uri)
        [void] $request.Headers.Accept.TryParseAdd('application/json')
        [void] $request.Headers.TryAddWithoutValidation('Accept-Encoding', 'identity')
        $request.Content = [System.Net.Http.FormUrlEncodedContent]::new($encodedFields)

        try {
            if ($null -ne $HttpInvoker) {
                $response = & $HttpInvoker $request ([System.Net.Http.HttpCompletionOption]::ResponseHeadersRead) $cancellation.Token
            }
            else {
                $handler = [System.Net.Http.SocketsHttpHandler]::new()
                $handler.AllowAutoRedirect = $false
                $handler.AutomaticDecompression = [System.Net.DecompressionMethods]::None
                $handler.ConnectTimeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
                $handler.MaxResponseHeadersLength = 64
                $client = [System.Net.Http.HttpClient]::new($handler, $false)
                $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
                $response = $client.SendAsync(
                    $request,
                    [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead,
                    $cancellation.Token
                ).GetAwaiter().GetResult()
            }
        }
        catch {
            $exception = [System.InvalidOperationException]::new('Microsoft identity request failed within the bounded, redirect-free transport.')
            $exception.Data['FailureKind'] = 'authentication-transport'
            $exception.Data['BoundaryKind'] = 'identity-http-failed'
            throw $exception
        }

        if ($null -eq $response) {
            throw [System.InvalidOperationException]::new('Microsoft identity transport returned no response.')
        }
        $statusCode = [int] $response.StatusCode
        if ($statusCode -ge 300 -and $statusCode -lt 400) {
            $exception = [System.InvalidOperationException]::new('Microsoft identity redirect response was rejected. No OAuth credential was forwarded.')
            $exception.Data['FailureKind'] = 'authentication-transport'
            $exception.Data['BoundaryKind'] = 'identity-redirect-rejected'
            throw $exception
        }

        $isSuccessStatus = $statusCode -ge 200 -and $statusCode -lt 300
        $contentType = $response.Content.Headers.ContentType
        $mediaType = if ($null -ne $contentType) { [string] $contentType.MediaType } else { '' }
        $isJsonMediaType = [string]::Equals($mediaType, 'application/json', [System.StringComparison]::OrdinalIgnoreCase) -or
            ($mediaType.StartsWith('application/', [System.StringComparison]::OrdinalIgnoreCase) -and
                $mediaType.EndsWith('+json', [System.StringComparison]::OrdinalIgnoreCase))
        $charset = if ($null -ne $contentType) { [string] $contentType.CharSet } else { '' }
        $isUtf8Charset = [string]::IsNullOrWhiteSpace($charset) -or
            [string]::Equals($charset.Trim('"'), 'utf-8', [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($charset.Trim('"'), 'utf8', [System.StringComparison]::OrdinalIgnoreCase)
        if ($isSuccessStatus -and (-not $isJsonMediaType -or -not $isUtf8Charset)) {
            throw [System.InvalidOperationException]::new('Successful Microsoft identity responses must use a JSON media type with UTF-8 encoding.')
        }

        $declaredLength = $response.Content.Headers.ContentLength
        if ($null -ne $declaredLength -and [long] $declaredLength -gt $MaxResponseBytes) {
            throw [System.InvalidOperationException]::new("Microsoft identity response exceeds the $MaxResponseBytes-byte limit.")
        }

        $buffer = [byte[]]::new(81920)
        $memory = [System.IO.MemoryStream]::new([int] [Math]::Min($MaxResponseBytes, 65536L))
        try {
            $contentStream = $response.Content.ReadAsStreamAsync($cancellation.Token).GetAwaiter().GetResult()
            while ($true) {
                $remainingWithSentinel = ($MaxResponseBytes - $memory.Length) + 1L
                $readCapacity = [int] [Math]::Min([long] $buffer.Length, $remainingWithSentinel)
                $read = $contentStream.ReadAsync($buffer, 0, $readCapacity, $cancellation.Token).GetAwaiter().GetResult()
                if ($read -le 0) { break }
                if (($memory.Length + $read) -gt $MaxResponseBytes) {
                    throw [System.InvalidOperationException]::new("Microsoft identity response exceeds the $MaxResponseBytes-byte limit.")
                }
                $memory.Write($buffer, 0, $read)
            }
            $responseBytes = $memory.ToArray()
            try {
                $rawBody = $script:StrictUtf8NoBom.GetString($responseBytes)
            }
            catch [System.Text.DecoderFallbackException] {
                if ($isSuccessStatus) {
                    throw [System.InvalidOperationException]::new('Microsoft identity response is not valid UTF-8.')
                }
                $rawBody = $null
            }
        }
        finally {
            if ($memory.Length -gt 0) {
                $memoryBuffer = $memory.GetBuffer()
                [System.Array]::Clear($memoryBuffer, 0, [int] $memory.Length)
            }
            $memory.Dispose()
        }

        $responseBody = $null
        if ($isJsonMediaType -and -not [string]::IsNullOrWhiteSpace($rawBody)) {
            try {
                $responseBody = ConvertFrom-VerbatimJson -Json $rawBody
            }
            catch {
                if ($isSuccessStatus) {
                    throw [System.InvalidOperationException]::new('Microsoft identity returned malformed JSON.')
                }
                $responseBody = $null
            }
        }
        return [pscustomobject]@{
            StatusCode = $statusCode
            Body = $responseBody
        }
    }
    catch {
        if ($_.Exception.Data.Contains('FailureKind')) { throw }
        if ($_.Exception -is [System.InvalidOperationException]) {
            $_.Exception.Data['FailureKind'] = 'authentication-transport'
            $_.Exception.Data['BoundaryKind'] = 'identity-response-invalid'
            throw
        }
        $exception = [System.InvalidOperationException]::new('Microsoft identity response could not be consumed within the authentication limits.')
        $exception.Data['FailureKind'] = 'authentication-transport'
        $exception.Data['BoundaryKind'] = 'identity-response-invalid'
        throw $exception
    }
    finally {
        if ($null -ne $buffer) { [System.Array]::Clear($buffer, 0, $buffer.Length) }
        if ($null -ne $responseBytes) { [System.Array]::Clear($responseBytes, 0, $responseBytes.Length) }
        $rawBody = $null
        if ($null -ne $request) { $request.Dispose() }
        if ($null -ne $contentStream) { $contentStream.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
        if ($null -ne $client) { $client.Dispose() }
        if ($null -ne $handler) { $handler.Dispose() }
        $encodedFields.Clear()
        $cancellation.Dispose()
    }
}

function Get-SnapshotSafeOAuthErrorCode {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $Body
    )

    $errorCode = [string] (Get-RecordPropertyValue -InputObject $Body -Name 'error')
    if ($errorCode -cmatch '^[a-z][a-z0-9_]{0,63}$') {
        return $errorCode
    }
    return 'oauth_error'
}

function Get-SnapshotOAuthErrorSummary {
    <#
    .SYNOPSIS
    Returns the bounded OAuth error and AADSTS number of a rejected request.

    .DESCRIPTION
    The number only helps the operator to look up the cause. Microsoft asks
    clients not to depend on it, so no decision is based on it. The
    error_description can carry account data and is never used.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $Body,

        [Parameter(Mandatory)]
        [int] $StatusCode
    )

    $parts = [System.Collections.Generic.List[string]]::new()
    $parts.Add((Get-SnapshotSafeOAuthErrorCode -Body $Body))
    $stsCode = [string] (@(Get-RecordPropertyValue -InputObject $Body -Name 'error_codes') | Select-Object -First 1)
    if ($stsCode -cmatch '^[0-9]{4,10}$') {
        $parts.Add("AADSTS$stsCode")
    }
    $parts.Add("HTTP $StatusCode")
    return $parts -join ', '
}

function Test-SnapshotMicrosoftSignInHost {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $HostName
    )

    $normalizedHost = $HostName.ToLowerInvariant()
    if ($normalizedHost -cin $script:MicrosoftSignInHosts) {
        return $true
    }
    foreach ($domain in $script:MicrosoftSignInDomains) {
        if ($normalizedHost -ceq $domain -or $normalizedHost.EndsWith(".$domain", [System.StringComparison]::Ordinal)) {
            return $true
        }
    }
    return $false
}

function Assert-SnapshotDeviceVerificationUri {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $VerificationUri
    )

    $parsed = $null
    # Printable ASCII only: a Unicode spelling of a trusted host is rejected
    # instead of being normalized, and nothing can forge console output.
    $isWellFormed = $VerificationUri.Length -le 2048 -and
        $VerificationUri -cmatch '^[\x21-\x5B\x5D-\x7E]+$' -and
        [uri]::TryCreate($VerificationUri, [System.UriKind]::Absolute, [ref] $parsed)
    $hasTrustedHost = $isWellFormed -and (Test-SnapshotMicrosoftSignInHost -HostName $parsed.IdnHost)
    if ($hasTrustedHost -and
        [string]::Equals($parsed.Scheme, 'https', [System.StringComparison]::OrdinalIgnoreCase) -and
        -not (Test-UriAuthorityHasExplicitPort -Uri $parsed) -and
        [string]::IsNullOrEmpty($parsed.UserInfo) -and
        [string]::IsNullOrEmpty($parsed.Fragment)) {
        return $parsed
    }

    $hostName = if ($isWellFormed) { $parsed.IdnHost } else { '' }
    if ($hostName -cnotmatch '^[A-Za-z0-9.-]+$') {
        $hostName = 'not readable'
    }
    elseif ($hostName.Length -gt 100) {
        $hostName = $hostName.Substring(0, 100) + '...'
    }
    $reason = if ($hasTrustedHost) {
        'the address is not a plain HTTPS address'
    }
    else {
        'the host is not on the list of known Microsoft sign-in hosts'
    }
    throw [System.InvalidOperationException]::new("Microsoft identity returned an unsafe device verification URI (host: $hostName): $reason. Authentication was stopped and no code was displayed. Do not open the address. Report the host name at https://github.com/gemujekt/defender-xdr-rbac-studio/issues, or sign in with Connect-MgGraph in this PowerShell window and use -UseMgGraphSession instead of -GraphClientId.")
}

function Test-SnapshotReadOnlyScope {
    <#
    .SYNOPSIS
    Classifies a delegated scope name as provably read-only.

    .DESCRIPTION
    Only OpenID Connect scopes and names with an exact Read or ReadBasic
    segment qualify. Every name with a write, send, manage, action or
    impersonation segment, and every name that is not recognized, is treated
    as not read-only so the caller fails closed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Scope
    )

    if ($Scope -in @('openid', 'profile', 'email', 'offline_access')) {
        return $true
    }
    if ($Scope -cnotmatch '^[A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z][A-Za-z0-9-]*)+$') {
        return $false
    }
    $hasReadSegment = $false
    foreach ($segment in @($Scope.Split('.') | Select-Object -Skip 1)) {
        if ($segment -match '(?i)write|send|manage|create|delete|update|import|export|invite|accessasuser|fullcontrol|privileged|enabledisable|revoke|restrict|isolate|scan|offboard|quarantine|liveresponse|forensics|impersonat|selected') {
            return $false
        }
        if ($segment -cmatch '^Read(?:Basic)?$') {
            $hasReadSegment = $true
        }
    }
    return $hasReadSegment
}

function Assert-SnapshotTokenScopes {
    <#
    .SYNOPSIS
    Verifies the scopes returned by the Microsoft identity token endpoint.

    .DESCRIPTION
    Microsoft returns every scope that was previously consented for the
    resource, not only the requested ones. Every required scope must therefore
    be present; additional scopes are accepted only when they are provably
    read-only and are reported to the operator. A write-capable or unknown
    additional scope and a scope for another resource or cloud fail closed.
    #>
    [CmdletBinding()]
    param(
        # A token response without scope must fail as "missing required
        # scope", not as a parameter-binding error.
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $ReturnedScope,

        [Parameter(Mandatory)]
        [Alias('GraphEndpoint')]
        [uri] $ResourceOrigin,

        [Parameter(Mandatory)]
        [string[]] $RequiredScopes
    )

    $expected = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($scope in $RequiredScopes) { [void] $expected.Add([string] $scope) }
    $actual = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $additional = [System.Collections.Generic.List[string]]::new()
    $expectedOrigin = $ResourceOrigin.AbsoluteUri.TrimEnd('/')
    foreach ($scopeValue in @($ReturnedScope -split '\s+' | Where-Object { $_ })) {
        $normalized = [string] $scopeValue
        if ($normalized.Contains('://')) {
            $scopeUri = $null
            if (-not [uri]::TryCreate($normalized, [System.UriKind]::Absolute, [ref] $scopeUri) -or
                -not [string]::Equals("$($scopeUri.Scheme)://$($scopeUri.IdnHost)", $expectedOrigin, [System.StringComparison]::OrdinalIgnoreCase) -or
                (Test-UriAuthorityHasExplicitPort -Uri $scopeUri) -or
                -not [string]::IsNullOrEmpty($scopeUri.UserInfo) -or
                -not [string]::IsNullOrEmpty($scopeUri.Query) -or
                -not [string]::IsNullOrEmpty($scopeUri.Fragment)) {
                throw [System.UnauthorizedAccessException]::new('The OAuth token response contains a scope for a different resource or cloud.')
            }
            $normalized = $scopeUri.AbsolutePath.TrimStart('/')
        }
        if (-not $actual.Add($normalized)) {
            continue
        }
        if ($expected.Contains($normalized)) {
            continue
        }
        if (-not (Test-SnapshotReadOnlyScope -Scope $normalized)) {
            throw [System.UnauthorizedAccessException]::new("The OAuth token response contains the scope '$normalized', which is not read-only. Microsoft returns every scope previously consented for this resource, so remove it from the API permissions of the operator app. No tenant collection was started.")
        }
        $additional.Add($normalized)
    }
    foreach ($required in $expected) {
        if (-not $actual.Contains($required)) {
            throw [System.UnauthorizedAccessException]::new("The OAuth token response is missing required scope '$required'.")
        }
    }
    $additionalScopes = [string[]] $additional.ToArray()
    [Array]::Sort($additionalScopes, [System.StringComparer]::OrdinalIgnoreCase)
    return [pscustomobject]@{
        RequiredScopes = [string[]] @($RequiredScopes)
        AdditionalReadOnlyScopes = $additionalScopes
    }
}

function Get-SnapshotMdeDelegatedScopes {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Environment,

        [Parameter(Mandatory)]
        [string[]] $RequiredScopes
    )

    if (-not [string]::Equals($Environment, 'Global', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw [System.ArgumentException]::new('The Microsoft Defender for Endpoint sign-in is bound to the global commercial cloud.')
    }
    $qualified = [System.Collections.Generic.List[string]]::new()
    foreach ($scope in @($RequiredScopes | Select-Object -Unique)) {
        if (-not [string]::Equals([string] $scope, 'Machine.Read', [System.StringComparison]::Ordinal)) {
            throw [System.ArgumentException]::new("Defender for Endpoint scope '$scope' is outside the collector delegated-scope allowlist.")
        }
        $qualified.Add("$($script:MdeTokenResourceOrigin)/$scope")
    }
    if ($qualified.Count -eq 0) {
        throw [System.ArgumentException]::new('At least one Defender for Endpoint delegated scope is required.')
    }
    return $qualified.ToArray()
}

function Get-SnapshotGraphDeviceCodeToken {
    <#
    .SYNOPSIS
    Signs in to Microsoft Graph with the operator app through the device code flow.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [guid] $ClientId,

        [Parameter(Mandatory)]
        [ValidateSet('Global', 'USGov', 'USGovDoD', 'China')]
        [string] $Environment,

        [Parameter(Mandatory)]
        [string[]] $RequiredScopes,

        [ValidateRange(60, 1800)]
        [int] $SignInTimeoutSeconds = $script:DefaultDeviceCodeTimeoutSeconds,

        [ValidateRange(1, 120)]
        [int] $RequestTimeoutSeconds = $script:DefaultIdentityRequestTimeoutSeconds,

        [scriptblock] $PromptWriter,

        [scriptblock] $HttpInvoker,

        [scriptblock] $Sleeper,

        [scriptblock] $Clock
    )

    Invoke-SnapshotDeviceCodeSignIn -Resource Graph @PSBoundParameters
}

function Get-SnapshotMdeDeviceCodeToken {
    <#
    .SYNOPSIS
    Signs in to the Defender for Endpoint API (delegated Machine.Read) with the
    operator app through a separate device code flow.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [guid] $ClientId,

        [Parameter(Mandatory)]
        [ValidateSet('Global')]
        [string] $Environment,

        [ValidateRange(60, 1800)]
        [int] $SignInTimeoutSeconds = $script:DefaultDeviceCodeTimeoutSeconds,

        [ValidateRange(1, 120)]
        [int] $RequestTimeoutSeconds = $script:DefaultIdentityRequestTimeoutSeconds,

        [scriptblock] $PromptWriter,

        [scriptblock] $HttpInvoker,

        [scriptblock] $Sleeper,

        [scriptblock] $Clock
    )

    Invoke-SnapshotDeviceCodeSignIn -Resource Mde -RequiredScopes @('Machine.Read') @PSBoundParameters
}

function Invoke-SnapshotDeviceCodeSignIn {
    <#
    .SYNOPSIS
    Runs the bounded OAuth 2.0 device authorization grant for one resource.

    .DESCRIPTION
    Microsoft identity issues one access token per resource. Microsoft Graph
    and the Defender for Endpoint API therefore need separate sign-ins; the
    MDE API expects tokens for the legacy resource
    https://api.securitycenter.microsoft.com even though requests are sent to
    https://api.security.microsoft.com.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Graph', 'Mde')]
        [string] $Resource,

        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [guid] $ClientId,

        [Parameter(Mandatory)]
        [ValidateSet('Global', 'USGov', 'USGovDoD', 'China')]
        [string] $Environment,

        [Parameter(Mandatory)]
        [string[]] $RequiredScopes,

        [ValidateRange(60, 1800)]
        [int] $SignInTimeoutSeconds = $script:DefaultDeviceCodeTimeoutSeconds,

        [ValidateRange(1, 120)]
        [int] $RequestTimeoutSeconds = $script:DefaultIdentityRequestTimeoutSeconds,

        [scriptblock] $PromptWriter,

        [scriptblock] $HttpInvoker,

        [scriptblock] $Sleeper = { param($Seconds) Start-Sleep -Seconds $Seconds },

        [scriptblock] $Clock = { [DateTimeOffset]::UtcNow }
    )

    if ($ClientId -eq [guid]::Empty) {
        throw [System.ArgumentException]::new('The operator app client ID must not be empty.')
    }
    if ($Resource -eq 'Graph') {
        $resourceOrigin = [uri] (Get-SnapshotGraphEndpoint -Environment $Environment)
        $qualifiedScopes = Get-SnapshotGraphDelegatedScopes -GraphEndpoint $resourceOrigin -RequiredScopes $RequiredScopes
    }
    else {
        $qualifiedScopes = Get-SnapshotMdeDelegatedScopes -Environment $Environment -RequiredScopes $RequiredScopes
        $resourceOrigin = [uri] $script:MdeTokenResourceOrigin
    }
    # Identity rejections for the second sign-in almost always mean that the
    # operator app lacks the WindowsDefenderATP permission or its consent.
    $rejectionHintEnglish = if ($Resource -eq 'Mde') {
        " For Defender for Endpoint, the operator app needs the delegated permission WindowsDefenderATP > Machine.Read with administrator consent; alternatively supply -MdeAccessToken."
    }
    else { '' }
    $policyHint = if ($Resource -eq 'Mde') {
        ' If the browser reported that access is blocked, Conditional Access may block device code flow in this organization; -MdeAccessToken avoids this sign-in.'
    }
    else {
        ' If the browser reported that access is blocked, Conditional Access may block device code flow in this organization; in that case sign in with Connect-MgGraph in this PowerShell window and use -UseMgGraphSession instead of -GraphClientId.'
    }
    $deviceResponse = Invoke-SnapshotIdentityFormRequest `
        -TenantId $TenantId `
        -Environment $Environment `
        -EndpointKind devicecode `
        -FormFields ([ordered]@{
            client_id = $ClientId.ToString()
            scope = $qualifiedScopes -join ' '
        }) `
        -TimeoutSeconds $RequestTimeoutSeconds `
        -HttpInvoker $HttpInvoker
    if ($deviceResponse.StatusCode -ne 200) {
        $errorCode = Get-SnapshotSafeOAuthErrorCode -Body $deviceResponse.Body
        $errorSummary = Get-SnapshotOAuthErrorSummary -Body $deviceResponse.Body -StatusCode $deviceResponse.StatusCode
        $applicablePolicyHint = if ($errorCode -cin $script:OAuthConfigurationErrorCodes) { '' } else { $policyHint }
        throw [System.UnauthorizedAccessException]::new("Microsoft identity rejected the device-code request ($errorSummary). Verify the public-client app registration, tenant and cloud.$rejectionHintEnglish$applicablePolicyHint")
    }

    $deviceCode = [string] (Get-RecordPropertyValue -InputObject $deviceResponse.Body -Name 'device_code')
    $userCode = [string] (Get-RecordPropertyValue -InputObject $deviceResponse.Body -Name 'user_code')
    $verificationValue = [string] (Get-RecordPropertyValue -InputObject $deviceResponse.Body -Name 'verification_uri')
    $expiresIn = 0
    $interval = 0
    if ([string]::IsNullOrWhiteSpace($deviceCode) -or $deviceCode.Length -gt 16384 -or
        $userCode -cnotmatch '^[A-Za-z0-9-]{4,64}$' -or
        -not [int]::TryParse([string] (Get-RecordPropertyValue -InputObject $deviceResponse.Body -Name 'expires_in'), [ref] $expiresIn) -or
        $expiresIn -lt 60 -or $expiresIn -gt 3600 -or
        -not [int]::TryParse([string] (Get-RecordPropertyValue -InputObject $deviceResponse.Body -Name 'interval'), [ref] $interval) -or
        $interval -lt 1 -or $interval -gt 30) {
        throw [System.InvalidOperationException]::new('Microsoft identity returned an invalid or unbounded device-code contract. Authentication was stopped.')
    }
    $verificationUri = Assert-SnapshotDeviceVerificationUri -VerificationUri $verificationValue
    $startedAt = [DateTimeOffset] (& $Clock)
    $effectiveSignInSeconds = [Math]::Min($expiresIn, $SignInTimeoutSeconds)
    $deadline = $startedAt.AddSeconds($effectiveSignInSeconds)
    $maximumPollAttempts = [int] [Math]::Ceiling([double] $effectiveSignInSeconds) + 1
    $pollAttempts = 0
    $monotonicDeadline = [System.Diagnostics.Stopwatch]::StartNew()
    $prompt = [pscustomobject]@{
        Resource = $Resource
        VerificationUri = $verificationUri.AbsoluteUri
        UserCode = $userCode
        ExpiresAt = $deadline
        Environment = $Environment
        TenantId = $TenantId.ToString()
        ClientId = $ClientId.ToString()
    }
    if ($null -ne $PromptWriter) {
        & $PromptWriter $prompt
    }
    else {
        if ($Resource -eq 'Mde') {
            Write-Host '[Snapshot] Second Microsoft sign-in for Microsoft Defender for Endpoint required'
        }
        else {
            Write-Host '[Snapshot] Microsoft sign-in required'
        }
        Write-Host "  Tenant: $($prompt.TenantId)"
        Write-Host "  Operator app: $($prompt.ClientId)"
        Write-Host "  Address: $($prompt.VerificationUri)"
        Write-Host "  Code: $($prompt.UserCode)"
        Write-Host '  The code is used only for this local sign-in and is not stored.'
        $waitingMinutes = [int] [Math]::Ceiling($effectiveSignInSeconds / 60)
        Write-Host "  Waiting for the sign-in, at most $waitingMinutes minute$(if ($waitingMinutes -ne 1) { 's' })."
        Write-Host '  If the browser reports that access is blocked, your organization may not allow the sign-in with a code.'
        if ($Resource -eq 'Mde') {
            Write-Host '  Then press Ctrl+C and start the export again with a token in -MdeAccessToken; this sign-in is not needed then.'
        }
        else {
            Write-Host '  Then press Ctrl+C, run the following command in this window and use -UseMgGraphSession instead of -GraphClientId:'
            Write-Host "    $(Get-SnapshotMgGraphConnectCommand -TenantId $TenantId -Environment $Environment -RequiredScopes $RequiredScopes)"
        }
    }

    try {
        while ([DateTimeOffset] (& $Clock) -lt $deadline -and
            $monotonicDeadline.Elapsed.TotalSeconds -lt $effectiveSignInSeconds -and
            $pollAttempts -lt $maximumPollAttempts) {
            $wallClockRemainingBeforeSleep = ($deadline - [DateTimeOffset] (& $Clock)).TotalSeconds
            $monotonicRemainingBeforeSleep = $effectiveSignInSeconds - $monotonicDeadline.Elapsed.TotalSeconds
            $remainingBeforeSleep = [Math]::Min($wallClockRemainingBeforeSleep, $monotonicRemainingBeforeSleep)
            if ($remainingBeforeSleep -le 0) { break }
            $boundedSleepSeconds = [Math]::Min([double] $interval, $remainingBeforeSleep)
            & $Sleeper $boundedSleepSeconds
            if ([DateTimeOffset] (& $Clock) -ge $deadline -or
                $monotonicDeadline.Elapsed.TotalSeconds -ge $effectiveSignInSeconds) { break }
            $wallClockRemainingSeconds = ($deadline - [DateTimeOffset] (& $Clock)).TotalSeconds
            $monotonicRemainingSeconds = $effectiveSignInSeconds - $monotonicDeadline.Elapsed.TotalSeconds
            $remainingSignInSeconds = [Math]::Min($wallClockRemainingSeconds, $monotonicRemainingSeconds)
            if ($remainingSignInSeconds -lt 1) { break }
            # A final token poll may only consume the time actually left in the
            # sign-in window. This prevents a full per-request timeout from
            # extending the bounded device-code deadline.
            $pollRequestTimeoutSeconds = [int] [Math]::Min(
                $RequestTimeoutSeconds,
                [Math]::Max(1, [Math]::Floor($remainingSignInSeconds))
            )
            $pollAttempts += 1
            $tokenResponse = Invoke-SnapshotIdentityFormRequest `
                -TenantId $TenantId `
                -Environment $Environment `
                -EndpointKind token `
                -FormFields ([ordered]@{
                    grant_type = 'urn:ietf:params:oauth:grant-type:device_code'
                    client_id = $ClientId.ToString()
                    device_code = $deviceCode
                }) `
                -TimeoutSeconds $pollRequestTimeoutSeconds `
                -HttpInvoker $HttpInvoker
            if ($tokenResponse.StatusCode -eq 200) {
                $tokenType = [string] (Get-RecordPropertyValue -InputObject $tokenResponse.Body -Name 'token_type')
                $returnedScope = [string] (Get-RecordPropertyValue -InputObject $tokenResponse.Body -Name 'scope')
                $plainToken = [string] (Get-RecordPropertyValue -InputObject $tokenResponse.Body -Name 'access_token')
                $tokenExpiresIn = 0
                try {
                    if (-not [string]::Equals($tokenType, 'Bearer', [System.StringComparison]::OrdinalIgnoreCase) -or
                        [string]::IsNullOrWhiteSpace($plainToken) -or $plainToken.Length -lt 16 -or $plainToken.Length -gt 131072 -or
                        $plainToken -match '\s' -or
                        -not [int]::TryParse([string] (Get-RecordPropertyValue -InputObject $tokenResponse.Body -Name 'expires_in'), [ref] $tokenExpiresIn) -or
                        $tokenExpiresIn -lt 300 -or $tokenExpiresIn -gt 86400) {
                        throw [System.InvalidOperationException]::new('Microsoft identity returned an invalid or short-lived access-token contract.')
                    }
                    $scopeVerification = Assert-SnapshotTokenScopes -ReturnedScope $returnedScope -ResourceOrigin $resourceOrigin -RequiredScopes $RequiredScopes
                    $secureToken = ConvertTo-SecureString -String $plainToken -AsPlainText -Force
                    return [pscustomobject]@{
                        AccessToken = $secureToken
                        Resource = $Resource
                        Environment = $Environment
                        ResourceOrigin = $resourceOrigin.AbsoluteUri.TrimEnd('/')
                        GraphEndpoint = if ($Resource -eq 'Graph') { $resourceOrigin.AbsoluteUri.TrimEnd('/') } else { $null }
                        Scopes = @($RequiredScopes)
                        AdditionalScopes = @($scopeVerification.AdditionalReadOnlyScopes)
                        ExpiresAt = ([DateTimeOffset] (& $Clock)).AddSeconds($tokenExpiresIn)
                        AuthenticationMode = 'device-code'
                    }
                }
                finally {
                    if ($tokenResponse.Body -is [System.Collections.IDictionary]) {
                        if ($tokenResponse.Body.Contains('access_token')) { $tokenResponse.Body['access_token'] = $null }
                        if ($tokenResponse.Body.Contains('refresh_token')) { $tokenResponse.Body['refresh_token'] = $null }
                    }
                    $plainToken = $null
                }
            }

            $errorCode = Get-SnapshotSafeOAuthErrorCode -Body $tokenResponse.Body
            switch ($errorCode) {
                'authorization_pending' { continue }
                'slow_down' {
                    $interval = [Math]::Min(30, $interval + 5)
                    continue
                }
                'authorization_declined' {
                    throw [System.UnauthorizedAccessException]::new("Microsoft sign-in was declined. No tenant collection was started.$policyHint")
                }
                'expired_token' {
                    throw [System.TimeoutException]::new("The Microsoft device code expired. Start the export again.$policyHint")
                }
                default {
                    $errorSummary = Get-SnapshotOAuthErrorSummary -Body $tokenResponse.Body -StatusCode $tokenResponse.StatusCode
                    $applicablePolicyHint = if ($errorCode -cin $script:OAuthConfigurationErrorCodes) { '' } else { $policyHint }
                    throw [System.UnauthorizedAccessException]::new("Microsoft identity rejected device sign-in ($errorSummary). No tenant collection was started.$rejectionHintEnglish$applicablePolicyHint")
                }
            }
        }
        throw [System.TimeoutException]::new("Microsoft device sign-in reached its bounded deadline. Start the export again.$policyHint")
    }
    finally {
        $monotonicDeadline.Stop()
        if ($deviceResponse.Body -is [System.Collections.IDictionary] -and $deviceResponse.Body.Contains('device_code')) {
            $deviceResponse.Body['device_code'] = $null
        }
        $deviceCode = $null
    }
}

function Get-SnapshotMgGraphConnectCommand {
    <#
    .SYNOPSIS
    Returns the Connect-MgGraph command that creates a matching session.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [ValidateSet('Global', 'USGov', 'USGovDoD', 'China')]
        [string] $Environment,

        [Parameter(Mandatory)]
        [string[]] $RequiredScopes
    )

    $command = "Connect-MgGraph -TenantId $TenantId -Scopes $($RequiredScopes -join ',')"
    if ($Environment -ne 'Global') {
        $command += " -Environment $Environment"
    }
    return "$command -ContextScope Process"
}

function Get-SnapshotMgGraphSession {
    <#
    .SYNOPSIS
    Verifies the current Microsoft Graph PowerShell session for this export.

    .DESCRIPTION
    Sends no request and reads no token. The commands are taken from the loaded
    module itself, so a function of the same name in the caller's session is
    never used. The scopes in the context can be incomplete, therefore they
    only lead to warnings; Microsoft Graph decides on every request.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [ValidateSet('Global', 'USGov', 'USGovDoD', 'China')]
        [string] $Environment,

        [Parameter(Mandatory)]
        [string[]] $RequiredScopes
    )

    $connectCommand = Get-SnapshotMgGraphConnectCommand @PSBoundParameters
    $module = @(Get-Module -Name $script:MgGraphModuleName -All) | Select-Object -First 1
    if ($null -eq $module) {
        throw [System.InvalidOperationException]::new("-UseMgGraphSession needs an existing Microsoft Graph PowerShell session, but the module $($script:MgGraphModuleName) is not loaded in this PowerShell session. Run Connect-MgGraph and the exporter in the same PowerShell window. If the module is missing, install it with: Install-Module $($script:MgGraphModuleName) -Scope CurrentUser. Then sign in with: $connectCommand")
    }
    $contextCommand = $module.ExportedCommands['Get-MgContext']
    $requestCommand = $module.ExportedCommands['Invoke-MgGraphRequest']
    $missingCapabilities = @(
        if ($null -eq $contextCommand) { 'Get-MgContext' }
        if ($null -eq $requestCommand) {
            'Invoke-MgGraphRequest'
        }
        else {
            foreach ($name in $script:MgGraphRequestParameters) {
                if (-not $requestCommand.Parameters.ContainsKey($name)) { "Invoke-MgGraphRequest -$name" }
            }
            if ($requestCommand.Parameters.ContainsKey('OutputType')) {
                $outputType = $requestCommand.Parameters['OutputType'].ParameterType
                if ($outputType.IsEnum -and 'HttpResponseMessage' -notin [System.Enum]::GetNames($outputType)) {
                    'Invoke-MgGraphRequest -OutputType HttpResponseMessage'
                }
            }
        }
    )
    if ($missingCapabilities.Count -gt 0) {
        throw [System.InvalidOperationException]::new("The loaded module $($script:MgGraphModuleName) $($module.Version) is too old for -UseMgGraphSession; it lacks $($missingCapabilities -join ', '). Update it with: Update-Module $($script:MgGraphModuleName). Then open a new PowerShell window and sign in with: $connectCommand")
    }

    $context = & $contextCommand
    if ($null -eq $context) {
        throw [System.InvalidOperationException]::new("There is no active Microsoft Graph PowerShell session. Sign in with: $connectCommand")
    }
    $sessionTenantId = [guid]::Empty
    if (-not [guid]::TryParse([string] (Get-RecordPropertyValue -InputObject $context -Name 'TenantId'), [ref] $sessionTenantId)) {
        throw [System.InvalidOperationException]::new("The current Microsoft Graph PowerShell session does not name its tenant. No request was sent. Sign in with: $connectCommand")
    }
    if ($sessionTenantId -ne $TenantId) {
        throw [System.InvalidOperationException]::new("The current Microsoft Graph PowerShell session belongs to tenant $sessionTenantId, not to the requested tenant $TenantId. No request was sent. Sign in with: $connectCommand")
    }
    $sessionEnvironment = [string] (Get-RecordPropertyValue -InputObject $context -Name 'Environment')
    if (-not [string]::Equals($sessionEnvironment, $Environment, [System.StringComparison]::OrdinalIgnoreCase)) {
        $shownEnvironment = if ($sessionEnvironment -cmatch '^[A-Za-z0-9_-]{1,40}$') { $sessionEnvironment } else { 'unknown' }
        throw [System.InvalidOperationException]::new("The current Microsoft Graph PowerShell session uses the cloud environment $shownEnvironment, but -GraphEnvironment is $Environment. No request was sent. Sign in with: $connectCommand")
    }

    $sessionScopes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($scope in @(Get-RecordPropertyValue -InputObject $context -Name 'Scopes')) {
        if (-not [string]::IsNullOrWhiteSpace([string] $scope)) { [void] $sessionScopes.Add([string] $scope) }
    }
    $missingScopes = @(
        foreach ($required in $RequiredScopes) {
            $sufficient = @($required) + @($script:MgGraphScopeAlternatives[$required])
            if (@($sufficient | Where-Object { $_ -and $sessionScopes.Contains($_) }).Count -eq 0) { $required }
        }
    )
    $otherScopes = @($sessionScopes | Where-Object { -not (Test-SnapshotReadOnlyScope -Scope $_) } | Sort-Object)
    return [pscustomobject]@{
        RequestCommand = $requestCommand
        ModuleVersion = [string] $module.Version
        ScopesReported = $sessionScopes.Count -gt 0
        MissingScopes = [string[]] $missingScopes
        WriteCapableScopes = [string[]] $otherScopes
        ConnectCommand = $connectCommand
    }
}

function New-SnapshotMgGraphSessionException {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Message,

        [Parameter(Mandatory)]
        [string] $BoundaryKind,

        [Parameter(Mandatory)]
        [uri] $Uri,

        [AllowNull()]
        [System.Exception] $InnerException
    )

    $exception = [System.InvalidOperationException]::new($Message, $InnerException)
    $exception.Data['FailureKind'] = 'transport'
    $exception.Data['BoundaryKind'] = $BoundaryKind
    $exception.Data['Uri'] = Get-SafeUriDiagnostic -Uri $Uri
    return $exception
}

function ConvertFrom-SnapshotMgGraphFailure {
    <#
    .SYNOPSIS
    Maps a failed Invoke-MgGraphRequest to a response or a bounded exception.

    .DESCRIPTION
    The module retries throttled requests itself and reports an exhausted retry
    as an AggregateException with one ApiException per attempt. That outcome is
    returned as the HTTP response it stands for, so the collector applies its
    own retry and error handling. Only a failed connection may be retried after
    that; a refused redirect or a rejected parameter stays an error. Messages of
    the module can contain response bodies and are never copied; only the
    exception type name is shown.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Exception] $Exception,

        [Parameter(Mandatory)]
        [System.Net.Http.HttpRequestMessage] $Request
    )

    $uri = $Request.RequestUri
    $pending = [System.Collections.Generic.Queue[System.Exception]]::new()
    $pending.Enqueue($Exception)
    $attempts = [System.Collections.Generic.List[object]]::new()
    $cause = $null
    $connectionFailure = $null
    while ($pending.Count -gt 0) {
        $current = $pending.Dequeue()
        $typeName = $current.GetType().FullName
        $statusProperty = $current.PSObject.Properties['ResponseStatusCode']
        if ($null -ne $statusProperty -and [int] $statusProperty.Value -ge 400 -and [int] $statusProperty.Value -le 599) {
            $attempts.Add($current)
            continue
        }
        if ($typeName -cmatch '^(?:Azure\.Identity|Microsoft\.Identity)\.|^Microsoft\.Graph\..*AuthenticationException$') {
            $failure = New-SnapshotMgGraphSessionException `
                -Message "The Microsoft Graph PowerShell session could not supply an access token ($($current.GetType().Name)). The session may have expired or been disconnected." `
                -BoundaryKind 'graph-session-authentication-failed' `
                -Uri $uri `
                -InnerException $Exception
            $failure.Data['StatusCode'] = 401
            throw $failure
        }
        if ($current -is [System.Net.Http.HttpRequestException] -or
            $current -is [System.IO.IOException] -or
            $current -is [System.OperationCanceledException] -or
            $current -is [System.TimeoutException]) {
            $connectionFailure ??= $current
        }
        if ($null -eq $cause -and -not $typeName.StartsWith('System.Management.Automation.', [System.StringComparison]::Ordinal)) {
            $cause = $current
        }
        if ($current -is [System.AggregateException]) {
            foreach ($inner in $current.InnerExceptions) { $pending.Enqueue($inner) }
        }
        elseif ($null -ne $current.InnerException) {
            $pending.Enqueue($current.InnerException)
        }
    }
    if ($attempts.Count -eq 0) {
        $shownCause = $connectionFailure ?? $cause ?? $Exception
        throw (New-SnapshotMgGraphSessionException `
                -Message "The Microsoft Graph PowerShell session could not complete the request ($($shownCause.GetType().Name))." `
                -BoundaryKind $(if ($null -ne $connectionFailure) { 'graph-http-failed' } else { 'graph-session-request-failed' }) `
                -Uri $uri `
                -InnerException $Exception)
    }

    $lastAttempt = $attempts[$attempts.Count - 1]
    $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode] [int] $lastAttempt.ResponseStatusCode)
    $response.RequestMessage = [System.Net.Http.HttpRequestMessage]::new($Request.Method, $uri)
    [void] $response.RequestMessage.Headers.TryAddWithoutValidation('Retry-Attempt', [string] ($attempts.Count - 1))
    $responseHeaders = Get-RecordPropertyValue -InputObject $lastAttempt -Name 'ResponseHeaders'
    foreach ($name in @('Retry-After', 'request-id')) {
        $value = @(Get-RecordPropertyValue -InputObject $responseHeaders -Name $name) | Select-Object -First 1
        if ($value) { [void] $response.Headers.TryAddWithoutValidation($name, [string] $value) }
    }
    return $response
}

function Invoke-SnapshotMgGraphSessionRequest {
    <#
    .SYNOPSIS
    Sends one validated request through the Microsoft Graph PowerShell session.

    .DESCRIPTION
    Hands the validated HttpRequestMessage of the collector to the request
    command of the module Microsoft.Graph.Authentication. The module adds the
    access token of its session; this function never sees it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Management.Automation.CommandInfo] $RequestCommand,

        [Parameter(Mandatory)]
        [System.Net.Http.HttpRequestMessage] $Request,

        [Parameter(Mandatory)]
        [System.Threading.CancellationToken] $CancellationToken
    )

    $uri = $Request.RequestUri
    $headers = @{}
    foreach ($header in $Request.Headers) { $headers[[string] $header.Key] = @($header.Value) -join ', ' }
    $parameters = @{
        Method = $Request.Method.Method
        # Given an absolute URI, the cmdlet replaces the cloud environment of the
        # user's session and never restores it. A relative URI leaves the session
        # untouched; the comparison below proves which address has answered.
        Uri = [uri]::new($uri.PathAndQuery, [System.UriKind]::Relative)
        Headers = $headers
        OutputType = 'HttpResponseMessage'
        SkipHttpErrorCheck = $true
        ErrorAction = 'Stop'
        # Debug output of the cmdlet contains complete response bodies.
        Debug = $false
        Verbose = $false
    }
    if ($null -ne $Request.Content) {
        $parameters['Body'] = $Request.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        $parameters['ContentType'] = $Request.Content.Headers.ContentType.ToString()
    }

    # The cmdlet accepts no cancellation token, and its own retries can wait for
    # minutes. Stopping the nested pipeline enforces the request time limit.
    $pipeline = [powershell]::Create([System.Management.Automation.RunspaceMode]::CurrentRunspace)
    $registration = $CancellationToken.Register([System.Action] $pipeline.Stop)
    try {
        [void] $pipeline.AddScript('
            param($command, $parameters)
            & $command @parameters -StatusCodeVariable mgGraphStatusCode
            $mgGraphStatusCode
        ', $true).AddArgument($RequestCommand).AddArgument($parameters)
        $output = $null
        $failure = $null
        try {
            $output = $pipeline.Invoke()
        }
        catch {
            $failure = $_.Exception
        }
        # A stopped pipeline can end with or without an exception.
        if ($pipeline.InvocationStateInfo.State -eq [System.Management.Automation.PSInvocationState]::Stopped) {
            throw (New-SnapshotMgGraphSessionException `
                    -Message 'The Microsoft Graph PowerShell session did not complete the request within the time limit.' `
                    -BoundaryKind 'graph-http-failed' `
                    -Uri $uri)
        }
        if ($null -ne $failure) {
            return ConvertFrom-SnapshotMgGraphFailure -Exception $failure -Request $Request
        }
    }
    finally {
        $registration.Dispose()
        $pipeline.Dispose()
    }

    $result = if ($output.Count -gt 0 -and $null -ne $output[0]) { $output[0].PSObject.BaseObject } else { $null }
    if ($result -is [System.Net.Http.HttpResponseMessage]) {
        $answeredUri = if ($null -ne $result.RequestMessage) { $result.RequestMessage.RequestUri } else { $null }
        if ($null -eq $answeredUri -or -not [string]::Equals($answeredUri.AbsoluteUri, $uri.AbsoluteUri, [System.StringComparison]::Ordinal)) {
            $result.Dispose()
            throw (New-SnapshotMgGraphSessionException `
                    -Message 'The Microsoft Graph PowerShell session returned the answer of a different address than the requested one, for example after a redirect. The answer was discarded.' `
                    -BoundaryKind 'redirect-rejected' `
                    -Uri $uri)
        }
        return $result
    }
    # The cmdlet returns a text/plain body as a bare string. Gateways answer
    # errors that way, so the status code has to survive.
    $statusCode = 0
    if ($result -is [string] -and $output.Count -eq 2 -and
        [int]::TryParse([string] $output[1], [ref] $statusCode) -and $statusCode -ge 200 -and $statusCode -le 599) {
        $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode] $statusCode)
        $response.Content = [System.Net.Http.StringContent]::new($result, $script:Utf8NoBom, 'text/plain')
        return $response
    }
    throw (New-SnapshotMgGraphSessionException `
            -Message 'The Microsoft Graph PowerShell session returned no usable HTTP response.' `
            -BoundaryKind 'response-missing' `
            -Uri $uri)
}

function Invoke-SnapshotGraphHttpRequest {
    [CmdletBinding(DefaultParameterSetName = 'AccessToken')]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('GET', 'POST')]
        [string] $Method,

        [Parameter(Mandatory)]
        [uri] $Uri,

        [AllowNull()]
        [object] $Body,

        [Parameter(Mandatory, ParameterSetName = 'AccessToken')]
        [securestring] $AccessToken,

        # HttpInvoker authenticates the request itself; no token is sent.
        [Parameter(Mandatory, ParameterSetName = 'Session')]
        [switch] $SessionAuthenticated,

        [Parameter(Mandatory)]
        [uri] $GraphEndpoint,

        [ValidateRange(1, 300)]
        [int] $TimeoutSeconds = $script:DefaultHttpRequestTimeoutSeconds,

        [ValidateRange(1, 2147483647)]
        [long] $MaxResponseBytes = $script:DefaultHttpResponseMaxBytes,

        [Parameter(ParameterSetName = 'AccessToken')]
        [Parameter(Mandatory, ParameterSetName = 'Session')]
        [scriptblock] $HttpInvoker
    )

    [void] (Assert-SnapshotCollectionUri -Uri $Uri -InitialUri $Uri -Method $Method)
    $contract = Get-SnapshotEndpointContract -Uri $Uri
    $expectedOrigin = $GraphEndpoint.AbsoluteUri.TrimEnd('/')
    if (-not [string]::Equals($contract.Origin, $expectedOrigin, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw (New-CollectionBoundaryException `
                -Message 'Microsoft Graph request origin does not match the authenticated cloud environment; no credential was sent.' `
                -BoundaryKind 'graph-cloud-mismatch' `
                -Uri (Get-SafeUriDiagnostic -Uri $Uri))
    }
    if ($Method -eq 'GET' -and $null -ne $Body) {
        throw (New-CollectionBoundaryException `
                -Message 'GET requests must not contain a request body.' `
                -BoundaryKind 'request-body-forbidden' `
                -Uri (Get-SafeUriDiagnostic -Uri $Uri))
    }

    $wireBody = $null
    if ($Method -eq 'POST') {
        if ($null -eq $Body) {
            throw (New-CollectionBoundaryException `
                    -Message 'The allowlisted getByIds POST request requires a JSON body.' `
                    -BoundaryKind 'request-body-required' `
                    -Uri (Get-SafeUriDiagnostic -Uri $Uri))
        }
        try {
            $wireBody = ConvertTo-CanonicalJson -InputObject $Body
        }
        catch {
            $exception = [System.InvalidOperationException]::new(
                "Microsoft Graph request body could not be serialized as JSON.",
                $_.Exception
            )
            $exception.Data['FailureKind'] = 'serialization'
            $exception.Data['Uri'] = $Uri.AbsoluteUri
            throw $exception
        }
    }

    $handler = $null
    $client = $null
    $request = $null
    $response = $null
    $contentStream = $null
    $cancellation = [System.Threading.CancellationTokenSource]::new()
    $plainToken = $null
    try {
        $cancellation.CancelAfter([TimeSpan]::FromSeconds($TimeoutSeconds))
        $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::$Method, $Uri)
        [void] $request.Headers.Accept.TryParseAdd('application/json')
        [void] $request.Headers.TryAddWithoutValidation('Accept-Encoding', 'identity')

        # URI, endpoint and method are fully validated before the SecureString is
        # materialized. The plaintext reference and Authorization header are
        # cleared in finally and never copied into diagnostics.
        if (-not $SessionAuthenticated) {
            $plainToken = [System.Net.NetworkCredential]::new('', $AccessToken).Password
            if ([string]::IsNullOrWhiteSpace($plainToken)) {
                throw [System.ArgumentException]::new('Microsoft Graph access token is empty.')
            }
            $request.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $plainToken)
        }
        if ($null -ne $wireBody) {
            $request.Content = [System.Net.Http.StringContent]::new($wireBody, $script:Utf8NoBom, 'application/json')
        }

        try {
            if ($null -ne $HttpInvoker) {
                $response = & $HttpInvoker $request ([System.Net.Http.HttpCompletionOption]::ResponseHeadersRead) $cancellation.Token
            }
            else {
                $handler = [System.Net.Http.SocketsHttpHandler]::new()
                $handler.AllowAutoRedirect = $false
                $handler.AutomaticDecompression = [System.Net.DecompressionMethods]::None
                $handler.ConnectTimeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
                $handler.MaxResponseHeadersLength = 64
                $client = [System.Net.Http.HttpClient]::new($handler, $false)
                $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
                $response = $client.SendAsync(
                    $request,
                    [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead,
                    $cancellation.Token
                ).GetAwaiter().GetResult()
            }
        }
        catch {
            if ($_.Exception.Data.Contains('FailureKind')) { throw }
            $exception = [System.InvalidOperationException]::new(
                'Microsoft Graph HTTP request failed without following redirects.',
                $_.Exception
            )
            $exception.Data['FailureKind'] = 'transport'
            $exception.Data['BoundaryKind'] = 'graph-http-failed'
            $exception.Data['Uri'] = Get-SafeUriDiagnostic -Uri $Uri
            throw $exception
        }

        if ($null -eq $response) {
            throw (New-CollectionBoundaryException `
                    -Message 'Microsoft Graph transport returned no response.' `
                    -BoundaryKind 'response-missing' `
                    -Uri (Get-SafeUriDiagnostic -Uri $Uri))
        }
        $statusCode = [int] $response.StatusCode
        if ($statusCode -ge 300 -and $statusCode -lt 400) {
            throw (New-CollectionBoundaryException `
                    -Message 'Microsoft Graph redirect response was rejected; the bearer credential was not forwarded.' `
                    -BoundaryKind 'redirect-rejected' `
                    -Uri (Get-SafeUriDiagnostic -Uri $Uri))
        }

        $isSuccessStatus = $statusCode -ge 200 -and $statusCode -lt 300
        $contentType = $response.Content.Headers.ContentType
        $mediaType = if ($null -ne $contentType) { [string] $contentType.MediaType } else { '' }
        $isJsonMediaType = [string]::Equals($mediaType, 'application/json', [System.StringComparison]::OrdinalIgnoreCase) -or
            ($mediaType.StartsWith('application/', [System.StringComparison]::OrdinalIgnoreCase) -and
                $mediaType.EndsWith('+json', [System.StringComparison]::OrdinalIgnoreCase))
        $charset = if ($null -ne $contentType) { [string] $contentType.CharSet } else { '' }
        $isUtf8Charset = [string]::IsNullOrWhiteSpace($charset) -or
            [string]::Equals($charset.Trim('"'), 'utf-8', [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($charset.Trim('"'), 'utf8', [System.StringComparison]::OrdinalIgnoreCase)
        if ($isSuccessStatus -and (-not $isJsonMediaType -or -not $isUtf8Charset)) {
            throw (New-CollectionBoundaryException `
                    -Message 'Successful Microsoft Graph responses must use a JSON media type with UTF-8 encoding.' `
                    -BoundaryKind 'response-content-type-invalid' `
                    -Uri (Get-SafeUriDiagnostic -Uri $Uri))
        }

        $declaredLength = $response.Content.Headers.ContentLength
        if ($null -ne $declaredLength -and [long] $declaredLength -gt $MaxResponseBytes) {
            throw (New-CollectionBoundaryException `
                    -Message "Microsoft Graph response exceeds the $MaxResponseBytes-byte limit." `
                    -BoundaryKind 'response-too-large' `
                    -Uri (Get-SafeUriDiagnostic -Uri $Uri))
        }

        $buffer = [byte[]]::new(81920)
        $memory = [System.IO.MemoryStream]::new([int] [Math]::Min($MaxResponseBytes, 65536L))
        try {
            $contentStream = $response.Content.ReadAsStreamAsync($cancellation.Token).GetAwaiter().GetResult()
            while ($true) {
                $remainingWithSentinel = ($MaxResponseBytes - $memory.Length) + 1L
                $readCapacity = [int] [Math]::Min([long] $buffer.Length, $remainingWithSentinel)
                $read = $contentStream.ReadAsync($buffer, 0, $readCapacity, $cancellation.Token).GetAwaiter().GetResult()
                if ($read -le 0) { break }
                if (($memory.Length + $read) -gt $MaxResponseBytes) {
                    throw (New-CollectionBoundaryException `
                            -Message "Microsoft Graph response exceeds the $MaxResponseBytes-byte limit." `
                            -BoundaryKind 'response-too-large' `
                            -Uri (Get-SafeUriDiagnostic -Uri $Uri))
                }
                $memory.Write($buffer, 0, $read)
            }
            $contentLengthBytes = $memory.Length
            try {
                $rawBody = $script:StrictUtf8NoBom.GetString($memory.ToArray())
            }
            catch [System.Text.DecoderFallbackException] {
                if ($isSuccessStatus) {
                    throw (New-CollectionBoundaryException `
                            -Message 'Microsoft Graph response is not valid UTF-8.' `
                            -BoundaryKind 'response-encoding-invalid' `
                            -Uri (Get-SafeUriDiagnostic -Uri $Uri))
                }
                # Preserve the authoritative HTTP error status and omit an
                # undecodable error body from diagnostics.
                $rawBody = $null
            }
        }
        finally {
            $memory.Dispose()
        }

        $responseBody = $null
        if ($isJsonMediaType -and -not [string]::IsNullOrWhiteSpace($rawBody)) {
            try {
                $responseBody = ConvertFrom-VerbatimJson -Json $rawBody
            }
            catch {
                if ($isSuccessStatus) {
                    throw (New-CollectionBoundaryException `
                            -Message 'Microsoft Graph returned malformed JSON.' `
                            -BoundaryKind 'response-json-invalid' `
                            -Uri (Get-SafeUriDiagnostic -Uri $Uri))
                }
                # A malformed error body must never mask 4xx/5xx handling.
                $responseBody = $null
            }
        }

        $headers = [ordered]@{}
        foreach ($header in $response.Headers) { $headers[[string] $header.Key] = @($header.Value) -join ',' }
        foreach ($header in $response.Content.Headers) { $headers[[string] $header.Key] = @($header.Value) -join ',' }
        # A session transport repeats throttled requests itself and marks the
        # last request with the number of repetitions.
        $transportRetries = 0
        $retryAttemptValues = $null
        if ($null -ne $response.RequestMessage -and
            $response.RequestMessage.Headers.TryGetValues('Retry-Attempt', [ref] $retryAttemptValues)) {
            [void] [int]::TryParse([string] (@($retryAttemptValues) | Select-Object -First 1), [ref] $transportRetries)
        }
        return [pscustomobject]@{
            StatusCode = $statusCode
            Headers = $headers
            Body = $responseBody
            ContentLengthBytes = [long] $contentLengthBytes
            TransportRetries = [Math]::Max(0, $transportRetries)
        }
    }
    catch {
        if ($_.Exception.Data.Contains('FailureKind')) { throw }
        $exception = [System.InvalidOperationException]::new(
            'Microsoft Graph response could not be consumed within the transport limits.',
            $_.Exception
        )
        $exception.Data['FailureKind'] = 'transport'
        $exception.Data['BoundaryKind'] = 'graph-response-read-failed'
        $exception.Data['Uri'] = Get-SafeUriDiagnostic -Uri $Uri
        throw $exception
    }
    finally {
        $plainToken = $null
        if ($null -ne $request) {
            $request.Headers.Authorization = $null
            $request.Dispose()
        }
        if ($null -ne $contentStream) { $contentStream.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
        if ($null -ne $client) { $client.Dispose() }
        if ($null -ne $handler) { $handler.Dispose() }
        $cancellation.Dispose()
    }
}

function New-GraphRequestInvoker {
    [CmdletBinding(DefaultParameterSetName = 'AccessToken')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'AccessToken')]
        [securestring] $AccessToken,

        # Request command of a session verified by Get-SnapshotMgGraphSession.
        [Parameter(Mandatory, ParameterSetName = 'Session')]
        [System.Management.Automation.CommandInfo] $SessionRequestCommand,

        [Parameter(Mandatory)]
        [uri] $GraphEndpoint,

        [ValidateRange(1, 300)]
        [int] $TimeoutSeconds = $script:DefaultHttpRequestTimeoutSeconds,

        [ValidateRange(1, 2147483647)]
        [long] $MaxResponseBytes = $script:DefaultHttpResponseMaxBytes,

        # Offline contract tests only: receives the fully validated
        # HttpRequestMessage instead of the built-in SocketsHttpHandler.
        [Parameter(ParameterSetName = 'AccessToken')]
        [AllowNull()]
        [scriptblock] $HttpInvoker
    )

    $expectedOrigin = $GraphEndpoint.AbsoluteUri.TrimEnd('/')
    if ($expectedOrigin -notin @(
            'https://graph.microsoft.com',
            'https://graph.microsoft.us',
            'https://dod-graph.microsoft.us',
            'https://microsoftgraph.chinacloudapi.cn'
        )) {
        throw [System.ArgumentException]::new("Graph endpoint '$expectedOrigin' is outside the collector cloud allowlist.")
    }

    # GetNewClosure binds the returned scriptblock to a new dynamic module whose
    # command lookup does not see this module's private functions. Capture the
    # module-bound function itself so the closure never resolves it by name.
    $graphHttpRequest = ${function:Invoke-SnapshotGraphHttpRequest}
    $authentication = if ($PSCmdlet.ParameterSetName -eq 'Session') {
        $sessionRequest = ${function:Invoke-SnapshotMgGraphSessionRequest}
        $HttpInvoker = {
            param($request, $completionOption, $cancellationToken)
            & $sessionRequest -RequestCommand $SessionRequestCommand -Request $request -CancellationToken $cancellationToken
        }.GetNewClosure()
        @{ SessionAuthenticated = $true }
    }
    else {
        @{ AccessToken = $AccessToken }
    }
    # Without an invoker, Invoke-SnapshotGraphHttpRequest uses the built-in
    # transport. Its parameter is mandatory for a session and rejects $null.
    if ($null -ne $HttpInvoker) { $authentication['HttpInvoker'] = $HttpInvoker }
    return {
        param($method, $uri, $body, $remainingExportSeconds)
        $effectiveTimeoutSeconds = if ($null -eq $remainingExportSeconds) {
            $TimeoutSeconds
        }
        else {
            [Math]::Min($TimeoutSeconds, [int] $remainingExportSeconds)
        }
        & $graphHttpRequest `
            @authentication `
            -Method $method `
            -Uri $uri `
            -Body $body `
            -GraphEndpoint $GraphEndpoint `
            -TimeoutSeconds $effectiveTimeoutSeconds `
            -MaxResponseBytes $MaxResponseBytes
    }.GetNewClosure()
}

function Get-SnapshotSafeServiceErrorCode {
    <#
    .SYNOPSIS
    Extracts only a bounded identifier from a Graph or MDE error body.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $Body
    )

    $errorValue = Get-RecordPropertyValue -InputObject $Body -Name 'error'
    $code = if ($errorValue -is [string]) {
        $errorValue
    }
    else {
        [string] (Get-RecordPropertyValue -InputObject $errorValue -Name 'code')
    }
    # Identifier characters only: messages, targets and inner errors can carry
    # tenant data and are never copied.
    if ($code -cmatch '^[A-Za-z][A-Za-z0-9_.]{0,63}$') {
        return $code
    }
    return $null
}

function Get-SnapshotEndpointPermissionHint {
    <#
    .SYNOPSIS
    Returns the bilingual permission hint for an allowlisted endpoint path.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Graph', 'Mde')]
        [string] $Service,

        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Path
    )

    if ($Service -eq 'Mde') {
        return [pscustomobject]@{
            English = "Verify that the token was issued for the resource $($script:MdeTokenResourceOrigin) with Machine.Read (delegated) or Machine.Read.All (application) and, for a delegated token, that the signed-in account may view device data in Microsoft Defender for Endpoint."
        }
    }
    if ($Path -cmatch '^/beta/roleManagement/defender/') {
        return [pscustomobject]@{
            English = 'Verify the delegated scope RoleManagement.Read.Defender and that the signed-in account holds Security Administrator or an equivalent Defender XDR Unified RBAC authorization permission.'
        }
    }
    if ($Path -cmatch '^/v1\.0/roleManagement/directory/') {
        return [pscustomobject]@{
            English = 'Verify the delegated scope RoleManagement.Read.Directory and that the signed-in account holds a directory role that may read role assignments, for example Global Reader or Security Reader.'
        }
    }
    if ($Path -cmatch '/transitiveMembers/?$') {
        return [pscustomobject]@{
            English = 'Verify the delegated scope Directory.Read.All; groups with hidden membership additionally require Member.Read.Hidden.'
        }
    }
    return [pscustomobject]@{
        English = 'Verify the delegated scope Directory.Read.All.'
    }
}

function New-GraphRequestException {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int] $StatusCode,

        [Parameter(Mandatory)]
        [string] $Uri,

        [AllowNull()]
        [object] $Body,

        [Parameter(Mandatory)]
        [int] $Attempts
    )

    $parsedUri = $null
    $safeUri = '[invalid URI omitted]'
    $path = ''
    $service = 'Graph'
    if ([uri]::TryCreate($Uri, [System.UriKind]::Absolute, [ref] $parsedUri)) {
        $safeUri = Get-SafeUriDiagnostic -Uri $parsedUri
        $path = $parsedUri.AbsolutePath
        if ([string]::Equals($parsedUri.IdnHost, 'api.security.microsoft.com', [System.StringComparison]::OrdinalIgnoreCase)) {
            $service = 'Mde'
        }
    }
    $serviceName = if ($service -eq 'Mde') { 'Microsoft Defender for Endpoint' } else { 'Microsoft Graph' }
    # Only a bounded identifier is taken from the error body. Raw server bodies
    # can contain tenant data or opaque paging state. They are deliberately
    # excluded from messages and Exception.Data.
    $serviceErrorCode = Get-SnapshotSafeServiceErrorCode -Body $Body
    $codeSuffixEnglish = if ($serviceErrorCode) { ", error code $serviceErrorCode" } else { '' }
    $isPimPath = $service -eq 'Graph' -and
        $path -cmatch '^/v1\.0/roleManagement/directory/(roleAssignmentScheduleInstances|roleEligibilityScheduleInstances)/?$'
    $licenseRequired = $isPimPath -and
        $StatusCode -in @(400, 403) -and
        $null -ne $serviceErrorCode -and
        @($script:PimLicenseErrorCodes | Where-Object { [string]::Equals($_, $serviceErrorCode, [System.StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
    $hint = Get-SnapshotEndpointPermissionHint -Service $service -Path $path

    $message = if ($licenseRequired) {
        "The tenant has no Microsoft Entra ID P2 or Microsoft Entra ID Governance license, so $safeUri is not available (HTTP $StatusCode$codeSuffixEnglish)."
    }
    else {
        switch ($StatusCode) {
            401 {
                if ($service -eq 'Mde') {
                    "Microsoft Defender for Endpoint authentication failed for ${safeUri}: the access token is expired or invalid, or it was not issued for the resource $($script:MdeTokenResourceOrigin) (HTTP 401$codeSuffixEnglish)."
                }
                else {
                    "Microsoft Graph authentication failed for ${safeUri}: the access token is expired or invalid, or it was issued for another tenant or cloud (HTTP 401$codeSuffixEnglish)."
                }
            }
            403 { "$serviceName denied the request to $safeUri (HTTP 403$codeSuffixEnglish). $($hint.English)" }
            429 { "Throttling by $serviceName for $safeUri persisted after $Attempts attempts. Try again later." }
            { $_ -in @(503, 504) } { "$serviceName remained temporarily unavailable for $safeUri after $Attempts attempts (HTTP $StatusCode$codeSuffixEnglish). Try again later." }
            default { "$serviceName returned HTTP $StatusCode for $safeUri$codeSuffixEnglish." }
        }
    }
    $exception = [System.InvalidOperationException]::new([string] $message)
    $exception.Data['FailureKind'] = 'transport'
    $exception.Data['BoundaryKind'] = 'http-status'
    $exception.Data['StatusCode'] = $StatusCode
    $exception.Data['Uri'] = $safeUri
    $exception.Data['Attempts'] = $Attempts
    $exception.Data['Service'] = $service
    if ($serviceErrorCode) {
        $exception.Data['ServiceErrorCode'] = $serviceErrorCode
    }
    if ($licenseRequired) {
        $exception.Data['LicenseRequired'] = $true
    }
    return $exception
}

function Get-SnapshotRetryDelaySeconds {
    <#
    .SYNOPSIS
    Resolves the retry delay from Retry-After or an exponential backoff.

    .DESCRIPTION
    Retry-After is honored as delay-seconds or as an HTTP-date (RFC 9110). The
    value is deliberately not capped: the caller compares it with the remaining
    collection and export budgets and stops cleanly instead of retrying early.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int] $Attempt,

        [AllowNull()]
        [AllowEmptyString()]
        [string] $RetryAfter,

        [Parameter(Mandatory)]
        [scriptblock] $Clock
    )

    if (-not [string]::IsNullOrWhiteSpace($RetryAfter)) {
        $candidate = $RetryAfter.Trim()
        $seconds = 0L
        if ([long]::TryParse($candidate, [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture, [ref] $seconds)) {
            if ($seconds -ge 1) {
                return [double] $seconds
            }
        }
        else {
            $retryAt = [DateTimeOffset]::MinValue
            if ([DateTimeOffset]::TryParseExact(
                    $candidate,
                    'r',
                    [System.Globalization.CultureInfo]::InvariantCulture,
                    [System.Globalization.DateTimeStyles]::AssumeUniversal,
                    [ref] $retryAt)) {
                try {
                    $now = [DateTimeOffset] (& $Clock)
                }
                catch {
                    throw (New-CollectionBoundaryException `
                            -Message 'Collection clock returned an invalid value.' `
                            -BoundaryKind 'clock-invalid' `
                            -Uri $null)
                }
                return [double] [Math]::Max(1, [Math]::Ceiling(($retryAt - $now).TotalSeconds))
            }
        }
    }
    return [double] [Math]::Min(60, [Math]::Pow(2, $Attempt))
}

function Wait-SnapshotCollectionRetry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [int] $Attempt,

        [AllowNull()]
        [AllowEmptyString()]
        [string] $RetryAfter,

        [Parameter(Mandatory)]
        [DateTimeOffset] $StartedAt,

        [Parameter(Mandatory)]
        [scriptblock] $Clock,

        [Parameter(Mandatory)]
        [int] $MaxElapsedSeconds,

        [AllowNull()]
        [System.Collections.IDictionary] $ExportBudget,

        [Parameter(Mandatory)]
        [uri] $Uri,

        [Parameter(Mandatory)]
        [scriptblock] $Sleeper
    )

    $safeUri = Get-SafeUriDiagnostic -Uri $Uri
    $delay = Get-SnapshotRetryDelaySeconds -Attempt $Attempt -RetryAfter $RetryAfter -Clock $Clock
    $elapsed = Get-CollectionElapsedSeconds -StartedAt $StartedAt -Clock $Clock -Uri $safeUri
    if (($elapsed + $delay) -ge $MaxElapsedSeconds) {
        throw (New-CollectionBoundaryException `
                -Message "Retry delay would exceed the $MaxElapsedSeconds-second collection time limit." `
                -BoundaryKind 'time-limit-exceeded' `
                -Uri $safeUri)
    }
    if ($null -ne $ExportBudget) {
        $exportElapsed = Get-SnapshotExportBudgetElapsedSeconds -Budget $ExportBudget -Uri $Uri
        $exportRemaining = [double] $ExportBudget['MaxElapsedSeconds'] - $exportElapsed
        if ($delay -ge $exportRemaining) {
            Throw-SnapshotExportBudgetExceeded `
                -Budget $ExportBudget `
                -BoundaryKind 'export-time-limit-exceeded' `
                -Message "Retry delay would exhaust the $($ExportBudget['MaxElapsedSeconds'])-second global export limit." `
                -Uri $Uri
        }
    }
    & $Sleeper ([int] [Math]::Ceiling($delay))
}

function Invoke-GraphCollection {
    <#
    .SYNOPSIS
    Reads an allowlisted Microsoft collection with bounded, same-endpoint paging.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [uri] $Uri,

        [ValidateSet('GET', 'POST')]
        [string] $Method = 'GET',

        [AllowNull()]
        [object] $Body,

        [ValidateRange(0, 20)]
        [int] $MaxRetries = 5,

        [ValidateRange(1, 10000)]
        [int] $MaxPages = $script:DefaultCollectionMaxPages,

        [ValidateRange(1, 2147483647)]
        [long] $MaxTotalBytes = $script:DefaultCollectionMaxTotalBytes,

        [ValidateRange(1, 86400)]
        [int] $MaxElapsedSeconds = $script:DefaultCollectionMaxElapsedSeconds,

        [AllowNull()]
        [System.Collections.IDictionary] $ExportBudget,

        [scriptblock] $RequestInvoker = {
            param($method, $uri, $body)
            throw (New-CollectionBoundaryException `
                    -Message 'An authenticated bounded request invoker is required; create it with New-GraphRequestInvoker.' `
                    -BoundaryKind 'graph-transport-missing' `
                    -Uri (Get-SafeUriDiagnostic -Uri $uri))
        },

        [scriptblock] $Sleeper = { param([int] $Seconds) Start-Sleep -Seconds $Seconds },

        [scriptblock] $Clock = { [DateTimeOffset]::UtcNow }
    )

    [void] (Assert-SnapshotCollectionUri -Uri $Uri -InitialUri $Uri -Method $Method)
    try {
        $startedAt = [DateTimeOffset] (& $Clock)
    }
    catch {
        throw (New-CollectionBoundaryException `
                -Message 'Collection clock returned an invalid initial value.' `
                -BoundaryKind 'clock-invalid' `
                -Uri (Get-SafeUriDiagnostic -Uri $Uri))
    }

    $initialUri = $Uri
    $currentUri = $Uri
    $currentMethod = $Method
    $currentBody = $Body
    $pages = [System.Collections.Generic.List[object]]::new()
    $requestIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $visitedUris = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $totalRetries = 0
    $totalBytes = 0L

    while ($currentUri) {
        [void] (Assert-SnapshotCollectionUri -Uri $currentUri -InitialUri $initialUri -Method $currentMethod -NextLink:($pages.Count -gt 0))
        $canonicalCurrentUri = $currentUri.AbsoluteUri
        $safeCurrentUri = Get-SafeUriDiagnostic -Uri $currentUri
        if (-not $visitedUris.Add($canonicalCurrentUri)) {
            throw (New-CollectionBoundaryException `
                    -Message 'Pagination cycle detected; the repeated URI was not requested again.' `
                    -BoundaryKind 'pagination-cycle' `
                    -Uri $safeCurrentUri)
        }
        if ($pages.Count -ge $MaxPages) {
            throw (New-CollectionBoundaryException `
                    -Message "Collection exceeds the $MaxPages-page limit." `
                    -BoundaryKind 'page-limit-exceeded' `
                    -Uri $safeCurrentUri)
        }
        $elapsed = Get-CollectionElapsedSeconds -StartedAt $startedAt -Clock $Clock -Uri $safeCurrentUri
        if ($elapsed -ge $MaxElapsedSeconds) {
            throw (New-CollectionBoundaryException `
                    -Message "Collection exceeded the $MaxElapsedSeconds-second time limit before dispatch." `
                    -BoundaryKind 'time-limit-exceeded' `
                    -Uri $safeCurrentUri)
        }

        $attempt = 0
        while ($true) {
            $elapsed = Get-CollectionElapsedSeconds -StartedAt $startedAt -Clock $Clock -Uri $safeCurrentUri
            if ($elapsed -ge $MaxElapsedSeconds) {
                throw (New-CollectionBoundaryException `
                        -Message "Collection exceeded the $MaxElapsedSeconds-second time limit before dispatch." `
                        -BoundaryKind 'time-limit-exceeded' `
                        -Uri $safeCurrentUri)
            }
            $exportRequestTimeoutSeconds = $null
            if ($null -ne $ExportBudget) {
                # Reserve immediately before dispatch so failed requests and
                # retries also consume the export-wide request allowance. The
                # returned timeout is the whole number of seconds still left
                # in the global deadline.
                $exportRequestTimeoutSeconds = Enter-SnapshotExportBudgetRequest -Budget $ExportBudget -Uri $currentUri
            }
            $response = $null
            try {
                $response = & $RequestInvoker $currentMethod $currentUri $currentBody $exportRequestTimeoutSeconds
            }
            catch {
                # A connection failure before a complete response is transient
                # for these read-only requests. Every other boundary, including
                # an oversized or malformed response, stays a hard failure.
                $transportBoundaryKind = [string] $_.Exception.Data['BoundaryKind']
                if ($transportBoundaryKind -notin $script:RetryableTransportBoundaryKinds -or $attempt -ge $MaxRetries) {
                    throw
                }
                $attempt += 1
                $totalRetries += 1
                Wait-SnapshotCollectionRetry `
                    -Attempt $attempt `
                    -RetryAfter $null `
                    -StartedAt $startedAt `
                    -Clock $Clock `
                    -MaxElapsedSeconds $MaxElapsedSeconds `
                    -ExportBudget $ExportBudget `
                    -Uri $currentUri `
                    -Sleeper $Sleeper
                continue
            }
            if ($null -ne $ExportBudget) {
                # A request that returns after the global deadline is rejected
                # before its response is admitted to the snapshot.
                Assert-SnapshotExportBudgetTime -Budget $ExportBudget -Uri $currentUri
            }
            $elapsed = Get-CollectionElapsedSeconds -StartedAt $startedAt -Clock $Clock -Uri $safeCurrentUri
            if ($elapsed -ge $MaxElapsedSeconds) {
                throw (New-CollectionBoundaryException `
                        -Message "Collection exceeded the $MaxElapsedSeconds-second time limit during a request." `
                        -BoundaryKind 'time-limit-exceeded' `
                        -Uri $safeCurrentUri)
            }
            if ($null -eq $response) {
                throw (New-CollectionBoundaryException `
                        -Message 'Collection transport returned no response.' `
                        -BoundaryKind 'response-missing' `
                        -Uri $safeCurrentUri)
            }
            $statusCode = [int] (Get-RecordPropertyValue -InputObject $response -Name 'StatusCode')
            $headers = ConvertTo-NormalizedHeaders -Headers (Get-RecordPropertyValue -InputObject $response -Name 'Headers')
            $responseBody = Get-RecordPropertyValue -InputObject $response -Name 'Body'
            $responseBytes = Get-CollectionResponseByteCount -Response $response -Body $responseBody -Uri $safeCurrentUri
            if ($null -ne $ExportBudget) {
                # Every response, including throttles and errors, consumes the
                # byte budget. Entity admission is accounted only after the
                # successful value-array contract has been validated below.
                Add-SnapshotExportBudgetResponse `
                    -Budget $ExportBudget `
                    -ResponseBytes $responseBytes `
                    -EntityCount 0 `
                    -Uri $currentUri
            }
            if ($responseBytes -gt ($MaxTotalBytes - $totalBytes)) {
                throw (New-CollectionBoundaryException `
                        -Message "Collection exceeds the $MaxTotalBytes-byte transfer limit." `
                        -BoundaryKind 'total-byte-limit-exceeded' `
                        -Uri $safeCurrentUri)
            }
            $totalBytes += $responseBytes
            $requestId = Get-HeaderValue -Headers $headers -Name 'request-id'
            if (-not $requestId) {
                $requestId = Get-HeaderValue -Headers $headers -Name 'client-request-id'
            }
            if ($requestId) {
                [void] $requestIds.Add($requestId)
            }
            # Repetitions inside the transport are dispatched requests as well.
            # They count against the retry limit and the request allowance.
            $transportRetries = [int] (Get-RecordPropertyValue -InputObject $response -Name 'TransportRetries')
            $attempt += $transportRetries
            $totalRetries += $transportRetries
            if ($null -ne $ExportBudget) {
                for ($index = 0; $index -lt $transportRetries; $index++) {
                    [void] (Enter-SnapshotExportBudgetRequest -Budget $ExportBudget -Uri $currentUri)
                }
            }

            if ($statusCode -ge 300 -and $statusCode -lt 400) {
                throw (New-CollectionBoundaryException `
                        -Message 'Collection redirect response was rejected.' `
                        -BoundaryKind 'redirect-rejected' `
                        -Uri (Get-SafeUriDiagnostic -Uri $currentUri))
            }
            $isAuthoritativeEmptyMdeInventory = $statusCode -eq 404 -and
                $pages.Count -eq 0 -and
                $currentMethod -eq 'GET' -and
                $null -eq $currentBody -and
                [string]::Equals($canonicalCurrentUri, 'https://api.security.microsoft.com/api/machines', [System.StringComparison]::Ordinal)
            if ($isAuthoritativeEmptyMdeInventory) {
                # The documented Get-machines contract uses 404 when the tenant
                # has no recently observed machines. This exception is scoped to
                # the exact initial MDE inventory request; Graph and nextLink 404s
                # remain failures.
                $emptyMdePage = [ordered]@{ value = @() }
                $pages.Add($emptyMdePage)
                $currentUri = $null
                $currentMethod = 'GET'
                $currentBody = $null
                break
            }
            if ($statusCode -ge 200 -and $statusCode -lt 300) {
                if ($null -eq $responseBody -or
                    ($responseBody -isnot [System.Collections.IDictionary] -and $responseBody -isnot [pscustomobject]) -or
                    -not (Test-RecordPropertyExists -InputObject $responseBody -Name 'value')) {
                    throw (New-CollectionBoundaryException `
                            -Message 'Successful collection response must be a JSON object with a value array.' `
                            -BoundaryKind 'response-contract-invalid' `
                            -Uri $safeCurrentUri)
                }
                if (-not (Test-CollectionValueIsArray -InputObject $responseBody)) {
                    throw (New-CollectionBoundaryException `
                            -Message 'Successful collection response value must be an array.' `
                            -BoundaryKind 'response-contract-invalid' `
                            -Uri $safeCurrentUri)
                }
                if ($null -ne $ExportBudget) {
                    $receivedEntityCount = @(Get-RecordPropertyValue -InputObject $responseBody -Name 'value').Count
                    Add-SnapshotExportBudgetResponse `
                        -Budget $ExportBudget `
                        -ResponseBytes 0 `
                        -EntityCount $receivedEntityCount `
                        -Uri $currentUri
                }
                $pages.Add($responseBody)
                $nextLinkValue = Get-RecordPropertyValue -InputObject $responseBody -Name '@odata.nextLink'
                if ($null -eq $nextLinkValue) {
                    $currentUri = $null
                }
                else {
                    if ($nextLinkValue -isnot [string] -or [string]::IsNullOrWhiteSpace([string] $nextLinkValue)) {
                        throw (New-CollectionBoundaryException `
                                -Message 'Pagination link must be a non-empty absolute URI string.' `
                                -BoundaryKind 'pagination-link-invalid' `
                                -Uri $safeCurrentUri)
                    }
                    $nextUri = $null
                    if (-not [uri]::TryCreate([string] $nextLinkValue, [System.UriKind]::Absolute, [ref] $nextUri)) {
                        throw (New-CollectionBoundaryException `
                                -Message 'Pagination link is not a valid absolute URI.' `
                                -BoundaryKind 'pagination-link-invalid' `
                                -Uri '[invalid pagination URI omitted]')
                    }
                    [void] (Assert-SnapshotCollectionUri -Uri $nextUri -InitialUri $initialUri -Method GET -NextLink)
                    if ($visitedUris.Contains($nextUri.AbsoluteUri)) {
                        throw (New-CollectionBoundaryException `
                                -Message 'Pagination cycle detected; the repeated URI was not requested again.' `
                                -BoundaryKind 'pagination-cycle' `
                                -Uri (Get-SafeUriDiagnostic -Uri $nextUri))
                    }
                    if ($pages.Count -ge $MaxPages) {
                        throw (New-CollectionBoundaryException `
                                -Message "Collection exceeds the $MaxPages-page limit." `
                                -BoundaryKind 'page-limit-exceeded' `
                                -Uri (Get-SafeUriDiagnostic -Uri $nextUri))
                    }
                    $currentUri = $nextUri
                }
                $currentMethod = 'GET'
                $currentBody = $null
                break
            }

            if ($statusCode -in $script:RetryableHttpStatusCodes -and $attempt -lt $MaxRetries) {
                $attempt += 1
                $totalRetries += 1
                Wait-SnapshotCollectionRetry `
                    -Attempt $attempt `
                    -RetryAfter (Get-HeaderValue -Headers $headers -Name 'Retry-After') `
                    -StartedAt $startedAt `
                    -Clock $Clock `
                    -MaxElapsedSeconds $MaxElapsedSeconds `
                    -ExportBudget $ExportBudget `
                    -Uri $currentUri `
                    -Sleeper $Sleeper
                continue
            }

            throw (New-GraphRequestException -StatusCode $statusCode -Uri $canonicalCurrentUri -Body $responseBody -Attempts ($attempt + 1))
        }
    }

    $merged = Merge-GraphPages -Pages $pages.ToArray()
    return [pscustomobject]@{
        Items = @($merged.Items)
        DuplicateIds = @($merged.DuplicateIds)
        Pages = $pages.Count
        Retries = $totalRetries
        RequestIds = @($requestIds)
        TotalBytes = $totalBytes
    }
}

function Add-GraphResultToSource {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Source,

        [Parameter(Mandatory)]
        [object] $Result,

        [Parameter(Mandatory)]
        [string] $CollectionName,

        # Only the ID of a group member matters, so a member that Microsoft
        # Graph repeats on a later page changes nothing.
        [switch] $IgnoreDuplicateIds
    )

    $Source.pages = [int] $Source.pages + [int] $Result.Pages
    $Source.retries = [int] $Source.retries + [int] $Result.Retries
    $ids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($existing in @($Source.requestIds)) { [void] $ids.Add([string] $existing) }
    foreach ($requestId in @($Result.RequestIds)) { [void] $ids.Add([string] $requestId) }
    $Source.requestIds = @($ids)
    if ($IgnoreDuplicateIds) { return }
    foreach ($duplicate in @($Result.DuplicateIds)) {
        Add-SnapshotSourceError -Source $Source -Code 'graph.duplicate-id' -Message "$CollectionName returned duplicate id $duplicate; the first occurrence was retained." | Out-Null
    }
}

function Invoke-SnapshotMdeHttpRequest {
    <#
    .SYNOPSIS
    GET-only HTTP call against the Defender for Endpoint API with a separately
    acquired bearer token. The MDE resource (api.security.microsoft.com) uses
    its own token audience and never shares the Microsoft Graph transport.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('GET')]
        [string] $Method,

        [Parameter(Mandatory)]
        [string] $Uri,

        [Parameter(Mandatory)]
        [securestring] $AccessToken,

        [ValidateRange(1, 300)]
        [int] $TimeoutSeconds = $script:DefaultHttpRequestTimeoutSeconds,

        [ValidateRange(1, 2147483647)]
        [long] $MaxResponseBytes = $script:DefaultHttpResponseMaxBytes,

        [scriptblock] $HttpInvoker
    )

    $parsedUri = $null
    if (-not [uri]::TryCreate($Uri, [System.UriKind]::Absolute, [ref] $parsedUri)) {
        throw (New-CollectionBoundaryException `
                -Message 'MDE request URI is not a valid absolute URI.' `
                -BoundaryKind 'uri-not-absolute' `
                -Uri $Uri)
    }
    [void] (Assert-SnapshotCollectionUri -Uri $parsedUri -InitialUri $parsedUri -Method $Method)
    $contract = Get-SnapshotEndpointContract -Uri $parsedUri
    if (-not [string]::Equals($contract.Origin, 'https://api.security.microsoft.com', [System.StringComparison]::Ordinal)) {
        throw (New-CollectionBoundaryException `
                -Message 'MDE request origin does not match the fixed global MDE resource; no credential was sent.' `
                -BoundaryKind 'mde-origin-mismatch' `
                -Uri (Get-SafeUriDiagnostic -Uri $parsedUri))
    }

    $handler = $null
    $client = $null
    $request = $null
    $response = $null
    $contentStream = $null
    $buffer = $null
    $responseBytes = $null
    $rawBody = $null
    $plainToken = $null
    $contentLengthBytes = 0L
    $cancellation = [System.Threading.CancellationTokenSource]::new()
    try {
        $cancellation.CancelAfter([TimeSpan]::FromSeconds($TimeoutSeconds))
        $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Get, $parsedUri)
        [void] $request.Headers.Accept.TryParseAdd('application/json')
        [void] $request.Headers.TryAddWithoutValidation('Accept-Encoding', 'identity')

        # Validate the fixed MDE origin and path before materializing this
        # audience-specific SecureString. Never copy the token into exceptions.
        $plainToken = [System.Net.NetworkCredential]::new('', $AccessToken).Password
        if ([string]::IsNullOrWhiteSpace($plainToken)) {
            throw [System.ArgumentException]::new('MDE access token is empty.')
        }
        $request.Headers.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $plainToken)

        try {
            if ($null -ne $HttpInvoker) {
                $response = & $HttpInvoker $request ([System.Net.Http.HttpCompletionOption]::ResponseHeadersRead) $cancellation.Token
            }
            else {
                $handler = [System.Net.Http.SocketsHttpHandler]::new()
                $handler.AllowAutoRedirect = $false
                $handler.AutomaticDecompression = [System.Net.DecompressionMethods]::None
                $handler.ConnectTimeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
                # SocketsHttpHandler expresses this limit in KiB.
                $handler.MaxResponseHeadersLength = 64
                $client = [System.Net.Http.HttpClient]::new($handler, $false)
                $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
                $response = $client.SendAsync(
                    $request,
                    [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead,
                    $cancellation.Token
                ).GetAwaiter().GetResult()
            }
        }
        catch {
            $exception = [System.InvalidOperationException]::new('MDE HTTP request failed within the bounded, redirect-free transport.')
            $exception.Data['FailureKind'] = 'transport'
            $exception.Data['BoundaryKind'] = 'mde-http-failed'
            $exception.Data['Uri'] = Get-SafeUriDiagnostic -Uri $parsedUri
            throw $exception
        }

        if ($null -eq $response) {
            throw (New-CollectionBoundaryException `
                    -Message 'MDE transport returned no response.' `
                    -BoundaryKind 'response-missing' `
                    -Uri (Get-SafeUriDiagnostic -Uri $parsedUri))
        }
        $statusCode = [int] $response.StatusCode
        if ($statusCode -ge 300 -and $statusCode -lt 400) {
            throw (New-CollectionBoundaryException `
                    -Message 'MDE redirect response was rejected; the bearer credential was not forwarded.' `
                    -BoundaryKind 'redirect-rejected' `
                    -Uri (Get-SafeUriDiagnostic -Uri $parsedUri))
        }

        # The production handler enforces the same 64-KiB cap while parsing.
        # Recount after dispatch as a defense in depth and to keep injected test
        # transports subject to the identical contract.
        $headerBytes = 0L
        foreach ($headerCollection in @($response.Headers, $response.Content.Headers)) {
            foreach ($header in $headerCollection) {
                $headerBytes += [long] $script:Utf8NoBom.GetByteCount([string] $header.Key) + 4L
                foreach ($headerValue in @($header.Value)) {
                    $headerBytes += [long] $script:Utf8NoBom.GetByteCount([string] $headerValue) + 2L
                }
                if ($headerBytes -gt $script:DefaultHttpResponseMaxHeaderBytes) {
                    throw (New-CollectionBoundaryException `
                            -Message "MDE response headers exceed the $($script:DefaultHttpResponseMaxHeaderBytes)-byte limit." `
                            -BoundaryKind 'response-headers-too-large' `
                            -Uri (Get-SafeUriDiagnostic -Uri $parsedUri))
                }
            }
        }

        $isSuccessStatus = $statusCode -ge 200 -and $statusCode -lt 300
        $contentType = $response.Content.Headers.ContentType
        $mediaType = if ($null -ne $contentType) { [string] $contentType.MediaType } else { '' }
        $isJsonMediaType = [string]::Equals($mediaType, 'application/json', [System.StringComparison]::OrdinalIgnoreCase) -or
            ($mediaType.StartsWith('application/', [System.StringComparison]::OrdinalIgnoreCase) -and
                $mediaType.EndsWith('+json', [System.StringComparison]::OrdinalIgnoreCase))
        $charset = if ($null -ne $contentType) { [string] $contentType.CharSet } else { '' }
        $isUtf8Charset = [string]::IsNullOrWhiteSpace($charset) -or
            [string]::Equals($charset.Trim('"'), 'utf-8', [System.StringComparison]::OrdinalIgnoreCase) -or
            [string]::Equals($charset.Trim('"'), 'utf8', [System.StringComparison]::OrdinalIgnoreCase)
        if ($isSuccessStatus -and (-not $isJsonMediaType -or -not $isUtf8Charset)) {
            throw (New-CollectionBoundaryException `
                    -Message 'Successful MDE responses must use a JSON media type with UTF-8 encoding.' `
                    -BoundaryKind 'response-content-type-invalid' `
                    -Uri (Get-SafeUriDiagnostic -Uri $parsedUri))
        }

        $declaredLength = $response.Content.Headers.ContentLength
        if ($null -ne $declaredLength -and [long] $declaredLength -gt $MaxResponseBytes) {
            throw (New-CollectionBoundaryException `
                    -Message "MDE response exceeds the $MaxResponseBytes-byte limit." `
                    -BoundaryKind 'response-too-large' `
                    -Uri (Get-SafeUriDiagnostic -Uri $parsedUri))
        }

        $buffer = [byte[]]::new(81920)
        $memory = [System.IO.MemoryStream]::new([int] [Math]::Min($MaxResponseBytes, 65536L))
        try {
            $contentStream = $response.Content.ReadAsStreamAsync($cancellation.Token).GetAwaiter().GetResult()
            while ($true) {
                $remainingWithSentinel = ($MaxResponseBytes - $memory.Length) + 1L
                $readCapacity = [int] [Math]::Min([long] $buffer.Length, $remainingWithSentinel)
                $read = $contentStream.ReadAsync($buffer, 0, $readCapacity, $cancellation.Token).GetAwaiter().GetResult()
                if ($read -le 0) { break }
                if (($memory.Length + $read) -gt $MaxResponseBytes) {
                    throw (New-CollectionBoundaryException `
                            -Message "MDE response exceeds the $MaxResponseBytes-byte limit." `
                            -BoundaryKind 'response-too-large' `
                            -Uri (Get-SafeUriDiagnostic -Uri $parsedUri))
                }
                $memory.Write($buffer, 0, $read)
            }
            $contentLengthBytes = [long] $memory.Length
            $responseBytes = $memory.ToArray()
            try {
                $rawBody = $script:StrictUtf8NoBom.GetString($responseBytes)
            }
            catch [System.Text.DecoderFallbackException] {
                if ($isSuccessStatus) {
                    throw (New-CollectionBoundaryException `
                            -Message 'MDE response is not valid UTF-8.' `
                            -BoundaryKind 'response-encoding-invalid' `
                            -Uri (Get-SafeUriDiagnostic -Uri $parsedUri))
                }
                # Preserve the authoritative HTTP error status without copying
                # undecodable bytes into an exception or diagnostic.
                $rawBody = $null
            }
        }
        finally {
            $memory.Dispose()
        }

        $body = $null
        if ($isJsonMediaType -and -not [string]::IsNullOrWhiteSpace($rawBody)) {
            try {
                $body = ConvertFrom-VerbatimJson -Json $rawBody
            }
            catch {
                if ($isSuccessStatus) {
                    throw (New-CollectionBoundaryException `
                            -Message 'MDE returned malformed JSON.' `
                            -BoundaryKind 'response-json-invalid' `
                            -Uri (Get-SafeUriDiagnostic -Uri $parsedUri))
                }
                $body = $null
            }
        }

        $headers = [ordered]@{}
        foreach ($header in $response.Headers) { $headers[[string] $header.Key] = @($header.Value) -join ',' }
        foreach ($header in $response.Content.Headers) { $headers[[string] $header.Key] = @($header.Value) -join ',' }
        return [pscustomobject]@{
            StatusCode = $statusCode
            Headers = $headers
            Body = $body
            ContentLengthBytes = [long] $contentLengthBytes
        }
    }
    catch {
        if ($_.Exception.Data.Contains('FailureKind')) { throw }
        $exception = [System.InvalidOperationException]::new('MDE response could not be consumed within the transport limits.')
        $exception.Data['FailureKind'] = 'transport'
        $exception.Data['BoundaryKind'] = 'mde-response-read-failed'
        $exception.Data['Uri'] = Get-SafeUriDiagnostic -Uri $parsedUri
        throw $exception
    }
    finally {
        $plainToken = $null
        if ($null -ne $request) {
            $request.Headers.Authorization = $null
        }
        if ($null -ne $buffer) { [System.Array]::Clear($buffer, 0, $buffer.Length) }
        if ($null -ne $responseBytes) { [System.Array]::Clear($responseBytes, 0, $responseBytes.Length) }
        $rawBody = $null
        if ($null -ne $contentStream) { $contentStream.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
        if ($null -ne $request) { $request.Dispose() }
        if ($null -ne $client) { $client.Dispose() }
        if ($null -ne $handler) { $handler.Dispose() }
        $cancellation.Dispose()
    }
}

function New-MdeRequestInvoker {
    <#
    .SYNOPSIS
    Builds the request-invoker scriptblock that routes Invoke-GraphCollection
    paging through the Defender for Endpoint token audience.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [securestring] $AccessToken,

        [ValidateRange(1, 300)]
        [int] $TimeoutSeconds = $script:DefaultHttpRequestTimeoutSeconds,

        [ValidateRange(1, 2147483647)]
        [long] $MaxResponseBytes = $script:DefaultHttpResponseMaxBytes,

        # Offline contract tests only; see New-GraphRequestInvoker.
        [AllowNull()]
        [scriptblock] $HttpInvoker
    )

    # Same module-binding rule as New-GraphRequestInvoker: never depend on the
    # exported command table from inside a GetNewClosure scriptblock.
    $mdeHttpRequest = ${function:Invoke-SnapshotMdeHttpRequest}
    return {
        param($method, $uri, $body, $remainingExportSeconds)
        $effectiveTimeoutSeconds = if ($null -eq $remainingExportSeconds) {
            $TimeoutSeconds
        }
        else {
            [Math]::Min($TimeoutSeconds, [int] $remainingExportSeconds)
        }
        & $mdeHttpRequest `
            -Method $method `
            -Uri $uri `
            -AccessToken $AccessToken `
            -TimeoutSeconds $effectiveTimeoutSeconds `
            -MaxResponseBytes $MaxResponseBytes `
            -HttpInvoker $HttpInvoker
    }.GetNewClosure()
}

function ConvertTo-MdeDeviceGroupObservations {
    <#
    .SYNOPSIS
    Aggregates machine payloads into deterministic device-group observations.
    rbacGroupId 0 marks unassigned devices and never becomes an observation.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [object[]] $Machines = @(),

        [AllowNull()]
        [System.Collections.IDictionary] $ExportBudget
    )

    # Ordinal keys and ordinal sorting keep the observation order identical to
    # the Node collector (JavaScript code-unit order) on every platform.
    $groups = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $machineIndex = 0L
    foreach ($machine in $Machines) {
        if ($null -ne $ExportBudget -and ($machineIndex % 256L) -eq 0L) {
            Assert-SnapshotExportBudgetTime -Budget $ExportBudget -Uri 'https://api.security.microsoft.com/api/machines'
        }
        $machineIndex += 1L
        $rawGroupId = Get-RecordPropertyValue -InputObject $machine -Name 'rbacGroupId'
        $groupKey = ([string] $rawGroupId).Trim()
        if ([string]::IsNullOrWhiteSpace($groupKey) -or $groupKey -eq '0') {
            continue
        }
        if (-not $groups.ContainsKey($groupKey)) {
            $rawGroupName = Get-RecordPropertyValue -InputObject $machine -Name 'rbacGroupName'
            $groups[$groupKey] = [pscustomobject]@{
                Id = $groupKey
                RbacGroupId = $rawGroupId
                # A missing name stays null instead of becoming an empty string.
                RbacGroupName = if ($rawGroupName -is [string]) { $rawGroupName } else { $null }
                DeviceIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            }
        }
        $machineId = [string] (Get-RecordPropertyValue -InputObject $machine -Name 'id')
        if ($machineId) {
            [void] $groups[$groupKey].DeviceIds.Add($machineId)
        }
    }

    $groupKeys = [string[]] @($groups.get_Keys())
    [Array]::Sort($groupKeys, [System.StringComparer]::Ordinal)
    $observations = [System.Collections.Generic.List[object]]::new()
    $groupIndex = 0L
    foreach ($groupKey in $groupKeys) {
        if ($null -ne $ExportBudget -and ($groupIndex % 256L) -eq 0L) {
            Assert-SnapshotExportBudgetTime -Budget $ExportBudget -Uri 'https://api.security.microsoft.com/api/machines'
        }
        $groupIndex += 1L
        $group = $groups[$groupKey]
        $deviceIds = [string[]] @($group.DeviceIds)
        [Array]::Sort($deviceIds, [System.StringComparer]::Ordinal)
        $observations.Add([ordered]@{
            id = $group.Id
            rbacGroupId = $group.RbacGroupId
            rbacGroupName = $group.RbacGroupName
            deviceIds = $deviceIds
            deviceCount = $deviceIds.Length
        })
    }
    $result = $observations.ToArray()
    return $result
}

function Get-DeviceGroupCsvDelimiter {
    <#
    .SYNOPSIS
    Chooses comma, semicolon or tab from the unquoted part of a CSV header.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string] $HeaderLine
    )

    $counts = [ordered]@{ ',' = 0; ';' = 0; "`t" = 0 }
    $insideQuotes = $false
    foreach ($character in [char[]] [string] $HeaderLine) {
        if ($character -eq '"') {
            $insideQuotes = -not $insideQuotes
            continue
        }
        if (-not $insideQuotes -and $counts.Contains([string] $character)) {
            $counts[[string] $character] += 1
        }
    }
    $best = ','
    foreach ($candidate in @(';', "`t")) {
        if ($counts[$candidate] -gt $counts[$best]) {
            $best = $candidate
        }
    }
    return $best
}

function ConvertTo-PortalDeviceGroupPayload {
    <#
    .SYNOPSIS
    Converts one bounded portal CSV row into a device-group observation payload.

    .DESCRIPTION
    Every column is retained as portal evidence. The list columns accessGroupIds
    and deviceIds are split at semicolons, commas, vertical bars or whitespace,
    trimmed, deduplicated and stored under their canonical names, because the
    snapshot contract requires them as arrays. accessGroupIds must contain
    Microsoft Entra group object IDs (GUIDs). A column named id in any casing is
    stored as id; without an ID column the row number yields a stable ID.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Row,

        [Parameter(Mandatory)]
        [ValidateRange(1, 1000000)]
        [int] $RowNumber
    )

    $payload = [ordered]@{}
    # GetEnumerator() is used because PowerShell resolves member access such as
    # .Keys or .PSObject.Properties on dictionaries to entries or adapter data.
    foreach ($entry in $Row.GetEnumerator()) {
        $name = [string] $entry.Key
        $value = if ($null -eq $entry.Value) { '' } else { [string] $entry.Value }
        $listColumn = @($script:PortalDeviceGroupListColumns | Where-Object {
                [string]::Equals($_, $name, [System.StringComparison]::OrdinalIgnoreCase)
            }) | Select-Object -First 1
        if ($listColumn) {
            $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $items = [System.Collections.Generic.List[string]]::new()
            foreach ($part in [regex]::Split($value, '[;,|\s]+')) {
                $item = $part.Trim()
                if ([string]::IsNullOrEmpty($item)) { continue }
                if ($listColumn -ceq 'accessGroupIds') {
                    $parsedGroupId = [guid]::Empty
                    if (-not [guid]::TryParse($item, [ref] $parsedGroupId) -or $parsedGroupId -eq [guid]::Empty) {
                        throw [System.InvalidOperationException]::new("Device-group CSV data row $RowNumber, column accessGroupIds: '$item' is not the object ID (GUID) of a Microsoft Entra group.")
                    }
                    $item = $parsedGroupId.ToString()
                }
                if ($seen.Add($item)) {
                    $items.Add($item)
                }
            }
            $payload[$listColumn] = $items.ToArray()
            continue
        }
        if ([string]::Equals($name, 'id', [System.StringComparison]::OrdinalIgnoreCase)) {
            # Canonical JSON rejects case-colliding names on the round trip, so an
            # 'Id' column becomes the single canonical 'id' property.
            $payload['id'] = $value.Trim()
            continue
        }
        $payload[$name] = $value
    }

    $candidateId = $null
    foreach ($candidateName in @('id', 'deviceGroupId', 'Group ID')) {
        foreach ($key in $payload.get_Keys()) {
            if ([string]::Equals([string] $key, $candidateName, [System.StringComparison]::OrdinalIgnoreCase)) {
                $candidateValue = [string] $payload[$key]
                if (-not [string]::IsNullOrWhiteSpace($candidateValue)) {
                    $candidateId = $candidateValue.Trim()
                    break
                }
            }
        }
        if ($candidateId) { break }
    }
    $sourceId = if ($candidateId) { $candidateId } else { "portal-device-group-row-$RowNumber" }
    $payload['id'] = $sourceId
    return [pscustomobject]@{
        SourceId = $sourceId
        Payload = $payload
    }
}

function Resolve-SnapshotFileSystemPath {
    <#
    .SYNOPSIS
    Resolves a caller path against the PowerShell location, not the process
    working directory, and accepts only the FileSystem provider.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $Path
    )

    # [System.IO.Path]::GetFullPath uses the process working directory, which
    # PowerShell does not change on Set-Location. A relative -OutFile would
    # otherwise land in an unexpected directory.
    $provider = $null
    $drive = $null
    $providerPath = $PSCmdlet.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path, [ref] $provider, [ref] $drive)
    if ($null -eq $provider -or -not [string]::Equals($provider.Name, 'FileSystem', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw [System.ArgumentException]::new("The path '$Path' does not refer to the file system.")
    }
    return [System.IO.Path]::GetFullPath($providerPath)
}

function Read-BoundedDeviceGroupCsv {
    <#
    .SYNOPSIS
    Reads optional portal evidence from one already-open file descriptor with
    strict UTF-8 and explicit byte, row, column and field limits.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Path,

        [ValidateRange(1, 67108864)]
        [long] $MaxBytes = 16777216,

        [ValidateRange(1, 100000)]
        [int] $MaxRows = 10000,

        [ValidateRange(1, 256)]
        [int] $MaxColumns = 64,

        [ValidateRange(1, 1048576)]
        [int] $MaxFieldCharacters = 16384,

        [AllowNull()]
        [System.Collections.IDictionary] $ExportBudget,

        [uri] $BudgetUri = 'https://graph.microsoft.com/v1.0/organization'
    )

    $fullPath = Resolve-SnapshotFileSystemPath -Path $Path
    $fileInfo = [System.IO.FileInfo]::new($fullPath)
    if (-not $fileInfo.Exists) {
        throw [System.IO.FileNotFoundException]::new('Device-group CSV does not exist.')
    }
    $attributes = [System.IO.File]::GetAttributes($fullPath)
    if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or
        -not [string]::IsNullOrEmpty($fileInfo.LinkTarget)) {
        throw [System.UnauthorizedAccessException]::new('Device-group CSV must not be a symbolic link or reparse point.')
    }

    $stream = $null
    $parser = $null
    try {
        # Length and content are taken from this exact descriptor; a later path
        # replacement cannot switch the bytes being parsed.
        $stream = [System.IO.FileStream]::new(
            $fullPath,
            [System.IO.FileMode]::Open,
            [System.IO.FileAccess]::Read,
            [System.IO.FileShare]::Read,
            65536,
            [System.IO.FileOptions]::SequentialScan
        )
        $postOpenInfo = [System.IO.FileInfo]::new($fullPath)
        $postOpenAttributes = [System.IO.File]::GetAttributes($fullPath)
        if (($postOpenAttributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or
            -not [string]::IsNullOrEmpty($postOpenInfo.LinkTarget)) {
            throw [System.UnauthorizedAccessException]::new('Device-group CSV path changed to a symbolic link or reparse point while opening.')
        }
        $descriptorLength = [long] $stream.Length
        if ($descriptorLength -gt $MaxBytes) {
            throw [System.InvalidOperationException]::new("Device-group CSV exceeds the $MaxBytes-byte limit.")
        }
        if ($descriptorLength -eq 0) {
            throw [System.InvalidOperationException]::new('Device-group CSV is empty.')
        }
        if ($null -ne $ExportBudget) {
            Add-SnapshotExportBudgetResponse -Budget $ExportBudget -ResponseBytes $descriptorLength -EntityCount 0 -Uri $BudgetUri
        }

        # Excel writes the list separator of the regional settings, which is a
        # semicolon for German locales. Detect comma, semicolon or tab from the
        # header line outside quoted text instead of silently producing a
        # single-column file.
        $headerProbe = [System.IO.StreamReader]::new($stream, $script:StrictUtf8NoBom, $false, 65536, $true)
        try {
            $headerLine = $headerProbe.ReadLine()
        }
        finally {
            $headerProbe.Dispose()
        }
        [void] $stream.Seek(0, [System.IO.SeekOrigin]::Begin)
        $delimiter = Get-DeviceGroupCsvDelimiter -HeaderLine $headerLine

        $parser = [Microsoft.VisualBasic.FileIO.TextFieldParser]::new($stream, $script:StrictUtf8NoBom, $false)
        $parser.TextFieldType = [Microsoft.VisualBasic.FileIO.FieldType]::Delimited
        $parser.SetDelimiters($delimiter)
        $parser.HasFieldsEnclosedInQuotes = $true
        $parser.TrimWhiteSpace = $false

        if ($parser.EndOfData) {
            throw [System.InvalidOperationException]::new('Device-group CSV has no header row.')
        }
        $headers = @($parser.ReadFields())
        if ($headers.Count -lt 1 -or $headers.Count -gt $MaxColumns) {
            throw [System.InvalidOperationException]::new("Device-group CSV must contain between 1 and $MaxColumns columns.")
        }
        if ($headers[0].StartsWith([char] 0xFEFF)) {
            $headers[0] = $headers[0].TrimStart([char] 0xFEFF)
        }
        $headerSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($header in $headers) {
            if ([string]::IsNullOrWhiteSpace($header) -or
                $header.Length -gt 128 -or
                $header -match '[\u0000-\u001f\u007f]' -or
                -not $headerSet.Add($header)) {
                throw [System.InvalidOperationException]::new('Device-group CSV contains an empty, duplicate, overlong or invalid header.')
            }
        }

        $rows = [System.Collections.Generic.List[object]]::new()
        while (-not $parser.EndOfData) {
            if ($rows.Count -ge $MaxRows) {
                throw [System.InvalidOperationException]::new("Device-group CSV exceeds the $MaxRows-row limit.")
            }
            $fields = @($parser.ReadFields())
            if ($fields.Count -ne $headers.Count) {
                throw [System.InvalidOperationException]::new('Device-group CSV row width does not match its header.')
            }
            $row = [ordered]@{}
            for ($columnIndex = 0; $columnIndex -lt $headers.Count; $columnIndex += 1) {
                $field = if ($null -eq $fields[$columnIndex]) { '' } else { [string] $fields[$columnIndex] }
                if ($field.Length -gt $MaxFieldCharacters -or $field.Contains([char] 0)) {
                    throw [System.InvalidOperationException]::new("Device-group CSV contains a field above the $MaxFieldCharacters-character limit or a NUL character.")
                }
                $row[$headers[$columnIndex]] = $field
            }
            if ($null -ne $ExportBudget) {
                # Reserve the entity before retaining the parsed row.
                Add-SnapshotExportBudgetResponse -Budget $ExportBudget -ResponseBytes 0 -EntityCount 1 -Uri $BudgetUri
            }
            $rows.Add($row)
        }
        $result = $rows.ToArray()
        return $result
    }
    catch [System.Text.DecoderFallbackException] {
        throw [System.InvalidOperationException]::new('Device-group CSV is not valid UTF-8. In Excel, save it as "CSV UTF-8 (Comma delimited) (*.csv)".')
    }
    catch [Microsoft.VisualBasic.FileIO.MalformedLineException] {
        throw [System.InvalidOperationException]::new('Device-group CSV is malformed.')
    }
    finally {
        if ($null -ne $parser) {
            $parser.Dispose()
        }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Get-Sha256Pseudonym {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Value,

        [ValidateSet('person', 'device')]
        [string] $Prefix = 'person',

        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]] $PseudonymizationSalt = @()
    )

    $bytes = $script:Utf8NoBom.GetBytes($Value.ToLowerInvariant())
    if ($null -ne $PseudonymizationSalt -and $PseudonymizationSalt.Count -gt 0) {
        $hmac = [System.Security.Cryptography.HMACSHA256]::new($PseudonymizationSalt)
        try {
            $digest = $hmac.ComputeHash($bytes)
        }
        finally {
            $hmac.Dispose()
        }
    }
    else {
        # Without a salt the pseudonym is the unsalted deterministic SHA-256 value.
        # It is intentionally described as linkable pseudonymization, not anonymity.
        $digest = [System.Security.Cryptography.SHA256]::HashData($bytes)
    }
    return "$Prefix-" + [Convert]::ToHexString($digest).Substring(0, 24).ToLowerInvariant()
}

function Protect-PersonalString {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string] $Value,

        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]] $PseudonymizationSalt = @()
    )

    # The first branch keeps the pseudonyms of earlier exports. The second one
    # covers addresses whose last character before the @ is legal but less
    # common, above all guest names (..#EXT#@..), combining marks and emoji.
    $emailPattern = '(?:(?<![\p{L}\p{N}._%+\-])[\p{L}\p{N}._%+\-]+|(?<![\p{L}\p{N}\p{M}\p{Cs}._%+\-''!#^~])[\p{L}\p{N}\p{M}\p{Cs}._%+\-''!#^~]*[\p{M}\p{Cs}''!#^~])@[\p{L}\p{N}.\-]+\.[\p{L}]{2,}'
    # A pseudonym can itself end up in front of another @, as in "a@b.example@c.example".
    # Every pass removes at least one @, so the loop ends.
    do {
        $before = $Value
        $Value = [regex]::Replace($before, $emailPattern, {
                param($match)
                Get-Sha256Pseudonym -Value $match.Value -PseudonymizationSalt $PseudonymizationSalt
            })
    } while ($Value -cne $before)
    return $Value
}

function Test-SnapshotPersonalRecord {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $Value
    )

    if ($null -eq $Value -or ($Value -isnot [System.Collections.IDictionary] -and $Value -isnot [pscustomobject])) {
        return $false
    }
    $odataType = [string] (Get-RecordPropertyValue -InputObject $Value -Name '@odata.type')
    if ($odataType -match '(?i)\.(?:user|orgContact)$') {
        return $true
    }
    # A reference to a partner organization states the kind of its target only
    # in objectType; its display name can be the name of a person.
    if ($odataType -match '(?i)\.directoryObjectPartnerReference$' -and
        [string] (Get-RecordPropertyValue -InputObject $Value -Name 'objectType') -eq 'User') {
        return $true
    }
    foreach ($entry in (Get-RecordEntries -InputObject $Value)) {
        if ([string]::Equals($entry.Name, 'userPrincipalName', [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Protect-SnapshotPersonalDataValue {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object] $Value,

        [AllowNull()]
        [string] $PropertyName,

        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]] $PseudonymizationSalt = @(),

        [bool] $ParentIsPersonalRecord = $false
    )

    if ($null -eq $Value) { return $null }
    if ($PropertyName -and
        $script:DroppedPersonalDataProperties.Contains($PropertyName) -and
        ($ParentIsPersonalRecord -or $PropertyName -notin $script:PersonalRecordOnlyDroppedProperties)) {
        return $null
    }
    if ($Value -is [string] -or $Value -is [char]) {
        $protected = Protect-PersonalString -Value ([string] $Value) -PseudonymizationSalt $PseudonymizationSalt
        if ($PropertyName -in @('userPrincipalName', 'mail', 'email', 'emailAddress')) {
            # The value names one person or mailbox as a whole. If the pattern
            # left any part of it, that part could still be readable.
            if ($Value -and $protected -cnotmatch '^person-[a-f0-9]{24}\z') {
                return Get-Sha256Pseudonym -Value ([string] $Value) -PseudonymizationSalt $PseudonymizationSalt
            }
            return $protected
        }
        if ($PropertyName -in @('computerDnsName')) {
            if ([string] $Value -match '^device-[a-f0-9]{24}$') {
                return [string] $Value
            }
            if ($Value) {
                return Get-Sha256Pseudonym -Value ([string] $Value) -Prefix 'device' -PseudonymizationSalt $PseudonymizationSalt
            }
            return $protected
        }
        if ($ParentIsPersonalRecord -and $PropertyName -in @('displayName', 'givenName', 'surname') -and $protected -and -not $protected.StartsWith('person-')) {
            $first = [System.Globalization.StringInfo]::GetNextTextElement($protected)
            return "$first…"
        }
        return $protected
    }
    if ($Value -is [bool] -or [System.Type]::GetTypeCode($Value.GetType()) -in @(
            [System.TypeCode]::Byte, [System.TypeCode]::SByte, [System.TypeCode]::Int16,
            [System.TypeCode]::UInt16, [System.TypeCode]::Int32, [System.TypeCode]::UInt32,
            [System.TypeCode]::Int64, [System.TypeCode]::UInt64, [System.TypeCode]::Single,
            [System.TypeCode]::Double, [System.TypeCode]::Decimal
        )) {
        return $Value
    }
    if ($Value -is [System.Collections.IDictionary] -or $Value -is [pscustomobject]) {
        $copy = [ordered]@{}
        $isPersonalRecord = Test-SnapshotPersonalRecord -Value $Value
        $isServicePrincipal = Test-SnapshotServicePrincipal -Value $Value
        # The name of a directory device is a host name like computerDnsName, and
        # so is the name of the managed identity of an Azure virtual machine.
        $isNamedLikeDevice = if ($isServicePrincipal) {
            [string] (Get-RecordPropertyValue -InputObject $Value -Name 'servicePrincipalType') -eq 'ManagedIdentity'
        }
        else {
            [string] (Get-RecordPropertyValue -InputObject $Value -Name '@odata.type') -match '(?i)\.device$'
        }
        foreach ($entry in (Get-RecordEntries -InputObject $Value)) {
            if ($isPersonalRecord -and -not $script:PersonalRecordPropertyAllowlist.Contains($entry.Name)) {
                continue
            }
            # Tags are free text.
            if ($isServicePrincipal -and ($entry.Name -eq 'tags' -or -not $script:ServicePrincipalPropertyAllowlist.Contains($entry.Name))) {
                continue
            }
            $isHostName = $isNamedLikeDevice -and $entry.Name -in @('displayName', 'hostnames')
            $copy[$entry.Name] = Protect-SnapshotPersonalDataValue `
                -Value $entry.Value `
                -PropertyName $(if ($isHostName) { 'computerDnsName' } else { $entry.Name }) `
                -PseudonymizationSalt $PseudonymizationSalt `
                -ParentIsPersonalRecord $isPersonalRecord
        }
        return $copy
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        # Build the array explicitly and return it with the unary comma: the
        # pipeline would otherwise unroll an empty array to $null, a single
        # item to a scalar and flatten nested arrays, which breaks the schema.
        $items = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Value) {
            $items.Add((Protect-SnapshotPersonalDataValue `
                        -Value $item `
                        -PropertyName $PropertyName `
                        -PseudonymizationSalt $PseudonymizationSalt `
                        -ParentIsPersonalRecord $false))
        }
        return , $items.ToArray()
    }
    return $Value
}

function Protect-SnapshotPersonalData {
    <#
    .SYNOPSIS
    Pseudonymizes, but does not anonymize, personal values in snapshot data.

    .DESCRIPTION
    Personal directory records are reduced to an operational property allowlist;
    direct contact, address and identity-provider attributes are omitted. Service
    principals keep a fixed field list without tags, and the names of managed
    identities become device pseudonyms. Supplying
    a stable, secret salt produces reproducible HMAC pseudonyms that cannot be
    correlated with unsalted exports. The no-salt default preserves the historical
    deterministic pseudonym contract and remains linkable across snapshots.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object] $InputObject,

        [AllowNull()]
        [AllowEmptyCollection()]
        [byte[]] $PseudonymizationSalt = @()
    )

    if ($null -ne $PseudonymizationSalt -and $PseudonymizationSalt.Count -gt 0 -and $PseudonymizationSalt.Count -lt 16) {
        throw [System.ArgumentException]::new('Pseudonymization salt must contain at least 16 bytes when supplied.')
    }
    return Protect-SnapshotPersonalDataValue `
        -Value $InputObject `
        -PropertyName $null `
        -PseudonymizationSalt $PseudonymizationSalt `
        -ParentIsPersonalRecord $false
}

function Assert-SnapshotPersonalDataMinimized {
    <#
    .SYNOPSIS
    Fails closed if a pseudonymized snapshot still contains direct personal data.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object] $Snapshot
    )

    $serialized = ConvertTo-CanonicalJson -InputObject $Snapshot
    # An OData annotation such as "inheritsPermissionsFrom@odata.context": is a
    # property name of Microsoft Graph, not an address.
    $emailPattern = '[\p{L}\p{N}\p{M}\p{Cs}._%+\-''!#^~]@(?!odata\.[A-Za-z.]+":)[\p{L}\p{N}.\-]+\.[\p{L}]{2,}'
    # In JSON text a line break is written as \n, whose letter would look like the
    # part of an address before the @. The pseudonymization saw the real characters.
    $unescaped = [regex]::Replace($serialized, '\\(?:u[0-9A-Fa-f]{4}|.)', ' ')
    if ($unescaped -match $emailPattern) {
        throw [System.InvalidOperationException]::new('Personal-data minimization failed: the snapshot still contains an email or UPN pattern.')
    }
    $directPersonalProperties = @($script:DroppedPersonalDataProperties | Where-Object { $_ -notin $script:PersonalRecordOnlyDroppedProperties })
    $directPersonalPropertyPattern = '"(?:' + ($directPersonalProperties -join '|') + ')":(?!null(?:[,}]))'
    if ($serialized -match $directPersonalPropertyPattern) {
        throw [System.InvalidOperationException]::new('Personal-data minimization failed: the snapshot still contains a direct personal-data field.')
    }
    return $Snapshot
}

function New-EmptySnapshotData {
    [CmdletBinding()]
    param()

    $data = [ordered]@{}
    foreach ($collection in $script:SnapshotCollections) {
        # Exporter hot paths append up to the global entity limit. A mutable
        # list keeps each append O(1); canonical JSON still serializes it as an
        # ordinary array and callers may replace a collection with an array.
        $data[$collection] = [System.Collections.Generic.List[object]]::new()
    }
    return $data
}

function New-TenantSnapshotEnvelope {
    <#
    .SYNOPSIS
    Builds and hashes the tenant snapshot envelope accepted by the browser app.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string] $TenantDisplayName,

        [string[]] $VerifiedDomains = @(),

        [Parameter(Mandatory)]
        [object[]] $Sources,

        [Parameter(Mandatory)]
        [System.Collections.IDictionary] $Data,

        [Parameter(Mandatory)]
        [datetime] $CapturedAt,

        [Parameter(Mandatory)]
        [datetime] $PublishedAt,

        [string] $ProducerName = 'Export-DefenderRbacSnapshot.ps1',

        [string] $ProducerRelease = $script:ExporterRelease,

        [string] $NormalizerVersion = 'defender-beta@1',

        [AllowNull()]
        [guid] $SnapshotId
    )

    foreach ($collection in $script:SnapshotCollections) {
        if (-not $Data.Contains($collection)) {
            $Data[$collection] = @()
        }
    }
    $status = if (@($Sources | Where-Object { $_.status -ne 'complete' -or @($_.errors).Count -gt 0 }).Count -gt 0) {
        'partial'
    }
    else {
        'complete'
    }
    $id = if ($null -ne $SnapshotId -and $SnapshotId -ne [guid]::Empty) { $SnapshotId } else { [guid]::NewGuid() }
    $domains = @($VerifiedDomains | Where-Object { $_ } | Sort-Object -Unique)
    $snapshot = [ordered]@{
        kind = 'defender-rbac-tenant-snapshot'
        schemaVersion = $script:SnapshotSchemaVersion
        snapshotId = $id.ToString()
        capturedAt = $CapturedAt.ToUniversalTime().ToString('o')
        publishedAt = $PublishedAt.ToUniversalTime().ToString('o')
        status = $status
        contentHash = 'sha256:' + ('0' * 64)
        producer = [ordered]@{
            name = $ProducerName
            release = $ProducerRelease
            normalizerVersion = $NormalizerVersion
        }
        tenant = [ordered]@{
            id = $TenantId.ToString()
            displayName = $TenantDisplayName
            verifiedDomains = $domains
        }
        requiredCollections = @($script:RequiredCollections)
        sources = @($Sources)
        data = $Data
    }
    $snapshot.contentHash = Get-TenantSnapshotContentHash -Snapshot $snapshot
    return $snapshot
}

function Initialize-SnapshotPosixDirectorySync {
    [CmdletBinding()]
    param()

    if ($IsWindows) {
        throw [System.PlatformNotSupportedException]::new('POSIX directory synchronization is unavailable on Windows.')
    }
    # The versioned type name matters: Add-Type cannot replace a loaded type,
    # so a session that loaded an earlier definition must get a fresh one.
    if ($null -ne ('DefenderRbacSnapshot.Native.PosixDirectorySyncV2' -as [type])) {
        return
    }

    # File.OpenHandle deliberately rejects directories. Keep the minimal native
    # boundary here so the exact directory descriptor can stay open across the
    # atomic rename and fsync can fail closed before success is reported.
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace DefenderRbacSnapshot.Native
{
    public static class PosixDirectorySyncV2
    {
        // O_RDONLY is zero on both platforms. O_DIRECTORY rejects a raced
        // non-directory target; O_CLOEXEC keeps the descriptor process-local.
        // Linux O_DIRECTORY is architecture-specific: the asm-generic value
        // 0200000 (x86, x64, s390x, riscv64, loongarch64) is O_DIRECT on arm
        // and arm64, which use 040000 like ppc64le. O_CLOEXEC is 02000000 on
        // every supported Linux architecture.
        private const int LinuxGenericDirectoryFlag = 0x00010000;
        private const int LinuxArmPowerDirectoryFlag = 0x00004000;
        private const int LinuxCloseOnExecFlag = 0x00080000;
        private const int MacDirectoryOpenFlags = 0x00100000 | 0x01000000;

        public static int GetLinuxDirectoryOpenFlags(Architecture architecture)
        {
            switch (architecture)
            {
                case Architecture.X86:
                case Architecture.X64:
                case Architecture.S390x:
                case Architecture.LoongArch64:
                // RiscV64 exists as a named member only from .NET 9 onwards;
                // PowerShell 7.4 compiles this type against .NET 8.
                case (Architecture)9:
                    return LinuxGenericDirectoryFlag | LinuxCloseOnExecFlag;
                case Architecture.Arm:
                case Architecture.Armv6:
                case Architecture.Arm64:
                case Architecture.Ppc64le:
                    return LinuxArmPowerDirectoryFlag | LinuxCloseOnExecFlag;
                default:
                    throw new PlatformNotSupportedException(
                        "Durable snapshot directory synchronization has no verified O_DIRECTORY value for Linux architecture " + architecture + ".");
            }
        }

        [DllImport("libc", EntryPoint = "open", SetLastError = true)]
        private static extern int LinuxOpen(
            [MarshalAs(UnmanagedType.LPUTF8Str)] string path,
            int flags);

        [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
        private static extern int LinuxFsync(SafeFileHandle descriptor);

        [DllImport("libSystem.B.dylib", EntryPoint = "open", SetLastError = true)]
        private static extern int MacOpen(
            [MarshalAs(UnmanagedType.LPUTF8Str)] string path,
            int flags);

        [DllImport("libSystem.B.dylib", EntryPoint = "fsync", SetLastError = true)]
        private static extern int MacFsync(SafeFileHandle descriptor);

        public static SafeFileHandle OpenDirectory(string path)
        {
            int descriptor;
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
            {
                descriptor = LinuxOpen(path, GetLinuxDirectoryOpenFlags(RuntimeInformation.ProcessArchitecture));
            }
            else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
            {
                descriptor = MacOpen(path, MacDirectoryOpenFlags);
            }
            else
            {
                throw new PlatformNotSupportedException(
                    "Durable snapshot directory synchronization is supported only on Linux and macOS POSIX hosts.");
            }

            if (descriptor < 0)
            {
                throw CreateIOException("open", path);
            }
            return new SafeFileHandle(new IntPtr(descriptor), ownsHandle: true);
        }

        public static void FlushDirectory(SafeFileHandle descriptor, string path)
        {
            if (descriptor == null || descriptor.IsInvalid || descriptor.IsClosed)
            {
                throw new IOException("The POSIX snapshot directory descriptor is unavailable.");
            }

            int result;
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux))
            {
                result = LinuxFsync(descriptor);
            }
            else if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
            {
                result = MacFsync(descriptor);
            }
            else
            {
                throw new PlatformNotSupportedException(
                    "Durable snapshot directory synchronization is supported only on Linux and macOS POSIX hosts.");
            }

            if (result != 0)
            {
                throw CreateIOException("fsync", path);
            }
        }

        private static IOException CreateIOException(string operation, string path)
        {
            int error = Marshal.GetLastWin32Error();
            string detail = new Win32Exception(error).Message;
            return new IOException(
                $"POSIX directory {operation} failed for '{path}' (errno {error}: {detail}).");
        }
    }
}
'@
}

function Open-SnapshotDirectorySyncHandle {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Directory
    )

    Initialize-SnapshotPosixDirectorySync
    return [DefenderRbacSnapshot.Native.PosixDirectorySyncV2]::OpenDirectory($Directory)
}

function Sync-SnapshotDirectoryEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [Microsoft.Win32.SafeHandles.SafeFileHandle] $Handle,

        [Parameter(Mandatory)]
        [string] $Directory
    )

    [DefenderRbacSnapshot.Native.PosixDirectorySyncV2]::FlushDirectory($Handle, $Directory)
}

function Sync-SnapshotDirectoryPath {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Directory
    )

    $handle = Open-SnapshotDirectorySyncHandle -Directory $Directory
    try {
        Sync-SnapshotDirectoryEntry -Handle $handle -Directory $Directory
    }
    finally {
        $handle.Dispose()
    }
}

function Initialize-SnapshotOutputDirectory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $Directory
    )

    if ([System.IO.Directory]::Exists($Directory)) {
        return
    }
    if ($IsWindows) {
        # Windows has no portable managed directory-fsync or existing-target ACL
        # clone contract. Directory publication and inherited ACLs remain honest
        # best effort; the snapshot file itself is flushed durably below.
        [System.IO.Directory]::CreateDirectory($Directory) | Out-Null
        return
    }

    $missingDirectories = [System.Collections.Generic.List[string]]::new()
    $candidate = $Directory
    while (-not [System.IO.Directory]::Exists($candidate)) {
        $missingDirectories.Add($candidate)
        $parent = [System.IO.Path]::GetDirectoryName($candidate)
        if ([string]::IsNullOrWhiteSpace($parent) -or
            [string]::Equals($parent, $candidate, [System.StringComparison]::Ordinal)) {
            throw [System.IO.DirectoryNotFoundException]::new("Cannot find an existing parent for snapshot output directory '$Directory'.")
        }
        $candidate = $parent
    }

    [System.IO.Directory]::CreateDirectory($Directory) | Out-Null
    for ($index = $missingDirectories.Count - 1; $index -ge 0; $index -= 1) {
        $createdDirectory = $missingDirectories[$index]
        $createdParent = [System.IO.Path]::GetDirectoryName($createdDirectory)
        Sync-SnapshotDirectoryPath -Directory $createdParent
    }
}

function Assert-TenantSnapshotStructure {
    <#
    .SYNOPSIS
    Fails closed if a parsed snapshot lost an array that the schema requires.

    .DESCRIPTION
    Defense in depth for the publication step: PowerShell unrolls arrays in
    several pipeline constructs, and a scalar in place of an array makes the
    snapshot schema-invalid. The check runs on the exact bytes read back from
    the temporary file, before the atomic rename publishes them.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        [object] $Snapshot
    )

    $violations = [System.Collections.Generic.List[string]]::new()
    $requireArray = {
        param($Value, [string] $Path)
        if ($Value -isnot [System.Array]) {
            $violations.Add($Path)
        }
    }
    if ($Snapshot -isnot [System.Collections.IDictionary]) {
        throw [System.InvalidOperationException]::new('Snapshot structure check failed: the document is not a JSON object. No file was published.')
    }
    & $requireArray (Get-RecordPropertyRawValue -InputObject $Snapshot -Name 'requiredCollections') '/requiredCollections'
    $tenant = Get-RecordPropertyRawValue -InputObject $Snapshot -Name 'tenant'
    if (Test-RecordPropertyExists -InputObject $tenant -Name 'verifiedDomains') {
        & $requireArray (Get-RecordPropertyRawValue -InputObject $tenant -Name 'verifiedDomains') '/tenant/verifiedDomains'
    }
    $sources = Get-RecordPropertyRawValue -InputObject $Snapshot -Name 'sources'
    & $requireArray $sources '/sources'
    if ($sources -is [System.Array]) {
        for ($index = 0; $index -lt $sources.Length; $index += 1) {
            foreach ($field in @('collections', 'requestIds', 'errors')) {
                & $requireArray (Get-RecordPropertyRawValue -InputObject $sources[$index] -Name $field) "/sources/$index/$field"
            }
        }
    }
    $data = Get-RecordPropertyRawValue -InputObject $Snapshot -Name 'data'
    if ($data -isnot [System.Collections.IDictionary]) {
        $violations.Add('/data')
    }
    else {
        foreach ($collection in $script:SnapshotCollections) {
            $entities = Get-RecordPropertyRawValue -InputObject $data -Name $collection
            & $requireArray $entities "/data/$collection"
            if ($entities -isnot [System.Array] -or -not $script:SnapshotSetArrayFields.Contains($collection)) {
                continue
            }
            $fields = $script:SnapshotSetArrayFields[$collection]
            for ($index = 0; $index -lt $entities.Length; $index += 1) {
                $payload = Get-RecordPropertyRawValue -InputObject $entities[$index] -Name 'payload'
                foreach ($field in $fields) {
                    if (-not (Test-RecordPropertyExists -InputObject $payload -Name $field)) { continue }
                    $value = Get-RecordPropertyRawValue -InputObject $payload -Name $field
                    if ($null -eq $value) { continue }
                    & $requireArray $value "/data/$collection/$index/payload/$field"
                }
            }
        }
    }
    if ($violations.Count -gt 0) {
        $shown = @($violations | Select-Object -First 5) -join ', '
        throw [System.InvalidOperationException]::new("Snapshot structure check failed: $shown must be an array. No file was published.")
    }
    return $true
}

function Assert-SnapshotOutputPath {
    <#
    .SYNOPSIS
    Fails if a snapshot cannot be written to a path. Returns whether a file
    already exists there. Creates no directory and leaves no file behind.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)]
        [string] $Path
    )

    $fullPath = Resolve-SnapshotFileSystemPath -Path $Path
    $reason = $null
    $fileExists = [System.IO.File]::Exists($fullPath)
    if ([System.IO.Directory]::Exists($fullPath) -or [string]::IsNullOrEmpty([System.IO.Path]::GetFileName($fullPath))) {
        $reason = 'It is a directory. Name a file, for example snapshot.json.'
    }
    else {
        # A missing directory is created only when the file is written. Until
        # then its closest existing parent shows whether that is possible.
        $directory = [System.IO.Path]::GetDirectoryName($fullPath)
        while ($directory -and -not [System.IO.Directory]::Exists($directory) -and -not [System.IO.File]::Exists($directory)) {
            $directory = [System.IO.Path]::GetDirectoryName($directory)
        }
        if (-not $directory) {
            $reason = 'The directory does not exist.'
        }
        elseif ([System.IO.File]::Exists($directory)) {
            $reason = "'$directory' is a file, not a directory."
        }
        else {
            try {
                $probePath = [System.IO.Path]::Combine($directory, [System.IO.Path]::GetFileName($fullPath) + '.tmp-' + [guid]::NewGuid().ToString('N'))
                [System.IO.FileStream]::new($probePath, 'CreateNew', 'Write', 'None', 4096, [System.IO.FileOptions]::DeleteOnClose).Dispose()
                if ($fileExists -and $IsWindows) {
                    # Windows cannot replace a read-only file or one that
                    # another program holds open.
                    [System.IO.FileStream]::new($fullPath, 'Open', 'Write', 'ReadWrite, Delete').Dispose()
                }
            }
            catch {
                $reason = $_.Exception.GetBaseException().Message
            }
        }
    }
    if ($reason) {
        throw [System.IO.IOException]::new("The snapshot cannot be written to '$fullPath'. $reason")
    }
    return $fileExists
}

function Write-TenantSnapshotFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [object] $Snapshot,

        [Parameter(Mandatory)]
        [string] $Path,

        [ValidateRange(1, 1073741824)]
        [long] $MaxOutputBytes = $script:DefaultSnapshotOutputMaxBytes
    )

    $fullPath = Resolve-SnapshotFileSystemPath -Path $Path
    $directory = [System.IO.Path]::GetDirectoryName($fullPath)
    $json = ConvertTo-CanonicalJson -InputObject $Snapshot
    $serializedBytes = [long] $script:Utf8NoBom.GetByteCount($json) +
        [long] $script:Utf8NoBom.GetByteCount([Environment]::NewLine)
    if ($serializedBytes -gt $MaxOutputBytes) {
        throw [System.InvalidOperationException]::new("Canonical snapshot exceeds the $MaxOutputBytes-byte output limit. No file was written.")
    }
    Initialize-SnapshotOutputDirectory -Directory $directory
    $temporaryPath = $fullPath + '.tmp-' + [guid]::NewGuid().ToString('N')
    $privateUnixFileMode = [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite
    $directorySyncHandle = $null
    if (-not $IsWindows) {
        # Hold the descriptor across publication so the success-path fsync is
        # tied to the directory in which the temporary file was created.
        $directorySyncHandle = Open-SnapshotDirectorySyncHandle -Directory $directory
    }
    try {
        $options = [System.IO.FileStreamOptions]::new()
        $options.Access = [System.IO.FileAccess]::Write
        $options.Mode = [System.IO.FileMode]::CreateNew
        $options.Share = [System.IO.FileShare]::None
        if (-not $IsWindows) {
            # Create the temporary inode as private from the outset. A later
            # chmod alone would leave tenant data exposed through the process
            # umask between creation and permission hardening.
            $options.UnixCreateMode = $privateUnixFileMode
        }

        $bytes = $script:Utf8NoBom.GetBytes($json + [Environment]::NewLine)
        $stream = [System.IO.File]::Open($temporaryPath, $options)
        try {
            $stream.Write($bytes, 0, $bytes.Length)
            if (-not $IsWindows) {
                # UnixCreateMode is subject to the process umask. Normalize the
                # exact mode before Flush(true), so file data and inode metadata
                # are both stable before the atomic publication step.
                [System.IO.File]::SetUnixFileMode($temporaryPath, $privateUnixFileMode)
                $temporaryMode = [System.IO.File]::GetUnixFileMode($temporaryPath)
                if ($temporaryMode -ne $privateUnixFileMode) {
                    throw [System.UnauthorizedAccessException]::new("Temporary snapshot file mode verification failed. Expected 0600 but found $temporaryMode.")
                }
            }
            # Common success boundary: on Windows and POSIX, close alone is not
            # sufficient. Flush(true) asks the OS to persist file data/metadata.
            $stream.Flush($true)
        }
        finally {
            $stream.Dispose()
        }

        $roundTrip = ConvertFrom-VerbatimJson -Json ([System.IO.File]::ReadAllText($temporaryPath))
        [void] (Assert-TenantSnapshotStructure -Snapshot $roundTrip)
        $expectedHash = [string] (Get-RecordPropertyValue -InputObject $roundTrip -Name 'contentHash')
        $actualHash = Get-TenantSnapshotContentHash -Snapshot $roundTrip
        if (-not [string]::Equals($expectedHash, $actualHash, [System.StringComparison]::Ordinal)) {
            throw [System.InvalidOperationException]::new("Post-write content hash verification failed. Expected $expectedHash but calculated $actualHash.")
        }
        [System.IO.File]::Move($temporaryPath, $fullPath, $true)
        if (-not $IsWindows) {
            # The rename publishes the already-flushed private inode atomically.
            # Verify without mutating it again, then make the namespace update
            # durable before the function is allowed to report success.
            $finalMode = [System.IO.File]::GetUnixFileMode($fullPath)
            if ($finalMode -ne $privateUnixFileMode) {
                throw [System.UnauthorizedAccessException]::new("Final snapshot file mode verification failed. Expected 0600 but found $finalMode.")
            }
            Sync-SnapshotDirectoryEntry -Handle $directorySyncHandle -Directory $directory
        }
    }
    finally {
        if ([System.IO.File]::Exists($temporaryPath)) {
            [System.IO.File]::Delete($temporaryPath)
        }
        if ($null -ne $directorySyncHandle) {
            $directorySyncHandle.Dispose()
        }
    }
    return $fullPath
}

function Get-SnapshotImportLimitWarning {
    <#
    .SYNOPSIS
    Returns a warning if the application cannot import a written snapshot, or
    may not be able to save it, and nothing otherwise.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string] $Path,

        [Parameter(Mandatory)]
        [ValidateRange(0, 2147483647)]
        [int] $PrincipalCount,

        [ValidateRange(1, 1073741824)]
        [long] $MaxBytes = $script:ApplicationImportMaxBytes,

        [ValidateRange(1, 1073741824)]
        [long] $MaxValues = $script:ApplicationImportMaxValues,

        [ValidateRange(1, 2147483647)]
        [int] $MaxPrincipals = $script:ApplicationProjectMaxPrincipals
    )

    # The file is canonical JSON without whitespace. Without its strings, every
    # comma and every non-empty container stands for exactly one more value.
    $structure = [regex]::Replace([System.IO.File]::ReadAllText($Path).TrimEnd(), '"[^"\\]*(?:\\.[^"\\]*)*"', 's')
    $values = 1L + [regex]::Count($structure, ',') + [regex]::Count($structure, '[\[{](?![\]}])')
    $usage = @(
        [pscustomobject]@{ Label = 'bytes'; Count = [System.IO.FileInfo]::new($Path).Length; Limit = $MaxBytes }
        [pscustomobject]@{ Label = 'data values'; Count = $values; Limit = $MaxValues }
        [pscustomobject]@{ Label = 'assignment targets and group members'; Count = [long] $PrincipalCount; Limit = [long] $MaxPrincipals }
    )
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    $format = { param($entry) [string]::Format($culture, '{0:N0} {1} (limit {2:N0})', $entry.Count, $entry.Label, $entry.Limit) }
    $advice = 'Group members usually need the most space: -AnalysisProfile Core leaves them out; add -IncludeEntraRoles and -IncludePim if you need this data.'
    $exceeded = @($usage | Where-Object { $_.Count -gt $_.Limit } | ForEach-Object { & $format $_ })
    if ($exceeded.Count -gt 0) {
        return "The application cannot import this file, it is too large: $($exceeded -join ', '). $advice"
    }
    # A saved project holds more than the snapshot, so it reaches the limits first.
    $close = @($usage | Where-Object { $_.Count -gt 0.75 * $_.Limit } | ForEach-Object { & $format $_ })
    if ($close.Count -gt 0) {
        return "This file is close to the import limits of the application, so saving the imported project may fail: $($close -join ', '). $advice"
    }
}

Export-ModuleMember -Function @(
    'Add-GraphResultToSource',
    'Add-SnapshotSourceError',
    'Assert-SnapshotExportBudgetTime',
    'Assert-SnapshotOutputPath',
    'Assert-SnapshotPersonalDataMinimized',
    'Assert-TenantSnapshotStructure',
    'Complete-SnapshotSource',
    'ConvertFrom-VerbatimJson',
    'ConvertTo-CanonicalJson',
    'ConvertTo-MdeDeviceGroupObservations',
    'ConvertTo-NormalizedDefenderRoleDefinition',
    'ConvertTo-PortalDeviceGroupPayload',
    'ConvertTo-SnapshotDirectoryObject',
    'Get-RecordPropertyValue',
    'Get-SnapshotGraphDelegatedScopes',
    'Get-SnapshotGraphDeviceCodeToken',
    'Get-SnapshotGraphEndpoint',
    'Get-SnapshotIdentityEndpoint',
    'Get-SnapshotImportLimitWarning',
    'Get-SnapshotMdeDeviceCodeToken',
    'Get-SnapshotMgGraphSession',
    'Get-TenantSnapshotContentHash',
    'Invoke-GraphCollection',
    'Merge-GraphPages',
    'New-EmptySnapshotData',
    'New-GraphRequestInvoker',
    'New-MdeRequestInvoker',
    'New-SnapshotEntity',
    'New-SnapshotExportBudget',
    'New-SnapshotSource',
    'New-TenantSnapshotEnvelope',
    'Protect-SnapshotPersonalData',
    'Read-BoundedDeviceGroupCsv',
    'Write-TenantSnapshotFile'
)

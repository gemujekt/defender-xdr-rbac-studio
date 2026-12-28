#requires -Version 7.4

BeforeDiscovery {
    # InModuleScope resolves its module during discovery, which runs before any
    # BeforeAll. A fresh -NoProfile session therefore needs the import here too.
    Import-Module (Join-Path ([System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))) 'src/powershell/DefenderRbacSnapshot.psm1') -Force
}

BeforeAll {
    $repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
    Import-Module (Join-Path $repoRoot 'src/powershell/DefenderRbacSnapshot.psm1') -Force

    if (-not ('ObservedReadStream' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

public sealed class ObservedReadStream : MemoryStream
{
    public long TotalBytesRead { get; private set; }

    public ObservedReadStream(byte[] bytes) : base(bytes, false) { }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        int read = base.Read(buffer, offset, count);
        TotalBytesRead += read;
        return Task.FromResult(read);
    }

    protected override void Dispose(bool disposing)
    {
        // Tests inspect TotalBytesRead after HttpResponseMessage disposal.
    }
}

public sealed class ChunkedStreamContent : HttpContent
{
    private readonly Stream source;

    public ChunkedStreamContent(Stream source)
    {
        this.source = source;
    }

    protected override Task SerializeToStreamAsync(Stream target, TransportContext context)
    {
        return source.CopyToAsync(target);
    }

    protected override bool TryComputeLength(out long length)
    {
        length = 0;
        return false;
    }

    protected override Task<Stream> CreateContentReadStreamAsync()
    {
        return Task.FromResult(source);
    }
}
'@
    }

    function Read-Fixture {
        param([Parameter(Mandatory)][string] $RelativePath)
        $json = [System.IO.File]::ReadAllText((Join-Path $repoRoot $RelativePath))
        # Timestamps must stay verbatim strings: an implicit DateTime conversion
        # would break RFC-8785 canonicalization and every hash vector.
        return ConvertFrom-VerbatimJson -Json $json
    }

    function Invoke-ExporterSaltProbe {
        param(
            [Parameter(Mandatory)]
            [byte[]] $Salt,

            [switch] $MinimizePersonalData
        )

        $exporterPath = (Join-Path $repoRoot 'Export-DefenderRbacSnapshot.ps1').Replace("'", "''")
        $saltLiteral = $Salt -join ','
        $minimizeStatement = if ($MinimizePersonalData) {
            '$parameters.MinimizePersonalData = $true'
        }
        else {
            ''
        }
        $childScript = @"
`$ErrorActionPreference = 'Stop'
`$parameters = @{
    TenantId = [guid]'11111111-1111-4111-8111-111111111111'
    AnalysisProfile = 'Core'
    WhatIfPermissions = `$true
    PseudonymizationSalt = [byte[]]@($saltLiteral)
}
$minimizeStatement
& '$exporterPath' @parameters
"@
        $encodedCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childScript))
        $pwshPath = (Get-Process -Id $PID).Path
        $output = & $pwshPath -NoLogo -NoProfile -NonInteractive -EncodedCommand $encodedCommand 2>&1
        return [pscustomobject]@{
            ExitCode = $LASTEXITCODE
            Output = @($output) -join [Environment]::NewLine
        }
    }
}

Describe 'Exporter pseudonymization-salt contract' {
    It 'rejects a salt unless personal-data minimization is enabled' {
        $result = Invoke-ExporterSaltProbe -Salt ([byte[]] (0..15))

        $result.ExitCode | Should -Be 1
        $result.Output | Should -Match '-PseudonymizationSalt may only be used together with -MinimizePersonalData'
    }

    It 'rejects a 15-byte salt at the exporter boundary' {
        $result = Invoke-ExporterSaltProbe -Salt ([byte[]] (0..14)) -MinimizePersonalData

        $result.ExitCode | Should -Be 1
        $result.Output | Should -Match 'Pseudonymization salt must contain at least 16 bytes'
    }

    It 'accepts exactly 16 bytes at the salt gate before authentication' {
        $result = Invoke-ExporterSaltProbe -Salt ([byte[]] (0..15)) -MinimizePersonalData

        $result.ExitCode | Should -Be 1
        $result.Output | Should -Not -Match 'Pseudonymization salt must contain at least 16 bytes'
        $result.Output | Should -Match 'Microsoft Graph authentication is required'
    }

    It 'creates reproducible HMAC pseudonyms per salt without cross-salt correlation' {
        $input = [ordered]@{ userPrincipalName = 'ada.analyst@contoso.example' }
        $saltA = [byte[]] (0..31)
        $saltB = [byte[]] (1..32)

        $first = Protect-SnapshotPersonalData -InputObject $input -PseudonymizationSalt $saltA
        $repeat = Protect-SnapshotPersonalData -InputObject $input -PseudonymizationSalt $saltA
        $other = Protect-SnapshotPersonalData -InputObject $input -PseudonymizationSalt $saltB

        $first.userPrincipalName | Should -Match '^person-[a-f0-9]{24}$'
        $repeat.userPrincipalName | Should -BeExactly $first.userPrincipalName
        $other.userPrincipalName | Should -Not -BeExactly $first.userPrincipalName
    }
}

Describe 'RFC 8785 content hashing' {
    It 'matches the hash vector verified by the app runtime' {
        $snapshot = Read-Fixture 'fixtures/tenant-snapshots/valid/complete-canonical.json'
        Get-TenantSnapshotContentHash -Snapshot $snapshot |
            Should -BeExactly 'sha256:20ad290a08a72267c4b852af850e7bfbcf04ee3b27be3000ebe31edb71a32afe'
    }

    It 'is independent of object property insertion order' {
        $left = [ordered]@{ z = 0; nested = [ordered]@{ b = 2; a = 1 }; a = 0 }
        $right = [ordered]@{ a = 0; nested = [ordered]@{ a = 1; b = 2 }; z = 0 }
        ConvertTo-CanonicalJson $left | Should -BeExactly (ConvertTo-CanonicalJson $right)
    }

    It 'uses ECMAScript number notation at the RFC 8785 boundaries' {
        $value = [ordered]@{
            a = 1e-7
            b = 1e-6
            c = 1e20
            d = 1e21
            e = 333333333.3333333
            f = 4.5
            g = -0.0
        }
        ConvertTo-CanonicalJson $value | Should -BeExactly '{"a":1e-7,"b":0.000001,"c":100000000000000000000,"d":1e+21,"e":333333333.3333333,"f":4.5,"g":0}'
    }

    It 'excludes contentHash but covers all other content' {
        $snapshot = Read-Fixture 'fixtures/tenant-snapshots/valid/complete-canonical.json'
        $original = Get-TenantSnapshotContentHash -Snapshot $snapshot
        $snapshot.contentHash = 'sha256:' + ('9' * 64)
        Get-TenantSnapshotContentHash -Snapshot $snapshot | Should -BeExactly $original
        $snapshot.tenant.displayName = 'Changed tenant'
        Get-TenantSnapshotContentHash -Snapshot $snapshot | Should -Not -BeExactly $original
    }
}

Describe 'Snapshot envelope and entity contract' {
    It 'builds the exact wrapper shape without dropping unknown payload fields' {
        $captured = [datetime]'2026-07-22T08:00:00Z'
        $payload = [ordered]@{ id = 'role-1'; displayName = 'Role'; futureProviderField = 'retained' }
        $wrapped = New-SnapshotEntity -SourceId 'role-1' -SourceKind graph-defender -CapturedAt $captured -Payload $payload
        @($wrapped.Keys) | Should -Be @('sourceId', 'sourceKind', 'capturedAt', 'rawRef', 'payload')
        $wrapped.payload.futureProviderField | Should -BeExactly 'retained'
        $wrapped.rawRef | Should -BeNullOrEmpty
    }

    It 'creates a complete empty-tenant snapshot with every collection present' {
        $now = [datetime]'2026-07-22T08:00:00Z'
        $defender = New-SnapshotSource -Id defender-rbac -Kind graph-defender -Collections @(
            'defenderRoleDefinitions', 'defenderRoleAssignments', 'defenderCustomAppScopes'
        ) -ApiVersion beta -Endpoint /roleManagement/defender -StartedAt $now
        $defender.pages = 3
        Complete-SnapshotSource -Source $defender -CompletedAt $now | Out-Null
        $entra = New-SnapshotSource -Id entra-directory -Kind graph-entra -Collections principals -ApiVersion v1.0 -Endpoint /directoryObjects/getByIds -StartedAt $now
        $entra.pages = 1
        Complete-SnapshotSource -Source $entra -CompletedAt $now | Out-Null

        $snapshot = New-TenantSnapshotEnvelope `
            -TenantId '11111111-1111-4111-8111-111111111111' `
            -TenantDisplayName 'Empty fixture tenant' `
            -Sources @($defender, $entra) `
            -Data (New-EmptySnapshotData) `
            -CapturedAt $now `
            -PublishedAt $now `
            -SnapshotId 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'

        $snapshot.status | Should -BeExactly complete
        $snapshot.requiredCollections | Should -Be @(
            'defenderRoleDefinitions', 'defenderRoleAssignments', 'defenderCustomAppScopes', 'principals'
        )
        @($snapshot.data.Keys).Count | Should -Be 11
        foreach ($collection in $snapshot.data.Keys) {
            @($snapshot.data[$collection]).Count | Should -Be 0
        }
        $snapshot.contentHash | Should -Match '^sha256:[a-f0-9]{64}$'
    }

    It 'turns any source error into partial status' {
        $now = [datetime]'2026-07-22T08:00:00Z'
        $source = New-SnapshotSource -Id defender-rbac -Kind graph-defender -Collections defenderRoleDefinitions -ApiVersion beta -Endpoint /roleManagement/defender/roleDefinitions -StartedAt $now
        $source.pages = 1
        Add-SnapshotSourceError -Source $source -Code graph.partial -Message 'fixture failure' | Out-Null
        Complete-SnapshotSource -Source $source -CompletedAt $now | Out-Null
        $snapshot = New-TenantSnapshotEnvelope -TenantId '11111111-1111-4111-8111-111111111111' -TenantDisplayName Fixture -Sources @($source) -Data (New-EmptySnapshotData) -CapturedAt $now -PublishedAt $now
        $snapshot.status | Should -BeExactly partial
        $snapshot.sources[0].errors[0].code | Should -BeExactly graph.partial
    }

    It 'normalizes repeated and empty Defender resource actions without mutating the Graph payload' {
        $payload = [ordered]@{
            id = 'role-duplicate-actions'
            displayName = 'Duplicate actions'
            futureProviderField = 'retained'
            rolePermissions = @([ordered]@{
                    allowedResourceActions = @('microsoft.xdr/read', 'MICROSOFT.XDR/READ', '  ')
                    excludedResourceActions = @('microsoft.xdr/excluded', 'microsoft.xdr/excluded')
                    futurePermissionField = 'retained'
                })
        }
        $normalized = ConvertTo-NormalizedDefenderRoleDefinition -Payload $payload

        @($normalized.rolePermissions[0].allowedResourceActions) | Should -Be @('microsoft.xdr/read')
        @($normalized.rolePermissions[0].excludedResourceActions) | Should -Be @('microsoft.xdr/excluded')
        @($normalized._defenderRbacCollector.repairs).Count | Should -Be 3
        @($normalized._defenderRbacCollector.repairs.code) | Should -Be @(
            'duplicate-set-value-removed', 'empty-set-value-removed', 'duplicate-set-value-removed'
        )
        $normalized.futureProviderField | Should -BeExactly retained
        $normalized.rolePermissions[0].futurePermissionField | Should -BeExactly retained
        @($payload.rolePermissions[0].allowedResourceActions).Count | Should -Be 3
        $payload.PSObject.Properties['_defenderRbacCollector'] | Should -BeNullOrEmpty
    }
}

Describe 'Paging, duplicates and throttling' {
    It 'merges pages, drops a repeated stable id and accepts empty pages' {
        $first = Read-Fixture 'fixtures/graph/defender-role-definitions-page-1.json'
        $second = Read-Fixture 'fixtures/graph/defender-role-definitions-page-2.json'
        $empty = Read-Fixture 'fixtures/graph/defender-custom-app-scopes.json'
        $merged = Merge-GraphPages -Pages @($first, $second, $empty)
        @($merged.Items).Count | Should -Be 2
        @($merged.DuplicateIds) | Should -Be @('22222222-2222-4222-8222-222222222222')
        $merged.Items[0].futureProviderField | Should -BeNullOrEmpty
        $merged.Items[0].rolePermissions[0].futureProviderField | Should -BeExactly retained
    }

    It 'reports a repeated ID except where only the ID counts' {
        $result = [pscustomobject]@{ Pages = 2; Retries = 0; RequestIds = @('r1'); DuplicateIds = @('a') }
        $source = New-SnapshotSource -Id 's' -Kind 'graph-groups' -Collections @('principals') -ApiVersion 'v1.0' -Endpoint '/groups' -StartedAt ([datetime]::UtcNow)
        Add-GraphResultToSource -Source $source -Result $result -CollectionName 'groupMemberships' -IgnoreDuplicateIds
        $source.pages | Should -Be 2
        @($source.errors).Count | Should -Be 0
        Add-GraphResultToSource -Source $source -Result $result -CollectionName 'defenderRoleAssignments'
        @($source.errors.code) | Should -Be @('graph.duplicate-id')
    }

    It 'honors Retry-After and succeeds after bounded 429 retries' {
        $script:attempt = 0
        $request = {
            param($method, $uri, $body)
            $script:attempt += 1
            if ($script:attempt -lt 3) {
                return [pscustomobject]@{
                    StatusCode = 429
                    Headers = @{ 'Retry-After' = '1'; 'request-id' = "retry-$script:attempt" }
                    Body = @{ error = @{ code = 'TooManyRequests' } }
                }
            }
            return [pscustomobject]@{
                StatusCode = 200
                Headers = @{ 'request-id' = 'success-3' }
                Body = @{ value = @(@{ id = 'role-1' }) }
            }
        }
        $result = Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -RequestInvoker $request -Sleeper { param($seconds) }
        $result.Retries | Should -Be 2
        $result.Pages | Should -Be 1
        $result.Items[0].id | Should -BeExactly role-1
        @($result.RequestIds).Count | Should -Be 3
    }

    It 'follows the transitive-members nextLink and retains the member payload' {
        $first = Read-Fixture 'fixtures/graph/group-transitive-members-page-1.json'
        $second = Read-Fixture 'fixtures/graph/group-transitive-members-page-2.json'
        $script:requestedUris = [System.Collections.Generic.List[string]]::new()
        $request = {
            param($method, $uri, $body)
            $script:requestedUris.Add($uri.AbsoluteUri)
            $responseBody = if ($script:requestedUris.Count -eq 1) { $first } else { $second }
            return [pscustomobject]@{
                StatusCode = 200
                Headers = @{ 'request-id' = "group-page-$($script:requestedUris.Count)" }
                Body = $responseBody
            }
        }

        $result = Invoke-GraphCollection `
            -Uri 'https://graph.microsoft.com/v1.0/groups/44444444-4444-4444-8444-444444444444/transitiveMembers' `
            -RequestInvoker $request

        $result.Pages | Should -Be 2
        @($result.Items).Count | Should -Be 3
        $result.Items[0].id | Should -BeExactly '55555555-5555-4555-8555-555555555555'
        @($script:requestedUris).Count | Should -Be 2
        $script:requestedUris[1] | Should -BeExactly $first.'@odata.nextLink'
        @($result.RequestIds).Count | Should -Be 2
    }

    It 'allows pagination state while preserving the initial stable query' {
        $initialUri = 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?$expand=roleDefinition'
        $dispatchCount = [ref] 0
        $request = {
            param($method, $uri, $body)
            $dispatchCount.Value += 1
            if ($dispatchCount.Value -eq 1) {
                return [pscustomobject]@{
                    StatusCode = 200
                    Headers = @{}
                    Body = [ordered]@{
                        value = @()
                        '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments?$expand=roleDefinition&$skiptoken=2'
                    }
                }
            }
            return [pscustomobject]@{ StatusCode = 200; Headers = @{}; Body = @{ value = @() } }
        }.GetNewClosure()

        $result = Invoke-GraphCollection -Uri $initialUri -RequestInvoker $request
        $result.Pages | Should -Be 2
        $dispatchCount.Value | Should -Be 2
    }

    It 'aborts a persistent 429 loop after the configured number of retries' {
        $script:attempt = 0
        $request = {
            param($method, $uri, $body)
            $script:attempt += 1
            return [pscustomobject]@{
                StatusCode = 429
                Headers = @{ 'Retry-After' = '1' }
                Body = @{ error = @{ code = 'TooManyRequests' } }
            }
        }
        {
            Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -MaxRetries 2 -RequestInvoker $request -Sleeper { param($seconds) }
        } | Should -Throw '*after 3 attempts*'
        $script:attempt | Should -Be 3
    }

    It 'reports an expired token as a fatal authentication error' {
        $request = {
            param($method, $uri, $body)
            return [pscustomobject]@{
                StatusCode = 401
                Headers = @{}
                Body = @{ error = @{ code = 'InvalidAuthenticationToken' } }
            }
        }
        {
            Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -RequestInvoker $request
        } | Should -Throw '*token is expired or invalid*'
    }

    It 'rejects adversarial nextLinks before a second request is dispatched' {
        $initialUri = 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions'
        $maliciousLinks = @(
            'http://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions?$skiptoken=2',
            'https://attacker.example/beta/roleManagement/defender/roleDefinitions?$skiptoken=2',
            'https://graph.microsoft.com.attacker.example/beta/roleManagement/defender/roleDefinitions?$skiptoken=2',
            'https://user:password@graph.microsoft.com/beta/roleManagement/defender/roleDefinitions?$skiptoken=2',
            'https://graph.microsoft.com:443/beta/roleManagement/defender/roleDefinitions?$skiptoken=2',
            'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions?$skiptoken=2#fragment',
            'https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions?$skiptoken=2',
            'https://graph.microsoft.com/beta/roleManagement/defender/roleAssignments?$skiptoken=2',
            'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions?access_token=secret',
            'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions?access-token=secret',
            'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions?tenant-id=11111111-1111-4111-8111-111111111111',
            'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions?$filter=isBuiltIn%20eq%20true',
            'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions?$skiptoken=1&$skiptoken=2',
            'https://graph.microsoft.com/beta/roleManagement/defender/customAppScopes/../roleDefinitions?$skiptoken=2',
            'https://graph.microsoft.com/beta/roleManagement/defender/%72oleDefinitions?$skiptoken=2',
            'https://graph.microsoft.com/beta//roleManagement/defender/roleDefinitions?$skiptoken=2',
            '/beta/roleManagement/defender/roleDefinitions?$skiptoken=2'
        )

        foreach ($maliciousLink in $maliciousLinks) {
            $dispatchCount = [ref] 0
            $capturedLink = $maliciousLink
            $request = {
                param($method, $uri, $body)
                $dispatchCount.Value += 1
                return [pscustomobject]@{
                    StatusCode = 200
                    Headers = @{}
                    Body = [ordered]@{ value = @(); '@odata.nextLink' = $capturedLink }
                }
            }.GetNewClosure()

            { Invoke-GraphCollection -Uri $initialUri -RequestInvoker $request } | Should -Throw
            $dispatchCount.Value | Should -Be 1
        }
    }

    It 'rejects a non-string nextLink before another request is dispatched' {
        $dispatchCount = [ref] 0
        $request = {
            param($method, $uri, $body)
            $dispatchCount.Value += 1
            return [pscustomobject]@{
                StatusCode = 200
                Headers = @{}
                Body = [ordered]@{ value = @(); '@odata.nextLink' = 42 }
            }
        }.GetNewClosure()

        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -RequestInvoker $request } |
            Should -Throw '*non-empty absolute URI string*'
        $dispatchCount.Value | Should -Be 1
    }

    It 'rejects a disallowed initial endpoint without dispatching it' {
        $dispatchCount = [ref] 0
        $request = {
            param($method, $uri, $body)
            $dispatchCount.Value += 1
            throw 'must not be dispatched'
        }.GetNewClosure()

        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/users' -RequestInvoker $request } |
            Should -Throw '*outside the collector allowlist*'
        $dispatchCount.Value | Should -Be 0
    }

    It 'detects pagination cycles without repeating a request' {
        $initialUri = 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions'
        $dispatchCount = [ref] 0
        $request = {
            param($method, $uri, $body)
            $dispatchCount.Value += 1
            return [pscustomobject]@{
                StatusCode = 200
                Headers = @{}
                Body = [ordered]@{ value = @(); '@odata.nextLink' = $initialUri }
            }
        }.GetNewClosure()

        { Invoke-GraphCollection -Uri $initialUri -RequestInvoker $request } | Should -Throw '*Pagination cycle detected*'
        $dispatchCount.Value | Should -Be 1
    }

    It 'enforces the configured page limit before dispatching an excess page' {
        $dispatchCount = [ref] 0
        $request = {
            param($method, $uri, $body)
            $dispatchCount.Value += 1
            $nextLink = "https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions?`$skiptoken=$($dispatchCount.Value + 1)"
            return [pscustomobject]@{
                StatusCode = 200
                Headers = @{}
                Body = [ordered]@{ value = @(); '@odata.nextLink' = $nextLink }
            }
        }.GetNewClosure()

        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -MaxPages 2 -RequestInvoker $request } |
            Should -Throw '*2-page limit*'
        $dispatchCount.Value | Should -Be 2
    }

    It 'counts every response against the total transfer-byte budget' {
        $dispatchCount = [ref] 0
        $request = {
            param($method, $uri, $body)
            $dispatchCount.Value += 1
            $responseBody = [ordered]@{ value = @() }
            if ($dispatchCount.Value -eq 1) {
                $responseBody['@odata.nextLink'] = 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions?$skiptoken=2'
            }
            return [pscustomobject]@{
                StatusCode = 200
                Headers = @{}
                Body = $responseBody
                ContentLengthBytes = 60
            }
        }.GetNewClosure()

        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -MaxTotalBytes 100 -RequestInvoker $request } |
            Should -Throw '*100-byte transfer limit*'
        $dispatchCount.Value | Should -Be 2
    }

    It 'enforces the collection time budget after a slow request returns' {
        $times = [System.Collections.Generic.Queue[DateTimeOffset]]::new()
        $startedAt = [DateTimeOffset]::Parse('2026-08-09T10:00:00Z')
        $times.Enqueue($startedAt)
        $times.Enqueue($startedAt)
        $times.Enqueue($startedAt)
        $times.Enqueue($startedAt.AddSeconds(3))
        $clock = { $times.Dequeue() }.GetNewClosure()
        $dispatchCount = [ref] 0
        $request = {
            param($method, $uri, $body)
            $dispatchCount.Value += 1
            return [pscustomobject]@{ StatusCode = 200; Headers = @{}; Body = @{ value = @() } }
        }.GetNewClosure()

        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -MaxElapsedSeconds 2 -Clock $clock -RequestInvoker $request } |
            Should -Throw '*during a request*'
        $dispatchCount.Value | Should -Be 1
    }

    It 'rejects a successful response without a value array' {
        $request = {
            param($method, $uri, $body)
            return [pscustomobject]@{
                StatusCode = 200
                Headers = @{}
                Body = [ordered]@{ unexpected = @() }
            }
        }

        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -RequestInvoker $request } |
            Should -Throw '*JSON object with a value array*'
    }

    It 'rejects a redirect response as a fatal transport boundary' {
        $dispatchCount = [ref] 0
        $request = {
            param($method, $uri, $body)
            $dispatchCount.Value += 1
            return [pscustomobject]@{
                StatusCode = 302
                Headers = @{ Location = 'https://attacker.example/capture' }
                Body = @{ value = @() }
            }
        }.GetNewClosure()

        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -RequestInvoker $request } |
            Should -Throw '*redirect response was rejected*'
        $dispatchCount.Value | Should -Be 1
    }

    It 'treats only the fixed initial MDE machines 404 as an authoritative empty collection' {
        $mde404 = {
            param($method, $uri, $body, $remainingExportSeconds)
            return [pscustomobject]@{ StatusCode = 404; Headers = @{}; Body = $null; ContentLengthBytes = 0 }
        }

        $result = Invoke-GraphCollection -Uri 'https://api.security.microsoft.com/api/machines' -RequestInvoker $mde404
        @($result.Items).Count | Should -Be 0
        $result.Pages | Should -Be 1
        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/organization' -RequestInvoker $mde404 } |
            Should -Throw '*HTTP 404*'
    }

    It 'redacts nextLink query state and raw error bodies from HTTP exceptions' {
        $requestCount = [ref] 0
        $request = {
            param($method, $uri, $body, $remainingExportSeconds)
            $requestCount.Value += 1
            if ($requestCount.Value -eq 1) {
                return [pscustomobject]@{
                    StatusCode = 200
                    Headers = @{}
                    Body = [ordered]@{
                        value = @()
                        '@odata.nextLink' = 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions?$skiptoken=SECRET-PAGING-TOKEN'
                    }
                    ContentLengthBytes = 20
                }
            }
            return [pscustomobject]@{
                StatusCode = 500
                Headers = @{}
                Body = [ordered]@{ error = [ordered]@{ code = 'InternalError'; message = 'RAW-BODY-SECRET' } }
                ContentLengthBytes = 30
            }
        }.GetNewClosure()
        $diagnostic = $null
        $exceptionData = $null

        try {
            Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -RequestInvoker $request
        }
        catch {
            $diagnostic = $_.Exception.ToString()
            $exceptionData = @($_.Exception.Data.Values) -join ' '
        }

        $diagnostic | Should -Match 'HTTP 500'
        $diagnostic | Should -Not -Match 'SECRET-PAGING-TOKEN|RAW-BODY-SECRET|skiptoken'
        $exceptionData | Should -Not -Match 'SECRET-PAGING-TOKEN|RAW-BODY-SECRET|skiptoken'
    }

    It 'redacts continuation state from pagination boundary Exception.Data' {
        $request = {
            param($method, $uri, $body, $remainingExportSeconds)
            return [pscustomobject]@{
                StatusCode = 200
                Headers = @{}
                Body = [ordered]@{
                    value = @()
                    '@odata.nextLink' = 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions?$skiptoken=SECRET-CYCLE-TOKEN'
                }
                ContentLengthBytes = 20
            }
        }
        $exceptionData = $null

        try {
            Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -RequestInvoker $request
        }
        catch {
            $exceptionData = @($_.Exception.Data.Values) -join ' '
        }

        $exceptionData | Should -Match 'pagination-cycle'
        $exceptionData | Should -Not -Match 'SECRET-CYCLE-TOKEN|skiptoken'
    }
}

Describe 'Microsoft identity device-code authentication' {
    InModuleScope DefenderRbacSnapshot {
        It 'maps every supported Graph cloud to its documented identity authority' {
            Get-SnapshotIdentityEndpoint -Environment Global | Should -BeExactly 'https://login.microsoftonline.com'
            Get-SnapshotIdentityEndpoint -Environment USGov | Should -BeExactly 'https://login.microsoftonline.us'
            Get-SnapshotIdentityEndpoint -Environment USGovDoD | Should -BeExactly 'https://login.microsoftonline.us'
            Get-SnapshotIdentityEndpoint -Environment China | Should -BeExactly 'https://login.chinacloudapi.cn'
            { Get-SnapshotIdentityEndpoint -Environment UnknownCloud } | Should -Throw '*not supported*'
        }

        It 'qualifies only the fixed delegated scopes for the selected sovereign Graph origin' {
            $scopes = Get-SnapshotGraphDelegatedScopes `
                -GraphEndpoint 'https://graph.microsoft.us' `
                -RequiredScopes @('RoleManagement.Read.Defender', 'Directory.Read.All', 'RoleManagement.Read.Defender')

            @($scopes) | Should -Be @(
                'https://graph.microsoft.us/RoleManagement.Read.Defender',
                'https://graph.microsoft.us/Directory.Read.All'
            )
            { Get-SnapshotGraphDelegatedScopes -GraphEndpoint 'https://graph.microsoft.us' -RequiredScopes 'User.ReadWrite.All' } |
                Should -Throw '*outside the collector delegated-scope allowlist*'
        }

        It 'rejects scope URIs with user information or an explicit port' {
            {
                Assert-SnapshotTokenScopes `
                    -ReturnedScope 'https://operator@graph.microsoft.com/Directory.Read.All' `
                    -GraphEndpoint 'https://graph.microsoft.com' `
                    -RequiredScopes @('Directory.Read.All')
            } | Should -Throw '*different resource or cloud*'

            {
                Assert-SnapshotTokenScopes `
                    -ReturnedScope 'https://graph.microsoft.com:444/Directory.Read.All' `
                    -GraphEndpoint 'https://graph.microsoft.com' `
                    -RequiredScopes @('Directory.Read.All')
            } | Should -Throw '*different resource or cloud*'
        }

        It 'completes a bounded pending device flow without a module, secret or refresh-token contract' {
            $tenantId = [guid]'11111111-1111-4111-8111-111111111111'
            $clientId = [guid]'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
            $pollCount = [ref] 0
            $requests = [System.Collections.Generic.List[object]]::new()
            $promptCapture = [ref] $null
            $promptWriter = { param($prompt) $promptCapture.Value = $prompt }.GetNewClosure()
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $form = $request.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                $requests.Add([pscustomobject]@{
                        Uri = $request.RequestUri.AbsoluteUri
                        Form = $form
                        Authorization = $request.Headers.Authorization
                        CompletionOption = $completionOption
                    })
                if ($request.RequestUri.AbsolutePath.EndsWith('/devicecode', [System.StringComparison]::Ordinal)) {
                    $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                    $response.Content = [System.Net.Http.StringContent]::new(
                        '{"device_code":"private-device-code","user_code":"ABCD-EFGH","verification_uri":"https://microsoft.com/devicelogin","expires_in":900,"interval":5,"message":"must not be rendered"}',
                        [System.Text.Encoding]::UTF8,
                        'application/json'
                    )
                    return $response
                }
                $pollCount.Value += 1
                if ($pollCount.Value -eq 1) {
                    $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::BadRequest)
                    $response.Content = [System.Net.Http.StringContent]::new('{"error":"authorization_pending","error_description":"opaque server detail"}', [System.Text.Encoding]::UTF8, 'application/json')
                    return $response
                }
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                $response.Content = [System.Net.Http.StringContent]::new(
                    '{"token_type":"Bearer","scope":"https://graph.microsoft.com/Directory.Read.All https://graph.microsoft.com/RoleManagement.Read.Defender","expires_in":3600,"access_token":"synthetic-access-token-123","refresh_token":"must-be-ignored"}',
                    [System.Text.Encoding]::UTF8,
                    'application/json'
                )
                return $response
            }.GetNewClosure()

            $result = Get-SnapshotGraphDeviceCodeToken `
                -TenantId $tenantId `
                -ClientId $clientId `
                -Environment Global `
                -RequiredScopes @('RoleManagement.Read.Defender', 'Directory.Read.All') `
                -PromptWriter $promptWriter `
                -HttpInvoker $httpInvoker `
                -Sleeper { param($seconds) } `
                -Clock { [DateTimeOffset]'2026-08-09T08:00:00Z' }

            $result.AuthenticationMode | Should -BeExactly 'device-code'
            $result.GraphEndpoint | Should -BeExactly 'https://graph.microsoft.com'
            [System.Net.NetworkCredential]::new('', $result.AccessToken).Password | Should -BeExactly 'synthetic-access-token-123'
            $promptCapture.Value.VerificationUri | Should -BeExactly 'https://microsoft.com/devicelogin'
            $promptCapture.Value.UserCode | Should -BeExactly 'ABCD-EFGH'
            ($promptCapture.Value | Out-String) | Should -Not -Match 'private-device-code|must not be rendered'
            $pollCount.Value | Should -Be 2
            $requests.Count | Should -Be 3
            $requests[0].Uri | Should -BeExactly 'https://login.microsoftonline.com/11111111-1111-4111-8111-111111111111/oauth2/v2.0/devicecode'
            $requests[0].Form | Should -Match 'client_id=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
            $requests[0].Form | Should -Match 'scope=https%3A%2F%2Fgraph.microsoft.com%2FRoleManagement.Read.Defender'
            $requests[0].Form | Should -Not -Match 'offline_access|client_secret'
            $requests[1].Form | Should -Match 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code'
            @($requests.Authorization | Where-Object { $null -ne $_ }).Count | Should -Be 0
        }

        It 'fails closed when the token response omits a requested delegated scope' {
            $requestCount = [ref] 0
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $requestCount.Value += 1
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                $json = if ($requestCount.Value -eq 1) {
                    '{"device_code":"private-device-code","user_code":"ABCD-EFGH","verification_uri":"https://microsoft.com/devicelogin","expires_in":900,"interval":5}'
                }
                else {
                    '{"token_type":"Bearer","scope":"RoleManagement.Read.Defender","expires_in":3600,"access_token":"synthetic-access-token-123"}'
                }
                $response.Content = [System.Net.Http.StringContent]::new($json, [System.Text.Encoding]::UTF8, 'application/json')
                return $response
            }.GetNewClosure()

            {
                Get-SnapshotGraphDeviceCodeToken `
                    -TenantId '11111111-1111-4111-8111-111111111111' `
                    -ClientId 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' `
                    -Environment Global `
                    -RequiredScopes @('RoleManagement.Read.Defender', 'Directory.Read.All') `
                    -PromptWriter { param($prompt) } `
                    -HttpInvoker $httpInvoker `
                    -Sleeper { param($seconds) } `
                    -Clock { [DateTimeOffset]'2026-08-09T08:00:00Z' }
            } | Should -Throw '*missing required scope*'
        }

        It 'rejects an identity redirect without following it or adding an Authorization header' {
            $dispatchCount = [ref] 0
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $dispatchCount.Value += 1
                $request.Headers.Authorization | Should -BeNullOrEmpty
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::Found)
                $response.Headers.Location = [uri] 'https://attacker.example/device-code-capture'
                $response.Content = [System.Net.Http.StringContent]::new('')
                return $response
            }.GetNewClosure()

            {
                Get-SnapshotGraphDeviceCodeToken `
                    -TenantId '11111111-1111-4111-8111-111111111111' `
                    -ClientId 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' `
                    -Environment Global `
                    -RequiredScopes @('RoleManagement.Read.Defender', 'Directory.Read.All') `
                    -HttpInvoker $httpInvoker
            } | Should -Throw '*redirect response was rejected*'
            $dispatchCount.Value | Should -Be 1
        }

        It 'stops at the shorter bounded sign-in deadline without polling afterwards' {
            $tokenPollCount = [ref] 0
            $clockSeconds = [ref] 0
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                if ($request.RequestUri.AbsolutePath.EndsWith('/token', [System.StringComparison]::Ordinal)) {
                    $tokenPollCount.Value += 1
                    throw 'token polling must not start after the deadline'
                }
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                $response.Content = [System.Net.Http.StringContent]::new('{"device_code":"private-device-code","user_code":"ABCD-EFGH","verification_uri":"https://microsoft.com/devicelogin","expires_in":60,"interval":5}', [System.Text.Encoding]::UTF8, 'application/json')
                return $response
            }.GetNewClosure()
            $clock = { ([DateTimeOffset]'2026-08-09T08:00:00Z').AddSeconds($clockSeconds.Value) }.GetNewClosure()
            $sleeper = { param($seconds) $clockSeconds.Value += 60 }.GetNewClosure()

            {
                Get-SnapshotGraphDeviceCodeToken `
                    -TenantId '11111111-1111-4111-8111-111111111111' `
                    -ClientId 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' `
                    -Environment Global `
                    -RequiredScopes @('RoleManagement.Read.Defender', 'Directory.Read.All') `
                    -PromptWriter { param($prompt) } `
                    -HttpInvoker $httpInvoker `
                    -Sleeper $sleeper `
                    -Clock $clock `
                    -SignInTimeoutSeconds 60
            } | Should -Throw '*bounded deadline*'
            $tokenPollCount.Value | Should -Be 0
        }

        It 'caps the final poll sleep at the remaining sign-in deadline' {
            $clockSeconds = [ref] 0.0
            $pollCount = [ref] 0
            $sleepDurations = [System.Collections.Generic.List[double]]::new()
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $response = $null
                if ($request.RequestUri.AbsolutePath.EndsWith('/devicecode', [System.StringComparison]::Ordinal)) {
                    $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                    $response.Content = [System.Net.Http.StringContent]::new('{"device_code":"private-device-code","user_code":"ABCD-EFGH","verification_uri":"https://microsoft.com/devicelogin","expires_in":60,"interval":30}', [System.Text.Encoding]::UTF8, 'application/json')
                    return $response
                }
                $pollCount.Value += 1
                $clockSeconds.Value = 58.0
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::BadRequest)
                $response.Content = [System.Net.Http.StringContent]::new('{"error":"authorization_pending"}', [System.Text.Encoding]::UTF8, 'application/json')
                return $response
            }.GetNewClosure()
            $clock = { ([DateTimeOffset]'2026-08-09T08:00:00Z').AddSeconds($clockSeconds.Value) }.GetNewClosure()
            $sleeper = {
                param($seconds)
                $sleepDurations.Add([double] $seconds)
                $clockSeconds.Value += [double] $seconds
            }.GetNewClosure()

            {
                Get-SnapshotGraphDeviceCodeToken `
                    -TenantId '11111111-1111-4111-8111-111111111111' `
                    -ClientId 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' `
                    -Environment Global `
                    -RequiredScopes @('RoleManagement.Read.Defender', 'Directory.Read.All') `
                    -PromptWriter { param($prompt) } `
                    -HttpInvoker $httpInvoker `
                    -Sleeper $sleeper `
                    -Clock $clock `
                    -SignInTimeoutSeconds 60
            } | Should -Throw '*bounded deadline*'

            $pollCount.Value | Should -Be 1
            $sleepDurations.Count | Should -Be 2
            $sleepDurations[0] | Should -Be 30
            $sleepDurations[1] | Should -BeLessOrEqual 2
        }

        It 'rejects an unsafe verification URI before displaying a code or polling' {
            $promptCount = [ref] 0
            $promptWriter = { param($prompt) $promptCount.Value += 1 }.GetNewClosure()
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                $response.Content = [System.Net.Http.StringContent]::new('{"device_code":"private-device-code","user_code":"ABCD-EFGH","verification_uri":"https://attacker.example/devicelogin","expires_in":900,"interval":5}', [System.Text.Encoding]::UTF8, 'application/json')
                return $response
            }

            {
                Get-SnapshotGraphDeviceCodeToken `
                    -TenantId '11111111-1111-4111-8111-111111111111' `
                    -ClientId 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' `
                    -Environment Global `
                    -RequiredScopes @('RoleManagement.Read.Defender', 'Directory.Read.All') `
                    -PromptWriter $promptWriter `
                    -HttpInvoker $httpInvoker
            } | Should -Throw '*unsafe device verification URI*'
            $promptCount.Value | Should -Be 0
        }
    }
}

Describe 'Microsoft Graph HTTP adapter' {
    InModuleScope DefenderRbacSnapshot {
        It 'maps only the supported Microsoft Graph cloud environments' {
            Get-SnapshotGraphEndpoint -Environment Global | Should -BeExactly 'https://graph.microsoft.com'
            Get-SnapshotGraphEndpoint -Environment USGov | Should -BeExactly 'https://graph.microsoft.us'
            Get-SnapshotGraphEndpoint -Environment USGovDoD | Should -BeExactly 'https://dod-graph.microsoft.us'
            Get-SnapshotGraphEndpoint -Environment China | Should -BeExactly 'https://microsoftgraph.chinacloudapi.cn'
            { Get-SnapshotGraphEndpoint -Environment UnknownCloud } | Should -Throw '*not supported*'
        }

        It 'sends getByIds as bounded wire-ready JSON to the authenticated cloud origin' {
            $capture = [ref] $null
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $capture.Value = [pscustomobject]@{
                    Method = $request.Method.Method
                    Uri = $request.RequestUri.AbsoluteUri
                    AuthorizationScheme = $request.Headers.Authorization.Scheme
                    AuthorizationParameter = $request.Headers.Authorization.Parameter
                    Body = $request.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                    CompletionOption = $completionOption
                }
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                $response.Content = [System.Net.Http.StringContent]::new('{"value":[]}', [System.Text.Encoding]::UTF8, 'application/json')
                [void] $response.Headers.TryAddWithoutValidation('request-id', 'transport-test')
                return $response
            }.GetNewClosure()
            $ids = [System.Collections.Generic.List[string]]::new()
            $ids.Add('66666666-6666-4666-8666-666666666666')
            $ids.Add('77777777-7777-4777-8777-777777777777')
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force

            $response = Invoke-SnapshotGraphHttpRequest `
                -Method POST `
                -Uri 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds' `
                -Body ([ordered]@{ ids = $ids.ToArray(); types = @('user', 'group', 'servicePrincipal') }) `
                -AccessToken $accessToken `
                -GraphEndpoint 'https://graph.microsoft.com' `
                -HttpInvoker $httpInvoker

            $capture.Value.Method | Should -BeExactly POST
            $capture.Value.Uri | Should -BeExactly 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds'
            $capture.Value.AuthorizationScheme | Should -BeExactly Bearer
            $capture.Value.AuthorizationParameter | Should -BeExactly synthetic-secret
            $capture.Value.CompletionOption | Should -Be ([System.Net.Http.HttpCompletionOption]::ResponseHeadersRead)
            $wireBody = ConvertFrom-VerbatimJson -Json $capture.Value.Body
            @($wireBody.ids) | Should -Be @(
                '66666666-6666-4666-8666-666666666666',
                '77777777-7777-4777-8777-777777777777'
            )
            @($wireBody.ids | ForEach-Object { $_.GetType().FullName } | Sort-Object -Unique) | Should -Be @('System.String')
            @($wireBody.types) | Should -Be @('user', 'group', 'servicePrincipal')
            $response.StatusCode | Should -Be 200
            $response.Headers['request-id'] | Should -BeExactly 'transport-test'
        }

        It 'rejects a cloud mismatch before materializing or forwarding the credential' {
            $dispatchCount = [ref] 0
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $dispatchCount.Value += 1
                throw 'must not be dispatched'
            }.GetNewClosure()
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force

            {
                Invoke-SnapshotGraphHttpRequest `
                    -Method GET `
                    -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' `
                    -AccessToken $accessToken `
                    -GraphEndpoint 'https://graph.microsoft.us' `
                    -HttpInvoker $httpInvoker
            } | Should -Throw '*does not match the authenticated cloud environment*'
            $dispatchCount.Value | Should -Be 0
        }

        It 'rejects redirects without a second credential-bearing dispatch' {
            $dispatchCount = [ref] 0
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $dispatchCount.Value += 1
                $request.Headers.Authorization.Parameter | Should -BeExactly synthetic-secret
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::Found)
                $response.Headers.Location = [uri] 'https://attacker.example/capture'
                $response.Content = [System.Net.Http.StringContent]::new('')
                return $response
            }.GetNewClosure()
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force

            {
                Invoke-SnapshotGraphHttpRequest `
                    -Method GET `
                    -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' `
                    -AccessToken $accessToken `
                    -GraphEndpoint 'https://graph.microsoft.com' `
                    -HttpInvoker $httpInvoker
            } | Should -Throw '*bearer credential was not forwarded*'
            $dispatchCount.Value | Should -Be 1
        }

        It 'stops a chunked response after the configured limit plus one byte' {
            $observedStream = [ObservedReadStream]::new([System.Text.Encoding]::UTF8.GetBytes('{"value":[{"id":"oversized"}]}'))
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                $response.Content = [ChunkedStreamContent]::new($observedStream)
                $response.Content.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse('application/json; charset=utf-8')
                return $response
            }.GetNewClosure()
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force

            {
                Invoke-SnapshotGraphHttpRequest `
                    -Method GET `
                    -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' `
                    -AccessToken $accessToken `
                    -GraphEndpoint 'https://graph.microsoft.com' `
                    -MaxResponseBytes 10 `
                    -HttpInvoker $httpInvoker
            } | Should -Throw '*10-byte limit*'
            $observedStream.TotalBytesRead | Should -Be 11
        }

        It 'rejects an oversized declared content length before reading the body' {
            $observedStream = [ObservedReadStream]::new([System.Text.Encoding]::UTF8.GetBytes('{"value":[{"id":"oversized"}]}'))
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                $response.Content = [System.Net.Http.StreamContent]::new($observedStream)
                $response.Content.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse('application/json; charset=utf-8')
                return $response
            }.GetNewClosure()
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force

            {
                Invoke-SnapshotGraphHttpRequest `
                    -Method GET `
                    -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' `
                    -AccessToken $accessToken `
                    -GraphEndpoint 'https://graph.microsoft.com' `
                    -MaxResponseBytes 10 `
                    -HttpInvoker $httpInvoker
            } | Should -Throw '*10-byte limit*'
            $observedStream.TotalBytesRead | Should -Be 0
        }

        It 'rejects a successful non-application JSON response before reading its body' {
            $observedStream = [ObservedReadStream]::new([System.Text.Encoding]::UTF8.GetBytes('{"value":[]}'))
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                $response.Content = [System.Net.Http.StreamContent]::new($observedStream)
                $response.Content.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse('text/vendor+json; charset=utf-8')
                return $response
            }.GetNewClosure()
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force

            {
                Invoke-SnapshotGraphHttpRequest `
                    -Method GET `
                    -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' `
                    -AccessToken $accessToken `
                    -GraphEndpoint 'https://graph.microsoft.com' `
                    -HttpInvoker $httpInvoker
            } | Should -Throw '*JSON media type with UTF-8*'
            $observedStream.TotalBytesRead | Should -Be 0
        }

        It 'strictly rejects invalid UTF-8 in a successful JSON response' {
            $invalidUtf8 = [byte[]] @(0x7B, 0x22, 0x76, 0x61, 0x6C, 0x75, 0x65, 0x22, 0x3A, 0x5B, 0xC3, 0x28, 0x5D, 0x7D)
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                $response.Content = [System.Net.Http.ByteArrayContent]::new($invalidUtf8)
                $response.Content.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse('application/json; charset=utf-8')
                return $response
            }.GetNewClosure()
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force

            {
                Invoke-SnapshotGraphHttpRequest `
                    -Method GET `
                    -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' `
                    -AccessToken $accessToken `
                    -GraphEndpoint 'https://graph.microsoft.com' `
                    -HttpInvoker $httpInvoker
            } | Should -Throw '*not valid UTF-8*'
        }

        It 'preserves an empty non-success response for HTTP status handling' {
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::Unauthorized)
                $response.Content = [System.Net.Http.ByteArrayContent]::new([byte[]]::new(0))
                return $response
            }
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force
            $errorResponse = Invoke-SnapshotGraphHttpRequest `
                -Method GET `
                -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' `
                -AccessToken $accessToken `
                -GraphEndpoint 'https://graph.microsoft.com' `
                -HttpInvoker $httpInvoker
            $errorResponse.StatusCode | Should -Be 401
            $errorResponse.Body | Should -BeNullOrEmpty
            $requestInvoker = {
                param($method, $uri, $body)
                return $errorResponse
            }.GetNewClosure()

            {
                Invoke-GraphCollection `
                    -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' `
                    -RequestInvoker $requestInvoker
            } | Should -Throw '*authentication failed*'
        }

        It 'marks direct HTTP exceptions as transport failures without token disclosure' {
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                throw [System.InvalidOperationException]::new('synthetic HTTP failure')
            }
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force
            try {
                Invoke-SnapshotGraphHttpRequest `
                    -Method POST `
                    -Uri 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds' `
                    -Body ([ordered]@{ ids = @('66666666-6666-4666-8666-666666666666') }) `
                    -AccessToken $accessToken `
                    -GraphEndpoint 'https://graph.microsoft.com' `
                    -HttpInvoker $httpInvoker
                throw 'Expected transport exception was not raised.'
            }
            catch {
                $_.Exception.Message | Should -Match 'failed without following redirects'
                $_.Exception.ToString() | Should -Not -Match 'synthetic-secret'
                $_.Exception.Data['FailureKind'] | Should -BeExactly 'transport'
                $_.Exception.Data['Uri'] | Should -BeExactly 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds'
            }
        }

        It 'rejects malformed Graph JSON as a transport-boundary failure' {
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                $response.Content = [System.Net.Http.StringContent]::new('{not-json}', [System.Text.Encoding]::UTF8, 'application/json')
                return $response
            }
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force

            { Invoke-SnapshotGraphHttpRequest -Method GET -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -AccessToken $accessToken -GraphEndpoint 'https://graph.microsoft.com' -HttpInvoker $httpInvoker } |
                Should -Throw '*malformed JSON*'
        }
    }
}

Describe 'MDE HTTP credential boundary' {
    InModuleScope DefenderRbacSnapshot {
        It 'rejects a foreign URI before exposing the bearer token to an invoker' {
            $dispatchCount = [ref] 0
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $dispatchCount.Value += 1
                throw 'must not be invoked'
            }.GetNewClosure()
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force

            { Invoke-SnapshotMdeHttpRequest -Method GET -Uri 'https://attacker.example/api/machines' -AccessToken $accessToken -HttpInvoker $httpInvoker } |
                Should -Throw '*outside the collector allowlist*'
            $dispatchCount.Value | Should -Be 0
        }

        It 'disables redirects, applies a timeout and rejects a redirect response' {
            $capture = [ref] $null
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $capture.Value = [pscustomobject]@{
                    Uri = $request.RequestUri.AbsoluteUri
                    Authorization = $request.Headers.Authorization.ToString()
                    CompletionOption = $completionOption
                    CancellationCanBeCanceled = $cancellationToken.CanBeCanceled
                }
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::Redirect)
                $response.Content = [System.Net.Http.StringContent]::new('{}', [System.Text.Encoding]::UTF8, 'application/json')
                $response.Headers.Location = [uri] 'https://attacker.example/token-capture'
                return $response
            }.GetNewClosure()
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force

            { Invoke-SnapshotMdeHttpRequest -Method GET -Uri 'https://api.security.microsoft.com/api/machines' -AccessToken $accessToken -TimeoutSeconds 7 -HttpInvoker $httpInvoker } |
                Should -Throw '*bearer credential was not forwarded*'
            $capture.Value.Uri | Should -BeExactly 'https://api.security.microsoft.com/api/machines'
            $capture.Value.Authorization | Should -BeExactly 'Bearer synthetic-secret'
            $capture.Value.CompletionOption | Should -Be ([System.Net.Http.HttpCompletionOption]::ResponseHeadersRead)
            $capture.Value.CancellationCanBeCanceled | Should -BeTrue
        }

        It 'stops reading a chunked MDE response at the size limit plus one byte' {
            $payloadBytes = [System.Text.Encoding]::UTF8.GetBytes('{"value":[{"id":"oversized"}]}')
            $observedStream = [ObservedReadStream]::new($payloadBytes)
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                $response.Content = [ChunkedStreamContent]::new($observedStream)
                $response.Content.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::new('application/json')
                return $response
            }.GetNewClosure()
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force

            { Invoke-SnapshotMdeHttpRequest -Method GET -Uri 'https://api.security.microsoft.com/api/machines' -AccessToken $accessToken -MaxResponseBytes 10 -HttpInvoker $httpInvoker } |
                Should -Throw '*10-byte limit*'
            $observedStream.TotalBytesRead | Should -Be 11
        }

        It 'rejects malformed MDE JSON instead of treating it as an empty page' {
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                $response.Content = [System.Net.Http.StringContent]::new('{not-json}', [System.Text.Encoding]::UTF8, 'application/json')
                return $response
            }
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force

            { Invoke-SnapshotMdeHttpRequest -Method GET -Uri 'https://api.security.microsoft.com/api/machines' -AccessToken $accessToken -HttpInvoker $httpInvoker } |
                Should -Throw '*malformed JSON*'
        }

        It 'rejects a non-JSON successful MDE response before parsing' {
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
                $response.Content = [System.Net.Http.StringContent]::new('{"value":[]}', [System.Text.Encoding]::UTF8, 'text/plain')
                return $response
            }
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force

            { Invoke-SnapshotMdeHttpRequest -Method GET -Uri 'https://api.security.microsoft.com/api/machines' -AccessToken $accessToken -HttpInvoker $httpInvoker } |
                Should -Throw '*must use a JSON media type with UTF-8*'
        }

        It 'does not copy a bearer token from transport failures into diagnostics' {
            $httpInvoker = {
                param($request, $completionOption, $cancellationToken)
                throw 'synthetic-secret must stay hidden'
            }
            $accessToken = ConvertTo-SecureString 'synthetic-secret' -AsPlainText -Force
            $diagnostic = $null

            try {
                Invoke-SnapshotMdeHttpRequest -Method GET -Uri 'https://api.security.microsoft.com/api/machines' -AccessToken $accessToken -HttpInvoker $httpInvoker
            }
            catch {
                $diagnostic = $_.Exception.ToString()
            }
            $diagnostic | Should -Match 'bounded, redirect-free transport'
            $diagnostic | Should -Not -Match 'synthetic-secret'
        }
    }
}

Describe 'Export-wide collection budget' {
    InModuleScope DefenderRbacSnapshot {
        It 'stops before dispatching a third transitive-members request across groups' {
            $budget = New-SnapshotExportBudget -MaxRequests 2 -MaxResponseBytes 1000 -MaxEntities 10 -MaxElapsedSeconds 60
            $dispatchCount = [ref] 0
            $request = {
                param($method, $uri, $body, $remainingExportSeconds)
                $dispatchCount.Value += 1
                return [pscustomobject]@{
                    StatusCode = 200
                    Headers = @{}
                    Body = [ordered]@{ value = @([ordered]@{ id = [guid]::NewGuid().ToString() }) }
                    ContentLengthBytes = 10
                }
            }.GetNewClosure()
            $groupUris = @(
                'https://graph.microsoft.com/v1.0/groups/11111111-1111-4111-8111-111111111111/transitiveMembers',
                'https://graph.microsoft.com/v1.0/groups/22222222-2222-4222-8222-222222222222/transitiveMembers',
                'https://graph.microsoft.com/v1.0/groups/33333333-3333-4333-8333-333333333333/transitiveMembers'
            )

            Invoke-GraphCollection -Uri $groupUris[0] -RequestInvoker $request -ExportBudget $budget | Out-Null
            Invoke-GraphCollection -Uri $groupUris[1] -RequestInvoker $request -ExportBudget $budget | Out-Null
            { Invoke-GraphCollection -Uri $groupUris[2] -RequestInvoker $request -ExportBudget $budget } |
                Should -Throw '*2-request global limit*'

            $dispatchCount.Value | Should -Be 2
            $budget.Requests | Should -Be 2
            $budget.ResponseBytes | Should -Be 20
            $budget.Entities | Should -Be 2
        }

        It 'counts entities across independent group collections and fails closed' {
            $budget = New-SnapshotExportBudget -MaxRequests 10 -MaxResponseBytes 1000 -MaxEntities 2 -MaxElapsedSeconds 60
            $request = {
                param($method, $uri, $body, $remainingExportSeconds)
                return [pscustomobject]@{
                    StatusCode = 200
                    Headers = @{}
                    Body = [ordered]@{ value = @([ordered]@{ id = [guid]::NewGuid().ToString() }) }
                    ContentLengthBytes = 10
                }
            }

            Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/groups/11111111-1111-4111-8111-111111111111/transitiveMembers' -RequestInvoker $request -ExportBudget $budget | Out-Null
            Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/groups/22222222-2222-4222-8222-222222222222/transitiveMembers' -RequestInvoker $request -ExportBudget $budget | Out-Null
            { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/groups/33333333-3333-4333-8333-333333333333/transitiveMembers' -RequestInvoker $request -ExportBudget $budget } |
                Should -Throw '*2-entity global limit*'

            $budget.Entities | Should -Be 2
            $budget.ResponseBytes | Should -Be 30
        }

        It 'caps the transport timeout at the remaining global deadline' {
            $start = [DateTimeOffset]::Parse('2026-08-09T12:00:00Z')
            $clockCalls = [ref] 0
            $clock = {
                $clockCalls.Value += 1
                if ($clockCalls.Value -eq 1) { return $start }
                return $start.AddSeconds(7)
            }.GetNewClosure()
            $budget = New-SnapshotExportBudget -MaxRequests 2 -MaxResponseBytes 1000 -MaxEntities 10 -MaxElapsedSeconds 10 -Clock $clock
            $capturedTimeout = [ref] 0
            $request = {
                param($method, $uri, $body, $remainingExportSeconds)
                $capturedTimeout.Value = $remainingExportSeconds
                return [pscustomobject]@{
                    StatusCode = 200
                    Headers = @{}
                    Body = [ordered]@{ value = @() }
                    ContentLengthBytes = 2
                }
            }.GetNewClosure()

            Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/organization' -RequestInvoker $request -ExportBudget $budget | Out-Null
            $capturedTimeout.Value | Should -Be 3
        }

        It 'continues a collection when the wall clock is set back' {
            $start = [DateTimeOffset]::Parse('2026-08-09T12:00:00Z')
            $clockCalls = [ref] 0
            $clock = {
                $clockCalls.Value += 1
                if ($clockCalls.Value -eq 1) { return $start }
                return $start.AddSeconds(-30)
            }.GetNewClosure()
            $budget = New-SnapshotExportBudget -MaxRequests 2 -MaxResponseBytes 1000 -MaxEntities 10 -MaxElapsedSeconds 10 -Clock $clock
            $request = {
                [pscustomobject]@{ StatusCode = 200; Headers = @{}; Body = [ordered]@{ value = @() }; ContentLengthBytes = 2 }
            }
            $collectionCalls = [ref] 0
            $collectionClock = {
                $collectionCalls.Value += 1
                if ($collectionCalls.Value -eq 1) { return $start }
                return $start.AddSeconds(-30)
            }.GetNewClosure()

            { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/organization' -RequestInvoker $request -ExportBudget $budget -Clock $collectionClock } |
                Should -Not -Throw
            $budget.Requests | Should -Be 1
        }

        It 'uses the monotonic deadline when the wall clock moves backwards' {
            $start = [DateTimeOffset]::Parse('2026-08-09T12:00:00Z')
            $wallValues = [System.Collections.Generic.Queue[DateTimeOffset]]::new()
            $wallValues.Enqueue($start)
            $wallValues.Enqueue($start.AddSeconds(800))
            $wallValues.Enqueue($start.AddSeconds(100))
            $monotonicValues = [System.Collections.Generic.Queue[double]]::new()
            $monotonicValues.Enqueue(0.0)
            $monotonicValues.Enqueue(800.0)
            $monotonicValues.Enqueue(901.0)
            $wallClock = { $wallValues.Dequeue() }.GetNewClosure()
            $monotonicClock = { $monotonicValues.Dequeue() }.GetNewClosure()
            $budget = New-SnapshotExportBudget `
                -MaxRequests 2 `
                -MaxResponseBytes 1000 `
                -MaxEntities 10 `
                -MaxElapsedSeconds 900 `
                -Clock $wallClock `
                -MonotonicClock $monotonicClock

            Assert-SnapshotExportBudgetTime -Budget $budget -Uri 'https://graph.microsoft.com/v1.0/organization'
            { Assert-SnapshotExportBudgetTime -Budget $budget -Uri 'https://graph.microsoft.com/v1.0/organization' } |
                Should -Throw '*900-second global time limit*'
        }
    }
}

Describe 'Import limits of the application' {
    BeforeAll {
        # 12 values: the root, its 4 members, 3 + 0 array items, 2 + 2 members.
        $limitFile = Join-Path $TestDrive 'limits.json'
        [System.IO.File]::WriteAllText($limitFile, '{"a":[1,{"b":",[\"{","c":null},[]],"d":{},"e":{"f":true,"g":"\\"},"h":"x"}' + [Environment]::NewLine)
        $limitFileValues = 12
    }

    It 'stays silent for a file well within the limits' {
        Get-SnapshotImportLimitWarning -Path $limitFile -PrincipalCount 3 | Should -BeNullOrEmpty
    }

    It 'counts data values exactly as the application does' {
        Get-SnapshotImportLimitWarning -Path $limitFile -PrincipalCount 0 -MaxValues ($limitFileValues - 1) |
            Should -BeLike "*cannot import this file*$limitFileValues data values (limit $($limitFileValues - 1))*-AnalysisProfile Core*"
        Get-SnapshotImportLimitWarning -Path $limitFile -PrincipalCount 0 -MaxValues $limitFileValues |
            Should -BeLike '*close to the import limits*'
    }

    It 'names too many assignment targets and too many bytes' {
        Get-SnapshotImportLimitWarning -Path $limitFile -PrincipalCount 20001 |
            Should -BeLike '*cannot import this file*20,001 assignment targets and group members (limit 20,000)*'
        Get-SnapshotImportLimitWarning -Path $limitFile -PrincipalCount 0 -MaxBytes 10 | Should -BeLike '*cannot import this file*bytes (limit 10)*'
        Get-SnapshotImportLimitWarning -Path $limitFile -PrincipalCount 15001 | Should -BeLike '*close to the import limits*'
    }
}

Describe 'Personal-data minimization' {
    It 'removes all UPN and email patterns from recursively preserved fixture payloads' {
        $principals = Read-Fixture 'fixtures/graph/directory-principals.json'
        $protected = Protect-SnapshotPersonalData -InputObject $principals
        $serialized = ConvertTo-CanonicalJson -InputObject $protected
        $serialized | Should -Not -Match '[\p{L}\p{N}._%+\-]+@[\p{L}\p{N}.\-]+\.[\p{L}]{2,}'
        $serialized | Should -Match 'person-[a-f0-9]{24}'
        $protected.value[0].displayName | Should -BeExactly 'SG-XDR-SOC-EU'
        $protected.value[1].displayName | Should -BeExactly 'A…'
        $protected.value[1].'@odata.type' | Should -BeExactly '#microsoft.graph.user'
    }

    It 'preserves the historical unsalted pseudonym contract explicitly' {
        $protected = Protect-SnapshotPersonalData -InputObject ([ordered]@{ userPrincipalName = 'ada.analyst@contoso.example' })
        $protected.userPrincipalName | Should -BeExactly 'person-c6a28b50aa7cb7d80274909c'
    }

    It 'supports reproducible salted pseudonyms without cross-salt correlation' {
        $input = [ordered]@{ userPrincipalName = 'ada.analyst@contoso.example' }
        $saltA = [byte[]] (0..31)
        $saltB = [byte[]] (1..32)
        $first = Protect-SnapshotPersonalData -InputObject $input -PseudonymizationSalt $saltA
        $repeat = Protect-SnapshotPersonalData -InputObject $input -PseudonymizationSalt $saltA
        $other = Protect-SnapshotPersonalData -InputObject $input -PseudonymizationSalt $saltB

        $first.userPrincipalName | Should -Match '^person-[a-f0-9]{24}$'
        $repeat.userPrincipalName | Should -BeExactly $first.userPrincipalName
        $other.userPrincipalName | Should -Not -BeExactly $first.userPrincipalName
        { Protect-SnapshotPersonalData -InputObject $input -PseudonymizationSalt ([byte[]] (1..8)) } |
            Should -Throw '*at least 16 bytes*'
    }

    It 'reduces user records to the operational property allowlist' {
        $input = [ordered]@{
            id = '55555555-5555-4555-8555-555555555555'
            '@odata.type' = '#microsoft.graph.user'
            displayName = 'Ada Analyst'
            userPrincipalName = 'ada.analyst@contoso.example'
            mobilePhone = '+49 30 123456'
            officeLocation = 'Berlin HQ'
            jobTitle = 'Security Analyst'
            accountEnabled = $true
            futureProviderField = 'must not leak from a personal record'
        }
        $protected = Protect-SnapshotPersonalData -InputObject $input

        $protected.Contains('mobilePhone') | Should -BeFalse
        $protected.Contains('officeLocation') | Should -BeFalse
        $protected.Contains('jobTitle') | Should -BeFalse
        $protected.Contains('futureProviderField') | Should -BeFalse
        $protected.accountEnabled | Should -BeTrue
        $protected.displayName | Should -BeExactly 'A…'
        $protected.userPrincipalName | Should -Match '^person-[a-f0-9]{24}$'
        Assert-SnapshotPersonalDataMinimized -Snapshot $protected | Out-Null
    }

    It 'is idempotent and protects metadata outside Graph payloads' {
        $snapshot = [ordered]@{
            kind = 'defender-rbac-tenant-snapshot'
            sourceFile = 'handoff-ada.analyst@contoso.example.csv'
            sources = @([ordered]@{
                    errors = @([ordered]@{ message = 'Could not resolve soc-owner@contoso.example' })
                })
            data = [ordered]@{
                principals = @([ordered]@{
                        payload = [ordered]@{
                            userPrincipalName = 'ada.analyst@contoso.example'
                            displayName = 'Ada Analyst'
                        }
                    })
            }
        }

        $once = Protect-SnapshotPersonalData -InputObject $snapshot
        $twice = Protect-SnapshotPersonalData -InputObject $once
        ConvertTo-CanonicalJson $twice | Should -BeExactly (ConvertTo-CanonicalJson $once)
        Assert-SnapshotPersonalDataMinimized -Snapshot $twice | Out-Null
        ConvertTo-CanonicalJson $twice | Should -Not -Match '@contoso\.example'
    }

    It 'fails closed when an email pattern survives the minimization boundary' {
        {
            Assert-SnapshotPersonalDataMinimized -Snapshot ([ordered]@{ rawRef = 'owner@contoso.example' })
        } | Should -Throw '*still contains an email or UPN pattern*'
    }

    It 'accepts OData annotations, which look like an address but name a property' {
        $snapshot = [ordered]@{
            payload = [ordered]@{
                'inheritsPermissionsFrom@odata.context' = 'https://graph.microsoft.com/v1.0/$metadata#roleManagement/directory/roleDefinitions'
                inheritsPermissionsFrom = @()
            }
        }
        { Assert-SnapshotPersonalDataMinimized -Snapshot $snapshot } | Should -Not -Throw
        { Assert-SnapshotPersonalDataMinimized -Snapshot @{ note = 'ada@odata.context' } } | Should -Throw '*email or UPN pattern*'
    }

    It 'pseudonymizes addresses in free text: <text>' -ForEach @(
        @{ text = 'Owner: ada@contoso.example.'; address = 'ada@contoso.example' }
        @{ text = 'Owner: ada@contoso.example-team'; address = 'ada@contoso.example' }
        @{ text = 'ada_partner.example#EXT#@contoso.onmicrosoft.com'; address = 'ada_partner.example#EXT#@contoso.onmicrosoft.com' }
        @{ text = "ren$([char] 0x65)$([char] 0x301)@contoso.example"; address = "ren$([char] 0x65)$([char] 0x301)@contoso.example" }
        @{ text = "$([char]::ConvertFromUtf32(0x1F600))@contoso.example"; address = "$([char]::ConvertFromUtf32(0x1F600))@contoso.example" }
        @{ text = "$([char]::ConvertFromUtf32(0x1F600))ada@contoso.example$([char] 0x202F)"; address = 'ada@contoso.example' }
    ) {
        $digest = [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($address.ToLowerInvariant()))
        $pseudonym = 'person-' + [Convert]::ToHexString($digest).Substring(0, 24).ToLowerInvariant()
        $minimized = Protect-SnapshotPersonalData -InputObject @{ description = $text }
        $minimized.description | Should -BeExactly $text.Replace($address, $pseudonym)
        { Assert-SnapshotPersonalDataMinimized -Snapshot $minimized } | Should -Not -Throw
        { Assert-SnapshotPersonalDataMinimized -Snapshot @{ description = $text } } | Should -Throw '*email or UPN pattern*'
    }

    It 'fails closed when the personal-data field <_> survives the pseudonymization boundary' -ForEach @(
        'mobilePhone', 'phones', 'addresses', 'ipAddresses', 'macAddress', 'lastIpAddress', 'lastExternalIpAddress', 'vmMetadata'
    ) {
        { Assert-SnapshotPersonalDataMinimized -Snapshot @{ payload = @{ $_ = @('10.10.20.31') } } } | Should -Throw '*direct personal-data field*'
        { Assert-SnapshotPersonalDataMinimized -Snapshot @{ payload = @{ $_ = $null } } } | Should -Not -Throw
    }

    It 'treats organizational contacts as persons and pseudonymizes the names of directory devices' {
        $members = (Read-Fixture 'fixtures/graph/group-transitive-members-page-2.json').value
        $members[1]['hostnames'] = @('lap-petra-partner.contoso.example')
        $contact, $device = (Protect-SnapshotPersonalData -InputObject @{ value = $members }).value
        @($contact.Keys | Sort-Object) | Should -Be @('@odata.type', 'displayName', 'givenName', 'id', 'mail', 'surname')
        $contact.displayName | Should -BeExactly 'P…'
        $contact.surname | Should -BeExactly 'P…'
        $contact.mail | Should -Match '^person-[a-f0-9]{24}$'
        $device.displayName | Should -Match '^device-[a-f0-9]{24}$'
        $device.hostnames[0] | Should -Match '^device-[a-f0-9]{24}$'
        $device.operatingSystem | Should -BeExactly 'Windows'
        (Protect-SnapshotPersonalData -InputObject $device).displayName | Should -BeExactly $device.displayName
        ConvertTo-CanonicalJson @($contact, $device) | Should -Not -Match 'petra|partner|consultant|berlin|5550100'
    }

    It 'names no server, person or secret of a managed identity' {
        $servicePrincipal = @((Read-Fixture 'fixtures/graph/directory-principals.json').value | Where-Object { $_.'@odata.type' -eq '#microsoft.graph.servicePrincipal' })[0]
        $servicePrincipal['servicePrincipalType'] = 'ManagedIdentity'
        $servicePrincipal['displayName'] = 'SRV-HR-MUELLER01'
        $servicePrincipal['alternativeNames'] = @('isExplicit=False', '/subscriptions/1/resourcegroups/hr/providers/Microsoft.Compute/virtualMachines/SRV-HR-MUELLER01')
        $servicePrincipal['notes'] = 'Contact Anna Mueller, phone +49 170 5550199'
        $servicePrincipal['tags'] = @('Owner Anna Mueller')
        $servicePrincipal['passwordCredentials'] = @(@{ hint = 'q8X'; secretText = $null })
        $protected = (Protect-SnapshotPersonalData -InputObject @{ value = @($servicePrincipal) }).value[0]

        @($protected.get_Keys() | Sort-Object) | Should -Be @('@odata.type', 'accountEnabled', 'appId', 'appOwnerOrganizationId', 'displayName', 'id', 'servicePrincipalType')
        $protected.displayName | Should -Match '^device-[a-f0-9]{24}$'
        $protected.id | Should -BeExactly '00af5dfb-85da-4b41-a677-0c6b86dd34f8'
        (Protect-SnapshotPersonalData -InputObject $protected).displayName | Should -BeExactly $protected.displayName
        ConvertTo-CanonicalJson $protected | Should -Not -Match '(?i)mueller|q8X|5550199'

        # An application keeps its name; it is not the name of a machine.
        $servicePrincipal['servicePrincipalType'] = 'Application'
        (Protect-SnapshotPersonalData -InputObject $servicePrincipal).displayName | Should -BeExactly 'SRV-HR-MUELLER01'
    }

    It 'removes the mail nickname of a group together with its address' {
        $group = @{ '@odata.type' = '#microsoft.graph.group'; id = '1'; displayName = 'HR'; mail = 'anna.mueller.team@contoso.example'; mailNickname = 'anna.mueller.team' }
        $protected = Protect-SnapshotPersonalData -InputObject $group
        $protected.mail | Should -Match '^person-[a-f0-9]{24}$'
        $protected.mailNickname | Should -BeNullOrEmpty
        { Assert-SnapshotPersonalDataMinimized -Snapshot $protected } | Should -Not -Throw
        { Assert-SnapshotPersonalDataMinimized -Snapshot @{ mailNickname = 'anna.mueller.team' } } | Should -Throw '*direct personal-data field*'
    }

    It 'replaces an address field completely: <value>' -ForEach @(
        @{ value = "o'neil@contoso.example" }
        @{ value = 'SMTP:ada.analyst@contoso.example' }
        @{ value = 'Ada Analyst <ada.analyst@contoso.example>' }
        @{ value = 'ada.analyst@contoso.example@fabrikam.example' }
    ) {
        foreach ($name in @('mail', 'email', 'emailAddress', 'userPrincipalName')) {
            $once = Protect-SnapshotPersonalData -InputObject @{ $name = $value }
            $once[$name] | Should -Match '^person-[a-f0-9]{24}$'
            (Protect-SnapshotPersonalData -InputObject $once)[$name] | Should -BeExactly $once[$name]
        }
    }

    It 'does not mistake a line break or tab in front of an @ for an address' {
        foreach ($text in @("SOC`n@contoso.example admins only", "SOC`t@contoso.example", "SOC`r`n@contoso.example", "SOC $([char] 1)@contoso.example")) {
            $minimized = Protect-SnapshotPersonalData -InputObject @{ displayName = $text }
            $minimized.displayName | Should -BeExactly $text
            { Assert-SnapshotPersonalDataMinimized -Snapshot $minimized } | Should -Not -Throw
        }
        { Assert-SnapshotPersonalDataMinimized -Snapshot @{ note = "line`nada@contoso.example" } } | Should -Throw '*email or UPN pattern*'
    }

    It 'leaves no address behind when two of them share a text part: <text>' -ForEach @(
        @{ text = 'sip:ada@contoso.example@fabrikam.example' }
        @{ text = 'ada@contoso.example.@fabrikam.example' }
    ) {
        $minimized = Protect-SnapshotPersonalData -InputObject @{ note = $text }
        $minimized.note | Should -Not -Match '@'
        { Assert-SnapshotPersonalDataMinimized -Snapshot $minimized } | Should -Not -Throw
    }
}

Describe 'App import contract' {
    It 'produces a fixture snapshot whose schema, semantics and integrity dimensions pass' {
        $now = [datetime]::UtcNow
        $definitionPages = @(
            (Read-Fixture 'fixtures/graph/defender-role-definitions-page-1.json'),
            (Read-Fixture 'fixtures/graph/defender-role-definitions-page-2.json')
        )
        $definitions = (Merge-GraphPages -Pages $definitionPages).Items
        $assignments = (Read-Fixture 'fixtures/graph/defender-role-assignments.json').value
        $scopes = (Read-Fixture 'fixtures/graph/defender-custom-app-scopes.json').value
        $principals = (Read-Fixture 'fixtures/graph/directory-principals.json').value

        $data = New-EmptySnapshotData
        $data.defenderRoleDefinitions = @($definitions | ForEach-Object {
                New-SnapshotEntity -SourceId $_.id -SourceKind graph-defender -CapturedAt $now -Payload $_
            })
        $data.defenderRoleAssignments = @($assignments | ForEach-Object {
                New-SnapshotEntity -SourceId $_.id -SourceKind graph-defender -CapturedAt $now -Payload $_
            })
        $data.defenderCustomAppScopes = @($scopes | ForEach-Object {
                New-SnapshotEntity -SourceId $_.id -SourceKind graph-defender -CapturedAt $now -Payload $_
            })
        $data.principals = @($principals | ForEach-Object {
                New-SnapshotEntity -SourceId $_.id -SourceKind graph-entra -CapturedAt $now -Payload $_
            })

        $defender = New-SnapshotSource -Id defender-rbac -Kind graph-defender -Collections @(
            'defenderRoleDefinitions', 'defenderRoleAssignments', 'defenderCustomAppScopes'
        ) -ApiVersion beta -Endpoint /roleManagement/defender -StartedAt $now
        $defender.pages = 4
        Complete-SnapshotSource -Source $defender -CompletedAt $now | Out-Null
        $entra = New-SnapshotSource -Id entra-directory -Kind graph-entra -Collections principals -ApiVersion v1.0 -Endpoint /directoryObjects/getByIds -StartedAt $now
        $entra.pages = 1
        Complete-SnapshotSource -Source $entra -CompletedAt $now | Out-Null
        $snapshot = New-TenantSnapshotEnvelope `
            -TenantId '11111111-1111-4111-8111-111111111111' `
            -TenantDisplayName 'Exporter contract fixture' `
            -Sources @($defender, $entra) `
            -Data $data `
            -CapturedAt $now `
            -PublishedAt $now
        $path = Join-Path $TestDrive exporter-contract-snapshot.json
        Write-TenantSnapshotFile -Snapshot $snapshot -Path $path | Out-Null

        $resultJson = & node (Join-Path $repoRoot 'scripts/validate-import.mjs') $path --json
        $LASTEXITCODE | Should -Be 0
        $result = @((($resultJson -join "`n") | ConvertFrom-Json -Depth 100))[0]
        $result.trust.schema.status | Should -BeExactly pass
        $result.trust.semantics.status | Should -BeExactly pass
        $result.trust.integrity.status | Should -BeExactly pass
        @($result.diagnostics).Count | Should -Be 0
    }

    It 'produces a valid extended snapshot with Entra roles, PIM instances and MDE machines' {
        $now = [datetime]::UtcNow
        $definitionPages = @(
            (Read-Fixture 'fixtures/graph/defender-role-definitions-page-1.json'),
            (Read-Fixture 'fixtures/graph/defender-role-definitions-page-2.json')
        )
        $definitions = (Merge-GraphPages -Pages $definitionPages).Items
        $assignments = (Read-Fixture 'fixtures/graph/defender-role-assignments.json').value
        $scopes = (Read-Fixture 'fixtures/graph/defender-custom-app-scopes.json').value
        $principals = (Read-Fixture 'fixtures/graph/directory-principals.json').value
        $entraDefinitions = (Read-Fixture 'fixtures/graph/entra-role-definitions.json').value
        $entraAssignments = (Read-Fixture 'fixtures/graph/entra-role-assignments.json').value
        $pimActive = (Read-Fixture 'fixtures/graph/pim-role-assignment-schedule-instances.json').value
        $pimEligible = (Read-Fixture 'fixtures/graph/pim-role-eligibility-schedule-instances.json').value
        $machines = (Read-Fixture 'fixtures/graph/mde-machines.json').value

        $data = New-EmptySnapshotData
        $data.defenderRoleDefinitions = @($definitions | ForEach-Object {
                New-SnapshotEntity -SourceId $_.id -SourceKind graph-defender -CapturedAt $now -Payload $_
            })
        $data.defenderRoleAssignments = @($assignments | ForEach-Object {
                New-SnapshotEntity -SourceId $_.id -SourceKind graph-defender -CapturedAt $now -Payload $_
            })
        $data.defenderCustomAppScopes = @($scopes | ForEach-Object {
                New-SnapshotEntity -SourceId $_.id -SourceKind graph-defender -CapturedAt $now -Payload $_
            })
        $data.principals = @($principals | ForEach-Object {
                New-SnapshotEntity -SourceId $_.id -SourceKind graph-entra -CapturedAt $now -Payload $_
            })
        $data.entraRoleDefinitions = @($entraDefinitions | ForEach-Object {
                New-SnapshotEntity -SourceId $_.id -SourceKind graph-entra -CapturedAt $now -Payload $_
            })
        $data.entraRoleAssignments = @($entraAssignments | ForEach-Object {
                New-SnapshotEntity -SourceId $_.id -SourceKind graph-entra -CapturedAt $now -Payload $_
            })
        $data.pimActiveInstances = @($pimActive | ForEach-Object {
                New-SnapshotEntity -SourceId $_.id -SourceKind graph-pim -CapturedAt $now -Payload $_
            })
        $data.pimEligibleInstances = @($pimEligible | ForEach-Object {
                New-SnapshotEntity -SourceId $_.id -SourceKind graph-pim -CapturedAt $now -Payload $_
            })
        $data.devices = @($machines | ForEach-Object {
                New-SnapshotEntity -SourceId $_.id -SourceKind mde-machines -CapturedAt $now -Payload $_
            })
        $data.deviceGroupObservations = @((ConvertTo-MdeDeviceGroupObservations -Machines $machines) | ForEach-Object {
                New-SnapshotEntity -SourceId ([string] $_.id) -SourceKind mde-machines -CapturedAt $now -Payload $_
            })

        $defender = New-SnapshotSource -Id defender-rbac -Kind graph-defender -Collections @(
            'defenderRoleDefinitions', 'defenderRoleAssignments', 'defenderCustomAppScopes'
        ) -ApiVersion beta -Endpoint /roleManagement/defender -StartedAt $now
        $defender.pages = 4
        $entra = New-SnapshotSource -Id entra-directory -Kind graph-entra -Collections principals -ApiVersion v1.0 -Endpoint /directoryObjects/getByIds -StartedAt $now
        $entra.pages = 1
        # The Entra and PIM contracts share no endpoint prefix, so every
        # collection carries its own attested source with its exact path.
        $entraDefinitionSource = New-SnapshotSource -Id entra-role-definitions -Kind graph-entra -Collections entraRoleDefinitions -ApiVersion v1.0 -Endpoint /roleManagement/directory/roleDefinitions -StartedAt $now
        $entraDefinitionSource.pages = 1
        $entraAssignmentSource = New-SnapshotSource -Id entra-role-assignments -Kind graph-entra -Collections entraRoleAssignments -ApiVersion v1.0 -Endpoint /roleManagement/directory/roleAssignments -StartedAt $now
        $entraAssignmentSource.pages = 1
        $pimActiveSource = New-SnapshotSource -Id pim-active-instances -Kind graph-pim -Collections pimActiveInstances -ApiVersion v1.0 -Endpoint /roleManagement/directory/roleAssignmentScheduleInstances -StartedAt $now
        $pimActiveSource.pages = 1
        $pimEligibleSource = New-SnapshotSource -Id pim-eligible-instances -Kind graph-pim -Collections pimEligibleInstances -ApiVersion v1.0 -Endpoint /roleManagement/directory/roleEligibilityScheduleInstances -StartedAt $now
        $pimEligibleSource.pages = 1
        $mdeSource = New-SnapshotSource -Id mde-machines -Kind mde-machines -Collections @('devices', 'deviceGroupObservations') -ApiVersion v1 -Endpoint /api/machines -StartedAt $now
        $mdeSource.pages = 1
        $allSources = @($defender, $entra, $entraDefinitionSource, $entraAssignmentSource, $pimActiveSource, $pimEligibleSource, $mdeSource)
        foreach ($source in $allSources) {
            Complete-SnapshotSource -Source $source -CompletedAt $now | Out-Null
        }

        $snapshot = New-TenantSnapshotEnvelope `
            -TenantId '11111111-1111-4111-8111-111111111111' `
            -TenantDisplayName 'Exporter extended contract fixture' `
            -Sources $allSources `
            -Data $data `
            -CapturedAt $now `
            -PublishedAt $now
        $snapshot.status | Should -BeExactly complete
        $path = Join-Path $TestDrive exporter-extended-contract-snapshot.json
        Write-TenantSnapshotFile -Snapshot $snapshot -Path $path | Out-Null

        $resultJson = & node (Join-Path $repoRoot 'scripts/validate-import.mjs') $path --json
        $LASTEXITCODE | Should -Be 0
        $result = @((($resultJson -join "`n") | ConvertFrom-Json -Depth 100))[0]
        $result.trust.schema.status | Should -BeExactly pass
        $result.trust.semantics.status | Should -BeExactly pass
        $result.trust.integrity.status | Should -BeExactly pass
        @($result.diagnostics).Count | Should -Be 0
    }
}

Describe 'Verbatim JSON parsing' {
    It 'keeps ISO timestamps as strings and preserves numbers, booleans and nesting' {
        $parsed = ConvertFrom-VerbatimJson -Json '{"capturedAt":"2026-07-17T10:00:00.000Z","count":140,"ratio":0.5,"active":true,"missing":null,"nested":{"startDateTime":"2026-07-01T08:00:00Z"},"list":["2026-07-17T10:00:00.000Z",7]}'
        $parsed.capturedAt | Should -BeOfType [string]
        $parsed.capturedAt | Should -BeExactly '2026-07-17T10:00:00.000Z'
        $parsed.count | Should -Be 140
        $parsed.ratio | Should -Be 0.5
        $parsed.active | Should -BeTrue
        $parsed.missing | Should -BeNullOrEmpty
        $parsed.nested.startDateTime | Should -BeOfType [string]
        $parsed.list[0] | Should -BeOfType [string]
        $parsed.list[1] | Should -Be 7
        (ConvertFrom-VerbatimJson -Json '') | Should -BeNullOrEmpty
    }

    It 'rejects exact duplicate and case-colliding object properties recursively' {
        { ConvertFrom-VerbatimJson -Json '{"id":"first","id":"second"}' } |
            Should -Throw '*duplicate or case-colliding property name*'
        { ConvertFrom-VerbatimJson -Json '{"outer":{"Id":"first","id":"second"}}' } |
            Should -Throw '*duplicate or case-colliding property name*'
    }
}

Describe 'MDE device-group aggregation' {
    It 'aggregates machines into deterministic observations and skips unassigned devices' {
        $machines = (Read-Fixture 'fixtures/graph/mde-machines.json').value
        $observations = ConvertTo-MdeDeviceGroupObservations -Machines $machines
        @($observations).Count | Should -Be 1
        $observation = @($observations)[0]
        $observation.id | Should -BeExactly '140'
        $observation.rbacGroupId | Should -Be 140
        $observation.rbacGroupName | Should -BeExactly 'EU Workstations'
        @($observation.deviceIds) | Should -Be @(
            'aabbccdd00112233445566778899aabbccdd0001',
            'aabbccdd00112233445566778899aabbccdd0002'
        )
        $observation.deviceCount | Should -Be 2
    }

    It 'pseudonymizes device host names and drops IP addresses under minimization' {
        $machines = (Read-Fixture 'fixtures/graph/mde-machines.json').value
        $protected = Protect-SnapshotPersonalData -InputObject $machines[0]
        $protected.computerDnsName | Should -Match '^device-[a-f0-9]{24}$'
        $protected.lastIpAddress | Should -BeNullOrEmpty
        $protected.lastExternalIpAddress | Should -BeNullOrEmpty
        @($machines[0].ipAddresses).Count | Should -Be 2
        $protected.Contains('ipAddresses') | Should -BeTrue
        $protected.ipAddresses | Should -BeNullOrEmpty
        ConvertTo-CanonicalJson $protected | Should -Not -Match '10\.10\.20|fe80|00155D'
        { Assert-SnapshotPersonalDataMinimized -Snapshot $protected } | Should -Not -Throw
        $protected.rbacGroupName | Should -BeExactly 'EU Workstations'
        $protected.id | Should -BeExactly $machines[0].id
        (Protect-SnapshotPersonalData -InputObject $protected).computerDnsName | Should -BeExactly $protected.computerDnsName
    }
}

Describe 'Bounded device-group CSV reader' {
    It 'reads valid strict UTF-8 CSV and accounts bytes and entities globally' {
        $path = Join-Path $TestDrive device-groups.csv
        [System.IO.File]::WriteAllText($path, "id,displayName`n140,EU Workstations`n141,Servers`n", [System.Text.UTF8Encoding]::new($false))
        $budget = New-SnapshotExportBudget -MaxRequests 1 -MaxResponseBytes 1024 -MaxEntities 10 -MaxElapsedSeconds 60

        $rows = @(Read-BoundedDeviceGroupCsv -Path $path -ExportBudget $budget)

        $rows.Count | Should -Be 2
        $rows[0].id | Should -BeExactly '140'
        $rows[0].displayName | Should -BeExactly 'EU Workstations'
        $budget.ResponseBytes | Should -Be (([System.IO.FileInfo]::new($path)).Length)
        $budget.Entities | Should -Be 2
    }

    It 'rejects oversized files, excess rows and overlong fields before retention' {
        $oversized = Join-Path $TestDrive oversized.csv
        [System.IO.File]::WriteAllText($oversized, "id,name`n1,abcdef`n", [System.Text.UTF8Encoding]::new($false))
        { Read-BoundedDeviceGroupCsv -Path $oversized -MaxBytes 8 } | Should -Throw '*8-byte limit*'

        $tooManyRows = Join-Path $TestDrive too-many.csv
        [System.IO.File]::WriteAllText($tooManyRows, "id,name`n1,a`n2,b`n3,c`n", [System.Text.UTF8Encoding]::new($false))
        { Read-BoundedDeviceGroupCsv -Path $tooManyRows -MaxRows 2 } | Should -Throw '*2-row limit*'

        $longField = Join-Path $TestDrive long-field.csv
        [System.IO.File]::WriteAllText($longField, "id,name`n1,abcdef`n", [System.Text.UTF8Encoding]::new($false))
        { Read-BoundedDeviceGroupCsv -Path $longField -MaxFieldCharacters 4 } | Should -Throw '*4-character limit*'
    }

    It 'fails before retaining a row that would exceed the shared entity limit' {
        $path = Join-Path $TestDrive entity-budget.csv
        [System.IO.File]::WriteAllText($path, "id,name`n1,a`n2,b`n3,c`n", [System.Text.UTF8Encoding]::new($false))
        $budget = New-SnapshotExportBudget -MaxRequests 1 -MaxResponseBytes 1024 -MaxEntities 2 -MaxElapsedSeconds 60

        { Read-BoundedDeviceGroupCsv -Path $path -ExportBudget $budget } | Should -Throw '*2-entity global limit*'
        $budget.Entities | Should -Be 2
    }
}

Describe 'UTF-8 output' {
    It 'writes canonical JSON without a BOM' {
        $now = [datetime]'2026-07-22T08:00:00Z'
        $source = New-SnapshotSource -Id defender-rbac -Kind graph-defender -Collections defenderRoleDefinitions -ApiVersion beta -Endpoint /roleManagement/defender/roleDefinitions -StartedAt $now
        $source.pages = 1
        Complete-SnapshotSource -Source $source -CompletedAt $now | Out-Null
        $snapshot = New-TenantSnapshotEnvelope -TenantId '11111111-1111-4111-8111-111111111111' -TenantDisplayName 'Ä Tenant' -Sources @($source) -Data (New-EmptySnapshotData) -CapturedAt $now -PublishedAt $now
        $path = Join-Path $TestDrive snapshot.json
        Write-TenantSnapshotFile -Snapshot $snapshot -Path $path | Should -BeExactly ([System.IO.Path]::GetFullPath($path))
        $bytes = [System.IO.File]::ReadAllBytes($path)
        ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeFalse
        ([System.IO.File]::ReadAllText($path)) | Should -Match 'Ä Tenant'
    }

    It 'rejects an oversized canonical snapshot before creating an output file' {
        $now = [datetime]'2026-07-22T08:00:00Z'
        $source = New-SnapshotSource -Id defender-rbac -Kind graph-defender -Collections defenderRoleDefinitions -ApiVersion beta -Endpoint /roleManagement/defender/roleDefinitions -StartedAt $now
        Complete-SnapshotSource -Source $source -CompletedAt $now | Out-Null
        $snapshot = New-TenantSnapshotEnvelope -TenantId '11111111-1111-4111-8111-111111111111' -TenantDisplayName ('X' * 200) -Sources @($source) -Data (New-EmptySnapshotData) -CapturedAt $now -PublishedAt $now
        $path = Join-Path $TestDrive oversized-output.json

        { Write-TenantSnapshotFile -Snapshot $snapshot -Path $path -MaxOutputBytes 64 } |
            Should -Throw '*64-byte output limit*'
        Test-Path -LiteralPath $path | Should -BeFalse
    }

    It 'creates and publishes into a previously missing nested output directory' {
        $now = [datetime]'2026-07-22T08:00:00Z'
        $source = New-SnapshotSource -Id defender-rbac -Kind graph-defender -Collections defenderRoleDefinitions -ApiVersion beta -Endpoint /roleManagement/defender/roleDefinitions -StartedAt $now
        $source.pages = 1
        Complete-SnapshotSource -Source $source -CompletedAt $now | Out-Null
        $snapshot = New-TenantSnapshotEnvelope -TenantId '11111111-1111-4111-8111-111111111111' -TenantDisplayName 'Nested Tenant' -Sources @($source) -Data (New-EmptySnapshotData) -CapturedAt $now -PublishedAt $now
        $path = Join-Path (Join-Path (Join-Path $TestDrive 'new-output') 'nested') 'snapshot.json'

        Write-TenantSnapshotFile -Snapshot $snapshot -Path $path |
            Should -BeExactly ([System.IO.Path]::GetFullPath($path))

        Test-Path -LiteralPath $path -PathType Leaf | Should -BeTrue
        ([System.IO.File]::ReadAllText($path)) | Should -Match 'defender-rbac-tenant-snapshot'
    }

    It 'does not report POSIX success when the post-rename directory fsync fails' -Skip:$IsWindows {
        $path = Join-Path $TestDrive directory-sync-failure.json
        InModuleScope DefenderRbacSnapshot -Parameters @{ OutputPath = $path } {
            param($OutputPath)

            Mock Sync-SnapshotDirectoryEntry {
                throw [System.IO.IOException]::new('injected directory fsync failure')
            }
            $now = [datetime]'2026-07-22T08:00:00Z'
            $source = New-SnapshotSource -Id defender-rbac -Kind graph-defender -Collections defenderRoleDefinitions -ApiVersion beta -Endpoint /roleManagement/defender/roleDefinitions -StartedAt $now
            $source.pages = 1
            Complete-SnapshotSource -Source $source -CompletedAt $now | Out-Null
            $snapshot = New-TenantSnapshotEnvelope -TenantId '11111111-1111-4111-8111-111111111111' -TenantDisplayName 'Fsync Failure Tenant' -Sources @($source) -Data (New-EmptySnapshotData) -CapturedAt $now -PublishedAt $now

            { Write-TenantSnapshotFile -Snapshot $snapshot -Path $OutputPath } |
                Should -Throw '*injected directory fsync failure*'

            # Rename has already published the complete file, but callers get no
            # success signal until the containing directory confirms durability.
            Test-Path -LiteralPath $OutputPath -PathType Leaf | Should -BeTrue
            Should -Invoke -CommandName Sync-SnapshotDirectoryEntry -Times 1 -Exactly
        }
    }

    It 'atomically replaces an existing POSIX file with a private 0600 snapshot' -Skip:$IsWindows {
        $now = [datetime]'2026-07-22T08:00:00Z'
        $source = New-SnapshotSource -Id defender-rbac -Kind graph-defender -Collections defenderRoleDefinitions -ApiVersion beta -Endpoint /roleManagement/defender/roleDefinitions -StartedAt $now
        $source.pages = 1
        Complete-SnapshotSource -Source $source -CompletedAt $now | Out-Null
        $snapshot = New-TenantSnapshotEnvelope -TenantId '11111111-1111-4111-8111-111111111111' -TenantDisplayName 'Private Tenant' -Sources @($source) -Data (New-EmptySnapshotData) -CapturedAt $now -PublishedAt $now
        $path = Join-Path $TestDrive private-snapshot.json
        [System.IO.File]::WriteAllText($path, 'stale')
        [System.IO.File]::SetUnixFileMode(
            $path,
            [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite -bor [System.IO.UnixFileMode]::GroupRead -bor [System.IO.UnixFileMode]::OtherRead
        )

        Write-TenantSnapshotFile -Snapshot $snapshot -Path $path | Out-Null

        $expectedMode = [System.IO.UnixFileMode]::UserRead -bor [System.IO.UnixFileMode]::UserWrite
        [System.IO.File]::GetUnixFileMode($path) | Should -Be $expectedMode
        ([System.IO.File]::ReadAllText($path)) | Should -Match 'defender-rbac-tenant-snapshot'
    }
}

Describe 'Module surface' {
    It 'imports without the unapproved-verb warning' {
        $warnings = $null
        Import-Module (Join-Path $repoRoot 'src/powershell/DefenderRbacSnapshot.psm1') -Force -WarningVariable warnings -WarningAction SilentlyContinue
        @($warnings).Count | Should -Be 0
        $verbs = @(Get-Verb | ForEach-Object Verb)
        foreach ($command in @(Get-Command -Module DefenderRbacSnapshot)) {
            $command.Verb | Should -BeIn $verbs
        }
    }
}

Describe 'Request invokers outside the module scope' {
    # Regression: GetNewClosure detached the Graph invoker from the module, so
    # every real export failed with CommandNotFoundException before this fix.
    It 'dispatches a Graph request through New-GraphRequestInvoker' {
        $captured = [System.Collections.Generic.List[string]]::new()
        $httpInvoker = {
            param($request, $completionOption, $cancellationToken)
            $captured.Add("$($request.Method.Method) $($request.RequestUri.AbsoluteUri) $($request.Headers.Authorization.Scheme) $($request.Headers.Authorization.Parameter)")
            $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
            $response.Content = [System.Net.Http.StringContent]::new('{"value":[{"id":"11111111-1111-4111-8111-111111111111"}]}', [System.Text.Encoding]::UTF8, 'application/json')
            return $response
        }.GetNewClosure()
        $token = ConvertTo-SecureString 'outside-scope-graph-token' -AsPlainText -Force
        $invoker = New-GraphRequestInvoker -AccessToken $token -GraphEndpoint 'https://graph.microsoft.com' -HttpInvoker $httpInvoker

        $result = Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/organization' -RequestInvoker $invoker -ExportBudget (New-SnapshotExportBudget)

        @($result.Items).Count | Should -Be 1
        $captured.Count | Should -Be 1
        $captured[0] | Should -BeExactly 'GET https://graph.microsoft.com/v1.0/organization Bearer outside-scope-graph-token'
    }

    It 'dispatches an MDE request through New-MdeRequestInvoker without an exported helper' {
        Get-Command Invoke-SnapshotMdeHttpRequest -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        $captured = [System.Collections.Generic.List[string]]::new()
        $httpInvoker = {
            param($request, $completionOption, $cancellationToken)
            $captured.Add("$($request.RequestUri.AbsoluteUri) $($request.Headers.Authorization.Parameter)")
            $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::OK)
            $response.Content = [System.Net.Http.StringContent]::new('{"value":[]}', [System.Text.Encoding]::UTF8, 'application/json')
            return $response
        }.GetNewClosure()
        $token = ConvertTo-SecureString 'outside-scope-mde-token' -AsPlainText -Force
        $invoker = New-MdeRequestInvoker -AccessToken $token -HttpInvoker $httpInvoker

        $result = Invoke-GraphCollection -Uri 'https://api.security.microsoft.com/api/machines' -RequestInvoker $invoker -ExportBudget (New-SnapshotExportBudget)

        $result.Pages | Should -Be 1
        $captured[0] | Should -BeExactly 'https://api.security.microsoft.com/api/machines outside-scope-mde-token'
    }
}

Describe 'Personal-data minimization keeps the array structure' {
    # Regression: the pipeline unrolled @() to $null and @('x') to 'x', which
    # made every minimized snapshot schema-invalid.
    It 'preserves empty, single-item and nested arrays' {
        $document = [ordered]@{
            empty = @()
            single = @('55555555-5555-4555-8555-555555555555')
            nested = @(@('a'), @('b', 'c'))
            list = [System.Collections.Generic.List[object]]::new()
            members = @([ordered]@{ userPrincipalName = 'ada.analyst@contoso.example'; '@odata.type' = '#microsoft.graph.user' })
        }
        $protected = Protect-SnapshotPersonalData -InputObject $document -PseudonymizationSalt ([byte[]] (1..32))

        , $protected.empty | Should -BeOfType [System.Array]
        $protected.empty.Count | Should -Be 0
        , $protected.single | Should -BeOfType [System.Array]
        $protected.single[0] | Should -BeExactly '55555555-5555-4555-8555-555555555555'
        $protected.nested.Count | Should -Be 2
        , $protected.nested[0] | Should -BeOfType [System.Array]
        $protected.nested[1].Count | Should -Be 2
        , $protected.list | Should -BeOfType [System.Array]
        $protected.members.Count | Should -Be 1
        $protected.members[0].userPrincipalName | Should -Match '^person-[a-f0-9]{24}$'
        ConvertTo-CanonicalJson $protected | Should -Match '"empty":\[\],"list":\[\],"members":\[\{'
    }

    It 'keeps a complete envelope schema-shaped after minimization' {
        $now = [datetime]'2026-07-22T08:00:00Z'
        $source = New-SnapshotSource -Id defender-rbac -Kind graph-defender -Collections defenderRoleDefinitions -ApiVersion beta -Endpoint /roleManagement/defender/roleDefinitions -StartedAt $now
        $source.pages = 1
        Complete-SnapshotSource -Source $source -CompletedAt $now | Out-Null
        $snapshot = New-TenantSnapshotEnvelope -TenantId '11111111-1111-4111-8111-111111111111' -TenantDisplayName 'Array tenant' -VerifiedDomains @('contoso.example') -Sources @($source) -Data (New-EmptySnapshotData) -CapturedAt $now -PublishedAt $now
        $protected = Protect-SnapshotPersonalData -InputObject $snapshot

        Assert-TenantSnapshotStructure -Snapshot (ConvertFrom-VerbatimJson -Json (ConvertTo-CanonicalJson $protected)) | Should -BeTrue
        , $protected.tenant.verifiedDomains | Should -BeOfType [System.Array]
        , $protected.sources[0].collections | Should -BeOfType [System.Array]
        , $protected.sources[0].errors | Should -BeOfType [System.Array]
    }
}

Describe 'Snapshot structure check before publication' {
    It 'rejects scalars where the schema requires arrays' {
        $document = ConvertFrom-VerbatimJson -Json '{"requiredCollections":"principals","tenant":{"verifiedDomains":"contoso.example"},"sources":[{"collections":"principals","requestIds":[],"errors":null}],"data":{"defenderRoleDefinitions":[],"defenderRoleAssignments":[{"payload":{"principalIds":"44444444-4444-4444-8444-444444444444"}}],"defenderCustomAppScopes":[],"entraRoleDefinitions":[],"entraRoleAssignments":[],"pimActiveInstances":[],"pimEligibleInstances":[],"principals":[],"groupMemberships":[],"devices":[],"deviceGroupObservations":[]}}'
        { Assert-TenantSnapshotStructure -Snapshot $document } |
            Should -Throw '*/requiredCollections, /tenant/verifiedDomains, /sources/0/collections, /sources/0/errors, /data/defenderRoleAssignments/0/payload/principalIds must be an array*'
    }
}

Describe 'Canonical JSON with dictionary member names as properties' {
    # Regression: PowerShell resolved $dictionary.Keys to an entry named Keys,
    # which corrupted the canonical JSON and the content hash.
    It 'serializes Keys, Values and Count as ordinary properties' {
        $parsed = ConvertFrom-VerbatimJson -Json '{"a":1,"Keys":["zz"],"Count":5,"Values":null}'
        ConvertTo-CanonicalJson $parsed | Should -BeExactly '{"Count":5,"Keys":["zz"],"Values":null,"a":1}'
        Get-RecordPropertyValue -InputObject $parsed -Name 'a' | Should -Be 1
        $lower = ConvertFrom-VerbatimJson -Json '{"a":1,"keys":"x"}'
        ConvertTo-CanonicalJson $lower | Should -BeExactly '{"a":1,"keys":"x"}'
    }

    It 'produces a content hash that the Node import runtime confirms' {
        $now = [datetime]::UtcNow
        $data = New-EmptySnapshotData
        $data.defenderRoleDefinitions.Add((New-SnapshotEntity -SourceId 'role-keys' -SourceKind graph-defender -CapturedAt $now -Payload ([ordered]@{
                        id = 'role-keys'
                        displayName = 'Role with dictionary member names'
                        Keys = @('zz')
                        Count = 5
                        rolePermissions = @()
                    })))
        $source = New-SnapshotSource -Id defender-rbac -Kind graph-defender -Collections @('defenderRoleDefinitions', 'defenderRoleAssignments', 'defenderCustomAppScopes') -ApiVersion beta -Endpoint /roleManagement/defender -StartedAt $now
        $source.pages = 3
        Complete-SnapshotSource -Source $source -CompletedAt $now | Out-Null
        $snapshot = New-TenantSnapshotEnvelope -TenantId '11111111-1111-4111-8111-111111111111' -TenantDisplayName 'Keys tenant' -Sources @($source) -Data $data -CapturedAt $now -PublishedAt $now
        $path = Join-Path $TestDrive 'keys-snapshot.json'
        Write-TenantSnapshotFile -Snapshot $snapshot -Path $path | Out-Null

        [System.IO.File]::ReadAllText($path) | Should -Match '"Count":5,"Keys":\["zz"\]'
        $result = @((((& node (Join-Path $repoRoot 'scripts/validate-import.mjs') $path --json) -join "`n") | ConvertFrom-Json -Depth 100))[0]
        $result.trust.integrity.status | Should -BeExactly pass
    }
}

Describe 'Retry of transient Graph and MDE failures' {
    It 'retries 503 and 504 with Retry-After without the former 60-second cap' {
        $statuses = [System.Collections.Generic.Queue[int]]::new([int[]] @(503, 504, 200))
        $sleeps = [System.Collections.Generic.List[int]]::new()
        $request = {
            param($method, $uri, $body, $remainingExportSeconds)
            $status = $statuses.Dequeue()
            $responseBody = if ($status -eq 200) { [ordered]@{ value = @([ordered]@{ id = 'role-1' }) } } else { [ordered]@{ error = [ordered]@{ code = 'ServiceUnavailable' } } }
            return [pscustomobject]@{ StatusCode = $status; Headers = @{ 'Retry-After' = '120' }; Body = $responseBody }
        }.GetNewClosure()
        $sleeper = { param($seconds) $sleeps.Add([int] $seconds) }.GetNewClosure()

        $result = Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -RequestInvoker $request -Sleeper $sleeper

        $result.Retries | Should -Be 2
        @($result.Items).Count | Should -Be 1
        @($sleeps) | Should -Be @(120, 120)
    }

    It 'honors an HTTP-date Retry-After' {
        $now = [DateTimeOffset]::Parse('2026-08-09T10:00:00Z')
        $attempts = [ref] 0
        $sleeps = [System.Collections.Generic.List[int]]::new()
        $request = {
            param($method, $uri, $body, $remainingExportSeconds)
            $attempts.Value += 1
            if ($attempts.Value -eq 1) {
                return [pscustomobject]@{ StatusCode = 429; Headers = @{ 'Retry-After' = $now.AddSeconds(42).ToString('r') }; Body = $null }
            }
            return [pscustomobject]@{ StatusCode = 200; Headers = @{}; Body = [ordered]@{ value = @() } }
        }.GetNewClosure()
        $sleeper = { param($seconds) $sleeps.Add([int] $seconds) }.GetNewClosure()

        Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -RequestInvoker $request -Sleeper $sleeper -Clock { $now }.GetNewClosure() | Out-Null

        @($sleeps) | Should -Be @(42)
    }

    It 'stops cleanly when Retry-After exceeds the collection time limit' {
        $request = {
            param($method, $uri, $body, $remainingExportSeconds)
            return [pscustomobject]@{ StatusCode = 503; Headers = @{ 'Retry-After' = '3600' }; Body = $null }
        }
        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -RequestInvoker $request -MaxElapsedSeconds 600 -Sleeper { param($seconds) throw 'must not sleep' } } |
            Should -Throw '*Retry delay would exceed the 600-second collection time limit*'
    }

    It 'reports a persistent 503 with the attempt count and endpoint' {
        $request = {
            param($method, $uri, $body, $remainingExportSeconds)
            return [pscustomobject]@{ StatusCode = 503; Headers = @{ 'Retry-After' = '1' }; Body = [ordered]@{ error = [ordered]@{ code = 'ServiceUnavailable'; message = 'RAW-DETAIL' } } }
        }
        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions' -MaxRetries 2 -RequestInvoker $request -Sleeper { param($seconds) } } |
            Should -Throw '*temporarily unavailable for https://graph.microsoft.com/beta/roleManagement/defender/roleDefinitions after 3 attempts (HTTP 503, error code ServiceUnavailable)*'
    }

    It 'retries a connection failure but never an oversized response' {
        $attempts = [ref] 0
        $request = {
            param($method, $uri, $body, $remainingExportSeconds)
            $attempts.Value += 1
            if ($attempts.Value -eq 1) {
                $exception = [System.InvalidOperationException]::new('synthetic connection reset')
                $exception.Data['FailureKind'] = 'transport'
                $exception.Data['BoundaryKind'] = 'graph-http-failed'
                throw $exception
            }
            return [pscustomobject]@{ StatusCode = 200; Headers = @{}; Body = [ordered]@{ value = @() } }
        }.GetNewClosure()
        $result = Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/organization' -RequestInvoker $request -Sleeper { param($seconds) }
        $result.Retries | Should -Be 1
        $attempts.Value | Should -Be 2

        $oversizedAttempts = [ref] 0
        $oversized = {
            param($method, $uri, $body, $remainingExportSeconds)
            $oversizedAttempts.Value += 1
            $exception = [System.InvalidOperationException]::new('synthetic oversized response')
            $exception.Data['FailureKind'] = 'transport'
            $exception.Data['BoundaryKind'] = 'response-too-large'
            throw $exception
        }.GetNewClosure()
        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/organization' -RequestInvoker $oversized -Sleeper { param($seconds) } } |
            Should -Throw '*synthetic oversized response*'
        $oversizedAttempts.Value | Should -Be 1
    }
}

Describe 'Service-specific HTTP diagnostics' {
    It 'names the Defender for Endpoint audience for an MDE 403' {
        $request = {
            param($method, $uri, $body, $remainingExportSeconds)
            return [pscustomobject]@{ StatusCode = 403; Headers = @{}; Body = [ordered]@{ error = [ordered]@{ code = 'Forbidden'; message = 'tenant detail' } } }
        }
        $message = $null
        try {
            Invoke-GraphCollection -Uri 'https://api.security.microsoft.com/api/machines' -RequestInvoker $request
        }
        catch {
            $message = $_.Exception.Message
            $_.Exception.Data['Service'] | Should -BeExactly 'Mde'
            $_.Exception.Data['ServiceErrorCode'] | Should -BeExactly 'Forbidden'
        }
        $message | Should -Match 'Microsoft Defender for Endpoint denied the request to https://api\.security\.microsoft\.com/api/machines \(HTTP 403, error code Forbidden\)'
        $message | Should -Match 'https://api\.securitycenter\.microsoft\.com'
        $message | Should -Match 'Machine\.Read'
        $message | Should -Not -Match 'tenant detail|Microsoft Graph'
    }

    It 'names RoleManagement.Read.Directory for a directory role 403 and Member.Read.Hidden for groups' {
        $request = {
            param($method, $uri, $body, $remainingExportSeconds)
            return [pscustomobject]@{ StatusCode = 403; Headers = @{}; Body = $null }
        }
        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments' -RequestInvoker $request } |
            Should -Throw '*RoleManagement.Read.Directory*'
        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/groups/44444444-4444-4444-8444-444444444444/transitiveMembers' -RequestInvoker $request } |
            Should -Throw '*Member.Read.Hidden*'
        { Invoke-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/defender/roleAssignments' -RequestInvoker $request } |
            Should -Throw '*RoleManagement.Read.Defender*Security Administrator*'
    }

    It 'classifies a missing PIM license as unavailable instead of a failed read' {
        $request = {
            param($method, $uri, $body, $remainingExportSeconds)
            return [pscustomobject]@{ StatusCode = 400; Headers = @{}; Body = [ordered]@{ error = [ordered]@{ code = 'AadPremiumLicenseRequired'; message = 'license detail' } } }
        }
        $exception = $null
        try {
            Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilityScheduleInstances?$expand=roleDefinition' -RequestInvoker $request
        }
        catch {
            $exception = $_.Exception
        }
        $exception.Data['LicenseRequired'] | Should -BeTrue
        $exception.Message | Should -Match 'Microsoft Entra ID P2 or Microsoft Entra ID Governance'

        $otherPath = $null
        try {
            Invoke-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions' -RequestInvoker $request
        }
        catch {
            $otherPath = $_.Exception
        }
        $otherPath.Data.Contains('LicenseRequired') | Should -BeFalse
    }
}

Describe 'Source status classification' {
    InModuleScope DefenderRbacSnapshot {
        It 'derives complete, partial, forbidden, unavailable and failed like the Node collector' {
            $now = [datetime]'2026-07-22T08:00:00Z'
            $new = { New-SnapshotSource -Id s -Kind graph-entra -Collections entraRoleAssignments -ApiVersion v1.0 -Endpoint /roleManagement/directory/roleAssignments -StartedAt $now }

            $complete = & $new; $complete.pages = 1
            (Complete-SnapshotSource -Source $complete -CompletedAt $now).status | Should -BeExactly complete

            $partial = & $new; $partial.pages = 2
            Add-SnapshotSourceError -Source $partial -Code graph.http-403 -Message 'x' | Out-Null
            (Complete-SnapshotSource -Source $partial -CompletedAt $now).status | Should -BeExactly partial

            $forbidden = & $new
            Add-SnapshotSourceError -Source $forbidden -Code mde.http-403 -Message 'x' | Out-Null
            (Complete-SnapshotSource -Source $forbidden -CompletedAt $now).status | Should -BeExactly forbidden

            $unavailable = & $new
            Add-SnapshotSourceError -Source $unavailable -Code graph.pim-license-required -Message 'x' | Out-Null
            (Complete-SnapshotSource -Source $unavailable -CompletedAt $now).status | Should -BeExactly unavailable

            $failed = & $new
            Add-SnapshotSourceError -Source $failed -Code graph.http-500 -Message 'x' | Out-Null
            (Complete-SnapshotSource -Source $failed -CompletedAt $now).status | Should -BeExactly failed
        }
    }
}

Describe 'Delegated scope verification accepts a read-only superset' {
    InModuleScope DefenderRbacSnapshot {
        It 'accepts previously consented read-only and OpenID Connect scopes and reports them' {
            $result = Assert-SnapshotTokenScopes `
                -ReturnedScope 'RoleManagement.Read.Defender Directory.Read.All RoleManagement.Read.Directory User.Read profile openid email' `
                -GraphEndpoint 'https://graph.microsoft.com' `
                -RequiredScopes @('RoleManagement.Read.Defender', 'Directory.Read.All')
            @($result.AdditionalReadOnlyScopes) | Should -Be @('email', 'openid', 'profile', 'RoleManagement.Read.Directory', 'User.Read')
        }

        It 'accepts fully qualified scopes of the expected resource' {
            $result = Assert-SnapshotTokenScopes `
                -ReturnedScope 'https://api.securitycenter.microsoft.com/Machine.Read https://api.securitycenter.microsoft.com/Alert.Read' `
                -ResourceOrigin 'https://api.securitycenter.microsoft.com' `
                -RequiredScopes @('Machine.Read')
            @($result.AdditionalReadOnlyScopes) | Should -Be @('Alert.Read')
        }

        It 'fails closed for a consented write-capable or unknown additional scope' {
            foreach ($scope in @('User.ReadWrite.All', 'Directory.AccessAsUser.All', 'RoleManagement.ReadWrite.Defender', 'Mail.Send', 'Machine.Isolate', 'Sites.Selected', 'https://graph.microsoft.com/.default')) {
                {
                    Assert-SnapshotTokenScopes `
                        -ReturnedScope "RoleManagement.Read.Defender Directory.Read.All $scope" `
                        -GraphEndpoint 'https://graph.microsoft.com' `
                        -RequiredScopes @('RoleManagement.Read.Defender', 'Directory.Read.All')
                } | Should -Throw '*which is not read-only*'
            }
        }

        It 'classifies read-only scope names conservatively' {
            foreach ($scope in @('User.Read', 'User.ReadBasic.All', 'Directory.Read.All', 'Member.Read.Hidden', 'Machine.Read', 'offline_access')) {
                Test-SnapshotReadOnlyScope -Scope $scope | Should -BeTrue
            }
            foreach ($scope in @('User.ReadWrite', 'TeamMember.ReadWriteNonOwnerRole.All', 'DeviceManagementManagedDevices.PrivilegedOperations.All', 'User.Invite.All', 'User.Export.All', 'Machine.Read.Write', 'Read', '.default', 'user_impersonation')) {
                Test-SnapshotReadOnlyScope -Scope $scope | Should -BeFalse
            }
        }

        It 'requests the legacy MDE token resource for Machine.Read' {
            @(Get-SnapshotMdeDelegatedScopes -Environment Global -RequiredScopes @('Machine.Read')) |
                Should -Be @('https://api.securitycenter.microsoft.com/Machine.Read')
            { Get-SnapshotMdeDelegatedScopes -Environment USGov -RequiredScopes @('Machine.Read') } | Should -Throw '*global commercial cloud*'
            { Get-SnapshotMdeDelegatedScopes -Environment Global -RequiredScopes @('Machine.ReadWrite') } | Should -Throw '*allowlist*'
        }

        It 'reports a token response without scope as a missing required scope' {
            # Regression (review): an empty scope string used to fail as a
            # parameter-binding error without naming the missing scope.
            {
                Assert-SnapshotTokenScopes -ReturnedScope '' -GraphEndpoint 'https://graph.microsoft.com' -RequiredScopes @('RoleManagement.Read.Defender')
            } | Should -Throw '*missing required scope ''RoleManagement.Read.Defender''*'
        }

        It 'names the WindowsDefenderATP permission when the second MDE sign-in is rejected' {
            $rejectingInvoker = {
                param($request, $completionOption, $cancellationToken)
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]::BadRequest)
                $response.Content = [System.Net.Http.StringContent]::new('{"error":"invalid_scope"}', [System.Text.UTF8Encoding]::new($false), 'application/json')
                return $response
            }
            {
                Get-SnapshotMdeDeviceCodeToken `
                    -TenantId '11111111-1111-4111-8111-111111111111' `
                    -ClientId 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' `
                    -Environment Global `
                    -HttpInvoker $rejectingInvoker `
                    -PromptWriter { param($prompt) }
            } | Should -Throw '*invalid_scope*WindowsDefenderATP > Machine.Read*'
            $graphError = $null
            try {
                Get-SnapshotGraphDeviceCodeToken `
                    -TenantId '11111111-1111-4111-8111-111111111111' `
                    -ClientId 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' `
                    -Environment Global `
                    -RequiredScopes @('RoleManagement.Read.Defender') `
                    -HttpInvoker $rejectingInvoker `
                    -PromptWriter { param($prompt) } | Out-Null
            }
            catch {
                $graphError = $_.Exception.Message
            }
            $graphError | Should -Match 'invalid_scope'
            $graphError | Should -Not -Match 'WindowsDefenderATP'
        }
    }
}

Describe 'Portal device-group CSV conversion' {
    # Regression: iterating $row.PSObject.Properties on the ordered dictionary
    # dropped every CSV value, and accessGroupIds stayed a string.
    It 'keeps every value, the portal ID and splits accessGroupIds into GUIDs' {
        $row = [ordered]@{
            id = 'dg-tier0'
            name = 'Tier-0-Systeme'
            rank = '1'
            remediation = 'Semi - approval required for all folders'
            rules = 'DeviceTag Equals Tier0'
            accessGroupIds = ' 44444444-4444-4444-8444-444444444444; 66666666-6666-4666-8666-666666666666 | 44444444-4444-4444-8444-444444444444 '
            deviceIds = 'aabbccdd00112233445566778899aabbccdd0001'
            Keys = 'shadow check'
            notes = 'Manuell im Portal geprüft'
        }
        $converted = ConvertTo-PortalDeviceGroupPayload -Row $row -RowNumber 1

        $converted.SourceId | Should -BeExactly 'dg-tier0'
        $converted.Payload.id | Should -BeExactly 'dg-tier0'
        $converted.Payload.name | Should -BeExactly 'Tier-0-Systeme'
        $converted.Payload.rank | Should -BeExactly '1'
        $converted.Payload.notes | Should -BeExactly 'Manuell im Portal geprüft'
        $converted.Payload['Keys'] | Should -BeExactly 'shadow check'
        , $converted.Payload.accessGroupIds | Should -BeOfType [System.Array]
        @($converted.Payload.accessGroupIds) | Should -Be @('44444444-4444-4444-8444-444444444444', '66666666-6666-4666-8666-666666666666')
        @($converted.Payload.deviceIds) | Should -Be @('aabbccdd00112233445566778899aabbccdd0001')
    }

    It 'canonicalizes an Id column, derives a row ID and keeps empty lists as arrays' {
        $withCasing = ConvertTo-PortalDeviceGroupPayload -Row ([ordered]@{ Id = ' dg-1 '; AccessGroupIds = '' }) -RowNumber 3
        @($withCasing.Payload.get_Keys()) | Should -BeExactly @('id', 'accessGroupIds')
        $withCasing.Payload.id | Should -BeExactly 'dg-1'
        , $withCasing.Payload.accessGroupIds | Should -BeOfType [System.Array]
        $withCasing.Payload.accessGroupIds.Count | Should -Be 0

        $withoutId = ConvertTo-PortalDeviceGroupPayload -Row ([ordered]@{ name = 'No ID' }) -RowNumber 7
        $withoutId.SourceId | Should -BeExactly 'portal-device-group-row-7'
        $withoutId.Payload.id | Should -BeExactly 'portal-device-group-row-7'

        $groupId = ConvertTo-PortalDeviceGroupPayload -Row ([ordered]@{ 'Group ID' = '140'; name = 'EU' }) -RowNumber 1
        $groupId.SourceId | Should -BeExactly '140'
        $groupId.Payload['Group ID'] | Should -BeExactly '140'
    }

    It 'rejects an access group that is not an Entra object ID' {
        { ConvertTo-PortalDeviceGroupPayload -Row ([ordered]@{ id = 'dg'; accessGroupIds = 'group-guid' }) -RowNumber 2 } |
            Should -Throw '*data row 2, column accessGroupIds*group-guid*'
    }

    It 'detects semicolon and tab delimited files from the header line' {
        $semicolon = Join-Path $TestDrive 'device-groups-semicolon.csv'
        [System.IO.File]::WriteAllText($semicolon, "id;name;accessGroupIds`r`ndg-1;Tier 0;44444444-4444-4444-8444-444444444444,66666666-6666-4666-8666-666666666666`r`n", [System.Text.UTF8Encoding]::new($true))
        $rows = @(Read-BoundedDeviceGroupCsv -Path $semicolon)
        $rows.Count | Should -Be 1
        @($rows[0].get_Keys()) | Should -BeExactly @('id', 'name', 'accessGroupIds')
        $rows[0]['name'] | Should -BeExactly 'Tier 0'
        @((ConvertTo-PortalDeviceGroupPayload -Row $rows[0] -RowNumber 1).Payload.accessGroupIds).Count | Should -Be 2

        $tab = Join-Path $TestDrive 'device-groups-tab.csv'
        [System.IO.File]::WriteAllText($tab, "id`tname`ndg-2`tServers`n", [System.Text.UTF8Encoding]::new($false))
        @(Read-BoundedDeviceGroupCsv -Path $tab)[0]['name'] | Should -BeExactly 'Servers'

        $quoted = Join-Path $TestDrive 'device-groups-quoted.csv'
        [System.IO.File]::WriteAllText($quoted, "id,""name;with;semicolons""`n1,a`n", [System.Text.UTF8Encoding]::new($false))
        @(@(Read-BoundedDeviceGroupCsv -Path $quoted)[0].get_Keys()) | Should -Be @('id', 'name;with;semicolons')
    }

    It 'names the Excel export format when the CSV is not UTF-8' {
        $latin1 = Join-Path $TestDrive 'device-groups-latin1.csv'
        [System.IO.File]::WriteAllBytes($latin1, [byte[]] @(0x69, 0x64, 0x0A, 0x47, 0x72, 0xFC, 0x6E, 0x0A))
        { Read-BoundedDeviceGroupCsv -Path $latin1 } | Should -Throw '*CSV UTF-8*'
    }
}

Describe 'MDE device-group aggregation parity' {
    It 'keeps a missing group name null and sorts ordinally' {
        $machines = @(
            [ordered]@{ id = 'b'; rbacGroupId = 20 },
            [ordered]@{ id = 'a'; rbacGroupId = 20; rbacGroupName = $null },
            [ordered]@{ id = 'c'; rbacGroupId = 3; rbacGroupName = 'Three' }
        )
        $observations = @(ConvertTo-MdeDeviceGroupObservations -Machines $machines)
        @($observations.id) | Should -Be @('20', '3')
        $observations[0].rbacGroupName | Should -BeNullOrEmpty
        $observations[0].Contains('rbacGroupName') | Should -BeTrue
        @($observations[0].deviceIds) | Should -Be @('a', 'b')
        ConvertTo-CanonicalJson $observations[0] | Should -Match '"rbacGroupName":null'
    }
}

Describe 'POSIX directory descriptor flags' -Skip:$IsWindows {
    # Regression: 0x10000 is O_DIRECT on arm64, so open() failed with EINVAL
    # and no snapshot could be written on Linux arm64.
    InModuleScope DefenderRbacSnapshot {
        It 'uses the architecture-specific O_DIRECTORY value' {
            Initialize-SnapshotPosixDirectorySync
            $native = [DefenderRbacSnapshot.Native.PosixDirectorySyncV2]
            $native::GetLinuxDirectoryOpenFlags([System.Runtime.InteropServices.Architecture]::X64) | Should -Be 0x90000
            $native::GetLinuxDirectoryOpenFlags([System.Runtime.InteropServices.Architecture]::Arm64) | Should -Be 0x84000
            $native::GetLinuxDirectoryOpenFlags([System.Runtime.InteropServices.Architecture]::Ppc64le) | Should -Be 0x84000
            { $native::GetLinuxDirectoryOpenFlags([System.Runtime.InteropServices.Architecture]::Wasm) } | Should -Throw '*no verified O_DIRECTORY value*'
        }

        It 'opens a directory and rejects a regular file with ENOTDIR' {
            Initialize-SnapshotPosixDirectorySync
            $handle = Open-SnapshotDirectorySyncHandle -Directory $TestDrive
            try {
                $handle.IsInvalid | Should -BeFalse
            }
            finally {
                $handle.Dispose()
            }
            $file = Join-Path $TestDrive 'not-a-directory.txt'
            [System.IO.File]::WriteAllText($file, 'x')
            { Open-SnapshotDirectorySyncHandle -Directory $file } | Should -Throw '*errno 20*'
        }
    }
}

Describe 'Paths relative to the PowerShell location' {
    It 'writes a relative snapshot path below the current location, not the process directory' {
        $now = [datetime]'2026-07-22T08:00:00Z'
        $source = New-SnapshotSource -Id defender-rbac -Kind graph-defender -Collections defenderRoleDefinitions -ApiVersion beta -Endpoint /roleManagement/defender/roleDefinitions -StartedAt $now
        $source.pages = 1
        Complete-SnapshotSource -Source $source -CompletedAt $now | Out-Null
        $snapshot = New-TenantSnapshotEnvelope -TenantId '11111111-1111-4111-8111-111111111111' -TenantDisplayName 'Relative Tenant' -Sources @($source) -Data (New-EmptySnapshotData) -CapturedAt $now -PublishedAt $now
        $location = Join-Path $TestDrive 'relative-location'
        [System.IO.Directory]::CreateDirectory($location) | Out-Null
        Push-Location -LiteralPath $location
        try {
            $written = Write-TenantSnapshotFile -Snapshot $snapshot -Path 'relative-snapshot.json'
        }
        finally {
            Pop-Location
        }
        $written | Should -BeExactly ([System.IO.Path]::GetFullPath((Join-Path $location 'relative-snapshot.json')))
        Test-Path -LiteralPath $written -PathType Leaf | Should -BeTrue
    }
}

Describe 'Exporter help and parameter contract' {
    BeforeAll {
        $exporterPath = Join-Path $repoRoot 'Export-DefenderRbacSnapshot.ps1'
    }

    # Regression: #requires directly before the help block hid the whole help.
    It 'exposes the comment-based help with a description for every parameter' {
        $help = Get-Help $exporterPath -Full
        $help.Synopsis | Should -Match 'Exports a read-only Microsoft Defender XDR Unified RBAC tenant snapshot'
        $common = [System.Management.Automation.PSCmdlet]::CommonParameters + [System.Management.Automation.PSCmdlet]::OptionalCommonParameters
        $declared = @((Get-Command $exporterPath).Parameters.Keys | Where-Object { $_ -notin $common })
        $documented = @($help.parameters.parameter)
        $documented.Count | Should -Be $declared.Count
        foreach ($parameter in $documented) {
            (@($parameter.description | ForEach-Object Text) -join ' ').Trim() | Should -Not -BeNullOrEmpty -Because "parameter $($parameter.name) needs help text"
        }
        @($help.examples.example).Count | Should -BeGreaterOrEqual 8
        ((@($help.alertSet.alert | ForEach-Object Text) -join ' ') -replace '\s+', ' ') | Should -Match 'Microsoft returns every scope previously consented'
    }

    It 'binds only TenantId by position' {
        $parameters = (Get-Command $exporterPath).Parameters
        @($parameters['TenantId'].ParameterSets.Values)[0].Position | Should -Be 0
        foreach ($name in @('OutFile', 'AnalysisProfile', 'GraphClientId', 'GraphAccessToken', 'MdeAccessToken', 'DeviceGroupCsv')) {
            @($parameters[$name].ParameterSets.Values)[0].Position | Should -BeLessThan 0 -Because "$name must be named"
        }
    }

    It 'names the limit of PIM for Groups in the help' {
        $text = (@((Get-Help $exporterPath -Parameter IncludePim).description.Text) -join ' ') -replace '\s+', ' '
        $text | Should -Match 'eligible members of groups that are enabled for PIM \(PIM for Groups\) are not read'
    }

    It 'prints the unblock command when the execution policy refuses the module' {
        # Execution policies exist on Windows only; the copy raises the same error.
        $copy = Join-Path $TestDrive 'blocked copy'
        [System.IO.Directory]::CreateDirectory((Join-Path $copy 'src/powershell')) | Out-Null
        Copy-Item -LiteralPath $exporterPath -Destination $copy
        [System.IO.File]::WriteAllText((Join-Path $copy 'src/powershell/DefenderRbacSnapshot.psm1'), "throw [System.Management.Automation.PSSecurityException]::new('DefenderRbacSnapshot.psm1 cannot be loaded. It is not digitally signed.')")
        $output = & (Get-Process -Id $PID).Path -NoLogo -NoProfile -NonInteractive -File (Join-Path $copy 'Export-DefenderRbacSnapshot.ps1') -TenantId 11111111-1111-4111-8111-111111111111 2>&1
        $LASTEXITCODE | Should -Be 1
        $text = (@($output) -join "`n") -replace '\e\[[0-9;]*m'
        $text | Should -Match 'execution policy blocks a script file'
        $text | Should -Match 'It is not digitally signed'
        $text | Should -Match ([regex]::Escape('Get-ChildItem -Recurse -Include *.ps1,*.psm1 | Unblock-File'))
    }

    It 'works after the printed command in a copy that carries the Windows download mark' -Skip:(-not $IsWindows) {
        $copy = Join-Path $TestDrive 'downloaded'
        [System.IO.Directory]::CreateDirectory((Join-Path $copy 'src/powershell')) | Out-Null
        $modulePath = Join-Path $copy 'src/powershell/DefenderRbacSnapshot.psm1'
        Copy-Item -LiteralPath $exporterPath -Destination $copy
        Copy-Item -LiteralPath (Join-Path $repoRoot 'src/powershell/DefenderRbacSnapshot.psm1') -Destination $modulePath
        Set-Content -LiteralPath $modulePath -Stream Zone.Identifier -Value @('[ZoneTransfer]', 'ZoneId=3')
        $arguments = @('-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File', (Join-Path $copy 'Export-DefenderRbacSnapshot.ps1'), '-TenantId', '11111111-1111-4111-8111-111111111111', '-WhatIfPermissions')
        $blocked = (@(& (Get-Process -Id $PID).Path @arguments 2>&1) -join ' ') -replace '\e\[[0-9;]*m|\s+\|\s+', ' ' -replace '\s+', ' '
        $LASTEXITCODE | Should -Be 1
        $blocked | Should -Match 'Unblock-File'
        Push-Location -LiteralPath $copy
        try { Get-ChildItem -Recurse -Include *.ps1,*.psm1 | Unblock-File }
        finally { Pop-Location }
        $unblocked = (@(& (Get-Process -Id $PID).Path @arguments 2>&1) -join ' ') -replace '\e\[[0-9;]*m|\s+\|\s+', ' ' -replace '\s+', ' '
        $unblocked | Should -Not -Match 'Unblock-File'
        $unblocked | Should -Match 'authentication is required'
    }

    It 'explains a missing device-group CSV in both languages before authentication' {
        $missing = (Join-Path $TestDrive 'missing.csv').Replace("'", "''")
        $escapedExporter = $exporterPath.Replace("'", "''")
        $childScript = "& '$escapedExporter' -TenantId 11111111-1111-4111-8111-111111111111 -DeviceGroupCsv '$missing' -WhatIfPermissions"
        $encodedCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childScript))
        $output = & (Get-Process -Id $PID).Path -NoLogo -NoProfile -NonInteractive -EncodedCommand $encodedCommand 2>&1
        $LASTEXITCODE | Should -Be 1
        (@($output) -join ' ') | Should -Match 'does not exist or is not a file'
    }
}

Describe 'Exporter end-to-end against the offline tenant double' {
    BeforeAll {
        $work = Join-Path $TestDrive 'offline-exports'
        [System.IO.Directory]::CreateDirectory($work) | Out-Null
        $relativeLocation = Join-Path $work 'relative-location'
        [System.IO.Directory]::CreateDirectory($relativeLocation) | Out-Null
        $commaCsv = Join-Path $work 'device-groups.csv'
        [System.IO.File]::WriteAllText($commaCsv, "id,name,rank,remediation,rules,accessGroupIds,notes`ndg-tier0,Tier-0-Systeme,1,Semi - approval required for all folders,DeviceTag Equals Tier0,44444444-4444-4444-8444-444444444444;e1e1e1e1-e1e1-4e1e-8e1e-e1e1e1e1e1e1,Manuell im Portal geprüft`n", [System.Text.UTF8Encoding]::new($false))
        $semicolonCsv = Join-Path $work 'device-groups-excel.csv'
        [System.IO.File]::WriteAllText($semicolonCsv, "id;name;rank;accessGroupIds`r`ndg-tier1;Tier-1-Server;2;44444444-4444-4444-8444-444444444444`r`n", [System.Text.UTF8Encoding]::new($true))
        $invalidCsv = Join-Path $work 'device-groups-invalid.csv'
        [System.IO.File]::WriteAllText($invalidCsv, "id,name,accessGroupIds`ndg-tier0,Tier 0,group-guid`n", [System.Text.UTF8Encoding]::new($false))

        # The second access group of the CSV has no role assignment.
        $addAccessGroup = @{ 'directory-principals.json' = @{ '"value": [' = '"value": [ { "id": "e1e1e1e1-e1e1-4e1e-8e1e-e1e1e1e1e1e1", "displayName": "SG-Tier0-Access", "@odata.type": "#microsoft.graph.group" },' } }

        $existingFile = Join-Path $work 'existing.json'
        [System.IO.File]::WriteAllText($existingFile, 'previous data state')

        function Get-OfflineOutFile([string] $Name) { return (Join-Path $work "$Name.json") }
        $extraGraphScopes = 'RoleManagement.Read.Defender Directory.Read.All RoleManagement.Read.Directory User.Read openid profile email'
        $scenarios = @(
            @{ Name = 'core'; AnalysisProfile = 'Core'; OutFile = (Get-OfflineOutFile 'core') },
            @{ Name = 'effective'; OutFile = (Get-OfflineOutFile 'effective') },
            @{ Name = 'full-byot'; AnalysisProfile = 'Full'; MdeAuthentication = 'byot'; OutFile = (Get-OfflineOutFile 'full-byot') },
            @{ Name = 'full-device-code'; AnalysisProfile = 'Full'; GraphAuthentication = 'device-code'; GraphTokenScope = $extraGraphScopes; OutFile = (Get-OfflineOutFile 'full-device-code') },
            @{ Name = 'full-minimized'; AnalysisProfile = 'Full'; MdeAuthentication = 'byot'; MinimizePersonalData = $true; PseudonymizationSalt = @(1..32); DeviceGroupCsv = $commaCsv; FixtureReplacements = $addAccessGroup; GroupMembers = @{ 'e1e1e1e1-e1e1-4e1e-8e1e-e1e1e1e1e1e1' = @() }; OutFile = (Get-OfflineOutFile 'full-minimized') },
            @{ Name = 'csv'; AnalysisProfile = 'Core'; DeviceGroupCsv = $commaCsv; FixtureReplacements = $addAccessGroup; OutFile = (Get-OfflineOutFile 'csv') },
            @{ Name = 'csv-semicolon'; AnalysisProfile = 'Core'; DeviceGroupCsv = $semicolonCsv; OutFile = (Get-OfflineOutFile 'csv-semicolon') },
            @{ Name = 'csv-invalid'; AnalysisProfile = 'Core'; DeviceGroupCsv = $invalidCsv; OutFile = (Get-OfflineOutFile 'csv-invalid') },
            @{ Name = 'pim-unlicensed'; PimLicenseMissing = $true; OutFile = (Get-OfflineOutFile 'pim-unlicensed') },
            @{ Name = 'pim-excluded'; PimLicenseMissing = $true; ExcludePim = $true; OutFile = (Get-OfflineOutFile 'pim-excluded') },
            @{ Name = 'pim-explicit-unlicensed'; AnalysisProfile = 'Core'; IncludePim = $true; PimLicenseMissing = $true; OutFile = (Get-OfflineOutFile 'pim-explicit-unlicensed') },
            @{ Name = 'pim-explicit-effective-unlicensed'; IncludePim = $true; PimLicenseMissing = $true; OutFile = (Get-OfflineOutFile 'pim-explicit-effective-unlicensed') },
            @{ Name = 'defender-forbidden'; AnalysisProfile = 'Core'; AllowPartial = $true; ForbiddenPaths = @('^/beta/roleManagement/defender/roleDefinitions$'); OutFile = (Get-OfflineOutFile 'defender-forbidden') },
            @{ Name = 'groups-forbidden'; ForbiddenPaths = @('/transitiveMembers$'); OutFile = (Get-OfflineOutFile 'groups-forbidden') },
            @{ Name = 'groups-forbidden-partial'; AllowPartial = $true; ForbiddenPaths = @('/transitiveMembers$'); OutFile = (Get-OfflineOutFile 'groups-forbidden-partial') },
            @{ Name = 'mde-forbidden-partial'; AnalysisProfile = 'Full'; MdeAuthentication = 'byot'; AllowPartial = $true; ForbiddenPaths = @('^/api/machines$'); OutFile = (Get-OfflineOutFile 'mde-forbidden-partial') },
            @{ Name = 'transient-503'; AnalysisProfile = 'Core'; TransientFailures = @{ '^/beta/roleManagement/defender/roleAssignments$' = 2 }; RetryAfter = '1'; OutFile = (Get-OfflineOutFile 'transient-503') },
            @{ Name = 'relative-outfile'; AnalysisProfile = 'Core'; Location = $relativeLocation; OutFile = 'relative-snapshot.json' },
            @{ Name = 'replaced-file'; AnalysisProfile = 'Core'; OutFile = $existingFile },
            @{ Name = 'outfile-directory'; GraphAuthentication = 'device-code'; OutFile = $relativeLocation },
            @{ Name = 'outfile-below-file'; GraphAuthentication = 'device-code'; OutFile = (Join-Path $commaCsv 'new/snapshot.json') },
            @{ Name = 'outfile-not-writable'; GraphAuthentication = 'device-code'; OutFile = (Get-OfflineOutFile ('n' * 300)) },
            @{ Name = 'new-directory-failed-export'; ForbiddenPaths = @('/transitiveMembers$'); OutFile = (Join-Path $work 'not-created/snapshot.json') },
            @{ Name = 'national-cloud'; AnalysisProfile = 'Core'; GraphEnvironment = 'USGov'; OutFile = (Get-OfflineOutFile 'national-cloud') },
            @{ Name = 'national-cloud-partial'; AnalysisProfile = 'Core'; GraphEnvironment = 'USGov'; AllowPartial = $true; FailingPaths = @{ '^/beta/roleManagement/defender/customAppScopes$' = 400 }; OutFile = (Get-OfflineOutFile 'national-cloud-partial') },
            @{ Name = 'write-scope'; GraphAuthentication = 'device-code'; GraphTokenScope = 'RoleManagement.Read.Defender Directory.Read.All RoleManagement.Read.Directory User.ReadWrite.All'; OutFile = (Get-OfflineOutFile 'write-scope') },
            @{ Name = 'whatif-device-code'; AnalysisProfile = 'Full'; GraphAuthentication = 'device-code'; GraphTokenScope = $extraGraphScopes; WhatIfPermissions = $true; OutFile = (Get-OfflineOutFile 'whatif-device-code') },
            @{ Name = 'empty-tenant'; TenantId = '00000000-0000-0000-0000-000000000000'; OutFile = (Get-OfflineOutFile 'empty-tenant') },
            @{ Name = 'unrequested-principal'; AnalysisProfile = 'Core'; AllowPartial = $true; ExtraPrincipalId = '99999999-9999-4999-8999-999999999999'; OutFile = (Get-OfflineOutFile 'unrequested-principal') }
        )
        $scenarioPath = Join-Path $work 'scenarios.json'
        $resultPath = Join-Path $work 'results.json'
        [System.IO.File]::WriteAllText($scenarioPath, (ConvertTo-Json -InputObject $scenarios -Depth 10), [System.Text.UTF8Encoding]::new($false))
        $pwshPath = (Get-Process -Id $PID).Path
        $runnerOutput = & $pwshPath -NoLogo -NoProfile -NonInteractive -File (Join-Path $repoRoot 'tests/powershell/Invoke-OfflineExporterRun.ps1') -RepositoryRoot $repoRoot -ScenarioPath $scenarioPath -ResultPath $resultPath 2>&1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $resultPath)) {
            throw "Offline exporter runner failed: $(@($runnerOutput) -join [Environment]::NewLine)"
        }
        $script:offlineResults = @{}
        foreach ($entry in @([System.IO.File]::ReadAllText($resultPath) | ConvertFrom-Json -Depth 20)) {
            $script:offlineResults[$entry.Name] = $entry
        }
        $script:offlineOutFiles = @{}
        foreach ($scenario in $scenarios) {
            $path = if ([System.IO.Path]::IsPathRooted($scenario.OutFile)) { $scenario.OutFile } else { Join-Path $relativeLocation $scenario.OutFile }
            $script:offlineOutFiles[$scenario.Name] = $path
        }
        $written = @($script:offlineOutFiles.Values | Where-Object { [System.IO.File]::Exists($_) })
        $script:offlineValidation = @{}
        if ($written.Count -gt 0) {
            $validationJson = & node (Join-Path $repoRoot 'scripts/validate-import.mjs') @written --json
            foreach ($entry in @((($validationJson -join "`n") | ConvertFrom-Json -Depth 100))) {
                $script:offlineValidation[[System.IO.Path]::GetFullPath($entry.file)] = $entry
            }
        }

        function Get-OfflineRun([string] $Name) { return $script:offlineResults[$Name] }
        function Get-OfflineOutput([string] $Name) { return (@($script:offlineResults[$Name].Output) -join [Environment]::NewLine) }
        function Get-OfflineSnapshot([string] $Name) { return ConvertFrom-VerbatimJson -Json ([System.IO.File]::ReadAllText($script:offlineOutFiles[$Name])) }
        function Get-OfflineValidation([string] $Name) { return $script:offlineValidation[[System.IO.Path]::GetFullPath($script:offlineOutFiles[$Name])] }
        function Get-OfflineSource([string] $Name, [string] $SourceId) { return @((Get-OfflineSnapshot $Name).sources | Where-Object { $_.id -eq $SourceId })[0] }
        function Assert-OfflineImportPasses([string] $Name, [switch] $Complete) {
            $validation = Get-OfflineValidation $Name
            $validation | Should -Not -BeNullOrEmpty -Because "$Name must produce a file"
            $validation.trust.schema.status | Should -BeExactly pass -Because "$Name schema"
            $validation.trust.semantics.status | Should -BeExactly pass -Because "$Name semantics"
            $validation.trust.integrity.status | Should -BeExactly pass -Because "$Name integrity"
            @($validation.diagnostics | Where-Object { $_.severity -eq 'error' }).Count | Should -Be 0 -Because "$Name has no error diagnostics"
            if ($Complete) {
                # Portal CSV evidence is non-authoritative by design; the app
                # always reports it with exactly this provenance warning.
                $unexpected = @($validation.diagnostics | Where-Object {
                        -not ($_.code -eq 'non-authoritative-entity-provenance' -and $_.path -match '^/data/deviceGroupObservations/\d+/sourceKind$')
                    })
                $unexpected.Count | Should -Be 0 -Because "$Name is a clean complete snapshot: $(@($unexpected.code) -join ', ')"
                (Get-OfflineSnapshot $Name).status | Should -BeExactly complete
            }
        }
    }

    It 'reports every outcome through the exit code instead of a terminating error' {
        foreach ($result in $script:offlineResults.Values) {
            $result.TerminatingError | Should -BeNullOrEmpty -Because "scenario $($result.Name)"
            $result.ExitCode | Should -BeIn @(0, 1) -Because "scenario $($result.Name)"
        }
    }

    It 'writes importable complete snapshots for Core, EffectiveAccess and Full' {
        foreach ($name in @('core', 'effective', 'full-byot', 'full-device-code')) {
            (Get-OfflineRun $name).ExitCode | Should -Be 0 -Because (Get-OfflineOutput $name)
            Assert-OfflineImportPasses -Name $name -Complete
        }
        $effective = Get-OfflineSnapshot 'effective'
        @($effective.sources.id) | Should -Be @('defender-rbac', 'entra-role-definitions', 'entra-role-assignments', 'pim-active-instances', 'pim-eligible-instances', 'entra-directory', 'entra-groups')
        @($effective.data.groupMemberships).Count | Should -Be 1
        $full = Get-OfflineSnapshot 'full-byot'
        @($full.data.devices).Count | Should -Be 3
        @($full.data.deviceGroupObservations).Count | Should -Be 1
    }

    It 'prints the normalization notice only for repaired Defender role definitions' {
        (Get-OfflineOutput 'effective') | Should -Not -Match 'resource actions'
        (Get-OfflineOutput 'effective') | Should -Match 'Entra roles: 2 definitions, 2 assignments'
        (Get-OfflineOutput 'effective') | Should -Match 'PIM \(Entra directory roles\): \d+ active, \d+ eligible'
    }

    It 'signs in twice with device code and sends each token only to its own resource' {
        $run = Get-OfflineRun 'full-device-code'
        $identity = @($run.Requests | Where-Object { $_ -match 'login\.microsoftonline\.com' })
        @($identity | Where-Object { $_ -match '/oauth2/v2\.0/devicecode token=none' }).Count | Should -Be 2
        @($identity | Where-Object { $_ -match '/oauth2/v2\.0/token token=none' }).Count | Should -Be 2
        @($run.Requests | Where-Object { $_ -match 'api\.security\.microsoft\.com/api/machines token=mde$' }).Count | Should -Be 1
        @($run.Requests | Where-Object { $_ -match 'graph\.microsoft\.com' -and $_ -notmatch 'token=graph$' }).Count | Should -Be 0
        $output = Get-OfflineOutput 'full-device-code'
        $output | Should -Match 'Second Microsoft sign-in for Microsoft Defender for Endpoint required'
        $output | Should -Match 'read-only scopes email, openid, profile, User\.Read'
    }

    It 'keeps a minimized Full snapshot with portal evidence importable and free of email patterns' {
        (Get-OfflineRun 'full-minimized').ExitCode | Should -Be 0 -Because (Get-OfflineOutput 'full-minimized')
        Assert-OfflineImportPasses -Name 'full-minimized' -Complete
        $raw = [System.IO.File]::ReadAllText($script:offlineOutFiles['full-minimized'])
        $raw | Should -Not -Match '[\p{L}\p{N}._%+\-]+@[\p{L}\p{N}.\-]+\.[\p{L}]{2,}'
        $raw | Should -Not -Match '(?i)petra|5550100|10\.10\.20|00155D'
        $snapshot = Get-OfflineSnapshot 'full-minimized'
        , $snapshot.tenant.verifiedDomains | Should -BeOfType [System.Array]
        $portal = @($snapshot.data.deviceGroupObservations | Where-Object { $_.sourceKind -eq 'portal-evidence' })[0]
        @($portal.payload.accessGroupIds).Count | Should -Be 2
    }

    It 'imports comma and semicolon portal CSV files with array access groups' {
        foreach ($name in @('csv', 'csv-semicolon')) {
            (Get-OfflineRun $name).ExitCode | Should -Be 0 -Because (Get-OfflineOutput $name)
            Assert-OfflineImportPasses -Name $name -Complete
        }
        $portal = @((Get-OfflineSnapshot 'csv').data.deviceGroupObservations)[0]
        $portal.sourceId | Should -BeExactly 'dg-tier0'
        $portal.rawRef | Should -BeExactly 'device-groups.csv'
        $portal.payload.name | Should -BeExactly 'Tier-0-Systeme'
        $portal.payload.remediation | Should -BeExactly 'Semi - approval required for all folders'
        @($portal.payload.accessGroupIds) | Should -Be @('44444444-4444-4444-8444-444444444444', 'e1e1e1e1-e1e1-4e1e-8e1e-e1e1e1e1e1e1')
        (Get-OfflineOutput 'csv') | Should -Match 'Portal device groups: 1'
        @((Get-OfflineSnapshot 'csv-semicolon').data.deviceGroupObservations)[0].payload.name | Should -BeExactly 'Tier-1-Server'
    }

    It 'rejects an invalid access group without writing a file' {
        (Get-OfflineRun 'csv-invalid').ExitCode | Should -Be 1
        Test-Path -LiteralPath $script:offlineOutFiles['csv-invalid'] | Should -BeFalse
        (Get-OfflineOutput 'csv-invalid') | Should -Match 'defender-device-groups-portal: failed, portal\.csv-invalid'
    }

    It 'records a missing PIM license as unavailable and still writes the default profile' {
        (Get-OfflineRun 'pim-unlicensed').ExitCode | Should -Be 0 -Because (Get-OfflineOutput 'pim-unlicensed')
        Assert-OfflineImportPasses -Name 'pim-unlicensed'
        $snapshot = Get-OfflineSnapshot 'pim-unlicensed'
        $snapshot.status | Should -BeExactly partial
        foreach ($sourceId in @('pim-active-instances', 'pim-eligible-instances')) {
            $source = Get-OfflineSource 'pim-unlicensed' $sourceId
            $source.status | Should -BeExactly unavailable
            @($source.errors.code) | Should -Be @('graph.pim-license-required')
        }
        (Get-OfflineOutput 'pim-unlicensed') | Should -Match '-ExcludePim'
    }

    It 'produces a complete snapshot without PIM requests when -ExcludePim is set' {
        (Get-OfflineRun 'pim-excluded').ExitCode | Should -Be 0 -Because (Get-OfflineOutput 'pim-excluded')
        Assert-OfflineImportPasses -Name 'pim-excluded' -Complete
        @((Get-OfflineRun 'pim-excluded').Requests | Where-Object { $_ -match 'ScheduleInstances' }).Count | Should -Be 0
    }

    It 'stops an explicit -IncludePim run without the license' {
        (Get-OfflineRun 'pim-explicit-unlicensed').ExitCode | Should -Be 1
        Test-Path -LiteralPath $script:offlineOutFiles['pim-explicit-unlicensed'] | Should -BeFalse
        (Get-OfflineOutput 'pim-explicit-unlicensed') | Should -Match 'graph\.pim-license-required'
        (Get-OfflineOutput 'pim-explicit-unlicensed') | Should -Match 'Repeat the export without -IncludePim'
    }

    It 'recommends -ExcludePim when an explicit -IncludePim duplicates the PIM part of the profile' {
        # Regression (review): EffectiveAccess includes PIM implicitly, so the
        # former advice to drop -IncludePim still produced a partial snapshot.
        (Get-OfflineRun 'pim-explicit-effective-unlicensed').ExitCode | Should -Be 1
        Test-Path -LiteralPath $script:offlineOutFiles['pim-explicit-effective-unlicensed'] | Should -BeFalse
        $output = Get-OfflineOutput 'pim-explicit-effective-unlicensed'
        $output | Should -Match 'repeat the export with -ExcludePim instead of -IncludePim'
        $output | Should -Not -Match 'Repeat the export without -IncludePim'
    }

    It 'aborts on a 403 of a required source even with -AllowPartial and names the permission' {
        (Get-OfflineRun 'defender-forbidden').ExitCode | Should -Be 1
        Test-Path -LiteralPath $script:offlineOutFiles['defender-forbidden'] | Should -BeFalse
        (Get-OfflineOutput 'defender-forbidden') | Should -Match 'RoleManagement\.Read\.Defender'
    }

    It 'aborts on an optional 403 without -AllowPartial and records it as forbidden with it' {
        (Get-OfflineRun 'groups-forbidden').ExitCode | Should -Be 1
        (Get-OfflineOutput 'groups-forbidden') | Should -Match 'Member\.Read\.Hidden'
        (Get-OfflineRun 'groups-forbidden-partial').ExitCode | Should -Be 0 -Because (Get-OfflineOutput 'groups-forbidden-partial')
        Assert-OfflineImportPasses -Name 'groups-forbidden-partial'
        $groups = Get-OfflineSource 'groups-forbidden-partial' 'entra-groups'
        $groups.status | Should -BeExactly forbidden
        @($groups.errors.code) | Should -Be @('graph.http-403')
    }

    It 'isolates an MDE 403 with the mde error prefix and the audience hint' {
        (Get-OfflineRun 'mde-forbidden-partial').ExitCode | Should -Be 0 -Because (Get-OfflineOutput 'mde-forbidden-partial')
        Assert-OfflineImportPasses -Name 'mde-forbidden-partial'
        $mde = Get-OfflineSource 'mde-forbidden-partial' 'mde-machines'
        $mde.status | Should -BeExactly forbidden
        $mde.errors[0].code | Should -BeExactly 'mde.http-403'
        $mde.errors[0].message | Should -Match 'api\.securitycenter\.microsoft\.com'
    }

    It 'retries a transient 503 and still produces a complete snapshot' {
        (Get-OfflineRun 'transient-503').ExitCode | Should -Be 0 -Because (Get-OfflineOutput 'transient-503')
        Assert-OfflineImportPasses -Name 'transient-503' -Complete
        (Get-OfflineSource 'transient-503' 'defender-rbac').retries | Should -Be 2
        @((Get-OfflineRun 'transient-503').Requests | Where-Object { $_ -match 'defender/roleAssignments' }).Count | Should -Be 3
    }

    It 'resolves a relative -OutFile against the PowerShell location' {
        (Get-OfflineRun 'relative-outfile').ExitCode | Should -Be 0 -Because (Get-OfflineOutput 'relative-outfile')
        Test-Path -LiteralPath $script:offlineOutFiles['relative-outfile'] -PathType Leaf | Should -BeTrue
        Assert-OfflineImportPasses -Name 'relative-outfile' -Complete
    }

    It 'checks the output path before the sign-in' {
        foreach ($expected in @(
                @{ Name = 'outfile-directory'; Text = 'cannot be written to .*It is a directory' },
                @{ Name = 'outfile-below-file'; Text = 'cannot be written to .*is a file, not a directory' },
                @{ Name = 'outfile-not-writable'; Text = 'The snapshot cannot be written to' }
            )) {
            (Get-OfflineRun $expected.Name).ExitCode | Should -Be 1 -Because $expected.Name
            (Get-OfflineOutput $expected.Name) | Should -Match $expected.Text
            @((Get-OfflineRun $expected.Name).Requests).Count | Should -Be 0 -Because $expected.Name
        }
        @(Get-ChildItem -LiteralPath $work -Recurse -Filter '*.tmp-*').Count | Should -Be 0
    }

    It 'creates no directory for an export that fails' {
        (Get-OfflineRun 'new-directory-failed-export').ExitCode | Should -Be 1
        @((Get-OfflineRun 'new-directory-failed-export').Requests).Count | Should -BeGreaterThan 0
        Test-Path -LiteralPath (Join-Path $work 'not-created') | Should -BeFalse
    }

    It 'announces that an existing file will be replaced' {
        (Get-OfflineRun 'replaced-file').ExitCode | Should -Be 0 -Because (Get-OfflineOutput 'replaced-file')
        (Get-OfflineOutput 'replaced-file') | Should -Match 'existing\.json already exists\. A successful export replaces it\.'
        Assert-OfflineImportPasses -Name 'replaced-file' -Complete
        (Get-OfflineOutput 'core') | Should -Not -Match 'already exists'
    }

    It 'requires -AllowPartial in national clouds before any tenant request' {
        (Get-OfflineRun 'national-cloud').ExitCode | Should -Be 1
        @((Get-OfflineRun 'national-cloud').Requests).Count | Should -Be 0
        (Get-OfflineOutput 'national-cloud') | Should -Match 'customAppScopes'
        (Get-OfflineRun 'national-cloud-partial').ExitCode | Should -Be 0 -Because (Get-OfflineOutput 'national-cloud-partial')
        $defender = Get-OfflineSource 'national-cloud-partial' 'defender-rbac'
        $defender.status | Should -BeExactly partial
        @($defender.errors.code) | Should -Be @('graph.endpoint-unavailable-in-cloud')
        @((Get-OfflineRun 'national-cloud-partial').Requests | Where-Object { $_ -notmatch '^\w+ https://graph\.microsoft\.us/' }).Count | Should -Be 0
    }

    It 'stops before tenant collection when a write-capable scope was consented' {
        (Get-OfflineRun 'write-scope').ExitCode | Should -Be 1
        (Get-OfflineOutput 'write-scope') | Should -Match 'User\.ReadWrite\.All.*not read-only'
        @((Get-OfflineRun 'write-scope').Requests | Where-Object { $_ -match 'graph\.microsoft\.com' }).Count | Should -Be 0
    }

    It 'lists additional scopes in -WhatIfPermissions without the MDE sign-in or a file' {
        $run = Get-OfflineRun 'whatif-device-code'
        $run.ExitCode | Should -Be 0 -Because (Get-OfflineOutput 'whatif-device-code')
        Test-Path -LiteralPath $script:offlineOutFiles['whatif-device-code'] | Should -BeFalse
        $output = Get-OfflineOutput 'whatif-device-code'
        $output | Should -Match 'Additional read-only scopes: email, openid, profile, User\.Read'
        $output | Should -Match 'api\.securitycenter\.microsoft\.com/Machine\.Read'
        @($run.Requests | Where-Object { $_ -match '/devicecode' }).Count | Should -Be 1
        @($run.Requests | Where-Object { $_ -match 'graph\.microsoft\.com' }).Count | Should -Be 1
    }

    It 'rejects the empty tenant GUID before any request' {
        (Get-OfflineRun 'empty-tenant').ExitCode | Should -Be 1
        @((Get-OfflineRun 'empty-tenant').Requests).Count | Should -Be 0
        (Get-OfflineOutput 'empty-tenant') | Should -Match 'not the empty GUID'
    }

    It 'omits getByIds objects that were not requested' {
        (Get-OfflineRun 'unrequested-principal').ExitCode | Should -Be 0 -Because (Get-OfflineOutput 'unrequested-principal')
        $snapshot = Get-OfflineSnapshot 'unrequested-principal'
        @($snapshot.data.principals.sourceId) | Should -Not -Contain '99999999-9999-4999-8999-999999999999'
        @((Get-OfflineSource 'unrequested-principal' 'entra-directory').errors.code) | Should -Contain 'graph.principal-unrequested'
    }
}

#requires -Version 7.4

<#
.SYNOPSIS
Runs the real Export-DefenderRbacSnapshot.ps1 against the offline tenant double.

.DESCRIPTION
The Pester suite starts this script in a separate pwsh process so that the
exporter's Import-Module -Force cannot replace the module instance under test.
ScenarioPath contains a JSON array of scenarios; each scenario runs the
unmodified exporter once. ResultPath receives a JSON array with the exit code,
the complete console output (all streams) and the recorded HTTP requests of
every scenario.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $RepositoryRoot,

    [Parameter(Mandatory)]
    [string] $ScenarioPath,

    [Parameter(Mandatory)]
    [string] $ResultPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$tenantId = [guid] '11111111-1111-4111-8111-111111111111'
$exporterPath = Join-Path $RepositoryRoot 'Export-DefenderRbacSnapshot.ps1'
. (Join-Path $RepositoryRoot 'tests/powershell/OfflineTenantFixture.ps1')

$scenarios = @([System.IO.File]::ReadAllText($ScenarioPath) | ConvertFrom-Json -AsHashtable)
$results = [System.Collections.Generic.List[object]]::new()
foreach ($scenario in $scenarios) {
    $requestLog = [System.Collections.Generic.List[string]]::new()
    $doubleParameters = @{
        FixtureRoot = (Join-Path $RepositoryRoot 'fixtures/graph')
        TenantId = $tenantId
        RequestLog = $requestLog
    }
    foreach ($name in @('GraphTokenScope', 'MdeTokenScope', 'RetryAfter')) {
        if ($scenario.ContainsKey($name)) { $doubleParameters[$name] = [string] $scenario[$name] }
    }
    if ($scenario['PimLicenseMissing']) { $doubleParameters['PimLicenseMissing'] = $true }
    if ($scenario.ContainsKey('ForbiddenPaths')) { $doubleParameters['ForbiddenPaths'] = [string[]] @($scenario['ForbiddenPaths']) }
    if ($scenario.ContainsKey('FailingPaths')) { $doubleParameters['FailingPaths'] = [hashtable] $scenario['FailingPaths'] }
    if ($scenario.ContainsKey('TransientFailures')) { $doubleParameters['TransientFailures'] = [hashtable] $scenario['TransientFailures'] }
    if ($scenario.ContainsKey('ExtraPrincipalId')) { $doubleParameters['ExtraPrincipalId'] = [string] $scenario['ExtraPrincipalId'] }
    if ($scenario.ContainsKey('MissingPrincipalIds')) { $doubleParameters['MissingPrincipalIds'] = [string[]] @($scenario['MissingPrincipalIds']) }
    if ($scenario.ContainsKey('PartnerReferences')) { $doubleParameters['PartnerReferences'] = [object[]] @($scenario['PartnerReferences']) }
    if ($scenario.ContainsKey('FailingPrincipalPasses')) { $doubleParameters['FailingPrincipalPasses'] = [hashtable] $scenario['FailingPrincipalPasses'] }
    if ($scenario.ContainsKey('AddedAssignments')) { $doubleParameters['AddedAssignments'] = [hashtable] $scenario['AddedAssignments'] }
    if ($scenario.ContainsKey('FixtureReplacements')) { $doubleParameters['FixtureReplacements'] = [hashtable] $scenario['FixtureReplacements'] }
    if ($scenario.ContainsKey('GroupMembers')) { $doubleParameters['GroupMembers'] = [hashtable] $scenario['GroupMembers'] }
    $invoker = New-OfflineTenantHttpInvoker @doubleParameters

    $exporterParameters = @{
        TenantId = if ($scenario.ContainsKey('TenantId')) { [guid] $scenario['TenantId'] } else { $tenantId }
        TestHttpInvoker = $invoker
    }
    if ($scenario['GraphAuthentication'] -eq 'device-code') {
        $exporterParameters['GraphClientId'] = [guid] 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    }
    elseif ($scenario['GraphAuthentication'] -eq 'mg-graph-session') {
        $exporterParameters['UseMgGraphSession'] = $true
    }
    elseif ($scenario['GraphAuthentication'] -ne 'none') {
        $exporterParameters['GraphAccessToken'] = ConvertTo-SecureString 'offline-graph-access-token-0123456789' -AsPlainText -Force
    }
    if ($scenario.ContainsKey('MgGraphContext')) {
        $endpoint = if ($scenario['MgGraphContext']['Environment'] -eq 'USGov') { 'https://graph.microsoft.us' } else { 'https://graph.microsoft.com' }
        $sessionToken = if ($scenario['MgGraphSessionExpired']) { 'expired-session-token-0123456789' } else { 'offline-graph-access-token-0123456789' }
        New-OfflineMgGraphModule -HttpInvoker $invoker -Context ([pscustomobject] $scenario['MgGraphContext']) -GraphEndpoint $endpoint -AccessToken $sessionToken | Import-Module -Global
        # Same-named commands of the caller must never receive a request.
        function global:Invoke-MgGraphRequest { throw 'A function of the caller was used instead of the module command.' }
        function global:Get-MgContext { throw 'A function of the caller was used instead of the module command.' }
    }
    if ($scenario['MdeAuthentication'] -eq 'byot') {
        $exporterParameters['MdeAccessToken'] = ConvertTo-SecureString 'offline-mde-access-token-0123456789' -AsPlainText -Force
    }
    foreach ($name in @('AnalysisProfile', 'OutFile', 'DeviceGroupCsv', 'GraphEnvironment')) {
        if ($scenario.ContainsKey($name)) { $exporterParameters[$name] = [string] $scenario[$name] }
    }
    foreach ($name in @('MinimizePersonalData', 'AllowPartial', 'ExcludePim', 'IncludePim', 'IncludeEntraRoles', 'IncludeGroupMembers', 'IncludeMdeMachines', 'WhatIfPermissions')) {
        if ($scenario[$name]) { $exporterParameters[$name] = $true }
    }
    if ($scenario.ContainsKey('PseudonymizationSalt')) {
        $exporterParameters['PseudonymizationSalt'] = [byte[]] @($scenario['PseudonymizationSalt'])
    }

    $global:LASTEXITCODE = 0
    $exitCode = $null
    $terminatingError = $null
    $output = [System.Collections.Generic.List[string]]::new()
    Push-Location
    try {
        if ($scenario['VerboseStreams']) {
            $global:DebugPreference = 'Continue'
            $global:VerbosePreference = 'Continue'
        }
        if ($scenario.ContainsKey('Location')) {
            Set-Location -LiteralPath ([string] $scenario['Location'])
        }
        & $exporterPath @exporterParameters *>&1 | ForEach-Object { $output.Add([string] $_) }
        $exitCode = $LASTEXITCODE
    }
    catch {
        # The exporter must report failures through its exit code; a terminating
        # error escaping to the caller is itself a contract violation.
        $terminatingError = "$($_.Exception.GetType().FullName): $($_.Exception.Message)"
        $exitCode = 99
    }
    finally {
        $global:DebugPreference = 'SilentlyContinue'
        $global:VerbosePreference = 'SilentlyContinue'
        Pop-Location
        Remove-Item -Path 'function:global:Invoke-MgGraphRequest', 'function:global:Get-MgContext' -ErrorAction Ignore
        Remove-Module -Name 'Microsoft.Graph.Authentication' -ErrorAction Ignore
    }
    $results.Add([ordered]@{
            Name = [string] $scenario['Name']
            ExitCode = $exitCode
            TerminatingError = $terminatingError
            Output = $output.ToArray()
            Requests = $requestLog.ToArray()
        })
}
[System.IO.File]::WriteAllText($ResultPath, (ConvertTo-Json -InputObject $results.ToArray() -Depth 10), [System.Text.UTF8Encoding]::new($false))

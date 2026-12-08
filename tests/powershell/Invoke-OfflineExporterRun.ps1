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
    $invoker = New-OfflineTenantHttpInvoker @doubleParameters

    $exporterParameters = @{
        TenantId = if ($scenario.ContainsKey('TenantId')) { [guid] $scenario['TenantId'] } else { $tenantId }
        TestHttpInvoker = $invoker
    }
    if ($scenario['GraphAuthentication'] -eq 'device-code') {
        $exporterParameters['GraphClientId'] = [guid] 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
    }
    elseif ($scenario['GraphAuthentication'] -ne 'none') {
        $exporterParameters['GraphAccessToken'] = ConvertTo-SecureString 'offline-graph-access-token-0123456789' -AsPlainText -Force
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
        Pop-Location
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

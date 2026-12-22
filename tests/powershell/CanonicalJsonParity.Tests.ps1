#requires -Version 7.4

BeforeDiscovery {
    $repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
    Import-Module (Join-Path $repoRoot 'src/powershell/DefenderRbacSnapshot.psm1') -Force
    # The app suite (tests/canonical-json.test.mjs) checks the same vectors, so
    # neither implementation can drift alone.
    $sharedVectors = ConvertFrom-VerbatimJson -Json ([System.IO.File]::ReadAllText((Join-Path $repoRoot 'fixtures/canonical-json/rfc8785-vectors.json')))
}

BeforeAll {
    $repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
    Import-Module (Join-Path $repoRoot 'src/powershell/DefenderRbacSnapshot.psm1') -Force
}

Describe 'Canonical JSON parity with the app' {
    It 'matches the shared vector: <name>' -ForEach @($sharedVectors.vectors) {
        $canonical = ConvertTo-CanonicalJson -InputObject $_.input
        $canonical | Should -BeExactly $_.canonical
        # The string comparison above ignores invisible characters; the digest
        # does not.
        $digest = [System.Security.Cryptography.SHA256]::HashData([System.Text.UTF8Encoding]::new($false, $true).GetBytes($canonical))
        [Convert]::ToHexString($digest).ToLowerInvariant() | Should -BeExactly $_.sha256
        ConvertTo-CanonicalJson -InputObject (ConvertFrom-VerbatimJson -Json $canonical) | Should -BeExactly $_.canonical
    }

    It 'rejects the shared vector: <name>' -ForEach @($sharedVectors.rejected) {
        { ConvertTo-CanonicalJson -InputObject (ConvertFrom-VerbatimJson -Json $json) } | Should -Throw
    }

    It 'rejects unpaired surrogates in values that did not come from a JSON parser' {
        foreach ($text in @("$([char] 0xD800)", "a$([char] 0xD83D)b", "$([char] 0xD83D)$([char] 0xD83D)$([char] 0xDE00)")) {
            { ConvertTo-CanonicalJson -InputObject @{ value = $text } } | Should -Throw '*unpaired high surrogate*'
        }
        foreach ($text in @("$([char] 0xDC00)", "$([char] 0xD83D)$([char] 0xDE00)$([char] 0xDE00)")) {
            { ConvertTo-CanonicalJson -InputObject @{ $text = 1 } } | Should -Throw '*unpaired low surrogate*'
        }
    }

    It 'serializes arrays and lists that a cmdlet returned as arrays' {
        $list = New-Object System.Collections.ArrayList
        [void] $list.Add('one')
        ConvertTo-CanonicalJson -InputObject @{
            array = (Write-Output -NoEnumerate @(1))
            empty = (New-Object System.Collections.ArrayList)
            list = $list
            record = [pscustomobject]@{ a = 1 }
        } | Should -BeExactly '{"array":[1],"empty":[],"list":["one"],"record":{"a":1}}'
        { ConvertTo-CanonicalJson -InputObject @{ id = (New-Object System.Guid) } } | Should -Throw '*does not support values of type System.Guid*'
    }
}

Describe 'Exports with invisible and supplementary characters' {
    BeforeAll {
        $work = Join-Path $TestDrive 'parity-exports'
        [System.IO.Directory]::CreateDirectory($work) | Out-Null
        $narrowNoBreakSpace = [string] [char] 0x202F
        $noBreakSpace = [string] [char] 0x00A0
        $lineSeparator = [string] [char] 0x2028
        $emoji = [char]::ConvertFromUtf32(0x1F6E1)
        $script:roleDescription = "Can read security information${narrowNoBreakSpace}and reports in Microsoft Entra ID and Microsoft 365."
        $script:groupName = "SG${noBreakSpace}XDR${noBreakSpace}SOC $emoji"
        $script:assignmentName = "Contoso SOC${lineSeparator}EU$([char] 0xFEFF)$([char] 0xFFFF)$([char] 0x0085)"
        $fixtureReplacements = @{
            'entra-role-definitions.json' = @{
                'Can read security information and reports in Microsoft Entra ID and Microsoft 365.' = $script:roleDescription
                # Microsoft Graph returns this annotation for every directory role.
                '"isEnabled": true' = '"isEnabled": true, "inheritsPermissionsFrom@odata.context": "https://graph.microsoft.com/v1.0/$metadata#roleManagement/directory/roleDefinitions", "inheritsPermissionsFrom": []'
            }
            'directory-principals.json' = @{ 'SG-XDR-SOC-EU' = $script:groupName }
            'defender-role-assignments.json' = @{ 'SOC EU responders' = $script:assignmentName }
        }
        $scenarios = @(
            @{ Name = 'core'; AnalysisProfile = 'Core' },
            @{ Name = 'effective' },
            @{ Name = 'full'; AnalysisProfile = 'Full'; MdeAuthentication = 'byot' },
            @{ Name = 'full-minimized'; AnalysisProfile = 'Full'; MdeAuthentication = 'byot'; MinimizePersonalData = $true },
            @{ Name = 'partial'; AllowPartial = $true; ForbiddenPaths = @('/transitiveMembers$') }
        )
        foreach ($scenario in $scenarios) {
            $scenario['FixtureReplacements'] = $fixtureReplacements
            $scenario['OutFile'] = Join-Path $work "$($scenario.Name).json"
        }
        $scenarioPath = Join-Path $work 'scenarios.json'
        $resultPath = Join-Path $work 'results.json'
        [System.IO.File]::WriteAllText($scenarioPath, (ConvertTo-Json -InputObject $scenarios -Depth 10), [System.Text.UTF8Encoding]::new($false))
        $runnerOutput = & (Get-Process -Id $PID).Path -NoLogo -NoProfile -NonInteractive -File (Join-Path $repoRoot 'tests/powershell/Invoke-OfflineExporterRun.ps1') -RepositoryRoot $repoRoot -ScenarioPath $scenarioPath -ResultPath $resultPath 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Offline exporter runner failed: $(@($runnerOutput) -join [Environment]::NewLine)" }
        $script:parityRuns = @{}
        foreach ($entry in @([System.IO.File]::ReadAllText($resultPath) | ConvertFrom-Json -Depth 20)) { $script:parityRuns[$entry.Name] = $entry }
        $script:parityFiles = @{}
        foreach ($scenario in $scenarios) { $script:parityFiles[$scenario.Name] = $scenario.OutFile }
        $script:parityValidation = @{}
        $written = @($script:parityFiles.Values | Where-Object { Test-Path -LiteralPath $_ })
        if ($written.Count -gt 0) {
            $validationJson = & node (Join-Path $repoRoot 'scripts/validate-import.mjs') @written --json
            foreach ($entry in @((($validationJson -join "`n") | ConvertFrom-Json -Depth 100))) {
                $script:parityValidation[[System.IO.Path]::GetFileNameWithoutExtension($entry.file)] = $entry
            }
        }
    }

    It 'passes the app import check: <_>' -ForEach @('core', 'effective', 'full', 'full-minimized', 'partial') {
        $run = $script:parityRuns[$_]
        $run.ExitCode | Should -Be 0 -Because (@($run.Output) -join [Environment]::NewLine)
        $validation = $script:parityValidation[$_]
        $validation.trust.integrity.status | Should -BeExactly pass -Because "the app must compute the same content hash: $(@($validation.diagnostics.code) -join ', ')"
        $validation.trust.schema.status | Should -BeExactly pass
        $validation.trust.semantics.status | Should -BeExactly pass
        $validation.valid | Should -BeTrue

        # Strict decoding proves that the file is valid UTF-8 without replacement.
        $raw = [System.Text.UTF8Encoding]::new($false, $true).GetString([System.IO.File]::ReadAllBytes($script:parityFiles[$_]))
        $expectedTexts = @($script:assignmentName, $script:groupName) + @(if ($_ -ne 'core') { $script:roleDescription })
        foreach ($text in $expectedTexts) {
            $raw.Contains($text, [System.StringComparison]::Ordinal) | Should -BeTrue -Because 'every character is written verbatim'
        }
    }
}

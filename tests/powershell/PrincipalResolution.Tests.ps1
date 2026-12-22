#requires -Version 7.4

# End-to-end contract of the principal resolution: the unmodified exporter runs
# against the offline tenant double, and every written file has to pass the
# import check of the app.
Describe 'Principals without a directory object' {
    BeforeAll {
        $repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
        $work = Join-Path $TestDrive 'principal-exports'
        [System.IO.Directory]::CreateDirectory($work) | Out-Null

        $knownGroup = '44444444-4444-4444-8444-444444444444'
        $knownUser = '55555555-5555-4555-8555-555555555555'
        $orphanDefender = '66666666-6666-4666-8666-666666666666'
        $orphanEntra = '77777777-7777-4777-8777-777777777777'
        $orphanPim = '88888888-8888-4888-8888-888888888888'
        $partnerId = '99999999-9999-4999-8999-999999999999'
        $defenderFile = 'defender-role-assignments.json'
        $defenderRole = '22222222-2222-4222-8222-222222222222'
        $securityReader = '5d6b6bb7-de71-4623-b4af-96380a352509'
        $manyOrphans = @(1..1200 | ForEach-Object { 'a0000000-0000-4000-8000-{0:x12}' -f $_ })

        function New-DefenderAssignment([string] $Id, [string] $Name, [string[]] $PrincipalIds) {
            return @{ id = $Id; displayName = $Name; roleDefinitionId = $defenderRole; principalIds = @($PrincipalIds); appScopeIds = @('/') }
        }
        function New-DirectoryAssignment([string] $Id, [string] $PrincipalId) {
            return @{ id = $Id; roleDefinitionId = $securityReader; principalId = $PrincipalId; directoryScopeId = '/'; appScopeId = $null }
        }

        $severalAssignments = @{
            $defenderFile = @((New-DefenderAssignment 'defender-orphan' "Former`e[31m SOC`r`nteam" @($orphanDefender)))
            'entra-role-assignments.json' = @((New-DirectoryAssignment 'entra-orphan' $orphanEntra))
            'pim-role-eligibility-schedule-instances.json' = @((New-DirectoryAssignment 'pim-orphan' $orphanPim))
        }
        $partnerAssignments = @{ $defenderFile = @((New-DefenderAssignment 'partner' 'Managed SOC' @($partnerId))) }
        $partnerGroup = @{ id = $partnerId; displayName = 'Contoso Partner SOC'; objectType = 'Group'; externalPartnerTenantId = '12121212-1212-4212-8212-121212121212'; '@odata.type' = '#microsoft.graph.directoryObjectPartnerReference' }
        $partnerUser = @{ id = $partnerId; displayName = 'Petra Partner'; objectType = 'User'; externalPartnerTenantId = '12121212-1212-4212-8212-121212121212'; '@odata.type' = '#microsoft.graph.directoryObjectPartnerReference' }

        $scenarios = @(
            @{ Name = 'none' },
            @{ Name = 'one'; MissingPrincipalIds = @($knownUser) },
            @{ Name = 'several'; MissingPrincipalIds = @($knownUser); AddedAssignments = $severalAssignments },
            @{ Name = 'all'; MissingPrincipalIds = @($knownUser, $knownGroup) },
            @{ Name = 'with-pim-license-missing'; MissingPrincipalIds = @($knownUser); PimLicenseMissing = $true },
            @{ Name = 'many'; AnalysisProfile = 'Core'; AddedAssignments = @{ $defenderFile = @((New-DefenderAssignment 'many' 'Many' $manyOrphans)) } },
            @{ Name = 'many-partner-400'; AnalysisProfile = 'Core'; FailingPrincipalPasses = @{ partner = 400 }; AddedAssignments = @{ $defenderFile = @((New-DefenderAssignment 'many' 'Many' $manyOrphans)) } },
            @{ Name = 'many-assignments'; AnalysisProfile = 'Core'; AddedAssignments = @{ $defenderFile = @(1..14 | ForEach-Object { New-DefenderAssignment "a-$_" ('Assignment {0:d2}' -f $_) @($orphanDefender) }) } },
            @{ Name = 'invalid-id'; AnalysisProfile = 'Core'; AddedAssignments = @{ $defenderFile = @((New-DefenderAssignment 'invalid' 'Legacy target' @('not-a-guid'))) } },
            @{ Name = 'minimized'; MinimizePersonalData = $true; PseudonymizationSalt = @(1..32); MissingPrincipalIds = @($knownUser); AddedAssignments = @{ $defenderFile = @((New-DefenderAssignment 'named' 'Access of bob.builder@contoso.example' @($orphanDefender, 'carla.client@contoso.example'))) } },
            @{ Name = 'partner'; AddedAssignments = $partnerAssignments; PartnerReferences = @($partnerGroup) },
            @{ Name = 'partner-and-orphan'; MissingPrincipalIds = @($knownUser); AddedAssignments = $partnerAssignments; PartnerReferences = @($partnerGroup) },
            @{ Name = 'partner-minimized'; MinimizePersonalData = $true; AddedAssignments = $partnerAssignments; PartnerReferences = @($partnerUser) },
            @{ Name = 'partner-400'; MissingPrincipalIds = @($knownUser); FailingPrincipalPasses = @{ partner = 400 } },
            @{ Name = 'partner-403'; MissingPrincipalIds = @($knownUser); FailingPrincipalPasses = @{ partner = 403 } },
            @{ Name = 'partner-500'; MissingPrincipalIds = @($knownUser); FailingPrincipalPasses = @{ partner = 500 } },
            @{ Name = 'partner-401'; AllowPartial = $true; MissingPrincipalIds = @($knownUser); FailingPrincipalPasses = @{ partner = 401 } },
            @{ Name = 'partner-budget'; MissingPrincipalIds = @($knownUser); FailingPrincipalPasses = @{ partner = 503 }; RetryAfter = '1000' },
            @{ Name = 'partner-budget-partial'; AllowPartial = $true; MissingPrincipalIds = @($knownUser); FailingPrincipalPasses = @{ partner = 503 }; RetryAfter = '1000' },
            @{ Name = 'group-403'; MissingPrincipalIds = @($knownUser); ForbiddenPaths = @('/transitiveMembers$') },
            @{ Name = 'resolution-403'; MissingPrincipalIds = @($knownUser); FailingPrincipalPasses = @{ untyped = 403 } },
            @{ Name = 'typed-400'; MissingPrincipalIds = @($knownUser); FailingPrincipalPasses = @{ typed = 400 } },
            @{ Name = 'unchecked'; AnalysisProfile = 'Core'; AddedAssignments = $severalAssignments; FailingPrincipalPasses = @{ untyped = 400; typed = 400 } },
            @{ Name = 'unchecked-partial'; AnalysisProfile = 'Core'; AllowPartial = $true; AddedAssignments = $severalAssignments; FailingPrincipalPasses = @{ untyped = 400; typed = 400 } },
            @{ Name = 'unrequested'; MissingPrincipalIds = @($knownUser); ExtraPrincipalId = '10101010-1010-4010-8010-101010101010' },
            @{ Name = 'blocked-minimized'; AnalysisProfile = 'Core'; MinimizePersonalData = $true; ExtraPrincipalId = "`e[31mcarla.client@contoso.example" }
        )
        $script:principalFiles = @{}
        foreach ($scenario in $scenarios) {
            $scenario['OutFile'] = Join-Path $work "$($scenario.Name).json"
            $script:principalFiles[$scenario.Name] = $scenario['OutFile']
        }

        $scenarioPath = Join-Path $work 'scenarios.txt'
        $resultPath = Join-Path $work 'results.txt'
        [System.IO.File]::WriteAllText($scenarioPath, (ConvertTo-Json -InputObject $scenarios -Depth 12), [System.Text.UTF8Encoding]::new($false))
        $runnerOutput = & (Get-Process -Id $PID).Path -NoLogo -NoProfile -NonInteractive -File (Join-Path $repoRoot 'tests/powershell/Invoke-OfflineExporterRun.ps1') -RepositoryRoot $repoRoot -ScenarioPath $scenarioPath -ResultPath $resultPath 2>&1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $resultPath)) {
            throw "Offline exporter runner failed: $(@($runnerOutput) -join [Environment]::NewLine)"
        }
        $script:principalRuns = @{}
        foreach ($entry in @([System.IO.File]::ReadAllText($resultPath) | ConvertFrom-Json -Depth 20)) {
            $script:principalRuns[$entry.Name] = $entry
        }
        $written = @($script:principalFiles.Values | Where-Object { Test-Path -LiteralPath $_ })
        $script:principalValidation = @{}
        if ($written.Count -gt 0) {
            $validationJson = & node (Join-Path $repoRoot 'scripts/validate-import.mjs') @written --json
            foreach ($entry in @(($validationJson -join "`n") | ConvertFrom-Json -Depth 100)) {
                $script:principalValidation[[System.IO.Path]::GetFileNameWithoutExtension($entry.file)] = $entry
            }
        }

        function Get-Output([string] $Name) { return (@($script:principalRuns[$Name].Output) -join "`n") }
        function Get-Snapshot([string] $Name) { return ([System.IO.File]::ReadAllText($script:principalFiles[$Name]) | ConvertFrom-Json -Depth 100 -AsHashtable) }
        function Get-DirectorySource([string] $Name) { return @((Get-Snapshot $Name).sources | Where-Object { $_.id -eq 'entra-directory' })[0] }
        function Get-Passes([string] $Name) {
            return @($script:principalRuns[$Name].Requests | Where-Object { $_ -match 'getByIds pass=(\w+) ids=(\d+)' } | ForEach-Object { [regex]::Match($_, 'pass=(\w+ ids=\d+)').Groups[1].Value })
        }
        function Assert-WrittenPartial([string] $Name) {
            $script:principalRuns[$Name].ExitCode | Should -Be 0 -Because (Get-Output $Name)
            $validation = $script:principalValidation[$Name]
            $validation | Should -Not -BeNullOrEmpty -Because "$Name must produce a file"
            foreach ($check in @('schema', 'semantics', 'integrity')) {
                $validation.trust.$check.status | Should -BeExactly pass -Because "$Name $check"
            }
            $validation.valid | Should -BeTrue
            $validation.authoritative | Should -BeFalse
            @($validation.diagnostics | Where-Object { $_.severity -eq 'error' }).Count | Should -Be 0 -Because "$Name has no error diagnostics"
            (Get-Snapshot $Name).status | Should -BeExactly partial
        }
        function Assert-NoFile([string] $Name) {
            $script:principalRuns[$Name].ExitCode | Should -Be 1 -Because (Get-Output $Name)
            Test-Path -LiteralPath $script:principalFiles[$Name] | Should -BeFalse
        }
    }

    It 'never leaves the documented exit codes' {
        foreach ($run in $script:principalRuns.Values) {
            $run.TerminatingError | Should -BeNullOrEmpty -Because "scenario $($run.Name)"
        }
    }

    It 'stays complete with a single request when every principal is known' {
        $script:principalRuns['none'].ExitCode | Should -Be 0 -Because (Get-Output 'none')
        (Get-Snapshot 'none').status | Should -BeExactly complete
        $script:principalValidation['none'].valid | Should -BeTrue
        Get-Passes 'none' | Should -Be @('untyped ids=2')
        Get-Output 'none' | Should -Not -Match 'no directory object'
    }

    It 'writes a partial file for one orphan and lists every assignment that references it' {
        Assert-WrittenPartial 'one'
        Get-Passes 'one' | Should -Be @('untyped ids=2', 'typed ids=1', 'partner ids=1')
        $source = Get-DirectorySource 'one'
        $source.status | Should -BeExactly partial
        @($source.errors).Count | Should -Be 1
        $source.errors[0].code | Should -BeExactly 'graph.principal-not-found'
        $source.errors[0].message | Should -Match $knownUser
        @((Get-Snapshot 'one').data.defenderRoleAssignments[0].payload.principalIds) | Should -Contain $knownUser

        $output = Get-Output 'one'
        $output | Should -Match '1 assigned principal has no directory object\. Every assignment stays in the snapshot for review\.'
        $output | Should -Match ([regex]::Escape(@(
                    "  - $knownUser"
                    '      Defender assignment "SOC EU responders", role "SOC Incident Responder"'
                    '      Entra assignment y-SaGSaxskC9W2CRs4CXfVVVVVVVVUVViFVVVVVVVVU-1, role "Security Administrator"'
                    '      PIM active assignment y-SaGSaxskC9W2CRs4CXfVVVVVVVVUVViFVVVVVVVVU-1, role "Security Administrator"'
                ) -join "`n"))
        $output | Should -Match 'cleanup candidate'
        $output | Should -Match 'cannot see it'
    }

    It 'sorts several orphans across Defender, Entra and PIM and neutralizes control characters' {
        Assert-WrittenPartial 'several'
        @((Get-DirectorySource 'several').errors.code) | Should -Be (@('graph.principal-not-found') * 4)
        $output = Get-Output 'several'
        $output | Should -Match '4 assigned principals have no directory object'
        $positions = @($knownUser, $orphanDefender, $orphanEntra, $orphanPim) | ForEach-Object { $output.IndexOf("  - $_") }
        $positions | Should -Not -Contain -1
        ($positions | Sort-Object) | Should -Be $positions
        $output | Should -Match 'Defender assignment "Former\?\[31m SOC\?\?team", role'
        $output | Should -Match 'Entra assignment entra-orphan, role "Security Reader"'
        $output | Should -Match 'PIM eligible assignment pim-orphan, role "Security Reader"'
        $output.Contains("`e") | Should -BeFalse
    }

    It 'accepts a tenant in which every principal is orphaned' {
        Assert-WrittenPartial 'all'
        @((Get-DirectorySource 'all').errors.code) | Should -Be @('graph.principal-not-found', 'graph.principal-not-found')
        @((Get-Snapshot 'all').data.principals).Count | Should -Be 0
    }

    It 'accepts the finding together with a missing PIM license' {
        Assert-WrittenPartial 'with-pim-license-missing'
        Get-Output 'with-pim-license-missing' | Should -Match '-ExcludePim'
    }

    It 'bounds the console list and the partner requests' {
        Assert-WrittenPartial 'many'
        Get-Passes 'many' | Should -Be @('untyped ids=1000', 'untyped ids=202', 'typed ids=1000', 'typed ids=200', 'partner ids=1000', 'partner ids=200')
        $output = Get-Output 'many'
        [regex]::Matches($output, '(?m)^  - a0000000').Count | Should -Be 50
        $output | Should -Match '  \.\.\. and 1150 more; all are in sources\[\]\.errors of the file\.'

        # A rejected type is rejected for every batch, so one request is enough.
        Assert-WrittenPartial 'many-partner-400'
        @(Get-Passes 'many-partner-400' | Where-Object { $_ -match 'partner' }) | Should -Be @('partner ids=1000')
        @((Get-DirectorySource 'many-partner-400').errors | Where-Object { $_.message -match 'partner' }).Count | Should -Be 1200

        Assert-WrittenPartial 'many-assignments'
        $output = Get-Output 'many-assignments'
        [regex]::Matches($output, 'Defender assignment "Assignment ').Count | Should -Be 10
        $output | Should -Match '      \.\.\. and 4 more assignments'
    }

    It 'treats a principal ID that is not a GUID as a finding about the assignment' {
        Assert-WrittenPartial 'invalid-id'
        @((Get-DirectorySource 'invalid-id').errors.code) | Should -Be @('graph.principal-id-invalid')
        Get-Passes 'invalid-id' | Should -Be @('untyped ids=2')
        @((Get-Snapshot 'invalid-id').data.defenderRoleAssignments[1].payload.principalIds) | Should -Be @('not-a-guid')
        Get-Output 'invalid-id' | Should -Match '  - not-a-guid \(not a valid object ID, not sent to Microsoft Graph\)'
    }

    It 'prints no email or UPN with -MinimizePersonalData' {
        Assert-WrittenPartial 'minimized'
        $output = Get-Output 'minimized'
        $output | Should -Match 'Defender assignment "Access of person-[a-f0-9]{24}"'
        $output | Should -Match '  - person-[a-f0-9]{24} \(not a valid object ID'
        $output | Should -Not -Match '@contoso\.example'
        $output | Should -Not -Match 'Analyst'
        [System.IO.File]::ReadAllText($script:principalFiles['minimized']) | Should -Not -Match '@contoso\.example'
    }

    It 'resolves a partner-organization object with its own type' {
        $script:principalRuns['partner'].ExitCode | Should -Be 0 -Because (Get-Output 'partner')
        $snapshot = Get-Snapshot 'partner'
        $snapshot.status | Should -BeExactly complete
        $script:principalValidation['partner'].valid | Should -BeTrue
        @($script:principalValidation['partner'].diagnostics | Where-Object { $_.severity -eq 'error' }).Count | Should -Be 0
        $entity = @($snapshot.data.principals | Where-Object { $_.sourceId -eq $partnerId })[0]
        $entity.payload['@odata.type'] | Should -BeExactly '#microsoft.graph.directoryObjectPartnerReference'
        $entity.payload.displayName | Should -BeExactly 'Contoso Partner SOC'
        Get-Passes 'partner' | Should -Be @('untyped ids=3', 'typed ids=1', 'partner ids=1')

        Assert-WrittenPartial 'partner-and-orphan'
        $output = Get-Output 'partner-and-orphan'
        $output | Should -Match '1 assigned principal has no directory object'
        $output | Should -Not -Match $partnerId
    }

    It 'shortens the name of a partner user with -MinimizePersonalData' {
        $script:principalRuns['partner-minimized'].ExitCode | Should -Be 0 -Because (Get-Output 'partner-minimized')
        $script:principalValidation['partner-minimized'].valid | Should -BeTrue
        $entity = @((Get-Snapshot 'partner-minimized').data.principals | Where-Object { $_.sourceId -eq $partnerId })[0]
        $entity.payload.displayName | Should -Not -Match 'Petra|Partner'
        $entity.payload.objectType | Should -BeExactly 'User'
        $entity.payload.externalPartnerTenantId | Should -BeExactly '12121212-1212-4212-8212-121212121212'
    }

    It 'keeps the not-found finding when the partner check is rejected' {
        foreach ($status in @(400, 403, 500)) {
            $name = "partner-$status"
            Assert-WrittenPartial $name
            $source = Get-DirectorySource $name
            @($source.errors.code) | Should -Be @('graph.principal-not-found')
            $source.errors[0].message | Should -Match "check for partner-organization objects was not possible \(graph\.http-$status\)"
            Get-Output $name | Should -Match "partner-organization objects \(CSP/GDAP\) was not possible \(graph\.http-$status\)"
        }
        Get-Output 'one' | Should -Not -Match 'partner-organization'
    }

    It 'aborts on a rejected token in the partner check even with -AllowPartial' {
        Assert-NoFile 'partner-401'
        Get-Output 'partner-401' | Should -Match 'HTTP 401'
    }

    It 'honors the export budget in the partner check' {
        # Waiting for the service would exceed the 900-second export limit.
        Assert-NoFile 'partner-budget'
        Get-Output 'partner-budget' | Should -Match 'exhaust the 900-second global export limit'
        Assert-WrittenPartial 'partner-budget-partial'
        @((Get-DirectorySource 'partner-budget-partial').errors.code) | Should -Contain 'export.export-time-limit-exceeded'
    }

    It 'still blocks when an orphan coincides with a failed read' {
        Assert-NoFile 'group-403'
        Get-Output 'group-403' | Should -Match 'HTTP 403.*Member\.Read\.Hidden'
        Assert-NoFile 'resolution-403'
        Get-Output 'resolution-403' | Should -Match 'HTTP 403'

        Assert-NoFile 'typed-400'
        Get-Output 'typed-400' | Should -Match 'incomplete \(entra-directory: partial, graph\.principal-typed-fallback-failed\)'

        Assert-NoFile 'unrequested'
        $output = Get-Output 'unrequested'
        $output | Should -Match 'incomplete \(entra-directory: partial, graph\.principal-unrequested x3\)'
        $output | Should -Not -Match 'principal-not-found'
    }

    It 'names every blocking code with its count and bounded messages' {
        Assert-NoFile 'unchecked'
        $output = Get-Output 'unchecked'
        $output | Should -Match 'incomplete \(entra-directory: partial, graph\.http-400, graph\.principal-resolution-systemic-failure, graph\.principal-typed-fallback-failed, graph\.principal-unchecked x3\)'
        $output | Should -Match 'These errors prevent the export:'
        foreach ($id in @($knownGroup, $knownUser, $orphanDefender)) {
            $output | Should -Match "  entra-directory, graph\.principal-unchecked: Principal $id could not be checked"
        }
        $output | Should -Not -Match 'must never be shown'
        $output | Should -Not -Match 'offline-graph-access-token'
        Get-Passes 'unchecked' | Should -Be @('untyped ids=3', 'typed ids=3')

        Assert-WrittenPartial 'unchecked-partial'
        Get-Output 'unchecked-partial' | Should -Not -Match 'no directory object'
    }

    It 'neutralizes and pseudonymizes tenant text in the blocking errors' {
        Assert-NoFile 'blocked-minimized'
        $output = Get-Output 'blocked-minimized'
        $output | Should -Match 'These errors prevent the export:\n  entra-directory, graph\.principal-unrequested: getByIds returned object \?\[?'
        $output | Should -Match 'person-[a-f0-9]{24}'
        $output | Should -Not -Match 'contoso\.example'
        $output.Contains("`e") | Should -BeFalse
    }

    It 'ends with exactly one next step' {
        foreach ($name in @('none', 'one')) {
            $lines = @($script:principalRuns[$name].Output)
            @($lines | Where-Object { $_ -match 'Next' }).Count | Should -Be 1
            $lines[-1] | Should -Match '^Next: open the application, go to "Data import and output"'
        }
    }
}

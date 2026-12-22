#requires -Version 7.4

# End-to-end contract of the group members: the unmodified exporter runs against
# the offline tenant double, and every file has to pass the import check.
Describe 'Members of assigned groups' {
    BeforeAll {
        $repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
        $work = Join-Path $TestDrive 'group-exports'
        [System.IO.Directory]::CreateDirectory($work) | Out-Null

        $assignedGroup = '44444444-4444-4444-8444-444444444444'
        $nestedGroup = 'c1c1c1c1-c1c1-4c1c-8c1c-c1c1c1c1c1c1'
        $user = '55555555-5555-4555-8555-555555555555'
        $member = @{ id = $user; displayName = 'Ada Analyst'; userPrincipalName = 'ada.analyst@contoso.example'; '@odata.type' = '#microsoft.graph.user' }
        $nested = @{ id = $nestedGroup; displayName = "Nested`e[31m of ada@contoso.example"; visibility = 'HiddenMembership'; '@odata.type' = '#microsoft.graph.group' }
        $hideAssigned = @{ 'directory-principals.json' = @{ '"displayName": "SG-XDR-SOC-EU",' = '"displayName": "SG-XDR-SOC-EU", "visibility": "HiddenMembership",' } }

        $scenarios = @(
            @{ Name = 'empty'; GroupMembers = @{ $assignedGroup = @() } },
            @{ Name = 'hidden'; FixtureReplacements = $hideAssigned; GroupMembers = @{ $assignedGroup = @() } },
            @{ Name = 'hidden-readable'; FixtureReplacements = $hideAssigned; GroupMembers = @{ $assignedGroup = @($member) } },
            @{ Name = 'nested'; GroupMembers = @{ $assignedGroup = @($member, $nested); $nestedGroup = @() } },
            @{ Name = 'nested-403'; GroupMembers = @{ $assignedGroup = @($member, $nested) }; ForbiddenPaths = @("/groups/$nestedGroup/") },
            @{ Name = 'nested-readable'; GroupMembers = @{ $assignedGroup = @($member, $nested); $nestedGroup = @($member) } },
            @{ Name = 'nested-minimized'; MinimizePersonalData = $true; GroupMembers = @{ $assignedGroup = @($member, $nested); $nestedGroup = @() } },
            @{ Name = 'repeated-member'; FixtureReplacements = @{ 'group-transitive-members-page-2.json' = @{ 'b1b1b1b1-b1b1-4b1b-8b1b-b1b1b1b1b1b1' = $user } } }
        )
        $script:groupFiles = @{}
        foreach ($scenario in $scenarios) {
            $scenario['OutFile'] = Join-Path $work "$($scenario.Name).json"
            $script:groupFiles[$scenario.Name] = $scenario['OutFile']
        }
        $scenarioPath = Join-Path $work 'scenarios.txt'
        $resultPath = Join-Path $work 'results.txt'
        [System.IO.File]::WriteAllText($scenarioPath, (ConvertTo-Json -InputObject $scenarios -Depth 12), [System.Text.UTF8Encoding]::new($false))
        $runnerOutput = & (Get-Process -Id $PID).Path -NoLogo -NoProfile -NonInteractive -File (Join-Path $repoRoot 'tests/powershell/Invoke-OfflineExporterRun.ps1') -RepositoryRoot $repoRoot -ScenarioPath $scenarioPath -ResultPath $resultPath 2>&1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $resultPath)) {
            throw "Offline exporter runner failed: $(@($runnerOutput) -join [Environment]::NewLine)"
        }
        $script:groupRuns = @{}
        foreach ($entry in @([System.IO.File]::ReadAllText($resultPath) | ConvertFrom-Json -Depth 20)) { $script:groupRuns[$entry.Name] = $entry }
        $written = @($script:groupFiles.Values | Where-Object { Test-Path -LiteralPath $_ })
        $script:groupValidation = @{}
        if ($written.Count -gt 0) {
            foreach ($entry in @((& node (Join-Path $repoRoot 'scripts/validate-import.mjs') @written --json) -join "`n" | ConvertFrom-Json -Depth 100)) {
                $script:groupValidation[[System.IO.Path]::GetFileNameWithoutExtension($entry.file)] = $entry
            }
        }

        function Get-Output([string] $Name) { return (@($script:groupRuns[$Name].Output) -join "`n") }
        function Get-Snapshot([string] $Name) { return ([System.IO.File]::ReadAllText($script:groupFiles[$Name]) | ConvertFrom-Json -Depth 100 -AsHashtable) }
        function Get-GroupSource([string] $Name) { return @((Get-Snapshot $Name).sources | Where-Object { $_.id -eq 'entra-groups' })[0] }
        function Assert-Written([string] $Name, [string] $Status) {
            $script:groupRuns[$Name].TerminatingError | Should -BeNullOrEmpty
            $script:groupRuns[$Name].ExitCode | Should -Be 0 -Because (Get-Output $Name)
            $script:groupValidation[$Name].valid | Should -BeTrue -Because "$Name must be importable"
            @($script:groupValidation[$Name].diagnostics | Where-Object { $_.severity -eq 'error' }).Count | Should -Be 0
            (Get-Snapshot $Name).status | Should -BeExactly $Status
        }
    }

    It 'keeps an empty group without hidden membership as complete evidence' {
        Assert-Written 'empty' 'complete'
        @((Get-Snapshot 'empty').data.groupMemberships).Count | Should -Be 1
        Get-Output 'empty' | Should -Not -Match 'hidden membership'
    }

    It 'records an assigned group with hidden membership as unknown instead of empty' {
        Assert-Written 'hidden' 'partial'
        $source = Get-GroupSource 'hidden'
        $source.status | Should -BeExactly partial
        @($source.errors.code) | Should -Be @('graph.group-members-hidden')
        $source.errors[0].message | Should -Match "$assignedGroup `"SG-XDR-SOC-EU`".*Member\.Read\.Hidden"
        @((Get-Snapshot 'hidden').data.groupMemberships).Count | Should -Be 0
        $output = Get-Output 'hidden'
        $output | Should -Match 'returned no members for 1 group with hidden membership\. The members are recorded as unknown, not as empty\.'
        $output | Should -Match "  - $assignedGroup `"SG-XDR-SOC-EU`""
        $output | Should -Match 'Grant Member\.Read\.Hidden and repeat the export'
    }

    It 'stays complete when the members of a hidden group are readable' {
        Assert-Written 'hidden-readable' 'complete'
        @((Get-Snapshot 'hidden-readable').data.groupMemberships[0].payload.memberIds) | Should -Be @($user)
        Assert-Written 'nested-readable' 'complete'
        @((Get-Snapshot 'nested-readable').data.groupMemberships.sourceId) | Should -Be @($assignedGroup, $nestedGroup)
    }

    It 'asks for the members of a nested group with hidden membership (<_>)' -ForEach @('nested', 'nested-403') {
        Assert-Written $_ 'partial'
        @((Get-GroupSource $_).errors.code) | Should -Be @('graph.group-members-hidden')
        @((Get-Snapshot $_).data.groupMemberships.sourceId) | Should -Be @($assignedGroup)
        $output = Get-Output $_
        $output | Should -Match "  - $nestedGroup `"Nested\?\[31m of ada@contoso\.example`""
        $output.Contains("`e") | Should -BeFalse
    }

    It 'pseudonymizes the group name with -MinimizePersonalData' {
        Assert-Written 'nested-minimized' 'partial'
        Get-Output 'nested-minimized' | Should -Match "  - $nestedGroup `"Nested\?\[31m of person-[a-f0-9]{24}`""
        Get-Output 'nested-minimized' | Should -Not -Match 'contoso\.example'
        [System.IO.File]::ReadAllText($script:groupFiles['nested-minimized']) | Should -Not -Match '@contoso\.example'
    }

    It 'accepts a member that Microsoft Graph repeats on a later page' {
        Assert-Written 'repeated-member' 'complete'
        $membership = (Get-Snapshot 'repeated-member').data.groupMemberships[0].payload
        @($membership.memberIds | Where-Object { $_ -eq $user }).Count | Should -Be 1
        @($membership.members | Where-Object { $_.id -eq $user }).Count | Should -Be 1
    }
}

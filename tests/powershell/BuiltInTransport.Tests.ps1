#requires -Version 7.4

# Every other exporter test replaces the HTTP transport through
# -TestHttpInvoker. A defect in the path without this test hook therefore stays
# invisible there: 0.4.2 once rejected every real token this way. These tests use
# the built-in transport and connect only to the loopback address.

BeforeDiscovery {
    if (-not $IsLinux) {
        Write-Warning 'Skipped on this platform: the export over real HTTPS runs on Linux only, because Windows and macOS cannot trust a test certificate for a single process.'
    }
}

BeforeAll {
    $repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
    Import-Module (Join-Path $repoRoot 'src/powershell/DefenderRbacSnapshot.psm1') -Force
}

Describe 'Request functions without a test hook' {
    BeforeAll {
        $token = ConvertTo-SecureString 'synthetic-token-0123456789' -AsPlainText -Force
    }

    # A proxy that accepts connections and never answers. Each case gets its own,
    # so a late connection of the previous case cannot be mistaken for this one.
    BeforeEach {
        $script:previousProxy = [System.Net.Http.HttpClient]::DefaultProxy
        $script:silentProxy = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $script:silentProxy.Start()
        [System.Net.Http.HttpClient]::DefaultProxy = [System.Net.WebProxy]::new("http://127.0.0.1:$($script:silentProxy.LocalEndpoint.Port)")
    }

    AfterEach {
        [System.Net.Http.HttpClient]::DefaultProxy = $script:previousProxy
        $script:silentProxy.Stop()
    }

    It 'reach the network layer of <Name> and end with a bounded transport error' -ForEach @(
        @{ Name = 'Microsoft Graph'; BoundaryKind = 'graph-http-failed'; Target = 'graph.microsoft.com:443'; Request = {
                & (New-GraphRequestInvoker -AccessToken $token -GraphEndpoint 'https://graph.microsoft.com' -TimeoutSeconds 3) 'GET' ([uri] 'https://graph.microsoft.com/v1.0/organization') $null
            }
        }
        @{ Name = 'Microsoft Graph with an explicit empty hook'; BoundaryKind = 'graph-http-failed'; Target = 'graph.microsoft.com:443'; Request = {
                & (New-GraphRequestInvoker -AccessToken $token -GraphEndpoint 'https://graph.microsoft.com' -TimeoutSeconds 3 -HttpInvoker $null) 'GET' ([uri] 'https://graph.microsoft.com/v1.0/organization') $null
            }
        }
        @{ Name = 'Defender for Endpoint'; BoundaryKind = 'mde-http-failed'; Target = 'api.security.microsoft.com:443'; Request = {
                & (New-MdeRequestInvoker -AccessToken $token -TimeoutSeconds 3) 'GET' ([uri] 'https://api.security.microsoft.com/api/machines') $null
            }
        }
        @{ Name = 'Microsoft identity'; BoundaryKind = 'identity-http-failed'; Target = 'login.microsoftonline.com:443'; Request = {
                Get-SnapshotGraphDeviceCodeToken -TenantId '11111111-1111-4111-8111-111111111111' -ClientId 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa' -Environment Global -RequiredScopes 'Directory.Read.All' -RequestTimeoutSeconds 3
            }
        }
    ) {
        $failure = $null
        try { [void] (& $Request) }
        catch { $failure = $_.Exception }

        $failure | Should -Not -BeNullOrEmpty
        $failure.Data['BoundaryKind'] | Should -BeExactly $BoundaryKind -Because $failure.Message
        # PowerShell sends its own telemetry through the same default proxy, so
        # the expected connection need not be the only one.
        $targets = @(
            while ($script:silentProxy.Pending()) {
                $connection = $script:silentProxy.AcceptTcpClient()
                try {
                    $connection.ReceiveTimeout = 2000
                    $buffer = [byte[]]::new(256)
                    $length = $connection.GetStream().Read($buffer, 0, $buffer.Length)
                    [System.Text.Encoding]::ASCII.GetString($buffer, 0, $length) -replace '(?s)^CONNECT (\S+) .*$', '$1'
                }
                catch [System.IO.IOException] { 'connection without a request' }
                finally { $connection.Dispose() }
            }
        )
        $targets | Should -Contain $Target -Because 'the request must have left through the built-in transport'
    }
}

Describe 'Exporter over real HTTPS without a test hook' -Skip:(-not $IsLinux) {
    BeforeAll {
        $work = Join-Path $TestDrive 'loopback'
        $emptyDirectory = Join-Path $work 'no-certificates'
        [System.IO.Directory]::CreateDirectory($emptyDirectory) | Out-Null

        # A throw-away certificate authority that only the child process trusts.
        $sha256 = [System.Security.Cryptography.HashAlgorithmName]::SHA256
        $padding = [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
        $from = [DateTimeOffset]::UtcNow.AddMinutes(-5)
        $to = $from.AddDays(1)
        $authorityKey = [System.Security.Cryptography.RSA]::Create(2048)
        $authorityRequest = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Loopback test authority', $authorityKey, $sha256, $padding)
        $authorityRequest.CertificateExtensions.Add([System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $authority = $authorityRequest.CreateSelfSigned($from, $to)
        $serverKey = [System.Security.Cryptography.RSA]::Create(2048)
        $serverRequest = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=Loopback test server', $serverKey, $sha256, $padding)
        $names = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        foreach ($name in @('login.microsoftonline.com', 'graph.microsoft.com', 'api.security.microsoft.com')) { $names.AddDnsName($name) }
        $serverRequest.CertificateExtensions.Add($names.Build())
        $serverCertificate = $serverRequest.Create($authority, $from, $to, [byte[]] (1..8))
        $authorityPath = Join-Path $work 'authority.pem'
        $certificatePath = Join-Path $work 'server.pem'
        [System.IO.File]::WriteAllText($authorityPath, $authority.ExportCertificatePem())
        [System.IO.File]::WriteAllText($certificatePath, $serverCertificate.ExportCertificatePem() + "`n" + $serverKey.ExportPkcs8PrivateKeyPem())

        $clientId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
        $script:loopbackFile = Join-Path $work 'full.json'
        $scenarios = @(
            @{ Name = 'device-code'; Parameters = @{ GraphClientId = $clientId; AnalysisProfile = 'Full'; OutFile = $script:loopbackFile } },
            @{ Name = 'access-token'; UseAccessToken = $true; Parameters = @{ WhatIfPermissions = $true } }
        )
        $scenarioPath = Join-Path $work 'scenarios.txt'
        $resultPath = Join-Path $work 'results.txt'
        [System.IO.File]::WriteAllText($scenarioPath, (ConvertTo-Json -InputObject $scenarios -Depth 5))
        $previous = @{ SSL_CERT_FILE = $env:SSL_CERT_FILE; SSL_CERT_DIR = $env:SSL_CERT_DIR; POWERSHELL_TELEMETRY_OPTOUT = $env:POWERSHELL_TELEMETRY_OPTOUT }
        try {
            $env:SSL_CERT_FILE = $authorityPath
            $env:SSL_CERT_DIR = $emptyDirectory
            # Telemetry of PowerShell itself would appear among the connections.
            $env:POWERSHELL_TELEMETRY_OPTOUT = '1'
            $runnerOutput = & (Get-Process -Id $PID).Path -NoLogo -NoProfile -NonInteractive -File (Join-Path $repoRoot 'tests/powershell/Invoke-LoopbackExporterRun.ps1') -RepositoryRoot $repoRoot -CertificatePath $certificatePath -ScenarioPath $scenarioPath -ResultPath $resultPath 2>&1
        }
        finally {
            $env:SSL_CERT_FILE = $previous.SSL_CERT_FILE
            $env:SSL_CERT_DIR = $previous.SSL_CERT_DIR
            $env:POWERSHELL_TELEMETRY_OPTOUT = $previous.POWERSHELL_TELEMETRY_OPTOUT
        }
        if (-not (Test-Path -LiteralPath $resultPath)) { throw "Loopback exporter runner failed: $(@($runnerOutput) -join [Environment]::NewLine)" }
        $script:loopbackRuns = @{}
        foreach ($entry in @([System.IO.File]::ReadAllText($resultPath) | ConvertFrom-Json)) { $script:loopbackRuns[$entry.Name] = $entry }
    }

    It 'signs in twice with a code and writes an importable Full snapshot' {
        $run = $script:loopbackRuns['device-code']
        $run.ExitCode | Should -Be 0 -Because ((@($run.Output) + @($run.Connections)) -join "`n")
        (@($run.Output) -join "`n") | Should -Not -Match 'Test mode'
        $validation = (& node (Join-Path $repoRoot 'scripts/validate-import.mjs') $script:loopbackFile --json) -join "`n" | ConvertFrom-Json -Depth 100
        foreach ($check in @('schema', 'semantics', 'integrity')) { $validation.trust.$check.status | Should -BeExactly pass }
        $snapshot = [System.IO.File]::ReadAllText($script:loopbackFile) | ConvertFrom-Json -Depth 100
        $snapshot.status | Should -BeExactly complete
        @($snapshot.data.devices).Count | Should -Be 3
        @($snapshot.data.groupMemberships).Count | Should -Be 1
    }

    It 'sends each token only to its own service and uses no other host' {
        $run = $script:loopbackRuns['device-code']
        @($run.Connections | Sort-Object -Unique) | Should -Be @('api.security.microsoft.com:443', 'graph.microsoft.com:443', 'login.microsoftonline.com:443')
        @($run.Connections).Count | Should -Be @($run.Requests).Count
        @($run.Requests | Where-Object { $_ -match '^POST https://login\.' -and $_ -notmatch 'token=none$' }).Count | Should -Be 0
        @($run.Requests | Where-Object { $_ -match 'https://graph\.' -and $_ -notmatch 'token=graph$' }).Count | Should -Be 0
        @($run.Requests | Where-Object { $_ -match 'https://api\.security\.' }) | Should -Be @('GET https://api.security.microsoft.com/api/machines token=mde')
    }

    It 'accepts a token from -GraphAccessToken' {
        $run = $script:loopbackRuns['access-token']
        $run.ExitCode | Should -Be 0 -Because ((@($run.Output) + @($run.Connections)) -join "`n")
        @($run.Requests).Count | Should -Be 1
        $run.Requests[0] | Should -Match '^GET https://graph\.microsoft\.com/v1\.0/organization\?.* token=graph$'
    }
}

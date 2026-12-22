#requires -Version 7.4

BeforeDiscovery {
    Import-Module (Join-Path ([System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))) 'src/powershell/DefenderRbacSnapshot.psm1') -Force
}

BeforeAll {
    $repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
    Import-Module (Join-Path $repoRoot 'src/powershell/DefenderRbacSnapshot.psm1') -Force
    . (Join-Path $repoRoot 'tests/powershell/OfflineTenantFixture.ps1')
    $tenantId = [guid] '11111111-1111-4111-8111-111111111111'
    $coreScopes = @('RoleManagement.Read.Defender', 'Directory.Read.All')
    $organizationUri = 'https://graph.microsoft.com/v1.0/organization?$select=id'
}

Describe 'Device verification address' {
    InModuleScope DefenderRbacSnapshot {
        It 'accepts the Microsoft sign-in address <_>' -ForEach @(
            'https://microsoft.com/devicelogin',
            'https://www.microsoft.com/link',
            'https://login.microsoft.com/device',
            'https://LOGIN.Microsoft.com/device',
            'https://aka.login.microsoft.com/device?otc=1',
            'https://login.microsoftonline.com/common/oauth2/deviceauth',
            'https://login.microsoftonline.us/device',
            'https://login.cloud.microsoft/device',
            'https://login.partner.microsoftonline.cn/device',
            'https://login.chinacloudapi.cn/device'
        ) {
            (Assert-SnapshotDeviceVerificationUri -VerificationUri $_).AbsoluteUri | Should -Not -BeNullOrEmpty
        }

        It 'rejects <Uri> and names the host <HostName>' -ForEach @(
            @{ Uri = 'https://evil-microsoft.com/device'; HostName = 'evil-microsoft.com' },
            @{ Uri = 'https://microsoft.com.evil.example/device'; HostName = 'microsoft.com.evil.example' },
            @{ Uri = 'https://login.microsoftonline.com.evil.example/'; HostName = 'login.microsoftonline.com.evil.example' },
            @{ Uri = 'https://xn--microsft-qbh.com/device'; HostName = 'xn--microsft-qbh.com' },
            @{ Uri = 'https://microsoft.com./device'; HostName = 'microsoft.com.' },
            @{ Uri = 'https://customer.chinacloudapi.cn/device'; HostName = 'customer.chinacloudapi.cn' },
            @{ Uri = 'https://microsoftonline.cn/device'; HostName = 'microsoftonline.cn' },
            @{ Uri = 'https://aka.ms/devicelogin'; HostName = 'aka.ms' },
            @{ Uri = 'https://login.microsoft.com@evil.example/device'; HostName = 'evil.example' },
            @{ Uri = 'https://user@login.microsoft.com/device'; HostName = 'login.microsoft.com' },
            @{ Uri = 'https://login.microsoft.com:8443/device'; HostName = 'login.microsoft.com' },
            @{ Uri = 'https://login.microsoft.com:443/device'; HostName = 'login.microsoft.com' },
            @{ Uri = 'http://login.microsoft.com/device'; HostName = 'login.microsoft.com' },
            @{ Uri = 'https://login.microsoft.com/device#x'; HostName = 'login.microsoft.com' },
            @{ Uri = "https://login.micros$([char]0x043E)ft.com/device"; HostName = 'not readable' },
            @{ Uri = "https://$([char]0xFF4D)icrosoft.com/device"; HostName = 'not readable' },
            @{ Uri = 'https://microsoft.com\@evil.example/device'; HostName = 'not readable' },
            @{ Uri = 'https://login.microsoft.com/{ESC}[2J'; HostName = 'not readable' },
            @{ Uri = '/device'; HostName = 'not readable' },
            @{ Uri = "https://login.microsoft.com/$('x' * 2048)"; HostName = 'not readable' }
        ) {
            # The test name must stay free of control characters: the NUnit report of -CI is XML.
            $message = $null
            try { [void] (Assert-SnapshotDeviceVerificationUri -VerificationUri $Uri.Replace('{ESC}', "`e")) }
            catch { $message = $_.Exception.Message }
            $message | Should -Match 'unsafe device verification URI'
            $message | Should -BeLike "*(host: $HostName)*"
            $message | Should -Match 'https://github\.com/gemujekt/defender-xdr-rbac-studio/issues'
            $message | Should -Match '-UseMgGraphSession instead of -GraphClientId'
        }

        It 'shows only a bounded host and never the path or the query' {
            $longHost = (@(1..6 | ForEach-Object { 'a' * 40 }) -join '.') + '.example'
            $message = $null
            try { [void] (Assert-SnapshotDeviceVerificationUri -VerificationUri "https://$longHost/private-path?code=private-query") }
            catch { $message = $_.Exception.Message }
            $message | Should -Not -Match 'private-path|private-query'
            $message | Should -Not -Match ([regex]::Escape($longHost))
            $message | Should -Match ([regex]::Escape($longHost.Substring(0, 100)) + '\.\.\.')
        }
    }
}

Describe 'Rejected device code sign-in' {
    BeforeAll {
        function Get-DeviceCodeFailure {
            param([string] $DeviceCodeError, [string] $TokenError, [switch] $Mde)
            $invoker = {
                param($request, $completionOption, $cancellationToken)
                $isDeviceCode = $request.RequestUri.AbsolutePath.EndsWith('/devicecode', [System.StringComparison]::Ordinal)
                $errorBody = if ($isDeviceCode) { $DeviceCodeError } else { $TokenError }
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode] $(if ($errorBody) { 400 } else { 200 }))
                $json = if ($errorBody) { $errorBody } else { '{"device_code":"private-device-code","user_code":"ABCD-EFGH","verification_uri":"https://login.microsoft.com/device","expires_in":900,"interval":5}' }
                $response.Content = [System.Net.Http.StringContent]::new($json, [System.Text.Encoding]::UTF8, 'application/json')
                return $response
            }.GetNewClosure()
            $parameters = @{
                TenantId = $tenantId
                ClientId = [guid] 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
                Environment = 'Global'
                PromptWriter = { param($prompt) }
                Sleeper = { param($seconds) }
                HttpInvoker = $invoker
            }
            try {
                if ($Mde) { Get-SnapshotMdeDeviceCodeToken @parameters | Out-Null }
                else { Get-SnapshotGraphDeviceCodeToken @parameters -RequiredScopes $coreScopes | Out-Null }
            }
            catch { return $_.Exception.Message }
            throw 'The sign-in must fail.'
        }
    }

    It 'names Conditional Access, the AADSTS number and the session path without the description' {
        $message = Get-DeviceCodeFailure -TokenError '{"error":"invalid_grant","error_codes":[53003],"error_description":"AADSTS53003: private.user@contoso.example blocked"}'
        $message | Should -Match 'rejected device sign-in \(invalid_grant, AADSTS53003, HTTP 400\)'
        $message | Should -Match 'Conditional Access may block device code flow'
        $message | Should -Match 'Connect-MgGraph .* -UseMgGraphSession instead of -GraphClientId'
        $message | Should -Not -Match 'private\.user|contoso|private-device-code'
    }

    It 'gives the hint for a refused device code request and for a declined sign-in' {
        Get-DeviceCodeFailure -DeviceCodeError '{"error":"access_denied","error_codes":[530035]}' | Should -Match 'device-code request \(access_denied, AADSTS530035, HTTP 400\).*-UseMgGraphSession'
        Get-DeviceCodeFailure -TokenError '{"error":"authorization_declined"}' | Should -Match 'was declined.*-UseMgGraphSession'
        Get-DeviceCodeFailure -TokenError '{"error":"expired_token"}' | Should -Match 'code expired.*-UseMgGraphSession'
    }

    It 'does not blame a policy for a documented configuration error' {
        $message = Get-DeviceCodeFailure -DeviceCodeError '{"error":"unauthorized_client","error_codes":[700016]}'
        $message | Should -Match '\(unauthorized_client, AADSTS700016, HTTP 400\)'
        $message | Should -Not -Match 'Conditional Access'
    }

    It 'ignores error_codes that are not a bounded number: <_>' -ForEach @('["53003 x"]', '[12345678901]', '["\u001b[31m"]', '{"a":1}', '[-5]', 'null', '[]') {
        Get-DeviceCodeFailure -TokenError ('{"error":"invalid_grant","error_codes":' + $_ + '}') | Should -Match '\(invalid_grant, HTTP 400\)'
    }

    It 'offers -MdeAccessToken instead of the Graph session for the Defender for Endpoint sign-in' {
        $message = Get-DeviceCodeFailure -Mde -TokenError '{"error":"invalid_grant","error_codes":[53003]}'
        $message | Should -Match 'Conditional Access may block device code flow in this organization; -MdeAccessToken'
        $message | Should -Not -Match 'UseMgGraphSession'
    }
}

Describe 'Prompt of the device code sign-in' {
    BeforeAll {
        function Get-SignInPrompt {
            param([switch] $Mde, [int] $ExpiresIn = 900)
            $deviceCodeJson = '{"device_code":"private-device-code","user_code":"ABCD-EFGH","verification_uri":"https://login.microsoft.com/device","expires_in":' + $ExpiresIn + ',"interval":5}'
            $invoker = {
                param($request, $completionOption, $cancellationToken)
                $isDeviceCode = $request.RequestUri.AbsolutePath.EndsWith('/devicecode', [System.StringComparison]::Ordinal)
                $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode] $(if ($isDeviceCode) { 200 } else { 400 }))
                $response.Content = [System.Net.Http.StringContent]::new($(if ($isDeviceCode) { $deviceCodeJson } else { '{"error":"authorization_declined"}' }), [System.Text.Encoding]::UTF8, 'application/json')
                return $response
            }.GetNewClosure()
            $parameters = @{ TenantId = $tenantId; ClientId = [guid] 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; Environment = 'Global'; Sleeper = { param($seconds) }; HttpInvoker = $invoker }
            return @(& {
                    try {
                        if ($Mde) { Get-SnapshotMdeDeviceCodeToken @parameters }
                        else { Get-SnapshotGraphDeviceCodeToken @parameters -RequiredScopes $coreScopes }
                    }
                    catch { }
                } 6>&1 | ForEach-Object { [string] $_ })
        }
    }

    It 'says that it waits, for how long and what to do if access is blocked' {
        $prompt = Get-SignInPrompt
        $prompt | Should -Contain '  Waiting for the sign-in, at most 15 minutes.'
        ($prompt -join "`n") | Should -Match 'access is blocked[\s\S]*Ctrl\+C[\s\S]*-UseMgGraphSession instead of -GraphClientId:'
        $prompt[-1] | Should -BeExactly "    Connect-MgGraph -TenantId $tenantId -Scopes RoleManagement.Read.Defender,Directory.Read.All -ContextScope Process"
        ($prompt -join "`n") | Should -Not -Match 'private-device-code'
        Get-SignInPrompt -ExpiresIn 60 | Should -Contain '  Waiting for the sign-in, at most 1 minute.'
    }

    It 'names -MdeAccessToken for the second sign-in' {
        $prompt = (Get-SignInPrompt -Mde) -join "`n"
        $prompt | Should -Match 'at most 15 minutes'
        $prompt | Should -Match 'access is blocked[\s\S]*-MdeAccessToken'
        $prompt | Should -Not -Match 'UseMgGraphSession|Connect-MgGraph'
    }
}

Describe 'Microsoft Graph PowerShell session' {
    BeforeAll {
        function New-SessionContext {
            param([string] $Tenant = $tenantId, [string] $Environment = 'Global', [object] $Scopes = $coreScopes)
            return [pscustomobject]@{ TenantId = $Tenant; Environment = $Environment; Scopes = $Scopes; AuthType = 'Delegated' }
        }
        function New-SessionResponse {
            param([int] $Status = 200, [string] $Body = '{"value":[]}', [string] $MediaType = 'application/json', [hashtable] $Headers = @{})
            $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode] $Status)
            $response.Content = [System.Net.Http.StringContent]::new($Body, [System.Text.UTF8Encoding]::new($false), $MediaType)
            foreach ($name in $Headers.Keys) { [void] $response.Headers.TryAddWithoutValidation($name, [string] $Headers[$name]) }
            return $response
        }
        function Connect-SessionDouble {
            param([object] $Context = (New-SessionContext), [scriptblock] $HttpInvoker = { throw 'No request expected.' }, [string] $Endpoint = 'https://graph.microsoft.com')
            New-OfflineMgGraphModule -HttpInvoker $HttpInvoker -Context $Context -GraphEndpoint $Endpoint | Import-Module -Global
        }
        function Get-TestSession {
            param([string[]] $Scopes = $coreScopes, [string] $Environment = 'Global')
            return Get-SnapshotMgGraphSession -TenantId $tenantId -Environment $Environment -RequiredScopes $Scopes
        }
        function New-SessionInvoker {
            param([scriptblock] $HttpInvoker, [string] $Endpoint = 'https://graph.microsoft.com', [hashtable] $InvokerParameters = @{})
            Connect-SessionDouble -HttpInvoker $HttpInvoker -Endpoint $Endpoint
            return New-GraphRequestInvoker -SessionRequestCommand (Get-TestSession).RequestCommand -GraphEndpoint 'https://graph.microsoft.com' @InvokerParameters
        }
    }

    AfterEach {
        Remove-Module -Name 'Microsoft.Graph.Authentication' -ErrorAction Ignore
    }

    Context 'Verification before the first request' {
        It 'explains a module that is not loaded with the exact sign-in command' {
            { Get-TestSession } | Should -Throw "*Microsoft.Graph.Authentication is not loaded in this PowerShell session*same PowerShell window*Install-Module Microsoft.Graph.Authentication*Connect-MgGraph -TenantId $tenantId -Scopes RoleManagement.Read.Defender,Directory.Read.All -ContextScope Process"
        }

        It 'explains a module without the required capabilities' {
            New-Module -Name 'Microsoft.Graph.Authentication' -ScriptBlock {
                function Get-MgContext { }
                function Invoke-MgGraphRequest { param($Method, $Uri, $Body, $Headers, $ContentType) }
            } | Import-Module -Global
            { Get-TestSession } | Should -Throw '*is too old for -UseMgGraphSession; it lacks Invoke-MgGraphRequest -OutputType, Invoke-MgGraphRequest -SkipHttpErrorCheck, Invoke-MgGraphRequest -StatusCodeVariable*Update-Module*Connect-MgGraph -TenantId*'
        }

        It 'explains a missing session' {
            Connect-SessionDouble -Context $null
            { Get-TestSession } | Should -Throw "*no active Microsoft Graph PowerShell session. Sign in with: Connect-MgGraph -TenantId $tenantId*"
        }

        It 'rejects a session of another tenant or without a tenant' {
            Connect-SessionDouble -Context (New-SessionContext -Tenant '99999999-9999-4999-8999-999999999999')
            { Get-TestSession } | Should -Throw "*belongs to tenant 99999999-9999-4999-8999-999999999999, not to the requested tenant $tenantId. No request was sent. Sign in with: Connect-MgGraph*"
            Remove-Module 'Microsoft.Graph.Authentication'
            Connect-SessionDouble -Context (New-SessionContext -Tenant "`e[31mcontoso")
            { Get-TestSession } | Should -Throw '*does not name its tenant*'
        }

        It 'rejects a session of another cloud and names -Environment in the command' {
            Connect-SessionDouble
            { Get-TestSession -Environment USGov } | Should -Throw '*uses the cloud environment Global, but -GraphEnvironment is USGov*Connect-MgGraph * -Environment USGov -ContextScope Process'
        }

        It 'uses the commands of the module and not functions of the caller' {
            Connect-SessionDouble
            function global:Get-MgContext { throw 'wrong command' }
            function global:Invoke-MgGraphRequest { throw 'wrong command' }
            try { (Get-TestSession).RequestCommand.Source | Should -Be 'Microsoft.Graph.Authentication' }
            finally { Remove-Item function:global:Get-MgContext, function:global:Invoke-MgGraphRequest }
        }

        It 'reports <Name>' -ForEach @(
            @{ Name = 'complete read scopes'; Scopes = @('RoleManagement.Read.Defender', 'Directory.Read.All', 'openid'); Reported = $true; Missing = @(); Write = @() },
            @{ Name = 'documented higher privileges as sufficient'; Scopes = @('RoleManagement.ReadWrite.Defender', 'Directory.ReadWrite.All'); Reported = $true; Missing = @(); Write = @('Directory.ReadWrite.All', 'RoleManagement.ReadWrite.Defender') },
            @{ Name = 'a missing scope'; Scopes = @('Directory.Read.All'); Reported = $true; Missing = @('RoleManagement.Read.Defender'); Write = @() },
            @{ Name = 'an unknown scope list'; Scopes = $null; Reported = $false; Missing = @('RoleManagement.Read.Defender', 'Directory.Read.All'); Write = @() }
        ) {
            Connect-SessionDouble -Context (New-SessionContext -Scopes $Scopes)
            $session = Get-TestSession
            $session.ScopesReported | Should -Be $Reported
            @($session.MissingScopes) | Should -Be $Missing
            @($session.WriteCapableScopes) | Should -Be $Write
        }
    }

    Context 'Request bridge' {
        It 'sends the validated request with its headers and without a token of its own' {
            $seen = [System.Collections.Generic.List[object]]::new()
            $invoker = New-SessionInvoker -HttpInvoker {
                param($request)
                $seen.Add($request)
                New-SessionResponse
            }
            $response = & $invoker 'GET' ([uri] $organizationUri) $null 60
            $response.StatusCode | Should -Be 200
            $response.TransportRetries | Should -Be 0
            $seen.Count | Should -Be 1
            $seen[0].RequestUri.AbsoluteUri | Should -BeExactly $organizationUri
            [string] $seen[0].Headers.Accept | Should -BeExactly 'application/json'
            [string] $seen[0].Headers.AcceptEncoding | Should -BeExactly 'identity'
            $seen[0].Headers.Authorization.Parameter | Should -BeExactly 'offline-graph-access-token-0123456789'
        }

        It 'keeps the POST body byte for byte' {
            $seen = @{}
            $invoker = New-SessionInvoker -HttpInvoker {
                param($request)
                $seen['Bytes'] = $request.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
                $seen['Type'] = [string] $request.Content.Headers.ContentType
                New-SessionResponse
            }
            $body = @{ ids = @('55555555-5555-4555-8555-555555555555'); note = "$([char]0x00FC)$([char]0x202F)" }
            [void] (& $invoker 'POST' ([uri] 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds') $body 60)
            [System.Text.Encoding]::UTF8.GetString($seen['Bytes']) | Should -BeExactly (ConvertTo-CanonicalJson -InputObject $body)
            $seen['Type'] | Should -BeExactly 'application/json; charset=utf-8'
        }

        It 'keeps the endpoint allowlist in front of the session' {
            $invoker = New-SessionInvoker -HttpInvoker { throw 'must not be reached' }
            { & $invoker 'GET' ([uri] 'https://graph.microsoft.com/v1.0/users') $null 60 } | Should -Throw '*outside the collector allowlist*'
            { & $invoker 'GET' ([uri] 'https://graph.microsoft.us/v1.0/organization') $null 60 } | Should -Throw '*does not match the authenticated cloud environment*'
        }

        It 'discards an answer from another address' {
            $invoker = New-SessionInvoker -HttpInvoker {
                param($request)
                $response = New-SessionResponse -Body '{"value":[{"id":"foreign"}]}'
                $response.RequestMessage = [System.Net.Http.HttpRequestMessage]::new('GET', 'https://evil.example/v1.0/organization')
                return $response
            }
            { & $invoker 'GET' ([uri] $organizationUri) $null 60 } | Should -Throw '*answer of a different address*discarded*'
            Remove-Module 'Microsoft.Graph.Authentication'
            $invoker = New-SessionInvoker -Endpoint 'https://graph.microsoft.us' -HttpInvoker { New-SessionResponse }
            { & $invoker 'GET' ([uri] $organizationUri) $null 60 } | Should -Throw '*answer of a different address*'
        }

        It 'keeps the response size limit' {
            $invoker = New-SessionInvoker -InvokerParameters @{ MaxResponseBytes = 100 } -HttpInvoker { New-SessionResponse -Body ('{"value":["' + ('x' * 200) + '"]}') }
            { & $invoker 'GET' ([uri] $organizationUri) $null 60 } | Should -Throw '*exceeds the 100-byte limit*'
        }

        It 'keeps the status of a text/plain gateway error' {
            $invoker = New-SessionInvoker -HttpInvoker { New-SessionResponse -Status 502 -Body 'Bad gateway' -MediaType 'text/plain' }
            (& $invoker 'GET' ([uri] $organizationUri) $null 60).StatusCode | Should -Be 502
        }

        It 'rejects a successful text/plain answer' {
            $invoker = New-SessionInvoker -HttpInvoker { New-SessionResponse -Body '{"value":[]}' -MediaType 'text/plain' }
            { & $invoker 'GET' ([uri] $organizationUri) $null 60 } | Should -Throw '*must use a JSON media type*'
        }

        It 'retries only a failed connection' {
            $attempts = @{ Count = 0 }
            $invoker = New-SessionInvoker -HttpInvoker {
                param($request)
                $attempts.Count += 1
                if ($attempts.Count -eq 1) { throw [System.Net.Http.HttpRequestException]::new('private proxy detail') }
                New-SessionResponse
            }
            (Invoke-GraphCollection -Uri $organizationUri -RequestInvoker $invoker -Sleeper { param($seconds) }).Retries | Should -Be 1
            Remove-Module 'Microsoft.Graph.Authentication'

            $invoker = New-SessionInvoker -HttpInvoker {
                param($request)
                $attempts.Count += 1
                throw [System.InvalidOperationException]::new('private redirect detail')
            }
            $attempts.Count = 0
            { Invoke-GraphCollection -Uri $organizationUri -RequestInvoker $invoker -Sleeper { param($seconds) } } | Should -Throw '*could not complete the request (InvalidOperationException).'
            $attempts.Count | Should -Be 1
        }

        It 'reports a lost session as an authentication failure without details' {
            if (-not ('Microsoft.Identity.Client.OfflineMsalException' -as [type])) {
                Add-Type -TypeDefinition 'namespace Microsoft.Identity.Client { public sealed class OfflineMsalException : System.Exception { public OfflineMsalException(string m) : base(m) { } } }'
            }
            $invoker = New-SessionInvoker -HttpInvoker { throw [Microsoft.Identity.Client.OfflineMsalException]::new('private account detail') }
            $caught = $null
            try { [void] (& $invoker 'GET' ([uri] $organizationUri) $null 60) } catch { $caught = $_.Exception }
            $caught.Data['StatusCode'] | Should -Be 401
            $caught.Message | Should -Match 'could not supply an access token \(OfflineMsalException\)'
            $caught.Message | Should -Not -Match 'private'
        }

        It 'stops a request at the time limit and leaves the session usable' {
            $delay = @{ Seconds = 20 }
            $invoker = New-SessionInvoker -HttpInvoker {
                param($request)
                if ($delay.Seconds) { Start-Sleep -Seconds $delay.Seconds }
                New-SessionResponse
            }
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $caught = $null
            try { [void] (& $invoker 'GET' ([uri] $organizationUri) $null 1) } catch { $caught = $_.Exception }
            $watch.Elapsed.TotalSeconds | Should -BeLessThan 15
            $caught.Message | Should -Match 'did not complete the request within the time limit'
            $caught.Data['BoundaryKind'] | Should -BeExactly 'graph-http-failed'
            $delay.Seconds = 0
            (& $invoker 'GET' ([uri] $organizationUri) $null 60).StatusCode | Should -Be 200
        }
    }

    Context 'Retries inside the session module' {
        It 'counts them against the request budget and the reported retries' {
            $count = @{ Value = 0 }
            $invoker = New-SessionInvoker -HttpInvoker {
                param($request)
                $count.Value += 1
                if ($count.Value -le 2) { return New-SessionResponse -Status 429 -Body '{}' }
                New-SessionResponse -Body '{"value":[{"id":"a"}]}'
            }
            $budget = New-SnapshotExportBudget
            $result = Invoke-GraphCollection -Uri $organizationUri -RequestInvoker $invoker -ExportBudget $budget
            $result.Retries | Should -Be 2
            $budget.Requests | Should -Be 3
        }

        It 'honors Retry-After after an exhausted module retry and stays near its own retry limit' {
            $count = @{ Value = 0 }
            $sleeps = [System.Collections.Generic.List[int]]::new()
            $invoker = New-SessionInvoker -HttpInvoker {
                param($request)
                $count.Value += 1
                New-SessionResponse -Status 429 -Body '{"error":{"message":"private body"}}' -Headers @{ 'Retry-After' = '7' }
            }
            $budget = New-SnapshotExportBudget
            $caught = $null
            try { [void] (Invoke-GraphCollection -Uri $organizationUri -RequestInvoker $invoker -ExportBudget $budget -Sleeper { param($seconds) $sleeps.Add($seconds) }) }
            catch { $caught = $_.Exception }
            $caught.Message | Should -Match 'persisted after 8 attempts'
            $caught.Message | Should -Not -Match 'private'
            $caught.Data['StatusCode'] | Should -Be 429
            $count.Value | Should -Be 8
            $budget.Requests | Should -Be 8
            @($sleeps) | Should -Be @(7)
        }
    }
}

Describe 'Exporter with a Microsoft Graph PowerShell session' {
    BeforeAll {
        $work = Join-Path $TestDrive 'session-exports'
        [System.IO.Directory]::CreateDirectory($work) | Out-Null
        $readScopes = @('RoleManagement.Read.Defender', 'Directory.Read.All', 'RoleManagement.Read.Directory', 'User.Read')
        $writeScopes = $readScopes + @(1..12 | ForEach-Object { 'Sites{0:d2}.ReadWrite.All' -f $_ })
        function New-ContextRecord([string[]] $Scopes = $readScopes, [string] $Tenant = $tenantId, [string] $Environment = 'Global') {
            return @{ TenantId = $Tenant; Environment = $Environment; Scopes = @($Scopes); AuthType = 'Delegated' }
        }
        $scenarios = @(
            @{ Name = 'effective'; MgGraphContext = (New-ContextRecord) },
            @{ Name = 'full'; AnalysisProfile = 'Full'; MdeAuthentication = 'byot'; MgGraphContext = (New-ContextRecord) },
            @{ Name = 'debug-output'; AnalysisProfile = 'Core'; VerboseStreams = $true; MgGraphContext = (New-ContextRecord) },
            @{ Name = 'full-without-mde-token'; AnalysisProfile = 'Full'; MgGraphContext = (New-ContextRecord) },
            @{ Name = 'whatif'; WhatIfPermissions = $true; MgGraphContext = (New-ContextRecord) },
            @{ Name = 'whatif-missing-scope'; WhatIfPermissions = $true; MgGraphContext = (New-ContextRecord -Scopes @('Directory.Read.All')) },
            @{ Name = 'whatif-no-scopes'; WhatIfPermissions = $true; MgGraphContext = (New-ContextRecord -Scopes @()) },
            @{ Name = 'write-scopes'; AnalysisProfile = 'Core'; MgGraphContext = (New-ContextRecord -Scopes $writeScopes) },
            @{ Name = 'forbidden'; ForbiddenPaths = @('^/beta/roleManagement/defender/roleDefinitions$'); MgGraphContext = (New-ContextRecord -Scopes @('Directory.Read.All')) },
            @{ Name = 'forbidden-group'; ForbiddenPaths = @('^/v1.0/groups/'); MgGraphContext = (New-ContextRecord) },
            @{ Name = 'expired'; MgGraphSessionExpired = $true; MgGraphContext = (New-ContextRecord) },
            @{ Name = 'other-tenant'; MgGraphContext = (New-ContextRecord -Tenant '99999999-9999-4999-8999-999999999999') },
            @{ Name = 'national-cloud'; AnalysisProfile = 'Core'; GraphEnvironment = 'USGov'; AllowPartial = $true; FailingPaths = @{ '^/beta/roleManagement/defender/customAppScopes$' = 400 }; MgGraphContext = (New-ContextRecord -Environment 'USGov') },
            @{ Name = 'no-module' }
        )
        $script:sessionFiles = @{}
        foreach ($scenario in $scenarios) {
            $scenario['GraphAuthentication'] = 'mg-graph-session'
            $scenario['OutFile'] = Join-Path $work "$($scenario.Name).json"
            $script:sessionFiles[$scenario.Name] = $scenario['OutFile']
        }
        $scenarioPath = Join-Path $work 'scenarios.txt'
        $resultPath = Join-Path $work 'results.txt'
        [System.IO.File]::WriteAllText($scenarioPath, (ConvertTo-Json -InputObject $scenarios -Depth 10), [System.Text.UTF8Encoding]::new($false))
        $runnerOutput = & (Get-Process -Id $PID).Path -NoLogo -NoProfile -NonInteractive -File (Join-Path $repoRoot 'tests/powershell/Invoke-OfflineExporterRun.ps1') -RepositoryRoot $repoRoot -ScenarioPath $scenarioPath -ResultPath $resultPath 2>&1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $resultPath)) {
            throw "Offline exporter runner failed: $(@($runnerOutput) -join [Environment]::NewLine)"
        }
        $script:sessionConsole = @($runnerOutput) -join "`n"
        $script:sessionRuns = @{}
        foreach ($entry in @([System.IO.File]::ReadAllText($resultPath) | ConvertFrom-Json -Depth 20)) {
            $entry | Add-Member -NotePropertyName Text -NotePropertyValue (@($entry.Output) -join [Environment]::NewLine)
            $script:sessionRuns[$entry.Name] = $entry
        }

        function Get-AuthenticationRun([hashtable] $Parameters) {
            $exporter = (Join-Path $repoRoot 'Export-DefenderRbacSnapshot.ps1').Replace("'", "''")
            $arguments = @($Parameters.GetEnumerator() | ForEach-Object { "-$($_.Key):$($_.Value)" }) -join ' '
            $child = "& '$exporter' -TenantId $tenantId -WhatIfPermissions $arguments"
            $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($child))
            $output = & (Get-Process -Id $PID).Path -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1
            return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Text = (@($output) -join ' ') -replace '\e\[[0-9;]*m|\s+\|\s+', ' ' -replace '\s+', ' ' }
        }
    }

    It 'never lets a terminating error escape' {
        foreach ($run in $script:sessionRuns.Values) {
            $run.TerminatingError | Should -BeNullOrEmpty -Because "scenario $($run.Name)"
        }
    }

    It 'writes importable snapshots for EffectiveAccess and, with -MdeAccessToken, for Full' {
        foreach ($name in @('effective', 'full')) {
            $script:sessionRuns[$name].ExitCode | Should -Be 0 -Because $script:sessionRuns[$name].Text
        }
        $validation = (& node (Join-Path $repoRoot 'scripts/validate-import.mjs') $script:sessionFiles['effective'] $script:sessionFiles['full'] --json) -join "`n" | ConvertFrom-Json -Depth 100
        foreach ($entry in @($validation)) {
            foreach ($check in @('schema', 'semantics', 'integrity')) {
                $entry.trust.$check.status | Should -BeExactly pass -Because "$($entry.file) $check"
            }
        }
    }

    It 'routes every Graph request through the session and needs no Microsoft identity request' {
        foreach ($name in @('effective', 'full')) {
            $requests = @($script:sessionRuns[$name].Requests)
            @($requests | Where-Object { $_ -match 'login\.' }).Count | Should -Be 0
            @($requests | Where-Object { $_ -match 'graph\.microsoft\.com' -and $_ -notmatch 'token=graph$' }).Count | Should -Be 0
            @($requests | Where-Object { $_ -match 'skiptoken' }).Count | Should -BeGreaterThan 0
            @($requests | Where-Object { $_ -match '^POST .*/getByIds' }).Count | Should -BeGreaterThan 0
        }
        @($script:sessionRuns['full'].Requests | Where-Object { $_ -match '/api/machines token=mde$' }).Count | Should -Be 1
        $script:sessionRuns['effective'].Text | Should -Not -Match 'offline-graph-access-token|WARNING.*scope'
    }

    It 'keeps the response bodies of the module out of the debug and verbose output' {
        $run = $script:sessionRuns['debug-output']
        $run.ExitCode | Should -Be 0 -Because $run.Text
        # The preferences were active: other verbose or debug output is there.
        @($run.Output).Count | Should -BeGreaterThan @($script:sessionRuns['write-scopes'].Output).Count
        # The module runs in a nested pipeline whose debug output goes directly
        # to the console, past the redirected streams of the exporter.
        foreach ($text in @($run.Text, $script:sessionConsole)) {
            $text | Should -Not -Match 'OFFLINE-DEBUG-BODY|OFFLINE-VERBOSE-REQUEST'
            $text | Should -Not -Match 'ada\.analyst'
        }
    }

    It 'explains that the Graph session cannot supply a Defender for Endpoint token' {
        $run = $script:sessionRuns['full-without-mde-token']
        $run.ExitCode | Should -Be 1
        $run.Text | Should -Match 'cannot supply a Defender for Endpoint token.*-MdeAccessToken.*-AnalysisProfile EffectiveAccess'
        @($run.Requests).Count | Should -Be 0
    }

    It 'reports the session path in -WhatIfPermissions' {
        $run = $script:sessionRuns['whatif']
        $run.ExitCode | Should -Be 0 -Because $run.Text
        $run.Text | Should -Match 'Authentication: mg-graph-session'
        $run.Text | Should -Match 'Scope verification: the session lists every required scope'
        $run.Text | Should -Not -Match 'BYOT'
        @($run.Requests).Count | Should -Be 1
        Test-Path -LiteralPath $script:sessionFiles['whatif'] | Should -BeFalse
    }

    It 'warns about scopes that the session does not list and continues' {
        $run = $script:sessionRuns['whatif-missing-scope']
        $run.ExitCode | Should -Be 0 -Because $run.Text
        $run.Text | Should -Match 'does not list the scopes RoleManagement\.Read\.Defender, RoleManagement\.Read\.Directory\. Microsoft Graph decides'
        $run.Text | Should -Match 'Scope verification: the session does not list RoleManagement\.Read\.Defender, RoleManagement\.Read\.Directory'
        $script:sessionRuns['whatif-no-scopes'].Text | Should -Match 'reports no scopes'
        $script:sessionRuns['whatif-no-scopes'].Text | Should -Match 'Scope verification: the session reports no scopes'
    }

    It 'warns about write-capable scopes with a bounded list and still exports' {
        $run = $script:sessionRuns['write-scopes']
        $run.ExitCode | Should -Be 0 -Because $run.Text
        $run.Text | Should -Match 'not provably read-only: Sites01\.ReadWrite\.All, .*Sites10\.ReadWrite\.All and 2 more\. The exporter sends only its allowlisted read requests'
        $run.Text | Should -Not -Match 'Sites11'
    }

    It 'repeats the sign-in command after HTTP 401 and 403' {
        foreach ($name in @('expired', 'forbidden')) {
            $run = $script:sessionRuns[$name]
            $run.ExitCode | Should -Be 1
            $run.Text | Should -Match "Sign in again with: Connect-MgGraph -TenantId $tenantId -Scopes RoleManagement\.Read\.Defender,Directory\.Read\.All,RoleManagement\.Read\.Directory -ContextScope Process"
            Test-Path -LiteralPath $script:sessionFiles[$name] | Should -BeFalse
        }
        $script:sessionRuns['forbidden-group'].ExitCode | Should -Be 1
        $script:sessionRuns['forbidden-group'].Text | Should -Match 'Sign in again with: Connect-MgGraph -TenantId \S+ -Scopes \S+,Member\.Read\.Hidden -ContextScope Process'
        $script:sessionRuns['expired'].Text | Should -Match 'HTTP 401'
        $script:sessionRuns['forbidden'].Text | Should -Match 'HTTP 403'
    }

    It 'sends nothing when the session belongs to another tenant or does not exist' {
        foreach ($name in @('other-tenant', 'no-module')) {
            $script:sessionRuns[$name].ExitCode | Should -Be 1
            @($script:sessionRuns[$name].Requests).Count | Should -Be 0
            $script:sessionRuns[$name].Text | Should -Match 'Sign in with: Connect-MgGraph|sign in with: Connect-MgGraph'
        }
    }

    It 'uses the national cloud of the session' {
        $run = $script:sessionRuns['national-cloud']
        $run.ExitCode | Should -Be 0 -Because $run.Text
        @($run.Requests | Where-Object { $_ -notmatch '^\w+ https://graph\.microsoft\.us/' }).Count | Should -Be 0
    }

    It 'demands exactly one authentication path' {
        $client = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
        foreach ($parameters in @(
                @{ GraphClientId = $client; UseMgGraphSession = '$true' },
                @{ GraphAccessToken = "(ConvertTo-SecureString 'offline-token-0123456789' -AsPlainText -Force)"; UseMgGraphSession = '$true' }
            )) {
            $run = Get-AuthenticationRun $parameters
            $run.ExitCode | Should -Be 1
            $run.Text | Should -Match 'Choose exactly one Microsoft Graph authentication path: -GraphClientId'
        }
        $none = Get-AuthenticationRun @{ UseMgGraphSession = '$false' }
        $none.ExitCode | Should -Be 1
        $none.Text | Should -Match 'Microsoft Graph authentication is required.*-GraphClientId.*-UseMgGraphSession.*-GraphAccessToken'
    }
}

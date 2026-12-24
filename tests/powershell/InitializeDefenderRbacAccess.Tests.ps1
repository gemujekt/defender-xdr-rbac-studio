#requires -Version 7.4

# Offline suite for Initialize-DefenderRbacAccess.ps1. Every Microsoft Graph
# request is answered by an in-memory tenant double; nothing touches a network.

BeforeAll {
    $script:RepositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
    $script:SetupScript = Join-Path $script:RepositoryRoot 'Initialize-DefenderRbacAccess.ps1'
    $script:TenantId = '11111111-1111-4111-8111-111111111111'
    $script:GraphSpId = 'aaaaaaaa-0000-4000-8000-000000000001'
    $script:MdeSpId = 'aaaaaaaa-0000-4000-8000-000000000002'

    function New-TenantDouble {
        param(
            [switch] $WithoutDefenderEndpoint,
            [switch] $ConsentForbidden,
            [switch] $AppOnlySignIn,
            [int] $ServicePrincipalReplicationFailures = 0
        )
        $permission = { param($value, $seed) @{ id = ('{0:D8}-0000-4000-8000-000000000000' -f $seed); value = $value } }
        $state = @{
            Requests = [System.Collections.Generic.List[object]]::new()
            Applications = [System.Collections.Generic.List[hashtable]]::new()
            ServicePrincipals = [System.Collections.Generic.List[hashtable]]::new()
            Grants = [System.Collections.Generic.List[hashtable]]::new()
            Assignments = [System.Collections.Generic.List[hashtable]]::new()
            ConsentForbidden = [bool] $ConsentForbidden
            ReplicationFailures = $ServicePrincipalReplicationFailures
            Counter = 100
            MeId = 'eeeeeeee-0000-4000-8000-000000000001'
            AppOnlySignIn = [bool] $AppOnlySignIn
            Owners = @{}
            FederatedCredentials = @{}
            Resources = @(
                @{
                    id = $script:GraphSpId; appId = '00000003-0000-0000-c000-000000000000'; displayName = 'Microsoft Graph'
                    oauth2PermissionScopes = @((& $permission 'RoleManagement.Read.Defender' 1), (& $permission 'Directory.Read.All' 2), (& $permission 'RoleManagement.Read.Directory' 3), (& $permission 'Member.Read.Hidden' 4), (& $permission 'User.ReadWrite.All' 5))
                    appRoles = @((& $permission 'RoleManagement.Read.Defender' 11), (& $permission 'Directory.Read.All' 12), (& $permission 'RoleManagement.Read.Directory' 13), (& $permission 'Member.Read.Hidden' 14), (& $permission 'Directory.ReadWrite.All' 15))
                }
            )
        }
        if (-not $WithoutDefenderEndpoint) {
            $state.Resources += @{
                id = $script:MdeSpId; appId = 'fc780465-2017-40d4-a0c5-307022471b92'; displayName = 'WindowsDefenderATP'
                oauth2PermissionScopes = @((& $permission 'Machine.Read' 21), (& $permission 'Machine.ReadWrite' 22))
                appRoles = @((& $permission 'Machine.Read.All' 31), (& $permission 'Machine.ReadWrite.All' 32))
            }
        }
        $tenantId = $script:TenantId
        $invoker = {
            param([string] $Method, [string] $Uri, $Body)
            $state.Requests.Add(@{ Method = $Method; Uri = $Uri; Body = $Body })
            $prefix = 'https://graph.microsoft.com/v1.0'
            if (-not $Uri.StartsWith("$prefix/")) { throw "Unexpected origin: $Uri" }
            $path = [uri]::UnescapeDataString($Uri.Substring($prefix.Length))
            $newId = { $state.Counter += 1; '{0:D8}-1111-4111-8111-111111111111' -f $state.Counter }
            $ok = { param($body, $code = 200) @{ StatusCode = $code; Body = $body } }
            $failure = { param($code, $name) @{ StatusCode = $code; Body = @{ error = @{ code = $name; message = "simulated $name" } } } }

            if ($Method -eq 'GET' -and $path.StartsWith('/organization')) {
                return & $ok @{ value = @(@{ id = $tenantId; displayName = 'Nordlicht Werke' }) }
            }
            if ($Method -eq 'GET' -and $path -match "^/applications\?\`$filter=displayName eq '(.*)'&") {
                $wanted = $Matches[1].Replace("''", "'")
                return & $ok @{ value = @($state.Applications | Where-Object { $_.displayName -eq $wanted }) }
            }
            if ($Method -eq 'GET' -and $path.StartsWith('/me?')) {
                if ($state.AppOnlySignIn) { return & $failure 400 'BadRequest' }
                return & $ok @{ id = $state.MeId }
            }
            if ($Method -eq 'GET' -and $path -match '^/applications/([^/?]+)/owners\?') {
                return & $ok @{ value = @($state.Owners[$Matches[1]] | Where-Object { $null -ne $_ } | ForEach-Object { @{ id = $_ } }) }
            }
            if ($Method -eq 'GET' -and $path -match '^/applications/([^/?]+)/federatedIdentityCredentials\?') {
                return & $ok @{ value = @($state.FederatedCredentials[$Matches[1]] | Where-Object { $null -ne $_ } | ForEach-Object { @{ id = $_ } }) }
            }
            if ($Method -eq 'POST' -and $path -eq '/applications') {
                $application = @{} + $Body
                $application.id = & $newId
                $application.appId = & $newId
                # A delegated sign-in makes the creating account the owner.
                if (-not $state.AppOnlySignIn) { $state.Owners[$application.id] = @($state.MeId) }
                $state.Applications.Add($application)
                return & $ok $application 201
            }
            if ($Method -eq 'PATCH' -and $path -match '^/applications/([^/?]+)$') {
                $application = $state.Applications | Where-Object { $_.id -eq $Matches[1] }
                if ($null -eq $application) { return & $failure 404 'Request_ResourceNotFound' }
                foreach ($key in $Body.Keys) { $application[$key] = $Body[$key] }
                return & $ok $null 204
            }
            if ($Method -eq 'DELETE' -and $path -match '^/applications/([^/?]+)$') {
                $application = $state.Applications | Where-Object { $_.id -eq $Matches[1] }
                if ($null -eq $application) { return & $failure 404 'Request_ResourceNotFound' }
                [void] $state.Applications.Remove($application)
                return & $ok $null 204
            }
            if ($Method -eq 'GET' -and $path -match "^/servicePrincipals\?\`$filter=appId eq '([^']+)'") {
                $appId = $Matches[1]
                $found = @($state.Resources | Where-Object { $_.appId -eq $appId }) + @($state.ServicePrincipals | Where-Object { $_.appId -eq $appId })
                return & $ok @{ value = $found }
            }
            if ($Method -eq 'POST' -and $path -eq '/servicePrincipals') {
                if ($state.ReplicationFailures -gt 0) {
                    $state.ReplicationFailures -= 1
                    return & $failure 400 'Request_BadRequest'
                }
                $principal = @{ id = (& $newId); appId = $Body.appId }
                $state.ServicePrincipals.Add($principal)
                return & $ok $principal 201
            }
            if ($Method -eq 'GET' -and $path -match "^/oauth2PermissionGrants\?\`$filter=clientId eq '([^']+)' and resourceId eq '([^']+)'") {
                $clientId = $Matches[1]; $resourceId = $Matches[2]
                return & $ok @{ value = @($state.Grants | Where-Object { $_.clientId -eq $clientId -and $_.resourceId -eq $resourceId }) }
            }
            if ($Method -eq 'POST' -and $path -eq '/oauth2PermissionGrants') {
                if ($state.ConsentForbidden) { return & $failure 403 'Authorization_RequestDenied' }
                $grant = @{} + $Body
                $grant.id = & $newId
                $state.Grants.Add($grant)
                return & $ok $grant 201
            }
            if ($Method -eq 'PATCH' -and $path -match '^/oauth2PermissionGrants/([^/?]+)$') {
                $grant = $state.Grants | Where-Object { $_.id -eq $Matches[1] }
                $grant.scope = $Body.scope
                return & $ok $null 204
            }
            if ($Method -eq 'GET' -and $path -match '^/servicePrincipals/([^/?]+)/appRoleAssignments$') {
                $principalId = $Matches[1]
                return & $ok @{ value = @($state.Assignments | Where-Object { $_.principalId -eq $principalId }) }
            }
            if ($Method -eq 'POST' -and $path -match '^/servicePrincipals/([^/?]+)/appRoleAssignments$') {
                if ($state.ConsentForbidden) { return & $failure 403 'Authorization_RequestDenied' }
                $assignment = @{} + $Body
                $assignment.id = & $newId
                $state.Assignments.Add($assignment)
                return & $ok $assignment 201
            }
            throw "The tenant double has no route for $Method $path"
        }.GetNewClosure()
        return @{ State = $state; Invoker = $invoker }
    }

    function Invoke-SetupScript {
        param([Parameter(Mandatory)] $Double, [hashtable] $Parameters = @{})
        $global:LASTEXITCODE = 0
        $output = & $script:SetupScript -TestGraphInvoker $Double.Invoker -PassThru @Parameters 6>&1 3>&1
        $isRecord = { param($item) $item -is [System.Management.Automation.InformationRecord] -or $item -is [System.Management.Automation.WarningRecord] }
        $result = @($output | Where-Object { -not (& $isRecord $_) }) | Select-Object -Last 1
        return @{
            Result = $result
            Text = (@($output | Where-Object { & $isRecord $_ }) | ForEach-Object { "$_" }) -join "`n"
            ExitCode = $global:LASTEXITCODE
        }
    }

    function Get-WriteRequests {
        param([Parameter(Mandatory)] $Double)
        return , @($Double.State.Requests | Where-Object { $_.Method -ne 'GET' })
    }
}

Describe 'Tenant access setup: exporter mode' {
    It 'creates a public-client app with exactly the three delegated read permissions and grants consent' {
        $double = New-TenantDouble
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false }

        $run.ExitCode | Should -Be 0
        $double.State.Applications.Count | Should -Be 1
        $application = $double.State.Applications[0]
        $application.signInAudience | Should -Be 'AzureADMyOrg'
        $application.isFallbackPublicClient | Should -BeTrue
        $application.tags | Should -Contain 'defender-xdr-rbac-studio:exporter'
        $application.ContainsKey('keyCredentials') | Should -BeFalse
        $application.ContainsKey('passwordCredentials') | Should -BeFalse
        $application.requiredResourceAccess.Count | Should -Be 1
        @($application.requiredResourceAccess[0].resourceAccess | ForEach-Object { $_.type } | Sort-Object -Unique) | Should -Be @('Scope')
        @($application.requiredResourceAccess[0].resourceAccess).Count | Should -Be 3

        $double.State.Grants.Count | Should -Be 1
        $double.State.Grants[0].consentType | Should -Be 'AllPrincipals'
        $double.State.Grants[0].resourceId | Should -Be $script:GraphSpId
        $double.State.Grants[0].scope | Should -Be 'RoleManagement.Read.Defender Directory.Read.All RoleManagement.Read.Directory'
        $double.State.Assignments.Count | Should -Be 0

        $run.Result.AdminConsent | Should -Be 'granted'
        $run.Result.ApplicationId | Should -Be $application.appId
        $run.Text | Should -Match ([regex]::Escape("./Export-DefenderRbacSnapshot.ps1 -TenantId $($script:TenantId) -GraphClientId $($application.appId) -WhatIfPermissions"))
        $run.Text | Should -Match 'access is blocked[\s\S]*Ctrl\+C[\s\S]*-UseMgGraphSession instead of -GraphClientId'
        $run.Text | Should -Match "    Connect-MgGraph -TenantId $($script:TenantId) -Scopes RoleManagement\.Read\.Defender,Directory\.Read\.All,RoleManagement\.Read\.Directory -ContextScope Process"
    }

    It 'never requests a write permission and never sends a secret' {
        $double = New-TenantDouble
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false; IncludeDeviceInventory = $true; IncludeHiddenMembership = $true }

        # The Graph session cannot supply the token for the device inventory.
        $run.Text | Should -Match 'device inventory \(-AnalysisProfile Full\) also needs -MdeAccessToken'
        $serialized = (Get-WriteRequests -Double $double | ForEach-Object { $_.Body | ConvertTo-Json -Depth 12 }) -join "`n"
        $serialized | Should -Not -Match 'ReadWrite'
        $serialized | Should -Not -Match 'passwordCredentials|secretText'
        $scopes = @($double.State.Grants | ForEach-Object { $_.scope }) -join ' '
        $scopes | Should -Be 'RoleManagement.Read.Defender Directory.Read.All RoleManagement.Read.Directory Member.Read.Hidden Machine.Read'
        ($double.State.Grants | Where-Object { $_.resourceId -eq $script:MdeSpId }).scope | Should -Be 'Machine.Read'
    }

    It 'changes nothing with -WhatIf and still shows the plan' {
        $double = New-TenantDouble
        $run = Invoke-SetupScript -Double $double -Parameters @{ WhatIf = $true }

        $run.ExitCode | Should -Be 0
        (Get-WriteRequests -Double $double).Count | Should -Be 0
        $run.Text | Should -Match 'Plan:'
        $run.Text | Should -Match 'Nothing was changed\.'
        $run.Result.Changed | Should -BeFalse
    }

    It 'is repeatable: a second run updates the same app and adds no second consent' {
        $double = New-TenantDouble
        $first = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false }
        $second = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false; IncludeDeviceInventory = $true }

        $second.ExitCode | Should -Be 0
        $double.State.Applications.Count | Should -Be 1
        $double.State.ServicePrincipals.Count | Should -Be 1
        $second.Result.ApplicationId | Should -Be $first.Result.ApplicationId
        $double.State.Grants.Count | Should -Be 2
        $double.State.Applications[0].requiredResourceAccess.Count | Should -Be 2
    }

    It 'narrows an existing consent to the planned scopes' {
        $double = New-TenantDouble
        $null = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false; IncludeHiddenMembership = $true }
        $null = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false }

        $double.State.Grants.Count | Should -Be 1
        $double.State.Grants[0].scope | Should -Be 'RoleManagement.Read.Defender Directory.Read.All RoleManagement.Read.Directory'
    }

    It 'stops before any change when the signed-in tenant is not the expected one' {
        $double = New-TenantDouble
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false; TenantId = [guid] '22222222-2222-4222-8222-222222222222' }

        $run.ExitCode | Should -Be 1
        $run.Text | Should -Match 'Nothing was changed'
        (Get-WriteRequests -Double $double).Count | Should -Be 0
    }

    It 'refuses to touch an app registration of the same name that it did not create' {
        $double = New-TenantDouble
        $double.State.Applications.Add(@{ id = 'foreign'; appId = 'foreign-app'; displayName = 'Defender RBAC Workbench - snapshot export (read-only)'; tags = @() })
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false }

        $run.ExitCode | Should -Be 1
        $run.Text | Should -Match 'left untouched'
        (Get-WriteRequests -Double $double).Count | Should -Be 0
    }

    It 'refuses to reuse a tagged app registration that <Case>' -ForEach @(
        @{ Case = 'someone else owns'; Owners = @('ffffffff-0000-4000-8000-000000000009'); Expected = 'owner\(s\) other than the signed-in account' }
        @{ Case = 'has a second, foreign owner'; Owners = @('eeeeeeee-0000-4000-8000-000000000001', 'ffffffff-0000-4000-8000-000000000009'); Expected = '1 owner\(s\) other than' }
        @{ Case = 'carries a client secret'; Secrets = @(@{ keyId = 'k1'; displayName = 'planted' }); Expected = 'client secret' }
        @{ Case = 'carries a certificate'; Keys = @(@{ keyId = 'k2'; type = 'AsymmetricX509Cert' }); Expected = 'has a certificate' }
        @{ Case = 'carries a federated credential'; Federated = @('fic-1'); Expected = 'federated credential' }
    ) {
        # Name and tag are free for anyone who may register applications, so
        # they must never be enough to receive permissions and consent.
        $double = New-TenantDouble
        $double.State.Applications.Add(@{
            id = 'planted'; appId = 'planted-app'; displayName = 'Defender RBAC Workbench - snapshot export (read-only)'
            tags = @('defender-xdr-rbac-studio', 'defender-xdr-rbac-studio:exporter')
            passwordCredentials = @($Secrets); keyCredentials = @($Keys)
        })
        $double.State.Owners['planted'] = @($Owners)
        $double.State.FederatedCredentials['planted'] = @($Federated)
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false }

        $run.ExitCode | Should -Be 1
        $run.Text | Should -Match 'not safe to reuse'
        $run.Text | Should -Match $Expected
        $run.Text | Should -Match 'Nothing was changed'
        (Get-WriteRequests -Double $double).Count | Should -Be 0
        $double.State.Grants.Count | Should -Be 0
    }

    It 'reports an unsafe app registration already in a dry run' {
        $double = New-TenantDouble
        $double.State.Applications.Add(@{
            id = 'planted'; appId = 'planted-app'; displayName = 'Defender RBAC Workbench - snapshot export (read-only)'
            tags = @('defender-xdr-rbac-studio', 'defender-xdr-rbac-studio:exporter')
            passwordCredentials = @(@{ keyId = 'k1'; displayName = 'planted' })
        })
        $run = Invoke-SetupScript -Double $double -Parameters @{ WhatIf = $true }

        $run.ExitCode | Should -Be 1
        $run.Text | Should -Match 'not safe to reuse'
        $run.Text | Should -Not -Match 'Plan:'
        (Get-WriteRequests -Double $double).Count | Should -Be 0
    }

    It 'treats every owner as foreign when the sign-in has no user identity' {
        $double = New-TenantDouble -AppOnlySignIn
        $double.State.Applications.Add(@{
            id = 'planted'; appId = 'planted-app'; displayName = 'Defender RBAC Workbench - snapshot export (read-only)'
            tags = @('defender-xdr-rbac-studio', 'defender-xdr-rbac-studio:exporter')
        })
        $double.State.Owners['planted'] = @('eeeeeeee-0000-4000-8000-000000000001')
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false }

        $run.ExitCode | Should -Be 1
        $run.Text | Should -Match 'not safe to reuse'
        (Get-WriteRequests -Double $double).Count | Should -Be 0
    }

    It 'stops before any change when the tenant has no Defender for Endpoint API' {
        $double = New-TenantDouble -WithoutDefenderEndpoint
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false; IncludeDeviceInventory = $true }

        $run.ExitCode | Should -Be 1
        $run.Text | Should -Match 'without -IncludeDeviceInventory'
        (Get-WriteRequests -Double $double).Count | Should -Be 0
    }

    It 'finishes with a clear hand-over when the account may not grant consent' {
        $double = New-TenantDouble -ConsentForbidden
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false }

        $run.ExitCode | Should -Be 0
        $run.Result.AdminConsent | Should -Be 'pending'
        $run.Text | Should -Match 'Grant admin consent for Nordlicht Werke'
        $run.Text | Should -Match ([regex]::Escape("CallAnAPI/appId/$($run.Result.ApplicationId)"))
    }

    It 'does not attempt consent with -SkipAdminConsent' {
        $double = New-TenantDouble
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false; SkipAdminConsent = $true }

        $run.Result.AdminConsent | Should -Be 'pending'
        @($double.State.Requests | Where-Object { $_.Uri -match 'oauth2PermissionGrants|appRoleAssignments' }).Count | Should -Be 0
    }

    It 'waits for directory replication when the service principal cannot be created at once' {
        $double = New-TenantDouble -ServicePrincipalReplicationFailures 2
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false }

        $run.ExitCode | Should -Be 0
        $double.State.ServicePrincipals.Count | Should -Be 1
        @($double.State.Requests | Where-Object { $_.Method -eq 'POST' -and $_.Uri.EndsWith('/servicePrincipals') }).Count | Should -Be 3
    }

    It 'removes only its own app registration with -Remove' {
        $double = New-TenantDouble
        $null = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false }
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false; Remove = $true }

        $run.ExitCode | Should -Be 0
        $run.Result.Removed | Should -BeTrue
        $double.State.Applications.Count | Should -Be 0
        $again = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false; Remove = $true }
        $again.ExitCode | Should -Be 0
        $again.Text | Should -Match 'Nothing to remove'
    }
}

Describe 'Tenant access setup: collection service mode' {
    BeforeEach {
        $script:CertificateDirectory = Join-Path ([System.IO.Path]::GetTempPath()) "rbac-setup-$([guid]::NewGuid().ToString('N'))"
    }
    AfterEach {
        if (Test-Path -LiteralPath $script:CertificateDirectory) { Remove-Item -LiteralPath $script:CertificateDirectory -Recurse -Force }
    }

    It 'creates an app-only registration with application permissions, consent and a certificate' {
        $double = New-TenantDouble
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false; Mode = 'CollectionService'; IncludeDeviceInventory = $true; CertificateDirectory = $script:CertificateDirectory }

        $run.ExitCode | Should -Be 0
        $application = $double.State.Applications[0]
        $application.isFallbackPublicClient | Should -BeFalse
        $application.tags | Should -Contain 'defender-xdr-rbac-studio:collectionservice'
        @($application.requiredResourceAccess | ForEach-Object { $_.resourceAccess } | ForEach-Object { $_.type } | Sort-Object -Unique) | Should -Be @('Role')
        $application.keyCredentials.Count | Should -Be 1
        $application.keyCredentials[0].type | Should -Be 'AsymmetricX509Cert'
        $application.keyCredentials[0].usage | Should -Be 'Verify'
        $application.ContainsKey('passwordCredentials') | Should -BeFalse

        $double.State.Grants.Count | Should -Be 0
        $double.State.Assignments.Count | Should -Be 4
        @($double.State.Assignments | Where-Object { $_.resourceId -eq $script:MdeSpId }).Count | Should -Be 1
        @($double.State.Assignments | ForEach-Object { $_.principalId } | Sort-Object -Unique).Count | Should -Be 1

        $file = $run.Result.CertificateFile
        $file | Should -Be (Join-Path $script:CertificateDirectory "collection-service-$($script:TenantId).pem")
        $pem = Get-Content -LiteralPath $file -Raw
        $pem | Should -Match '-----BEGIN PRIVATE KEY-----'
        $pem | Should -Match '-----BEGIN CERTIFICATE-----'
        $uploaded = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([System.Convert]::FromBase64String($application.keyCredentials[0].key))
        # Certificate and key are read separately, so that no platform key store is involved.
        $certificateBlock = [regex]::Match($pem, '-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----').Value
        $onDisk = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($certificateBlock)
        $onDisk.Thumbprint | Should -Be $uploaded.Thumbprint
        $uploaded.HasPrivateKey | Should -BeFalse
        $privateKey = [System.Security.Cryptography.RSA]::Create()
        try {
            $privateKey.ImportFromPem($pem)
            $privateModulus = $privateKey.ExportParameters($false).Modulus
        }
        finally { $privateKey.Dispose() }
        $publicModulus = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($uploaded).ExportParameters($false).Modulus
        ($privateModulus.Length * 8) | Should -Be 3072
        [System.Convert]::ToBase64String($privateModulus) | Should -Be ([System.Convert]::ToBase64String($publicModulus))
        @(Get-ChildItem -LiteralPath $script:CertificateDirectory).Count | Should -Be 1

        $run.Text | Should -Match ([regex]::Escape("npm run sync:tenant -- --tenant-id $($script:TenantId) --client-id $($application.appId) --certificate-file"))
        $run.Text | Should -Match '--include-mde-machines --once'
    }

    It 'protects the private key with mode 0600 in a 0700 directory' -Skip:$IsWindows {
        $double = New-TenantDouble
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false; Mode = 'CollectionService'; CertificateDirectory = $script:CertificateDirectory }

        [System.IO.File]::GetUnixFileMode($run.Result.CertificateFile) | Should -Be ([System.IO.UnixFileMode] 'UserRead, UserWrite')
        [System.IO.File]::GetUnixFileMode($script:CertificateDirectory) | Should -Be ([System.IO.UnixFileMode] 'UserRead, UserWrite, UserExecute')
    }

    It 'keeps the certificate on a second run and replaces it with -RenewCertificate' {
        $double = New-TenantDouble
        $parameters = @{ Confirm = $false; Mode = 'CollectionService'; CertificateDirectory = $script:CertificateDirectory }
        $first = Invoke-SetupScript -Double $double -Parameters $parameters
        $firstKey = $double.State.Applications[0].keyCredentials[0].key
        $firstPem = Get-Content -LiteralPath $first.Result.CertificateFile -Raw

        $second = Invoke-SetupScript -Double $double -Parameters $parameters
        $second.Text | Should -Match 'Keep the existing certificate'
        $double.State.Applications[0].keyCredentials[0].key | Should -Be $firstKey
        (Get-Content -LiteralPath $first.Result.CertificateFile -Raw) | Should -Be $firstPem
        $double.State.Assignments.Count | Should -Be 3

        $third = Invoke-SetupScript -Double $double -Parameters ($parameters + @{ RenewCertificate = $true })
        $third.ExitCode | Should -Be 0
        $double.State.Applications[0].keyCredentials.Count | Should -Be 1
        $double.State.Applications[0].keyCredentials[0].key | Should -Not -Be $firstKey
        (Get-Content -LiteralPath $first.Result.CertificateFile -Raw) | Should -Not -Be $firstPem
    }

    It 'leaves only the local certificate registered when the app is reused' {
        $double = New-TenantDouble
        $parameters = @{ Confirm = $false; Mode = 'CollectionService'; CertificateDirectory = $script:CertificateDirectory }
        $null = Invoke-SetupScript -Double $double -Parameters $parameters
        $ownKey = $double.State.Applications[0].keyCredentials[0].key
        $double.State.Applications[0].keyCredentials = @($double.State.Applications[0].keyCredentials) + @(@{ type = 'AsymmetricX509Cert'; usage = 'Verify'; key = 'Zm9yZWlnbg=='; displayName = 'planted' })

        $second = Invoke-SetupScript -Double $double -Parameters $parameters

        $second.ExitCode | Should -Be 0
        $double.State.Applications[0].keyCredentials.Count | Should -Be 1
        $double.State.Applications[0].keyCredentials[0].key | Should -Be $ownKey
    }

    It 'refuses to reuse a collection service app that carries a client secret' {
        $double = New-TenantDouble
        $parameters = @{ Confirm = $false; Mode = 'CollectionService'; CertificateDirectory = $script:CertificateDirectory }
        $null = Invoke-SetupScript -Double $double -Parameters $parameters
        $double.State.Applications[0].passwordCredentials = @(@{ keyId = 'k1'; displayName = 'planted' })
        $writesBefore = (Get-WriteRequests -Double $double).Count

        $second = Invoke-SetupScript -Double $double -Parameters $parameters

        $second.ExitCode | Should -Be 1
        $second.Text | Should -Match 'client secret'
        (Get-WriteRequests -Double $double).Count | Should -Be $writesBefore
    }

    It 'writes no key file with -WhatIf' {
        $double = New-TenantDouble
        $run = Invoke-SetupScript -Double $double -Parameters @{ WhatIf = $true; Mode = 'CollectionService'; CertificateDirectory = $script:CertificateDirectory }

        $run.ExitCode | Should -Be 0
        (Get-WriteRequests -Double $double).Count | Should -Be 0
        Test-Path -LiteralPath $script:CertificateDirectory | Should -BeFalse
    }

    It 'leaves no key file behind when the app registration cannot be created' {
        $double = New-TenantDouble
        $inner = $double.Invoker
        $failing = {
            param([string] $Method, [string] $Uri, $Body)
            if ($Method -eq 'POST' -and $Uri.EndsWith('/applications')) {
                return @{ StatusCode = 403; Body = @{ error = @{ code = 'Authorization_RequestDenied'; message = 'Insufficient privileges' } } }
            }
            return & $inner $Method $Uri $Body
        }.GetNewClosure()
        $run = Invoke-SetupScript -Double @{ State = $double.State; Invoker = $failing } -Parameters @{ Confirm = $false; Mode = 'CollectionService'; CertificateDirectory = $script:CertificateDirectory }

        $run.ExitCode | Should -Be 1
        $run.Text | Should -Match 'Authorization_RequestDenied'
        @(Get-ChildItem -LiteralPath $script:CertificateDirectory -ErrorAction SilentlyContinue).Count | Should -Be 0
    }
}

Describe 'Tenant access setup: Microsoft Graph PowerShell sign-in' {
    BeforeAll {
        # A module of the same name in front of an installed one. It records
        # every call and answers from the tenant double; nothing signs in.
        $moduleRoot = Join-Path $TestDrive 'modules'
        $moduleDirectory = Join-Path $moduleRoot 'Microsoft.Graph.Authentication/99.0.0'
        [System.IO.Directory]::CreateDirectory($moduleDirectory) | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $moduleDirectory 'Microsoft.Graph.Authentication.psm1'), @'
function Connect-MgGraph {
    param([string[]] $Scopes, [switch] $NoWelcome, [string] $TenantId, [string] $ContextScope)
    $global:SetupGraphDouble.Calls.Add("connect scopes=$($Scopes -join ',') context=$ContextScope tenant=$TenantId")
    if ($global:SetupGraphDouble.ConnectFails) { throw 'The sign-in was cancelled.' }
}
function Disconnect-MgGraph { $global:SetupGraphDouble.Calls.Add('disconnect') }
function Invoke-MgGraphRequest {
    [CmdletBinding()]
    param([string] $Method, [string] $Uri, $Body, [string] $ContentType, [string] $OutputType, [switch] $SkipHttpErrorCheck, [string] $StatusCodeVariable)
    if ($Body) { $Body = $Body | ConvertFrom-Json -AsHashtable }
    $response = & $global:SetupGraphDouble.Invoker $Method $Uri $Body
    $PSCmdlet.SessionState.PSVariable.Set($StatusCodeVariable, $response.StatusCode)
    return $response.Body
}
'@)
        New-ModuleManifest -Path (Join-Path $moduleDirectory 'Microsoft.Graph.Authentication.psd1') -RootModule 'Microsoft.Graph.Authentication.psm1' -ModuleVersion '99.0.0' -FunctionsToExport @('Connect-MgGraph', 'Disconnect-MgGraph', 'Invoke-MgGraphRequest')
        $script:previousModulePath = $env:PSModulePath
        $env:PSModulePath = $moduleRoot + [System.IO.Path]::PathSeparator + $env:PSModulePath

        function Invoke-ModuleSetup {
            param([Parameter(Mandatory)] $Double, [hashtable] $Parameters = @{}, [switch] $ConnectFails)
            $global:SetupGraphDouble = @{ Calls = [System.Collections.Generic.List[string]]::new(); Invoker = $Double.Invoker; ConnectFails = [bool] $ConnectFails }
            $global:LASTEXITCODE = 0
            $output = & $script:SetupScript -SignIn MicrosoftGraph @Parameters 6>&1 3>&1
            return @{ Text = (@($output) | ForEach-Object { "$_" }) -join "`n"; ExitCode = $global:LASTEXITCODE; Calls = $global:SetupGraphDouble.Calls.ToArray() }
        }
        $exporterScopes = 'Application.ReadWrite.All,DelegatedPermissionGrant.ReadWrite.All'
    }

    AfterEach {
        Remove-Module -Name 'Microsoft.Graph.Authentication' -ErrorAction Ignore
        Remove-Variable -Name SetupGraphDouble -Scope Global -ErrorAction Ignore
    }

    AfterAll {
        $env:PSModulePath = $script:previousModulePath
    }

    It 'names the temporary scopes before the sign-in, keeps the session in the process and closes it' {
        $run = Invoke-ModuleSetup -Double (New-TenantDouble) -Parameters @{ Confirm = $false; TenantId = [guid] $script:TenantId }
        $run.ExitCode | Should -Be 0 -Because $run.Text
        $run.Calls | Should -Be @("connect scopes=$exporterScopes context=Process tenant=$($script:TenantId)", 'disconnect')
        $run.Text | Should -Match 'temporary write scopes to create the app registration: Application\.ReadWrite\.All, DelegatedPermissionGrant\.ReadWrite\.All\n[\s\S]*Plan:'
        $run.Text | Should -Match 'session of this script is closed'
        $run.Text | Should -Match 'consent that you gave in this sign-in remains on the Microsoft application "Microsoft Graph Command Line Tools"'
    }

    It 'closes the session after a dry run and after a failure' {
        (Invoke-ModuleSetup -Double (New-TenantDouble) -Parameters @{ WhatIf = $true }).Calls[-1] | Should -BeExactly 'disconnect'
        $failed = Invoke-ModuleSetup -Double (New-TenantDouble) -Parameters @{ Confirm = $false; TenantId = [guid] '22222222-2222-4222-8222-222222222222' }
        $failed.ExitCode | Should -Be 1
        $failed.Text | Should -Match 'Nothing was changed'
        $failed.Calls[-1] | Should -BeExactly 'disconnect'
    }

    It 'closes no session that it did not open' {
        $cancelled = Invoke-ModuleSetup -Double (New-TenantDouble) -Parameters @{ Confirm = $false } -ConnectFails
        $cancelled.ExitCode | Should -Be 1
        $cancelled.Calls | Should -Be @("connect scopes=$exporterScopes context=Process tenant=")
        $cancelled.Text | Should -Not -Match 'session of this script is closed|consent that you gave'

        $double = New-TenantDouble
        $other = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false }
        $other.Text | Should -Not -Match 'Graph Command Line Tools|temporary write scopes'
    }
}

Describe 'Tenant access setup: script contract' {
    It 'offers comment-based help with examples' {
        $help = Get-Help $script:SetupScript -Full
        $help.Synopsis | Should -Match 'app registration'
        @($help.examples.example).Count | Should -BeGreaterOrEqual 4
    }

    It 'contains no path to a client secret or a write permission' {
        $source = Get-Content -LiteralPath $script:SetupScript -Raw
        $source | Should -Not -Match 'addPassword|client_secret'
        # The script reads existing secrets to refuse a planted app; it never sends one.
        $source | Should -Not -Match 'passwordCredentials\s*='
        [regex]::Matches($source, 'passwordCredentials').Count | Should -Be 2
        $granted = [regex]::Matches($source, "'((?:RoleManagement|Directory|Member|Machine)\.[A-Za-z.]+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
        $granted -join ' ' | Should -Be 'Directory.Read.All Machine.Read Machine.Read.All Member.Read.Hidden RoleManagement.Read.Defender RoleManagement.Read.Directory'
    }

    It 'explains which tenant ID <_> expects when a domain name is given' -ForEach @('Initialize-DefenderRbacAccess.ps1', 'Export-DefenderRbacSnapshot.ps1') {
        $script = Join-Path $script:RepositoryRoot $_
        { & $script -TenantId contoso.com } | Should -Throw "*'contoso.com' is not a tenant ID*not a domain name*Microsoft Entra admin center*"
    }

    It 'accepts the tenant ID in every GUID notation' {
        $double = New-TenantDouble
        $run = Invoke-SetupScript -Double $double -Parameters @{ Confirm = $false; TenantId = "{$($script:TenantId.ToUpperInvariant())}" }
        $run.ExitCode | Should -Be 0 -Because $run.Text
    }
}

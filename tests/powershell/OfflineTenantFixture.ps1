#requires -Version 7.4

<#
.SYNOPSIS
Offline Microsoft identity, Graph and Defender for Endpoint double for the
exporter end-to-end tests.

.DESCRIPTION
New-OfflineTenantHttpInvoker returns a scriptblock for -TestHttpInvoker. It
answers the allowlisted read endpoints from fixtures/graph and the device code
endpoints of Microsoft identity. Every request is recorded, and Graph and MDE
requests are rejected with HTTP 401 unless they carry the token that the double
issued for exactly that resource. The double never opens a network connection.
#>

function New-OfflineTenantHttpInvoker {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string] $FixtureRoot,

        [Parameter(Mandatory)]
        [guid] $TenantId,

        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.Generic.List[string]] $RequestLog,

        [string] $GraphAccessToken = 'offline-graph-access-token-0123456789',

        [string] $MdeAccessToken = 'offline-mde-access-token-0123456789',

        # Scope string of the Graph token response; Microsoft returns every
        # previously consented scope of the resource.
        [string] $GraphTokenScope = 'RoleManagement.Read.Defender Directory.Read.All RoleManagement.Read.Directory',

        [string] $MdeTokenScope = 'https://api.securitycenter.microsoft.com/Machine.Read',

        [switch] $PimLicenseMissing,

        # Path regular expressions answered with HTTP 403.
        [string[]] $ForbiddenPaths = @(),

        # Path regular expression => HTTP status answered for that path.
        [hashtable] $FailingPaths = @{},

        # getByIds additionally returns this object ID although it was not
        # requested, to prove that the exporter omits it.
        [string] $ExtraPrincipalId,

        # Path regular expression => number of HTTP 503 answers before success.
        [hashtable] $TransientFailures = @{},

        [string] $RetryAfter = '1'
    )

    $state = [pscustomobject]@{
        FixtureRoot = $FixtureRoot
        TenantId = $TenantId.ToString()
        RequestLog = $RequestLog
        GraphAccessToken = $GraphAccessToken
        MdeAccessToken = $MdeAccessToken
        GraphTokenScope = $GraphTokenScope
        MdeTokenScope = $MdeTokenScope
        PimLicenseMissing = [bool] $PimLicenseMissing
        ForbiddenPaths = @($ForbiddenPaths)
        FailingPaths = $FailingPaths
        ExtraPrincipalId = $ExtraPrincipalId
        TransientFailures = $TransientFailures
        TransientCounters = @{}
        RetryAfter = $RetryAfter
    }

    return {
        param($request, $completionOption, $cancellationToken)

        function New-JsonResponse {
            param([int] $Status, [string] $Json, [hashtable] $Headers = @{})
            $response = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode] $Status)
            $response.Content = [System.Net.Http.StringContent]::new($Json, [System.Text.UTF8Encoding]::new($false), 'application/json')
            [void] $response.Headers.TryAddWithoutValidation('request-id', [guid]::NewGuid().ToString())
            foreach ($name in $Headers.Keys) {
                [void] $response.Headers.TryAddWithoutValidation($name, [string] $Headers[$name])
            }
            return $response
        }

        function Get-FixtureJson {
            param([string] $Name)
            $json = [System.IO.File]::ReadAllText([System.IO.Path]::Combine($state.FixtureRoot, $Name))
            # The shared fixtures carry global-cloud links; a national-cloud
            # tenant returns links on its own Graph origin.
            if ($uri.IdnHost -ne 'graph.microsoft.com' -and $uri.IdnHost -ne 'api.security.microsoft.com') {
                $json = $json.Replace('https://graph.microsoft.com/', "$($uri.Scheme)://$($uri.Authority)/")
            }
            return $json
        }

        $uri = $request.RequestUri
        $path = $uri.AbsolutePath
        $query = [uri]::UnescapeDataString($uri.Query)
        $authorization = $request.Headers.Authorization
        $bearer = if ($null -ne $authorization) { $authorization.Parameter } else { '' }
        $tokenLabel = if ([string]::IsNullOrEmpty($bearer)) {
            'none'
        }
        elseif ($bearer -ceq $state.GraphAccessToken) {
            'graph'
        }
        elseif ($bearer -ceq $state.MdeAccessToken) {
            'mde'
        }
        else {
            'other'
        }
        $state.RequestLog.Add("$($request.Method.Method) $($uri.AbsoluteUri) token=$tokenLabel")

        if ($uri.IdnHost -eq 'login.microsoftonline.com') {
            $form = $request.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            if ($path.EndsWith('/devicecode', [System.StringComparison]::Ordinal)) {
                $deviceCode = if ($form -match 'api\.securitycenter\.microsoft\.com') { 'offline-device-code-mde' } else { 'offline-device-code-graph' }
                return New-JsonResponse -Status 200 -Json ('{"device_code":"' + $deviceCode + '","user_code":"OFFL-INE1","verification_uri":"https://microsoft.com/devicelogin","expires_in":900,"interval":1}')
            }
            if ($form -match 'offline-device-code-mde') {
                return New-JsonResponse -Status 200 -Json ('{"token_type":"Bearer","scope":"' + $state.MdeTokenScope + '","expires_in":3600,"access_token":"' + $state.MdeAccessToken + '"}')
            }
            return New-JsonResponse -Status 200 -Json ('{"token_type":"Bearer","scope":"' + $state.GraphTokenScope + '","expires_in":3600,"access_token":"' + $state.GraphAccessToken + '"}')
        }

        $isMde = $uri.IdnHost -eq 'api.security.microsoft.com'
        $expectedLabel = if ($isMde) { 'mde' } else { 'graph' }
        if ($tokenLabel -ne $expectedLabel) {
            return New-JsonResponse -Status 401 -Json '{"error":{"code":"InvalidAuthenticationToken","message":"Offline double: wrong or missing token."}}'
        }
        foreach ($forbidden in $state.ForbiddenPaths) {
            if ($path -match $forbidden) {
                return New-JsonResponse -Status 403 -Json '{"error":{"code":"Authorization_RequestDenied","message":"Offline double: forbidden."}}'
            }
        }
        foreach ($failing in @($state.FailingPaths.Keys)) {
            if ($path -match $failing) {
                return New-JsonResponse -Status ([int] $state.FailingPaths[$failing]) -Json '{"error":{"code":"BadRequest","message":"Offline double: failing path."}}'
            }
        }
        foreach ($transient in @($state.TransientFailures.Keys)) {
            if ($path -match $transient) {
                $seen = [int] $state.TransientCounters[$transient]
                if ($seen -lt [int] $state.TransientFailures[$transient]) {
                    $state.TransientCounters[$transient] = $seen + 1
                    return New-JsonResponse -Status 503 -Json '{"error":{"code":"ServiceUnavailable","message":"Offline double: try later."}}' -Headers @{ 'Retry-After' = $state.RetryAfter }
                }
            }
        }

        switch -Regex ($path) {
            '^/v1\.0/organization$' {
                return New-JsonResponse -Status 200 -Json ('{"value":[{"id":"' + $state.TenantId + '","displayName":"Offline Contoso","verifiedDomains":[{"name":"contoso.example"}]}]}')
            }
            '^/beta/roleManagement/defender/roleDefinitions$' {
                if ($query -match 'skiptoken=fixture-page-2') {
                    # The shared fixture page repeats an ID to test duplicate
                    # handling; a consistent tenant returns every role once.
                    $page = Get-FixtureJson 'defender-role-definitions-page-2.json' | ConvertFrom-Json -AsHashtable
                    $page['value'] = @($page['value'] | Where-Object { $_['id'] -ne '22222222-2222-4222-8222-222222222222' })
                    return New-JsonResponse -Status 200 -Json ($page | ConvertTo-Json -Depth 30)
                }
                return New-JsonResponse -Status 200 -Json (Get-FixtureJson 'defender-role-definitions-page-1.json')
            }
            '^/beta/roleManagement/defender/roleAssignments$' { return New-JsonResponse -Status 200 -Json (Get-FixtureJson 'defender-role-assignments.json') }
            '^/beta/roleManagement/defender/customAppScopes$' { return New-JsonResponse -Status 200 -Json (Get-FixtureJson 'defender-custom-app-scopes.json') }
            '^/v1\.0/roleManagement/directory/roleDefinitions$' { return New-JsonResponse -Status 200 -Json (Get-FixtureJson 'entra-role-definitions.json') }
            '^/v1\.0/roleManagement/directory/roleAssignments$' { return New-JsonResponse -Status 200 -Json (Get-FixtureJson 'entra-role-assignments.json') }
            '^/v1\.0/roleManagement/directory/(roleAssignmentScheduleInstances|roleEligibilityScheduleInstances)$' {
                if ($state.PimLicenseMissing) {
                    return New-JsonResponse -Status 400 -Json '{"error":{"code":"AadPremiumLicenseRequired","message":"The tenant needs to have Microsoft Entra ID P2 or Microsoft Entra ID Governance license."}}'
                }
                $name = if ($path -match 'roleAssignmentScheduleInstances') { 'pim-role-assignment-schedule-instances.json' } else { 'pim-role-eligibility-schedule-instances.json' }
                return New-JsonResponse -Status 200 -Json (Get-FixtureJson $name)
            }
            '^/v1\.0/directoryObjects/getByIds$' {
                $body = $request.Content.ReadAsStringAsync().GetAwaiter().GetResult() | ConvertFrom-Json -AsHashtable
                $requested = [System.Collections.Generic.HashSet[string]]::new([string[]] @($body['ids']), [System.StringComparer]::OrdinalIgnoreCase)
                $all = (Get-FixtureJson 'directory-principals.json' | ConvertFrom-Json -AsHashtable)['value']
                $hits = @($all | Where-Object { $requested.Contains([string] $_['id']) })
                if ($state.ExtraPrincipalId) {
                    $hits += @{ id = $state.ExtraPrincipalId; displayName = 'Unrequested object'; '@odata.type' = '#microsoft.graph.group' }
                }
                return New-JsonResponse -Status 200 -Json (ConvertTo-Json -InputObject @{ value = $hits } -Depth 20)
            }
            '^/v1\.0/groups/[0-9a-fA-F-]{36}/transitiveMembers$' {
                if ($query -match 'skiptoken=fixture-page-2') {
                    return New-JsonResponse -Status 200 -Json (Get-FixtureJson 'group-transitive-members-page-2.json')
                }
                return New-JsonResponse -Status 200 -Json (Get-FixtureJson 'group-transitive-members-page-1.json')
            }
            '^/api/machines$' { return New-JsonResponse -Status 200 -Json (Get-FixtureJson 'mde-machines.json') }
        }
        return New-JsonResponse -Status 404 -Json '{"error":{"code":"Request_ResourceNotFound","message":"Offline double: unknown endpoint."}}'
    }.GetNewClosure()
}

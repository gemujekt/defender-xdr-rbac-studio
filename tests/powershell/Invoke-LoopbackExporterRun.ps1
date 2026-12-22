#requires -Version 7.4

<#
.SYNOPSIS
Runs the unmodified exporter over its built-in HTTPS transport, against a
server on the loopback address.

.DESCRIPTION
No run uses -TestHttpInvoker. The process-wide proxy of .NET points to a local
listener. The listener accepts CONNECT for the three Microsoft hosts that the
exporter needs, ends TLS itself with the certificate of the test and hands every
request to the offline tenant double. The Microsoft host names are therefore
never resolved and no connection can leave this computer. The caller sets
SSL_CERT_FILE, so that only this process trusts the test certificate.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $RepositoryRoot,

    [Parameter(Mandatory)]
    [string] $CertificatePath,

    [Parameter(Mandatory)]
    [string] $ScenarioPath,

    [Parameter(Mandatory)]
    [string] $ResultPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$tenantId = [guid] '11111111-1111-4111-8111-111111111111'
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
[System.Net.Http.HttpClient]::DefaultProxy = [System.Net.WebProxy]::new("http://127.0.0.1:$($listener.LocalEndpoint.Port)")

$requestLog = [System.Collections.Generic.List[string]]::new()
$connectLog = [System.Collections.Generic.List[string]]::new()
$server = [powershell]::Create()
[void] $server.AddScript({
        param($listener, $repositoryRoot, $certificatePath, $tenantId, $requestLog, $connectLog)
        $ErrorActionPreference = 'Stop'
        . (Join-Path $repositoryRoot 'tests/powershell/OfflineTenantFixture.ps1')
        $double = New-OfflineTenantHttpInvoker -FixtureRoot (Join-Path $repositoryRoot 'fixtures/graph') -TenantId $tenantId -RequestLog $requestLog
        $certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile($certificatePath)
        $allowedTargets = @('login.microsoftonline.com:443', 'graph.microsoft.com:443', 'api.security.microsoft.com:443')

        function Read-RequestHead([System.IO.Stream] $Stream) {
            $bytes = [System.Collections.Generic.List[byte]]::new()
            while ($bytes.Count -lt 65536) {
                $value = $Stream.ReadByte()
                if ($value -lt 0) { throw 'The connection ended inside a request.' }
                $bytes.Add([byte] $value)
                $count = $bytes.Count
                if ($count -ge 4 -and $value -eq 10 -and $bytes[$count - 2] -eq 13 -and $bytes[$count - 3] -eq 10 -and $bytes[$count - 4] -eq 13) {
                    return , @([System.Text.Encoding]::ASCII.GetString($bytes.ToArray()).TrimEnd() -split "`r`n")
                }
            }
            throw 'The request head is too long.'
        }

        # The exporter opens one connection per request, one after the other.
        while ($true) {
            try { $client = $listener.AcceptTcpClient() }
            catch { return }
            $tls = $null
            try {
                $client.ReceiveTimeout = 20000
                $network = $client.GetStream()
                $target = ((Read-RequestHead $network)[0] -split ' ')[1]
                $connectLog.Add($target)
                if ($target -notin $allowedTargets) {
                    $network.Write([System.Text.Encoding]::ASCII.GetBytes("HTTP/1.1 403 Forbidden`r`nContent-Length: 0`r`n`r`n"))
                    continue
                }
                $network.Write([System.Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 Connection established`r`n`r`n"))
                $tls = [System.Net.Security.SslStream]::new($network)
                $tls.AuthenticateAsServer($certificate)

                $head = Read-RequestHead $tls
                $method, $pathAndQuery, $null = $head[0] -split ' '
                $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::new($method), [uri] "https://$($target.Split(':')[0])$pathAndQuery")
                $headers = @{}
                foreach ($line in @($head | Select-Object -Skip 1)) {
                    $name, $value = $line -split ':\s*', 2
                    $headers[$name] = $value
                }
                if ($headers['Authorization']) { [void] $request.Headers.TryAddWithoutValidation('Authorization', $headers['Authorization']) }
                $body = [byte[]]::new([int] $headers['Content-Length'])
                $tls.ReadExactly($body, 0, $body.Length)
                $request.Content = [System.Net.Http.ByteArrayContent]::new($body)

                $response = & $double $request ([System.Net.Http.HttpCompletionOption]::ResponseContentRead) ([System.Threading.CancellationToken]::None)
                $content = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
                $answer = [System.Text.StringBuilder]::new("HTTP/1.1 $([int] $response.StatusCode) Offline`r`n")
                foreach ($header in @($response.Headers) + @($response.Content.Headers | Where-Object Key -NE 'Content-Length')) {
                    [void] $answer.Append("$($header.Key): $(@($header.Value) -join ', ')`r`n")
                }
                [void] $answer.Append("Content-Length: $($content.Length)`r`nConnection: close`r`n`r`n")
                $tls.Write([System.Text.Encoding]::ASCII.GetBytes($answer.ToString()))
                $tls.Write($content)
                $tls.Flush()
            }
            catch {
                $connectLog.Add("ERROR $($_.Exception.Message)")
            }
            finally {
                if ($null -ne $tls) { $tls.Dispose() }
                $client.Dispose()
            }
        }
    })
foreach ($argument in @($listener, $RepositoryRoot, $CertificatePath, $tenantId, $requestLog, $connectLog)) { [void] $server.AddArgument($argument) }
$serverRun = $server.BeginInvoke()

$results = [System.Collections.Generic.List[object]]::new()
try {
    foreach ($scenario in @([System.IO.File]::ReadAllText($ScenarioPath) | ConvertFrom-Json -AsHashtable)) {
        $requestLog.Clear()
        $connectLog.Clear()
        $parameters = @{ TenantId = $tenantId } + $scenario['Parameters']
        if ($scenario['UseAccessToken']) {
            $parameters['GraphAccessToken'] = ConvertTo-SecureString 'offline-graph-access-token-0123456789' -AsPlainText -Force
        }
        $global:LASTEXITCODE = 0
        $output = @(& (Join-Path $RepositoryRoot 'Export-DefenderRbacSnapshot.ps1') @parameters *>&1 | ForEach-Object { [string] $_ })
        $results.Add([ordered]@{
                Name = [string] $scenario['Name']
                ExitCode = $LASTEXITCODE
                Output = $output
                Requests = $requestLog.ToArray()
                Connections = $connectLog.ToArray()
            })
    }
}
finally {
    $listener.Stop()
    [void] $serverRun.AsyncWaitHandle.WaitOne(5000)
    $server.Dispose()
}
[System.IO.File]::WriteAllText($ResultPath, (ConvertTo-Json -InputObject $results.ToArray() -Depth 6), [System.Text.UTF8Encoding]::new($false))

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const moduleSource = readFileSync("src/powershell/DefenderRbacSnapshot.psm1", "utf8");
const exporterSource = readFileSync("Export-DefenderRbacSnapshot.ps1", "utf8");

const graphAdapterStart = moduleSource.indexOf("function Invoke-SnapshotGraphHttpRequest");
const graphAdapterEnd = moduleSource.indexOf("function New-GraphRequestException", graphAdapterStart);
assert.ok(graphAdapterStart >= 0 && graphAdapterEnd > graphAdapterStart, "The Graph HTTP adapter must remain present.");
const graphAdapter = moduleSource.slice(graphAdapterStart, graphAdapterEnd);

assert.match(graphAdapter, /\$wireBody\s*=\s*ConvertTo-CanonicalJson\s+-InputObject\s+\$Body/);
assert.match(graphAdapter, /\$exception\.Data\['FailureKind'\]\s*=\s*'serialization'/);
assert.doesNotMatch(graphAdapter, /Invoke-MgGraphRequest/);
assert.match(graphAdapter, /Assert-SnapshotCollectionUri\s+-Uri\s+\$Uri\s+-InitialUri\s+\$Uri\s+-Method\s+\$Method/);
assert.match(graphAdapter, /does not match the authenticated cloud environment; no credential was sent/);
const originValidation = graphAdapter.indexOf("does not match the authenticated cloud environment");
const tokenMaterialization = graphAdapter.indexOf("[System.Net.NetworkCredential]::new('', $AccessToken).Password");
assert.ok(originValidation >= 0 && tokenMaterialization > originValidation, "Cloud origin validation must precede token materialization.");
assert.match(graphAdapter, /AllowAutoRedirect\s*=\s*\$false/);
assert.match(graphAdapter, /AutomaticDecompression\s*=\s*\[System\.Net\.DecompressionMethods\]::None/);
assert.match(graphAdapter, /HttpCompletionOption\]::ResponseHeadersRead/);
assert.match(graphAdapter, /Content\.Headers\.ContentLength/);
assert.match(graphAdapter, /Successful Microsoft Graph responses must use a JSON media type with UTF-8 encoding/);
assert.match(graphAdapter, /\$script:StrictUtf8NoBom\.GetString/);
assert.match(graphAdapter, /A malformed error body must never mask 4xx\/5xx handling/);
assert.match(graphAdapter, /\$remainingWithSentinel\s*=\s*\(\$MaxResponseBytes\s*-\s*\$memory\.Length\)\s*\+\s*1L/);
assert.match(graphAdapter, /ReadAsync\(\$buffer,\s*0,\s*\$readCapacity,\s*\$cancellation\.Token\)/);
assert.match(graphAdapter, /\$request\.Headers\.Authorization\s*=\s*\$null/);
assert.match(graphAdapter, /ContentLengthBytes\s*=\s*\[long\]\s+\$contentLengthBytes/);
assert.match(graphAdapter, /response exceeds the \$MaxResponseBytes-byte limit/);
assert.match(graphAdapter, /Microsoft Graph returned malformed JSON/);

const identityAdapterStart = moduleSource.indexOf("function Invoke-SnapshotIdentityFormRequest");
const identityAdapterEnd = moduleSource.indexOf("function Get-SnapshotSafeOAuthErrorCode", identityAdapterStart);
assert.ok(identityAdapterStart >= 0 && identityAdapterEnd > identityAdapterStart, "The bounded Microsoft identity adapter must remain present.");
const identityAdapter = moduleSource.slice(identityAdapterStart, identityAdapterEnd);
assert.match(identityAdapter, /ValidateSet\('devicecode',\s*'token'\)/);
assert.match(identityAdapter, /Assert-SnapshotIdentityUri\s+-Uri\s+\$uri\s+-TenantId\s+\$TenantId\s+-Environment\s+\$Environment/);
assert.match(identityAdapter, /OAuth form fields do not match the fixed device-code protocol contract/);
assert.match(identityAdapter, /AllowAutoRedirect\s*=\s*\$false/);
assert.match(identityAdapter, /AutomaticDecompression\s*=\s*\[System\.Net\.DecompressionMethods\]::None/);
assert.match(identityAdapter, /MaxResponseHeadersLength\s*=\s*64/);
assert.match(identityAdapter, /HttpCompletionOption\]::ResponseHeadersRead/);
assert.match(identityAdapter, /Successful Microsoft identity responses must use a JSON media type with UTF-8 encoding/);
assert.match(identityAdapter, /\$script:StrictUtf8NoBom\.GetString/);
assert.match(identityAdapter, /\$remainingWithSentinel\s*=\s*\(\$MaxResponseBytes\s*-\s*\$memory\.Length\)\s*\+\s*1L/);
assert.match(identityAdapter, /Microsoft identity redirect response was rejected\. No OAuth credential was forwarded/);
assert.match(identityAdapter, /\[System\.Array\]::Clear\(\$responseBytes/);
assert.match(identityAdapter, /\$encodedFields\.Clear\(\)/);
assert.doesNotMatch(identityAdapter, /Invoke-RestMethod|Invoke-WebRequest|Invoke-MgGraphRequest/);

const deviceFlowStart = moduleSource.indexOf("function Get-SnapshotGraphDeviceCodeToken");
const deviceFlowEnd = moduleSource.indexOf("function Invoke-SnapshotGraphHttpRequest", deviceFlowStart);
assert.ok(deviceFlowStart >= 0 && deviceFlowEnd > deviceFlowStart, "The first-party OAuth device-code flow must remain present.");
const deviceFlow = moduleSource.slice(deviceFlowStart, deviceFlowEnd);
assert.match(deviceFlow, /EndpointKind devicecode/);
assert.match(deviceFlow, /EndpointKind token/);
assert.match(deviceFlow, /urn:ietf:params:oauth:grant-type:device_code/);
assert.match(deviceFlow, /Assert-SnapshotTokenScopes/);
assert.match(deviceFlow, /authorization_pending/);
assert.match(deviceFlow, /slow_down/);
assert.match(deviceFlow, /authorization_declined/);
assert.match(deviceFlow, /\[Math\]::Min\(\$expiresIn,\s*\$SignInTimeoutSeconds\)/);
assert.match(deviceFlow, /The code is used only for this local sign-in and is not stored/);
assert.match(deviceFlow, /\$tokenResponse\.Body\['access_token'\]\s*=\s*\$null/);
assert.match(deviceFlow, /\$tokenResponse\.Body\['refresh_token'\]\s*=\s*\$null/);
assert.match(deviceFlow, /\$deviceResponse\.Body\['device_code'\]\s*=\s*\$null/);
assert.doesNotMatch(deviceFlow, /client_secret|offline_access|refresh_token\s*=/);

assert.match(moduleSource, /'global'\s*\{\s*return 'https:\/\/login\.microsoftonline\.com'\s*\}/);
assert.match(moduleSource, /'usgov'\s*\{\s*return 'https:\/\/login\.microsoftonline\.us'\s*\}/);
assert.match(moduleSource, /'usgovdod'\s*\{\s*return 'https:\/\/login\.microsoftonline\.us'\s*\}/);
assert.match(moduleSource, /'china'\s*\{\s*return 'https:\/\/login\.chinacloudapi\.cn'\s*\}/);

const uriBoundaryStart = moduleSource.indexOf("function Test-UriAuthorityHasExplicitPort");
const uriBoundaryEnd = moduleSource.indexOf("function Invoke-SnapshotGraphHttpRequest", uriBoundaryStart);
assert.ok(uriBoundaryStart >= 0 && uriBoundaryEnd > uriBoundaryStart, "The PowerShell URI boundary must remain present.");
const uriBoundary = moduleSource.slice(uriBoundaryStart, uriBoundaryEnd);
assert.match(uriBoundary, /Collection URI must use HTTPS/);
assert.match(uriBoundary, /Collection URI must not contain user information/);
assert.match(uriBoundary, /Collection URI must not contain an explicit port/);
assert.match(uriBoundary, /Collection URI must not contain a fragment/);
assert.match(uriBoundary, /encoded, repeated or traversing raw path/);
assert.match(uriBoundary, /credential-bearing query parameters/);
assert.match(uriBoundary, /must not override tenant context in the query/);
assert.match(uriBoundary, /Pagination URI changed a non-pagination query parameter/);
assert.match(uriBoundary, /Test-StableUriQueryMatches/);
assert.match(uriBoundary, /graph\.microsoft\.com/);
assert.match(uriBoundary, /graph\.microsoft\.us/);
assert.match(uriBoundary, /dod-graph\.microsoft\.us/);
assert.match(uriBoundary, /microsoftgraph\.chinacloudapi\.cn/);
assert.match(uriBoundary, /api\.security\.microsoft\.com/);
assert.match(uriBoundary, /roleManagement\/defender\/\(roleDefinitions\|roleAssignments\|customAppScopes\)/);
assert.match(uriBoundary, /directoryObjects\/getByIds/);
assert.match(uriBoundary, /transitiveMembers/);
assert.match(uriBoundary, /Pagination URI changed origin/);
assert.match(uriBoundary, /Pagination URI changed API version/);
assert.match(uriBoundary, /Pagination URI changed the endpoint path/);
assert.match(uriBoundary, /POST is allowed only for the initial v1\.0 directoryObjects\/getByIds request/);

const collectionStart = moduleSource.indexOf("function Invoke-GraphCollection");
const collectionEnd = moduleSource.indexOf("function Add-GraphResultToSource", collectionStart);
assert.ok(collectionStart >= 0 && collectionEnd > collectionStart, "The bounded collection reader must remain present.");
const collectionSource = moduleSource.slice(collectionStart, collectionEnd);
assert.match(collectionSource, /\[int\]\s+\$MaxPages\s*=\s*\$script:DefaultCollectionMaxPages/);
assert.match(collectionSource, /\[long\]\s+\$MaxTotalBytes\s*=\s*\$script:DefaultCollectionMaxTotalBytes/);
assert.match(collectionSource, /\[int\]\s+\$MaxElapsedSeconds\s*=\s*\$script:DefaultCollectionMaxElapsedSeconds/);
assert.match(collectionSource, /create it with New-GraphRequestInvoker/);
assert.match(collectionSource, /HashSet\[string\]\]::new\(\[System\.StringComparer\]::Ordinal\)/);
assert.match(collectionSource, /Pagination cycle detected/);
assert.match(collectionSource, /pagination-link-invalid/);
assert.match(collectionSource, /page-limit-exceeded/);
assert.match(collectionSource, /total-byte-limit-exceeded/);
assert.match(collectionSource, /time-limit-exceeded/);
assert.match(collectionSource, /response-contract-invalid/);
assert.match(collectionSource, /JSON object with a value array/);
assert.match(collectionSource, /Collection redirect response was rejected/);
assert.match(collectionSource, /\$isAuthoritativeEmptyMdeInventory\s*=\s*\$statusCode\s*-eq\s*404/);
assert.match(collectionSource, /https:\/\/api\.security\.microsoft\.com\/api\/machines/);
assert.match(collectionSource, /Wait-SnapshotCollectionRetry/);
assert.match(collectionSource, /\$statusCode\s+-in\s+\$script:RetryableHttpStatusCodes/);
assert.match(moduleSource, /\$script:RetryableHttpStatusCodes\s*=\s*@\(429,\s*503,\s*504\)/);
const retryWaitStart = moduleSource.indexOf("function Get-SnapshotRetryDelaySeconds");
const retryWaitEnd = moduleSource.indexOf("function Invoke-GraphCollection", retryWaitStart);
assert.ok(retryWaitStart >= 0 && retryWaitEnd > retryWaitStart, "The Retry-After resolver and retry wait must remain present.");
const retryWaitSource = moduleSource.slice(retryWaitStart, retryWaitEnd);
assert.match(retryWaitSource, /Retry delay would exhaust the/);
assert.match(retryWaitSource, /Retry delay would exceed the \$MaxElapsedSeconds-second collection time limit/);
assert.match(retryWaitSource, /TryParseExact\([\s\S]*?'r'/, "Retry-After must also be honored as an HTTP date.");
// Retry-After is compared with the budgets instead of being capped; only the
// exponential fallback is bounded.
assert.match(retryWaitSource, /\[Math\]::Min\(60,\s*\[Math\]::Pow\(2,\s*\$Attempt\)\)/);
assert.match(collectionSource, /\[invalid pagination URI omitted\]/);
assert.match(collectionSource, /Get-SafeUriDiagnostic\s+-Uri\s+\$nextUri/);
assert.doesNotMatch(collectionSource + retryWaitSource, /\$delay\s*=\s*\[Math\]::Min\(60,\s*\$delay\)/);

const mdeStart = moduleSource.indexOf("function Invoke-SnapshotMdeHttpRequest");
const mdeEnd = moduleSource.indexOf("function New-MdeRequestInvoker", mdeStart);
assert.ok(mdeStart >= 0 && mdeEnd > mdeStart, "The MDE credential boundary must remain present.");
const mdeSource = moduleSource.slice(mdeStart, mdeEnd);
assert.match(mdeSource, /Assert-SnapshotCollectionUri\s+-Uri\s+\$parsedUri/);
const mdeOriginValidation = mdeSource.indexOf("'https://api.security.microsoft.com'");
const mdeTokenMaterialization = mdeSource.indexOf("[System.Net.NetworkCredential]::new('', $AccessToken).Password");
assert.ok(mdeOriginValidation >= 0 && mdeTokenMaterialization > mdeOriginValidation, "The fixed global MDE origin must be validated before token materialization.");
assert.match(mdeSource, /AllowAutoRedirect\s*=\s*\$false/);
assert.match(mdeSource, /AutomaticDecompression\s*=\s*\[System\.Net\.DecompressionMethods\]::None/);
assert.match(mdeSource, /MaxResponseHeadersLength\s*=\s*64/);
assert.match(mdeSource, /HttpCompletionOption\]::ResponseHeadersRead/);
assert.match(mdeSource, /Successful MDE responses must use a JSON media type with UTF-8 encoding/);
assert.match(mdeSource, /\$script:StrictUtf8NoBom\.GetString/);
assert.match(mdeSource, /\$remainingWithSentinel\s*=\s*\(\$MaxResponseBytes\s*-\s*\$memory\.Length\)\s*\+\s*1L/);
assert.match(mdeSource, /ReadAsync\(\$buffer,\s*0,\s*\$readCapacity,\s*\$cancellation\.Token\)/);
assert.match(mdeSource, /redirect response was rejected/);
assert.match(mdeSource, /bearer credential was not forwarded/);
assert.match(mdeSource, /ContentLengthBytes\s*=\s*\[long\]\s+\$contentLengthBytes/);
assert.match(mdeSource, /MDE returned malformed JSON/);
assert.match(mdeSource, /\$request\.Headers\.Authorization\s*=\s*\$null/);
assert.doesNotMatch(mdeSource, /Invoke-WebRequest|Invoke-RestMethod|Invoke-MgGraphRequest/);

const exportBudgetStart = moduleSource.indexOf("function New-SnapshotExportBudget");
const exportBudgetEnd = moduleSource.indexOf("function Get-SnapshotGraphEndpoint", exportBudgetStart);
assert.ok(exportBudgetStart >= 0 && exportBudgetEnd > exportBudgetStart, "The export-wide resource budget must remain present.");
const exportBudgetSource = moduleSource.slice(exportBudgetStart, exportBudgetEnd);
assert.match(exportBudgetSource, /MaxRequests\s*=\s*\$script:DefaultExportMaxRequests/);
assert.match(exportBudgetSource, /MaxResponseBytes\s*=\s*\$script:DefaultExportMaxResponseBytes/);
assert.match(exportBudgetSource, /MaxEntities\s*=\s*\$script:DefaultExportMaxEntities/);
assert.match(exportBudgetSource, /MaxElapsedSeconds\s*=\s*\$script:DefaultExportMaxElapsedSeconds/);
assert.match(exportBudgetSource, /export-request-limit-exceeded/);
assert.match(exportBudgetSource, /export-byte-limit-exceeded/);
assert.match(exportBudgetSource, /export-entity-limit-exceeded/);
assert.match(exportBudgetSource, /export-time-limit-exceeded/);
assert.match(moduleSource, /\$script:DefaultExportMaxElapsedSeconds\s*=\s*900/);
assert.match(moduleSource, /\$script:DefaultExportMaxResponseBytes\s*=\s*67108864/);
assert.match(moduleSource, /\$script:DefaultExportMaxEntities\s*=\s*100000/);
assert.match(moduleSource, /\$script:DefaultSnapshotOutputMaxBytes\s*=\s*134217728/);
assert.match(exportBudgetSource, /MonotonicClock/);
assert.match(exportBudgetSource, /\[Math\]::Max\(\$wallElapsed,\s*\$monotonicElapsed\)/);
assert.match(collectionSource, /Enter-SnapshotExportBudgetRequest\s+-Budget\s+\$ExportBudget\s+-Uri\s+\$currentUri/);
assert.match(collectionSource, /Add-SnapshotExportBudgetResponse[\s\S]*?-ResponseBytes\s+\$responseBytes[\s\S]*?-EntityCount\s+0/);
assert.match(collectionSource, /Add-SnapshotExportBudgetResponse[\s\S]*?-ResponseBytes\s+0[\s\S]*?-EntityCount\s+\$receivedEntityCount/);
assert.match(collectionSource, /\$exportRequestTimeoutSeconds\s*=\s*Enter-SnapshotExportBudgetRequest/);
assert.match(collectionSource, /&\s*\$RequestInvoker\s+\$currentMethod\s+\$currentUri\s+\$currentBody\s+\$exportRequestTimeoutSeconds/);
assert.match(moduleSource, /param\(\$method,\s*\$uri,\s*\$body,\s*\$remainingExportSeconds\)[\s\S]*?\[Math\]::Min\(\$TimeoutSeconds,\s*\[int\]\s*\$remainingExportSeconds\)/);

const privacyStart = moduleSource.indexOf("function Get-Sha256Pseudonym");
const privacyEnd = moduleSource.indexOf("function New-EmptySnapshotData", privacyStart);
assert.ok(privacyStart >= 0 && privacyEnd > privacyStart, "The PowerShell pseudonymization boundary must remain present.");
const privacySource = moduleSource.slice(privacyStart, privacyEnd);
assert.match(privacySource, /HMACSHA256/);
assert.match(privacySource, /PseudonymizationSalt/);
assert.match(privacySource, /PersonalRecordPropertyAllowlist/);
assert.match(privacySource, /does not anonymize/);
assert.match(privacySource, /historical\s+deterministic pseudonym contract/);
assert.match(privacySource, /at least 16 bytes/);
assert.match(privacySource, /direct personal-data field/);

const fileWriterStart = moduleSource.indexOf("function Write-TenantSnapshotFile");
const fileWriterEnd = moduleSource.indexOf("Export-ModuleMember", fileWriterStart);
assert.ok(fileWriterStart >= 0 && fileWriterEnd > fileWriterStart, "The atomic snapshot file writer must remain present.");
const fileWriterSource = moduleSource.slice(fileWriterStart, fileWriterEnd);
const directorySyncStart = moduleSource.indexOf("function Initialize-SnapshotPosixDirectorySync");
assert.ok(
  directorySyncStart >= 0 && directorySyncStart < fileWriterStart,
  "The POSIX directory durability boundary must remain present before the writer."
);
const directorySyncSource = moduleSource.slice(directorySyncStart, fileWriterStart);
assert.match(directorySyncSource, /DllImport\("libc",\s*EntryPoint\s*=\s*"open",\s*SetLastError\s*=\s*true\)/);
assert.match(directorySyncSource, /DllImport\("libc",\s*EntryPoint\s*=\s*"fsync",\s*SetLastError\s*=\s*true\)/);
assert.match(directorySyncSource, /DllImport\("libSystem\.B\.dylib",\s*EntryPoint\s*=\s*"open",\s*SetLastError\s*=\s*true\)/);
assert.match(directorySyncSource, /DllImport\("libSystem\.B\.dylib",\s*EntryPoint\s*=\s*"fsync",\s*SetLastError\s*=\s*true\)/);
// Linux O_DIRECTORY differs per architecture: 0200000 (asm-generic) is
// O_DIRECT on arm/arm64, which use 040000 like ppc64le.
assert.match(directorySyncSource, /LinuxGenericDirectoryFlag\s*=\s*0x00010000/);
assert.match(directorySyncSource, /LinuxArmPowerDirectoryFlag\s*=\s*0x00004000/);
assert.match(directorySyncSource, /LinuxCloseOnExecFlag\s*=\s*0x00080000/);
assert.match(directorySyncSource, /case Architecture\.X64:[\s\S]*?return LinuxGenericDirectoryFlag \| LinuxCloseOnExecFlag;/);
assert.match(directorySyncSource, /case Architecture\.Arm64:[\s\S]*?case Architecture\.Ppc64le:\s*return LinuxArmPowerDirectoryFlag \| LinuxCloseOnExecFlag;/);
assert.match(directorySyncSource, /LinuxOpen\(path,\s*GetLinuxDirectoryOpenFlags\(RuntimeInformation\.ProcessArchitecture\)\)/);
assert.match(directorySyncSource, /default:\s*throw new PlatformNotSupportedException/);
assert.match(directorySyncSource, /MacDirectoryOpenFlags\s*=\s*0x00100000\s*\|\s*0x01000000/);
assert.match(directorySyncSource, /SafeFileHandle\s+OpenDirectory/);
assert.match(directorySyncSource, /void\s+FlushDirectory/);
assert.match(directorySyncSource, /if\s*\(result\s*!=\s*0\)[\s\S]*?throw\s+CreateIOException\("fsync",\s*path\)/);
assert.match(directorySyncSource, /Windows has no portable managed directory-fsync or existing-target ACL[\s\S]*?best effort/);
assert.match(directorySyncSource, /Directory\]::CreateDirectory\(\$Directory\)[\s\S]*?for\s*\(\$index\s*=\s*\$missingDirectories\.Count\s*-\s*1/);
assert.match(directorySyncSource, /Sync-SnapshotDirectoryPath\s+-Directory\s+\$createdParent/);
assert.match(fileWriterSource, /\[long\]\s+\$MaxOutputBytes\s*=\s*\$script:DefaultSnapshotOutputMaxBytes/);
assert.match(fileWriterSource, /\$serializedBytes\s*-gt\s*\$MaxOutputBytes/);
const outputLimitGate = fileWriterSource.indexOf("$serializedBytes -gt $MaxOutputBytes");
const outputDirectoryInitialization = fileWriterSource.indexOf("Initialize-SnapshotOutputDirectory -Directory $directory");
const outputTemporaryPath = fileWriterSource.indexOf("$temporaryPath =");
assert.ok(
  outputLimitGate >= 0 && outputDirectoryInitialization > outputLimitGate && outputTemporaryPath > outputDirectoryInitialization,
  "The canonical output-size gate must run before directory creation or temporary-file publication."
);
assert.match(fileWriterSource, /UnixCreateMode\s*=\s*\$privateUnixFileMode/);
assert.match(fileWriterSource, /SetUnixFileMode\(\$temporaryPath,\s*\$privateUnixFileMode\)/);
assert.match(fileWriterSource, /GetUnixFileMode\(\$temporaryPath\)/);
assert.match(fileWriterSource, /GetUnixFileMode\(\$fullPath\)/);
assert.doesNotMatch(fileWriterSource, /SetUnixFileMode\(\$fullPath/);
assert.doesNotMatch(fileWriterSource, /\[System\.IO\.File\]::WriteAllText\(\$temporaryPath/);
assert.match(fileWriterSource, /\$stream\.Write\(\$bytes,\s*0,\s*\$bytes\.Length\)[\s\S]*?\$stream\.Flush\(\$true\)/);
assert.match(fileWriterSource, /Open-SnapshotDirectorySyncHandle\s+-Directory\s+\$directory/);
assert.match(fileWriterSource, /Sync-SnapshotDirectoryEntry\s+-Handle\s+\$directorySyncHandle\s+-Directory\s+\$directory/);
const temporaryModeVerification = fileWriterSource.indexOf("GetUnixFileMode($temporaryPath)");
const durableFileFlush = fileWriterSource.indexOf("$stream.Flush($true)");
const atomicRename = fileWriterSource.indexOf("[System.IO.File]::Move($temporaryPath, $fullPath, $true)");
const finalModeVerification = fileWriterSource.indexOf("GetUnixFileMode($fullPath)");
const durableDirectorySync = fileWriterSource.indexOf("Sync-SnapshotDirectoryEntry -Handle $directorySyncHandle -Directory $directory");
const successReturn = fileWriterSource.lastIndexOf("return $fullPath");
assert.ok(
  temporaryModeVerification >= 0 &&
    durableFileFlush > temporaryModeVerification &&
    atomicRename > durableFileFlush &&
    finalModeVerification > atomicRename &&
    durableDirectorySync > finalModeVerification &&
    successReturn > durableDirectorySync,
  "The private mode and file fsync must precede atomic publication; final verification and directory fsync must follow it."
);

assert.match(exporterSource, /\[ValidateSet\('Core',\s*'EffectiveAccess',\s*'Full'\)\][\s\S]*?\[string\]\s+\$AnalysisProfile\s*=\s*'EffectiveAccess'/);
assert.match(exporterSource, /if\s*\(\$AnalysisProfile\s+-in\s+@\('EffectiveAccess',\s*'Full'\)\)[\s\S]*?\$IncludeGroupMembers\s*=\s*\$true[\s\S]*?\$IncludeEntraRoles\s*=\s*\$true[\s\S]*?\$IncludePim\s*=\s*\$true/);
assert.match(exporterSource, /if\s*\(\$AnalysisProfile\s+-eq\s*'Full'\)[\s\S]*?\$IncludeMdeMachines\s*=\s*\$true/);
assert.match(exporterSource, /-AnalysisProfile Full need a Defender for Endpoint token for the resource \$mdeTokenResource/);
// Microsoft Learn: MDE tokens use the legacy audience even though requests go
// to api.security.microsoft.com; any other audience is rejected with 403.
assert.match(exporterSource, /\$mdeTokenResource\s*=\s*'https:\/\/api\.securitycenter\.microsoft\.com'/);
assert.match(exporterSource, /\$mdeMachinesUri\s*=\s*'https:\/\/api\.security\.microsoft\.com\/api\/machines'/);
assert.match(moduleSource, /\$script:MdeTokenResourceOrigin\s*=\s*'https:\/\/api\.securitycenter\.microsoft\.com'/);

// GetNewClosure binds a scriptblock to a new dynamic module that cannot see
// private module functions; the invokers must capture the function object.
for (const [factory, adapter, variable] of [
  ["New-GraphRequestInvoker", "Invoke-SnapshotGraphHttpRequest", "graphHttpRequest"],
  ["New-MdeRequestInvoker", "Invoke-SnapshotMdeHttpRequest", "mdeHttpRequest"]
]) {
  const factoryStart = moduleSource.indexOf(`function ${factory}`);
  const factoryEnd = moduleSource.indexOf("\nfunction ", factoryStart + 1);
  assert.ok(factoryStart >= 0 && factoryEnd > factoryStart, `${factory} must remain present.`);
  const factorySource = moduleSource.slice(factoryStart, factoryEnd);
  assert.ok(factorySource.includes(`$${variable} = \${function:${adapter}}`), `${factory} must capture ${adapter} as a function object.`);
  assert.ok(factorySource.includes(`& $${variable} `), `${factory} must invoke the captured function object.`);
  assert.doesNotMatch(factorySource, new RegExp(`^\\s*${adapter}\\b`, "m"), `${factory} must not resolve ${adapter} by name inside the closure.`);
}
assert.match(exporterSource, /\[securestring\]\s+\$GraphAccessToken/);
assert.match(exporterSource, /\[guid\]\s+\$GraphClientId/);
assert.match(exporterSource, /ValidateSet\('Global',\s*'USGov',\s*'USGovDoD',\s*'China'\)/);
assert.match(exporterSource, /Get-SnapshotGraphEndpoint\s+-Environment\s+\$GraphEnvironment/);
assert.match(exporterSource, /Get-SnapshotGraphDeviceCodeToken[\s\S]*?-TenantId\s+\$TenantId[\s\S]*?-ClientId\s+\$GraphClientId[\s\S]*?-Environment\s+\$GraphEnvironment[\s\S]*?-RequiredScopes\s+\$requiredScopes\.ToArray\(\)/);
assert.match(exporterSource, /New-GraphRequestInvoker\s+-AccessToken\s+\$effectiveGraphAccessToken\s+-GraphEndpoint\s+\$graphEndpoint/);
assert.match(exporterSource, /New-SnapshotExportBudget\s+-MaxElapsedSeconds\s+\$exportMaxElapsedSeconds/);
assert.match(exporterSource, /function Get-TokenExportWindowSeconds[\s\S]*?\[int\]\s+\[Math\]::Floor\(\(\$ExpiresAt\s*-\s*\[DateTimeOffset\]::UtcNow\)\.TotalSeconds\)\s*-\s*120/);
assert.match(exporterSource, /Get-TokenExportWindowSeconds\s+-ExpiresAt\s+\$graphTokenExpiresAt/);
assert.match(exporterSource, /Get-TokenExportWindowSeconds\s+-ExpiresAt\s+\$mdeTokenExpiresAt/);
assert.match(exporterSource, /Invoke-GraphCollection[\s\S]*?-ExportBudget\s+\$exportBudget/);
assert.match(exporterSource, /Test-ExportBudgetException/);
assert.match(exporterSource, /Assert-SnapshotExportBudgetTime\s+-Budget\s+\$exportBudget/);
assert.match(exporterSource, /export\.budget-exhausted/);
assert.match(exporterSource, /\$\(\$exportBudget\.Requests\)\/\$\(\$exportBudget\.MaxRequests\)/);
assert.match(exporterSource, /Assert-ExportProcessingTime/);
assert.doesNotMatch(exporterSource, /\$data(?:\.[A-Za-z]+|\[[^\]]+\])\s*=\s*@\(\$data(?:\.[A-Za-z]+|\[[^\]]+\])\s*\+\s*@\(/);
assert.doesNotMatch(exporterSource, /\$(?:memberIds|rawMembers)\s*\+=/);
assert.match(moduleSource, /\$data\[\$collection\]\s*=\s*\[System\.Collections\.Generic\.List\[object\]\]::new\(\)/);
assert.match(exporterSource, /Read-BoundedDeviceGroupCsv[\s\S]*?-ExportBudget\s+\$exportBudget/);
assert.doesNotMatch(exporterSource, /\bImport-Csv\b/);
assert.match(exporterSource, /opaque BYOT access token; the scopes above are requirements and remain unverified/);
assert.match(exporterSource, /Choose exactly one Microsoft Graph authentication path/);
assert.match(exporterSource, /operator-owned public-client ID with -GraphClientId/);
// The Microsoft Graph PowerShell session belongs to the user: it is never
// loaded, opened, reconfigured or closed here, and its commands come from the
// module object instead of a lookup by name.
for (const source of [exporterSource.slice(exporterSource.indexOf("[CmdletBinding(")), moduleSource]) {
  assert.doesNotMatch(source, /Import-Module\s+\S*Microsoft\.Graph|(?:Disconnect-MgGraph|(?:Set|Add|Remove)-Mg[A-Z]\w+)/);
  assert.doesNotMatch(source, /^\s*(?:&\s*)?(?:Connect-MgGraph|Get-MgContext|Invoke-MgGraphRequest)\b/m);
}
assert.match(moduleSource, /\$module\.ExportedCommands\['Invoke-MgGraphRequest'\]/);
assert.match(moduleSource, /\[uri\]::new\(\$uri\.PathAndQuery,\s*\[System\.UriKind\]::Relative\)/, "An absolute URI would change the cloud environment of the user's session.");
assert.match(exporterSource, /\[switch\]\s+\$UseMgGraphSession/);
assert.match(exporterSource, /New-GraphRequestInvoker\s+-SessionRequestCommand\s+\$mgGraphSession\.RequestCommand\s+-GraphEndpoint\s+\$graphEndpoint/);
assert.doesNotMatch(exporterSource, /https:\/\/graph\.microsoft\.com\/(?:beta|v1\.0)\//);
assert.match(exporterSource, /The supplied Microsoft Graph token does not resolve the requested tenant\. No tenant collection was started/);
assert.doesNotMatch(exporterSource, /\$organization\s*=\s*@\(\$organizationResult\.Items\)\s*\|\s*Select-Object\s+-First\s+1/);
const tenantTokenProbe = exporterSource.indexOf("$organizationProbeResult = Invoke-GraphCollection");
const firstDefenderCollection = exporterSource.indexOf("Reading Defender XDR RBAC in read-only mode");
assert.ok(tenantTokenProbe >= 0 && firstDefenderCollection > tenantTokenProbe, "The token-to-tenant probe must complete before Defender collection starts.");
const whatIfGate = exporterSource.indexOf("if ($WhatIfPermissions)", tenantTokenProbe);
assert.ok(whatIfGate > tenantTokenProbe && firstDefenderCollection > whatIfGate, "WhatIf must use the same authentication and tenant probe without starting RBAC collection.");
assert.match(exporterSource.slice(whatIfGate, firstDefenderCollection), /Only the minimal organization probe was read; no RBAC business data and no output file/);
assert.match(exporterSource, /\[switch\]\s+\$AllowPartial/);
assert.match(exporterSource, /\[byte\[\]\]\s+\$PseudonymizationSalt\s*=\s*@\(\)/);
assert.match(exporterSource, /\$pseudonymizationSaltLength\s*=\s*@\(\$PseudonymizationSalt\)\.Count/);
assert.match(exporterSource, /-PseudonymizationSalt may only be used together with -MinimizePersonalData/);
assert.match(exporterSource, /Pseudonymization salt must contain at least 16 bytes when supplied/);
assert.match(exporterSource, /Protect-SnapshotPersonalData\s+-InputObject\s+\$Payload\s+-PseudonymizationSalt\s+\$PseudonymizationSalt/);
assert.match(exporterSource, /Protect-SnapshotPersonalData\s+-InputObject\s+\$snapshot\s+-PseudonymizationSalt\s+\$PseudonymizationSalt/);

assert.match(moduleSource, /Test-UriAuthorityHasExplicitPort\s+-Uri\s+\$scopeUri/);
assert.match(moduleSource, /\$scopeUri\.UserInfo/);
assert.match(deviceFlow, /\$remainingSignInSeconds\s*=\s*\[Math\]::Min/);
assert.match(deviceFlow, /\$boundedSleepSeconds\s*=\s*\[Math\]::Min/);
assert.match(deviceFlow, /\$pollRequestTimeoutSeconds\s*=\s*\[int\]\s+\[Math\]::Min/);
assert.match(deviceFlow, /-TimeoutSeconds\s+\$pollRequestTimeoutSeconds/);

const graphExceptionStart = moduleSource.indexOf("function New-GraphRequestException");
const graphExceptionEnd = moduleSource.indexOf("function Invoke-GraphCollection", graphExceptionStart);
const graphExceptionSource = moduleSource.slice(graphExceptionStart, graphExceptionEnd);
assert.match(graphExceptionSource, /Get-SafeUriDiagnostic\s+-Uri\s+\$parsedUri/);
assert.doesNotMatch(graphExceptionSource, /ResponseBody/);
assert.doesNotMatch(graphExceptionSource, /for \$Uri/);
const boundaryExceptionStart = moduleSource.indexOf("function New-CollectionBoundaryException");
const boundaryExceptionEnd = moduleSource.indexOf("function Test-UriAuthorityHasExplicitPort", boundaryExceptionStart);
const boundaryExceptionSource = moduleSource.slice(boundaryExceptionStart, boundaryExceptionEnd);
assert.match(boundaryExceptionSource, /Get-SafeUriDiagnostic\s+-Uri\s+\$parsedDiagnosticUri/);
assert.doesNotMatch(boundaryExceptionSource, /\$exception\.Data\['Uri'\]\s*=\s*\$Uri/);

const csvReaderStart = moduleSource.indexOf("function Read-BoundedDeviceGroupCsv");
const csvReaderEnd = moduleSource.indexOf("function Get-Sha256Pseudonym", csvReaderStart);
assert.ok(csvReaderStart >= 0 && csvReaderEnd > csvReaderStart, "The bounded device-group CSV reader must remain present.");
const csvReaderSource = moduleSource.slice(csvReaderStart, csvReaderEnd);
assert.match(csvReaderSource, /FileAttributes\]::ReparsePoint/);
assert.match(csvReaderSource, /FileStream\]::new/);
assert.match(csvReaderSource, /\$descriptorLength\s*-gt\s*\$MaxBytes/);
assert.match(csvReaderSource, /TextFieldParser\]::new\(\$stream,\s*\$script:StrictUtf8NoBom,\s*\$false\)/);
assert.match(csvReaderSource, /\$rows\.Count\s*-ge\s*\$MaxRows/);
assert.match(csvReaderSource, /\$headers\.Count\s*-gt\s*\$MaxColumns/);
assert.match(csvReaderSource, /\$field\.Length\s*-gt\s*\$MaxFieldCharacters/);
assert.match(csvReaderSource, /Add-SnapshotExportBudgetResponse[\s\S]*?-EntityCount\s+1/);

const jsonObjectConversionStart = moduleSource.indexOf("function Convert-JsonElementToObject");
const jsonObjectConversionEnd = moduleSource.indexOf("function ConvertFrom-VerbatimJson", jsonObjectConversionStart);
const jsonObjectConversionSource = moduleSource.slice(jsonObjectConversionStart, jsonObjectConversionEnd);
assert.match(jsonObjectConversionSource, /HashSet\[string\]\]::new\(\[System\.StringComparer\]::Ordinal\)/);
assert.match(jsonObjectConversionSource, /HashSet\[string\]\]::new\(\[System\.StringComparer\]::OrdinalIgnoreCase\)/);
assert.match(jsonObjectConversionSource, /duplicate or case-colliding property name/);

assert.match(exporterSource, /graph\.principal-id-invalid/);
assert.match(exporterSource, /graph\.principal-not-found/);
assert.match(exporterSource, /graph\.principal-unchecked/);
assert.match(exporterSource, /graph\.principal-resolution-systemic-failure/);
assert.match(exporterSource, /\$checkedPrincipalIds\.Add/);
assert.match(exporterSource, /@\('user',\s*'group',\s*'servicePrincipal'\)/);
// Graph returns partner-organization references only when their type is named.
assert.match(exporterSource, /@\('directoryObjectPartnerReference'\)/);
assert.match(exporterSource, /roleAssignments\?`\$expand=roleDefinition/);
assert.match(exporterSource, /roleAssignmentScheduleInstances\?`\$expand=roleDefinition/);
assert.match(exporterSource, /roleEligibilityScheduleInstances\?`\$expand=roleDefinition/);

assert.doesNotMatch(
  exporterSource,
  /if\s*\(Test-FatalGraphException\s+-Exception/,
  "Every fatal transport branch must distinguish authorization failures and the explicit AllowPartial recovery mode."
);
assert.match(exporterSource, /\(Test-AuthorizationGraphException\s+-Exception\s+\$_.Exception\)\s+-or\s*\r?\n\s*\(\(Test-FatalGraphException\s+-Exception\s+\$_.Exception\)\s+-and\s+-not\s+\$AllowPartial\)/);

const statusGate = exporterSource.indexOf("if ($blockingSources.Count -gt 0 -and -not $AllowPartial)");
const fileWrite = exporterSource.indexOf("Write-TenantSnapshotFile -Snapshot $snapshot -Path $OutFile");
assert.ok(statusGate >= 0 && fileWrite > statusGate, "The incomplete-snapshot gate must run before any output file is written.");
assert.match(exporterSource.slice(statusGate, fileWrite), /No file was written/);
// Only findings about the tenant may pass the gate. Everything that was left
// unread, including unchecked principals, has to keep blocking the file.
const acceptedFindings = exporterSource.slice(exporterSource.indexOf("$acceptedFindingCodes = @{"), statusGate);
assert.deepEqual(
  [...new Set([...acceptedFindings.matchAll(/'(graph\.[a-z-]+)'/g)].map(match => match[1]))].sort(),
  ["graph.group-members-hidden", "graph.pim-license-required", "graph.principal-id-invalid", "graph.principal-not-found"]
);
assert.equal((exporterSource.match(/Write-(?:Host|CollectorInfo -Message) 'Next/g) || []).length, 1, "The closing output names one next step.");

// The offline end-to-end suite only runs where PowerShell is installed (CI).
// Keep its files and wiring present so an incomplete checkout cannot silently
// reduce the Pester run to unit tests.
const pesterSource = readFileSync("tests/powershell/DefenderRbacSnapshot.Tests.ps1", "utf8");
const offlineRunnerSource = readFileSync("tests/powershell/Invoke-OfflineExporterRun.ps1", "utf8");
const offlineDoubleSource = readFileSync("tests/powershell/OfflineTenantFixture.ps1", "utf8");
assert.match(pesterSource, /Describe 'Exporter end-to-end against the offline tenant double'/);
assert.match(pesterSource, /tests\/powershell\/Invoke-OfflineExporterRun\.ps1/);
assert.match(pesterSource, /scripts\/validate-import\.mjs/);
assert.match(offlineRunnerSource, /OfflineTenantFixture\.ps1/);
assert.match(offlineRunnerSource, /TestHttpInvoker\s*=\s*\$invoker/);
assert.match(offlineDoubleSource, /function New-OfflineTenantHttpInvoker/);
assert.doesNotMatch(offlineDoubleSource, /HttpClient\]::new|SocketsHttpHandler|Invoke-WebRequest|Invoke-RestMethod/, "The offline double must never open a network connection.");
// The content hash must match the app byte for byte. .NET JSON encoders escape
// far more characters than RFC 8785 allows, and only the parity suite with the
// real import check would notice a relapse.
const paritySuiteSource = readFileSync("tests/powershell/CanonicalJsonParity.Tests.ps1", "utf8");
assert.doesNotMatch(moduleSource, /UnsafeRelaxedJsonEscaping|JavaScriptEncoder/);
assert.match(paritySuiteSource, /fixtures\/canonical-json\/rfc8785-vectors\.json/);
assert.match(paritySuiteSource, /Invoke-OfflineExporterRun\.ps1/);
assert.match(paritySuiteSource, /scripts\/validate-import\.mjs/);
// Only a run without the test seam proves the transport that users get.
const transportSuiteSource = readFileSync("tests/powershell/BuiltInTransport.Tests.ps1", "utf8");
const loopbackRunnerSource = readFileSync("tests/powershell/Invoke-LoopbackExporterRun.ps1", "utf8");
assert.match(transportSuiteSource, /tests\/powershell\/Invoke-LoopbackExporterRun\.ps1/);
assert.match(loopbackRunnerSource, /Join-Path \$RepositoryRoot 'Export-DefenderRbacSnapshot\.ps1'/);
assert.doesNotMatch(loopbackRunnerSource, /TestHttpInvoker\s*=|\['TestHttpInvoker'\]/);
// The loopback tests rely on the .NET default proxy to stay on this computer.
assert.match(loopbackRunnerSource, /HttpClient\]::DefaultProxy = \[System\.Net\.WebProxy\]::new\("http:\/\/127\.0\.0\.1:/);
assert.doesNotMatch(moduleSource, /UseProxy|\.Proxy\s*=/);
// The test seam stays hidden, is never set implicitly and announces itself.
assert.match(exporterSource, /\[Parameter\(DontShow\)\]\s*\[AllowNull\(\)\]\s*\[scriptblock\]\s+\$TestHttpInvoker\s*\)/);
assert.match(exporterSource, /if \(\$null -ne \$TestHttpInvoker\) \{\s*\$httpInvokerParameters\['HttpInvoker'\] = \$TestHttpInvoker\s*Write-CollectorWarning -Message 'Test mode:/);

// The optional setup script is the only code that writes to a tenant. It must
// stay separate from the read-only exporter module, request read permissions
// only, never create a secret and keep its offline suite wired.
const setupSource = readFileSync("Initialize-DefenderRbacAccess.ps1", "utf8");
const setupSuiteSource = readFileSync("tests/powershell/InitializeDefenderRbacAccess.Tests.ps1", "utf8");
assert.doesNotMatch(setupSource, /DefenderRbacSnapshot\.psm1|Import-Module\s+\S*DefenderRbacSnapshot/, "The setup script must not load the read-only exporter module.");
assert.doesNotMatch(moduleSource, /Initialize-DefenderRbacAccess|\/applications|oauth2PermissionGrants|appRoleAssignments/, "The exporter module must not gain a tenant write path.");
assert.doesNotMatch(exporterSource, /Initialize-DefenderRbacAccess/, "The exporter must not invoke the setup script.");
assert.equal((setupSource.match(/passwordCredentials/g) || []).length, 2, "The setup script may only read existing client secrets (lookup and refusal), never send one.");
assert.doesNotMatch(setupSource, /addPassword|passwordCredentials\s*=|client_secret/i, "The setup script must never create or handle a client secret.");
const grantedPermissions = [...setupSource.matchAll(/'((?:RoleManagement|Directory|Member|Machine)\.[A-Za-z.]+)'/g)].map(match => match[1]);
assert.deepEqual(
  [...new Set(grantedPermissions)].sort(),
  ["Directory.Read.All", "Machine.Read", "Machine.Read.All", "Member.Read.Hidden", "RoleManagement.Read.Defender", "RoleManagement.Read.Directory"],
  "The setup script may grant only the documented read permissions."
);
assert.match(setupSource, /\[CmdletBinding\(SupportsShouldProcess, ConfirmImpact = 'High'\)\]/, "The setup script must ask before it changes the tenant.");
assert.match(setupSource, /Refusing to send a request outside/);
assert.match(setupSource, /MaximumRedirection = 0/);
assert.match(setupSource, /\[Parameter\(DontShow\)\]\s*\[AllowNull\(\)\]\s*\[scriptblock\]\s+\$TestGraphInvoker/);
assert.match(setupSuiteSource, /TestGraphInvoker \$Double\.Invoker/);
assert.doesNotMatch(setupSuiteSource, /Invoke-WebRequest|Invoke-RestMethod|HttpClient\]::new/, "The setup suite must never open a network connection.");

console.log("PowerShell exporter static contract suite ok");

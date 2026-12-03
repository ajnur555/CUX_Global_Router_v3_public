[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('antigravity','gemini-ai-studio','gemini-vertex','browser-ai','other')][string]$Provider,
    [Parameter(Mandatory=$true)][string]$ErrorCode,
    [ValidatePattern('^[a-zA-Z0-9_.-]{1,100}$')][string]$Model = 'unknown',
    [ValidateSet('catalog','preflight','queue','inference','media','contract','auth','other')][string]$Stage = 'other',
    [ValidateSet('text','code','files','media','mixed','unknown')][string]$PayloadKind = 'unknown',
    [ValidateRange(0,100000000)][int]$InputCharacters = 0,
    [ValidateRange(0,100000)][int]$FileCount = 0,
    [ValidateRange(1,100)][int]$Attempt = 1,
    [ValidateRange(0,599)][int]$HttpStatus = 0,
    [string]$RetryAfterUtc
)

$safeCode = if ($ErrorCode -match '^[a-zA-Z0-9_.-]{1,80}$') { $ErrorCode } else { 'unclassified' }
$safeRetry = $null
if (-not [string]::IsNullOrWhiteSpace($RetryAfterUtc)) {
    $parsedRetry = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($RetryAfterUtc, [ref]$parsedRetry)) { $safeRetry = $parsedRetry.ToUniversalTime().ToString('o') }
}
$codexHome = if ([string]::IsNullOrWhiteSpace($env:CODEX_HOME)) { Join-Path ([Environment]::GetFolderPath('UserProfile')) '.codex' } else { [IO.Path]::GetFullPath($env:CODEX_HOME) }
$directory = Join-Path $codexHome 'cux-v3-local\provider-incidents'
New-Item -ItemType Directory -Path $directory -Force | Out-Null
$path = Join-Path $directory (([DateTimeOffset]::UtcNow.ToString('yyyy-MM-dd')) + '.jsonl')
$entry = [ordered]@{
    schema_version = 1
    occurred_at_utc = [DateTimeOffset]::UtcNow.ToString('o')
    provider = $Provider
    model = $Model
    stage = $Stage
    error_code = $safeCode
    http_status = $HttpStatus
    payload_kind = $PayloadKind
    input_characters = $InputCharacters
    file_count = $FileCount
    attempt = $Attempt
    retry_after_utc = $safeRetry
}
$line = $entry | ConvertTo-Json -Compress -Depth 3
$bytes = [Text.UTF8Encoding]::new($false).GetBytes($line + "`n")
$mutex = [Threading.Mutex]::new($false, 'Local\CuxProviderIncidentsV1')
$lockTaken = $false
try {
    $lockTaken = $mutex.WaitOne(5000)
    if (-not $lockTaken) { throw 'Provider incident journal is busy' }
    $stream = [IO.File]::Open($path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
} finally {
    if ($lockTaken) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
[ordered]@{ status='recorded'; path=$path; error_code=$safeCode } | ConvertTo-Json -Compress

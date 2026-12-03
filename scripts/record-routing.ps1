param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-z0-9_.-]{2,80}$')][string]$TaskSignature,
    [Parameter(Mandatory=$true)][ValidateSet('simple','standard','complex','critical')][string]$BaseClass,
    [ValidateSet('bulk','long','ambiguous','high_risk')][string[]]$TaskFlags = @(),
    [Parameter(Mandatory=$true)][ValidatePattern('^(adequate_current_main|cux_v3_[a-z0-9_]{3,80})$')][string]$CoordinatorProfile,
    [string[]]$WorkerProfiles = @(),
    [ValidatePattern('^[a-z0-9_.-]{2,80}$')][string]$Provider,
    [ValidatePattern('^[a-zA-Z0-9_. +()-]{1,80}$')][string]$Mode,
    [Parameter(Mandatory=$true)][ValidateSet('success','partial','failure','blocked')][string]$Outcome,
    [ValidateRange(1,20)][int]$Attempts = 1,
    [Nullable[bool]]$TestsPassed,
    [ValidateRange(0,20)][int]$ReworkCount = 0,
    [ValidateRange(0,20)][int]$RegressionCount = 0,
    [ValidateRange(1,5)][Nullable[int]]$QualityScore,
    [ValidatePattern('^[a-z0-9_.-]{0,80}$')][string]$FailureCode,
    [ValidatePattern('^$|^cux_v3_[a-z0-9_]{3,80}$')][string]$FallbackProfile
)
. (Join-Path $PSScriptRoot 'Cux.Common.ps1')
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$codexHome = Get-CuxCodexHome
$machineId = Get-CuxMachineId $codexHome
$registryPath = Join-Path $projectRoot 'cux-v3\registry.json'
if (-not (Test-Path -LiteralPath $registryPath -PathType Leaf)) { throw 'CUX registry is missing; refusing unvalidated routing evidence' }
try { $registry = Get-CuxUtf8Text $registryPath | ConvertFrom-Json } catch { throw 'CUX registry is invalid; refusing unvalidated routing evidence' }
$normalizedFlags = @($TaskFlags | Sort-Object -Unique)
$allowedCoordinators = @(Get-CuxAllowedCoordinatorProfiles $BaseClass $normalizedFlags)
if ($CoordinatorProfile -notin $allowedCoordinators) { throw "Coordinator profile is not allowed for base class/flags: $BaseClass [$($normalizedFlags -join ',')]" }
if ($CoordinatorProfile -ne 'adequate_current_main') {
    $coordinatorDefinition = $registry.profiles.PSObject.Properties[$CoordinatorProfile]
    if (-not $coordinatorDefinition -or 'coordination' -notin @($coordinatorDefinition.Value.capabilities)) { throw 'Coordinator profile lacks the registered coordination capability' }
}
foreach ($profile in $WorkerProfiles) {
    if ($profile -notmatch '^cux_v3_[a-z0-9_]{3,80}$') { throw 'Invalid worker profile' }
    $definition = $registry.profiles.PSObject.Properties[$profile]
    if (-not $definition -or 'coordination' -in @($definition.Value.capabilities)) { throw "Worker profile is missing or has the coordination capability: $profile" }
}
if ($WorkerProfiles.Count -gt 16) { throw 'At most 16 worker profiles may be recorded' }
if (@($WorkerProfiles | Select-Object -Unique).Count -ne $WorkerProfiles.Count) { throw 'Worker profiles must be unique' }
if ($FallbackProfile) {
    $fallbackDefinition = $registry.profiles.PSObject.Properties[$FallbackProfile]
    if (-not $fallbackDefinition -or 'coordination' -notin @($fallbackDefinition.Value.capabilities) -or $FallbackProfile -notin $allowedCoordinators) { throw 'Fallback profile is not an allowed coordinator for this classification' }
}
$event = [ordered]@{
    schema_version = 4
    event_id = [Guid]::NewGuid().ToString('D')
    machine_id = $machineId
    timestamp = [DateTimeOffset]::UtcNow.ToString('o')
    task_signature = $TaskSignature
    base_class = $BaseClass
    task_flags = @($normalizedFlags)
    coordinator_profile = $CoordinatorProfile
    worker_profiles = @($WorkerProfiles)
    provider = if ($Provider) { $Provider } else { $null }
    mode = if ($Mode) { $Mode } else { $null }
    capability_verified_at = $null
    outcome = $Outcome
    attempts = $Attempts
    tests_passed = $TestsPassed
    rework_count = $ReworkCount
    regression_count = $RegressionCount
    quality_score = $QualityScore
    failure_code = if ($FailureCode) { $FailureCode } else { $null }
    fallback_profile = if ($FallbackProfile) { $FallbackProfile } else { $null }
}
$eventDirectory = Join-Path $projectRoot 'shared-state\routing-events'
if (-not (Test-Path -LiteralPath $eventDirectory)) { New-Item -ItemType Directory -Path $eventDirectory | Out-Null }
Assert-CuxNoReparse $eventDirectory
$logPath = Join-Path $eventDirectory ($machineId + '.jsonl')
if ((Get-CuxPathKind $logPath) -eq 'other') { throw 'Routing log path is not a file' }
$line = ($event | ConvertTo-Json -Compress -Depth 6) + "`n"
$stream = $null
for ($attempt = 0; $attempt -lt 20 -and -not $stream; $attempt++) {
    try { $stream = [IO.File]::Open($logPath, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read) }
    catch [IO.IOException] {
        if ($attempt -eq 19) { throw 'Routing log remained locked by another writer' }
        Start-Sleep -Milliseconds 50
    }
}
try {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($line)
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush($true)
} finally { $stream.Dispose() }
[ordered]@{ status='RECORDED'; event_id=$event.event_id; machine_id=$machineId; log=$logPath } | ConvertTo-Json

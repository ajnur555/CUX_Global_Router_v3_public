[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$WrapperPath)

$ErrorActionPreference = 'Stop'
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('cux-antigravity-supervisor-' + [Guid]::NewGuid().ToString('N'))
$testHome = Join-Path $testRoot 'home'
$workspace = Join-Path $testRoot 'workspace'
$mockDir = Join-Path $testRoot 'mock'
$savedHome = $env:CODEX_HOME
$savedPath = $env:PATH
$savedAction = $env:CUX_SUPERVISOR_TEST_ACTION

function Write-Utf8([string]$Path, [string]$Text) {
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    [IO.File]::WriteAllText($Path, $Text, [Text.UTF8Encoding]::new($false))
}

try {
    New-Item -ItemType Directory -Path $testHome,$workspace,$mockDir -Force | Out-Null
    Write-Utf8 (Join-Path $workspace 'original.txt') "baseline`n"
    $mock = @'
param([Parameter(ValueFromRemainingArguments=$true)][string[]]$CliArgs)
if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq 'models') {
    "gemini-3.8-flash-medium`tGemini 3.8 Flash (Medium)"
    exit 0
}
if ($env:CUX_SUPERVISOR_TEST_ACTION -eq 'LONG_SILENT') { Start-Sleep -Seconds 50 }
$contract = [ordered]@{deliverable='SUPERVISOR_OK';evidence='mock';checks='mock';limitations='none';next_action='none'} | ConvertTo-Json -Compress
[ordered]@{status='SUCCESS';response=$contract} | ConvertTo-Json -Compress
'@
    Write-Utf8 (Join-Path $mockDir 'agy.ps1') $mock
    $env:CODEX_HOME = $testHome
    $env:PATH = $mockDir + [IO.Path]::PathSeparator + $savedPath

    $normal = & $WrapperPath -Model 'gemini-3.8-flash-medium' -Effort medium -Prompt 'Supervisor normal test.' -ApprovedWorkspace $workspace -ProjectSourceAccessApproved -ExecuteChanges -TimeoutSeconds 30 | ConvertFrom-Json
    $journal = Get-Content -LiteralPath $normal.journal_path -Raw | ConvertFrom-Json
    foreach ($field in @('owner_pid','owner_start_time_utc','child_pid','child_start_time_utc','heartbeat_utc','lease_expires_utc')) {
        if (-not $journal.PSObject.Properties[$field]) { throw "Missing supervisor journal field: $field" }
    }
    if ($journal.status -ne 'completed') { throw 'Normal managed execution did not complete.' }

    $executionBase = Join-Path $testHome 'cux-v3-backups\antigravity-executions'
    $staleDir = Join-Path $executionBase 'stale-test'
    $snapshot = Join-Path $staleDir 'snapshot'
    New-Item -ItemType Directory -Path $snapshot -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $workspace 'original.txt') -Destination (Join-Path $snapshot 'original.txt') -Force
    $hash = (Get-FileHash -LiteralPath (Join-Path $workspace 'original.txt') -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = [ordered]@{schema_version=1;execution_id='stale-test';approved_workspace=$workspace;baseline_inventory=@([ordered]@{relative='original.txt';target=(Join-Path $workspace 'original.txt');sha256=$hash;size=(Get-Item -LiteralPath (Join-Path $workspace 'original.txt')).Length;is_protected=$false});excluded_volatile=@()}
    Write-Utf8 (Join-Path $staleDir 'manifest.json') (($manifest | ConvertTo-Json -Depth 10) + "`n")
    $stale = [ordered]@{schema_version=1;execution_id='stale-test';status='running';approved_workspace=$workspace;child_pid=2147483000;child_start_time_utc='2000-01-01T00:00:00.0000000Z';owner_pid=2147483001;owner_start_time_utc='2000-01-01T00:00:00.0000000Z';changes=@()}
    Write-Utf8 (Join-Path $staleDir 'journal.json') (($stale | ConvertTo-Json -Depth 10) + "`n")

    [void](& $WrapperPath -Model 'gemini-3.8-flash-medium' -Effort medium -Prompt 'Supervisor recovery test.' -ApprovedWorkspace $workspace -ProjectSourceAccessApproved -ExecuteChanges -TimeoutSeconds 30 | ConvertFrom-Json)
    $recovered = Get-Content -LiteralPath (Join-Path $staleDir 'journal.json') -Raw | ConvertFrom-Json
    if ($recovered.status -ne 'interrupted_unknown' -or -not $recovered.unknown_external_outcome -or $recovered.failure_code -ne 'parent_or_transport_interrupted') {
        throw 'Stale execution was not reconciled before the next provider call.'
    }

    $env:CUX_SUPERVISOR_TEST_ACTION = 'LONG_SILENT'
    $started = [DateTimeOffset]::UtcNow
    $timeoutMessage = ''
    try {
        & $WrapperPath -Model 'gemini-3.8-flash-medium' -Effort medium -Prompt 'Supervisor timeout test.' -ApprovedWorkspace $workspace -ProjectSourceAccessApproved -ExecuteChanges -TimeoutSeconds 30 | Out-Null
    } catch { $timeoutMessage = $_.Exception.Message }
    $elapsed = ([DateTimeOffset]::UtcNow - $started).TotalSeconds
    if ($timeoutMessage -notmatch 'managed_process_timeout' -or $elapsed -lt 40 -or $elapsed -gt 65) {
        throw "Parent deadline failed: elapsed=$elapsed message=$timeoutMessage"
    }
    $latest = Get-ChildItem -LiteralPath $executionBase -Directory | Where-Object Name -ne 'stale-test' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $timeoutJournal = Get-Content -LiteralPath (Join-Path $latest.FullName 'journal.json') -Raw | ConvertFrom-Json
    if ($timeoutJournal.status -ne 'failed' -or $timeoutJournal.failure_code -ne 'managed_process_timeout') {
        throw 'Timed-out execution journal was not finalized as failed.'
    }

    [ordered]@{status='PASS';normal_identity_and_lease=$true;stale_recovery=$true;parent_timeout=$true;timeout_seconds=[math]::Round($elapsed,2)} | ConvertTo-Json -Compress
} finally {
    $env:CODEX_HOME = $savedHome
    $env:PATH = $savedPath
    $env:CUX_SUPERVISOR_TEST_ACTION = $savedAction
    if (Test-Path -LiteralPath $testRoot) {
        for ($cleanupAttempt = 1; $cleanupAttempt -le 5; $cleanupAttempt++) {
            try {
                Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction Stop
                break
            } catch {
                if ($cleanupAttempt -eq 5) { throw }
                Start-Sleep -Milliseconds 500
            }
        }
    }
}

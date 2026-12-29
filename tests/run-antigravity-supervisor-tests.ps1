[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$WrapperPath,
    [ValidateSet('execute','plan')][string]$TimeoutMode = 'execute',
    [string]$SupervisorHome = $env:CODEX_HOME,
    [string]$SupervisorThread = $env:CODEX_THREAD_ID,
    [string]$TimeoutThread = $env:CUX_PROVIDER_TEST_SECOND_THREAD_ID
)

$ErrorActionPreference = 'Stop'
$testRoot = Join-Path $env:CUX_PROVIDER_TEST_ROOT ('cux-antigravity-supervisor-' + [Guid]::NewGuid().ToString('N'))
$mockDir = Join-Path $testRoot 'mock'
$savedHome = $env:CODEX_HOME
$savedThread = $env:CODEX_THREAD_ID
$savedPath = $env:PATH
$savedAction = $env:CUX_SUPERVISOR_TEST_ACTION

function Write-Utf8([string]$Path, [string]$Text) {
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    [IO.File]::WriteAllText($Path, $Text, [Text.UTF8Encoding]::new($false))
}

function Get-TestExecutionBase {
    $executionBase = Split-Path -Parent (Get-CuxProjectArtifactPath -Relative 'provider-executions/.directory')
    $cuxRoot = Split-Path -Parent $executionBase
    $workspace = Split-Path -Parent $cuxRoot
    if ((Split-Path -Leaf $cuxRoot) -cne '.cux' -or -not $workspace.StartsWith($run, [StringComparison]::Ordinal)) {
        throw 'Supervisor test requires a bound workspace inside the isolated test root.'
    }
    $executionBase
}

try {
    $run = [IO.Path]::GetFullPath($env:CUX_PROVIDER_TEST_ROOT).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    if (-not [IO.Path]::GetFullPath($SupervisorHome).StartsWith($run, [StringComparison]::Ordinal)) {
        throw 'Supervisor test requires CODEX_HOME inside the isolated test root.'
    }
    $env:CODEX_HOME = $SupervisorHome
    $env:CODEX_THREAD_ID = $SupervisorThread
    Import-Module (Join-Path (Split-Path $WrapperPath -Parent) 'Cux.ProviderScheduler.psm1') -Force
    $executionBase = Get-TestExecutionBase
    $workspace = Split-Path -Parent (Split-Path -Parent $executionBase)
    New-Item -ItemType Directory -Path $mockDir -Force | Out-Null
    Write-Utf8 (Join-Path $workspace 'original.txt') "baseline`n"
    $mock = @'
param([Parameter(ValueFromRemainingArguments=$true)][string[]]$CliArgs)
if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq 'models') {
    "gemini-3.8-flash-medium`tGemini 3.8 Flash (Medium)"
    exit 0
}
if ($env:CUX_SUPERVISOR_TEST_ACTION -eq 'LONG_SILENT') { Start-Sleep -Seconds 50 }
if ($env:CUX_SUPERVISOR_TEST_ACTION -eq 'FAILED') {
    [ordered]@{status='FAILED';error='Supervisor refused.'} | ConvertTo-Json -Compress
    exit 0
}
$contract = [ordered]@{deliverable='SUPERVISOR_OK';evidence='mock';checks='mock';limitations='none';next_action='none'} | ConvertTo-Json -Compress
[ordered]@{status='SUCCESS';response=$contract} | ConvertTo-Json -Compress
'@
    Write-Utf8 (Join-Path $mockDir 'agy.ps1') $mock
    $env:PATH = $mockDir + [IO.Path]::PathSeparator + $savedPath
    $env:CUX_SUPERVISOR_TEST_ACTION = $null

    $call = @{
        Model = 'gemini-3.8-flash-medium'
        Effort = 'medium'
        ApprovedWorkspace = $workspace
        ProjectSourceAccessApproved = $true
        TimeoutSeconds = 30
    }
    $plan = & $WrapperPath @call -Prompt 'Supervisor plan test.' | ConvertFrom-Json
    $planJournal = Get-Content -LiteralPath $plan.journal_path -Raw | ConvertFrom-Json
    $planDir = Split-Path -Parent $plan.journal_path
    if ($plan.execution_mode -ne 'plan' -or $planJournal.execution_mode -ne 'plan' -or $planJournal.status -ne 'completed' -or
        $planJournal.unknown_external_outcome -ne $false -or -not $planJournal.child_pid -or $null -ne $plan.backup_path -or
        $null -ne $plan.manifest_path -or (Test-Path -LiteralPath (Join-Path $planDir 'snapshot')) -or
        (Test-Path -LiteralPath (Join-Path $planDir 'manifest.json'))) { throw 'Completed plan did not preserve journal-only history.' }

    $env:CUX_SUPERVISOR_TEST_ACTION = 'FAILED'
    $failedPlan = $null
    try { & $WrapperPath @call -Prompt 'Supervisor terminal plan failure.' | Out-Null }
    catch { $failedPlan = $_.Exception.Message | ConvertFrom-Json }
    if ($failedPlan.error_code -ne 'unsuccessful_status') { throw 'Terminal plan failure was not reported.' }

    $planHash = (Get-FileHash -LiteralPath $plan.journal_path).Hash
    $failedExecute = $null
    try { & $WrapperPath @call -Prompt 'Supervisor rollback with plan history.' -ExecuteChanges | Out-Null }
    catch { $failedExecute = $_.Exception.Message | ConvertFrom-Json }
    if ($failedExecute.error_code -ne 'unsuccessful_status' -or $null -eq $failedExecute.backup_path -or
        (Get-FileHash -LiteralPath $plan.journal_path).Hash -ne $planHash -or
        -not (Test-Path -LiteralPath (Join-Path $failedExecute.backup_path 'manifest.json') -PathType Leaf)) {
        throw 'Execute failure discarded provider history inside .cux.'
    }
    $env:CUX_SUPERVISOR_TEST_ACTION = $null

    $normal = & $WrapperPath @call -Prompt 'Supervisor normal test.' -ExecuteChanges | ConvertFrom-Json
    $journal = Get-Content -LiteralPath $normal.journal_path -Raw | ConvertFrom-Json
    foreach ($field in @('owner_pid','owner_start_time_utc','child_pid','child_start_time_utc','heartbeat_utc','lease_expires_utc')) {
        if (-not $journal.PSObject.Properties[$field]) { throw "Missing supervisor journal field: $field" }
    }
    if ($journal.status -ne 'completed') { throw 'Normal managed execution did not complete.' }

    $legacyExecutions = Join-Path $SupervisorHome 'cux-v3-backups/antigravity-executions'
    New-Item -ItemType Directory -Path $legacyExecutions | Out-Null
    $legacyBlocked = $false
    try { & $WrapperPath @call -Prompt 'Supervisor legacy history.' -ExecuteChanges | Out-Null }
    catch { $legacyBlocked = $_.Exception.Message -like '*legacy execution history cannot be scoped*' }
    finally { [IO.Directory]::Delete($legacyExecutions) }
    if (-not $legacyBlocked) { throw 'Unscoped legacy history allowed another provider call.' }

    if ((Split-Path -Parent $planDir) -ne $executionBase) { throw 'Plan history is outside provider-executions.' }
    $failedDir = @(Get-ChildItem -LiteralPath $executionBase -Directory -Filter 'plan-*' | Where-Object FullName -ne $planDir)
    if ($failedDir.Count -ne 1) { throw 'Missing or duplicate terminal plan journal.' }
    $failedJournal = Get-Content -LiteralPath (Join-Path $failedDir[0].FullName 'journal.json') -Raw | ConvertFrom-Json
    if ($failedJournal.status -ne 'failed' -or -not $failedJournal.terminal_response_observed -or $failedJournal.unknown_external_outcome) {
        throw 'Confirmed plan failure was treated as unknown.'
    }

    # Reopen the last durable running version from the real plan, before its terminal write.
    $completedPlan = [IO.File]::ReadAllBytes($plan.journal_path)
    Copy-Item -LiteralPath ($plan.journal_path + '.bak') -Destination $plan.journal_path -Force
    $runningPlan = Get-Content -LiteralPath $plan.journal_path -Raw | ConvertFrom-Json
    if ($runningPlan.status -ne 'running' -or -not $runningPlan.unknown_external_outcome) { throw 'Running plan was not durable.' }
    $planBlocked = $false
    try { & $WrapperPath @call -Prompt 'Supervisor interrupted plan.' -ExecuteChanges | Out-Null }
    catch { $planBlocked = $_.Exception.Message -like '*unresolved or unknown outcome*' }
    $recoveredPlan = Get-Content -LiteralPath $plan.journal_path -Raw | ConvertFrom-Json
    if (-not $planBlocked -or $recoveredPlan.status -ne 'interrupted_unknown' -or -not $recoveredPlan.unknown_external_outcome -or
        $recoveredPlan.failure_code -ne 'parent_or_transport_interrupted' -or $recoveredPlan.PSObject.Properties['protected_changes_restored']) {
        throw 'Stale plan was not reconciled separately from workspace recovery.'
    }
    [IO.File]::WriteAllBytes($plan.journal_path, $completedPlan)

    $staleDir = Join-Path $executionBase 'stale-test'
    $snapshot = Join-Path $staleDir 'snapshot'
    New-Item -ItemType Directory -Path $snapshot -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $workspace 'original.txt') -Destination (Join-Path $snapshot 'original.txt') -Force
    $hash = (Get-FileHash -LiteralPath (Join-Path $workspace 'original.txt') -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = [ordered]@{schema_version=1;execution_id='stale-test';approved_workspace=$workspace;baseline_inventory=@([ordered]@{relative='original.txt';target=(Join-Path $workspace 'original.txt');sha256=$hash;size=(Get-Item -LiteralPath (Join-Path $workspace 'original.txt')).Length;is_protected=$false});excluded_volatile=@()}
    Write-Utf8 (Join-Path $staleDir 'manifest.json') (($manifest | ConvertTo-Json -Depth 10) + "`n")
    $stale = [ordered]@{schema_version=1;execution_id='stale-test';status='running';approved_workspace=$workspace;child_pid=2147483000;child_start_time_utc='2000-01-01T00:00:00.0000000Z';owner_pid=2147483001;owner_start_time_utc='2000-01-01T00:00:00.0000000Z';changes=@()}
    Write-Utf8 (Join-Path $staleDir 'journal.json') (($stale | ConvertTo-Json -Depth 10) + "`n")

    $recoveryBlocked = $false
    try { & $WrapperPath @call -Prompt 'Supervisor recovery test.' -ExecuteChanges | Out-Null }
    catch { $recoveryBlocked = $_.Exception.Message -like '*unresolved or unknown outcome*' }
    $recovered = Get-Content -LiteralPath (Join-Path $staleDir 'journal.json') -Raw | ConvertFrom-Json
    if (-not $recoveryBlocked -or $recovered.status -ne 'interrupted_unknown' -or -not $recovered.unknown_external_outcome -or $recovered.failure_code -ne 'parent_or_transport_interrupted') {
        throw 'Stale execution was not reconciled before the next provider call.'
    }
    # Keep the unresolved history intact. The timeout belongs to the second bound project.
    $env:CODEX_THREAD_ID = $TimeoutThread
    $timeoutBase = Get-TestExecutionBase
    $call.ApprovedWorkspace = Split-Path -Parent (Split-Path -Parent $timeoutBase)
    Copy-Item -LiteralPath (Join-Path $workspace 'original.txt') -Destination $call.ApprovedWorkspace
    $env:CUX_SUPERVISOR_TEST_ACTION = 'LONG_SILENT'
    $started = [DateTimeOffset]::UtcNow
    $timeoutMessage = ''
    try {
        & $WrapperPath @call -Prompt 'Supervisor timeout test.' -ExecuteChanges:($TimeoutMode -eq 'execute') | Out-Null
    } catch { $timeoutMessage = $_.Exception.Message }
    $elapsed = ([DateTimeOffset]::UtcNow - $started).TotalSeconds
    if ($timeoutMessage -notmatch 'managed_process_timeout' -or $elapsed -lt 40 -or $elapsed -gt 65) {
        throw "Parent deadline failed: elapsed=$elapsed message=$timeoutMessage"
    }
    $timeoutDirs = @(Get-ChildItem -LiteralPath $timeoutBase -Directory)
    if ($timeoutDirs.Count -ne 1) { throw 'Missing or duplicate timeout journal.' }
    $timeoutPath = Join-Path $timeoutDirs[0].FullName 'journal.json'
    $timeoutJournal = Get-Content -LiteralPath $timeoutPath -Raw | ConvertFrom-Json
    if ($timeoutJournal.execution_mode -ne $TimeoutMode -or $timeoutJournal.status -ne 'interrupted_unknown' -or
        -not $timeoutJournal.unknown_external_outcome -or $timeoutJournal.failure_code -ne 'managed_process_timeout') {
        throw 'Timed-out execution did not preserve the unknown outcome.'
    }
    $env:CUX_SUPERVISOR_TEST_ACTION = $null
    $timeoutHash = (Get-FileHash -LiteralPath $timeoutPath).Hash
    foreach ($mode in @('plan','execute')) {
        $nextBlocked = $false
        try { & $WrapperPath @call -Prompt 'Supervisor next call.' -ExecuteChanges:($mode -eq 'execute') | Out-Null }
        catch { $nextBlocked = $_.Exception.Message -like '*unresolved or unknown outcome*' }
        if (-not $nextBlocked -or (Get-FileHash -LiteralPath $timeoutPath).Hash -ne $timeoutHash) {
            throw "Unknown $TimeoutMode outcome was lost or failed to block $mode."
        }
    }

    [ordered]@{
        status = 'PASS'
        normal_identity_and_lease = $true
        plan_completion = $true
        terminal_failure = $true
        rollback_preserved_history = $true
        stale_plan_recovery = $true
        stale_recovery = $true
        parent_timeout = $true
        timeout_mode = $TimeoutMode
        blocked_both_modes = $true
        timeout_seconds = [math]::Round($elapsed,2)
    } | ConvertTo-Json -Compress
} finally {
    $env:CODEX_HOME = $savedHome
    $env:CODEX_THREAD_ID = $savedThread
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
        if (Test-Path -LiteralPath $testRoot) { throw 'Supervisor test root cleanup failed.' }
    }
}

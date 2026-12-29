[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$testRoot = [IO.Path]::GetFullPath($env:CUX_PROVIDER_TEST_ROOT).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
$testUserHome = [IO.Path]::GetFullPath([Environment]::GetFolderPath('UserProfile'))
$codexHome = [IO.Path]::GetFullPath($env:CODEX_HOME)
if (-not $testUserHome.StartsWith($testRoot, [StringComparison]::Ordinal) -or -not $codexHome.StartsWith($testRoot, [StringComparison]::Ordinal)) { throw 'Test requires isolated HOME and CODEX_HOME.' }
$modulePath = Join-Path (Join-Path $PSScriptRoot '..') 'cux-v3/tools/Cux.ProviderScheduler.psm1'
$machineTool = Join-Path (Split-Path $modulePath -Parent) 'cux_handoff_machine.py'
$pythonName = if ($IsWindows) { 'python' } else { 'python3' }
$machineRoot = @(& $pythonName -I -B $machineTool root)
if ($LASTEXITCODE -ne 0 -or $machineRoot.Count -ne 1 -or -not ([IO.Path]::GetFullPath($machineRoot[0]) + [IO.Path]::DirectorySeparatorChar).StartsWith($testRoot, [StringComparison]::Ordinal)) { throw 'Test requires an isolated, verified machine root and real project binding.' }
if ([string]::IsNullOrWhiteSpace($env:CUX_PROVIDER_TEST_SECOND_THREAD_ID)) { throw 'Test requires a second real bound test project.' }
$oldExtra = $env:CUX_PROVIDER_LEGACY_HOMES
$originalThread = $env:CODEX_THREAD_ID
$legacyRoot = Join-Path $codexHome 'cux-v3-local/provider-scheduler'
$job = $null
$jobSecond = $null
function Assert-True([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
function Expect-Failure([scriptblock]$Action, [string]$Message) {
    $failed = $false
    try { & $Action | Out-Null } catch { $failed = $true }
    Assert-True $failed $Message
}
function Write-Hold([string]$Provider, [string]$Until) {
    $record = [ordered]@{ schema_version=1; provider=$Provider; reason_code='quota_exhausted'; source='user_reported'; recorded_at_utc='2026-01-01T00:00:00Z'; resume_after_utc=$Until }
    [IO.File]::WriteAllText((Join-Path $legacyRoot ('provider-hold--' + $Provider + '.json')), (($record | ConvertTo-Json -Compress) + "`n"))
}
try {
    $env:CUX_PROVIDER_LEGACY_HOMES = '[]'
    New-Item -ItemType Directory -Path (Join-Path $legacyRoot 'legacy--pool/leases') -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $legacyRoot 'legacy--pool/leases/active.json'), '{}')
    $future = [DateTimeOffset]::UtcNow.AddHours(1).ToString('o')
    Write-Hold 'indefinite' $null
    Write-Hold 'timed' $future
    Write-Hold 'probe' '2020-01-01T00:00:00Z'
    Import-Module $modulePath -Force
    Expect-Failure { Get-CuxProviderSchedulerStatus } 'Unconfirmed transition allowed status.'
    Expect-Failure { Confirm-CuxProviderTransition -OldWritersStopped -OldVersionDisabled -LocalUnsynchronized -LegacyHomesComplete } 'Transition allowed an old owner.'
    Remove-Item -LiteralPath (Join-Path $legacyRoot 'legacy--pool/leases/active.json') -Force
    if ($IsLinux) {
        $legacyLink = Join-Path $legacyRoot 'linked-directory'
        New-Item -ItemType SymbolicLink -Path $legacyLink -Target $testRoot | Out-Null
        Expect-Failure { Confirm-CuxProviderTransition -OldWritersStopped -OldVersionDisabled -LocalUnsynchronized -LegacyHomesComplete } 'Legacy nested link was accepted.'
        Remove-Item -LiteralPath $legacyLink -Force
    }
    Expect-Failure { Confirm-CuxProviderTransition -OldWritersStopped -OldVersionDisabled -LocalUnsynchronized } 'Transition accepted incomplete operator confirmation.'
    $null = Confirm-CuxProviderTransition -OldWritersStopped -OldVersionDisabled -LocalUnsynchronized -LegacyHomesComplete
    $indefinite = Get-CuxProviderHold -Provider 'indefinite'
    $timed = Get-CuxProviderHold -Provider 'timed'
    Assert-True ($indefinite.active -and -not $indefinite.resume_after_utc) 'Indefinite hold was not transferred.'
    Assert-True ($timed.active -and ([DateTimeOffset]$timed.resume_after_utc -eq [DateTimeOffset]$future)) 'Timed hold or exact reset was lost.'
    $schedulerRoot = Join-Path $machineRoot[0] 'provider-scheduler'
    $transferred = Join-Path $schedulerRoot 'provider-hold--indefinite.json'
    $holdBytes = [IO.File]::ReadAllBytes($transferred)
    Remove-Item -LiteralPath $transferred -Force
    Expect-Failure { Get-CuxProviderHold -Provider 'indefinite' } 'Missing transferred hold did not block.'
    [IO.File]::WriteAllBytes($transferred, $holdBytes)
    Expect-Failure { Enter-CuxProviderLease -Provider 'indefinite' -ModelClass 'test' -WaitTimeoutSeconds 1 } 'Indefinite hold did not block.'
    Expect-Failure { Clear-CuxProviderHold -Provider 'indefinite' } 'Clear did not require confirmation.'
    $null = Clear-CuxProviderHold -Provider 'indefinite' -Confirmed
    [IO.File]::WriteAllBytes($transferred, $holdBytes)
    Expect-Failure { Get-CuxProviderHold -Provider 'indefinite' } 'Restored hold after explicit clear did not block.'
    Remove-Item -LiteralPath $transferred -Force
    $null = Set-CuxProviderHold -Provider 'indefinite' -Source user_reported
    $holdBytes = [IO.File]::ReadAllBytes($transferred)
    Remove-Item -LiteralPath $transferred -Force
    Expect-Failure { Get-CuxProviderHold -Provider 'indefinite' } 'Missing replacement hold did not block.'
    [IO.File]::WriteAllBytes($transferred, $holdBytes)
    if ($IsLinux) {
        $queueLink = Join-Path $schedulerRoot 'queue'
        New-Item -ItemType SymbolicLink -Path $queueLink -Target $legacyRoot | Out-Null
        Expect-Failure { Get-CuxProviderSchedulerStatus } 'Nested scheduler link was accepted.'
        Remove-Item -LiteralPath $queueLink -Force
    }
    $oldHold = Join-Path $legacyRoot 'provider-hold--timed.json'
    $original = [IO.File]::ReadAllBytes($oldHold)
    [IO.File]::WriteAllText($oldHold, '{}')
    Expect-Failure { Get-CuxProviderHold -Provider 'timed' } 'Changed legacy state did not block.'
    [IO.File]::WriteAllBytes($oldHold, $original)
    $probe = Enter-CuxProviderLease -Provider 'probe' -ModelClass 'test' -WaitTimeoutSeconds 5
    Assert-True $probe.is_probe 'Expired hold did not issue a control lease.'
    Assert-True (Get-CuxProviderHold -Provider 'probe').active 'A second control call was not blocked.'
    Exit-CuxProviderLease -Lease $probe -ProbeSucceeded
    Assert-True (-not (Get-CuxProviderHold -Provider 'probe').active) 'Successful control call did not clear the hold.'
    $first = Enter-CuxProviderLease -Provider 'first' -ModelClass 'one' -WaitTimeoutSeconds 5
    Update-CuxProviderLease -Lease $first
    $env:CODEX_THREAD_ID = $env:CUX_PROVIDER_TEST_SECOND_THREAD_ID
    $job = Start-Job -ScriptBlock {
        param($ModulePath)
        Import-Module $ModulePath -Force
        $lease = Enter-CuxProviderLease -Provider 'second' -ModelClass 'other' -WaitTimeoutSeconds 25 -PollMilliseconds 100
        Exit-CuxProviderLease -Lease $lease
        'acquired'
    } -ArgumentList $modulePath
    $deadline = [DateTimeOffset]::UtcNow.AddSeconds(15)
    do { $state = Get-CuxProviderSchedulerStatus; if (@($state.pools).Count -and $state.pools[0].queued -gt 0) { break }; Start-Sleep -Milliseconds 100 } while ([DateTimeOffset]::UtcNow -lt $deadline)
    Assert-True ($job.State -eq 'Running' -and @($state.pools).Count -gt 0 -and $state.pools[0].queued -eq 1 -and $state.pools[0].active -eq 1) 'Second project did not queue behind the single owner.'
    $jobSecond = Start-Job -ScriptBlock {
        param($ModulePath)
        Import-Module $ModulePath -Force
        $lease = Enter-CuxProviderLease -Provider 'third' -ModelClass 'other' -WaitTimeoutSeconds 25 -PollMilliseconds 100
        Exit-CuxProviderLease -Lease $lease
        'acquired'
    } -ArgumentList $modulePath
    $deadline = [DateTimeOffset]::UtcNow.AddSeconds(15)
    do { $state = Get-CuxProviderSchedulerStatus; if ($state.pools[0].queued -eq 2) { break }; Start-Sleep -Milliseconds 100 } while ([DateTimeOffset]::UtcNow -lt $deadline)
    $ticketDir = Join-Path (Join-Path $machineRoot[0] 'provider-scheduler') 'queue/tickets'
    $queued = @(Get-ChildItem -LiteralPath $ticketDir -Filter '*.json' -File | Sort-Object Name | ForEach-Object { (Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json).provider })
    Assert-True ($queued.Count -eq 2 -and $queued[0] -eq 'second' -and $queued[1] -eq 'third') 'Concurrent tickets are not FIFO.'
    $env:CODEX_THREAD_ID = $originalThread
    Exit-CuxProviderLease -Lease $first
    $null = Wait-Job -Job $job -Timeout 25
    Assert-True ((Receive-Job -Job $job) -eq 'acquired') 'Second project did not acquire after release.'
    $null = Wait-Job -Job $jobSecond -Timeout 25
    Assert-True ((Receive-Job -Job $jobSecond) -eq 'acquired') 'Later queued request did not acquire after release.'
    Expect-Failure { Enter-CuxProviderLease -Provider 'other' -ModelClass 'two' -Capacity 2 -WaitTimeoutSeconds 1 } 'Capacity greater than one was accepted.'
    $unknown = Enter-CuxProviderLease -Provider 'unknown' -ModelClass 'one' -WaitTimeoutSeconds 5
    [IO.File]::WriteAllText($unknown.lease_path, '{')
    [IO.File]::SetLastWriteTimeUtc($unknown.lease_path, [DateTime]::UtcNow.AddMinutes(-11))
    Expect-Failure { Get-CuxProviderSchedulerStatus } 'Unreadable lease did not block.'
    Assert-True (Test-Path -LiteralPath $unknown.lease_path) 'Unreadable lease was removed.'
    Remove-Item -LiteralPath $unknown.lease_path -Force
    if ($IsLinux) {
        $live = Enter-CuxProviderLease -Provider 'identity' -ModelClass 'one' -WaitTimeoutSeconds 5
        $record = Get-Content -LiteralPath $live.lease_path -Raw | ConvertFrom-Json
        $stat = [IO.File]::ReadAllText("/proc/$PID/stat")
        $ticks = ($stat.Substring($stat.LastIndexOf(')') + 1).Trim() -split '\s+')[19]
        Assert-True ($record.owner_start_ticks -eq $ticks) 'Linux owner start ticks do not match.'
        $record.PSObject.Properties.Remove('owner_start_ticks')
        $record.PSObject.Properties.Remove('owner_boot_id')
        $record.owner_start_time_utc = [DateTimeOffset]::UtcNow.AddSeconds(-1).ToString('o')
        [IO.File]::WriteAllText($live.lease_path, ($record | ConvertTo-Json -Compress))
        $null = Get-CuxProviderSchedulerStatus
        Assert-True (Test-Path -LiteralPath $live.lease_path) 'Live legacy identity was removed.'
        Exit-CuxProviderLease -Lease $live
        $reused = Enter-CuxProviderLease -Provider 'identity' -ModelClass 'one' -WaitTimeoutSeconds 5
        $record = Get-Content -LiteralPath $reused.lease_path -Raw | ConvertFrom-Json
        $record.owner_start_ticks = '0'
        [IO.File]::WriteAllText($reused.lease_path, ($record | ConvertTo-Json -Compress))
        $null = Get-CuxProviderSchedulerStatus
        Assert-True (-not (Test-Path -LiteralPath $reused.lease_path)) 'Reused PID retained a stale lease.'
    }
    $staleJob = Start-Job -ScriptBlock { param($ModulePath) Import-Module $ModulePath -Force; Enter-CuxProviderLease -Provider 'stale' -ModelClass 'one' -WaitTimeoutSeconds 5 | ConvertTo-Json -Compress } -ArgumentList $modulePath
    try { $null = Wait-Job -Job $staleJob -Timeout 10; $null = Receive-Job -Job $staleJob } finally { Remove-Job -Job $staleJob -Force -ErrorAction SilentlyContinue }
    $recovered = Enter-CuxProviderLease -Provider 'stale' -ModelClass 'one' -WaitTimeoutSeconds 5
    Assert-True ($null -ne $recovered) 'Lease of an exited owner was not recovered.'
    Exit-CuxProviderLease -Lease $recovered
    [ordered]@{status='PASS';transition=$true;holds=$true;probe=$true;two_projects=$true;unknown_state=$true} | ConvertTo-Json -Compress
} finally {
    $env:CODEX_THREAD_ID = $originalThread
    $env:CUX_PROVIDER_LEGACY_HOMES = $oldExtra
    if ($null -ne $job) { Stop-Job -Job $job -ErrorAction SilentlyContinue; Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    if ($null -ne $jobSecond) { Stop-Job -Job $jobSecond -ErrorAction SilentlyContinue; Remove-Job -Job $jobSecond -Force -ErrorAction SilentlyContinue }
}

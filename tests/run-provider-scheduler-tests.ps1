[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$modulePath = Join-Path $projectRoot 'cux-v3\tools\Cux.ProviderScheduler.psm1'
$originalCodexHome = $env:CODEX_HOME
$testHome = Join-Path ([IO.Path]::GetTempPath()) ('cux-provider-scheduler-test-' + [Guid]::NewGuid().ToString('N'))
$env:CODEX_HOME = $testHome
New-Item -ItemType Directory -Path $testHome -Force | Out-Null
Import-Module $modulePath -Force

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
}

try {
    $hold = Set-CuxProviderHold -Provider 'antigravity' -Source 'user_reported'
    Assert-True $hold.active 'Indefinite quota hold was not active.'
    $blocked = $false
    try { $null = Enter-CuxProviderLease -Provider 'antigravity' -ModelClass 'inference' -WaitTimeoutSeconds 1 } catch { $blocked = $_.Exception.Message -match 'paused_provider_quota' }
    Assert-True $blocked 'Quota hold did not block Antigravity before acquiring a lease.'
    $otherProvider = Enter-CuxProviderLease -Provider 'gemini-vertex' -ModelClass 'flash' -WaitTimeoutSeconds 2
    Exit-CuxProviderLease -Lease $otherProvider
    $futureReset = [DateTimeOffset]::UtcNow.AddSeconds(2).ToString('o')
    $hold = Set-CuxProviderHold -Provider 'antigravity' -Source 'provider_response' -ResumeAfterUtc $futureReset
    Assert-True ($hold.active -and $hold.resume_after_utc) 'Timed hold was not persisted.'
    Start-Sleep -Seconds 3
    Assert-True (-not (Get-CuxProviderHold -Provider 'antigravity').active) 'Timed hold did not expire.'
    $null = Clear-CuxProviderHold -Provider 'antigravity' -Confirmed

    $mainLease = Enter-CuxProviderLease -Provider 'antigravity' -ModelClass 'inference' -Capacity 1 -WaitTimeoutSeconds 5
    $job = Start-Job -ScriptBlock {
        param($ModulePath, $TestHome)
        $env:CODEX_HOME = $TestHome
        Import-Module $ModulePath -Force
        $started = [DateTimeOffset]::UtcNow
        $lease = Enter-CuxProviderLease -Provider 'antigravity' -ModelClass 'inference' -Capacity 1 -WaitTimeoutSeconds 25 -PollMilliseconds 100
        $waitMs = [int]([DateTimeOffset]::UtcNow - $started).TotalMilliseconds
        Exit-CuxProviderLease -Lease $lease
        $waitMs
    } -ArgumentList $modulePath,$testHome
    $queuedSeen = $false
    $queueDeadline = [DateTimeOffset]::UtcNow.AddSeconds(20)
    while ([DateTimeOffset]::UtcNow -lt $queueDeadline -and -not $queuedSeen) {
        $schedulerState = Get-CuxProviderSchedulerStatus
        $agyPool = @($schedulerState.pools | Where-Object pool -eq 'antigravity--inference')[0]
        $queuedSeen = $null -ne $agyPool -and [int]$agyPool.queued -ge 1
        if (-not $queuedSeen) { Start-Sleep -Milliseconds 100 }
    }
    Assert-True $queuedSeen 'Second Antigravity request never entered the queue.'
    Assert-True ($job.State -eq 'Running') 'Capacity=1 did not block the second Antigravity request.'
    Exit-CuxProviderLease -Lease $mainLease
    $null = Wait-Job -Job $job -Timeout 25
    $waitMs = [int](Receive-Job -Job $job)
    Assert-True ($waitMs -ge 0) 'Queued Antigravity request did not complete after release.'
    Remove-Job -Job $job -Force

    $aiLease = Enter-CuxProviderLease -Provider 'gemini-ai-studio' -ModelClass 'pro' -Capacity 1 -WaitTimeoutSeconds 5
    $vertexLease = Enter-CuxProviderLease -Provider 'gemini-vertex' -ModelClass 'pro' -Capacity 1 -WaitTimeoutSeconds 5
    Assert-True ($null -ne $vertexLease) 'AI Studio and Vertex pools were not independent.'
    Exit-CuxProviderLease -Lease $vertexLease
    Exit-CuxProviderLease -Lease $aiLease

    $flash1 = Enter-CuxProviderLease -Provider 'gemini-ai-studio' -ModelClass 'flash' -Capacity 2 -WaitTimeoutSeconds 5
    $flash2 = Enter-CuxProviderLease -Provider 'gemini-ai-studio' -ModelClass 'flash' -Capacity 2 -WaitTimeoutSeconds 5
    $status = Get-CuxProviderSchedulerStatus
    $flashPool = @($status.pools | Where-Object pool -eq 'gemini-ai-studio--flash')[0]
    Assert-True ($flashPool.active -eq 2) 'Flash pool did not allow exactly two active leases.'
    Exit-CuxProviderLease -Lease $flash2
    Exit-CuxProviderLease -Lease $flash1

    $staleJob = Start-Job -ScriptBlock {
        param($ModulePath, $TestHome)
        $env:CODEX_HOME = $TestHome
        Import-Module $ModulePath -Force
        Enter-CuxProviderLease -Provider 'stale-test' -ModelClass 'one' -Capacity 1 -WaitTimeoutSeconds 5 | ConvertTo-Json -Compress
    } -ArgumentList $modulePath,$testHome
    $null = Wait-Job -Job $staleJob -Timeout 10
    $null = Receive-Job -Job $staleJob
    Remove-Job -Job $staleJob -Force
    $recovered = Enter-CuxProviderLease -Provider 'stale-test' -ModelClass 'one' -Capacity 1 -WaitTimeoutSeconds 5
    Assert-True ($null -ne $recovered) 'Stale lease was not recovered after its owner exited.'
    Exit-CuxProviderLease -Lease $recovered

    [ordered]@{ status='PASS'; quota_hold=$true; timed_reset=$true; mutual_exclusion=$true; separate_provider_pools=$true; flash_capacity=2; stale_recovery=$true } | ConvertTo-Json -Compress
} finally {
    $env:CODEX_HOME = $originalCodexHome
    if (Test-Path -LiteralPath $testHome -PathType Container) { Remove-Item -LiteralPath $testHome -Recurse -Force }
}

[CmdletBinding(DefaultParameterSetName='Status')]
param(
    [Parameter(Mandatory=$true)][ValidateSet('Acquire','Heartbeat','Release','Status')][string]$Action,
    [string]$Provider,
    [string]$ModelClass,
    [ValidateRange(1,16)][int]$Capacity = 1,
    [ValidateRange(1,7200)][int]$WaitTimeoutSeconds = 1800,
    [int]$OwnerPid,
    [string]$OwnerStartTimeUtc,
    [string]$LeaseId,
    [string]$LeasePath,
    [switch]$ProbeSucceeded
)

Import-Module (Join-Path $PSScriptRoot 'Cux.ProviderScheduler.psm1') -Force

switch ($Action) {
    'Acquire' {
        if ([string]::IsNullOrWhiteSpace($Provider) -or [string]::IsNullOrWhiteSpace($ModelClass)) { throw 'Provider and ModelClass are required.' }
        if ($OwnerPid -le 0) { throw 'OwnerPid is required.' }
        if ([string]::IsNullOrWhiteSpace($OwnerStartTimeUtc)) {
            $OwnerStartTimeUtc = [Diagnostics.Process]::GetProcessById($OwnerPid).StartTime.ToUniversalTime().ToString('o')
        }
        Enter-CuxProviderLease -Provider $Provider -ModelClass $ModelClass -Capacity $Capacity -WaitTimeoutSeconds $WaitTimeoutSeconds -OwnerPid $OwnerPid -OwnerStartTimeUtc $OwnerStartTimeUtc | ConvertTo-Json -Compress
    }
    'Heartbeat' {
        if ([string]::IsNullOrWhiteSpace($LeaseId) -or [string]::IsNullOrWhiteSpace($LeasePath) -or $OwnerPid -le 0) { throw 'LeaseId, LeasePath and OwnerPid are required.' }
        $lease = [pscustomobject]@{ lease_id=$LeaseId; lease_path=$LeasePath; owner_pid=$OwnerPid }
        Update-CuxProviderLease -Lease $lease
        '{"status":"ok"}'
    }
    'Release' {
        if ([string]::IsNullOrWhiteSpace($LeaseId) -or [string]::IsNullOrWhiteSpace($LeasePath) -or $OwnerPid -le 0) { throw 'LeaseId, LeasePath and OwnerPid are required.' }
        $lease = [pscustomobject]@{ lease_id=$LeaseId; lease_path=$LeasePath; owner_pid=$OwnerPid }
        Exit-CuxProviderLease -Lease $lease -ProbeSucceeded:$ProbeSucceeded
        '{"status":"released"}'
    }
    'Status' { Get-CuxProviderSchedulerStatus | ConvertTo-Json -Depth 5 -Compress }
}

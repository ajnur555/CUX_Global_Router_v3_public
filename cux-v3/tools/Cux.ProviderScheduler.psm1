Set-StrictMode -Version Latest

function Get-CuxSchedulerRoot {
    $userRoot = [Environment]::GetFolderPath('UserProfile')
    $codexHome = if ([string]::IsNullOrWhiteSpace($env:CODEX_HOME)) {
        Join-Path $userRoot '.codex'
    } else {
        [IO.Path]::GetFullPath($env:CODEX_HOME)
    }
    Join-Path $codexHome 'cux-v3-local\provider-scheduler'
}

function ConvertTo-CuxSafeSegment {
    param([Parameter(Mandatory=$true)][string]$Value)
    $normalized = $Value.Trim().ToLowerInvariant() -replace '[^a-z0-9._-]', '-'
    if ([string]::IsNullOrWhiteSpace($normalized)) { throw 'Provider scheduler segment cannot be empty.' }
    if ($normalized.Length -gt 80) { $normalized = $normalized.Substring(0, 80) }
    $normalized
}

function Write-CuxSchedulerJson {
    param([Parameter(Mandatory=$true)][string]$Path, [Parameter(Mandatory=$true)]$Value)
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $temp = $Path + '.tmp.' + [Guid]::NewGuid().ToString('N')
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes((($Value | ConvertTo-Json -Depth 8 -Compress) + "`n"))
    $stream = [IO.FileStream]::new($temp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
    try {
        if ([IO.File]::Exists($Path)) {
            [IO.File]::Move($temp, $Path, $true)
        } else {
            [IO.File]::Move($temp, $Path)
        }
    } finally {
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
}

function Use-CuxSchedulerLock {
    param(
        [Parameter(Mandatory=$true)][scriptblock]$Action,
        [int]$TimeoutMilliseconds = 10000
    )
    $root = Get-CuxSchedulerRoot
    if (-not (Test-Path -LiteralPath $root -PathType Container)) {
        New-Item -ItemType Directory -Path $root -Force | Out-Null
    }
    $lockPath = Join-Path $root 'scheduler.lock'
    $deadline = [DateTimeOffset]::UtcNow.AddMilliseconds($TimeoutMilliseconds)
    $stream = $null
    while ($null -eq $stream) {
        try {
            $stream = [IO.FileStream]::new($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        } catch [IO.IOException] {
            if ([DateTimeOffset]::UtcNow -ge $deadline) { throw 'CUX provider scheduler lock timeout.' }
            Start-Sleep -Milliseconds 50
        }
    }
    try { return (& $Action) } finally { $stream.Dispose() }
}

function Test-CuxSchedulerLinux {
    [bool](Get-Variable -Name IsLinux -ValueOnly -ErrorAction SilentlyContinue)
}

function Get-CuxLinuxMissingOwnerState {
    param([int]$OwnerPid)
    # A restricted /proc may hide a live process. Check PID existence before removal.
    try {
        $process = [Diagnostics.Process]::GetProcessById($OwnerPid)
        $process.Dispose()
        return [pscustomobject]@{ state = 'unknown'; start_ticks = $null; boot_id = $null }
    } catch [ArgumentException] {
        return [pscustomobject]@{ state = 'dead'; start_ticks = $null; boot_id = $null }
    } catch {
        return [pscustomobject]@{ state = 'unknown'; start_ticks = $null; boot_id = $null }
    }
}

function Get-CuxLinuxSchedulerOwner {
    param([Parameter(Mandatory=$true)][int]$OwnerPid)
    $unknown = [pscustomobject]@{ state = 'unknown'; start_ticks = $null; boot_id = $null }
    if ($OwnerPid -le 0 -or -not [IO.Directory]::Exists('/proc/self')) { return $unknown }
    try {
        $stat = [IO.File]::ReadAllText("/proc/$OwnerPid/stat")
        # The comm field can contain spaces and closing parentheses.
        $end = $stat.LastIndexOf(')')
        if ($end -lt 0) { return $unknown }
        $fields = $stat.Substring($end + 1).Trim() -split '\s+'
        if ($fields.Count -le 19 -or $fields[19] -notmatch '^\d+$') { return $unknown }
        if ($fields[0] -in @('Z','X','x')) {
            return [pscustomobject]@{ state = 'dead'; start_ticks = $null; boot_id = $null }
        }
        $bootId = $null
        try { $bootId = [IO.File]::ReadAllText('/proc/sys/kernel/random/boot_id').Trim() } catch { }
        return [pscustomobject]@{ state = 'live'; start_ticks = $fields[19]; boot_id = $bootId }
    } catch [IO.FileNotFoundException] {
        return Get-CuxLinuxMissingOwnerState -OwnerPid $OwnerPid
    } catch [IO.DirectoryNotFoundException] {
        return Get-CuxLinuxMissingOwnerState -OwnerPid $OwnerPid
    } catch { return $unknown }
}

function Test-CuxSchedulerOwnerAlive {
    param([Parameter(Mandatory=$true)]$Record)
    if (Test-CuxSchedulerLinux) {
        $pidProperty = $Record.PSObject.Properties['owner_pid']
        if ($null -eq $pidProperty) { return $true }
        $ownerPid = 0
        if (-not [int]::TryParse([string]$pidProperty.Value, [ref]$ownerPid)) { return $true }
        $identity = Get-CuxLinuxSchedulerOwner -OwnerPid $ownerPid
        if ($identity.state -eq 'dead') { return $false }
        if ($identity.state -ne 'live') { return $true }
        $ticks = $Record.PSObject.Properties['owner_start_ticks']
        $boot = $Record.PSObject.Properties['owner_boot_id']
        if ($null -ne $boot -and $boot.Value -and $identity.boot_id -and $boot.Value -ne $identity.boot_id) { return $false }
        if ($null -ne $ticks -and $ticks.Value) { return [string]$ticks.Value -eq $identity.start_ticks }
        # Legacy records have only a rounded wall-clock start time. A live PID
        # cannot safely be rejected on that basis.
        return $true
    }
    try {
        $process = [Diagnostics.Process]::GetProcessById([int]$Record.owner_pid)
        $actual = $process.StartTime.ToUniversalTime().ToString('o')
        $expected = ([DateTimeOffset]$Record.owner_start_time_utc).UtcDateTime.ToString('o')
        return $actual -eq $expected
    } catch { return $false }
}

function Remove-CuxStaleSchedulerRecords {
    param([Parameter(Mandatory=$true)][string]$PoolDirectory)
    foreach ($kind in @('tickets','leases')) {
        $directory = Join-Path $PoolDirectory $kind
        if (-not (Test-Path -LiteralPath $directory -PathType Container)) { continue }
        foreach ($file in Get-ChildItem -LiteralPath $directory -Filter '*.json' -File -ErrorAction SilentlyContinue) {
            try {
                $record = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                if (-not (Test-CuxSchedulerOwnerAlive $record)) {
                    Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop
                }
            } catch {
                if ($file.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddMinutes(-10)) {
                    Remove-Item -LiteralPath $file.FullName -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
}

function Get-CuxProviderPoolDirectory {
    param([Parameter(Mandatory=$true)][string]$Provider, [Parameter(Mandatory=$true)][string]$ModelClass)
    $poolName = (ConvertTo-CuxSafeSegment $Provider) + '--' + (ConvertTo-CuxSafeSegment $ModelClass)
    Join-Path (Get-CuxSchedulerRoot) $poolName
}

function Get-CuxProviderHoldPath {
    param([Parameter(Mandatory=$true)][string]$Provider)
    Join-Path (Get-CuxSchedulerRoot) ('provider-hold--' + (ConvertTo-CuxSafeSegment $Provider) + '.json')
}

function Read-CuxProviderHoldUnlocked {
    param([Parameter(Mandatory=$true)][string]$Provider)
    $safeProvider = ConvertTo-CuxSafeSegment $Provider
    $path = Get-CuxProviderHoldPath -Provider $safeProvider
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return [pscustomobject]@{ provider = $safeProvider; active = $false; reason_code = $null; source = $null; resume_after_utc = $null }
    }
    try {
        $record = Get-Content -LiteralPath $path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ([int]$record.schema_version -ne 1 -or [string]$record.provider -ne $safeProvider -or
            [string]$record.reason_code -ne 'quota_exhausted' -or
            [string]$record.source -notin @('user_reported','provider_response')) {
            throw 'invalid schema'
        }
        $resumeAfter = $null
        if (-not [string]::IsNullOrWhiteSpace([string]$record.resume_after_utc)) {
            $resumeAfter = if ($record.resume_after_utc -is [datetime]) {
                ([DateTimeOffset]$record.resume_after_utc).ToUniversalTime()
            } else {
                [DateTimeOffset]::Parse([string]$record.resume_after_utc).ToUniversalTime()
            }
        }
        return [pscustomobject]@{
            provider = $safeProvider
            active = ($null -eq $resumeAfter -or [DateTimeOffset]::UtcNow -lt $resumeAfter)
            reason_code = [string]$record.reason_code
            source = [string]$record.source
            recorded_at_utc = [string]$record.recorded_at_utc
            resume_after_utc = if ($null -eq $resumeAfter) { $null } else { $resumeAfter.ToString('o') }
        }
    } catch {
        throw "CUX provider hold state is unreadable or invalid for provider=$safeProvider; refusing provider use. Cause: $($_.Exception.Message)"
    }
}

function Get-CuxProviderHold {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Provider)
    Use-CuxSchedulerLock { Read-CuxProviderHoldUnlocked -Provider $Provider }
}

function Set-CuxProviderHold {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Provider,
        [Parameter(Mandatory=$true)][ValidateSet('user_reported','provider_response')][string]$Source,
        [string]$ResumeAfterUtc
    )
    $safeProvider = ConvertTo-CuxSafeSegment $Provider
    $resume = $null
    if (-not [string]::IsNullOrWhiteSpace($ResumeAfterUtc)) {
        $resume = [DateTimeOffset]::Parse($ResumeAfterUtc).ToUniversalTime()
        if ($resume -le [DateTimeOffset]::UtcNow) { throw 'Provider quota reset time must be in the future.' }
    }
    Use-CuxSchedulerLock {
        $record = [ordered]@{
            schema_version = 1
            provider = $safeProvider
            reason_code = 'quota_exhausted'
            source = $Source
            recorded_at_utc = [DateTimeOffset]::UtcNow.ToString('o')
            resume_after_utc = if ($null -eq $resume) { $null } else { $resume.ToString('o') }
        }
        Write-CuxSchedulerJson -Path (Get-CuxProviderHoldPath -Provider $safeProvider) -Value $record
        Read-CuxProviderHoldUnlocked -Provider $safeProvider
    }
}

function Clear-CuxProviderHold {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Provider, [switch]$Confirmed)
    if (-not $Confirmed) { throw 'Explicit confirmation is required to clear a provider hold.' }
    $safeProvider = ConvertTo-CuxSafeSegment $Provider
    Use-CuxSchedulerLock {
        $path = Get-CuxProviderHoldPath -Provider $safeProvider
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
        Read-CuxProviderHoldUnlocked -Provider $safeProvider
    }
}

function Enter-CuxProviderLease {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Provider,
        [Parameter(Mandatory=$true)][string]$ModelClass,
        [ValidateRange(1,16)][int]$Capacity = 1,
        [ValidateRange(1,7200)][int]$WaitTimeoutSeconds = 1800,
        [ValidateRange(100,5000)][int]$PollMilliseconds = 500,
        [int]$OwnerPid = $PID,
        [string]$OwnerStartTimeUtc = ([Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().ToString('o')),
        [string]$LegacyProcessName
    )
    $providerHold = Get-CuxProviderHold -Provider $Provider
    if ($providerHold.active) {
        throw "CUX provider hold: paused_provider_quota provider=$($providerHold.provider) resume_after_utc=$($providerHold.resume_after_utc)."
    }
    $pool = Get-CuxProviderPoolDirectory -Provider $Provider -ModelClass $ModelClass
    $tickets = Join-Path $pool 'tickets'
    $leases = Join-Path $pool 'leases'
    New-Item -ItemType Directory -Path $tickets -Force | Out-Null
    New-Item -ItemType Directory -Path $leases -Force | Out-Null

    $ticketId = [DateTimeOffset]::UtcNow.ToString('yyyyMMddHHmmssfffffff') + '-' + [Guid]::NewGuid().ToString('N')
    $ticketPath = Join-Path $tickets ($ticketId + '.json')
    $requestedAt = [DateTimeOffset]::UtcNow
    $record = [ordered]@{
        schema_version = 1; ticket_id = $ticketId
        provider = (ConvertTo-CuxSafeSegment $Provider); model_class = (ConvertTo-CuxSafeSegment $ModelClass)
        requested_at_utc = $requestedAt.ToString('o'); owner_pid = $OwnerPid
        owner_start_time_utc = ([DateTimeOffset]::Parse($OwnerStartTimeUtc)).UtcDateTime.ToString('o')
    }
    if (Test-CuxSchedulerLinux) {
        $identity = Get-CuxLinuxSchedulerOwner -OwnerPid $OwnerPid
        if ($identity.state -ne 'live') { throw 'CUX provider scheduler cannot identify the Linux owner process.' }
        $record['owner_start_ticks'] = $identity.start_ticks
        $record['owner_boot_id'] = $identity.boot_id
    }
    Use-CuxSchedulerLock { Write-CuxSchedulerJson -Path $ticketPath -Value $record }
    $deadline = $requestedAt.AddSeconds($WaitTimeoutSeconds)
    try {
        while ([DateTimeOffset]::UtcNow -lt $deadline) {
            $lease = Use-CuxSchedulerLock {
                $providerHold = Read-CuxProviderHoldUnlocked -Provider $Provider
                if ($providerHold.active) {
                    throw "CUX provider hold: paused_provider_quota provider=$($providerHold.provider) resume_after_utc=$($providerHold.resume_after_utc)."
                }
                Remove-CuxStaleSchedulerRecords -PoolDirectory $pool
                $ticketFiles = @(Get-ChildItem -LiteralPath $tickets -Filter '*.json' -File -ErrorAction SilentlyContinue | Sort-Object Name)
                $activeLeases = @(Get-ChildItem -LiteralPath $leases -Filter '*.json' -File -ErrorAction SilentlyContinue)
                $position = -1
                for ($i = 0; $i -lt $ticketFiles.Count; $i++) {
                    if ($ticketFiles[$i].FullName -eq $ticketPath) { $position = $i; break }
                }
                $legacyBusy = $false
                if (-not [string]::IsNullOrWhiteSpace($LegacyProcessName) -and $activeLeases.Count -eq 0) {
                    $legacyBusy = @(Get-Process -Name $LegacyProcessName -ErrorAction SilentlyContinue).Count -gt 0
                }
                if ($position -ge 0 -and $position -lt $Capacity -and $activeLeases.Count -lt $Capacity -and -not $legacyBusy) {
                    $leaseId = [Guid]::NewGuid().ToString('N')
                    $now = [DateTimeOffset]::UtcNow
                    $leasePath = Join-Path $leases ($leaseId + '.json')
                    $leaseRecord = [ordered]@{
                        schema_version = 1; lease_id = $leaseId
                        provider = $record.provider; model_class = $record.model_class
                        capacity = $Capacity; acquired_at_utc = $now.ToString('o'); heartbeat_utc = $now.ToString('o')
                        owner_pid = $OwnerPid; owner_start_time_utc = $record.owner_start_time_utc
                    }
                    if (Test-CuxSchedulerLinux) {
                        $leaseRecord['owner_start_ticks'] = $record['owner_start_ticks']
                        $leaseRecord['owner_boot_id'] = $record['owner_boot_id']
                    }
                    Write-CuxSchedulerJson -Path $leasePath -Value $leaseRecord
                    Remove-Item -LiteralPath $ticketPath -Force -ErrorAction SilentlyContinue
                    return [pscustomobject]@{
                        lease_id = $leaseId; lease_path = $leasePath; provider = $record.provider
                        model_class = $record.model_class; capacity = $Capacity
                        acquired_at_utc = $now.ToString('o')
                        wait_ms = [int][Math]::Round(($now - $requestedAt).TotalMilliseconds)
                        owner_pid = $OwnerPid; owner_start_time_utc = $record.owner_start_time_utc
                    }
                }
            }
            if ($null -ne $lease) { return $lease }
            Start-Sleep -Milliseconds $PollMilliseconds
        }
        throw "CUX provider queue timeout: paused_provider_overload provider=$($record.provider) class=$($record.model_class)."
    } finally {
        if ($null -eq $lease -and (Test-Path -LiteralPath $ticketPath -PathType Leaf)) {
            Use-CuxSchedulerLock { Remove-Item -LiteralPath $ticketPath -Force -ErrorAction SilentlyContinue }
        }
    }
}

function Update-CuxProviderLease {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Lease)
    Use-CuxSchedulerLock {
        if (-not (Test-Path -LiteralPath $Lease.lease_path -PathType Leaf)) { throw 'CUX provider lease is missing.' }
        $record = Get-Content -LiteralPath $Lease.lease_path -Raw | ConvertFrom-Json
        if ([string]$record.lease_id -ne [string]$Lease.lease_id) { throw 'CUX provider lease identity mismatch.' }
        if ([int]$record.owner_pid -ne [int]$Lease.owner_pid) { throw 'CUX provider lease owner mismatch.' }
        $record | Add-Member -NotePropertyName heartbeat_utc -NotePropertyValue ([DateTimeOffset]::UtcNow.ToString('o')) -Force
        Write-CuxSchedulerJson -Path $Lease.lease_path -Value $record
    }
}

function Exit-CuxProviderLease {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Lease)
    Use-CuxSchedulerLock {
        if (Test-Path -LiteralPath $Lease.lease_path -PathType Leaf) {
            $record = Get-Content -LiteralPath $Lease.lease_path -Raw | ConvertFrom-Json
            if ([string]$record.lease_id -eq [string]$Lease.lease_id -and [int]$record.owner_pid -eq [int]$Lease.owner_pid) {
                Remove-Item -LiteralPath $Lease.lease_path -Force
            }
        }
    }
}

function Get-CuxProviderSchedulerStatus {
    [CmdletBinding()]
    param()
    $root = Get-CuxSchedulerRoot
    $pools = [Collections.Generic.List[object]]::new()
    if (Test-Path -LiteralPath $root -PathType Container) {
        Use-CuxSchedulerLock {
            foreach ($pool in Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue) {
                Remove-CuxStaleSchedulerRecords -PoolDirectory $pool.FullName
                [void]$pools.Add([pscustomobject][ordered]@{
                    pool = $pool.Name
                    queued = @(Get-ChildItem -LiteralPath (Join-Path $pool.FullName 'tickets') -Filter '*.json' -File -ErrorAction SilentlyContinue).Count
                    active = @(Get-ChildItem -LiteralPath (Join-Path $pool.FullName 'leases') -Filter '*.json' -File -ErrorAction SilentlyContinue).Count
                })
            }
        }
    }
    [pscustomobject]@{ schema_version = 1; pools = @($pools) }
}

Export-ModuleMember -Function Enter-CuxProviderLease,Update-CuxProviderLease,Exit-CuxProviderLease,Get-CuxProviderSchedulerStatus,Get-CuxProviderHold,Set-CuxProviderHold,Clear-CuxProviderHold

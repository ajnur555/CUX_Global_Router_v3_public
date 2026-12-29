Set-StrictMode -Version Latest

function Get-CuxPython {
    $name = if ($IsWindows) { 'python' } else { 'python3' }
    $command = Get-Command $name -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $command.Source
}

function Get-CuxSchedulerRoot {
    $machineTool = Join-Path $PSScriptRoot 'cux_handoff_machine.py'
    $machineRoot = @(& (Get-CuxPython) -I -B $machineTool root)
    if ($LASTEXITCODE -ne 0 -or $machineRoot.Count -ne 1 -or [string]::IsNullOrWhiteSpace($machineRoot[0])) {
        throw 'CUX provider scheduler machine root is unavailable.'
    }
    Join-Path $machineRoot[0] 'provider-scheduler'
}

function Get-CuxLegacySchedulerHomes {
    $userRoot = [Environment]::GetFolderPath('UserProfile')
    $homes = @((Join-Path $userRoot '.codex'))
    if (-not [string]::IsNullOrWhiteSpace($env:CODEX_HOME)) { $homes += $env:CODEX_HOME }
    if (-not [string]::IsNullOrWhiteSpace($env:CUX_PROVIDER_LEGACY_HOMES)) {
        $extra = ConvertFrom-Json -InputObject $env:CUX_PROVIDER_LEGACY_HOMES -NoEnumerate -ErrorAction Stop
        if ($extra -isnot [array]) { throw 'Legacy homes must be a JSON array.' }
        $homes += $extra
    }
    $paths = @($homes | ForEach-Object {
        if ($_ -isnot [string] -or -not [IO.Path]::IsPathFullyQualified($_)) { throw 'Legacy home must be an absolute path.' }
        $path = [IO.Path]::GetFullPath($_).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)
        if ([string]::IsNullOrWhiteSpace($path) -or $path -eq [IO.Path]::GetPathRoot($_).TrimEnd([IO.Path]::DirectorySeparatorChar, [IO.Path]::AltDirectorySeparatorChar)) { throw 'Legacy home cannot be a filesystem root.' }
        $path
    })
    if ($IsWindows) { @($paths | Sort-Object -Unique) } else { @($paths | Sort-Object -Unique -CaseSensitive) }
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

function Get-CuxSchedulerDigest([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [Convert]::ToHexString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Assert-CuxSchedulerPath([string]$Path) {
    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        try { $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { $item = $null }
        if ($null -ne $item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'CUX scheduler path contains a link.' }
        $parent = Split-Path -Parent $current
        if (-not $parent -or $parent -eq $current) { break }
        $current = $parent
    }
}

function Assert-CuxSchedulerTree([string]$Path) {
    Assert-CuxSchedulerPath $Path
    foreach ($entry in @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop)) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'CUX scheduler tree contains a link.' }
        if ($entry.PSIsContainer) { Assert-CuxSchedulerTree $entry.FullName }
    }
}

function Get-CuxSchedulerHoldEvidence([string]$Root, $Previous) {
    $holds = @{}
    if ($null -ne $Previous) { foreach ($key in $Previous.Keys) { $holds[$key] = $null } }
    foreach ($entry in @(Get-ChildItem -LiteralPath $Root -Force -Filter 'provider-hold--*.json' -ErrorAction Stop)) {
        if ($entry.PSIsContainer -or $entry.Name -cnotmatch '^provider-hold--([a-z0-9._-]+)\.json$') { throw 'Invalid provider hold path.' }
        $holds[$Matches[1]] = Get-CuxSchedulerDigest ([IO.File]::ReadAllText($entry.FullName))
    }
    return ,$holds
}

function Assert-CuxSchedulerHoldEvidence($Expected, $Actual) {
    if ($Expected -isnot [System.Collections.IDictionary] -or $Expected.Count -ne $Actual.Count) { throw 'CUX provider hold evidence is missing or differs.' }
    foreach ($key in $Expected.Keys) {
        if (-not $Actual.ContainsKey($key) -or $Expected[$key] -cne $Actual[$key]) { throw 'CUX provider hold evidence is missing or differs.' }
    }
}

function Get-CuxProjectArtifactPath {
    param([Parameter(Mandatory=$true)][string]$Relative)
    $code = 'import sys; sys.path.insert(0,sys.argv[1]); import cux_artifacts_project as p; c=p.resolve_project_context(); print(p.project_artifact_path(c,sys.argv[2],create_parent=True))'
    $result = @(& (Get-CuxPython) -I -B -c $code $PSScriptRoot $Relative)
    if ($LASTEXITCODE -ne 0 -or $result.Count -ne 1 -or [string]::IsNullOrWhiteSpace($result[0])) { throw 'CUX project artifact path is unavailable.' }
    $result[0]
}

function Assert-CuxProviderExecutionHistory {
    param([Parameter(Mandatory=$true)][string]$Workspace, [switch]$PermitRecovery)
    foreach ($legacyHome in Get-CuxLegacySchedulerHomes) {
        $legacy = Join-Path $legacyHome 'cux-v3-backups/antigravity-executions'
        Assert-CuxSchedulerPath $legacy
        try { $null = Get-Item -LiteralPath $legacy -Force -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { continue }
        # The old flat directory has no project ownership index. Its presence is
        # not proof that the current project's history is absent or complete.
        throw 'Antigravity legacy execution history cannot be scoped to this project.'
    }
    $base = Split-Path -Parent (Get-CuxProjectArtifactPath -Relative 'provider-executions/.directory')
    Assert-CuxSchedulerTree $base
    foreach ($directory in @(Get-ChildItem -LiteralPath $base -Force -ErrorAction Stop)) {
        if (-not $directory.PSIsContainer) { throw 'Antigravity execution history is invalid.' }
        $journalPath = Join-Path $directory.FullName 'journal.json'
        try { $journal = Get-Content -LiteralPath $journalPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
        catch { throw 'Antigravity execution history is incomplete or unreadable.' }
        $isPlan = $directory.Name -clike 'plan-*'
        $mode = if ($journal.PSObject.Properties['execution_mode']) { $journal.execution_mode } else { 'execute' }
        $manifestPath = Join-Path $directory.FullName 'manifest.json'
        if ($isPlan) {
            if ($mode -cne 'plan' -or $null -ne $journal.backup_path -or (Test-Path -LiteralPath $manifestPath) -or
                (Test-Path -LiteralPath (Join-Path $directory.FullName 'snapshot')) -or $journal.unknown_external_outcome -isnot [bool]) {
                throw 'Antigravity plan history is invalid.'
            }
        } elseif ($mode -cne 'execute' -or -not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
            throw 'Antigravity execution manifest is missing.'
        }
        $status = [string]$journal.status
        $terminalFailure = $status -eq 'failed' -and $journal.PSObject.Properties['terminal_response_observed'] -and $journal.terminal_response_observed -is [bool] -and $journal.terminal_response_observed
        $recoverable = $PermitRecovery -and $status -in @('started','running','cancel_requested','interrupted_unknown')
        if ([int]$journal.schema_version -ne 1 -or [string]$journal.execution_id -cne $directory.Name -or [string]$journal.approved_workspace -ne $Workspace -or
            ($status -ne 'completed' -and -not $terminalFailure -and -not $recoverable) -or
            (-not $PermitRecovery -and $journal.PSObject.Properties['unknown_external_outcome'] -and $journal.unknown_external_outcome)) {
            throw 'Antigravity execution history has an unresolved or unknown outcome.'
        }
    }
}

function Get-CuxSchedulerIdentity {
    if ($IsWindows) { return [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    return [Environment]::UserName
}

function Get-CuxLegacySchedulerSnapshot {
    $lines = [Collections.Generic.List[string]]::new()
    $holds = @{}
    foreach ($legacyHome in Get-CuxLegacySchedulerHomes) {
        $path = Join-Path (Join-Path $legacyHome 'cux-v3-local') 'provider-scheduler'
        $lines.Add('home:' + (Get-CuxSchedulerDigest $legacyHome))
        Assert-CuxSchedulerPath $path
        try { $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { $lines.Add('absent'); continue }
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Legacy scheduler path is unsafe.' }
        $component = $item
        while ($null -ne $component) {
            if ($component.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Legacy scheduler path contains a link.' }
            $component = $component.Parent
        }
        if ($IsWindows) {
            $owner = (Get-Acl -LiteralPath $path -ErrorAction Stop).Owner
            $sid = ([Security.Principal.NTAccount]$owner).Translate([Security.Principal.SecurityIdentifier]).Value
            if ($sid -ne (Get-CuxSchedulerIdentity)) { throw 'Legacy scheduler owner differs.' }
        } else {
            & (Get-CuxPython) -I -B -c 'import os,sys; p=sys.argv[1]; sys.exit(0 if os.stat(p, follow_symlinks=False).st_uid == os.getuid() else 1)' $path
            if ($LASTEXITCODE -ne 0) { throw 'Legacy scheduler owner differs or is unknown.' }
        }
        $legacyGuard = $null
        $guardPath = Join-Path $path 'scheduler.lock'
        try {
            Assert-CuxSchedulerTree $path
            if ([IO.File]::Exists($guardPath)) {
                $legacyGuard = [IO.FileStream]::new($guardPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
            }
            foreach ($entry in @(Get-ChildItem -LiteralPath $path -Force -Recurse -ErrorAction Stop | Sort-Object FullName)) {
                if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Legacy scheduler contains a link.' }
                $relative = [IO.Path]::GetRelativePath($path, $entry.FullName).Replace('\','/')
                if ($entry.PSIsContainer) { $lines.Add('dir:' + $relative); continue }
                if ($relative -eq 'scheduler.lock') { continue }
                if ($relative -match '^[^/]+/(tickets|leases)/[^/]+\.json$') { throw 'Legacy scheduler has an unresolved owner or queue.' }
                if ($relative -notmatch '^provider-hold--([a-z0-9._-]+)\.json$') { throw 'Legacy scheduler contains an unknown record.' }
                $provider = $Matches[1]
                $raw = [IO.File]::ReadAllText($entry.FullName)
                $hold = $raw | ConvertFrom-Json -ErrorAction Stop
                if ([int]$hold.schema_version -ne 1 -or [string]$hold.provider -ne $provider -or [string]$hold.reason_code -ne 'quota_exhausted' -or [string]$hold.source -notin @('user_reported','provider_response')) { throw 'Legacy provider hold is invalid.' }
                if ($hold.resume_after_utc) { $null = [DateTimeOffset]::Parse([string]$hold.resume_after_utc) }
                if ($holds.ContainsKey($provider) -and $holds[$provider] -cne $raw) { throw 'Legacy provider holds conflict.' }
                $holds[$provider] = $raw
                $lines.Add('file:' + $relative + ':' + (Get-CuxSchedulerDigest $raw))
            }
        } finally { if ($null -ne $legacyGuard) { $legacyGuard.Dispose() } }
    }
    return [pscustomobject]@{ revision = Get-CuxSchedulerDigest ($lines -join "`n"); holds = $holds }
}

function Use-CuxSchedulerLock {
    param(
        [Parameter(Mandatory=$true)][scriptblock]$Action,
        [int]$TimeoutMilliseconds = 10000,
        [switch]$ConfirmTransition
    )
    $root = Get-CuxSchedulerRoot
    Assert-CuxSchedulerPath $root
    foreach ($directory in @((Split-Path $root -Parent), $root)) {
        if (-not [IO.Directory]::Exists($directory)) {
            if ($IsWindows) { New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null }
            else {
                & (Get-CuxPython) -I -B -c 'import os,sys; os.mkdir(sys.argv[1],0o700)' $directory
                if ($LASTEXITCODE -ne 0) { throw 'CUX provider scheduler directory could not be created.' }
            }
        }
        $directoryInfo = Get-Item -LiteralPath $directory -Force -ErrorAction Stop
        if (-not $directoryInfo.PSIsContainer -or ($directoryInfo.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'CUX provider scheduler directory is unsafe.' }
        if ($IsWindows) {
            $owner = (Get-Acl -LiteralPath $directory -ErrorAction Stop).Owner
            $sid = ([Security.Principal.NTAccount]$owner).Translate([Security.Principal.SecurityIdentifier]).Value
            if ($sid -ne (Get-CuxSchedulerIdentity)) { throw 'CUX provider scheduler directory has another owner.' }
        } else {
            & (Get-CuxPython) -I -B -c 'import os,sys,stat; s=os.lstat(sys.argv[1]); sys.exit(0 if stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077 else 1)' $directory
            if ($LASTEXITCODE -ne 0) { throw 'CUX provider scheduler directory is not private to this user.' }
        }
    }
    $lockPath = Join-Path $root 'scheduler.lock'
    Assert-CuxSchedulerTree $root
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
    try {
        Assert-CuxSchedulerTree $root
        $markerPath = Join-Path $root 'transition.json'
        $snapshot = Get-CuxLegacySchedulerSnapshot
        $identity = Get-CuxSchedulerDigest (Get-CuxSchedulerIdentity)
        if ($ConfirmTransition) {
            if (Test-Path -LiteralPath $markerPath) { throw 'CUX provider transition is already confirmed.' }
            foreach ($existing in @(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop | Where-Object Name -ne 'scheduler.lock')) {
                if ($existing.PSIsContainer -or $existing.Name -notmatch '^provider-hold--([a-z0-9._-]+)\.json$' -or -not $snapshot.holds.ContainsKey($Matches[1])) { throw 'CUX provider transition has existing state.' }
                $expected = $snapshot.holds[$Matches[1]] | ConvertFrom-Json -ErrorAction Stop | ConvertTo-Json -Depth 8 -Compress
                $actual = Get-Content -LiteralPath $existing.FullName -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop | ConvertTo-Json -Depth 8 -Compress
                if ($actual -cne $expected) { throw 'CUX provider transition hold differs from legacy.' }
            }
            foreach ($provider in $snapshot.holds.Keys) {
                $target = Get-CuxProviderHoldPath -Provider $provider
                if (-not (Test-Path -LiteralPath $target)) {
                    $record = $snapshot.holds[$provider] | ConvertFrom-Json -ErrorAction Stop
                    Write-CuxSchedulerJson -Path $target -Value $record
                }
            }
            $again = Get-CuxLegacySchedulerSnapshot
            if ($snapshot.revision -cne $again.revision) { throw 'Legacy scheduler changed during transition.' }
            $marker = [ordered]@{ schema_version=2; host_id=(Split-Path (Split-Path $root -Parent) -Leaf); owner=$identity; legacy_revision=$snapshot.revision; holds=(Get-CuxSchedulerHoldEvidence $root $null) }
            Write-CuxSchedulerJson -Path $markerPath -Value $marker
        } else {
            if (-not (Test-Path -LiteralPath $markerPath -PathType Leaf)) { throw 'CUX provider transition is not confirmed.' }
            $marker = Get-Content -LiteralPath $markerPath -Raw -ErrorAction Stop | ConvertFrom-Json -AsHashtable -ErrorAction Stop
            if ([int]$marker.schema_version -ne 2 -or [string]$marker.host_id -ne (Split-Path (Split-Path $root -Parent) -Leaf) -or [string]$marker.owner -ne $identity -or [string]$marker.legacy_revision -cne $snapshot.revision) { throw 'CUX provider transition or legacy state changed.' }
            Assert-CuxSchedulerHoldEvidence $marker.holds (Get-CuxSchedulerHoldEvidence $root $marker.holds)
        }
        $result = & $Action
        $marker.holds = Get-CuxSchedulerHoldEvidence $root $marker.holds
        Write-CuxSchedulerJson -Path $markerPath -Value $marker
        return $result
    } finally { $stream.Dispose() }
}

function Confirm-CuxProviderTransition {
    param([switch]$OldWritersStopped, [switch]$OldVersionDisabled, [switch]$LocalUnsynchronized, [switch]$LegacyHomesComplete)
    if (-not ($OldWritersStopped -and $OldVersionDisabled -and $LocalUnsynchronized -and $LegacyHomesComplete)) { throw 'Explicit confirmation of stopped writers, disabled version, local root and complete legacy homes is required.' }
    Use-CuxSchedulerLock -ConfirmTransition { [pscustomobject]@{ status='confirmed' } }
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
    } catch [ArgumentException] { return $false }
    catch { return $true }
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
                throw "CUX provider scheduler record is unreadable or cannot be reconciled: $($file.Name)"
            }
        }
    }
}

function Get-CuxProviderPoolDirectory {
    param([Parameter(Mandatory=$true)][string]$Provider, [Parameter(Mandatory=$true)][string]$ModelClass)
    Join-Path (Get-CuxSchedulerRoot) 'queue'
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
            active = ($null -eq $resumeAfter -or [DateTimeOffset]::UtcNow -lt $resumeAfter -or ($null -ne $record.PSObject.Properties['probe_lease_id'] -and -not [string]::IsNullOrWhiteSpace([string]$record.probe_lease_id)))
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
    if ($Capacity -ne 1) { throw 'CUX provider scheduler permits only one lease per user and machine.' }
    $providerHold = Get-CuxProviderHold -Provider $Provider
    if ($providerHold.active) {
        throw "CUX provider hold: paused_provider_quota provider=$($providerHold.provider) resume_after_utc=$($providerHold.resume_after_utc)."
    }
    $pool = Get-CuxProviderPoolDirectory -Provider $Provider -ModelClass $ModelClass
    $tickets = Join-Path $pool 'tickets'
    $leases = Join-Path $pool 'leases'
    $requestedAt = [DateTimeOffset]::UtcNow
    $record = [ordered]@{
        schema_version = 1; ticket_id = $null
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
    $ticketPath = Use-CuxSchedulerLock {
        New-Item -ItemType Directory -Path $tickets,$leases -Force | Out-Null
        $lastSequence = [long]0
        foreach ($existing in @(Get-ChildItem -LiteralPath $tickets -Filter '*.json' -File -ErrorAction Stop)) {
            if ($existing.BaseName -notmatch '^(\d{19})-[0-9a-f]{32}$') { throw 'CUX provider ticket name is invalid.' }
            $lastSequence = [Math]::Max($lastSequence, [long]$Matches[1])
        }
        if ($lastSequence -eq [long]::MaxValue) { throw 'CUX provider ticket sequence exhausted.' }
        $record.ticket_id = ('{0:D19}' -f ($lastSequence + 1)) + '-' + [Guid]::NewGuid().ToString('N')
        $path = Join-Path $tickets ($record.ticket_id + '.json')
        Write-CuxSchedulerJson -Path $path -Value $record
        $path
    }
    $deadline = $requestedAt.AddSeconds($WaitTimeoutSeconds)
    $lease = $null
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
                    $holdPath = Get-CuxProviderHoldPath -Provider $Provider
                    if (Test-Path -LiteralPath $holdPath -PathType Leaf) {
                        $holdRecord = Get-Content -LiteralPath $holdPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                        $holdRecord | Add-Member -NotePropertyName probe_lease_id -NotePropertyValue $leaseId -Force
                        Write-CuxSchedulerJson -Path $holdPath -Value $holdRecord
                    }
                    Write-CuxSchedulerJson -Path $leasePath -Value $leaseRecord
                    Remove-Item -LiteralPath $ticketPath -Force -ErrorAction SilentlyContinue
                    return [pscustomobject]@{
                        lease_id = $leaseId; lease_path = $leasePath; provider = $record.provider
                        model_class = $record.model_class; capacity = $Capacity
                        acquired_at_utc = $now.ToString('o')
                        wait_ms = [int][Math]::Round(($now - $requestedAt).TotalMilliseconds)
                        owner_pid = $OwnerPid; owner_start_time_utc = $record.owner_start_time_utc; is_probe = (Test-Path -LiteralPath $holdPath -PathType Leaf)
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
        $expectedPath = Join-Path (Join-Path (Join-Path (Get-CuxSchedulerRoot) 'queue') 'leases') (([string]$Lease.lease_id) + '.json')
        if ([string]$Lease.lease_id -notmatch '^[0-9a-f]{32}$' -or [IO.Path]::GetFullPath([string]$Lease.lease_path) -ne $expectedPath) { throw 'CUX provider lease path is invalid.' }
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
    param([Parameter(Mandatory=$true)]$Lease, [switch]$ProbeSucceeded)
    Use-CuxSchedulerLock {
        $expectedPath = Join-Path (Join-Path (Join-Path (Get-CuxSchedulerRoot) 'queue') 'leases') (([string]$Lease.lease_id) + '.json')
        if ([string]$Lease.lease_id -notmatch '^[0-9a-f]{32}$' -or [IO.Path]::GetFullPath([string]$Lease.lease_path) -ne $expectedPath) { throw 'CUX provider lease path is invalid.' }
        if (Test-Path -LiteralPath $Lease.lease_path -PathType Leaf) {
            $record = Get-Content -LiteralPath $Lease.lease_path -Raw | ConvertFrom-Json
            if ([string]$record.lease_id -eq [string]$Lease.lease_id -and [int]$record.owner_pid -eq [int]$Lease.owner_pid) {
                if ($ProbeSucceeded) {
                    $holdPath = Get-CuxProviderHoldPath -Provider ([string]$record.provider)
                    if (Test-Path -LiteralPath $holdPath -PathType Leaf) {
                        $holdRecord = Get-Content -LiteralPath $holdPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                        if ($null -ne $holdRecord.PSObject.Properties['probe_lease_id'] -and [string]$holdRecord.probe_lease_id -eq [string]$Lease.lease_id) { Remove-Item -LiteralPath $holdPath -Force -ErrorAction Stop }
                    }
                }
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
    Use-CuxSchedulerLock {
        $pool = Join-Path $root 'queue'
        if (Test-Path -LiteralPath $pool -PathType Container) {
            Remove-CuxStaleSchedulerRecords -PoolDirectory $pool
            [void]$pools.Add([pscustomobject][ordered]@{
                pool = 'queue'
                queued = @(Get-ChildItem -LiteralPath (Join-Path $pool 'tickets') -Filter '*.json' -File -ErrorAction SilentlyContinue).Count
                active = @(Get-ChildItem -LiteralPath (Join-Path $pool 'leases') -Filter '*.json' -File -ErrorAction SilentlyContinue).Count
            })
        }
    }
    [pscustomobject]@{ schema_version = 1; pools = @($pools) }
}

Export-ModuleMember -Function Enter-CuxProviderLease,Update-CuxProviderLease,Exit-CuxProviderLease,Get-CuxProviderSchedulerStatus,Get-CuxProviderHold,Set-CuxProviderHold,Clear-CuxProviderHold,Confirm-CuxProviderTransition,Get-CuxProjectArtifactPath,Assert-CuxProviderExecutionHistory

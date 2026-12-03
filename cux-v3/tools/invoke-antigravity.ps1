[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-z0-9][a-z0-9.-]{1,100}$')][string]$Model,
    [ValidateSet('low','medium','high')][string]$Effort,
    [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$Prompt,
    [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$ApprovedWorkspace,
    [switch]$ExecuteChanges,
    [switch]$IncludeRawResponse,
    [switch]$CreditsConfirmedOff,
    [Parameter(Mandatory=$true)][switch]$ProjectSourceAccessApproved,
    [ValidateScript({
        if ($_ -eq 0 -or ($_ -ge 30 -and $_ -le 600)) { return $true }
        throw 'TimeoutSeconds must be 0 (wait until completion) or between 30 and 600 seconds.'
    })][int]$TimeoutSeconds = 120,
    [ValidateRange(30,1800)][int]$QueueTimeoutSeconds = 1800
)

if (-not $ProjectSourceAccessApproved) {
    throw 'Full access to the selected project source tree must be approved before Antigravity use.'
}

$catalogEffort = if ($Model -match '-(low|medium|high)$') { $Matches[1] } else { $null }
if ($null -ne $catalogEffort -and $PSBoundParameters.ContainsKey('Effort') -and $Effort -ne $catalogEffort) {
    throw "Antigravity model/effort configuration mismatch: model '$Model' requires effort '$catalogEffort'."
}
$effectiveEffort = if ($null -ne $catalogEffort) { $catalogEffort } else { $null }
$effectiveEffortLabel = if ($null -ne $effectiveEffort) { $effectiveEffort } else { 'provider_default' }

# Canonical path resolution and strict root/escape checks
if ([string]::IsNullOrWhiteSpace($ApprovedWorkspace)) {
    throw 'Approved project workspace cannot be empty.'
}
$workspace = [IO.Path]::GetFullPath($ApprovedWorkspace)
if (-not (Test-Path -LiteralPath $workspace -PathType Container)) {
    throw 'Approved project workspace does not exist or is not a directory.'
}

$root = [IO.Path]::GetPathRoot($workspace)
$workspaceTrimmed = $workspace.TrimEnd([char[]]@('\','/'))
$rootTrimmed = $root.TrimEnd([char[]]@('\','/'))
if ($workspaceTrimmed.Equals($rootTrimmed, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'A filesystem root cannot be used as the Antigravity workspace.'
}

$userRoot = [IO.Path]::GetFullPath([Environment]::GetFolderPath('UserProfile')).TrimEnd([char[]]@('\','/'))
if ($workspaceTrimmed.Equals($userRoot, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'User profile cannot be used as the Antigravity workspace.'
}

$codexHome = if ([string]::IsNullOrWhiteSpace($env:CODEX_HOME)) {
    Join-Path $userRoot '.codex'
} else {
    [IO.Path]::GetFullPath($env:CODEX_HOME)
}
$codexHomeTrimmed = $codexHome.TrimEnd([char[]]@('\','/'))
$schedulerModule = Join-Path $PSScriptRoot 'Cux.ProviderScheduler.psm1'
if (-not (Test-Path -LiteralPath $schedulerModule -PathType Leaf)) { throw 'CUX provider scheduler module is missing.' }
Import-Module $schedulerModule -Force

if ($workspaceTrimmed.Equals($codexHomeTrimmed, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'CODEX_HOME cannot be used as the Antigravity workspace.'
}
if ($workspaceTrimmed.StartsWith($codexHomeTrimmed + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Path under CODEX_HOME cannot be used as the Antigravity workspace.'
}
if ($codexHomeTrimmed.StartsWith($workspaceTrimmed + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'A workspace containing CODEX_HOME cannot be used as the Antigravity workspace.'
}

# Reparse point / path escape assertion
$wsItem = Get-Item -LiteralPath $workspace -Force
if (($wsItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "Reparse point is not allowed for ApprovedWorkspace: $workspace"
}

function Get-FileSha256([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    $hashObj = Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop
    if ($null -eq $hashObj -or [string]::IsNullOrWhiteSpace($hashObj.Hash)) {
        throw "Failed to compute SHA256 for $($Path): null or empty hash"
    }
    return $hashObj.Hash.ToLowerInvariant()
}

function Write-CuxDurableJson {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)]$Value
    )

    $directory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Path))
    if (-not [IO.Directory]::Exists($directory)) {
        [IO.Directory]::CreateDirectory($directory) | Out-Null
    }
    $tempPath = Join-Path $directory (([IO.Path]::GetFileName($Path)) + '.tmp.' + [Guid]::NewGuid().ToString('N'))
    $backupPath = $Path + '.bak'
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes((($Value | ConvertTo-Json -Depth 12) + "`n"))
    $stream = [IO.FileStream]::new($tempPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
    try {
        if ([IO.File]::Exists($Path)) {
            [IO.File]::Replace($tempPath, $Path, $backupPath, $true)
        } else {
            [IO.File]::Move($tempPath, $Path)
        }
    } finally {
        if ([IO.File]::Exists($tempPath)) { [IO.File]::Delete($tempPath) }
    }
}

function Test-CuxProcessIdentity {
    param(
        [Parameter(Mandatory=$true)][int]$ProcessId,
        [Parameter(Mandatory=$true)][string]$ExpectedStartTimeUtc
    )
    try {
        $process = [Diagnostics.Process]::GetProcessById($ProcessId)
        $actual = $process.StartTime.ToUniversalTime().ToString('o')
        return $actual -eq ([DateTimeOffset]::Parse($ExpectedStartTimeUtc).UtcDateTime.ToString('o'))
    } catch {
        return $false
    }
}

function Invoke-CuxManagedProcess {
    param(
        [Parameter(Mandatory=$true)][string]$Executable,
        [Parameter(Mandatory=$true)][string[]]$ArgumentList,
        [Parameter(Mandatory=$true)][string]$WorkingDirectory,
        [int]$RuntimeTimeoutSeconds = 0,
        [string]$JournalPath,
        $JournalData,
        $ProviderLease
    )

    $psi = [Diagnostics.ProcessStartInfo]::new()
    if ([IO.Path]::GetExtension($Executable) -ieq '.ps1') {
        $pwsh = Get-Command 'pwsh' -ErrorAction Stop
        $psi.FileName = $pwsh.Source
        [void]$psi.ArgumentList.Add('-NoLogo')
        [void]$psi.ArgumentList.Add('-NoProfile')
        [void]$psi.ArgumentList.Add('-File')
        [void]$psi.ArgumentList.Add($Executable)
    } else {
        $psi.FileName = $Executable
    }
    foreach ($argument in $ArgumentList) { [void]$psi.ArgumentList.Add([string]$argument) }
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $psi
    $started = $false
    $stdoutTask = $null
    $stderrTask = $null
    try {
        if (-not $process.Start()) { throw 'Antigravity managed_process_start_failed.' }
        $started = $true
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()

        if ($null -ne $JournalData -and -not [string]::IsNullOrWhiteSpace($JournalPath)) {
            $now = [DateTimeOffset]::UtcNow
            $JournalData['status'] = 'running'
            $JournalData['owner_pid'] = $PID
            $JournalData['owner_start_time_utc'] = ([Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().ToString('o'))
            $JournalData['child_pid'] = $process.Id
            $JournalData['child_start_time_utc'] = $process.StartTime.ToUniversalTime().ToString('o')
            $JournalData['heartbeat_utc'] = $now.ToString('o')
            $JournalData['lease_expires_utc'] = $now.AddSeconds(45).ToString('o')
            Write-CuxDurableJson -Path $JournalPath -Value $JournalData
        }

        $nextHeartbeat = [DateTimeOffset]::UtcNow.AddSeconds(10)
        $deadline = if ($RuntimeTimeoutSeconds -gt 0) { [DateTimeOffset]::UtcNow.AddSeconds($RuntimeTimeoutSeconds + 15) } else { $null }
        while (-not $process.WaitForExit(1000)) {
            if ($null -ne $deadline -and [DateTimeOffset]::UtcNow -ge $deadline) {
                if ($null -ne $JournalData -and -not [string]::IsNullOrWhiteSpace($JournalPath)) {
                    $JournalData['status'] = 'cancel_requested'
                    $JournalData['failure_code'] = 'managed_process_timeout'
                    $JournalData['cancel_requested_at'] = [DateTimeOffset]::UtcNow.ToString('o')
                    Write-CuxDurableJson -Path $JournalPath -Value $JournalData
                }
                throw 'Antigravity managed_process_timeout: parent supervisor deadline exceeded.'
            }
            if ([DateTimeOffset]::UtcNow -ge $nextHeartbeat) {
                $now = [DateTimeOffset]::UtcNow
                if ($null -ne $JournalData) {
                    $JournalData['heartbeat_utc'] = $now.ToString('o')
                    $JournalData['lease_expires_utc'] = $now.AddSeconds(45).ToString('o')
                    $JournalData['last_observed_child_alive_utc'] = $now.ToString('o')
                    Write-CuxDurableJson -Path $JournalPath -Value $JournalData
                }
                if ($null -ne $ProviderLease) { Update-CuxProviderLease -Lease $ProviderLease }
                $nextHeartbeat = $now.AddSeconds(10)
            }
        }
        $process.WaitForExit()
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            Output = @((@($stdout -split "`r?`n") + @($stderr -split "`r?`n")) | Where-Object { $null -ne $_ })
        }
    } finally {
        if ($started -and -not $process.HasExited) {
            if ($null -ne $JournalData -and -not [string]::IsNullOrWhiteSpace($JournalPath)) {
                $JournalData['status'] = 'cancel_requested'
                $JournalData['cancel_requested_at'] = [DateTimeOffset]::UtcNow.ToString('o')
                Write-CuxDurableJson -Path $JournalPath -Value $JournalData
            }
            try {
                $process.Kill($true)
                [void]$process.WaitForExit(10000)
            } catch { }
            if ($null -ne $stdoutTask -and $null -ne $stderrTask) {
                try { [void][Threading.Tasks.Task]::WaitAll(@($stdoutTask, $stderrTask), 5000) } catch { }
            }
            if ($null -ne $JournalData -and -not [string]::IsNullOrWhiteSpace($JournalPath)) {
                $JournalData['status'] = 'interrupted_unknown'
                $JournalData['unknown_external_outcome'] = $true
                $JournalData['interrupted_at'] = [DateTimeOffset]::UtcNow.ToString('o')
                Write-CuxDurableJson -Path $JournalPath -Value $JournalData
            }
        }
        try { $process.StandardOutput.Dispose() } catch { }
        try { $process.StandardError.Dispose() } catch { }
        $process.Dispose()
    }
}

function Test-IsProtectedInstruction([string]$RelativePath) {
    $normalized = $RelativePath.Replace('\', '/').TrimStart('/')
    if ($normalized -match '(^|/)(AGENTS(\..+)?\.md)$' -or
        $normalized -match '(^|/)developer-instructions\.txt$' -or
        $normalized -match '(^|/)auth\.json$' -or
        $normalized -match '(^|/)chrome-native-hosts.*\.json$' -or
        $normalized -match '(^|/)cap_sid$' -or
        $normalized -match '(?i)(credential|session|token|secret)') {
        return $true
    }
    return $false
}

function Test-IsSensitiveOrProtectedPath([string]$RelativePath) {
    $normalized = $RelativePath.Replace('\', '/').TrimStart('/')
    if (Test-IsProtectedInstruction $normalized) { return $true }
    # Never exclude scripts or *.ps1
    if ($normalized -match '(?i)\.(ps1|psm1|psd1|bat|cmd|sh|bash|py|js|mjs|cjs|vbs|wsf)$') { return $true }
    # Never exclude settings/config files or rclone.conf
    if ($normalized -match '(?i)(^|/)(rclone\.conf|settings(\.[^/]+)?|config(\.[^/]+)?)$' -or
        $normalized -match '(?i)(\.conf|\.config|\.settings|settings\.|config\.)') { return $true }
    # Never exclude credential/auth/session/token/secret paths
    if ($normalized -match '(?i)(credential|auth|session|token|secret)') { return $true }
    # Never exclude PinnedFolders
    if ($normalized -match '(?i)(^|/)PinnedFolders(/|$)') { return $true }
    # Never exclude AGENTS or developer instructions
    if ($normalized -match '(?i)(AGENTS|developer-instructions)') { return $true }
    return $false
}

function Test-IsProvenVolatileLogPath([string]$RelativePath) {
    $normalized = $RelativePath.Replace('\', '/').TrimStart('/')
    # Sensitive/protected denylist wins over volatile allowlist
    if (Test-IsSensitiveOrProtectedPath $normalized) { return $false }
    # Narrow case-insensitive relative-path allowlist: must be under Logs/ and a regular log/runtime artifact
    if ($normalized -match '(?i)^Logs/.+\.(log|txt|out|err|journal)(\.[0-9]+)?$') {
        return $true
    }
    return $false
}

function Get-WorkspaceInventory {
    param(
        [Parameter(Mandatory=$true)][string]$Root,
        [string]$DiscoveryStage = 'pre_execution_inventory',
        [array]$PreExcludedVolatile = @()
    )

    $items = @()
    $excludedVolatileList = @()
    $excludedRelMap = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($ex in $PreExcludedVolatile) {
        if ($null -ne $ex -and -not [string]::IsNullOrWhiteSpace($ex.relative)) {
            $relNorm = ([string]$ex.relative).Replace('\', '/').TrimStart('/')
            if ($excludedRelMap.Add($relNorm)) {
                $reasonCode = if ($null -ne $ex.reason_code) { [string]$ex.reason_code } elseif ($null -ne $ex.reason) { [string]$ex.reason } else { 'locked_volatile_log' }
                $stage = if ($null -ne $ex.discovery_stage) { [string]$ex.discovery_stage } else { $DiscoveryStage }
                $excludedVolatileList += [ordered]@{
                    relative = $relNorm
                    reason_code = $reasonCode
                    discovery_stage = $stage
                }
            }
        }
    }

    if (-not (Test-Path -LiteralPath $Root -PathType Container)) {
        return [ordered]@{
            items = $items
            excluded_volatile = $excludedVolatileList
        }
    }

    $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd([char[]]@('\','/')) + [IO.Path]::DirectorySeparatorChar

    foreach ($file in Get-ChildItem -LiteralPath $Root -Recurse -File -Force) {
        $fullPath = [IO.Path]::GetFullPath($file.FullName)
        if (-not $fullPath.StartsWith($rootFull, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $relative = $fullPath.Substring($rootFull.Length).Replace('\', '/')

        # If already known as excluded volatile from pre-inventory, preserve exclusion and skip reading/hashing
        if ($excludedRelMap.Contains($relative)) {
            continue
        }

        # Explicitly attempt to hash the file with fail-closed error handling
        $fileHash = $null
        $isUnreadable = $false
        try {
            $hashObj = Get-FileHash -LiteralPath $fullPath -Algorithm SHA256 -ErrorAction Stop
            if ($null -eq $hashObj -or [string]::IsNullOrWhiteSpace($hashObj.Hash)) {
                throw "Null or empty hash returned for: $relative"
            }
            $fileHash = $hashObj.Hash.ToLowerInvariant()
        } catch {
            $isUnreadable = $true
        }

        if ($isUnreadable) {
            # File is unreadable or locked: classify fail-closed
            $isSensitive = Test-IsSensitiveOrProtectedPath $relative
            $isVolatileAllowed = Test-IsProvenVolatileLogPath $relative

            if ($isSensitive) {
                throw "Unreadable or locked sensitive/protected file cannot be excluded: $relative (reason: sensitive_or_protected_file)"
            }
            if (-not $isVolatileAllowed) {
                throw "Unreadable or locked file outside volatile allowlist: $relative (reason: unreadable_outside_volatile_allowlist)"
            }

            # Proven volatile runtime log: record exclusion without content or hash
            if ($excludedRelMap.Add($relative)) {
                $excludedVolatileList += [ordered]@{
                    relative = $relative
                    reason_code = 'locked_volatile_log'
                    discovery_stage = $DiscoveryStage
                }
            }
        } else {
            $items += [ordered]@{
                relative = $relative
                target = $fullPath
                sha256 = $fileHash
                size = $file.Length
                is_protected = Test-IsProtectedInstruction $relative
            }
        }
    }

    return [ordered]@{
        items = $items
        excluded_volatile = $excludedVolatileList
    }
}

function Compare-WorkspaceInventory {
    param(
        [Parameter(Mandatory=$true)][object[]]$BaselineInventory,
        [Parameter(Mandatory=$true)][object[]]$PostInventory
    )

    $baselineMap = @{}
    foreach ($item in $BaselineInventory) { $baselineMap[$item.relative] = $item }
    $postMap = @{}
    foreach ($item in $PostInventory) { $postMap[$item.relative] = $item }

    $changes = @()
    $protectedChanges = @()
    foreach ($item in $BaselineInventory) {
        $relative = $item.relative
        if (-not $postMap.ContainsKey($relative)) {
            $change = [ordered]@{
                relative = $relative
                target = $item.target
                operation = 'delete'
                before_sha256 = $item.sha256
                after_sha256 = $null
            }
            $changes += $change
            if ($item.is_protected) { $protectedChanges += $change }
        } elseif ($postMap[$relative].sha256 -ne $item.sha256) {
            $change = [ordered]@{
                relative = $relative
                target = $item.target
                operation = 'modify'
                before_sha256 = $item.sha256
                after_sha256 = $postMap[$relative].sha256
            }
            $changes += $change
            if ($item.is_protected) { $protectedChanges += $change }
        }
    }

    foreach ($item in $PostInventory) {
        $relative = $item.relative
        if (-not $baselineMap.ContainsKey($relative)) {
            $change = [ordered]@{
                relative = $relative
                target = $item.target
                operation = 'create'
                before_sha256 = $null
                after_sha256 = $item.sha256
            }
            $changes += $change
            if ($item.is_protected) { $protectedChanges += $change }
        }
    }

    [ordered]@{
        changes = @($changes)
        protected_changes = @($protectedChanges)
    }
}

function Restore-ProtectedChanges {
    param(
        [Parameter(Mandatory=$true)][object[]]$ProtectedChanges,
        [Parameter(Mandatory=$true)][string]$BackupDirectory
    )

    foreach ($change in $ProtectedChanges) {
        if ($change.operation -eq 'create') {
            if (Test-Path -LiteralPath $change.target -PathType Leaf) {
                Remove-Item -LiteralPath $change.target -Force -ErrorAction Stop
            }
            continue
        }

        $snapshotFile = Join-Path (Join-Path $BackupDirectory 'snapshot') ($change.relative -replace '/', [IO.Path]::DirectorySeparatorChar)
        if (-not (Test-Path -LiteralPath $snapshotFile -PathType Leaf)) {
            throw "Protected rollback snapshot is missing: $($change.relative)"
        }
        $targetParent = Split-Path -Parent $change.target
        if (-not (Test-Path -LiteralPath $targetParent -PathType Container)) {
            New-Item -ItemType Directory -Path $targetParent -Force | Out-Null
        }
        Copy-Item -LiteralPath $snapshotFile -Destination $change.target -Force -ErrorAction Stop
    }
}

function Repair-CuxInterruptedExecutions {
    param(
        [Parameter(Mandatory=$true)][string]$ExecutionsBase,
        [Parameter(Mandatory=$true)][string]$Workspace
    )

    if (-not (Test-Path -LiteralPath $ExecutionsBase -PathType Container)) { return }
    foreach ($directory in Get-ChildItem -LiteralPath $ExecutionsBase -Directory -ErrorAction SilentlyContinue) {
        $journalPath = Join-Path $directory.FullName 'journal.json'
        $manifestPath = Join-Path $directory.FullName 'manifest.json'
        if (-not (Test-Path -LiteralPath $journalPath -PathType Leaf) -or -not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { continue }
        try {
            $journal = Get-Content -LiteralPath $journalPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            if ([string]$journal.approved_workspace -ne $Workspace) { continue }
            if ([string]$journal.status -notin @('started','running','cancel_requested')) { continue }

            $childAlive = $false
            if ($journal.PSObject.Properties['child_pid'] -and $journal.PSObject.Properties['child_start_time_utc']) {
                $childAlive = Test-CuxProcessIdentity -ProcessId ([int]$journal.child_pid) -ExpectedStartTimeUtc ([string]$journal.child_start_time_utc)
            }
            $ownerAlive = $false
            if ($journal.PSObject.Properties['owner_pid'] -and $journal.PSObject.Properties['owner_start_time_utc']) {
                $ownerAlive = Test-CuxProcessIdentity -ProcessId ([int]$journal.owner_pid) -ExpectedStartTimeUtc ([string]$journal.owner_start_time_utc)
            }
            if ($childAlive -and $ownerAlive) {
                throw ('Antigravity existing_external_process_active: execution ' + [string]$journal.execution_id)
            }
            if ($childAlive -and -not $ownerAlive) {
                try {
                    $orphan = [Diagnostics.Process]::GetProcessById([int]$journal.child_pid)
                    $orphan.Kill($true)
                    [void]$orphan.WaitForExit(10000)
                } catch { }
            }

            $manifest = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            $baseline = @($manifest.baseline_inventory)
            $preExcluded = @($manifest.excluded_volatile)
            $postResult = Get-WorkspaceInventory -Root $Workspace -DiscoveryStage 'recovery_inventory' -PreExcludedVolatile $preExcluded
            $comparison = Compare-WorkspaceInventory -BaselineInventory $baseline -PostInventory @($postResult.items)
            $changes = @($comparison.changes)
            $protectedChanges = @($comparison.protected_changes)
            if ($protectedChanges.Count -gt 0) {
                Restore-ProtectedChanges -ProtectedChanges $protectedChanges -BackupDirectory $directory.FullName
            }

            $journal | Add-Member -NotePropertyName status -NotePropertyValue 'interrupted_unknown' -Force
            $journal | Add-Member -NotePropertyName failure_code -NotePropertyValue 'parent_or_transport_interrupted' -Force
            $journal | Add-Member -NotePropertyName unknown_external_outcome -NotePropertyValue $true -Force
            $journal | Add-Member -NotePropertyName changes -NotePropertyValue @($changes) -Force
            $journal | Add-Member -NotePropertyName protected_changes_restored -NotePropertyValue ($protectedChanges.Count -gt 0) -Force
            $journal | Add-Member -NotePropertyName recovered_at -NotePropertyValue ([DateTimeOffset]::UtcNow.ToString('o')) -Force
            $journal | Add-Member -NotePropertyName excluded_volatile -NotePropertyValue @($postResult.excluded_volatile) -Force
            Write-CuxDurableJson -Path $journalPath -Value $journal
        } catch {
            if ($_.Exception.Message -match '^Antigravity existing_external_process_active:') { throw }
            # A damaged or incomplete recovery record must block duplicate execution.
            throw ('Antigravity interrupted_execution_recovery_failed: ' + $directory.Name + ': ' + $_.Exception.Message)
        }
    }
}

function Get-NormalizedFailureCode {
    param([string]$FailureText)

    if ($FailureText -match '"error_code"\s*:\s*"([a-z0-9_]+)"') { return $Matches[1] }
    if ($FailureText -match '(?i)Antigravity\s+([a-z0-9_]+)') { return $Matches[1].ToLowerInvariant() }
    if ($FailureText -match '(?i)protected instruction file') { return 'protected_instruction_change' }
    'wrapper_exception'
}

function Test-NonEmptyContractValue {
    param($Value)

    if ($null -eq $Value) { return $false }
    if ($Value -is [string]) { return -not [string]::IsNullOrWhiteSpace($Value) }
    if ($Value -is [Collections.IEnumerable]) { return @($Value).Count -gt 0 }
    return $true
}

function Get-ValidatedResponseContract {
    param([Parameter(Mandatory=$true)][string]$ResponseText)

    # Providers commonly wrap an otherwise valid final JSON contract in a
    # Markdown code fence. Remove only standalone fence lines before parsing.
    $normalizedResponse = [regex]::Replace(
        $ResponseText,
        '(?im)^\s*```(?:json)?\s*$',
        ''
    ).Trim()
    $candidates = @($normalizedResponse)
    $responseLines = @($normalizedResponse -split "`r?`n")
    for ($index = $responseLines.Count - 1; $index -ge 0; $index--) {
        $candidate = $responseLines[$index].Trim()
        if (-not [string]::IsNullOrWhiteSpace($candidate)) { $candidates += $candidate }
    }

    $contract = $null
    foreach ($candidate in $candidates | Select-Object -Unique) {
        try {
            $parsedCandidate = $candidate | ConvertFrom-Json -ErrorAction Stop
            if ($null -ne $parsedCandidate -and $parsedCandidate -isnot [string]) {
                $contract = $parsedCandidate
                break
            }
        } catch { }
    }
    if ($null -eq $contract -and -not [string]::IsNullOrWhiteSpace($normalizedResponse)) {
        $jsonResult = Get-LastValidJsonObject -OutputText $normalizedResponse
        if ($null -ne $jsonResult) { $contract = $jsonResult.parsed }
    }


    $missing = @()
    if ($null -eq $contract) {
        $missing = @('deliverable|decision','evidence','checks','limitations','next_action')
    } else {
        $hasDeliverable = $contract.PSObject.Properties['deliverable'] -and (Test-NonEmptyContractValue $contract.deliverable)
        $hasDecision = $contract.PSObject.Properties['decision'] -and (Test-NonEmptyContractValue $contract.decision)
        if (-not ($hasDeliverable -or $hasDecision)) { $missing += 'deliverable|decision' }
        foreach ($field in @('evidence','checks','limitations','next_action')) {
            if (-not $contract.PSObject.Properties[$field] -or -not (Test-NonEmptyContractValue $contract.$field)) { $missing += $field }
        }
    }

    [ordered]@{
        valid = ($missing.Count -eq 0)
        contract = $contract
        missing_fields = @($missing)
    }
}

function Get-LastValidJsonObject {
    param([Parameter(Mandatory=$true)][string]$OutputText)

    $candidates = @($OutputText.Trim())
    $lines = @($OutputText -split "`r?`n")
    for ($index = $lines.Count - 1; $index -ge 0; $index--) {
        $candidate = $lines[$index].Trim()
        if (-not [string]::IsNullOrWhiteSpace($candidate)) { $candidates += $candidate }
    }

    # Pretty-printed JSON can span several lines after a warning. Try each
    # object start from the end without assuming that the JSON is one line.
    $objectStarts = @()
    for ($index = 0; $index -lt $OutputText.Length; $index++) {
        if ($OutputText[$index] -eq '{') { $objectStarts += $index }
    }
    for ($index = $objectStarts.Count - 1; $index -ge 0; $index--) {
        $candidates += $OutputText.Substring($objectStarts[$index]).Trim()
    }

    foreach ($candidate in $candidates | Select-Object -Unique) {
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        try {
            $parsed = $candidate | ConvertFrom-Json -ErrorAction Stop
            if ($null -ne $parsed -and $parsed -isnot [string]) {
                return [pscustomobject]@{ json = $candidate; parsed = $parsed }
            }
        } catch { }
    }
    return $null
}

$command = Get-Command 'agy' -ErrorAction SilentlyContinue
$agyPath = if ($null -ne $command) { $command.Source } else { Join-Path $env:LOCALAPPDATA 'agy\bin\agy.exe' }
if (-not (Test-Path -LiteralPath $agyPath -PathType Leaf)) { throw 'Official Antigravity CLI was not found.' }

# Determine mode: default is plan mode; explicit -ExecuteChanges uses accept-edits
$executionMode = if ($ExecuteChanges) { 'accept-edits' } else { 'plan' }
$reportedMode = if ($ExecuteChanges) { 'execute' } else { 'plan' }

$arguments = @(
    '--print', $Prompt,
    '--model', $Model
)
if ($null -ne $effectiveEffort) {
    $arguments += @('--effort', $effectiveEffort)
}
$arguments += @(
    '--mode', $executionMode,
    '--sandbox',
    '--dangerously-skip-permissions',
    '--disable-slash-commands',
    '--output-format', 'json',
    '--print-timeout', ('{0}s' -f $TimeoutSeconds)
)

$proxyNames = @('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy')
$savedProcessProxy = @{}

function Get-RedactedTail {
    param(
        [object[]]$Lines,
        [int]$MaximumCharacters = 4000
    )

    $text = (($Lines | ForEach-Object { [string]$_ }) -join "`n").Trim()
    if ([string]::IsNullOrWhiteSpace($text)) { return '' }

    $patterns = @(
        '(?im)(authorization\s*[:=]\s*(?:bearer\s+)?)[^\s,;]+',
        '(?im)((?:api[_-]?key|token|secret|password|cookie|session|conversation[_-]?id)\s*[:=]\s*)[^\s,;]+',
        '(?im)("(?:api[_-]?key|token|secret|password|cookie|session|conversation[_-]?id)"\s*:\s*")[^"]*',
        '(?i)AIza[0-9A-Za-z_-]{20,}',
        '(?i)sk-[0-9A-Za-z_-]{16,}'
    )
    foreach ($pattern in $patterns) {
        $text = [regex]::Replace($text, $pattern, '${1}[REDACTED]')
    }
    if ($text.Length -gt $MaximumCharacters) {
        $text = $text.Substring($text.Length - $MaximumCharacters)
    }
    $text
}

function Get-ProviderFailureStatus {
    param([string]$Text)

    $authStatus = if ($Text -match '(?i)unauthori[sz]ed|authentication|sign[ -]?in|login|credential|forbidden|\b401\b|\b403\b') { 'failed_or_required' } else { 'unknown' }
    $quotaStatus = if ($Text -match '(?i)resource[_ ]?exhausted|quota|rate.?limit|\b429\b') { 'exhausted_or_rate_limited' } elseif ($Text -match '(?i)high demand|temporar(?:y|ily) unavailable|\b503\b') { 'temporarily_overloaded' } else { 'unknown' }
    [ordered]@{
        auth = $authStatus
        quota = $quotaStatus
        capability = 'model_available_at_preflight'
    }
}

function Get-AntigravityQuotaResetUtc {
    param([string]$Text)
    if ($Text -match '(?i)(?:resets?|retry|try again|available again|доступно снова|сброс(?:ится)?|повтор(?:ите|ить))\s*(?:at|on|in|after|через|в)?\s*(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))') {
        try { return [DateTimeOffset]::Parse($Matches[1]).ToUniversalTime().ToString('o') } catch { return $null }
    }
    if ($Text -match '(?i)(?:resets?|retry|try again|available again|доступно снова|сброс(?:ится)?|повтор(?:ите|ить))\s*(?:in|after|через)\s*(?:(\d+)\s*(?:hours?|hrs?|h|час(?:а|ов)?)\s*)?(?:(\d+)\s*(?:minutes?|mins?|m|минут(?:ы)?)\s*)?(?:(\d+)\s*(?:seconds?|secs?|s|секунд(?:ы)?)\s*)?') {
        $hours = if ($Matches[1]) { [int]$Matches[1] } else { 0 }
        $minutes = if ($Matches[2]) { [int]$Matches[2] } else { 0 }
        $seconds = if ($Matches[3]) { [int]$Matches[3] } else { 0 }
        $span = [TimeSpan]::FromSeconds($hours * 3600 + $minutes * 60 + $seconds)
        if ($span.TotalSeconds -gt 0 -and $span.TotalDays -le 365) { return [DateTimeOffset]::UtcNow.Add($span).ToString('o') }
    }
    return $null
}

function Set-AntigravityQuotaHoldFromFailure {
    param([string]$Text)
    if ($Text -notmatch '(?i)\bindividual quota reached\b|\b(?:daily|weekly|monthly|account) quota (?:reached|exhausted)\b|\bquota (?:exhausted|exceeded)\b') { return $null }
    $resetUtc = Get-AntigravityQuotaResetUtc -Text $Text
    if ($resetUtc) { return Set-CuxProviderHold -Provider antigravity -Source provider_response -ResumeAfterUtc $resetUtc }
    return Set-CuxProviderHold -Provider antigravity -Source provider_response
}

foreach ($proxyName in $proxyNames) {
    $value = [Environment]::GetEnvironmentVariable($proxyName, 'Process')
    $savedProcessProxy[$proxyName] = $value
    if ($value -match '^https?://127\.0\.0\.1:9/?$') {
        [Environment]::SetEnvironmentVariable($proxyName, $null, 'Process')
    }
}

$backupDir = $null
$backupManifestPath = $null
$backupJournalPath = $null
$baselineInventory = @()
$excludedVolatile = @()
$excludedRelSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$providerLease = $null

try {
    $legacyProcessName = if ([IO.Path]::GetExtension($agyPath) -ieq '.exe') { 'agy' } else { $null }
    $providerLease = Enter-CuxProviderLease -Provider 'antigravity' -ModelClass 'inference' -Capacity 1 -WaitTimeoutSeconds $QueueTimeoutSeconds -LegacyProcessName $legacyProcessName
    $catalogProcess = Invoke-CuxManagedProcess -Executable $agyPath -ArgumentList @('models') -WorkingDirectory $workspace -RuntimeTimeoutSeconds 60 -ProviderLease $providerLease
    if ($catalogProcess.ExitCode -ne 0) {
        throw 'Antigravity model catalog check failed.'
    }
    $available = @($catalogProcess.Output | ForEach-Object { ($_ -split "`t")[0].Trim() } | Where-Object { $_ })
    if ($Model -notin $available) { throw "Requested Antigravity model is not currently available: $Model" }

    # Pre-execution backup creation in execute mode outside the project
    if ($ExecuteChanges) {
        $executionsBase = Join-Path (Join-Path $codexHome 'cux-v3-backups') 'antigravity-executions'
        Repair-CuxInterruptedExecutions -ExecutionsBase $executionsBase -Workspace $workspace
        $preInventory = Get-WorkspaceInventory -Root $workspace -DiscoveryStage 'pre_execution_inventory'
        $baselineInventory = @($preInventory.items)
        $excludedVolatile = @($preInventory.excluded_volatile)
        foreach ($ex in $excludedVolatile) {
            [void]$excludedRelSet.Add([string]$ex.relative)
        }

        $timestampId = [DateTimeOffset]::UtcNow.ToString('yyyyMMdd-HHmmss-fff') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
        $backupDir = Join-Path $executionsBase $timestampId
        $snapshotDir = Join-Path $backupDir 'snapshot'
        New-Item -ItemType Directory -Path $snapshotDir -Force | Out-Null

        # Copy original files byte-exactly into snapshot
        foreach ($item in $baselineInventory) {
            if ($excludedRelSet.Contains($item.relative)) { continue }
            $destFile = Join-Path $snapshotDir ($item.relative -replace '/', [IO.Path]::DirectorySeparatorChar)
            $destParent = Split-Path -Parent $destFile
            if (-not (Test-Path -LiteralPath $destParent)) {
                New-Item -ItemType Directory -Path $destParent -Force | Out-Null
            }
            Copy-Item -LiteralPath $item.target -Destination $destFile -Force -ErrorAction Stop
        }

        $manifestData = [ordered]@{
            schema_version = 1
            execution_id = $timestampId
            created_at = [DateTimeOffset]::UtcNow.ToString('o')
            approved_workspace = $workspace
            codex_home = $codexHome
            baseline_inventory = @($baselineInventory)
            excluded_volatile = @($excludedVolatile)
        }
        $backupManifestPath = Join-Path $backupDir 'manifest.json'
        Write-CuxDurableJson -Path $backupManifestPath -Value $manifestData

        $journalData = [ordered]@{
            schema_version = 1
            execution_id = $timestampId
            status = 'started'
            started_at = [DateTimeOffset]::UtcNow.ToString('o')
            approved_workspace = $workspace
            codex_home = $codexHome
            backup_path = $backupDir
            excluded_volatile = @($excludedVolatile)
            changes = @()
        }
        $backupJournalPath = Join-Path $backupDir 'journal.json'
        Write-CuxDurableJson -Path $backupJournalPath -Value $journalData
    }

    Push-Location -LiteralPath $workspace
    try {
        $rootContract = "Approved workspace root: $workspace`nTreat this exact directory as the active project root. Do not search for another project root or read outside it.`nReturn one final JSON object with non-empty deliverable or decision, evidence, checks, limitations, and next_action. Do not return progress-only prose."
        $primaryPrompt = $rootContract + "`n`n" + $Prompt
        $repairPrompt = $rootContract + "`n`n" + $Prompt + "`n`nFinal-output repair: answer directly now. Do not use command, shell, terminal, read_url, browser, network, or other external actions. Read-only access to files inside the approved workspace is allowed. Return only the required final JSON object."
        $attemptPrompts = @($primaryPrompt, $repairPrompt)
        $retryRequested = $false
        $retryDeniedAction = $false
        $retryOutputContract = $false
        $finalParsed = $null
        $finalContract = $null
        $finalOutput = $null
        $finalExitCode = 0

        for ($attemptIndex = 0; $attemptIndex -lt $attemptPrompts.Count; $attemptIndex++) {
            if ($attemptIndex -gt 0 -and -not $retryRequested) { break }
            $arguments[1] = $attemptPrompts[$attemptIndex]
            $managed = Invoke-CuxManagedProcess -Executable $agyPath -ArgumentList $arguments -WorkingDirectory $workspace -RuntimeTimeoutSeconds $TimeoutSeconds -JournalPath $backupJournalPath -JournalData $(if ($ExecuteChanges) { $journalData } else { $null }) -ProviderLease $providerLease
            $output = @($managed.Output)
            $exitCode = [int]$managed.ExitCode
            $finalExitCode = $exitCode
            $finalOutput = $output

            if ($exitCode -ne 0) {
                $safeTail = Get-RedactedTail -Lines $output
                $quotaHold = Set-AntigravityQuotaHoldFromFailure -Text $safeTail
                $providerStatus = Get-ProviderFailureStatus -Text $safeTail
                $failureCode = switch ($providerStatus.quota) {
                    'exhausted_or_rate_limited' { 'provider_quota_exhausted'; break }
                    'temporarily_overloaded' { 'provider_temporarily_overloaded'; break }
                    default { 'cli_nonzero_exit' }
                }
                $diagnostic = [ordered]@{
                    status = 'error'
                    error_code = $failureCode
                    stage = 'inference'
                    executable = [IO.Path]::GetFileName($agyPath)
                    exitCode = $exitCode
                    model = $Model
                    effort = $effectiveEffortLabel
                    stdoutStderrTail = $safeTail
                    provider = $providerStatus
                    quota_hold = $quotaHold
                }
                throw ($diagnostic | ConvertTo-Json -Compress -Depth 5)
            }

            $outputText = (($output | ForEach-Object { [string]$_ }) -join "`n").Trim()
            if ([string]::IsNullOrWhiteSpace($outputText)) {
                if ($attemptIndex -eq 0) {
                    $retryRequested = $true
                    $retryOutputContract = $true
                    continue
                }
                throw 'Antigravity empty_output: CLI exited successfully but returned no JSON/model output.'
            }

            $jsonResult = Get-LastValidJsonObject -OutputText $outputText
            $jsonText = if ($null -ne $jsonResult) { [string]$jsonResult.json } else { $null }
            $parsed = if ($null -ne $jsonResult) { $jsonResult.parsed } else { $null }

            if ($null -eq $parsed) {
                if ($attemptIndex -eq 0) {
                    $retryRequested = $true
                    $retryOutputContract = $true
                    continue
                }
                throw 'Antigravity invalid_json_output: CLI exited successfully but returned no valid JSON line.'
            }

            if ($parsed.PSObject.Properties['status'] -and [string]$parsed.status -notmatch '^(?i:success|completed|ok)$') {
                $deniedActionText = if ($parsed.PSObject.Properties['denied_actions']) {
                    $parsed.denied_actions | ConvertTo-Json -Compress -Depth 8
                } else { '' }
                $deniedActionKinds = @(@('command','runcommand','read_url') | Where-Object { $deniedActionText -match ('(?i)\b' + [regex]::Escape($_) + '\b') })

                $fieldSummary = @($parsed.PSObject.Properties | ForEach-Object {
                    [ordered]@{
                        name = $_.Name
                        type = if ($null -eq $_.Value) { 'null' } else { $_.Value.GetType().FullName }
                    }
                })

                $rawError = if ($parsed.PSObject.Properties['error']) {
                    if ($parsed.error -is [string]) { $parsed.error } else { $parsed.error | ConvertTo-Json -Compress -Depth 4 }
                } elseif ($parsed.PSObject.Properties['message']) {
                    [string]$parsed.message
                } else { '' }
                $safeErrorTail = Get-RedactedTail -Lines @($rawError) -MaximumCharacters 1000

                $rawResponse = if ($parsed.PSObject.Properties['response']) {
                    if ($parsed.response -is [string]) { $parsed.response } else { $parsed.response | ConvertTo-Json -Compress -Depth 4 }
                } else { '' }
                $safeResponseTail = Get-RedactedTail -Lines @($rawResponse) -MaximumCharacters 1000

                $providerStatus = Get-ProviderFailureStatus -Text ($safeErrorTail + "`n" + $safeResponseTail)
                $quotaHold = Set-AntigravityQuotaHoldFromFailure -Text ($safeErrorTail + "`n" + $safeResponseTail)

                if ($ExecuteChanges -and $null -ne $backupDir) {
                    foreach ($item in $baselineInventory) {
                        $snapFile = Join-Path (Join-Path $backupDir 'snapshot') ($item.relative -replace '/', [IO.Path]::DirectorySeparatorChar)
                        if (Test-Path -LiteralPath $snapFile -PathType Leaf) {
                            Copy-Item -LiteralPath $snapFile -Destination $item.target -Force -ErrorAction Stop
                        }
                    }
                    $currFiles = @(Get-ChildItem -LiteralPath $workspace -Recurse -File -Force)
                    $baseRelMap = @{}
                    foreach ($b in $baselineInventory) { $baseRelMap[$b.relative] = $true }
                    $wsRoot = [IO.Path]::GetFullPath($workspace).TrimEnd([char[]]@('\','/')) + [IO.Path]::DirectorySeparatorChar
                    foreach ($f in $currFiles) {
                        $rel = [IO.Path]::GetFullPath($f.FullName).Substring($wsRoot.Length).Replace('\','/')
                        if (-not $baseRelMap.ContainsKey($rel) -and -not $excludedRelSet.Contains($rel)) {
                            Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop
                        }
                    }
                    if ($null -ne $backupJournalPath) {
                        $journalData.status = 'failed'
                        $journalData.excluded_volatile = @($excludedVolatile)
                        $journalData | Add-Member -NotePropertyName failed_at -NotePropertyValue ([DateTimeOffset]::UtcNow.ToString('o')) -Force
                        Write-CuxDurableJson -Path $backupJournalPath -Value $journalData
                    }
                }

                $diagnostic = [ordered]@{
                    status = 'error'
                    error_code = 'unsuccessful_status'
                    stage = 'status_validation'
                    cli_status = [string]$parsed.status
                    execution_mode = $reportedMode
                    approved_workspace = $workspace
                    backup_path = $backupDir
                    model = $Model
                    effort = $effectiveEffortLabel
                    errorTail = $safeErrorTail
                    responseTail = $safeResponseTail
                    deniedActionKinds = @($deniedActionKinds)
                    topLevelFields = $fieldSummary
                    provider = $providerStatus
                    quota_hold = $quotaHold
                }
                throw ($diagnostic | ConvertTo-Json -Compress -Depth 6)
            }

            if ($parsed.PSObject.Properties['response'] -and [string]::IsNullOrWhiteSpace([string]$parsed.response)) {
                $deniedActionText = if ($parsed.PSObject.Properties['denied_actions']) {
                    $parsed.denied_actions | ConvertTo-Json -Compress -Depth 8
                } else { '' }
                $deniedActionKinds = @(@('command','runcommand','read_url') | Where-Object { $deniedActionText -match ('(?i)\b' + [regex]::Escape($_) + '\b') })
                if ($attemptIndex -eq 0) {
                    $retryRequested = $true
                    $retryOutputContract = $true
                    if ($deniedActionKinds.Count -gt 0) { $retryDeniedAction = $true }
                    continue
                }

                $fieldSummary = @($parsed.PSObject.Properties | ForEach-Object {
                    [ordered]@{
                        name = $_.Name
                        type = if ($null -eq $_.Value) { 'null' } else { $_.Value.GetType().FullName }
                    }
                })
                $safeRawJsonTail = Get-RedactedTail -Lines @($jsonText)
                $diagnostic = [ordered]@{
                    status = 'error'
                    error_code = 'empty_response'
                    stage = 'response_validation'
                    cli_status = [string]$parsed.status
                    execution_mode = $reportedMode
                    approved_workspace = $workspace
                    backup_path = $backupDir
                    model = $Model
                    effort = $effectiveEffortLabel
                    deniedActionKinds = @($deniedActionKinds)
                    deniedActionRepairAttempted = $retryDeniedAction
                    topLevelFields = $fieldSummary
                    rawJsonTail = $safeRawJsonTail
                    provider = Get-ProviderFailureStatus -Text $safeRawJsonTail
                }
                throw ($diagnostic | ConvertTo-Json -Compress -Depth 6)
            }

            $responseText = if ($parsed.PSObject.Properties['response']) { [string]$parsed.response } else { '' }
            $contractValidation = Get-ValidatedResponseContract -ResponseText $responseText
            if (-not $contractValidation.valid) {
                if ($attemptIndex -eq 0) {
                    # Repair a bounded structured draft without resending the original input.
                    if ($null -ne $contractValidation.contract -and $responseText.Length -le 12000) {
                        $draftJson = $contractValidation.contract | ConvertTo-Json -Depth 10 -Compress
                        $missingList = @($contractValidation.missing_fields) -join ', '
                        $attemptPrompts[1] = $rootContract + "`n`nFinal-output repair: complete this existing structured draft. Missing fields: $missingList. Preserve supported facts; do not invent evidence. Do not use command, shell, terminal, read_url, browser, network, or other external actions. Return only the required final JSON object.`nDraft: $draftJson"
                    }
                    # Empty/progress-only or oversized drafts retain the full task for quality.
                    $retryRequested = $true
                    $retryOutputContract = $true
                    continue
                }
                $diagnostic = [ordered]@{
                    status = 'error'
                    error_code = 'invalid_contract'
                    stage = 'contract_validation'
                    cli_status = [string]$parsed.status
                    execution_mode = $reportedMode
                    approved_workspace = $workspace
                    backup_path = $backupDir
                    model = $Model
                    effort = $effectiveEffortLabel
                    missing_fields = @($contractValidation.missing_fields)
                    responseTail = Get-RedactedTail -Lines @($responseText) -MaximumCharacters 1000
                    provider = Get-ProviderFailureStatus -Text $responseText
                }
                throw ($diagnostic | ConvertTo-Json -Compress -Depth 6)
            }

            $finalParsed = $parsed
            $finalContract = $contractValidation.contract
            break
        }

        if ($null -eq $finalParsed) {
            throw 'Antigravity internal_wrapper_error: no validated response was produced.'
        }

        $recordedChanges = @()
        $protectedViolations = @()

        if ($ExecuteChanges) {
            # Post-execution change capture and protected instruction enforcement
            $postInventoryResult = Get-WorkspaceInventory -Root $workspace -DiscoveryStage 'post_execution_inventory' -PreExcludedVolatile $excludedVolatile
            $postInventory = @($postInventoryResult.items)
            $excludedVolatile = @($postInventoryResult.excluded_volatile)
            foreach ($ex in $excludedVolatile) {
                [void]$excludedRelSet.Add([string]$ex.relative)
            }

            $comparison = Compare-WorkspaceInventory -BaselineInventory $baselineInventory -PostInventory $postInventory
            $recordedChanges = @($comparison.changes)
            $protectedChanges = @($comparison.protected_changes)
            $protectedViolations = @($protectedChanges | ForEach-Object { "$($_.operation) protected file: $($_.relative)" })

            # If protected instruction files were altered, rollback immediately and fail closed
            if ($protectedViolations.Count -gt 0) {
                if ($null -ne $backupDir) { Restore-ProtectedChanges -ProtectedChanges $protectedChanges -BackupDirectory $backupDir }
                throw ('Modification of protected instruction file is forbidden: ' + ($protectedViolations -join '; '))
            }

            # Save journal in execute mode
            if ($null -ne $backupJournalPath) {
                $journalData.changes = @($recordedChanges)
                $journalData.status = 'completed'
                $journalData.excluded_volatile = @($excludedVolatile)
                $journalData | Add-Member -NotePropertyName completed_at -NotePropertyValue ([DateTimeOffset]::UtcNow.ToString('o'))
                Write-CuxDurableJson -Path $backupJournalPath -Value $journalData
            }
        }

        $result = [ordered]@{
            execution_mode = $reportedMode
            approved_workspace = $workspace
            backup_path = $backupDir
            manifest_path = $backupManifestPath
            journal_path = $backupJournalPath
            protected_file_enforcement = if ($ExecuteChanges) { 'enabled' } else { 'not_applicable' }
            status = [string]$finalParsed.status
            model = $Model
            effort = $effectiveEffortLabel
            contract = $finalContract
            diagnostics = [ordered]@{
                exit_code = $finalExitCode
                retries = $attemptIndex
                denied_action_repaired = $retryDeniedAction
                output_contract_repaired = $retryOutputContract
                changes_count = $recordedChanges.Count
            }
        }
        if ($IncludeRawResponse) { $result.response = [string]$finalParsed.response }
        return ($result | ConvertTo-Json -Depth 6)
    } catch {
        $caughtFailure = $_
        if ($ExecuteChanges -and $null -ne $backupJournalPath -and [string]$journalData.status -notin @('completed','failed','failed_journal_incomplete')) {
            try {
                $failureInventoryResult = Get-WorkspaceInventory -Root $workspace -DiscoveryStage 'post_failure_inventory' -PreExcludedVolatile $excludedVolatile
                $failureInventory = @($failureInventoryResult.items)
                $excludedVolatile = @($failureInventoryResult.excluded_volatile)
                $failureComparison = Compare-WorkspaceInventory -BaselineInventory $baselineInventory -PostInventory $failureInventory
                $failureChanges = @($failureComparison.changes)
                $failureProtectedChanges = @($failureComparison.protected_changes)
                if ($failureProtectedChanges.Count -gt 0) {
                    Restore-ProtectedChanges -ProtectedChanges $failureProtectedChanges -BackupDirectory $backupDir
                }

                $journalData.changes = @($failureChanges)
                $journalData.status = 'failed'
                $journalData.excluded_volatile = @($excludedVolatile)
                $journalData | Add-Member -NotePropertyName failure_code -NotePropertyValue (Get-NormalizedFailureCode -FailureText ([string]$caughtFailure.Exception.Message)) -Force
                $journalData | Add-Member -NotePropertyName protected_changes_restored -NotePropertyValue ($failureProtectedChanges.Count -gt 0) -Force
                $journalData | Add-Member -NotePropertyName failed_at -NotePropertyValue ([DateTimeOffset]::UtcNow.ToString('o')) -Force
                Write-CuxDurableJson -Path $backupJournalPath -Value $journalData
            } catch {
                $journalData.status = 'failed_journal_incomplete'
                $journalData | Add-Member -NotePropertyName failure_code -NotePropertyValue (Get-NormalizedFailureCode -FailureText ([string]$caughtFailure.Exception.Message)) -Force
                $journalData | Add-Member -NotePropertyName journal_failure -NotePropertyValue 'post_failure_inventory_or_protected_restore_failed' -Force
                $journalData | Add-Member -NotePropertyName failed_at -NotePropertyValue ([DateTimeOffset]::UtcNow.ToString('o')) -Force
                Write-CuxDurableJson -Path $backupJournalPath -Value $journalData
            }
        }
        try {
            $incidentTool = Join-Path $PSScriptRoot 'record-provider-error.ps1'
            if (Test-Path -LiteralPath $incidentTool -PathType Leaf) {
                $attemptNumber = if ($null -ne $attemptIndex -and [int]$attemptIndex -ge 0) { [Math]::Min(100, [int]$attemptIndex + 1) } else { 1 }
                $null = & $incidentTool -Provider antigravity -Model $Model -Stage inference -ErrorCode (Get-NormalizedFailureCode -FailureText ([string]$caughtFailure.Exception.Message)) -PayloadKind mixed -InputCharacters $Prompt.Length -Attempt $attemptNumber
            }
        } catch { }
        throw $caughtFailure
    } finally {
        Pop-Location
    }
} finally {
    if ($null -ne $providerLease) { try { Exit-CuxProviderLease -Lease $providerLease } catch { } }
    foreach ($proxyName in $proxyNames) {
        [Environment]::SetEnvironmentVariable($proxyName, $savedProcessProxy[$proxyName], 'Process')
    }
}

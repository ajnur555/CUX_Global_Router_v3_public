[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$BackupPath,
    [switch]$Preview,
    [switch]$Apply
)

if ($Preview -eq $Apply) {
    throw 'Specify exactly one of -Preview or -Apply'
}

$resolvedBackup = [IO.Path]::GetFullPath($BackupPath)
$backupDir = if (Test-Path -LiteralPath $resolvedBackup -PathType Leaf) {
    Split-Path -Parent $resolvedBackup
} else {
    $resolvedBackup
}

if (-not (Test-Path -LiteralPath $backupDir -PathType Container)) {
    throw "Backup directory does not exist: $backupDir"
}

$manifestPath = Join-Path $backupDir 'manifest.json'
$journalPath = Join-Path $backupDir 'journal.json'
$snapshotDir = Join-Path $backupDir 'snapshot'

if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw "Backup manifest is missing: $manifestPath"
}
if (-not (Test-Path -LiteralPath $journalPath -PathType Leaf)) {
    throw "Backup journal is missing: $journalPath"
}
if (-not (Test-Path -LiteralPath $snapshotDir -PathType Container)) {
    throw "Backup snapshot directory is missing: $snapshotDir"
}

$manifest = [IO.File]::ReadAllText($manifestPath, [Text.UTF8Encoding]::new($false)) | ConvertFrom-Json
$journal = [IO.File]::ReadAllText($journalPath, [Text.UTF8Encoding]::new($false)) | ConvertFrom-Json

if ($manifest.schema_version -ne 1 -or $journal.schema_version -ne 1) {
    throw 'Unsupported backup schema version'
}
if ([string]::IsNullOrWhiteSpace($manifest.approved_workspace)) {
    throw 'Backup manifest does not contain an approved_workspace'
}

$workspace = [IO.Path]::GetFullPath($manifest.approved_workspace)
if (-not (Test-Path -LiteralPath $workspace -PathType Container)) {
    throw "Recorded approved workspace does not exist: $workspace"
}

# Strict target assertions
$root = [IO.Path]::GetPathRoot($workspace).TrimEnd([char[]]@('\','/'))
$workspaceTrimmed = $workspace.TrimEnd([char[]]@('\','/'))
if ($workspaceTrimmed.Equals($root, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Recorded workspace is a filesystem root: $workspace"
}
$userProfile = [IO.Path]::GetFullPath([Environment]::GetFolderPath('UserProfile')).TrimEnd([char[]]@('\','/'))
if ($workspaceTrimmed.Equals($userProfile, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Recorded workspace is user profile: $workspace"
}

$codexHome = if ([string]::IsNullOrWhiteSpace($manifest.codex_home)) {
    Join-Path $userProfile '.codex'
} else {
    [IO.Path]::GetFullPath($manifest.codex_home)
}
$codexHomeTrimmed = $codexHome.TrimEnd([char[]]@('\','/'))
if ($workspaceTrimmed.Equals($codexHomeTrimmed, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Recorded workspace is CODEX_HOME: $workspace"
}
if ($workspaceTrimmed.StartsWith($codexHomeTrimmed + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Recorded workspace is under CODEX_HOME: $workspace"
}

function Get-FileSha256([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    $hashObj = Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop
    if ($null -eq $hashObj -or [string]::IsNullOrWhiteSpace($hashObj.Hash)) {
        throw "Failed to compute SHA256 for $($Path): null or empty hash"
    }
    return $hashObj.Hash.ToLowerInvariant()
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
    if ($normalized -match '(?i)\.(ps1|psm1|psd1|bat|cmd|sh|bash|py|js|mjs|cjs|vbs|wsf)$') { return $true }
    if ($normalized -match '(?i)(^|/)(rclone\.conf|settings(\.[^/]+)?|config(\.[^/]+)?)$' -or
        $normalized -match '(?i)(\.conf|\.config|\.settings|settings\.|config\.)') { return $true }
    if ($normalized -match '(?i)(credential|auth|session|token|secret)') { return $true }
    if ($normalized -match '(?i)(^|/)PinnedFolders(/|$)') { return $true }
    if ($normalized -match '(?i)(AGENTS|developer-instructions)') { return $true }
    return $false
}

function Test-IsProvenVolatileLogPath([string]$RelativePath) {
    $normalized = $RelativePath.Replace('\', '/').TrimStart('/')
    if (Test-IsSensitiveOrProtectedPath $normalized) { return $false }
    if ($normalized -match '(?i)^Logs/.+\.(log|txt|out|err|journal)(\.[0-9]+)?$') {
        return $true
    }
    return $false
}

function Assert-SafeRelativePath([string]$Root, [string]$Relative) {
    if ([string]::IsNullOrWhiteSpace($Relative) -or [IO.Path]::IsPathRooted($Relative)) {
        throw "Unsafe relative path in backup: $Relative"
    }
    $segments = @($Relative.Replace('\', '/').Split('/'))
    if ($segments.Count -eq 0 -or @($segments | Where-Object { $_ -in @('', '.', '..') }).Count -gt 0) {
        throw "Unsafe path traversal in backup relative path: $Relative"
    }
    $resolved = [IO.Path]::GetFullPath((Join-Path $Root ($segments -join [IO.Path]::DirectorySeparatorChar)))
    $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd([char[]]@('\','/')) + [IO.Path]::DirectorySeparatorChar
    if (-not $resolved.StartsWith($rootFull, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Target escapes root: $Relative"
    }
    return $resolved
}

# Validate excluded_volatile entries in manifest and journal
$manifestExcluded = @()
if ($manifest.PSObject.Properties['excluded_volatile'] -and $null -ne $manifest.excluded_volatile) {
    $manifestExcluded = @($manifest.excluded_volatile)
}
$journalExcluded = @()
if ($journal.PSObject.Properties['excluded_volatile'] -and $null -ne $journal.excluded_volatile) {
    $journalExcluded = @($journal.excluded_volatile)
}

$validatedExcludedSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($ex in $manifestExcluded) {
    if ($null -eq $ex -or [string]::IsNullOrWhiteSpace($ex.relative)) {
        throw 'Invalid excluded_volatile entry in manifest: missing relative path'
    }
    $rel = [string]$ex.relative
    [void](Assert-SafeRelativePath $workspace $rel)
    if (Test-IsSensitiveOrProtectedPath $rel) {
        throw "Invalid excluded_volatile entry in manifest: sensitive or protected path cannot be excluded ($rel)"
    }
    if (-not (Test-IsProvenVolatileLogPath $rel)) {
        throw "Invalid excluded_volatile entry in manifest: path is outside volatile log allowlist ($rel)"
    }
    [void]$validatedExcludedSet.Add($rel)
}

foreach ($ex in $journalExcluded) {
    if ($null -eq $ex -or [string]::IsNullOrWhiteSpace($ex.relative)) {
        throw 'Invalid excluded_volatile entry in journal: missing relative path'
    }
    $rel = [string]$ex.relative
    if (-not $validatedExcludedSet.Contains($rel)) {
        throw "Unvalidated excluded_volatile path present in journal: $rel"
    }
}

# Verify snapshot file integrity
$baselineInventory = @($manifest.baseline_inventory)
foreach ($item in $baselineInventory) {
    $snapFile = Assert-SafeRelativePath $snapshotDir ([string]$item.relative)
    if (-not (Test-Path -LiteralPath $snapFile -PathType Leaf)) {
        throw "Snapshot file is missing: $($item.relative)"
    }
    $snapHash = Get-FileSha256 $snapFile
    if ($snapHash -ne $item.sha256) {
        throw "Snapshot file hash mismatch for $($item.relative): expected $($item.sha256), got $snapHash"
    }
    if ((Get-Item -LiteralPath $snapFile).Length -ne $item.size) {
        throw "Snapshot file size mismatch for $($item.relative)"
    }
}

# Detect later conflicting edits and plan restore/removal
$conflicts = @()
$actions = @()
$baselineMap = @{}
foreach ($b in $baselineInventory) { $baselineMap[[string]$b.relative] = $b }

$recordedChanges = @($journal.changes)
$changedRelSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($c in $recordedChanges) {
    [void]$changedRelSet.Add([string]$c.relative)
}

# Check changes recorded by the execution
foreach ($change in $recordedChanges) {
    $rel = [string]$change.relative
    if ($validatedExcludedSet.Contains($rel)) {
        throw "Excluded volatile path cannot be recorded as a change in journal: $rel"
    }
    $targetPath = Assert-SafeRelativePath $workspace $rel
    $op = [string]$change.operation
    $beforeSha = if ($null -ne $change.before_sha256) { [string]$change.before_sha256 } else { $null }
    $afterSha = if ($null -ne $change.after_sha256) { [string]$change.after_sha256 } else { $null }

    $exists = Test-Path -LiteralPath $targetPath -PathType Leaf
    $currentSha = if ($exists) { Get-FileSha256 $targetPath } else { $null }

    if ($op -eq 'modify') {
        if (-not $exists) {
            $conflicts += "Target missing for modified file: $rel"
        } elseif ($currentSha -eq $afterSha) {
            $actions += [ordered]@{ operation='restore'; relative=$rel; target=$targetPath; before_sha256=$beforeSha }
        } elseif ($currentSha -eq $beforeSha) {
            # Already restored or reverted
        } else {
            $conflicts += "Conflicting later edit detected for $rel (current=$currentSha, expected=$afterSha)"
        }
    } elseif ($op -eq 'delete') {
        if (-not $exists) {
            $actions += [ordered]@{ operation='restore'; relative=$rel; target=$targetPath; before_sha256=$beforeSha }
        } elseif ($currentSha -eq $beforeSha) {
            # Already restored
        } else {
            $conflicts += "Conflicting file present where deleted file expected: $rel (current=$currentSha)"
        }
    } elseif ($op -eq 'create') {
        if ($exists) {
            if ($currentSha -eq $afterSha) {
                $actions += [ordered]@{ operation='remove'; relative=$rel; target=$targetPath; after_sha256=$afterSha }
            } else {
                $conflicts += "Conflicting later edit in created file: $rel (current=$currentSha, expected=$afterSha)"
            }
        }
    }
}

# Check baseline files that were NOT changed by this execution for later tampering
foreach ($b in $baselineInventory) {
    $rel = [string]$b.relative
    if ($changedRelSet.Contains($rel) -or $validatedExcludedSet.Contains($rel)) { continue }
    $targetPath = Assert-SafeRelativePath $workspace $rel
    if (-not (Test-Path -LiteralPath $targetPath -PathType Leaf)) {
        $conflicts += "Untouched baseline file missing: $rel"
    } else {
        $currentSha = Get-FileSha256 $targetPath
        if ($currentSha -ne $b.sha256) {
            $conflicts += "Untouched baseline file altered: $rel (current=$currentSha, expected=$($b.sha256))"
        }
    }
}

if ($conflicts.Count -gt 0) {
    throw ('Rollback refused because later edits exist: ' + ($conflicts -join '; '))
}

$restoreOrRemove = @($actions | ForEach-Object { "$($_.operation):$($_.relative)" })

if ($Preview) {
    $previewResult = [ordered]@{
        mode = 'preview'
        status = 'PREVIEW'
        backup_path = $backupDir
        approved_workspace = $workspace
        execution_id = [string]$manifest.execution_id
        restore_or_remove = $restoreOrRemove
        actions_count = $actions.Count
    }
    return ($previewResult | ConvertTo-Json -Depth 6)
}

# Apply rollback
$restored = @()
$removed = @()

foreach ($act in $actions) {
    $targetPath = $act.target
    $rel = $act.relative
    if ($act.operation -eq 'restore') {
        $sourceFile = Assert-SafeRelativePath $snapshotDir $rel
        $parent = Split-Path -Parent $targetPath
        if (-not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        Copy-Item -LiteralPath $sourceFile -Destination $targetPath -Force -ErrorAction Stop
        $verifiedHash = Get-FileSha256 $targetPath
        if ($verifiedHash -ne $act.before_sha256) {
            throw "Restored file hash mismatch for $rel"
        }
        $restored += $rel
    } elseif ($act.operation -eq 'remove') {
        if (Test-Path -LiteralPath $targetPath -PathType Leaf) {
            Remove-Item -LiteralPath $targetPath -Force -ErrorAction Stop
        }
        $removed += $rel
    }
}

$applyResult = [ordered]@{
    mode = 'apply'
    status = 'ROLLED_BACK'
    backup_path = $backupDir
    approved_workspace = $workspace
    execution_id = [string]$manifest.execution_id
    restored = $restored
    removed = $removed
}
return ($applyResult | ConvertTo-Json -Depth 6)

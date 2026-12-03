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
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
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

$conflicts = @()
$actions = @()
$baselineMap = @{}
foreach ($b in $baselineInventory) { $baselineMap[[string]$b.relative] = $b }

$recordedChanges = @($journal.changes)
$changedRelSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($c in $recordedChanges) {
    [void]$changedRelSet.Add([string]$c.relative)
}

foreach ($change in $recordedChanges) {
    $rel = [string]$change.relative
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
            # Already restored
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

foreach ($b in $baselineInventory) {
    $rel = [string]$b.relative
    if ($changedRelSet.Contains($rel)) { continue }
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
        Copy-Item -LiteralPath $sourceFile -Destination $targetPath -Force
        $verifiedHash = Get-FileSha256 $targetPath
        if ($verifiedHash -ne $act.before_sha256) {
            throw "Restored file hash mismatch for $rel"
        }
        $restored += $rel
    } elseif ($act.operation -eq 'remove') {
        if (Test-Path -LiteralPath $targetPath -PathType Leaf) {
            Remove-Item -LiteralPath $targetPath -Force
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

param([Parameter(Mandatory=$true)][string]$BackupPath, [switch]$Preview, [switch]$Apply)
. (Join-Path $PSScriptRoot 'Cux.Common.ps1')
if ($Preview -eq $Apply) { throw 'Specify exactly one of -Preview or -Apply' }
$backup = [IO.Path]::GetFullPath($BackupPath)
$codexHome = Get-CuxCodexHome
if (-not (Test-Path -LiteralPath $codexHome -PathType Container)) { throw 'CODEX_HOME directory missing' }
Assert-CuxNoReparse $codexHome
$backupBase = Join-Path (Join-Path $codexHome 'cux-v3-backups') (Get-CuxMachineId $codexHome)
Assert-CuxPathUnderRoot -Target $backup -Root $backupBase
$journalPath = Join-Path $backup 'install-journal.json'
$snapshotManifestPath = Join-Path $backup 'snapshot-manifest.json'
if (-not (Test-Path -LiteralPath $journalPath -PathType Leaf) -or -not (Test-Path -LiteralPath $snapshotManifestPath -PathType Leaf)) { throw 'Backup journal or snapshot manifest missing' }
$journal = Get-CuxUtf8Text $journalPath | ConvertFrom-Json
$snapshotManifest = Get-CuxUtf8Text $snapshotManifestPath | ConvertFrom-Json
if ([IO.Path]::GetFullPath($journal.codex_home) -ne [IO.Path]::GetFullPath($codexHome)) { throw 'Backup belongs to another CODEX_HOME' }
if ([IO.Path]::GetFullPath($journal.backup_path) -ne $backup) { throw 'Install journal backup path mismatch' }
if ([IO.Path]::GetFullPath($snapshotManifest.codex_home) -ne [IO.Path]::GetFullPath($codexHome)) { throw 'Snapshot manifest belongs to another CODEX_HOME' }
$lockDirectory = Join-Path $codexHome 'cux-v3-local'
if (-not (Test-Path -LiteralPath $lockDirectory)) { New-Item -ItemType Directory -Path $lockDirectory | Out-Null }
Assert-CuxNoReparse $lockDirectory
$lockPath = Join-Path $lockDirectory 'install.lock'
try { $rollbackLock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) } catch { throw 'Another CUX install or rollback is active' }
try {

$conflicts = @()
$rollbackNeeded = @{}
$changeTargets = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
function Get-JournalOperation($Change) {
    $property = $Change.PSObject.Properties['operation']
    if (-not $property) { return 'install' }
    return [string]$property.Value
}
foreach ($change in $journal.changes) {
    Assert-CuxTargetUnderHome $change.target $codexHome
    if (-not $changeTargets.Add([IO.Path]::GetFullPath($change.target))) { throw "Duplicate install journal target: $($change.target)" }
    if ($change.status -notin @('intent','written')) { throw "Invalid install journal change status: $($change.status)" }
    $operation = Get-JournalOperation $change
    if ($operation -notin @('install','retire')) { throw "Invalid install journal operation: $operation" }
    $resolvedRelative = Resolve-CuxSafeRelativePath -Root $codexHome -Relative ([string]$change.relative)
    if ($resolvedRelative -ne [IO.Path]::GetFullPath($change.target)) { throw "Install journal relative path mismatch: $($change.relative)" }
    if ($operation -eq 'install' -and [string]$change.after_sha256 -notmatch '^[a-f0-9]{64}$') { throw "Invalid installed hash: $($change.relative)" }
    if ($operation -eq 'retire') {
        if ($null -ne $change.after_sha256) { throw "Retired asset must have a null after hash: $($change.relative)" }
        if ([string]$change.relative -notin @(Get-CuxRetiredAssetRelativePaths)) { throw "Retired asset is not allowlisted: $($change.relative)" }
    }
    if ([bool]$change.before_existed) {
        if ([string]$change.before_sha256 -notmatch '^[a-f0-9]{64}$') { throw "Invalid original hash: $($change.relative)" }
    } elseif ($null -ne $change.before_sha256) { throw "Unexpected original hash for created file: $($change.relative)" }
    $kind = Get-CuxPathKind $change.target
    if ($kind -eq 'other') { $conflicts += $change.target; continue }
    $currentHash = if ($kind -eq 'file') { Get-CuxSha256 $change.target } else { $null }
    if ($operation -eq 'retire') {
        if ([bool]$change.before_existed -and $kind -eq 'missing') { $rollbackNeeded[$change.target] = $true }
        elseif ([bool]$change.before_existed -and $kind -eq 'file' -and $currentHash -eq $change.before_sha256) { $rollbackNeeded[$change.target] = $false }
        elseif (-not [bool]$change.before_existed -and $kind -eq 'missing') { $rollbackNeeded[$change.target] = $false }
        else { $conflicts += $change.target }
    } else {
        if ($kind -eq 'file' -and $currentHash -eq $change.after_sha256) { $rollbackNeeded[$change.target] = $true }
        elseif ($kind -eq 'file' -and [bool]$change.before_existed -and $currentHash -eq $change.before_sha256) { $rollbackNeeded[$change.target] = $false }
        elseif ($kind -eq 'missing' -and -not [bool]$change.before_existed) { $rollbackNeeded[$change.target] = $false }
        else { $conflicts += $change.target }
    }
}
if ($conflicts.Count) { throw ('Rollback refused because later edits exist: ' + ($conflicts -join ', ')) }

$snapshotEntries = @{}
foreach ($file in $snapshotManifest.files) {
    $saved = Resolve-CuxSafeRelativePath -Root (Join-Path $backup 'snapshot') -Relative ([string]$file.path)
    if ($snapshotEntries.ContainsKey([string]$file.path)) { throw "Duplicate snapshot manifest entry: $($file.path)" }
    $snapshotEntries[[string]$file.path] = [string]$file.sha256
    if (-not (Test-Path -LiteralPath $saved -PathType Leaf) -or (Get-CuxSha256 $saved) -ne $file.sha256) { throw "Backup file failed hash validation: $($file.path)" }
    if ([long]$file.size -ne (Get-Item -LiteralPath $saved).Length) { throw "Backup file failed size validation: $($file.path)" }
}
foreach ($change in $journal.changes) {
    if ([bool]$change.before_existed -and (-not $snapshotEntries.ContainsKey([string]$change.relative) -or $snapshotEntries[[string]$change.relative] -ne [string]$change.before_sha256)) {
        throw "Original file is not bound to snapshot manifest: $($change.relative)"
    }
}

if ($Preview) {
    $needed = @($journal.changes | Where-Object { $rollbackNeeded[$_.target] } | ForEach-Object { $_.relative })
    [ordered]@{mode='preview'; backup=$backup; codex_home=$codexHome; restore_or_remove=$needed; refuses_later_edits=$true; recursive_delete=$false; restart_required=$true} | ConvertTo-Json -Depth 6
    return
}

$rollbackJournal = [ordered]@{schema_version=1; status='in_progress'; started_at=[DateTimeOffset]::UtcNow.ToString('o'); source_install_journal=$journalPath; actions=@()}
$rollbackJournalPath = Join-Path $backup 'rollback-journal.json'
function Save-RollbackJournal { Write-CuxAtomicText $rollbackJournalPath (($rollbackJournal | ConvertTo-Json -Depth 8) + "`n") }
Save-RollbackJournal

try {
    $changes = @($journal.changes)
    [array]::Reverse($changes)
    foreach ($change in $changes) {
        if ($change.status -notin @('intent','written') -or -not $rollbackNeeded[$change.target]) { continue }
        Assert-CuxTargetUnderHome $change.target $codexHome
        $operation = Get-JournalOperation $change
        $action = [ordered]@{target=$change.target; status='intent'; type=if ($operation -eq 'retire') {'restore-retired-file'} elseif ($change.before_existed) {'restore'} else {'remove-created-file'}}
        $rollbackJournal.actions += $action; Save-RollbackJournal
        if ($change.before_existed) {
            $saved = Resolve-CuxSafeRelativePath -Root (Join-Path $backup 'snapshot') -Relative ([string]$change.relative)
            if ((Get-CuxSha256 $saved) -ne $change.before_sha256) { throw "Changed-file backup mismatch: $($change.relative)" }
            Copy-CuxAtomicFile $saved $change.target
        } else {
            if (Test-Path -LiteralPath $change.target -PathType Leaf) { Remove-Item -LiteralPath $change.target -Force }
        }
        if ($change.before_existed) {
            if ((Get-CuxSha256 $change.target) -ne $change.before_sha256) { throw "Rollback result hash mismatch: $($change.target)" }
        } elseif ((Get-CuxPathKind $change.target) -ne 'missing') { throw "Rollback failed to remove created file: $($change.target)" }
        $action.status='done'; Save-RollbackJournal
    }
    $rollbackJournal.status='complete'; $rollbackJournal.completed_at=[DateTimeOffset]::UtcNow.ToString('o'); Save-RollbackJournal
    [ordered]@{status='ROLLED_BACK'; backup=$backup; codex_home=$codexHome; journal=$rollbackJournalPath; restart_required=$true} | ConvertTo-Json
} catch {
    $rollbackJournal.status='partial_failure'; $rollbackJournal.error=$_.Exception.Message; Save-RollbackJournal
    throw
}
} finally {
    if ($null -ne $rollbackLock) { $rollbackLock.Dispose() }
}

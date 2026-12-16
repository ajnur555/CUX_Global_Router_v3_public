param(
    [Parameter(Mandatory=$true)][string]$Plan,
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ApprovedPlanSha256
)
. (Join-Path $PSScriptRoot 'Cux.Common.ps1')
$planPath = [IO.Path]::GetFullPath($Plan)
if (-not (Test-Path -LiteralPath $planPath -PathType Leaf)) { throw 'Approved plan file missing' }
$planBytes = [IO.File]::ReadAllBytes($planPath)
if ((Get-CuxBytesSha256 $planBytes) -ne $ApprovedPlanSha256.ToLowerInvariant()) { throw 'Approved plan SHA256 mismatch' }
$planData = [Text.UTF8Encoding]::new($false).GetString($planBytes) | ConvertFrom-Json
$actualProjectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$projectRoot = [IO.Path]::GetFullPath($planData.project_root)
if ($projectRoot -ne $actualProjectRoot) { throw 'Plan belongs to another portable project' }
$codexHome = Get-CuxCodexHome
if (-not (Test-Path -LiteralPath $codexHome -PathType Container)) { throw 'CODEX_HOME directory missing' }
Assert-CuxNoReparse $codexHome
if ($planData.schema_version -ne 1 -or $planData.kit_version -ne '3.0.0') { throw 'Unsupported install plan version' }
if ([IO.Path]::GetFullPath($planData.codex_home) -ne [IO.Path]::GetFullPath($codexHome)) { throw 'Plan belongs to another CODEX_HOME' }
if ($planData.machine_id -ne (Get-CuxMachineId $codexHome)) { throw 'Plan machine identity mismatch' }
if ((Get-CuxSha256 (Join-Path $projectRoot 'manifest.json')) -ne $planData.source_manifest_sha256) { throw 'Portable manifest changed after preview' }
$null = Test-CuxPortableManifest $projectRoot
$manifest = [IO.File]::ReadAllText((Join-Path $projectRoot 'manifest.json')) | ConvertFrom-Json
$manifestPaths = @($manifest.files | ForEach-Object { [string]$_.path })
foreach ($required in @('AGENTS.md', 'developer-instructions.txt', 'cux-v3/registry.json',
    'cux-v3/policies/TASK_SEPARATION.md', 'cux-v3/templates/TASK_CARD.md',
    'cux-v3/templates/FEATURE_FLAGS_AND_SHADOW.md', 'cux-v3/tools/cux_stream_guard.py')) {
    if ($manifestPaths -cnotcontains $required) { throw "Required CUX asset absent from manifest: $required" }
}
if (Test-Path -LiteralPath (Join-Path $codexHome 'AGENTS.override.md')) { throw 'AGENTS.override.md appeared after preview; refusing apply' }

$agentsTarget = Join-Path $codexHome 'AGENTS.md'
$configTarget = Join-Path $codexHome 'config.toml'
$hooksTarget = Join-Path $codexHome 'hooks.json'
$bootstrap = @($planData.bootstrap)
if ($bootstrap.Count -ne 3 -or $bootstrap[0].kind -ne 'agents' -or $bootstrap[1].kind -ne 'config' -or $bootstrap[2].kind -ne 'hooks') { throw 'Install plan bootstrap set is invalid' }
if ([IO.Path]::GetFullPath($bootstrap[0].target) -ne [IO.Path]::GetFullPath($agentsTarget) -or [IO.Path]::GetFullPath($bootstrap[1].target) -ne [IO.Path]::GetFullPath($configTarget) -or [IO.Path]::GetFullPath($bootstrap[2].target) -ne [IO.Path]::GetFullPath($hooksTarget)) { throw 'Install plan bootstrap targets are invalid' }
$pythonExecutable = [string]$bootstrap[2].python_executable
if (-not $pythonExecutable -or -not [IO.Path]::IsPathRooted($pythonExecutable)) { throw 'Install plan prompt hook Python path is invalid' }
$null = Get-CuxPythonVersion $pythonExecutable
$expectedAssets = @()
foreach ($source in Get-ChildItem -LiteralPath (Join-Path $projectRoot 'agents') -Filter 'cux_v3_*.toml' -File | Sort-Object Name) {
    $sourceSha256 = Get-CuxSha256 $source.FullName
    $expectedAssets += [ordered]@{ source=(Get-CuxRelativePath $projectRoot $source.FullName).Replace('\','/'); target=(Join-Path (Join-Path $codexHome 'agents') $source.Name); transform='copy'; source_sha256=$sourceSha256; after_sha256=$sourceSha256 }
}
foreach ($source in Get-CuxTreeFiles (Join-Path $projectRoot 'cux-v3')) {
    $relative = Get-CuxRelativePath (Join-Path $projectRoot 'cux-v3') $source.FullName
    $sourceSha256 = Get-CuxSha256 $source.FullName
    $transform = 'copy'
    $afterSha256 = $sourceSha256
    if ($relative.Replace('\','/') -eq 'registry.json') {
        $transform = 'machine_registry_projection_v1'
        $projectedRegistry = Get-CuxMachineRegistryProjectionText (Get-CuxUtf8Text $source.FullName) ([string]$planData.machine_id)
        $afterSha256 = Get-CuxTextSha256 $projectedRegistry
    }
    $expectedAssets += [ordered]@{ source=(Get-CuxRelativePath $projectRoot $source.FullName).Replace('\','/'); target=(Join-Path (Join-Path $codexHome 'cux-v3') $relative); transform=$transform; source_sha256=$sourceSha256; after_sha256=$afterSha256 }
}
foreach ($source in Get-CuxTreeFiles (Join-Path $projectRoot 'portable-skills')) {
    $relative = Get-CuxRelativePath (Join-Path $projectRoot 'portable-skills') $source.FullName
    $sourceSha256 = Get-CuxSha256 $source.FullName
    $expectedAssets += [ordered]@{ source=(Get-CuxRelativePath $projectRoot $source.FullName).Replace('\','/'); target=(Join-Path (Join-Path $codexHome 'skills') $relative); transform='copy'; source_sha256=$sourceSha256; after_sha256=$sourceSha256 }
}
$plannedAssets = @($planData.assets)
if ($plannedAssets.Count -ne $expectedAssets.Count) { throw 'Install plan asset count is invalid' }
for ($i = 0; $i -lt $expectedAssets.Count; $i++) {
    $planned = $plannedAssets[$i]; $expected = $expectedAssets[$i]
    if ([string]$planned.source -ne $expected.source -or [IO.Path]::GetFullPath($planned.target) -ne [IO.Path]::GetFullPath($expected.target) -or [string]$planned.transform -ne $expected.transform -or [string]$planned.source_sha256 -ne $expected.source_sha256 -or [string]$planned.after_sha256 -ne $expected.after_sha256) { throw "Install plan asset mapping is invalid at index $i" }
}
$expectedRetiredAssets = @()
foreach ($relative in Get-CuxRetiredAssetRelativePaths) {
    $expectedRetiredAssets += [ordered]@{operation='retire'; relative=$relative; target=(Resolve-CuxSafeRelativePath -Root $codexHome -Relative $relative); after_sha256=$null}
}
$plannedRetiredAssets = @($planData.retired_assets)
if ($plannedRetiredAssets.Count -ne $expectedRetiredAssets.Count) { throw 'Install plan retired asset count is invalid' }
for ($i = 0; $i -lt $expectedRetiredAssets.Count; $i++) {
    $planned = $plannedRetiredAssets[$i]; $expected = $expectedRetiredAssets[$i]
    if ([string]$planned.operation -ne 'retire' -or [string]$planned.relative -ne $expected.relative -or [IO.Path]::GetFullPath($planned.target) -ne [IO.Path]::GetFullPath($expected.target) -or $null -ne $planned.after_sha256) { throw "Install plan retired asset mapping is invalid at index $i" }
}

$lockDirectory = Join-Path $codexHome 'cux-v3-local'
if (-not (Test-Path -LiteralPath $lockDirectory)) { New-Item -ItemType Directory -Path $lockDirectory | Out-Null }
Assert-CuxNoReparse $lockDirectory
$lockPath = Join-Path $lockDirectory 'install.lock'
try { $installLock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) } catch { throw 'Another CUX install or rollback is active' }
try {

foreach ($entry in @($planData.bootstrap) + @($planData.assets) + @($planData.retired_assets)) {
    Assert-CuxTargetUnderHome $entry.target $codexHome
    Assert-CuxExpectedFileHash -Path $entry.target -ExpectedSha256 $entry.before_sha256 -Context 'Target changed after preview'
}
foreach ($asset in $planData.assets) {
    $source = Join-Path $projectRoot $asset.source
    if ((Get-CuxSha256 $source) -ne $asset.source_sha256) { throw "Source changed after preview: $($asset.source)" }
}

$currentAgents = if (Test-Path -LiteralPath $agentsTarget) { Get-CuxUtf8Text $agentsTarget } else { '' }
$currentConfig = Get-CuxUtf8Text $configTarget
$currentHooks = if (Test-Path -LiteralPath $hooksTarget -PathType Leaf) { Get-CuxStrictUtf8Text $hooksTarget } else { $null }
$afterAgents = Get-CuxPatchedAgents $currentAgents (Get-CuxUtf8Text (Join-Path $projectRoot 'AGENTS.md'))
$afterConfig = Get-CuxPatchedConfig $currentConfig (Get-CuxUtf8Text (Join-Path $projectRoot 'developer-instructions.txt'))
$afterHooks = Get-CuxPatchedHooks $currentHooks $codexHome $pythonExecutable
if ((Get-CuxTextSha256 $afterAgents) -ne $planData.bootstrap[0].after_sha256) { throw 'AGENTS output no longer matches approved plan' }
if ((Get-CuxTextSha256 $afterConfig) -ne $planData.bootstrap[1].after_sha256) { throw 'Config output no longer matches approved plan' }
if ((Get-CuxTextSha256 $afterHooks) -ne $planData.bootstrap[2].after_sha256) { throw 'hooks.json output no longer matches approved plan' }
if ((Get-CuxConfigUnmanagedSha $currentConfig) -ne $planData.bootstrap[1].unmanaged_before_sha256 -or (Get-CuxConfigUnmanagedSha $afterConfig) -ne $planData.bootstrap[1].unmanaged_after_sha256) { throw 'Unmanaged config preservation check failed' }

$machineId = $planData.machine_id
$timestamp = [DateTimeOffset]::UtcNow.ToString('yyyyMMddTHHmmssZ') + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8)
$backupRoot = Join-Path $codexHome ("cux-v3-backups\$machineId\$timestamp")
$backupBase = Join-Path (Join-Path $codexHome 'cux-v3-backups') $machineId
Assert-CuxPathUnderRoot -Target $backupRoot -Root $backupBase
$snapshotRoot = Join-Path $backupRoot 'snapshot'
New-Item -ItemType Directory -Path $snapshotRoot -Force | Out-Null

$snapshotFiles = @()
foreach ($relative in @('AGENTS.md','AGENTS.override.md','config.toml','hooks.json')) {
    $source = Join-Path $codexHome $relative
    if (Test-Path -LiteralPath $source -PathType Leaf) {
        Assert-CuxNoReparse $source
        $dest = Join-Path $snapshotRoot $relative
        $parent = Split-Path -Parent $dest; if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent | Out-Null }
        Copy-Item -LiteralPath $source -Destination $dest
        if ((Get-CuxSha256 $dest) -ne (Get-CuxSha256 $source)) { throw "Backup verification failed: $relative" }
        $snapshotFiles += [ordered]@{path=$relative.Replace('\','/'); sha256=(Get-CuxSha256 $source); size=(Get-Item -LiteralPath $source).Length}
    }
}
foreach ($directory in @('agents','rules','orchestration-kit','cux-v3','skills\antigravity-route','skills\gemini-routing')) {
    $sourceRoot = Join-Path $codexHome $directory
    if (-not (Test-Path -LiteralPath $sourceRoot)) { continue }
    foreach ($source in Get-CuxTreeFiles $sourceRoot) {
        Assert-CuxNoReparse $source.FullName
        $relative = Get-CuxRelativePath $codexHome $source.FullName
        $dest = Join-Path $snapshotRoot $relative
        $parent = Split-Path -Parent $dest; if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent | Out-Null }
        Copy-Item -LiteralPath $source.FullName -Destination $dest
        if ((Get-CuxSha256 $dest) -ne (Get-CuxSha256 $source.FullName)) { throw "Backup verification failed: $relative" }
        $snapshotFiles += [ordered]@{path=$relative.Replace('\','/'); sha256=(Get-CuxSha256 $source.FullName); size=$source.Length}
    }
}
$snapshotManifest = [ordered]@{schema_version=1; created_at=[DateTimeOffset]::UtcNow.ToString('o'); codex_home=$codexHome; files=@($snapshotFiles); excluded=@($planData.excluded)}
Write-CuxAtomicText -Path (Join-Path $backupRoot 'snapshot-manifest.json') -Text (($snapshotManifest | ConvertTo-Json -Depth 8) + "`n")

$journal = [ordered]@{schema_version=1; status='in_progress'; started_at=[DateTimeOffset]::UtcNow.ToString('o'); codex_home=$codexHome; project_root=$projectRoot; approved_plan_sha256=$ApprovedPlanSha256.ToLowerInvariant(); backup_path=$backupRoot; config_unmanaged_sha256=$planData.bootstrap[1].unmanaged_after_sha256; retired_assets=@($planData.retired_assets | ForEach-Object {$_.relative}); changes=@(); new_session_required=$true}
$journalPath = Join-Path $backupRoot 'install-journal.json'
function Save-Journal { Write-CuxAtomicText -Path $journalPath -Text (($journal | ConvertTo-Json -Depth 10) + "`n") }
Save-Journal

function Install-File([string]$Source, [string]$Target, [AllowNull()][string]$ExpectedBefore, [string]$ExpectedAfter) {
    Assert-CuxTargetUnderHome $Target $codexHome
    Assert-CuxExpectedFileHash -Path $Target -ExpectedSha256 $ExpectedBefore -Context 'Target changed immediately before write'
    $beforeHash = Get-CuxSha256 $Target
    $relative = (Get-CuxRelativePath $codexHome $Target).Replace('\','/')
    $change = [ordered]@{operation='install'; target=$Target; relative=$relative; before_existed=($null -ne $beforeHash); before_sha256=$beforeHash; after_sha256=$ExpectedAfter; status='intent'}
    $journal.changes += $change; Save-Journal
    Copy-CuxAtomicFile $Source $Target
    if ((Get-CuxSha256 $Target) -ne $ExpectedAfter) { throw "Post-write hash mismatch: $Target" }
    $change.status='written'; Save-Journal
}

function Retire-File([string]$Target, [AllowNull()][string]$ExpectedBefore) {
    $allowed = @(Get-CuxRetiredAssetRelativePaths)
    Assert-CuxTargetUnderHome $Target $codexHome
    $relative = (Get-CuxRelativePath $codexHome $Target).Replace('\','/')
    if ($relative -notin $allowed) { throw "Retired asset is not allowlisted: $relative" }
    Assert-CuxExpectedFileHash -Path $Target -ExpectedSha256 $ExpectedBefore -Context 'Retired asset changed immediately before removal'
    $beforeHash = Get-CuxSha256 $Target
    $change = [ordered]@{operation='retire'; target=$Target; relative=$relative; before_existed=($null -ne $beforeHash); before_sha256=$beforeHash; after_sha256=$null; status='intent'}
    $journal.changes += $change; Save-Journal
    if ($null -ne $beforeHash) { Remove-Item -LiteralPath $Target -Force }
    if ((Get-CuxPathKind $Target) -ne 'missing') { throw "Retired asset removal failed: $Target" }
    $change.status='written'; Save-Journal
}

try {
    foreach ($asset in $planData.assets) {
        $source = Join-Path $projectRoot $asset.source
        if ([string]$asset.transform -eq 'copy') {
            Install-File $source $asset.target $asset.before_sha256 $asset.after_sha256
        } elseif ([string]$asset.transform -eq 'machine_registry_projection_v1') {
            $registryTemp = Join-Path $backupRoot 'registry.projected.tmp'
            $projectedRegistry = Get-CuxMachineRegistryProjectionText (Get-CuxUtf8Text $source) $machineId
            Write-CuxAtomicText $registryTemp $projectedRegistry
            if ((Get-CuxSha256 $registryTemp) -ne [string]$asset.after_sha256) { throw 'Projected registry no longer matches approved plan' }
            Install-File $registryTemp $asset.target $asset.before_sha256 $asset.after_sha256
        } else { throw "Unsupported install asset transform: $($asset.transform)" }
    }
    foreach ($retired in $planData.retired_assets) {
        Retire-File $retired.target $retired.before_sha256
    }
    $agentsTemp = Join-Path $backupRoot 'AGENTS.after.tmp'
    $configTemp = Join-Path $backupRoot 'config.after.tmp'
    $hooksTemp = Join-Path $backupRoot 'hooks.after.tmp'
    Write-CuxAtomicText $agentsTemp $afterAgents
    Write-CuxAtomicText $configTemp $afterConfig
    Write-CuxAtomicText $hooksTemp $afterHooks
    Install-File $agentsTemp $agentsTarget $planData.bootstrap[0].before_sha256 $planData.bootstrap[0].after_sha256
    Install-File $configTemp $configTarget $planData.bootstrap[1].before_sha256 $planData.bootstrap[1].after_sha256
    Install-File $hooksTemp $hooksTarget $planData.bootstrap[2].before_sha256 $planData.bootstrap[2].after_sha256
    $journal.status='complete'; $journal.completed_at=[DateTimeOffset]::UtcNow.ToString('o'); Save-Journal
    [ordered]@{status='INSTALLED'; codex_home=$codexHome; backup=$backupRoot; journal=$journalPath; machine_id=$machineId; new_session_required=$true} | ConvertTo-Json
} catch {
    $journal.status='partial_failure'; $journal.error=$_.Exception.Message; Save-Journal
    throw
}
} finally {
    if ($null -ne $installLock) { $installLock.Dispose() }
}

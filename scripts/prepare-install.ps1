param([Parameter(Mandatory=$true)][string]$Output)
. (Join-Path $PSScriptRoot 'Cux.Common.ps1')
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$manifest = Test-CuxPortableManifest $projectRoot
$manifestPath = Join-Path $projectRoot 'manifest.json'
$codexHome = Get-CuxCodexHome
if (-not (Test-Path -LiteralPath $codexHome -PathType Container)) { throw 'CODEX_HOME directory missing' }
Assert-CuxNoReparse $codexHome
$machineId = Get-CuxMachineId $codexHome
$override = Join-Path $codexHome 'AGENTS.override.md'
if (Test-Path -LiteralPath $override -PathType Leaf) { throw 'AGENTS.override.md exists; fail closed and review it manually before installation' }
$agentsTarget = Join-Path $codexHome 'AGENTS.md'
$configTarget = Join-Path $codexHome 'config.toml'
$hooksTarget = Join-Path $codexHome 'hooks.json'
if (-not (Test-Path -LiteralPath $configTarget -PathType Leaf)) { throw 'config.toml missing' }
$currentAgents = if (Test-Path -LiteralPath $agentsTarget) { Get-CuxUtf8Text $agentsTarget } else { '' }
$currentConfig = Get-CuxUtf8Text $configTarget
$currentHooks = if (Test-Path -LiteralPath $hooksTarget -PathType Leaf) { Get-CuxStrictUtf8Text $hooksTarget } else { $null }
$pythonExecutable = Get-CuxPromptHookPythonExecutable
$afterAgents = Get-CuxPatchedAgents $currentAgents (Get-CuxUtf8Text (Join-Path $projectRoot 'AGENTS.md'))
$afterConfig = Get-CuxPatchedConfig $currentConfig (Get-CuxUtf8Text (Join-Path $projectRoot 'developer-instructions.txt'))
$afterConfigSha256 = Get-CuxConfigOutputHash $configTarget $currentConfig $afterConfig
$afterHooks = Get-CuxPatchedHooks $currentHooks $codexHome $pythonExecutable
if ((Get-CuxConfigUnmanagedSha $currentConfig) -ne (Get-CuxConfigUnmanagedSha $afterConfig)) { throw 'Unmanaged config bytes would change' }

$assets = @()
foreach ($source in Get-ChildItem -LiteralPath (Join-Path $projectRoot 'agents') -Filter 'cux_v3_*.toml' -File | Sort-Object Name) {
    $target = Join-Path (Join-Path $codexHome 'agents') $source.Name
    Assert-CuxTargetUnderHome $target $codexHome
    if ((Get-CuxPathKind $target) -eq 'other') { throw "Install target is not a file: $target" }
    $sourceSha256 = Get-CuxSha256 $source.FullName
    $assets += [ordered]@{ source=(Get-CuxRelativePath $projectRoot $source.FullName).Replace('\','/'); target=$target; transform='copy'; source_sha256=$sourceSha256; before_sha256=(Get-CuxSha256 $target); after_sha256=$sourceSha256 }
}
foreach ($source in Get-CuxTreeFiles (Join-Path $projectRoot 'cux-v3')) {
    $relative = Get-CuxRelativePath (Join-Path $projectRoot 'cux-v3') $source.FullName
    $target = Join-Path (Join-Path $codexHome 'cux-v3') $relative
    Assert-CuxTargetUnderHome $target $codexHome
    if ((Get-CuxPathKind $target) -eq 'other') { throw "Install target is not a file: $target" }
    $sourceSha256 = Get-CuxSha256 $source.FullName
    $transform = 'copy'
    $afterSha256 = $sourceSha256
    if ($relative.Replace('\','/') -eq 'registry.json') {
        $transform = 'machine_registry_projection_v1'
        $projectedRegistry = Get-CuxMachineRegistryProjectionText (Get-CuxUtf8Text $source.FullName) $machineId
        $afterSha256 = Get-CuxTextSha256 $projectedRegistry
    }
    $assets += [ordered]@{ source=(Get-CuxRelativePath $projectRoot $source.FullName).Replace('\','/'); target=$target; transform=$transform; source_sha256=$sourceSha256; before_sha256=(Get-CuxSha256 $target); after_sha256=$afterSha256 }
}
foreach ($source in Get-CuxTreeFiles (Join-Path $projectRoot 'portable-skills')) {
    $relative = Get-CuxRelativePath (Join-Path $projectRoot 'portable-skills') $source.FullName
    $target = Join-Path (Join-Path $codexHome 'skills') $relative
    Assert-CuxTargetUnderHome $target $codexHome
    if ((Get-CuxPathKind $target) -eq 'other') { throw "Install target is not a file: $target" }
    $sourceSha256 = Get-CuxSha256 $source.FullName
    $assets += [ordered]@{ source=(Get-CuxRelativePath $projectRoot $source.FullName).Replace('\','/'); target=$target; transform='copy'; source_sha256=$sourceSha256; before_sha256=(Get-CuxSha256 $target); after_sha256=$sourceSha256 }
}
$retiredAssets = @()
foreach ($relative in Get-CuxRetiredAssetRelativePaths) {
    $target = Resolve-CuxSafeRelativePath -Root $codexHome -Relative $relative
    if ((Get-CuxPathKind $target) -eq 'other') { throw "Retired asset target is not a file: $target" }
    $retiredAssets += [ordered]@{ operation='retire'; relative=$relative; target=$target; before_sha256=(Get-CuxSha256 $target); after_sha256=$null }
}
$plan = [ordered]@{
    schema_version=1; kit_version='3.0.0'; prepared_at=[DateTimeOffset]::UtcNow.ToString('o')
    project_root=$projectRoot; codex_home=$codexHome; source_manifest_sha256=(Get-CuxSha256 $manifestPath)
    machine_id=$machineId
    bootstrap=@(
        [ordered]@{kind='agents'; target=$agentsTarget; before_sha256=(Get-CuxSha256 $agentsTarget); after_sha256=(Get-CuxTextSha256 $afterAgents)},
        [ordered]@{kind='config'; target=$configTarget; before_sha256=(Get-CuxSha256 $configTarget); after_sha256=$afterConfigSha256; unmanaged_before_sha256=(Get-CuxConfigUnmanagedSha $currentConfig); unmanaged_after_sha256=(Get-CuxConfigUnmanagedSha $afterConfig)},
        [ordered]@{kind='hooks'; target=$hooksTarget; before_sha256=(Get-CuxSha256 $hooksTarget); after_sha256=(Get-CuxTextSha256 $afterHooks); python_executable=$pythonExecutable}
    )
    assets=@($assets)
    retired_assets=@($retiredAssets)
    backup_scope='verified_changed_cux_assets_and_managed_policy_or_hooks_only'
    excluded=@('auth.json','credentials/**','.sandbox-secrets/**','sessions/**','thread_history*.sqlite*','state*.sqlite*','logs*.sqlite*')
    new_session_required=$true
}
$plan.transaction = Invoke-CuxInstallTransaction 'prepare' $codexHome @{
    plan=$plan; registry=$projectedRegistry; 'AGENTS.md'=$afterAgents; 'hooks.json'=$afterHooks
}
$json = ($plan | ConvertTo-Json -Depth 8) + "`n"
Write-CuxAtomicText -Path ([IO.Path]::GetFullPath($Output)) -Text $json
[ordered]@{ plan=[IO.Path]::GetFullPath($Output); plan_sha256=(Get-CuxSha256 ([IO.Path]::GetFullPath($Output))); changes=($assets.Count + $retiredAssets.Count + 3); retired_assets=$retiredAssets.Count; codex_home=$codexHome; new_session_required=$true } | ConvertTo-Json

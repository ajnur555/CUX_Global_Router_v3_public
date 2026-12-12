$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'scripts/Cux.Common.ps1')
$count = 0
function Assert-True($Value, $Message) {
    if (-not $Value) { throw $Message }
    $script:count++
}
function Assert-Rejected([scriptblock]$Action, [string]$Message) {
    $rejected = $false
    try { & $Action | Out-Null } catch { $rejected = $true }
    Assert-True $rejected $Message
}
$expectedRetired = @(
    'agents/cux_v3_terra_medium_browser_operator.toml',
    'agents/cux_v3_terra_high_review.toml',
    'agents/cux_v3_terra_xhigh_review.toml',
    'agents/cux_terra_high_worker.toml',
    'agents/cux_terra_high_review.toml',
    'agents/cux_terra_medium_browser_operator.toml'
)
$activeTerraWorkers = @('agents/cux_v3_terra_medium_worker.toml','agents/cux_v3_terra_high_worker.toml','agents/cux_v3_terra_xhigh_worker.toml')
foreach ($common in @('scripts/Cux.Common.ps1','cux-v3/tools/Cux.Common.ps1')) {
    $retired = @(& { param($commonPath) . $commonPath; Get-CuxRetiredAssetRelativePaths } (Join-Path $root $common))
    Assert-True ($retired.Count -eq 6 -and (($retired -join '|') -ceq ($expectedRetired -join '|'))) "Retirement allowlist mismatch: $common"
    foreach ($worker in $activeTerraWorkers) { Assert-True ($worker -notin $retired) "Active Terra worker incorrectly retired: $worker ($common)" }
}
foreach ($common in @('scripts/Cux.Common.ps1','cux-v3/tools/Cux.Common.ps1')) {
    foreach ($newline in @("`n", "`r`n")) {
        $result = & {
            param($commonPath, $nl)
            . $commonPath
            $config = 'developer_instructions = "CUX_V3_DEVELOPER_BEGIN old"' + $nl + 'model = "gpt-6.2-sol"' + $nl + 'model_reasoning_effort = "medium"' + $nl + '[features]' + $nl + 'enabled = true' + $nl
            $before = Get-CuxConfigUnmanagedSha $config
            $patched = Get-CuxPatchedConfig $config 'CUX_V3_DEVELOPER_BEGIN new'
            $again = Get-CuxPatchedConfig $patched 'CUX_V3_DEVELOPER_BEGIN new'
            [pscustomobject]@{ Before=$before; After=(Get-CuxConfigUnmanagedSha $patched); Patched=$patched; Again=$again }
        } (Join-Path $root $common) $newline
        Assert-True ($result.Before -ceq $result.After) "Unmanaged bytes changed: $common"
        Assert-True ($result.Patched -ceq $result.Again) "Config patch is not idempotent: $common"
        $expectedEffort = if ($common -eq 'scripts/Cux.Common.ps1') { 'xhigh' } else { 'medium' }
        Assert-True ($result.Patched.Contains(('model_reasoning_effort = "' + $expectedEffort + '"') + $newline + '[features]' + $newline)) "Table separator lost: $common"
    }
}
$inference = [pscustomobject]@{decision='required'}
$internal = [pscustomobject]@{decision='skipped';route='none';reason='internal work allowed'}
Assert-CuxRouteSelection $inference $internal @()
$count++
foreach ($route in @('antigravity_cli','gemini_ai_studio_api','gemini_vertex_api','browser_ai')) {
    $external = [pscustomobject]@{decision='used';route=$route;reason='requested'}
    Assert-Rejected { Assert-CuxRouteSelection $inference $external @() } "Unauthorized route accepted: $route"
    Assert-CuxRouteSelection $inference $external @("external_route_approved=$route; reason=user requested this service")
    $count++
    Assert-Rejected { Assert-CuxRouteSelection $inference $external @("external_route_approved=$route; reason=") } 'Empty approval accepted'
}
foreach ($class in @('simple','standard','complex','critical')) {
    foreach ($flags in @(@(),@('long'),@('high_risk'),@('ambiguous'))) {
        Assert-True ('cux_v3_sol_medium_coordinator' -in @(Get-CuxAllowedCoordinatorProfiles $class $flags)) 'Medium was forced out by class/flag'
    }
}
Assert-True ('cux_v3_sol_max_coordinator' -notin @(Get-CuxAllowedCoordinatorProfiles complex @('high_risk'))) 'Noncritical Max accepted'
Assert-Rejected { Assert-CuxAstraApproval 'cux_v3_astra_high_coordinator' 'complex' @() } 'Astra approval bypass'
Assert-Rejected { Assert-CuxAstraApproval 'cux_v3_astra_max_coordinator' 'complex' @('astra_escalation_approved=cux_v3_astra_max_coordinator; reason=test') } 'Noncritical Astra Max'
$persistentCoordinator = 'cux_v3_astra_persistent_coordinator'
$previousDefault = @('adequate_current_main','cux_v3_sol_medium_coordinator','cux_v3_sol_high_coordinator','cux_v3_sol_xhigh_coordinator')
foreach ($common in @('scripts/Cux.Common.ps1','cux-v3/tools/Cux.Common.ps1')) {
    $result = & {
        param($commonPath, $profile)
        . $commonPath
        $approval = Assert-CuxAstraApproval $profile 'complex' @("astra_escalation_approved=$profile; reason=task-specific")
        [pscustomobject]@{
            defaultSimple = @(Get-CuxAllowedCoordinatorProfiles 'simple' @())
            defaultStandard = @(Get-CuxAllowedCoordinatorProfiles 'standard' @())
            simpleLong = @(Get-CuxAllowedCoordinatorProfiles 'simple' @('long'))
            standardLong = @(Get-CuxAllowedCoordinatorProfiles 'standard' @('long'))
            complexNoLong = @(Get-CuxAllowedCoordinatorProfiles 'complex' @())
            criticalNoLong = @(Get-CuxAllowedCoordinatorProfiles 'critical' @())
            complexLong = @(Get-CuxAllowedCoordinatorProfiles 'complex' @('long'))
            criticalLong = @(Get-CuxAllowedCoordinatorProfiles 'critical' @('long'))
            approval = $approval
        }
    } (Join-Path $root $common) $persistentCoordinator
    Assert-True (($result.defaultSimple -join '|') -ceq ($previousDefault -join '|')) "Default coordinator profiles changed: $common"
    Assert-True (($result.defaultStandard -join '|') -ceq ($previousDefault -join '|')) "Default standard coordinator profiles changed: $common"
    Assert-True ($persistentCoordinator -notin $result.simpleLong) "Persistent coordinator admitted for simple + long: $common"
    Assert-True ($persistentCoordinator -notin $result.standardLong) "Persistent coordinator admitted for standard + long: $common"
    Assert-True ($persistentCoordinator -notin $result.complexNoLong) "Persistent coordinator admitted for complex without long: $common"
    Assert-True ($persistentCoordinator -notin $result.criticalNoLong) "Persistent coordinator admitted for critical without long: $common"
    Assert-True ($persistentCoordinator -in $result.complexLong) "Persistent coordinator rejected for complex + long: $common"
    Assert-True ($persistentCoordinator -in $result.criticalLong) "Persistent coordinator rejected for critical + long: $common"
    Assert-True ($result.approval.required -and $result.approval.approved -and $result.approval.profile -eq $persistentCoordinator) "Valid current-role approval rejected: $common"
    . (Join-Path $root $common)
    Assert-Rejected { Assert-CuxAstraApproval $persistentCoordinator 'complex' @() } "Missing persistent coordinator approval accepted: $common"
    Assert-Rejected { Assert-CuxAstraApproval $persistentCoordinator 'complex' @("astra_escalation_approved=$persistentCoordinator; reason=first", "astra_escalation_approved=$persistentCoordinator; reason=duplicate") } "Duplicate persistent coordinator approval accepted: $common"
    Assert-Rejected { Assert-CuxAstraApproval $persistentCoordinator 'complex' @('astra_escalation_approved=cux_v3_astra_high_coordinator; reason=unrelated') } "Unrelated coordinator approval accepted: $common"
}
$temp = Join-Path ([IO.Path]::GetTempPath()) ('cux-routing-v2-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $temp
try {
    $state = Get-Content -Raw -LiteralPath (Join-Path $root 'tests/fixtures/task-state.valid.json') | ConvertFrom-Json
    $state.base_class = 'complex'
    $state.task_flags = @('long','high_risk')
    $state.coordinator.profile = 'cux_v3_sol_medium_coordinator'
    $state.approvals_scope = @()
    $state.assigned_routes = @()
    $state.decisions = @('research_decision=skipped; reason=verified local scope','inference_decision=required; reason=analysis','external_route_decision=skipped; route=none; reason=internal by default')
    $path = Join-Path $temp 'state.json'
    foreach ($validator in @('scripts/validate-task-state.ps1','cux-v3/tools/validate-task-state.ps1')) {
        $state | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $path -Encoding utf8
        $result = & (Join-Path $root $validator) -Path $path | ConvertFrom-Json
        Assert-True ($result.status -eq 'VALID') 'Persisted internal analysis rejected'
        $original = $state.decisions
        $state.decisions += 'research_decision=skipped; reason=duplicate'
        $state | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $path -Encoding utf8
        Assert-Rejected { & (Join-Path $root $validator) -Path $path } 'Duplicate decision accepted'
        $state.decisions = $original
    }
    $registry = Get-Content -Raw -LiteralPath (Join-Path $root 'cux-v3/registry.json') | ConvertFrom-Json
    Assert-True ($registry.routing_policy.max_concurrent_subagents -eq 2) 'Subagent cap is not two'
    Assert-True (@($registry.routing_policy.external_route_order).Count -eq 0) 'Forced external order remains'
    Assert-True ($registry.routing_policy.external_routes_require_current_task_authorization -eq $true) 'External authorization gate absent'
    Assert-True ($registry.profiles.cux_v3_sol_medium_coordinator.model -eq 'gpt-6.2-sol') 'Release baseline mismatch'
    $null = New-Item -ItemType Directory -Path (Join-Path $temp '.quality-log.archive')
    Set-Content -LiteralPath (Join-Path $temp 'quality-log.txt') -Value 'synthetic local result'
    Set-Content -LiteralPath (Join-Path $temp '.quality-log.archive/old.txt') -Value 'synthetic archived result'
    Set-Content -LiteralPath (Join-Path $temp '.gitattributes') -Value '* text=auto'
    Set-Content -LiteralPath (Join-Path $temp '.gitignore') -Value 'local-only.txt'
    Set-Content -LiteralPath (Join-Path $temp 'README.md') -Value 'portable source'
    $portable = @(Get-CuxPortableSourceFiles $temp | ForEach-Object { (Get-CuxRelativePath $temp $_.FullName).Replace('\','/') })
    Assert-True ('quality-log.txt' -notin $portable) 'Quality log leaked into portable manifest'
    Assert-True (@($portable | Where-Object { $_ -like '.quality-log.archive/*' }).Count -eq 0) 'Quality archive leaked into portable manifest'
    Assert-True ('README.md' -in $portable) 'Portable source was incorrectly excluded'
    Assert-True ('.gitattributes' -in $portable -and '.gitignore' -in $portable) 'Hidden source files were omitted from portable manifest inventory'
    $manifestFiles = foreach ($item in Get-CuxPortableSourceFiles $temp) {
        [ordered]@{
            path=(Get-CuxRelativePath $temp $item.FullName).Replace('\','/')
            sha256=(Get-CuxSha256 $item.FullName)
            size=$item.Length
        }
    }
    $probeManifest = [ordered]@{schema_version=1;kit_version='3.0.0';files=@($manifestFiles)}
    Write-CuxAtomicText (Join-Path $temp 'manifest.json') (($probeManifest | ConvertTo-Json -Depth 6) + "`n")
    $null = Test-CuxPortableManifest $temp
    foreach ($file in Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.ps1') {
        $tokens = $null; $errors = $null
        $null = [Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)
        Assert-True (@($errors).Count -eq 0) ("PowerShell parse errors: " + $file.FullName)
    }
    [ordered]@{status='PASS';checks=$count;scope='routing-v2 contracts and PowerShell syntax; no provider inference or Windows installer E2E'} | ConvertTo-Json -Compress
} finally {
    $resolved = [IO.Path]::GetFullPath($temp)
    if ((Split-Path -Leaf $resolved) -notlike 'cux-routing-v2-*') { throw 'Unexpected cleanup path' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
    if (Test-Path -LiteralPath $resolved) { throw 'Fixture cleanup failed' }
}

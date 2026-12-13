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
foreach ($class in @('simple','standard','complex','critical')) {
    Assert-True ('cux_v3_astra_xhigh_coordinator' -in @(Get-CuxAllowedCoordinatorProfiles $class @())) "Astra XHigh coordinator missing for $class"
}
foreach ($profile in @('cux_v3_astra_high_coordinator','cux_v3_astra_xhigh_coordinator')) {
    $approval = Assert-CuxAstraApproval $profile 'complex' @()
    Assert-True (-not $approval.required -and $approval.approved -and $approval.profile -eq $profile) "Ordinary Astra coordinator still requires task approval: $profile"
}
Assert-True ('cux_v3_astra_max_coordinator' -notin @(Get-CuxAllowedCoordinatorProfiles complex @('high_risk'))) 'Astra Max accepted outside critical'
Assert-True ('cux_v3_astra_max_coordinator' -in @(Get-CuxAllowedCoordinatorProfiles critical @())) 'Astra Max missing for critical'
Assert-Rejected { Assert-CuxAstraApproval 'cux_v3_astra_max_coordinator' 'critical' @() } 'Critical Astra Max accepted without consent'
Assert-Rejected { Assert-CuxAstraApproval 'cux_v3_astra_max_coordinator' 'critical' @('astra_escalation_approved=cux_v3_astra_xhigh_coordinator; reason=wrong profile') } 'Critical Astra Max accepted unrelated consent'
$maxApproval = Assert-CuxAstraApproval 'cux_v3_astra_max_coordinator' 'critical' @('astra_escalation_approved=cux_v3_astra_max_coordinator; reason=task-specific')
Assert-True ($maxApproval.required -and $maxApproval.approved -and $maxApproval.profile -eq 'cux_v3_astra_max_coordinator') 'Valid critical Astra Max consent rejected'
Assert-Rejected { Assert-CuxAstraApproval 'cux_v3_astra_max_coordinator' 'critical' @('astra_escalation_approved=cux_v3_astra_max_coordinator; reason=first','astra_escalation_approved=cux_v3_astra_max_coordinator; reason=duplicate') } 'Duplicate critical Astra Max consent accepted'
Assert-Rejected { Assert-CuxAstraApproval 'cux_v3_astra_max_coordinator' 'complex' @('astra_escalation_approved=cux_v3_astra_max_coordinator; reason=test') } 'Noncritical Astra Max'
$persistentCoordinator = 'cux_v3_astra_persistent_coordinator'
$expectedDefault = @('adequate_current_main','cux_v3_sol_medium_coordinator','cux_v3_sol_high_coordinator','cux_v3_sol_xhigh_coordinator','cux_v3_astra_xhigh_coordinator')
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
    Assert-True (($result.defaultSimple -join '|') -ceq ($expectedDefault -join '|')) "Simple coordinator candidates changed: $common"
    Assert-True (($result.defaultStandard -join '|') -ceq ($expectedDefault -join '|')) "Standard coordinator candidates changed: $common"
    Assert-True ($persistentCoordinator -notin $result.simpleLong) "Persistent coordinator admitted for simple + long: $common"
    Assert-True ($persistentCoordinator -notin $result.standardLong) "Persistent coordinator admitted for standard + long: $common"
    Assert-True ($persistentCoordinator -notin $result.complexNoLong) "Persistent coordinator admitted for complex without long: $common"
    Assert-True ($persistentCoordinator -notin $result.criticalNoLong) "Persistent coordinator admitted for critical without long: $common"
    Assert-True ($persistentCoordinator -in $result.complexLong) "Persistent coordinator rejected for complex + long: $common"
    Assert-True ($persistentCoordinator -in $result.criticalLong) "Persistent coordinator rejected for critical + long: $common"
    Assert-True ($result.approval.required -and $result.approval.approved -and $result.approval.profile -eq $persistentCoordinator) "Valid current-role approval rejected: $common"
    . (Join-Path $root $common)
    Assert-True ('cux_v3_astra_max_review' -notin @(Get-CuxAllowedCoordinatorProfiles 'critical' @())) "Astra Max review was added as a coordinator: $common"
    Assert-Rejected { Assert-CuxAstraApproval 'cux_v3_astra_max_review' 'critical' @() } "Critical Astra Max review bypassed consent: $common"
    $reviewApproval = Assert-CuxAstraApproval 'cux_v3_astra_max_review' 'critical' @('astra_escalation_approved=cux_v3_astra_max_review; reason=critical independent review')
    Assert-True ($reviewApproval.required -and $reviewApproval.approved -and $reviewApproval.profile -eq 'cux_v3_astra_max_review') "Critical Astra Max review consent rejected: $common"
    Assert-Rejected { Assert-CuxAstraApproval 'cux_v3_astra_max_review' 'complex' @('astra_escalation_approved=cux_v3_astra_max_review; reason=noncritical review') } "Noncritical Astra Max review accepted: $common"
    foreach ($profile in @('cux_v3_astra_max_release_worker','cux_v3_astra_high_capability_worker','cux_v3_astra_xhigh_capability_worker')) {
        $approval = Assert-CuxAstraApproval $profile 'critical' @()
        Assert-True (-not $approval.required -and $approval.approved) "Coordinator approval gate unexpectedly applies to publisher/worker: $profile ($common)"
    }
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

        $validatorPath = Join-Path $root $validator
        $astraCases = @(
            @{ base_class='simple'; flags=@(); profile='cux_v3_astra_xhigh_coordinator'; effort='xhigh' },
            @{ base_class='standard'; flags=@(); profile='cux_v3_astra_xhigh_coordinator'; effort='xhigh' },
            @{ base_class='complex'; flags=@(); profile='cux_v3_astra_high_coordinator'; effort='high' }
        )
        foreach ($case in $astraCases) {
            $astraState = Get-Content -Raw -LiteralPath (Join-Path $root 'tests/fixtures/task-state.valid.json') | ConvertFrom-Json
            $astraState.base_class = $case.base_class
            $astraState.task_flags = @($case.flags)
            $astraState.coordinator.profile = $case.profile
            $astraState.coordinator.model = 'gpt-6.3-astra'
            $astraState.coordinator.effort = $case.effort
            $astraState.approvals_scope = @()
            $astraState.assigned_routes = @()
            $astraState.decisions = @('research_decision=skipped; reason=verified local scope','inference_decision=none; reason=not needed','external_route_decision=skipped; route=none; reason=internal by default')
            $astraState | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $path -Encoding utf8
            $astraResult = & $validatorPath -Path $path | ConvertFrom-Json
            Assert-True ($astraResult.status -eq 'VALID' -and -not $astraResult.astra_approval_required -and $astraResult.astra_approval_verified) "Ordinary Astra coordinator required consent: $validator / $($case.base_class) / $($case.profile)"
        }

        $maxState = Get-Content -Raw -LiteralPath (Join-Path $root 'tests/fixtures/task-state.valid.json') | ConvertFrom-Json
        $maxState.base_class = 'critical'
        $maxState.task_flags = @()
        $maxState.coordinator.profile = 'cux_v3_astra_max_coordinator'
        $maxState.coordinator.model = 'gpt-6.3-astra'
        $maxState.coordinator.effort = 'max'
        $maxState.approvals_scope = @()
        $maxState.assigned_routes = @()
        $maxState.decisions = @('research_decision=skipped; reason=verified local scope','inference_decision=none; reason=not needed','external_route_decision=skipped; route=none; reason=internal by default')
        $maxState | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $path -Encoding utf8
        Assert-Rejected { & $validatorPath -Path $path } "Critical Astra Max bypassed missing consent: $validator"
        $maxState.approvals_scope = @('astra_escalation_approved=cux_v3_astra_max_coordinator; reason=task-specific')
        $maxState | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $path -Encoding utf8
        $maxResult = & $validatorPath -Path $path | ConvertFrom-Json
        Assert-True ($maxResult.status -eq 'VALID' -and $maxResult.astra_approval_required -and $maxResult.astra_approval_verified) "Critical Astra Max consent was not validated: $validator"

        $persistentState = Get-Content -Raw -LiteralPath (Join-Path $root 'tests/fixtures/task-state.valid.json') | ConvertFrom-Json
        $persistentState.base_class = 'complex'
        $persistentState.task_flags = @('long')
        $persistentState.coordinator.profile = 'cux_v3_astra_persistent_coordinator'
        $persistentState.coordinator.model = 'gpt-6.3-astra'
        $persistentState.coordinator.effort = 'persistent'
        $persistentState.approvals_scope = @()
        $persistentState.assigned_routes = @()
        $persistentState.decisions = @('research_decision=skipped; reason=verified local scope','inference_decision=none; reason=not needed','external_route_decision=skipped; route=none; reason=internal by default')
        $persistentState | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $path -Encoding utf8
        Assert-Rejected { & $validatorPath -Path $path } "Persistent Astra coordinator bypassed missing consent: $validator"
        $persistentState.approvals_scope = @('astra_escalation_approved=cux_v3_astra_persistent_coordinator; reason=separate persistent coordinator')
        $persistentState | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $path -Encoding utf8
        $persistentResult = & $validatorPath -Path $path | ConvertFrom-Json
        Assert-True ($persistentResult.status -eq 'VALID' -and $persistentResult.astra_approval_required -and $persistentResult.astra_approval_verified) "Persistent Astra coordinator consent was not validated: $validator"
        $persistentState.task_flags = @()
        $persistentState | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $path -Encoding utf8
        Assert-Rejected { & $validatorPath -Path $path } "Persistent Astra coordinator admitted without the long flag: $validator"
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

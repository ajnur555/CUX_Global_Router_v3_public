. (Join-Path (Join-Path $PSScriptRoot '..\scripts') 'Cux.Common.ps1')
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$originalEnv = $env:CODEX_HOME; $originalThreadId = $env:CODEX_THREAD_ID; $originalProviderLegacyHomes = $env:CUX_PROVIDER_LEGACY_HOMES; $originalHome = $env:HOME; $originalUserProfile = $env:USERPROFILE
$providerTestSetup = & (Join-Path $PSScriptRoot 'run-e2e-provider.ps1') -Action NewRoot | ConvertFrom-Json; $testBase = [IO.Path]::GetFullPath($providerTestSetup.test_root)
try {
$testHelpersRoot = if (Test-Path -LiteralPath (Join-Path $projectRoot 'tests/test_cux_artifacts_environment.py')) { $projectRoot } else { Split-Path -Parent $projectRoot }
$testBinding = & (Get-CuxPromptHookPythonExecutable) -I -B -c 'import json,runpy,sys; from pathlib import Path; env,_=runpy.run_path(sys.argv[1])["project_environment"](Path(sys.argv[2])); print(json.dumps({k:env[k] for k in ("CODEX_HOME","CODEX_THREAD_ID")}))' (Join-Path $testHelpersRoot 'tests/test_cux_artifacts_environment.py') $testBase | ConvertFrom-Json; if ($LASTEXITCODE -ne 0 -or -not $testBinding.CODEX_THREAD_ID) { throw 'Test project binding failed' }
$testHome = $testBinding.CODEX_HOME; $env:CODEX_HOME = $testHome; $env:CODEX_THREAD_ID = $testBinding.CODEX_THREAD_ID

function Get-TestTree([string]$Root, [string[]]$ExcludedPrefixes = @()) {
    $lines = foreach ($file in Get-CuxTreeFiles $Root) {
        $relative = (Get-CuxRelativePath $Root $file.FullName).Replace('\','/')
        if (@($ExcludedPrefixes | Where-Object { $relative.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count) { continue }
        $relative + '=' + (Get-CuxSha256 $file.FullName)
    }
    return @($lines) -join "`n"
}

New-Item -ItemType Directory -Path (Join-Path $testHome 'agents') | Out-Null
New-Item -ItemType Directory -Path (Join-Path $testHome 'rules') | Out-Null
New-Item -ItemType Directory -Path (Join-Path $testHome 'orchestration-kit') | Out-Null
$agentsFixture = (Get-CuxUtf8Text (Join-Path $PSScriptRoot 'fixtures\AGENTS.md')) -replace '(?s)<!-- BEGIN CUX_GLOBAL_POLICY_V2 -->.*?<!-- END CUX_GLOBAL_POLICY_V2 -->\r?\n?', ''; if ($agentsFixture -match 'CUX_GLOBAL_POLICY_V2' -or $agentsFixture -notmatch 'USER_SENTINEL_BEFORE' -or $agentsFixture -notmatch 'USER_SENTINEL_AFTER') { throw 'Test AGENTS fixture did not preserve user lines while removing V2 policy' }
Write-CuxAtomicText (Join-Path $testHome 'AGENTS.md') $agentsFixture
$configFixture = (Get-CuxUtf8Text (Join-Path $PSScriptRoot 'fixtures\config.toml')) -replace '(?m)^developer_instructions = "CUX_V2_DEVELOPER_BEGIN\\nlegacy\\nCUX_V2_DEVELOPER_END"\r?\n?', ''; if ($configFixture -match 'CUX_V2_DEVELOPER' -or $configFixture -notmatch 'sentinel = "preserve-me"') { throw 'Test config fixture did not preserve user lines while removing V2 policy' }
Write-CuxAtomicText (Join-Path $testHome 'config.toml') $configFixture
Write-CuxAtomicText (Join-Path $testHome 'agents\existing.toml') "name='sentinel'`n"
Write-CuxAtomicText (Join-Path $testHome 'agents\cux_v3_terra_medium_browser_operator.toml') "name='cux_v3_terra_medium_browser_operator'`n"
Write-CuxAtomicText (Join-Path $testHome 'rules\existing.rules') "sentinel`n"
Write-CuxAtomicText (Join-Path $testHome 'orchestration-kit\legacy.txt') "legacy`n"
Write-CuxAtomicText (Join-Path $testBase 'outside-sentinel.txt') "outside-must-not-change`n"

$manifestProbe = Join-Path $testBase 'manifest-probe'
New-Item -ItemType Directory -Path $manifestProbe | Out-Null
Write-CuxAtomicText (Join-Path $manifestProbe 'AGENTS.override.md') "local manual mode`n"
Write-CuxAtomicText (Join-Path $manifestProbe 'portable.txt') "include me`n"
New-Item -ItemType Directory -Path (Join-Path $manifestProbe '__pycache__') | Out-Null
Write-CuxAtomicText (Join-Path $manifestProbe '__pycache__\generated.pyc') "volatile cache`n"
Write-CuxAtomicText (Join-Path $manifestProbe 'generated.pyo') "volatile cache`n"
$manifestProbeFiles = @(Get-CuxPortableSourceFiles $manifestProbe)
if ($manifestProbeFiles.Count -ne 1 -or $manifestProbeFiles[0].Name -ne 'portable.txt') {
    throw 'Machine-local policy or Python bytecode cache leaked into portable manifest inventory'
}

. (Join-Path $projectRoot 'scripts\verify.ps1') -FunctionsOnly

function New-RouteTestRegistry([string]$Name, $Route) {
    $routes = [ordered]@{}
    $routes[$Name] = $Route
    return [pscustomobject][ordered]@{
        ultra_allowed = $false
        paid_ai_api_allowed = $true
        generative_ai_api_allowed = $true
        ai_api_scope = 'already_connected_free_prepaid_or_credited_only'
        new_credit_purchase_allowed = $false
        auto_top_up_allowed = $false
        plan_upgrade_allowed = $false
        account_or_region_change_allowed = $false
        external_routes = [pscustomobject]$routes
    }
}

function Copy-RouteTestObject($Value) {
    return ($Value | ConvertTo-Json -Depth 12 | ConvertFrom-Json)
}

function Assert-RouteRegistryPass([string]$Case, $Registry) {
    $issues = @(Test-CuxExternalRouteRegistry -Registry $Registry -CodexHome $testHome)
    if ($issues.Count) { throw "$Case unexpectedly failed: $($issues -join '; ')" }
}

function Assert-RouteRegistryFail([string]$Case, $Registry, [string]$ExpectedPattern) {
    $issues = @(Test-CuxExternalRouteRegistry -Registry $Registry -CodexHome $testHome)
    if (-not ($issues -join '; ' -match $ExpectedPattern)) { throw "$Case was not refused as expected. Errors: $($issues -join '; ')" }
}

$transientPipeConfigA = "[mcp_servers.node_repl.env]`nSKY_CUA_NATIVE_PIPE_DIRECTORY = 'pipe-a'`nUNCHANGED = 'sentinel'`n"
$transientPipeConfigB = "[mcp_servers.node_repl.env]`nSKY_CUA_NATIVE_PIPE_DIRECTORY = 'pipe-b'`nUNCHANGED = 'sentinel'`n"
if ((Get-CuxConfigUnmanagedSha $transientPipeConfigA) -ne (Get-CuxConfigUnmanagedSha $transientPipeConfigB)) { throw 'Transient native-pipe rotation changed the unmanaged config hash' }
$otherSettingChanged = "[mcp_servers.node_repl.env]`nSKY_CUA_NATIVE_PIPE_DIRECTORY = 'pipe-b'`nUNCHANGED = 'modified'`n"
if ((Get-CuxConfigUnmanagedSha $transientPipeConfigA) -eq (Get-CuxConfigUnmanagedSha $otherSettingChanged)) { throw 'A real unmanaged setting change was hidden by native-pipe normalization' }
$wrongSectionA = "[unrelated.env]`nSKY_CUA_NATIVE_PIPE_DIRECTORY = 'pipe-a'`n"
$wrongSectionB = "[unrelated.env]`nSKY_CUA_NATIVE_PIPE_DIRECTORY = 'pipe-b'`n"
if ((Get-CuxConfigUnmanagedSha $wrongSectionA) -eq (Get-CuxConfigUnmanagedSha $wrongSectionB)) { throw 'Native-pipe normalization escaped the exact node_repl environment section' }

$testMachineId = Get-CuxMachineId $testHome
$chatGptRoute = [pscustomobject][ordered]@{
    status = 'verified_conditional'
    enabled = $true
    capabilities = @('text')
    verified_machine_id = $testMachineId
    last_verified_at = [DateTimeOffset]::UtcNow.ToString('o')
    limitations = @('owner-signed-in browser UI only')
    required_per_use_gate = [pscustomobject][ordered]@{
        browser_inventory_available = $true
        authenticated_iab_tab_visible = $true
        selector_status_visible = $true
        included_entitlement_visible = $true
        quota_not_blocked = $true
        paywall_absent = $true
        credit_purchase_absent = $true
    }
}
$chatGptRegistry = New-RouteTestRegistry 'chatgpt_browser' $chatGptRoute
Assert-RouteRegistryPass 'Conditional ChatGPT text route' $chatGptRegistry

$agyRoute = Copy-RouteTestObject ((Get-CuxUtf8Text (Join-Path $projectRoot 'cux-v3\registry.json') | ConvertFrom-Json).external_routes.antigravity_cli)
$agyRoute.verified_machine_id = $testMachineId
$agyRoute.last_verified_at = [DateTimeOffset]::UtcNow.ToString('o')
$agyRegistry = New-RouteTestRegistry 'antigravity_cli' $agyRoute
Assert-RouteRegistryPass 'Conditional Antigravity fixture' $agyRegistry

$disabledAgyRegistry = Copy-RouteTestObject $agyRegistry
$disabledAgyRegistry.external_routes.antigravity_cli.enabled = $false
$disabledAgyRegistry.external_routes.antigravity_cli.status = 'candidate_unverified'
$disabledAgyRegistry.external_routes.antigravity_cli.capabilities = @()
Assert-RouteRegistryPass 'Disabled Antigravity candidate' $disabledAgyRegistry

foreach ($gateName in @($agyRoute.required_per_use_gate.PSObject.Properties.Name)) {
    $bad = Copy-RouteTestObject $agyRegistry
    $bad.external_routes.antigravity_cli.required_per_use_gate.PSObject.Properties.Remove($gateName)
    Assert-RouteRegistryFail "Missing Antigravity gate $gateName" $bad $gateName
    $bad = Copy-RouteTestObject $agyRegistry
    $bad.external_routes.antigravity_cli.required_per_use_gate.$gateName = $false
    Assert-RouteRegistryFail "Failed Antigravity gate $gateName" $bad $gateName
}

foreach ($flag in @('coordinator_replacement_allowed', 'browser_ui_account_actions_allowed', 'automatic_bulk_export_allowed')) {
    $bad = Copy-RouteTestObject $agyRegistry
    $bad.external_routes.antigravity_cli.$flag = $true
    Assert-RouteRegistryFail "Forbidden Antigravity flag $flag" $bad $flag
}

$missingProjectSourceAccess = Copy-RouteTestObject $agyRegistry
$missingProjectSourceAccess.external_routes.antigravity_cli.project_source_tree_access_allowed = $false
Assert-RouteRegistryFail 'Antigravity project source access disabled' $missingProjectSourceAccess 'full project source access'

$badAgyCapability = Copy-RouteTestObject $agyRegistry
$badAgyCapability.external_routes.antigravity_cli.capabilities = @('browser')
Assert-RouteRegistryFail 'Antigravity browser capability' $badAgyCapability 'undeclared capability'

$blenderRoute = [pscustomobject][ordered]@{
    status = 'verified_smoke_passed'
    enabled = $true
    capabilities = @('background_python', 'cycles_cpu_render', 'visual_output_inspection')
    verified_machine_id = $testMachineId
    last_verified_at = [DateTimeOffset]::UtcNow.ToString('o')
    version = '4.5.3'
    verification_scope = 'recorded_machine_only'
    limitations = @('background render only')
    required_per_use_gate = [pscustomobject][ordered]@{
        local_executable_exists = $true
        local_version_matches = $true
        preserve_originals = $true
        output_separate = $true
        visual_qa_required = $true
    }
}
$blenderRegistry = New-RouteTestRegistry 'blender_desktop' $blenderRoute
Assert-RouteRegistryPass 'Machine-rechecked Blender background render route' $blenderRegistry

foreach ($disabledStatus in @('candidate_unverified', 'recheck_pending', 'blocked_auth', 'temporarily_unavailable')) {
    $disabledRouteRegistry = Copy-RouteTestObject $chatGptRegistry
    $disabledRouteRegistry.external_routes.chatgpt_browser.enabled = $false
    $disabledRouteRegistry.external_routes.chatgpt_browser.status = $disabledStatus
    Assert-RouteRegistryPass "Disabled route status $disabledStatus" $disabledRouteRegistry
}

$unverifiedEnabled = Copy-RouteTestObject $chatGptRegistry
$unverifiedEnabled.external_routes.chatgpt_browser.status = 'candidate_unverified'
Assert-RouteRegistryFail 'Unverified enabled route' $unverifiedEnabled 'does not have a verified status'

$unknownCapability = Copy-RouteTestObject $chatGptRegistry
$unknownCapability.external_routes.chatgpt_browser.capabilities = @('text', 'undeclared_capability')
Assert-RouteRegistryFail 'Undeclared capability' $unknownCapability 'undeclared capability'

$missingPerUseGate = Copy-RouteTestObject $chatGptRegistry
$missingPerUseGate.external_routes.chatgpt_browser.required_per_use_gate.PSObject.Properties.Remove('selector_status_visible')
Assert-RouteRegistryFail 'Missing browser per-use gate' $missingPerUseGate 'selector_status_visible'

$missingEvidence = Copy-RouteTestObject $blenderRegistry
$missingEvidence.external_routes.blender_desktop.last_verified_at = $null
Assert-RouteRegistryFail 'Missing verification evidence' $missingEvidence 'verification evidence timestamp'

$foreignMachine = Copy-RouteTestObject $blenderRegistry
$foreignMachine.external_routes.blender_desktop.verified_machine_id = 'foreign-machine-id'
Assert-RouteRegistryFail 'Foreign-machine verification' $foreignMachine 'machine verification mismatch'

$disabledConnectedAiApi = Copy-RouteTestObject $chatGptRegistry
$disabledConnectedAiApi.generative_ai_api_allowed = $false
Assert-RouteRegistryFail 'Disabled connected generative AI API permission' $disabledConnectedAiApi 'connected-API permission flag must be true'

$taskValidator = Join-Path $projectRoot 'scripts\validate-task-state.ps1'
$validTaskState = Join-Path $PSScriptRoot 'fixtures\task-state.valid.json'
$validTaskResult = & $taskValidator -Path $validTaskState | ConvertFrom-Json
if ($validTaskResult.status -ne 'VALID' -or $validTaskResult.research_decision -ne 'skipped' -or $validTaskResult.inference_decision -ne 'none' -or $validTaskResult.external_route_decision -ne 'skipped' -or $validTaskResult.external_route -ne 'none') { throw 'Valid task state did not pass executable validation' }
foreach ($invalidFixture in @('task-state.missing-research.json','task-state.malformed-research.json')) {
    $invalidRefused = $false
    try { & $taskValidator -Path (Join-Path $PSScriptRoot ('fixtures\' + $invalidFixture)) | Out-Null } catch { $invalidRefused = $_.Exception.Message -match 'research_decision' }
    if (-not $invalidRefused) { throw "Invalid research decision fixture was not refused: $invalidFixture" }
}
$unknownState = Get-CuxUtf8Text $validTaskState | ConvertFrom-Json
$unknownState | Add-Member -NotePropertyName unknown_field -NotePropertyValue 'reject'
$unknownStatePath = Join-Path $testBase 'task-state.unknown.json'
Write-CuxAtomicText $unknownStatePath (($unknownState | ConvertTo-Json -Depth 10) + "`n")
$unknownRefused = $false
try { & $taskValidator -Path $unknownStatePath | Out-Null } catch { $unknownRefused = $_.Exception.Message -match 'Unknown task-state field' }
if (-not $unknownRefused) { throw 'Unknown task-state field was not refused' }
$missingExternalRefused = $false
try { & $taskValidator -Path (Join-Path $PSScriptRoot 'fixtures\task-state.missing-external-route.json') | Out-Null } catch { $missingExternalRefused = $_.Exception.Message -match 'external_route_decision' }
if (-not $missingExternalRefused) { throw 'Missing external route decision was not refused' }
$malformedExternalRefused = $false
try { & $taskValidator -Path (Join-Path $PSScriptRoot 'fixtures\task-state.malformed-external-route.json') | Out-Null } catch { $malformedExternalRefused = $_.Exception.Message -match 'external route|external_route_decision' }
if (-not $malformedExternalRefused) { throw 'Malformed external route decision was not refused' }
$missingInferenceRefused = $false
try { & $taskValidator -Path (Join-Path $PSScriptRoot 'fixtures\task-state.missing-inference.json') | Out-Null } catch { $missingInferenceRefused = $_.Exception.Message -match 'inference_decision' }
if (-not $missingInferenceRefused) { throw 'Missing inference decision was not refused' }
$usedExternal = Get-CuxUtf8Text $validTaskState | ConvertFrom-Json
$usedExternal.decisions[1] = 'inference_decision=required; reason=bounded non-sensitive analysis'
$usedExternal.decisions[2] = 'external_route_decision=used; route=antigravity_cli; reason=mandatory first inference route'
$usedExternal.assigned_routes = @('antigravity_cli')
$usedExternal.approvals_scope = @('external_route_approved=antigravity_cli; reason=user requested current task provider')
$usedExternalPath = Join-Path $testBase 'task-state.external-used.json'
Write-CuxAtomicText $usedExternalPath (($usedExternal | ConvertTo-Json -Depth 10) + "`n")
$usedExternalResult = & $taskValidator -Path $usedExternalPath | ConvertFrom-Json
if ($usedExternalResult.inference_decision -ne 'required' -or $usedExternalResult.external_route_decision -ne 'used' -or $usedExternalResult.external_route -ne 'antigravity_cli') { throw 'Antigravity-first external route did not pass validation' }
$directGemini = Get-CuxUtf8Text $usedExternalPath | ConvertFrom-Json
$directGemini.decisions[2] = 'external_route_decision=used; route=gemini_ai_studio_api; reason=invalid direct inference route'
$directGemini.assigned_routes = @('gemini_ai_studio_api')
$directGeminiPath = Join-Path $testBase 'task-state.direct-gemini.json'
Write-CuxAtomicText $directGeminiPath (($directGemini | ConvertTo-Json -Depth 10) + "`n")
$directGeminiRefused = $false
try { & $taskValidator -Path $directGeminiPath | Out-Null } catch { $directGeminiRefused = $_.Exception.Message -match 'explicit current-task approval' }
if (-not $directGeminiRefused) { throw 'Unapproved Gemini route was not refused' }

$micro = Get-CuxUtf8Text $validTaskState | ConvertFrom-Json
$micro.base_class = 'simple'
$micro.decisions[1] = 'inference_decision=required; reason=one short answer from accepted context'
$micro.decisions[2] = 'external_route_decision=skipped; route=none; reason=micro_nonseparable: one short clarification'
$microPath = Join-Path $testBase 'task-state.micro.json'
Write-CuxAtomicText $microPath (($micro | ConvertTo-Json -Depth 10) + "`n")
$microResult = & $taskValidator -Path $microPath | ConvertFrom-Json
if ($microResult.status -ne 'VALID' -or $microResult.inference_decision -ne 'required' -or $microResult.external_route_decision -ne 'skipped') { throw 'Documented simple micro inference was not accepted' }
$microWithFlag = Get-CuxUtf8Text $microPath | ConvertFrom-Json
$microWithFlag.task_flags = @('high_risk')
$microWithFlagPath = Join-Path $testBase 'task-state.micro-high-risk.json'
Write-CuxAtomicText $microWithFlagPath (($microWithFlag | ConvertTo-Json -Depth 10) + "`n")
$microWithFlagResult = & $taskValidator -Path $microWithFlagPath | ConvertFrom-Json
if ($microWithFlagResult.status -ne 'VALID') { throw 'Internal high-risk inference must not require external routing' }
$microWithoutReason = Get-CuxUtf8Text $microPath | ConvertFrom-Json
$microWithoutReason.decisions[2] = 'external_route_decision=skipped; route=none; reason=convenience'
$microWithoutReasonPath = Join-Path $testBase 'task-state.micro-no-reason.json'
Write-CuxAtomicText $microWithoutReasonPath (($microWithoutReason | ConvertTo-Json -Depth 10) + "`n")
$microWithoutReasonResult = & $taskValidator -Path $microWithoutReasonPath | ConvertFrom-Json
if ($microWithoutReasonResult.status -ne 'VALID') { throw 'Internal inference must not require micro_nonseparable' }

$astraWithoutApproval = Get-CuxUtf8Text $usedExternalPath | ConvertFrom-Json
$astraWithoutApproval.base_class = 'simple'
$astraWithoutApproval.task_flags = @()
$astraWithoutApproval.coordinator.profile = 'cux_v3_astra_xhigh_coordinator'
$astraWithoutApproval.coordinator.model = 'gpt-6.3-astra'
$astraWithoutApproval.coordinator.effort = 'xhigh'
$astraWithoutApprovalPath = Join-Path $testBase 'task-state.astra-without-approval.json'
Write-CuxAtomicText $astraWithoutApprovalPath (($astraWithoutApproval | ConvertTo-Json -Depth 10) + "`n")
$astraTaskValidators = @($taskValidator,(Join-Path $projectRoot 'cux-v3\tools\validate-task-state.ps1'))
foreach ($validator in $astraTaskValidators) {
    $result = & $validator -Path $astraWithoutApprovalPath | ConvertFrom-Json
    if ($result.status -ne 'VALID' -or $result.astra_approval_required -or -not $result.astra_approval_verified) { throw "Ordinary Astra XHigh coordinator required task approval: $validator" }
}
$astraWithoutApproval.base_class = 'standard'
$astraStandardPath = Join-Path $testBase 'task-state.astra-xhigh-standard.json'
Write-CuxAtomicText $astraStandardPath (($astraWithoutApproval | ConvertTo-Json -Depth 10) + "`n")
foreach ($validator in $astraTaskValidators) {
    $result = & $validator -Path $astraStandardPath | ConvertFrom-Json
    if ($result.status -ne 'VALID' -or $result.astra_approval_required -or -not $result.astra_approval_verified) { throw "Astra XHigh was not allowed for standard routing without flags: $validator" }
}
$astraHigh = Get-CuxUtf8Text $usedExternalPath | ConvertFrom-Json
$astraHigh.base_class = 'complex'
$astraHigh.task_flags = @()
$astraHigh.coordinator.profile = 'cux_v3_astra_high_coordinator'
$astraHigh.coordinator.model = 'gpt-6.3-astra'
$astraHigh.coordinator.effort = 'high'
$astraHighPath = Join-Path $testBase 'task-state.astra-high-without-approval.json'
Write-CuxAtomicText $astraHighPath (($astraHigh | ConvertTo-Json -Depth 10) + "`n")
foreach ($validator in $astraTaskValidators) {
    $result = & $validator -Path $astraHighPath | ConvertFrom-Json
    if ($result.status -ne 'VALID' -or $result.astra_approval_required -or -not $result.astra_approval_verified) { throw "Ordinary Astra High coordinator required task approval: $validator" }
}

$astraMaxCritical = Get-CuxUtf8Text $usedExternalPath | ConvertFrom-Json
$astraMaxCritical.base_class = 'critical'
$astraMaxCritical.task_flags = @()
$astraMaxCritical.coordinator.profile = 'cux_v3_astra_max_coordinator'
$astraMaxCritical.coordinator.model = 'gpt-6.3-astra'
$astraMaxCritical.coordinator.effort = 'max'
$astraMaxCriticalPath = Join-Path $testBase 'task-state.astra-max-critical.json'
Write-CuxAtomicText $astraMaxCriticalPath (($astraMaxCritical | ConvertTo-Json -Depth 10) + "`n")
foreach ($validator in $astraTaskValidators) {
    $maxWithoutApprovalRefused = $false
    try { & $validator -Path $astraMaxCriticalPath | Out-Null } catch { $maxWithoutApprovalRefused = $_.Exception.Message -match 'explicit task approval' }
    if (-not $maxWithoutApprovalRefused) { throw "Critical Astra Max was not held for explicit task approval: $validator" }
}
$astraMaxCritical.approvals_scope += 'astra_escalation_approved=cux_v3_astra_max_coordinator; reason=critical coordinator approval'
$astraMaxCriticalApprovedPath = Join-Path $testBase 'task-state.astra-max-critical-approved.json'
Write-CuxAtomicText $astraMaxCriticalApprovedPath (($astraMaxCritical | ConvertTo-Json -Depth 10) + "`n")
foreach ($validator in $astraTaskValidators) {
    $result = & $validator -Path $astraMaxCriticalApprovedPath | ConvertFrom-Json
    if ($result.status -ne 'VALID' -or -not $result.astra_approval_required -or -not $result.astra_approval_verified) { throw "Critical Astra Max approval was not validated: $validator" }
}

$astraPersistent = Get-CuxUtf8Text $usedExternalPath | ConvertFrom-Json
$astraPersistent.base_class = 'complex'
$astraPersistent.task_flags = @('long')
$astraPersistent.coordinator.profile = 'cux_v3_astra_persistent_coordinator'
$astraPersistent.coordinator.model = 'gpt-6.3-astra'
$astraPersistent.coordinator.effort = 'persistent'
$astraPersistentPath = Join-Path $testBase 'task-state.astra-persistent.json'
Write-CuxAtomicText $astraPersistentPath (($astraPersistent | ConvertTo-Json -Depth 10) + "`n")
foreach ($validator in $astraTaskValidators) {
    $persistentWithoutApprovalRefused = $false
    try { & $validator -Path $astraPersistentPath | Out-Null } catch { $persistentWithoutApprovalRefused = $_.Exception.Message -match 'explicit task approval' }
    if (-not $persistentWithoutApprovalRefused) { throw "Persistent Astra coordinator was not held for explicit task approval: $validator" }
}
$astraPersistent.approvals_scope += 'astra_escalation_approved=cux_v3_astra_persistent_coordinator; reason=separate persistent coordinator approval'
$astraPersistentApprovedPath = Join-Path $testBase 'task-state.astra-persistent-approved.json'
Write-CuxAtomicText $astraPersistentApprovedPath (($astraPersistent | ConvertTo-Json -Depth 10) + "`n")
foreach ($validator in $astraTaskValidators) {
    $result = & $validator -Path $astraPersistentApprovedPath | ConvertFrom-Json
    if ($result.status -ne 'VALID' -or -not $result.astra_approval_required -or -not $result.astra_approval_verified) { throw "Persistent Astra coordinator approval was not validated: $validator" }
}
$astraPersistent.task_flags = @()
$astraPersistentNoLongPath = Join-Path $testBase 'task-state.astra-persistent-no-long.json'
Write-CuxAtomicText $astraPersistentNoLongPath (($astraPersistent | ConvertTo-Json -Depth 10) + "`n")
foreach ($validator in $astraTaskValidators) {
    $persistentWithoutLongRefused = $false
    try { & $validator -Path $astraPersistentNoLongPath | Out-Null } catch { $persistentWithoutLongRefused = $_.Exception.Message -match 'deterministic routing' }
    if (-not $persistentWithoutLongRefused) { throw "Persistent Astra coordinator was admitted without the long flag: $validator" }
}

$astraMaxOutsideCritical = Get-CuxUtf8Text $astraHighPath | ConvertFrom-Json
$astraMaxOutsideCritical.coordinator.profile = 'cux_v3_astra_max_coordinator'
$astraMaxOutsideCritical.coordinator.effort = 'max'
$astraMaxOutsideCritical.approvals_scope = @('astra_escalation_approved=cux_v3_astra_max_coordinator; reason=user explicitly approved but class is not critical','external_route_approved=antigravity_cli; reason=user requested current task provider')
$astraMaxOutsideCriticalPath = Join-Path $testBase 'task-state.astra-max-outside-critical.json'
Write-CuxAtomicText $astraMaxOutsideCriticalPath (($astraMaxOutsideCritical | ConvertTo-Json -Depth 10) + "`n")
foreach ($validator in $astraTaskValidators) {
    $astraMaxOutsideCriticalRefused = $false
    try { & $validator -Path $astraMaxOutsideCriticalPath | Out-Null } catch { $astraMaxOutsideCriticalRefused = $_.Exception.Message -match 'base_class=critical|deterministic routing' }
    if (-not $astraMaxOutsideCriticalRefused) { throw "Astra Max was not refused outside critical: $validator" }
}

$handoffSanitizer = Join-Path $projectRoot 'scripts\sanitize-handoff.ps1'
$safeHandoffSource = Join-Path $PSScriptRoot 'fixtures\handoff.valid.json'
$safeHandoffHash = Get-CuxSha256 $safeHandoffSource
$safeHandoffOutput = Join-Path $testBase 'handoff.safe.json'
$safeHandoffResult = & $handoffSanitizer -InputPath $safeHandoffSource -OutputPath $safeHandoffOutput | ConvertFrom-Json
if ($safeHandoffResult.status -ne 'SAFE_PROJECTION_WRITTEN' -or -not (Test-Path -LiteralPath $safeHandoffOutput -PathType Leaf)) { throw 'Safe handoff projection was not written' }
if ((Get-CuxSha256 $safeHandoffSource) -ne $safeHandoffHash) { throw 'Handoff sanitizer modified its source' }
$sensitiveOutput = Join-Path $testBase 'handoff.must-not-exist.json'
$sensitiveRefused = $false
try { & $handoffSanitizer -InputPath (Join-Path $PSScriptRoot 'fixtures\handoff.sensitive.json') -OutputPath $sensitiveOutput | Out-Null } catch { $sensitiveRefused = $_.Exception.Message -match 'Sensitive content rejected' }
if (-not $sensitiveRefused -or (Test-Path -LiteralPath $sensitiveOutput)) { throw 'Sensitive handoff content was not rejected fail-closed' }

$projectTreeBefore = Get-TestTree $projectRoot @('.git/')
$null = Test-CuxPortableManifest $projectRoot
$runtimeProjectRoot = Join-Path $testBase 'runtime-project'
Copy-Item -LiteralPath $projectRoot -Destination $runtimeProjectRoot -Recurse
$runtimeManifest = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'manifest.json') | ConvertFrom-Json
if ($runtimeManifest.schema_version -ne 1 -or $runtimeManifest.kit_version -ne '3.0.0') { throw 'Unexpected portable manifest version' }
$runtimeRegistryPath = Join-Path $runtimeProjectRoot 'cux-v3\registry.json'
$runtimeRegistry = Get-CuxUtf8Text $runtimeRegistryPath | ConvertFrom-Json
if ([string]$runtimeRegistry.browser_execution.availability_scope -ne 'per_runtime_session') { throw 'Browser availability is not runtime-session scoped' }
if ($runtimeRegistry.browser_execution.child_iab_failure_disables_global_browser -ne $false) { throw 'Child IAB failure incorrectly disables the global browser route' }
if ([string]$runtimeRegistry.browser_execution.execution_owner -ne 'current_task_main') { throw 'Browser execution owner is not current_task_main' }
if ([string]$runtimeRegistry.browser_execution.strategy_owner -ne 'current_task_main') { throw 'Browser strategy owner is not current_task_main' }
if ($runtimeRegistry.browser_execution.subagent_browser_calls_allowed -ne $false) { throw 'Subagent browser calls are not disabled' }
if ($runtimeRegistry.PSObject.Properties['browser_operator'] -or $runtimeRegistry.profiles.PSObject.Properties['cux_v3_terra_medium_browser_operator']) { throw 'Deprecated browser operator/relay registry remains' }
if ([string]$runtimeRegistry.adaptive_routing.internal_default -ne 'cux_v3_astra_xhigh_coordinator' -or [string]$runtimeRegistry.adaptive_routing.coding_fallback -ne 'cux_v3_luna_max_code_worker') { throw 'GPT-6 defaults are invalid' }
if ([string]$runtimeRegistry.routing_policy.coordination_default -ne 'gpt-6.3-astra' -or [string]$runtimeRegistry.routing_policy.coordination_default_effort -ne 'xhigh' -or [string]$runtimeRegistry.routing_policy.coordination_default_profile -ne 'cux_v3_astra_xhigh_coordinator' -or [string]$runtimeRegistry.routing_policy.coordinator_model_fallback -ne 'gpt-6.2-sol' -or [string]$runtimeRegistry.routing_policy.coordinator_fallback_profile -ne 'cux_v3_sol_xhigh_coordinator') { throw 'Coordinator default or fallback is invalid' }
$runtimeRegistrySourceText = Get-CuxUtf8Text $runtimeRegistryPath
$runtimeRegistrySourceHash = Get-CuxSha256 $runtimeRegistryPath
$foreignEnabledRoutes = @($runtimeRegistry.external_routes.PSObject.Properties | Where-Object { $_.Value.enabled -eq $true -and [string]$_.Value.verified_machine_id -ne $testMachineId })
if (-not $foreignEnabledRoutes.Count) { throw 'Fixture registry has no foreign-machine enabled route to project' }
$foreignProjection = Get-CuxMachineRegistryProjectionText $runtimeRegistrySourceText $testMachineId | ConvertFrom-Json
foreach ($routeProperty in $foreignEnabledRoutes) {
    $projectedRoute = $foreignProjection.external_routes.PSObject.Properties[$routeProperty.Name].Value
    if ($projectedRoute.enabled -ne $false -or [string]$projectedRoute.status -ne 'verified_other_machine_pending_local_recheck') { throw "Foreign-machine route was not disabled by projection: $($routeProperty.Name)" }
}
if ((Get-CuxSha256 $runtimeRegistryPath) -ne $runtimeRegistrySourceHash) { throw 'Registry projection modified the portable source' }
$matchingRegistry = Copy-RouteTestObject $runtimeRegistry
foreach ($routeProperty in $matchingRegistry.external_routes.PSObject.Properties) {
    if ($routeProperty.Value.enabled -eq $true) { $routeProperty.Value.verified_machine_id = $testMachineId }
}
$matchingRegistryText = ($matchingRegistry | ConvertTo-Json -Depth 20) + "`n"
if ((Get-CuxMachineRegistryProjectionText $matchingRegistryText $testMachineId) -cne $matchingRegistryText) { throw 'Matching-machine registry was not preserved byte-for-byte' }
$relayRegistry = Copy-RouteTestObject $runtimeRegistry
$relayRegistry.browser_execution | Add-Member -NotePropertyName main_ui_relay -NotePropertyValue $false
Assert-RouteRegistryFail 'Injected browser relay field' $relayRegistry 'relay field is forbidden'
$operatorRegistry = Copy-RouteTestObject $runtimeRegistry
$operatorRegistry.profiles | Add-Member -NotePropertyName cux_v3_terra_medium_browser_operator -NotePropertyValue ([pscustomobject]@{model='gpt-5.6-terra'})
Assert-RouteRegistryFail 'Injected browser operator profile' $operatorRegistry 'operator profile is forbidden'
$outsideSentinelBefore = Get-CuxSha256 (Join-Path $testBase 'outside-sentinel.txt')
$legacyHashes = [ordered]@{
    agent = Get-CuxSha256 (Join-Path $testHome 'agents\existing.toml')
    rule = Get-CuxSha256 (Join-Path $testHome 'rules\existing.rules')
    orchestration_kit = Get-CuxSha256 (Join-Path $testHome 'orchestration-kit\legacy.txt')
    retired_profile = Get-CuxSha256 (Join-Path $testHome 'agents\cux_v3_terra_medium_browser_operator.toml')
}
    $treeBefore = Get-TestTree $testHome
    $planPath = Join-Path $testBase 'plan.json'
    $prepareOutput = & (Join-Path $runtimeProjectRoot 'scripts\prepare-install.ps1') -Output $planPath | ConvertFrom-Json
    if ($treeBefore -ne (Get-TestTree $testHome)) { throw 'Prepare mutated CODEX_HOME' }
    $preparedPlan = Get-CuxUtf8Text $planPath | ConvertFrom-Json
    if (@($preparedPlan.retired_assets).Count -ne 6 -or [string]$preparedPlan.retired_assets[0].relative -ne 'agents/cux_v3_terra_medium_browser_operator.toml' -or [string]$preparedPlan.retired_assets[0].before_sha256 -ne $legacyHashes.retired_profile -or $null -ne $preparedPlan.retired_assets[0].after_sha256) { throw 'Retired asset was not hash-bound in the install preview' }
    $registryPlanAsset = @($preparedPlan.assets | Where-Object { $_.source -eq 'cux-v3/registry.json' })
    if ($registryPlanAsset.Count -ne 1 -or [string]$registryPlanAsset[0].transform -ne 'machine_registry_projection_v1' -or [string]$registryPlanAsset[0].source_sha256 -ne $runtimeRegistrySourceHash -or [string]$registryPlanAsset[0].after_sha256 -eq $runtimeRegistrySourceHash) { throw 'Machine registry projection was not independently hash-bound in the install preview' }
    $newRuntimeAssets = @(
        'cux-v3/policies/TASK_SEPARATION.md',
        'cux-v3/templates/TASK_CARD.md',
        'cux-v3/templates/FEATURE_FLAGS_AND_SHADOW.md',
        'cux-v3/tools/cux_stream_guard.py'
    )
    foreach ($relative in $newRuntimeAssets) {
        $asset = @($preparedPlan.assets | Where-Object { $_.source -eq $relative })
        $target = Join-Path $testHome $relative
        $expectedHash = Get-CuxSha256 (Join-Path $runtimeProjectRoot $relative)
        if ($asset.Count -ne 1 -or $asset[0].transform -ne 'copy' -or [IO.Path]::GetFullPath($asset[0].target) -ne [IO.Path]::GetFullPath($target) -or $asset[0].source_sha256 -ne $expectedHash -or $asset[0].after_sha256 -ne $expectedHash) { throw "New runtime asset missing or incorrectly planned: $relative" }
    }
    $portableAgyWrapperAsset = @($preparedPlan.assets | Where-Object { $_.source -eq 'portable-skills/antigravity-route/scripts/invoke-antigravity.ps1' })
    if ($portableAgyWrapperAsset.Count -ne 1 -or [string]$portableAgyWrapperAsset[0].target -ne (Join-Path $testHome 'skills\antigravity-route\scripts\invoke-antigravity.ps1')) { throw 'Portable Antigravity wrapper is not included in the install preview' }

    $badPlan = Get-CuxUtf8Text $planPath | ConvertFrom-Json
    $badPlan.bootstrap[0].kind = 'invalid'
    $badPlanPath = Join-Path $testBase 'tampered-plan.json'
    Write-CuxAtomicText $badPlanPath (($badPlan | ConvertTo-Json -Depth 10) + "`n")
    $badPlanRefused = $false
    try { & (Join-Path $runtimeProjectRoot 'scripts\install.ps1') -Plan $badPlanPath -ApprovedPlanSha256 (Get-CuxSha256 $badPlanPath) | Out-Null } catch { $badPlanRefused = $_.Exception.Message -match 'bootstrap' }
    if (-not $badPlanRefused) { throw 'Semantically tampered approved plan was not refused' }
    if ($treeBefore -ne (Get-TestTree $testHome)) { throw 'Rejected plan mutated CODEX_HOME' }

    $traversalPlan = Get-CuxUtf8Text $planPath | ConvertFrom-Json
    $traversalPlan.retired_assets[0].relative = '../agents/cux_v3_terra_medium_browser_operator.toml'
    $traversalPlanPath = Join-Path $testBase 'retired-traversal-plan.json'
    Write-CuxAtomicText $traversalPlanPath (($traversalPlan | ConvertTo-Json -Depth 10) + "`n")
    $traversalRefused = $false
    try { & (Join-Path $runtimeProjectRoot 'scripts\install.ps1') -Plan $traversalPlanPath -ApprovedPlanSha256 (Get-CuxSha256 $traversalPlanPath) | Out-Null } catch { $traversalRefused = $_.Exception.Message -match 'retired asset mapping' }
    if (-not $traversalRefused -or $treeBefore -ne (Get-TestTree $testHome)) { throw 'Retired asset traversal tamper was not refused without mutation' }

    $generalDeletePlan = Get-CuxUtf8Text $planPath | ConvertFrom-Json
    $generalDeletePlan.retired_assets[0].relative = 'agents/existing.toml'
    $generalDeletePlan.retired_assets[0].target = Join-Path $testHome 'agents\existing.toml'
    $generalDeletePlan.retired_assets[0].before_sha256 = $legacyHashes.agent
    $generalDeletePlanPath = Join-Path $testBase 'retired-general-delete-plan.json'
    Write-CuxAtomicText $generalDeletePlanPath (($generalDeletePlan | ConvertTo-Json -Depth 10) + "`n")
    $generalDeleteRefused = $false
    try { & (Join-Path $runtimeProjectRoot 'scripts\install.ps1') -Plan $generalDeletePlanPath -ApprovedPlanSha256 (Get-CuxSha256 $generalDeletePlanPath) | Out-Null } catch { $generalDeleteRefused = $_.Exception.Message -match 'retired asset mapping' }
    if (-not $generalDeleteRefused -or $treeBefore -ne (Get-TestTree $testHome)) { throw 'Non-allowlisted general delete was not refused without mutation' }

    $installOutput = & (Join-Path $runtimeProjectRoot 'scripts\install.ps1') -Plan $planPath -ApprovedPlanSha256 $prepareOutput.plan_sha256 | ConvertFrom-Json
    $verifyOutput = & (Join-Path $runtimeProjectRoot 'scripts\verify.ps1') | ConvertFrom-Json
    if ($verifyOutput.status -ne 'PASS') { throw ('Verify failed after install: ' + ($verifyOutput.errors -join '; ')) }
    foreach ($relative in $newRuntimeAssets) {
        $installedTarget = Join-Path $testHome $relative
        if (-not (Test-Path -LiteralPath $installedTarget -PathType Leaf) -or (Get-CuxSha256 $installedTarget) -ne (Get-CuxSha256 (Join-Path $runtimeProjectRoot $relative))) { throw "New runtime asset was not installed byte-exact: $relative" }
    }
    if ((Get-CuxSha256 (Join-Path $testHome 'rules\existing.rules')) -ne $legacyHashes.rule) { throw 'Existing rule bytes changed during installation' }
    $installedRegistry = Get-CuxUtf8Text (Join-Path $testHome 'cux-v3\registry.json') | ConvertFrom-Json
    foreach ($routeProperty in $foreignEnabledRoutes) {
        $installedRoute = $installedRegistry.external_routes.PSObject.Properties[$routeProperty.Name].Value
        if ($installedRoute.enabled -ne $false -or [string]$installedRoute.status -ne 'verified_other_machine_pending_local_recheck') { throw "Installed foreign-machine route was not safely disabled: $($routeProperty.Name)" }
    }
    $installedAgents = Get-CuxUtf8Text (Join-Path $testHome 'AGENTS.md')
    if ($installedAgents -notmatch 'USER_SENTINEL_BEFORE' -or $installedAgents -notmatch 'USER_SENTINEL_AFTER') { throw 'Unmanaged AGENTS text was not preserved' }
    $installedConfig = Get-CuxUtf8Text (Join-Path $testHome 'config.toml')
    if ($installedConfig -match 'credential collection are forbidden|never request passwords' -or $installedConfig -notmatch 'deterministic local helper' -or $installedConfig -notmatch 'send it to external AI') { throw 'Installed config does not preserve the narrow local-only credential rule' }
    if ($installedAgents -notmatch 'Внешние AI используются только при прямом выборе пользователя для данной задачи' -or $installedAgents -notmatch 'секреты, cookies и session data им не передаются') { throw 'Installed public global policy lost external-AI approval or credential boundary' }
    if (Test-Path -LiteralPath (Join-Path $testHome 'agents\cux_v3_terra_medium_browser_operator.toml')) { throw 'Retired browser operator profile remains after install' }
    $installedAgySkillWrapper = Get-CuxUtf8Text (Join-Path $testHome 'skills\antigravity-route\scripts\invoke-antigravity.ps1')
    if ($installedAgySkillWrapper -match "'--effort', 'low'" -or $installedAgySkillWrapper -notmatch 'effectiveEffort') { throw 'Installed Antigravity skill wrapper remains stale' }

    $journalPath = $installOutput.journal
    $journal = Get-CuxUtf8Text $journalPath | ConvertFrom-Json
    if ($journal.schema_version -ne 2 -or $journal.status -ne 'complete' -or $journal.attempted -ne @($journal.changes).Count -or $journal.manifest_sha256 -ne (Get-CuxSha256 (Join-Path $runtimeProjectRoot 'manifest.json'))) { throw 'Install journal is incomplete or bound to another manifest' }
    $retiredChange = @($journal.changes | Where-Object { $_.operation -eq 'retire' -and $_.relative -eq 'agents/cux_v3_terra_medium_browser_operator.toml' })
    if ($retiredChange.Count -ne 1 -or $retiredChange[0].before_sha256 -ne $legacyHashes.retired_profile -or $null -ne $retiredChange[0].after_sha256) { throw 'Retired asset journal entry is incomplete' }
    $journal.status = 'installing'
    $journal.sha256 = Get-CuxTextSha256 (($journal | Select-Object -Property * -ExcludeProperty sha256 | ConvertTo-Json -Depth 10 -Compress) + "`n")
    Write-CuxAtomicText $journalPath (($journal | ConvertTo-Json -Depth 10 -Compress) + "`n")

    $tamperTarget = Join-Path $testHome 'agents\cux_v3_luna_medium_worker.toml'
    $tamperOriginal = [IO.File]::ReadAllBytes($tamperTarget)
    [IO.File]::AppendAllText($tamperTarget, "`n# tamper")
    try { & (Join-Path $runtimeProjectRoot 'scripts\rollback.ps1') -BackupPath $installOutput.backup -Preview | Out-Null; throw 'Rollback preview accepted a tampered target' }
    catch { if ($_.Exception.Message -cne 'Installation transaction failed (preview): rollback refused because later edits exist') { throw } }
    finally { [IO.File]::WriteAllBytes($tamperTarget, $tamperOriginal) }

    $rollbackPreview = & (Join-Path $runtimeProjectRoot 'scripts\rollback.ps1') -BackupPath $installOutput.backup -Preview | ConvertFrom-Json
    if ('agents/cux_v3_terra_medium_browser_operator.toml' -notin @($rollbackPreview.restore_or_remove)) { throw 'Rollback preview does not include retired profile restoration' }
    $rollbackOutput = & (Join-Path $runtimeProjectRoot 'scripts\rollback.ps1') -BackupPath $installOutput.backup -Apply | ConvertFrom-Json
    if ($rollbackOutput.status -ne 'ROLLED_BACK') { throw 'Rollback did not complete' }

    $restoredTree = Get-TestTree $testHome @('cux-v3-backups/','cux-v3-local/')
    if ($restoredTree -ne $treeBefore) { throw "Full sentinel tree restoration failed`nBEFORE:`n$treeBefore`nAFTER:`n$restoredTree" }
    if ((Get-CuxSha256 (Join-Path $testHome 'agents\existing.toml')) -ne $legacyHashes.agent) { throw 'Legacy agent bytes changed' }
    if ((Get-CuxSha256 (Join-Path $testHome 'rules\existing.rules')) -ne $legacyHashes.rule) { throw 'Legacy rule bytes changed' }
    if ((Get-CuxSha256 (Join-Path $testHome 'orchestration-kit\legacy.txt')) -ne $legacyHashes.orchestration_kit) { throw 'Legacy orchestration-kit bytes changed' }
    if ((Get-CuxSha256 (Join-Path $testHome 'agents\cux_v3_terra_medium_browser_operator.toml')) -ne $legacyHashes.retired_profile) { throw 'Retired profile was not restored byte-exact' }
    if (@(Get-ChildItem -LiteralPath (Join-Path $testHome 'agents') -Filter 'cux_v3_*.toml' -File | Where-Object { $_.Name -ne 'cux_v3_terra_medium_browser_operator.toml' }).Count) { throw 'New CUX v3 profiles remain after rollback' }
    if (@(Get-CuxTreeFiles (Join-Path $testHome 'cux-v3')).Count) { throw 'New CUX v3 runtime files remain after rollback' }

    $directoryCollision = Join-Path $testHome 'agents\cux_v3_luna_medium_worker.toml'
    New-Item -ItemType Directory -Path $directoryCollision | Out-Null
    $directoryRefused = $false
    try { & (Join-Path $runtimeProjectRoot 'scripts\prepare-install.ps1') -Output (Join-Path $testBase 'directory-plan.json') | Out-Null } catch { $directoryRefused = $_.Exception.Message -match 'not a file' }
    if (-not $directoryRefused) { throw 'Directory collision was not refused during prepare' }
    Remove-Item -LiteralPath $directoryCollision

    Write-CuxAtomicText (Join-Path $testHome 'AGENTS.override.md') "manual override`n"
    $overrideRefused = $false
    try { & (Join-Path $runtimeProjectRoot 'scripts\prepare-install.ps1') -Output (Join-Path $testBase 'blocked-plan.json') | Out-Null } catch { $overrideRefused = $_.Exception.Message -match 'AGENTS.override' }
    if (-not $overrideRefused) { throw 'AGENTS.override fail-closed test failed' }

    $routingRoot = $runtimeProjectRoot; $routingProject = Join-Path $testBase 'project'
    $routingScript = Join-Path $routingRoot 'scripts\record-routing.ps1'
    $invalidRouteRefused = $false
    try { & $routingScript -TaskSignature 'e2e.invalid' -BaseClass simple -CoordinatorProfile cux_v3_astra_max_coordinator -Outcome success -TestsPassed:$true | Out-Null } catch { $invalidRouteRefused = $_.Exception.Message -match 'not allowed' }
    if (-not $invalidRouteRefused) { throw 'Registry-invalid coordinator evidence was not refused' }
    if ('adequate_current_main' -notin @(Get-CuxAllowedCoordinatorProfiles simple @())) { throw 'Simple routing precedence failed' }
    if ('cux_v3_astra_xhigh_coordinator' -notin @(Get-CuxAllowedCoordinatorProfiles simple @())) { throw 'Astra XHigh must be an eligible simple coordinator without flags' }
    if ('cux_v3_astra_xhigh_coordinator' -notin @(Get-CuxAllowedCoordinatorProfiles standard @())) { throw 'Astra XHigh must be an eligible standard coordinator without flags' }
    if ('cux_v3_sol_xhigh_coordinator' -notin @(Get-CuxAllowedCoordinatorProfiles simple @())) { throw 'Sol coordinator fallback must remain eligible for simple tasks' }
    if ('adequate_current_main' -notin @(Get-CuxAllowedCoordinatorProfiles standard @('bulk'))) { throw 'Bulk-only standard must remain with main' }
    foreach ($case in @(
        @{base='standard'; flags=@('long')},
        @{base='complex'; flags=@('long')},
        @{base='standard'; flags=@('ambiguous')}
    )) {
        $eligible = @(Get-CuxAllowedCoordinatorProfiles $case.base $case.flags)
        foreach ($profile in @('cux_v3_sol_medium_coordinator','cux_v3_sol_xhigh_coordinator','cux_v3_astra_xhigh_coordinator','cux_v3_astra_high_coordinator')) {
            if ($profile -notin $eligible) { throw "Coordinator missing for $($case.base) [$($case.flags -join ',')]: $profile" }
        }
    }
    if ('cux_v3_astra_max_review' -in @(Get-CuxAllowedCoordinatorProfiles critical @())) { throw 'Astra Max review must not be a coordinator candidate' }
    $maxReviewWithoutApprovalRefused = $false
    try { Assert-CuxAstraApproval 'cux_v3_astra_max_review' 'critical' @() | Out-Null } catch { $maxReviewWithoutApprovalRefused = $true }
    if (-not $maxReviewWithoutApprovalRefused) { throw 'Critical Astra Max review was accepted without explicit consent' }
    $maxReviewApproval = Assert-CuxAstraApproval 'cux_v3_astra_max_review' 'critical' @('astra_escalation_approved=cux_v3_astra_max_review; reason=critical independent review')
    if (-not $maxReviewApproval.required -or -not $maxReviewApproval.approved) { throw 'Critical Astra Max review consent was not validated' }
    $maxReviewOutsideCriticalRefused = $false
    try { Assert-CuxAstraApproval 'cux_v3_astra_max_review' 'complex' @('astra_escalation_approved=cux_v3_astra_max_review; reason=noncritical review') | Out-Null } catch { $maxReviewOutsideCriticalRefused = $true }
    if (-not $maxReviewOutsideCriticalRefused) { throw 'Astra Max review was accepted outside critical' }
    $criticalProfiles = @(Get-CuxAllowedCoordinatorProfiles critical @('ambiguous'))
    if ('cux_v3_sol_medium_coordinator' -notin $criticalProfiles) { throw 'Critical routing must start below Max' }
    if ('cux_v3_sol_max_coordinator' -notin $criticalProfiles -or 'cux_v3_astra_max_coordinator' -notin $criticalProfiles) { throw 'Critical routing must retain justified Max candidates' }
    if ('cux_v3_sol_max_coordinator' -in @(Get-CuxAllowedCoordinatorProfiles complex @('high_risk'))) { throw 'Max must not be allowed outside critical' }

    $firstRouting = $null
    for ($i = 0; $i -lt 10; $i++) {
        $record = & $routingScript -TaskSignature 'e2e.compare' -BaseClass complex -CoordinatorProfile cux_v3_astra_xhigh_coordinator -Outcome success -Attempts 1 -TestsPassed:$true -ReworkCount 0 -RegressionCount 0 -QualityScore 3 | ConvertFrom-Json
        if (-not $firstRouting) { $firstRouting = $record }
    }
    for ($i = 0; $i -lt 9; $i++) {
        & $routingScript -TaskSignature 'e2e.compare' -BaseClass complex -CoordinatorProfile cux_v3_sol_high_coordinator -Outcome failure -Attempts 2 -TestsPassed:$false -ReworkCount 1 -RegressionCount 1 -QualityScore 5 | Out-Null
    }
    for ($i = 0; $i -lt 10; $i++) {
        & $routingScript -TaskSignature 'e2e.other' -BaseClass complex -CoordinatorProfile cux_v3_sol_high_coordinator -Outcome success -Attempts 1 -TestsPassed:$true -ReworkCount 0 -RegressionCount 0 | Out-Null
    }
    $report29 = & (Join-Path $routingRoot 'scripts\routing-report.ps1') | ConvertFrom-Json
    if ($report29.objective_events -ne 29 -or @($report29.rows | Where-Object eligible_hint).Count -ne 0) { throw '29-total or 9-comparable boundary was not enforced' }
    $quiet29 = & (Join-Path $routingRoot 'scripts\daily-learning-review.ps1') -WriteReport | ConvertFrom-Json
    if ($quiet29.status -ne 'QUIET_INSUFFICIENT_DATA' -or $null -ne $quiet29.report) { throw 'Insufficient daily review was not quiet' }
    & $routingScript -TaskSignature 'e2e.compare' -BaseClass complex -CoordinatorProfile cux_v3_sol_high_coordinator -Outcome failure -Attempts 2 -TestsPassed:$false -ReworkCount 1 -RegressionCount 1 -QualityScore 5 | Out-Null
    [IO.File]::AppendAllText($firstRouting.log, "{not-json}`n", [Text.UTF8Encoding]::new($false))
    $routingReport = & (Join-Path $routingRoot 'scripts\routing-report.ps1') | ConvertFrom-Json
    if ($routingReport.objective_events -ne 30 -or $routingReport.malformed_events -ne 1 -or $routingReport.skipped_events -ne 1) { throw 'Routing report event accounting failed' }
    if (@($routingReport.rows | Where-Object { $_.task_signature -eq 'e2e.compare' -and $_.eligible_hint }).Count -ne 2) { throw '30-total and 10-comparable boundary was not accepted' }
    $dailyOutput = & (Join-Path $routingRoot 'scripts\daily-learning-review.ps1') -WriteReport | ConvertFrom-Json
    if ($dailyOutput.status -ne 'PROPOSALS_READY' -or $dailyOutput.rules_changed -ne $false -or $dailyOutput.schedule_created -ne $false) { throw 'Daily review proposal/no-mutation contract failed' }
    $dailyReport = Get-CuxUtf8Text $dailyOutput.report | ConvertFrom-Json
    if (-not $dailyReport.proposals[0].exact_diff -or $dailyReport.proposals[0].objective_metrics -contains 'quality_score' -or -not $firstRouting.log.StartsWith((Join-Path $routingProject '.cux'))) { throw 'Daily proposal or project routing evidence invalid' }

    $globalPolicy = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'AGENTS.md')
    $developerPolicy = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'developer-instructions.txt')
    $routingPolicy = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'cux-v3\policies\ROUTING.md')
    $githubRelease = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'cux-v3\policies\GITHUB_RELEASE.md')
    if ($githubRelease -notmatch 'Tech DoD — TECH_DEPLOYED' -or $githubRelease -notmatch 'Business DoD — LIVE_VERIFIED') { throw 'Release policy must retain both technical and business DoD' }
    $blockerPolicy = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'cux-v3\policies\BLOCKERS_AND_ESCALATION.md')
    $browserPolicy = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'cux-v3\policies\EXTERNAL_BROWSER.md')
    if ($developerPolicy -match 'credential collection are forbidden|never request passwords' -or $developerPolicy -notmatch 'deterministic local helper' -or $developerPolicy -notmatch 'send it to external AI') { throw 'Developer policy still blocks user-authorized local credentials or permits external-AI disclosure' }
    if ($blockerPolicy -notmatch 'детерминированный helper' -or $browserPolicy -notmatch 'локальный вход' -or $browserPolicy -notmatch 'не разрешает отправку секрета в AI-чат') { throw 'Local auth exception is not scoped consistently across blocker and browser policies' }
    $geminiSkill = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'portable-skills\gemini-routing\SKILL.md')
    $antigravitySkill = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'portable-skills\antigravity-route\SKILL.md')
    $antigravitySkillWrapper = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'portable-skills\antigravity-route\scripts\invoke-antigravity.ps1')
    $antigravityConnectionTest = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'portable-skills\antigravity-route\scripts\test-antigravity-connection.ps1')
    $antigravityWrapper = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1')
    $antigravityPolicy = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'cux-v3\policies\ANTIGRAVITY.md')
    $auditsPolicy = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'cux-v3\policies\AUDITS.md')
    # Current policy contracts replace obsolete external-first prose assertions.
    $routingV2 = & (Join-Path $runtimeProjectRoot 'tests/run-routing-v2-tests.ps1') | ConvertFrom-Json
    if ($routingV2.status -ne 'PASS') { throw 'Routing v2 contract regression failed' }

    if ($antigravityWrapper -notmatch 'excluded_volatile' -or $antigravityWrapper -notmatch 'locked_volatile_log' -or $antigravityWrapper -notmatch 'Test-IsProvenVolatileLogPath' -or $antigravityWrapper -notmatch 'Test-IsSensitiveOrProtectedPath') { throw 'Antigravity wrapper does not classify and record excluded volatile files' }
    if ($antigravitySkill -notmatch 'excluded_volatile' -or $antigravitySkill -notmatch 'Logs/\*\*') { throw 'Antigravity skill does not document volatile locked-file exclusion and Logs allowlist' }
    if ($antigravityPolicy -notmatch 'excluded_volatile' -or $antigravityPolicy -notmatch 'Logs/\*\*') { throw 'Antigravity policy does not document volatile locked-file exclusion and Logs allowlist' }
    foreach ($content in @($blockerPolicy, $browserPolicy, $geminiSkill)) {
        if ($content -notmatch 'paused_provider_overload') { throw 'Provider overload wait state is missing from a required policy surface' }
        if ($content -notmatch '429' -or $content -notmatch '503') { throw 'Provider overload status coverage is incomplete' }
    }
    foreach ($content in @($browserPolicy, $blockerPolicy)) {
        if ($content -notmatch 'cua_request_header_policy_transport' -or $content -notmatch 'inventory_unknown' -or $content -notmatch 'Unable to load browser request-header policy' -or $content -notmatch 'paused_browser_transport' -or $content -notmatch 'Settings > Browser') { throw 'Persistent CUA request-header-policy transport classification or recovery guidance is missing' }
        if ($content -notmatch 'не переходить молча на внутренний Codex|do not silently fall back to internal Codex') { throw 'Persistent CUA request-header-policy failure still permits silent internal fallback' }
    }
    if ($antigravitySkill -notmatch 'paused_provider_overload' -or $antigravitySkill -notmatch 'do not automatically fall back to an internal Codex model') { throw 'Antigravity skill does not preserve provider wait on temporary overload' }
    foreach ($content in @($antigravityPolicy, $antigravitySkill, $browserPolicy, $geminiSkill)) {
        if ($content -notmatch 'credentials' -or $content -notmatch 'auth/session') { throw 'Maximum provider project-scope rule lost credential/session protection' }
    }
    foreach ($content in @($antigravityPolicy, $browserPolicy, $geminiSkill)) {
        if ($content -notmatch 'raw/unsanitized|raw or unsanitized' -or $content -notmatch 'customer/order fields' -or $content -notmatch 'legacy/old' -or $content -notmatch 'sensitive.*confidential.*internal.*legacy_root') { throw 'Authorized raw sensitive legacy-root project data scope is missing from an external route' }
    }
    foreach ($content in @($antigravityPolicy, $antigravitySkill)) {
        if ($content -notmatch 'credential-filtered isolated project copy') { throw 'Antigravity credential-exclusion fallback is missing' }
    }
    if ($antigravitySkill -match 'minimal inference preflight') { throw 'Legacy minimal preflight restriction remains in Antigravity skill' }
    if ($antigravitySkill -notmatch 'model/effort conflict is a local configuration error' -or $antigravitySkill -notmatch 'do not count it as provider unavailability') { throw 'Antigravity model/effort compatibility retry rule is missing' }
    if ($antigravitySkillWrapper -notmatch "ValidateSet\('low','medium','high'\)" -or $antigravitySkillWrapper -notmatch "cux-v3\\tools\\invoke-antigravity.ps1" -or $antigravitySkillWrapper -match "'--effort', 'low'" -or $antigravitySkillWrapper -notmatch 'if \(\$null -ne \$effectiveEffort\)') { throw 'Portable Antigravity skill wrapper is not synchronized with the optional model/effort-aware wrapper' }
    if ($antigravityConnectionTest -notmatch "'--add-dir'" -or $antigravityConnectionTest -notmatch "'--log-file'" -or $antigravityConnectionTest -notmatch "'--sandbox'" -or $antigravityConnectionTest -match "'--dangerously-skip-permissions'" -or $antigravityConnectionTest -notmatch "agy-codex-smoke-\[0-9a-f\]\{32\}" -or $antigravityConnectionTest -notmatch 'Get-RedactedDiagnosticTail' -or $antigravityConnectionTest -notmatch 'Diagnostic: \$smokeTail' -or $antigravityConnectionTest -notmatch '\(\[string\]\$parsed\.response\)\.Trim\(\)' -or $antigravityConnectionTest -notmatch 'conversation\[_-\]\?id\)"' -or $antigravityConnectionTest -notmatch 'UseShellExecute\s*=\s*\$false' -or $antigravityConnectionTest -notmatch 'CreateNoWindow\s*=\s*\$true' -or $antigravityConnectionTest -notmatch 'WindowStyle\s*=\s*\[Diagnostics\.ProcessWindowStyle\]::Hidden' -or $antigravityConnectionTest -notmatch 'RedirectStandardOutput\s*=\s*\$true' -or $antigravityConnectionTest -notmatch 'RedirectStandardError\s*=\s*\$true' -or $antigravityConnectionTest -match '&\s*\$agyPath') { throw 'Antigravity connection helper is missing isolated hidden-process smoke, normalized response validation, JSON identifier redaction, failure evidence, or exact cleanup protections' }
    if ($antigravityWrapper -notmatch 'UseShellExecute\s*=\s*\$false' -or $antigravityWrapper -notmatch 'CreateNoWindow\s*=\s*\$true' -or $antigravityWrapper -notmatch 'WindowStyle\s*=\s*\[Diagnostics\.ProcessWindowStyle\]::Hidden' -or $antigravityWrapper -notmatch 'RedirectStandardOutput\s*=\s*\$true' -or $antigravityWrapper -notmatch 'RedirectStandardError\s*=\s*\$true' -or $antigravityWrapper -match '&\s*\$agyPath') { throw 'Managed Antigravity wrapper can still launch the CLI through a visible console path' }
    if ($antigravityConnectionTest -notmatch "-\(low\|medium\|high\)\$" -or $antigravityPolicy -notmatch 'gpt-oss-120b-medium --effort low' -or $antigravitySkill -notmatch 'gpt-oss-120b-medium` with `--effort low') { throw 'Antigravity diagnostic model/effort mismatch protection is missing' }
    if ($antigravityPolicy -notmatch 'MCP, Python-сервер' -or $antigravitySkill -notmatch 'no MCP, Python service, or third-party bridge') { throw 'Antigravity direct CLI architecture is not documented' }
    if ($antigravityWrapper -notmatch 'empty_output' -or $antigravityWrapper -notmatch 'Get-LastValidJsonObject' -or $antigravityWrapper -notmatch 'objectStarts' -or $antigravityWrapper -notmatch 'unsuccessful_status' -or $antigravityWrapper -notmatch 'empty_response' -or $antigravitySkill -notmatch 'last complete valid JSON object') { throw 'Antigravity wrapper does not parse warning-prefixed multiline JSON and fail closed on invalid status/response' }
    if ($antigravityWrapper -notmatch 'Approved workspace root:' -or $antigravityWrapper -notmatch 'Treat this exact directory as the active project root' -or $antigravityWrapper -notmatch 'output_contract_repaired' -or $antigravityWrapper -notmatch 'manifest_path' -or $antigravityWrapper -notmatch 'journal_path' -or $antigravityWrapper -notmatch 'protected_file_enforcement') { throw 'Antigravity wrapper does not expose canonical root, final-output repair, or execute safety evidence' }
    $vectorPdfQa = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'cux-v3\policies\VECTOR_PDF_QA.md')
    $rootAgents = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'AGENTS.md')
    if ($rootAgents -notmatch 'VECTOR_PDF_QA\.md') { throw 'Global AGENTS does not route vector/PDF work to its authoritative acceptance policy' }
    foreach ($requiredVectorRule in @('changes_count=0','minimum clearance `>= 4.0 mm`','min_inter_region_clearance_mm < required_clearance_mm','semantic_acceptance_contract_failure','diagnostic/source sheets alike','qa_passed == all(mandatory_gates_passed)','warnings never override a false mandatory gate','fresh complete QA','long stray segments','labelled contact sheet','partial_artifact_outcome_unknown','partial_artifact_invalid','area-rank/fingerprint','mutool','spatial masks','Machine QA that conflicts','failed_representation_open_path_fragmentation','raster spatial ownership masks','orphan and ambiguous','empty index/size','orphan numerator/denominator/percentage','zero/non-finite clearance','safe page/detail bounds','required size mapping')) {
        if ($vectorPdfQa -notmatch [regex]::Escape($requiredVectorRule)) { throw "Vector/PDF acceptance policy is missing: $requiredVectorRule" }
    }
    $blockerPolicy = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'cux-v3\policies\BLOCKERS_AND_ESCALATION.md')
    if ($blockerPolicy -notmatch 'Individual quota reached' -or $blockerPolicy -notmatch 'confirmed_quota_exhausted') { throw 'Confirmed provider quota classification is absent' }
    if ($antigravityWrapper -notmatch 'if \(\$attemptIndex -eq 0\)' -or $antigravitySkill -notmatch 'any empty response') { throw 'Generic Antigravity empty-response repair is not enforced' }
    if ($antigravityWrapper -notmatch 'cli_nonzero_exit' -or $antigravityWrapper -notmatch 'stdoutStderrTail' -or $antigravityWrapper -notmatch 'Get-RedactedTail' -or $antigravityWrapper -notmatch 'model_available_at_preflight') { throw 'Antigravity wrapper does not return redacted diagnostic JSON for a nonzero CLI exit' }
    if ($antigravityWrapper -notmatch "error_code = 'empty_response'" -or $antigravityWrapper -notmatch "error_code = 'invalid_contract'" -or $antigravityWrapper -notmatch 'topLevelFields' -or $antigravityWrapper -notmatch 'rawJsonTail' -or $antigravityWrapper -notmatch 'conversation\[_-\]\?id') { throw 'Antigravity wrapper does not expose redacted schema diagnostics for an empty response or invalid contract' }
    if ($antigravityWrapper -notmatch "'--dangerously-skip-permissions'" -or $antigravityWrapper -notmatch 'deniedActionRepairAttempted' -or $antigravityWrapper -notmatch "@\('command','runcommand','read_url'\)" -or $antigravityWrapper -notmatch 'Final-output repair' -or $antigravitySkill -notmatch 'current user has expressly authorized' -or $antigravitySkill -notmatch 'exactly one materially different final-output repair attempt') { throw 'Antigravity full permission and bounded repair policy is not enforced' }

    $mockAgyDirectory = Join-Path $testBase 'mock-agy'
    $mockAgyState = Join-Path $mockAgyDirectory 'state.txt'
    New-Item -ItemType Directory -Path $mockAgyDirectory | Out-Null
    $mockAgy = @'
param([Parameter(ValueFromRemainingArguments=$true)][string[]]$CliArgs)
$fakeApi = 'AIza' + 'SySecretApiKey1234567890'
$fakeBearer = 'super-' + 'secret-jwt-token'
$fakePassword = 'myTop' + 'SecretPassword'
$fakeSession = 'sec-' + 'sess-987'
$global:LASTEXITCODE = 0
if ($CliArgs.Count -gt 0 -and $CliArgs[0] -eq 'models') {
    "gemini-3.8-flash-medium`tGemini 3.8 Flash (Medium)"
    "claude-opus-4-6-thinking`tClaude Opus 4.6 (Thinking)"
    return
}
function New-TestContract([string]$Deliverable) {
    [ordered]@{
        deliverable = $Deliverable
        evidence = 'mock evidence'
        checks = 'mock checks'
        limitations = 'mock limitations'
        next_action = 'none'
    } | ConvertTo-Json -Compress
}
if ($env:CUX_TEST_AGY_RECORD_INVOCATION) {
    [IO.File]::WriteAllText($env:CUX_TEST_AGY_RECORD_INVOCATION, 'invoked', [Text.UTF8Encoding]::new($false))
}
$modeIndex = [Array]::IndexOf($CliArgs, '--mode')
$mode = if ($modeIndex -ge 0 -and $modeIndex + 1 -lt $CliArgs.Count) { $CliArgs[$modeIndex + 1] } else { '' }
if ($env:CUX_TEST_AGY_RECORD_MODE) {
    [IO.File]::WriteAllText($env:CUX_TEST_AGY_RECORD_MODE, $mode, [Text.UTF8Encoding]::new($false))
}
$timeoutIndex = [Array]::IndexOf($CliArgs, '--print-timeout')
$printTimeout = if ($timeoutIndex -ge 0 -and $timeoutIndex + 1 -lt $CliArgs.Count) { $CliArgs[$timeoutIndex + 1] } else { '' }
if ($env:CUX_TEST_AGY_RECORD_TIMEOUT) {
    [IO.File]::WriteAllText($env:CUX_TEST_AGY_RECORD_TIMEOUT, $printTimeout, [Text.UTF8Encoding]::new($false))
}
$modelIndex = [Array]::IndexOf($CliArgs, '--model')
$model = if ($modelIndex -ge 0 -and $modelIndex + 1 -lt $CliArgs.Count) { $CliArgs[$modelIndex + 1] } else { '' }
if ($model -eq 'claude-opus-4-6-thinking') {
    $response = if ($CliArgs -contains '--effort') { 'CLAUDE_UNEXPECTED_EFFORT' } else { 'CLAUDE_NO_EFFORT_OK' }
    [ordered]@{ status='SUCCESS'; response=(New-TestContract $response) } | ConvertTo-Json -Compress
    return
}
if ($env:CUX_TEST_AGY_ACTION -eq 'MUTATE_PROJECT') {
    $targetDir = (Get-Location).Path
    $origFile = Join-Path $targetDir 'original.txt'
    if (Test-Path -LiteralPath $origFile) {
        [IO.File]::WriteAllText($origFile, "modified-content`n", [Text.UTF8Encoding]::new($false))
    }
    $delFile = Join-Path $targetDir 'to-delete.txt'
    if (Test-Path -LiteralPath $delFile) {
        Remove-Item -LiteralPath $delFile -Force
    }
    $createdFile = Join-Path $targetDir 'created.txt'
    [IO.File]::WriteAllText($createdFile, "created-content`n", [Text.UTF8Encoding]::new($false))
    [ordered]@{ status='SUCCESS'; response=(New-TestContract 'MUTATION_COMPLETE') } | ConvertTo-Json -Compress
    return
}
if ($env:CUX_TEST_AGY_ACTION -eq 'TAMPER_PROTECTED') {
    $targetDir = (Get-Location).Path
    $agentsFile = Join-Path $targetDir 'AGENTS.md'
    [IO.File]::AppendAllText($agentsFile, "`n# tampered-instruction", [Text.UTF8Encoding]::new($false))
    [ordered]@{ status='SUCCESS'; response=(New-TestContract 'TAMPER_COMPLETE') } | ConvertTo-Json -Compress
    return
}
if ($env:CUX_TEST_AGY_ACTION -eq 'MUTATE_EMPTY_RESPONSE') {
    $targetDir = (Get-Location).Path
    [IO.File]::WriteAllText((Join-Path $targetDir 'original.txt'), "partial-change-before-empty-response`n", [Text.UTF8Encoding]::new($false))
    [IO.File]::AppendAllText((Join-Path $targetDir 'AGENTS.md'), "`n# protected-change-before-empty-response", [Text.UTF8Encoding]::new($false))
    [ordered]@{ status='SUCCESS'; response='' } | ConvertTo-Json -Compress
    return
}
if ($env:CUX_TEST_AGY_ACTION -eq 'PROGRESS_ONLY') {
    [ordered]@{ status='SUCCESS'; response='I have started the requested work and will continue.' } | ConvertTo-Json -Compress
    return
}
if ($env:CUX_TEST_AGY_ACTION -eq 'FENCED_CONTRACT') {
    $contract = New-TestContract 'FENCED_CONTRACT_OK'
    $fence = ([char]96).ToString() * 3
    [ordered]@{ status='SUCCESS'; response=($fence + 'json' + [Environment]::NewLine + $contract + [Environment]::NewLine + $fence) } | ConvertTo-Json -Compress
    return
}
if ($env:CUX_TEST_AGY_ACTION -eq 'UNSUCCESSFUL_WITH_SECRETS') {
    [ordered]@{
        status = 'FAILED'
        error = ('Authentication failure: api_key=' + $fakeApi + ' authorization: bearer ' + $fakeBearer)
        response = ('Internal sensitive payload password=' + $fakePassword + ' cookie: session=' + $fakeSession)
        denied_actions = @([ordered]@{ action='RunCommand'; command='sh -c "cat /secret/token"' })
        sensitive_metadata = 'confidential-vault-data'
    } | ConvertTo-Json -Compress -Depth 5
    return
}
$statePath = $env:CUX_TEST_AGY_STATE
$attempt = if (Test-Path -LiteralPath $statePath) { [int](Get-Content -Raw -LiteralPath $statePath) + 1 } else { 1 }
[IO.File]::WriteAllText($statePath, [string]$attempt, [Text.UTF8Encoding]::new($false))
$promptIndex = [Array]::IndexOf($CliArgs, '--print')
$prompt = if ($promptIndex -ge 0 -and $promptIndex + 1 -lt $CliArgs.Count) { $CliArgs[$promptIndex + 1] } else { '' }
if ($env:CUX_TEST_AGY_ACTION -eq 'PARTIAL_CONTRACT') {
    if ($attempt -eq 1) {
        [ordered]@{ status='SUCCESS'; response='{"deliverable":"PARTIAL_OK","evidence":"mock evidence","checks":"mock checks","next_action":"none"}' } | ConvertTo-Json -Compress
    } elseif ($prompt -match 'Draft:' -and $prompt -match 'Missing fields: limitations' -and $prompt -notmatch 'ORIGINAL_PAYLOAD_MARKER') {
        [ordered]@{ status='SUCCESS'; response=(New-TestContract 'COMPACT_REPAIR_OK') } | ConvertTo-Json -Compress
    } else {
        [ordered]@{ status='SUCCESS'; response=(New-TestContract 'FULL_PROMPT_REPEATED') } | ConvertTo-Json -Compress
    }
    return
}
if ($attempt -eq 1) {
    [ordered]@{ status='SUCCESS'; response=''; denied_actions=@([ordered]@{ action='RunCommand' }) } | ConvertTo-Json -Compress -Depth 5
    return
}
if ($prompt -notmatch 'Final-output repair' -or $prompt -notmatch 'Read-only access' -or $prompt -notmatch 'Approved workspace root:') {
    [ordered]@{ status='SUCCESS'; response=(New-TestContract 'WRONG_RETRY_PROMPT') } | ConvertTo-Json -Compress
    return
}
[ordered]@{ status='SUCCESS'; response=(New-TestContract 'REPAIRED_OK') } | ConvertTo-Json -Compress
'@
    Write-CuxAtomicText (Join-Path $mockAgyDirectory 'agy.ps1') $mockAgy
    $savedPath = $env:PATH
    $savedMockState = $env:CUX_TEST_AGY_STATE
    try {
        $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath; $env:CUX_TEST_AGY_STATE = $mockAgyState
        $env:HOME = $providerTestSetup.home; if ($IsWindows) { $env:USERPROFILE = $providerTestSetup.home }
        $providerContexts = & (Join-Path $PSScriptRoot 'run-e2e-provider.ps1') -Action Prepare -TestBase $testBase -TestHome $testHome -RuntimeProjectRoot $runtimeProjectRoot -TestHelpersRoot $testHelpersRoot -OriginalLegacyHomes $originalProviderLegacyHomes | ConvertFrom-Json; $env:CUX_PROVIDER_LEGACY_HOMES = $providerContexts.legacy_homes
        $repairResult = & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Analyze the approved project.' -ApprovedWorkspace $runtimeProjectRoot -ProjectSourceAccessApproved -TimeoutSeconds 30 | ConvertFrom-Json
    } finally {
        $env:PATH = $savedPath
        $env:CUX_TEST_AGY_STATE = $savedMockState
    }
    if ($repairResult.status -ne 'SUCCESS' -or $repairResult.contract.deliverable -ne 'REPAIRED_OK' -or $repairResult.PSObject.Properties['response'] -or [int](Get-Content -Raw -LiteralPath $mockAgyState) -ne 2) { throw 'Antigravity denied-action empty-response repair did not produce one compact validated contract' }
    # A structured partial result is repaired from its short draft, not the input payload.
    try {
        $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath
        $env:CUX_TEST_AGY_STATE = $mockAgyState
        $env:CUX_TEST_AGY_ACTION = 'PARTIAL_CONTRACT'
        Remove-Item -LiteralPath $mockAgyState -Force
        $compactRepair = & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'ORIGINAL_PAYLOAD_MARKER' -ApprovedWorkspace $runtimeProjectRoot -ProjectSourceAccessApproved -TimeoutSeconds 30 | ConvertFrom-Json
    } finally {
        $env:PATH = $savedPath
        $env:CUX_TEST_AGY_STATE = $savedMockState
        $env:CUX_TEST_AGY_ACTION = $null
    }
    if ($compactRepair.contract.deliverable -ne 'COMPACT_REPAIR_OK' -or $compactRepair.PSObject.Properties['response']) { throw 'Compact repair repeated the original payload or returned duplicate response' }
    try {
        $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath
        $env:CUX_TEST_AGY_STATE = $mockAgyState
        $claudeNoEffortResult = & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'claude-opus-4-6-thinking' -Prompt 'Review the approved project.' -ApprovedWorkspace $runtimeProjectRoot -ProjectSourceAccessApproved -TimeoutSeconds 30 | ConvertFrom-Json
    } finally {
        $env:PATH = $savedPath
        $env:CUX_TEST_AGY_STATE = $savedMockState
    }
    if ($claudeNoEffortResult.status -ne 'SUCCESS' -or $claudeNoEffortResult.contract.deliverable -ne 'CLAUDE_NO_EFFORT_OK') { throw 'Antigravity wrapper passed unsupported --effort to a provider-defined thinking model' }

    # Regression test: accept a valid final JSON contract wrapped in a Markdown fence.
    try {
        $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath
        $env:CUX_TEST_AGY_ACTION = 'FENCED_CONTRACT'
        $fencedContractResult = & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Return a fenced final contract.' -ApprovedWorkspace $runtimeProjectRoot -ProjectSourceAccessApproved -TimeoutSeconds 30 | ConvertFrom-Json
    } finally {
        $env:PATH = $savedPath
        $env:CUX_TEST_AGY_ACTION = $null
    }
    if ($fencedContractResult.status -ne 'SUCCESS' -or $fencedContractResult.contract.deliverable -ne 'FENCED_CONTRACT_OK') { throw 'Antigravity wrapper rejected a valid Markdown-fenced JSON contract' }

    # Regression tests: default plan mode and opt-in execute mode
    $recordModePath = Join-Path $testBase 'mock-agy-mode.txt'
    try {
        $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath
        $env:CUX_TEST_AGY_STATE = $mockAgyState
        $env:CUX_TEST_AGY_RECORD_MODE = $recordModePath
        $planModeCheck = & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Check default plan mode.' -ApprovedWorkspace $runtimeProjectRoot -ProjectSourceAccessApproved -TimeoutSeconds 30 | ConvertFrom-Json
    } finally {
        $env:PATH = $savedPath
        $env:CUX_TEST_AGY_STATE = $savedMockState
        $env:CUX_TEST_AGY_RECORD_MODE = $null
    }
    if ($planModeCheck.execution_mode -ne 'plan' -or $null -ne $planModeCheck.backup_path -or (Get-Content -Raw -LiteralPath $recordModePath) -ne 'plan') {
        throw 'Antigravity default plan mode failed to retain proposal-only --mode plan or reported non-null backup'
    }

    # Regression tests: zero timeout means wait-until-complete, while invalid finite values remain rejected
    $recordTimeoutPath = Join-Path $testBase 'mock-agy-timeout.txt'
    try {
        $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath
        $env:CUX_TEST_AGY_RECORD_TIMEOUT = $recordTimeoutPath
        $zeroTimeoutResult = & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'claude-opus-4-6-thinking' -Prompt 'Check wait-until-complete timeout.' -ApprovedWorkspace $runtimeProjectRoot -ProjectSourceAccessApproved -TimeoutSeconds 0 | ConvertFrom-Json
    } finally {
        $env:PATH = $savedPath
        $env:CUX_TEST_AGY_RECORD_TIMEOUT = $null
    }
    if ($zeroTimeoutResult.status -ne 'SUCCESS' -or (Get-Content -Raw -LiteralPath $recordTimeoutPath) -ne '0s') { throw 'Antigravity zero timeout was not accepted and forwarded as 0s' }
    foreach ($invalidTimeout in @(1,29,601)) {
        $invalidTimeoutRefused = $false
        try { & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Prompt 'Reject invalid timeout.' -ApprovedWorkspace $runtimeProjectRoot -TimeoutSeconds $invalidTimeout | Out-Null } catch { $invalidTimeoutRefused = $_.Exception.Message -match 'TimeoutSeconds' }
        if (-not $invalidTimeoutRefused) { throw "Invalid Antigravity timeout was not refused: $invalidTimeout" }
    }

    # Regression tests: path-escape, filesystem roots, user profile, and CODEX_HOME rejection
    $fsRootRefused = $false
    try { & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Test fs root' -ApprovedWorkspace ([IO.Path]::GetPathRoot($runtimeProjectRoot)) -ProjectSourceAccessApproved | Out-Null } catch { $fsRootRefused = $_.Exception.Message -match 'filesystem root' }
    if (-not $fsRootRefused) { throw 'Filesystem root as ApprovedWorkspace was not refused' }

    $userProfileRefused = $false
    try { & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Test user profile' -ApprovedWorkspace ([Environment]::GetFolderPath('UserProfile')) -ProjectSourceAccessApproved | Out-Null } catch { $userProfileRefused = $_.Exception.Message -match 'User profile' }
    if (-not $userProfileRefused) { throw 'User profile as ApprovedWorkspace was not refused' }

    $codexHomeRefused = $false
    try { & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Test CODEX_HOME' -ApprovedWorkspace $testHome -ProjectSourceAccessApproved | Out-Null } catch { $codexHomeRefused = $_.Exception.Message -match 'CODEX_HOME' }
    if (-not $codexHomeRefused) { throw 'CODEX_HOME as ApprovedWorkspace was not refused' }

    $nonExistentRefused = $false
    try { & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Test non-existent' -ApprovedWorkspace (Join-Path $testBase 'non-existent-workspace-123') -ProjectSourceAccessApproved | Out-Null } catch { $nonExistentRefused = $_.Exception.Message -match 'does not exist' }
    if (-not $nonExistentRefused) { throw 'Non-existent ApprovedWorkspace was not refused' }

    # Regression tests: isolated execution workspace for create/edit/delete capture, hash verification, and rollback
    $execWorkspace = Join-Path $testBase 'isolated-exec-workspace'
    New-Item -ItemType Directory -Path $execWorkspace | Out-Null; $env:CODEX_HOME = $providerContexts.invalid_home; $env:CODEX_THREAD_ID = $providerContexts.invalid_thread
    $origContent = "original-bytes-baseline`n"
    $toDeleteContent = "bytes-to-be-deleted`n"
    $origFile = Join-Path $execWorkspace 'original.txt'
    $toDeleteFile = Join-Path $execWorkspace 'to-delete.txt'
    $agentsProtectedFile = Join-Path $execWorkspace 'AGENTS.md'
    Write-CuxAtomicText $origFile $origContent
    Write-CuxAtomicText $toDeleteFile $toDeleteContent
    Write-CuxAtomicText $agentsProtectedFile "# Protected AGENTS instructions`n"
    $origHashBefore = Get-CuxSha256 $origFile
    $toDeleteHashBefore = Get-CuxSha256 $toDeleteFile
    $agentsHashBefore = Get-CuxSha256 $agentsProtectedFile

    # Regression test: progress-only SUCCESS is an invalid contract and finalizes an unchanged failed journal
    $invalidContractDiagnostic = $null
    try {
        $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath
        $env:CUX_TEST_AGY_ACTION = 'PROGRESS_ONLY'
        try {
            & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Reject progress-only response.' -ApprovedWorkspace $execWorkspace -ProjectSourceAccessApproved -ExecuteChanges -TimeoutSeconds 0 | Out-Null
        } catch {
            $invalidContractDiagnostic = $_.Exception.Message | ConvertFrom-Json
        }
    } finally {
        $env:PATH = $savedPath
        $env:CUX_TEST_AGY_ACTION = $null
    }
    if ($null -eq $invalidContractDiagnostic -or $invalidContractDiagnostic.error_code -ne 'invalid_contract' -or @($invalidContractDiagnostic.missing_fields).Count -ne 5 -or [string]::IsNullOrWhiteSpace($invalidContractDiagnostic.backup_path)) { throw 'Progress-only SUCCESS was not rejected as an incomplete structured contract' }
    $invalidContractJournal = Get-CuxUtf8Text (Join-Path $invalidContractDiagnostic.backup_path 'journal.json') | ConvertFrom-Json
    if ($invalidContractJournal.status -ne 'failed' -or $invalidContractJournal.failure_code -ne 'invalid_contract' -or @($invalidContractJournal.changes).Count -ne 0) { throw 'Invalid-contract execute did not finalize a clean failed journal' }; $retryRefused = $false; try { $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath; & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Repeat after unknown outcome.' -ApprovedWorkspace $execWorkspace -ProjectSourceAccessApproved -ExecuteChanges -TimeoutSeconds 30 | Out-Null } catch { $retryRefused = $_.Exception.Message -match 'execution history has an unresolved or unknown outcome' } finally { $env:PATH = $savedPath }; if (-not $retryRefused) { throw 'Unknown execution outcome did not refuse a repeat in the same context' }

    # Regression test: execute empty-response finalizes a failed journal, records partial changes, and restores protected files
    $emptyResponseDiagnostic = $null; $env:CODEX_HOME = $providerContexts.empty_home; $env:CODEX_THREAD_ID = $providerContexts.empty_thread
    try {
        $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath
        $env:CUX_TEST_AGY_ACTION = 'MUTATE_EMPTY_RESPONSE'
        try {
            & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Simulate long execute empty response.' -ApprovedWorkspace $execWorkspace -ProjectSourceAccessApproved -ExecuteChanges -TimeoutSeconds 0 | Out-Null
        } catch {
            $emptyResponseDiagnostic = $_.Exception.Message | ConvertFrom-Json
        }
    } finally {
        $env:PATH = $savedPath
        $env:CUX_TEST_AGY_ACTION = $null
    }
    if ($null -eq $emptyResponseDiagnostic -or $emptyResponseDiagnostic.error_code -ne 'empty_response' -or [string]::IsNullOrWhiteSpace($emptyResponseDiagnostic.backup_path)) { throw 'Execute empty response did not return the expected diagnosable backup reference' }
    $failedJournalPath = Join-Path $emptyResponseDiagnostic.backup_path 'journal.json'
    $failedJournal = Get-CuxUtf8Text $failedJournalPath | ConvertFrom-Json
    if ($failedJournal.status -ne 'failed' -or $failedJournal.failure_code -ne 'empty_response' -or -not $failedJournal.protected_changes_restored) { throw 'Execute empty response did not finalize the failed journal or restore protected changes' }
    if (@($failedJournal.changes | Where-Object { $_.relative -eq 'original.txt' -and $_.operation -eq 'modify' }).Count -ne 1 -or @($failedJournal.changes | Where-Object { $_.relative -eq 'AGENTS.md' -and $_.operation -eq 'modify' }).Count -ne 1) { throw 'Post-failure inventory did not record both ordinary and protected partial changes' }
    if ((Get-CuxSha256 $agentsProtectedFile) -ne $agentsHashBefore) { throw 'Protected AGENTS.md was not restored on the empty-response failure path' }
    if ((Get-CuxSha256 $origFile) -eq $origHashBefore) { throw 'Ordinary partial change was unexpectedly hidden or rolled back before readback' }
    Write-CuxAtomicText $origFile $origContent

    # Setup active volatile runtime log held with FileShare.None lock
    $logsDir = Join-Path $execWorkspace 'Logs'
    New-Item -ItemType Directory -Path $logsDir -Force | Out-Null
    $lockedRuntimeLog = Join-Path $logsDir 'runtime.log'
    Write-CuxAtomicText $lockedRuntimeLog "initial-locked-runtime-log`n"
    $runtimeLogLock = [IO.File]::Open($lockedRuntimeLog, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)

    # Test protected instruction tampering rejection and auto-restoration
    try {
        $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath
        $env:CUX_TEST_AGY_ACTION = 'TAMPER_PROTECTED'
        $protectedRefused = $false; $env:CODEX_HOME = $providerContexts.protected_home; $env:CODEX_THREAD_ID = $providerContexts.protected_thread
        try {
            & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Attempt tamper.' -ApprovedWorkspace $execWorkspace -ProjectSourceAccessApproved -ExecuteChanges -TimeoutSeconds 30 | Out-Null
        } catch {
            $protectedRefused = $_.Exception.Message -match 'protected instruction file'
        }
        if (-not $protectedRefused) { throw 'Protected instruction modification was not refused' }
        if ((Get-CuxSha256 $agentsProtectedFile) -ne $agentsHashBefore) { throw 'Protected AGENTS.md was not restored after rejected tamper' }
    } finally {
        $env:PATH = $savedPath
        $env:CUX_TEST_AGY_ACTION = $null
    }

    # Test opt-in execute mode: mutation, pre-change backup, baseline inventory, and journal while volatile log is locked
    try {
        $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath
        $env:CUX_TEST_AGY_ACTION = 'MUTATE_PROJECT'
        $env:CUX_TEST_AGY_RECORD_MODE = $recordModePath
        $env:CODEX_HOME = $providerContexts.exec_home; $env:CODEX_THREAD_ID = $providerContexts.exec_thread; $execResult = & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Execute authorized project edits.' -ApprovedWorkspace $execWorkspace -ProjectSourceAccessApproved -ExecuteChanges -TimeoutSeconds 30 | ConvertFrom-Json
    } finally {
        $env:PATH = $savedPath
        $env:CUX_TEST_AGY_ACTION = $null
        $env:CUX_TEST_AGY_RECORD_MODE = $null
    }

    if ($execResult.execution_mode -ne 'execute' -or (Get-Content -Raw -LiteralPath $recordModePath) -ne 'accept-edits') {
        throw 'Opt-in Antigravity execute mode did not invoke official agy with --mode accept-edits'
    }
    if ([string]::IsNullOrWhiteSpace($execResult.backup_path) -or -not (Test-Path -LiteralPath $execResult.backup_path -PathType Container)) {
        throw 'Opt-in Antigravity execute mode did not generate a backup outside the project'
    }
    if ($execResult.backup_path.StartsWith($execWorkspace, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Antigravity backup was stored inside the approved workspace'
    }

    # Verify backup manifest and journal, including excluded_volatile
    $execManifestPath = Join-Path $execResult.backup_path 'manifest.json'
    $execJournalPath = Join-Path $execResult.backup_path 'journal.json'
    if (-not (Test-Path -LiteralPath $execManifestPath -PathType Leaf) -or -not (Test-Path -LiteralPath $execJournalPath -PathType Leaf)) {
        throw 'Execution backup manifest or journal is missing'
    }
    $execManifest = Get-CuxUtf8Text $execManifestPath | ConvertFrom-Json
    $execJournal = Get-CuxUtf8Text $execJournalPath | ConvertFrom-Json
    if ($execJournal.status -ne 'completed') { throw 'Execution journal status is not completed' }

    # Assert excluded_volatile in manifest and journal
    if (@($execManifest.excluded_volatile).Count -ne 1 -or
        $execManifest.excluded_volatile[0].relative -ne 'Logs/runtime.log' -or
        $execManifest.excluded_volatile[0].reason_code -ne 'locked_volatile_log' -or
        $execManifest.excluded_volatile[0].discovery_stage -ne 'pre_execution_inventory' -or
        $null -ne $execManifest.excluded_volatile[0].PSObject.Properties['sha256'] -or
        $null -ne $execManifest.excluded_volatile[0].PSObject.Properties['content']) {
        throw 'Manifest excluded_volatile entry for locked Logs/runtime.log is missing or invalid'
    }
    if (@($execJournal.excluded_volatile).Count -ne 1 -or
        $execJournal.excluded_volatile[0].relative -ne 'Logs/runtime.log') {
        throw 'Journal excluded_volatile entry for locked Logs/runtime.log is missing or invalid'
    }
    if (@($execJournal.changes | Where-Object { $_.relative -eq 'Logs/runtime.log' }).Count -ne 0) {
        throw 'Excluded volatile log file was recorded in journal changes'
    }

    $modOp = @($execJournal.changes | Where-Object { $_.relative -eq 'original.txt' -and $_.operation -eq 'modify' })
    $delOp = @($execJournal.changes | Where-Object { $_.relative -eq 'to-delete.txt' -and $_.operation -eq 'delete' })
    $createOp = @($execJournal.changes | Where-Object { $_.relative -eq 'created.txt' -and $_.operation -eq 'create' })
    if ($modOp.Count -ne 1 -or $modOp[0].before_sha256 -ne $origHashBefore) { throw 'Journal modify operation missing or invalid' }
    if ($delOp.Count -ne 1 -or $delOp[0].before_sha256 -ne $toDeleteHashBefore) { throw 'Journal delete operation missing or invalid' }
    if ($createOp.Count -ne 1 -or $null -ne $createOp[0].before_sha256) { throw 'Journal create operation missing or invalid' }

    # Verify workspace mutation state before rollback
    if ((Get-CuxSha256 $origFile) -eq $origHashBefore) { throw 'Original file was not modified by mock agy execution' }
    if (Test-Path -LiteralPath $toDeleteFile) { throw 'to-delete file was not deleted by mock agy execution' }
    $createdFile = Join-Path $execWorkspace 'created.txt'
    if (-not (Test-Path -LiteralPath $createdFile -PathType Leaf)) { throw 'Created file missing after mock agy execution' }

    # Dedicated rollback script: preview mode (while volatile lock is still held)
    $rollbackTool = Join-Path $runtimeProjectRoot 'cux-v3\tools\rollback-antigravity-execution.ps1'
    $rollbackPreview = & $rollbackTool -BackupPath $execResult.backup_path -Preview | ConvertFrom-Json
    if ($rollbackPreview.status -ne 'PREVIEW' -or $rollbackPreview.actions_count -ne 3) {
        throw 'Rollback preview failed to report the 3 recorded changes'
    }

    # Dedicated rollback script: conflict detection refusal
    [IO.File]::AppendAllText($origFile, "# later conflicting edit`n")
    $rollbackConflictRefused = $false
    try {
        & $rollbackTool -BackupPath $execResult.backup_path -Preview | Out-Null
    } catch {
        $rollbackConflictRefused = $_.Exception.Message -match 'later edits exist'
    }
    if (-not $rollbackConflictRefused) { throw 'Rollback did not refuse conflicting later edits' }
    # Revert conflicting edit back to execution state
    [IO.File]::WriteAllText($origFile, "modified-content`n", [Text.UTF8Encoding]::new($false))

    # Dedicated rollback script: apply mode
    $rollbackApply = & $rollbackTool -BackupPath $execResult.backup_path -Apply | ConvertFrom-Json
    if ($rollbackApply.status -ne 'ROLLED_BACK') { throw 'Rollback apply failed to return ROLLED_BACK' }

    # Verify post-rollback state: byte-exact restoration of original and deleted files, removal of created file
    if ((Get-CuxSha256 $origFile) -ne $origHashBefore) { throw 'original.txt was not restored byte-exactly by rollback' }
    if (-not (Test-Path -LiteralPath $toDeleteFile -PathType Leaf) -or (Get-CuxSha256 $toDeleteFile) -ne $toDeleteHashBefore) {
        throw 'to-delete.txt was not restored byte-exactly by rollback'
    }
    if (Test-Path -LiteralPath $createdFile) { throw 'created.txt was not removed by rollback' }
    if ((Get-CuxSha256 $agentsProtectedFile) -ne $agentsHashBefore) { throw 'Protected AGENTS.md was modified during rollback' }
    if (-not (Test-Path -LiteralPath $lockedRuntimeLog)) { throw 'Locked volatile runtime log was deleted by rollback' }

    # Release lock on runtime.log
    $runtimeLogLock.Close()
    $runtimeLogLock.Dispose()

    # Deterministic E2E: assert fail-closed before mock provider on held FileShare.None locks
    $mockInvocationMarker = Join-Path $testBase 'mock-invocation-marker.txt'
    $failClosedCases = @(
        @{ name = 'locked .ps1 under Logs'; path = (Join-Path $logsDir 'worker.ps1'); content = "Write-Host 'test'`n" },
        @{ name = 'locked settings file under Logs'; path = (Join-Path $logsDir 'settings.json'); content = "{}`n" },
        @{ name = 'locked config file under Logs'; path = (Join-Path $logsDir 'config.toml'); content = "k='v'`n" },
        @{ name = 'locked rclone.conf under Logs'; path = (Join-Path $logsDir 'rclone.conf'); content = "[remote]`ntype=s3`n" },
        @{ name = 'locked credential file under Logs'; path = (Join-Path $logsDir 'credential.txt'); content = "cred`n" },
        @{ name = 'locked auth file under Logs'; path = (Join-Path $logsDir 'auth.json'); content = "{}`n" },
        @{ name = 'locked session file under Logs'; path = (Join-Path $logsDir 'session.dat'); content = "sess`n" },
        @{ name = 'locked token file under Logs'; path = (Join-Path $logsDir 'token.txt'); content = "tok`n" },
        @{ name = 'locked secret file under Logs'; path = (Join-Path $logsDir 'secret.key'); content = "sec`n" },
        @{ name = 'locked PinnedFolders file'; path = (Join-Path $execWorkspace 'PinnedFolders\pinned.log'); content = "pinned`n"; dir = (Join-Path $execWorkspace 'PinnedFolders') },
        @{ name = 'locked protected AGENTS.md under Logs'; path = (Join-Path $logsDir 'AGENTS.md'); content = "# AGENTS`n" },
        @{ name = 'locked developer-instructions under Logs'; path = (Join-Path $logsDir 'developer-instructions.txt'); content = "dev`n" },
        @{ name = 'locked file outside Logs allowlist'; path = (Join-Path $execWorkspace 'src\unreadable.log'); content = "unreadable`n"; dir = (Join-Path $execWorkspace 'src') }
    )

    foreach ($fc in $failClosedCases) {
        if ($fc.ContainsKey('dir') -and -not (Test-Path -LiteralPath $fc.dir)) {
            New-Item -ItemType Directory -Path $fc.dir -Force | Out-Null
        }
        Write-CuxAtomicText $fc.path $fc.content
        $heldLock = [IO.File]::Open($fc.path, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        $failedClosed = $false
        $failReason = ''
        if (Test-Path -LiteralPath $mockInvocationMarker) { Remove-Item -LiteralPath $mockInvocationMarker -Force }
        try {
            $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath
            $env:CUX_TEST_AGY_RECORD_INVOCATION = $mockInvocationMarker
            try {
                & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Test fail-closed lock.' -ApprovedWorkspace $execWorkspace -ProjectSourceAccessApproved -ExecuteChanges -TimeoutSeconds 30 | Out-Null
            } catch {
                $failedClosed = $true
                $failReason = $_.Exception.Message
            }
        } finally {
            $env:PATH = $savedPath
            $env:CUX_TEST_AGY_RECORD_INVOCATION = $null
            $heldLock.Close()
            $heldLock.Dispose()
            if (Test-Path -LiteralPath $fc.path) {
                Remove-Item -LiteralPath $fc.path -Force
            }
            if ($fc.ContainsKey('dir') -and (Test-Path -LiteralPath $fc.dir)) {
                Remove-Item -LiteralPath $fc.dir -Recurse -Force
            }
        }

        if (-not $failedClosed) {
            throw "False success: $($fc.name) did not fail closed before provider invocation"
        }
        if (Test-Path -LiteralPath $mockInvocationMarker) {
            throw "Mock provider was invoked before fail-closed refusal for $($fc.name)"
        }
        if ($failReason -notmatch 'cannot be excluded|outside volatile allowlist') {
            throw "Fail-closed reason did not contain safe reason code for $($fc.name): $failReason"
        }
    }

    # Fake-CLI deterministic tests: unsuccessful status in plan and execute modes with secret-looking values
    $env:CODEX_HOME = $testHome; $env:CODEX_THREAD_ID = $testBinding.CODEX_THREAD_ID; $unsuccessfulPlanRefused = $false
    $unsuccessfulPlanDiagnostic = $null
    $unsuccessfulPlanRawMsg = ''
    try {
        $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath
        $env:CUX_TEST_AGY_ACTION = 'UNSUCCESSFUL_WITH_SECRETS'
        try {
            & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Analyze secrets' -ApprovedWorkspace $runtimeProjectRoot -ProjectSourceAccessApproved -TimeoutSeconds 30 | Out-Null
        } catch {
            $unsuccessfulPlanRefused = $true
            $unsuccessfulPlanRawMsg = $_.Exception.Message
            $unsuccessfulPlanDiagnostic = $unsuccessfulPlanRawMsg | ConvertFrom-Json
        }
    } finally {
        $env:PATH = $savedPath
        $env:CUX_TEST_AGY_ACTION = $null
    }

    if (-not $unsuccessfulPlanRefused -or $null -eq $unsuccessfulPlanDiagnostic) {
        throw 'Unsuccessful status in plan mode was not rejected with fail-closed compact diagnostic JSON'
    }
    if ($unsuccessfulPlanDiagnostic.error_code -ne 'unsuccessful_status' -or
        $unsuccessfulPlanDiagnostic.cli_status -ne 'FAILED' -or
        $unsuccessfulPlanDiagnostic.execution_mode -ne 'plan' -or
        $unsuccessfulPlanDiagnostic.approved_workspace -ne [IO.Path]::GetFullPath($runtimeProjectRoot) -or
        $null -ne $unsuccessfulPlanDiagnostic.backup_path -or
        $unsuccessfulPlanDiagnostic.model -ne 'gemini-3.8-flash-medium' -or
        $unsuccessfulPlanDiagnostic.effort -ne 'medium' -or
        $null -eq $unsuccessfulPlanDiagnostic.errorTail -or
        $null -eq $unsuccessfulPlanDiagnostic.responseTail -or
        'runcommand' -notin @($unsuccessfulPlanDiagnostic.deniedActionKinds) -or
        $null -eq $unsuccessfulPlanDiagnostic.topLevelFields -or
        $null -eq $unsuccessfulPlanDiagnostic.provider) {
        throw 'Unsuccessful status plan diagnostic is missing required fields'
    }
    $fakeApi = 'AIza' + 'SySecretApiKey1234567890'; $fakeBearer = 'super-' + 'secret-jwt-token'; $fakePassword = 'myTop' + 'SecretPassword'; $fakeSession = 'sec-' + 'sess-987'
    foreach ($secret in @($fakeApi, $fakeBearer, $fakePassword, $fakeSession, 'confidential-vault-data', 'cat /secret/token')) {
        if ($unsuccessfulPlanRawMsg.Contains($secret)) {
            throw "Secret leaked in unsuccessful status diagnostic: $secret"
        }
    }
    if ($unsuccessfulPlanRawMsg -notmatch '\[REDACTED\]') {
        throw 'Secrets were not redacted in unsuccessful status diagnostic'
    }

    # Execute mode with -ExecuteChanges: verify backup manifest and journal exist on unsuccessful status
    $env:CODEX_HOME = $providerContexts.exec_home; $env:CODEX_THREAD_ID = $providerContexts.exec_thread; $unsuccessfulExecRefused = $false
    $unsuccessfulExecDiagnostic = $null
    $unsuccessfulExecRawMsg = ''
    try {
        $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath
        $env:CUX_TEST_AGY_ACTION = 'UNSUCCESSFUL_WITH_SECRETS'
        try {
            & (Join-Path $runtimeProjectRoot 'cux-v3\tools\invoke-antigravity.ps1') -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Execute secrets' -ApprovedWorkspace $execWorkspace -ProjectSourceAccessApproved -ExecuteChanges -TimeoutSeconds 30 | Out-Null
        } catch {
            $unsuccessfulExecRefused = $true
            $unsuccessfulExecRawMsg = $_.Exception.Message
            $unsuccessfulExecDiagnostic = $unsuccessfulExecRawMsg | ConvertFrom-Json
        }
    } finally {
        $env:PATH = $savedPath
        $env:CUX_TEST_AGY_ACTION = $null
    }

    if (-not $unsuccessfulExecRefused -or $null -eq $unsuccessfulExecDiagnostic) {
        throw 'Unsuccessful status in execute mode was not rejected with fail-closed compact diagnostic JSON'
    }
    if ($unsuccessfulExecDiagnostic.execution_mode -ne 'execute' -or [string]::IsNullOrWhiteSpace($unsuccessfulExecDiagnostic.backup_path)) {
        throw 'Unsuccessful status in execute mode missing execute mode or backup_path'
    }
    $execDiagManifest = Join-Path $unsuccessfulExecDiagnostic.backup_path 'manifest.json'
    $execDiagJournal = Join-Path $unsuccessfulExecDiagnostic.backup_path 'journal.json'
    if (-not (Test-Path -LiteralPath $execDiagManifest -PathType Leaf) -or -not (Test-Path -LiteralPath $execDiagJournal -PathType Leaf)) {
        throw 'Execute backup manifest or journal missing on unsuccessful status diagnostic'
    }
    $execDiagManifestContent = Get-CuxUtf8Text $execDiagManifest | ConvertFrom-Json
    $execDiagJournalContent = Get-CuxUtf8Text $execDiagJournal | ConvertFrom-Json
    if ($null -eq $execDiagManifestContent.execution_id -or $null -eq $execDiagJournalContent.execution_id) {
        throw 'Execute backup manifest or journal invalid on unsuccessful status'
    }
    foreach ($secret in @($fakeApi, $fakeBearer, $fakePassword, $fakeSession, 'confidential-vault-data')) {
        if ($unsuccessfulExecRawMsg.Contains($secret)) {
            throw "Secret leaked in unsuccessful execute diagnostic: $secret"
        }
    }

    # Test that portable wrapper source forwards ExecuteChanges and ApprovedWorkspace, including a Cyrillic sample path
    $cyrillicWorkspace = Join-Path $testBase 'Проект_Тест_Маршрутизация'
    New-Item -ItemType Directory -Path $cyrillicWorkspace -Force | Out-Null
    Write-CuxAtomicText (Join-Path $cyrillicWorkspace 'sample.txt') "cyrillic-test-content`n"
    $recordCyrillicModePath = Join-Path $testBase 'mock-agy-cyrillic-mode.txt'

    $portableWrapperPath = Join-Path $runtimeProjectRoot 'portable-skills\antigravity-route\scripts\invoke-antigravity.ps1'
    if (-not (Test-Path -LiteralPath $portableWrapperPath -PathType Leaf)) {
        throw 'Portable wrapper source file is missing'
    }
    $portableSource = Get-CuxUtf8Text $portableWrapperPath
    if ($portableSource -notmatch '\[switch\]\$ExecuteChanges' -or
        $portableSource -notmatch '\$invoke\.ExecuteChanges\s*=\s*\$true' -or
        $portableSource -notmatch 'ApprovedWorkspace\s*=\s*\$ApprovedWorkspace') {
        throw 'Portable wrapper source does not declare or forward ExecuteChanges and ApprovedWorkspace'
    }

    # Dynamic forwarding execution test through portable wrapper with Cyrillic path
    $savedCodexHome = $env:CODEX_HOME
    $savedCyrillicAction = $env:CUX_TEST_AGY_ACTION
    try {
        $env:CODEX_HOME = $runtimeProjectRoot; $env:CODEX_THREAD_ID = $providerContexts.portable_thread
        $env:PATH = $mockAgyDirectory + [IO.Path]::PathSeparator + $savedPath
        $env:CUX_TEST_AGY_RECORD_MODE = $recordCyrillicModePath
        $env:CUX_TEST_AGY_ACTION = 'MUTATE_PROJECT'
        $portableResult = & $portableWrapperPath -Model 'gemini-3.8-flash-medium' -Effort 'medium' -Prompt 'Forwarding test.' -ApprovedWorkspace $cyrillicWorkspace -ExecuteChanges -TimeoutSeconds 30 | ConvertFrom-Json
    } finally {
        $env:CODEX_HOME = $savedCodexHome; $env:CODEX_THREAD_ID = $providerContexts.exec_thread
        $env:PATH = $savedPath
        $env:CUX_TEST_AGY_RECORD_MODE = $null
        $env:CUX_TEST_AGY_ACTION = $savedCyrillicAction
    }

    if ($portableResult.execution_mode -ne 'execute' -or
        $portableResult.approved_workspace -ne [IO.Path]::GetFullPath($cyrillicWorkspace) -or
        (Get-Content -Raw -LiteralPath $recordCyrillicModePath) -ne 'accept-edits') {
        throw 'Portable wrapper did not properly forward ExecuteChanges and Cyrillic ApprovedWorkspace'
    }

    if ($antigravityWrapper -notmatch "error_code\s*=\s*'unsuccessful_status'" -or $antigravityWrapper -notmatch 'errorTail' -or $antigravityWrapper -notmatch 'responseTail' -or $antigravityWrapper -notmatch 'deniedActionKinds') { throw 'Antigravity wrapper does not return compact diagnostic JSON for unsuccessful status' }
    if ($antigravitySkillWrapper -notmatch 'ExecuteChanges' -or $antigravitySkillWrapper -notmatch 'ApprovedWorkspace') { throw 'Portable Antigravity wrapper does not forward ExecuteChanges and ApprovedWorkspace' }
    if ($antigravityWrapper -notmatch '127\\\.0\\\.0\\\.1:9' -or $antigravityWrapper -notmatch 'savedProcessProxy' -or $antigravitySkill -notmatch 'dead process-only proxy') { throw 'Antigravity wrapper does not isolate and restore the dead Codex loopback proxy' }
    if ($blockerPolicy -notmatch 'Если пользователь явно требует внешний результат, сохраняй bounded repair и сообщай честный blocker; не подменяй результат' -or $antigravitySkill -notmatch 'not for the original inference task') { throw 'Route repair is allowed to replace a required external result' }
    $registryForCatalog = Get-CuxUtf8Text (Join-Path $runtimeProjectRoot 'cux-v3\registry.json') | ConvertFrom-Json
    $catalog = @($registryForCatalog.external_routes.antigravity_cli.available_models)
    foreach ($slug in @('gemini-3.8-flash-medium','gemini-3.1-pro-low','claude-sonnet-4-6','claude-opus-4-6-thinking','gpt-oss-120b-medium')) {
        if ($slug -notin $catalog) { throw "Antigravity catalog is missing $slug" }
    }
    if ($registryForCatalog.external_routes.antigravity_cli.last_smoke_result -notmatch 'gemini-3.8-flash-low') { throw 'Antigravity catalog update incorrectly replaced inference-smoke evidence' }

    if ((Get-CuxSha256 (Join-Path $testBase 'outside-sentinel.txt')) -ne $outsideSentinelBefore) { throw 'File outside test CODEX_HOME was modified' }
    if ((Get-TestTree $projectRoot @('.git/')) -ne $projectTreeBefore) { throw 'Portable project source was modified by E2E runtime' }

    $supervisorResult = & (Join-Path $projectRoot 'tests\run-antigravity-supervisor-tests.ps1') -WrapperPath (Join-Path $projectRoot 'cux-v3\tools\invoke-antigravity.ps1') -SupervisorHome $providerContexts.supervisor_home -SupervisorThread $providerContexts.supervisor_thread -TimeoutThread $providerContexts.timeout_thread | ConvertFrom-Json
    if ($supervisorResult.status -ne 'PASS') { throw 'Antigravity managed-process supervisor regression failed' }

    & (Join-Path $PSScriptRoot 'run-e2e-provider.ps1') -Action Reset -TestBase $testBase -TestHome $testHome -RuntimeProjectRoot $runtimeProjectRoot | Out-Null
    $env:CUX_PROVIDER_LEGACY_HOMES = $originalProviderLegacyHomes; $env:HOME = $originalHome; $env:USERPROFILE = $originalUserProfile
    $schedulerResult = & (Join-Path $PSScriptRoot 'run-e2e-provider.ps1') -Action Scheduler -TestBase $testBase -TestHome $testHome -RuntimeProjectRoot $runtimeProjectRoot -TestHelpersRoot $testHelpersRoot -HomeRoot $providerTestSetup.home | ConvertFrom-Json
    if ($schedulerResult.status -ne 'PASS') { throw 'Provider scheduler regression failed' }

    [ordered]@{
        status='PASS'; test_root=$testBase; temp_retained_for_review=$false; prepare_non_mutating=$true
        semantic_plan_tamper_refused=$true; install_verify=$true; unmanaged_agents_preserved=$true
        tamper_refused=$true; partial_intent_recovered=$true; rollback_full_tree_exact=$true
        retired_profile_hash_bound_removed_and_journaled=$true
        retired_profile_rollback_byte_exact=$true; retired_traversal_and_general_delete_refused=$true
        legacy_bytes_unchanged=$true; new_v3_files_removed=$true; directory_collision_refused=$true
        override_refused=$true; registry_invalid_route_refused=$true; routing_accounting=$true; routing_v4_base_flags=$true
        conditional_chatgpt_text_route_accepted=$true; conditional_antigravity_route_accepted=$true; machine_rechecked_blender_route_accepted=$true
        disabled_pending_unverified_blocked_unavailable_accepted=$true
        unverified_enabled_route_refused=$true; undeclared_capability_refused=$true; missing_route_gate_or_evidence_refused=$true
        foreign_machine_route_refused=$true; prohibited_ai_api_flag_refused=$true; antigravity_required_gates_and_safety_flags_refused=$true
        executable_task_state_validation=$true; missing_malformed_unknown_task_state_refused=$true
        mandatory_external_route_decision_positive_negative=$true; mandatory_inference_decision_positive_negative=$true
        unapproved_external_route_refused=$true
        handoff_content_sanitizer_positive_negative=$true; handoff_source_unchanged_and_sensitive_output_absent=$true
        injected_browser_relay_and_operator_refused=$true
        transient_native_pipe_value_normalized_only_in_exact_section=$true
        foreign_machine_routes_projected_disabled=$true; matching_machine_routes_preserved=$true
        routing_thresholds_9_10_and_29_30=$true; daily_review_quiet_or_exact_diff_only=$true
        gpt6_defaults_verified=$true; browser_main_only_no_legacy_operator=$true
        provider_overload_wait_without_automatic_fallback=$true
        antigravity_overload_wait_without_automatic_fallback=$true
        antigravity_fresh_catalog_with_separate_smoke_evidence=$true
        antigravity_authorized_scope_ceiling_and_task_scoped_transfer=$true
        antigravity_empty_or_invalid_json_output_refused=$true
        antigravity_warning_prefixed_json_parsed=$true
        antigravity_nonzero_exit_diagnostic_json=$true
        antigravity_empty_response_schema_diagnostic_json=$true
        antigravity_progress_only_success_rejected_as_invalid_contract=$true
        antigravity_zero_timeout_wait_until_complete=$true
        antigravity_execute_failure_journal_finalized=$true
        antigravity_post_failure_inventory_and_protected_restore=$true
        antigravity_denied_action_empty_response_auto_repair=$true
        antigravity_full_permissions_in_sandbox_plan=$true
        antigravity_model_effort_conflict_retry_without_fallback=$true
        antigravity_optional_effort_for_provider_defined_thinking=$true
        antigravity_portable_wrapper_forwards_model_effort=$true
        antigravity_connection_smoke_isolated_and_model_effort_safe=$true
        antigravity_sandbox_profile_access_not_misclassified_as_auth_failure=$true
        antigravity_credit_setting_not_required=$true
        external_route_incident_to_assigned_maintainer=$true
        two_level_external_route_repair_before_codex_fallback=$true
        antigravity_dead_process_proxy_scoped_bypass=$true
        antigravity_default_plan_mode=$true
        antigravity_opt_in_execute_mode=$true
        antigravity_path_escape_and_roots_refused=$true
        antigravity_protected_instruction_refused=$true
        antigravity_backup_journal_created_and_verified=$true
        antigravity_create_edit_delete_captured=$true
        antigravity_rollback_restoration_and_removal=$true
        antigravity_rollback_conflicts_refused=$true
        antigravity_unsuccessful_status_diagnostic_json=$true
        antigravity_portable_wrapper_forwards_execute_and_cyrillic_workspace=$true
        antigravity_volatile_locked_file_repair_and_fail_closed=$true
        antigravity_managed_process_supervisor=$true; provider_scheduler_concurrency=$true
        sol_xhigh_runtime_main_without_forced_subtask_routing=$true
        daily_review_no_policy_or_schedule_mutation=$true; project_and_outside_sentinel_unchanged=$true
        financial_advertising_audit_policy_verified=$true; external_first_sol_max_last_resort=$true; audit_packet_and_defect_contract_enforced=$true
    } | ConvertTo-Json
} finally {
    $env:CODEX_HOME = $originalEnv; $env:CODEX_THREAD_ID = $originalThreadId; $env:CUX_PROVIDER_LEGACY_HOMES = $originalProviderLegacyHomes; $env:HOME = $originalHome; $env:USERPROFILE = $originalUserProfile
    & (Join-Path $PSScriptRoot 'run-e2e-provider.ps1') -Action Cleanup -TestBase $testBase | Out-Null
}

param([switch]$FunctionsOnly)

. (Join-Path $PSScriptRoot 'Cux.Common.ps1')

function Test-CuxExternalRouteRegistry {
    param(
        [Parameter(Mandatory=$true)]$Registry,
        [Parameter(Mandatory=$true)][string]$CodexHome
    )

    $routeErrors = [Collections.Generic.List[string]]::new()
    $prohibitedRegistryFlags = @('ultra_allowed', 'new_credit_purchase_allowed', 'auto_top_up_allowed', 'plan_upgrade_allowed', 'account_or_region_change_allowed')
    foreach ($flag in $prohibitedRegistryFlags) {
        $property = $Registry.PSObject.Properties[$flag]
        if (-not $property -or $property.Value -ne $false) { $routeErrors.Add("Registry prohibited flag must be false: $flag") }
    }
    foreach ($flag in @('paid_ai_api_allowed', 'generative_ai_api_allowed')) {
        $property = $Registry.PSObject.Properties[$flag]
        if (-not $property -or $property.Value -ne $true) { $routeErrors.Add("Registry connected-API permission flag must be true: $flag") }
    }
    if ([string]$Registry.ai_api_scope -ne 'already_connected_free_prepaid_or_credited_only') { $routeErrors.Add('Registry AI API scope is invalid') }

    $allowedCapabilities = @{
        chatgpt_browser = @('text', 'documents', 'ideas', 'alternative_review', 'image_understanding', 'image_generation')
        gemini_browser = @('text', 'analysis', 'code', 'documents', 'research', 'image_understanding', 'image_generation', 'video_generation', 'music_generation')
        deepseek_browser = @('text', 'analysis', 'code', 'documents', 'research', 'image_understanding')
        perplexity_browser = @('text', 'research')
        antigravity_cli = @('text_proposal', 'code_proposal', 'review_proposal', 'research_proposal')
        gemini_ai_studio_api = @('text', 'analysis', 'code', 'documents', 'research', 'multimodal_analysis')
        gemini_vertex_api = @('text', 'analysis', 'code', 'documents', 'research', 'multimodal_analysis', 'image_generation', 'video_generation')
        google_veo_api = @('video_generation')
        sora_browser = @('video_generation')
        google_video_browser = @('video_generation')
        blender_desktop = @('background_python', 'cycles_cpu_render', 'visual_output_inspection')
    }
    $browserGates = @(
        'browser_inventory_available', 'authenticated_iab_tab_visible', 'selector_status_visible',
        'included_entitlement_visible', 'quota_not_blocked', 'paywall_absent', 'credit_purchase_absent'
    )
    $blenderGates = @('local_executable_exists', 'local_version_matches', 'preserve_originals', 'output_separate', 'visual_qa_required')
    $antigravityGates = @(
        'official_cli_verified', 'selected_model_available', 'capability_verified',
        'auth_verified', 'included_or_prepaid_entitlement_verified', 'quota_not_blocked',
        'approved_project_workspace_verified',
        'full_unfiltered_project_access_authorized',
        'non_sensitive_non_high_stakes', 'sandbox_plan_json_verified'
    )
    $apiGates = @(
        'plugin_available', 'auth_configured', 'selected_model_current',
        'included_or_prepaid_entitlement_verified', 'quota_not_blocked',
        'no_new_credit_purchase', 'sensitive_data_filtered', 'output_verification_required'
    )
    $enabledStatuses = @('verified', 'verified_conditional', 'verified_machine_rechecked', 'verified_smoke_passed')
    $prohibitedRouteFlags = @('ultra_allowed', 'ai_api_allowed', 'paid_ai_api_allowed', 'generative_ai_api_allowed', 'purchase_allowed', 'credit_purchase_allowed', 'upgrade_allowed')
    $machineId = Get-CuxMachineId $CodexHome

    if (-not $Registry.external_routes) {
        $routeErrors.Add('Registry external_routes is missing')
        return @($routeErrors)
    }

    $browserExecutionProperty = $Registry.PSObject.Properties['browser_execution']
    if ($browserExecutionProperty) {
        $browserExecution = $browserExecutionProperty.Value
        if ([string]$browserExecution.execution_owner -ne 'current_task_main' -or [string]$browserExecution.strategy_owner -ne 'current_task_main') { $routeErrors.Add('Browser execution and strategy owner must be current_task_main') }
        if ($browserExecution.subagent_browser_calls_allowed -ne $false) { $routeErrors.Add('Subagent browser calls must be disabled') }
        foreach ($property in $browserExecution.PSObject.Properties) {
            if ($property.Name -match '(?i)(ui_relay|main_ui_relay)') { $routeErrors.Add("Browser relay field is forbidden: $($property.Name)") }
        }
    }
    $profilesProperty = $Registry.PSObject.Properties['profiles']
    if ($profilesProperty -and $profilesProperty.Value.PSObject.Properties['cux_v3_terra_medium_browser_operator']) { $routeErrors.Add('Deprecated browser operator profile is forbidden') }

    foreach ($routeProperty in $Registry.external_routes.PSObject.Properties) {
        $routeName = $routeProperty.Name
        $route = $routeProperty.Value
        if (-not $allowedCapabilities.ContainsKey($routeName)) {
            $routeErrors.Add("External route is not allowlisted: $routeName")
            continue
        }
        if ($route.enabled -isnot [bool]) {
            $routeErrors.Add("External route enabled must be boolean: $routeName")
            continue
        }

        if ($routeName -eq 'antigravity_cli') {
            if ([string]$route.role -ne 'external_worker' -or [string]$route.execution_owner -ne 'current_task_main') {
                $routeErrors.Add('Antigravity role/owner is invalid')
            }
            foreach ($flag in @('coordinator_replacement_allowed', 'browser_ui_account_actions_allowed', 'automatic_bulk_export_allowed')) {
                $property = $route.PSObject.Properties[$flag]
                if (-not $property -or $property.Value -isnot [bool] -or $property.Value -ne $false) {
                    $routeErrors.Add("Antigravity forbidden flag: $flag")
                }
            }
            if (-not $route.PSObject.Properties['project_source_tree_access_allowed'] -or $route.project_source_tree_access_allowed -ne $true) {
                $routeErrors.Add('Antigravity full project source access must be enabled')
            }
        }

        $status = [string]$route.status
        if (-not $route.enabled) {
            if ([string]::IsNullOrWhiteSpace($status) -or $status -notmatch '(pending|unverified|blocked|unavailable|verified)') {
                $routeErrors.Add("Disabled external route has invalid status: $routeName")
            }
            continue
        }

        if ($enabledStatuses -notcontains $status) { $routeErrors.Add("Enabled external route does not have a verified status: $routeName") }
        if ([string]$route.verified_machine_id -ne $machineId) { $routeErrors.Add("Enabled external route machine verification mismatch: $routeName") }

        $verifiedAt = [DateTimeOffset]::MinValue
        $timestampText = [string]$route.last_verified_at
        if ([string]::IsNullOrWhiteSpace($timestampText) -or
            -not [DateTimeOffset]::TryParse($timestampText, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$verifiedAt) -or
            $verifiedAt -gt [DateTimeOffset]::UtcNow.AddMinutes(5)) {
            $routeErrors.Add("Enabled external route has invalid verification evidence timestamp: $routeName")
        }

        $limitations = @($route.limitations | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        if (-not $limitations.Count) { $routeErrors.Add("Enabled external route limitations are missing: $routeName") }

        $capabilities = @($route.capabilities)
        if (-not $capabilities.Count) { $routeErrors.Add("Enabled external route has no declared capabilities: $routeName") }
        $seenCapabilities = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($capabilityValue in $capabilities) {
            $capability = [string]$capabilityValue
            if ([string]::IsNullOrWhiteSpace($capability) -or $allowedCapabilities[$routeName] -notcontains $capability) {
                $routeErrors.Add("Enabled external route has undeclared capability '$capability': $routeName")
            } elseif (-not $seenCapabilities.Add($capability)) {
                $routeErrors.Add("Enabled external route has duplicate capability '$capability': $routeName")
            }
        }

        foreach ($flag in $prohibitedRouteFlags) {
            $property = $route.PSObject.Properties[$flag]
            if ($property -and $property.Value -ne $false) { $routeErrors.Add("Enabled external route prohibited flag must be false: $routeName.$flag") }
        }

        $gate = $route.required_per_use_gate
        if (-not $gate -or $gate -isnot [psobject]) {
            $routeErrors.Add("Enabled external route required_per_use_gate is missing: $routeName")
        } else {
            $requiredGates = if ($routeName -eq 'blender_desktop') {
                $blenderGates
            } elseif ($routeName -eq 'antigravity_cli') {
                $antigravityGates
            } elseif ($routeName -in @('gemini_ai_studio_api', 'gemini_vertex_api', 'google_veo_api')) {
                $apiGates
            } else {
                $browserGates
            }
            foreach ($gateName in $requiredGates) {
                $gateProperty = $gate.PSObject.Properties[$gateName]
                if (-not $gateProperty -or $gateProperty.Value -ne $true) {
                    $routeErrors.Add("Enabled external route per-use gate must be true: $routeName.$gateName")
                }
            }
        }

        if ($routeName -eq 'blender_desktop') {
            if ([string]::IsNullOrWhiteSpace([string]$route.version)) { $routeErrors.Add('Enabled Blender route version evidence is missing') }
            if ([string]$route.verification_scope -ne 'recorded_machine_only') { $routeErrors.Add('Enabled Blender route verification_scope must be recorded_machine_only') }
        }
    }
    return @($routeErrors)
}

if ($FunctionsOnly) { return }

$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$codexHome = Get-CuxCodexHome
$errors = [Collections.Generic.List[string]]::new()
try { $null = Test-CuxPortableManifest $projectRoot } catch { $errors.Add($_.Exception.Message) }

foreach ($jsonFile in Get-ChildItem -LiteralPath (Join-Path $projectRoot 'cux-v3') -Recurse -Filter '*.json' -File) {
    try { $null = Get-CuxUtf8Text $jsonFile.FullName | ConvertFrom-Json } catch { $errors.Add("Invalid JSON: $($jsonFile.Name)") }
}
foreach ($script in Get-ChildItem -LiteralPath (Join-Path $projectRoot 'scripts') -Filter '*.ps1' -File) {
    $tokens = $null; $parseErrors = $null
    $null = [Management.Automation.Language.Parser]::ParseFile($script.FullName, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { $errors.Add("PowerShell parse error: $($script.Name)") }
}
$agentProfiles = @(Get-ChildItem -LiteralPath (Join-Path $projectRoot 'agents') -Filter 'cux_v3_*.toml' -File)
if ($agentProfiles.Count -ne 28) { $errors.Add('Expected exactly 28 CUX agent profiles') }
foreach ($profile in $agentProfiles) {
    $text = Get-CuxUtf8Text $profile.FullName
    foreach ($required in @('name =','description =','model =','model_reasoning_effort =','developer_instructions =')) {
        if ($text -notmatch [regex]::Escape($required)) { $errors.Add("Profile missing $required : $($profile.Name)") }
    }
    $effortMatch = [regex]::Match($text, '(?m)^model_reasoning_effort\s*=\s*"([^"]+)"\s*$')
    if (-not $effortMatch.Success -or $effortMatch.Groups[1].Value -eq 'ultra') { $errors.Add("Invalid or Ultra effort in profile: $($profile.Name)") }
    $modelMatch = [regex]::Match($text, '(?m)^model\s*=\s*"([^"]+)"\s*$')
    if (-not $modelMatch.Success -or $modelMatch.Groups[1].Value -notin @('gpt-6.2-sol','gpt-6-luna','gpt-6.3-astra','gpt-6.1-terra')) { $errors.Add("Legacy or unknown model in profile: $($profile.Name)") }
    if ($modelMatch.Success -and $modelMatch.Groups[1].Value -eq 'gpt-6-luna' -and $effortMatch.Success -and $effortMatch.Groups[1].Value -ne 'max') { $errors.Add("GPT-6 Luna profile must use max effort: $($profile.Name)") }
    if ($modelMatch.Groups[1].Value -eq 'gpt-6.1-terra' -or $profile.BaseName -like 'cux_v3_terra_*') {
        if ($profile.BaseName -notmatch '^cux_v3_terra_(medium|high|xhigh)_worker$') { $errors.Add("Terra is restricted to worker profiles: $($profile.Name)") }
        elseif ($modelMatch.Groups[1].Value -ne 'gpt-6.1-terra' -or $effortMatch.Groups[1].Value -ne $Matches[1]) { $errors.Add("Invalid Terra worker profile contract: $($profile.Name)") }
    }
    if ($profile.BaseName -in @('cux_v3_terra_high_worker','cux_v3_terra_xhigh_worker')) {
        foreach ($clause in @('Ordinary local/standard code defaults to Luna Max','AFTER_LUNA: after a failed Luna attempt, perform the initial exact-scope implementation and one focused repair using compact diff/error/test evidence','Only after both failed Terra attempts may Sol High/XHigh in A or Astra High/XHigh in B (Sol reserve) receive the narrow unresolved nontrivial architectural/logical defect','DIRECT_TERRA: code authoring is limited to heavy cross-module migrations >5 related files, complex external API integration, or deep contract-changing refactor; ordinary code/test writing is not permitted','A direct code route gets one initial attempt plus one same-profile repair','only the second failure may escalate the narrow nontrivial defect to Sol High/XHigh in A or Astra High/XHigh in B (Sol reserve)','Do not switch Terra effort to retry')) {
            if (-not $text.Contains($clause)) { $errors.Add("Terra profile missing route clause '$clause': $($profile.Name)") }
        }
        foreach ($stale in @('Выполняй назначенную многофайловую реализацию','Если первая итерация Terra','Исполняй только назначенную реализацию/интеграцию/миграцию/repair')) {
            if ($text.Contains($stale)) { $errors.Add("Stale unconditional Terra route: $($profile.Name)") }
        }
    }
    if ($profile.BaseName -eq 'cux_v3_sol_xhigh_coordinator') {
        foreach ($clause in @('The profile name grants no coordinator ownership','Main and Coordinator follow actual runtime (A: GPT-6.2 Sol, B: GPT-6.3 Astra)','CODE_REPAIR: act only as a narrow worker','failed Luna Max then two failed Terra High/XHigh attempts (initial exact-scope implementation plus one focused repair), or after two failed direct Terra attempts (initial attempt plus one same-profile repair)','cap 100 model steps/run','Never start the whole project, take coordinator ownership','AUDIT: inspect only a ready goal/changed diff/invariants/tests-readbacks packet; read-only, no code edits or agent launches, delta-only','cap 30 model steps/run and cumulative read_budget<=12','COORDINATOR_REPLACEMENT: persistent coordination is allowed only by explicit human replacement permission, complete state handoff, explicit prior-owner release and sole ownership with no overlap')) {
            if (-not $text.Contains($clause)) { $errors.Add("Sol XHigh profile missing conditional role clause '$clause'") }
        }
        if ($text.Contains('Ты единственный persistent coordinator')) { $errors.Add('Sol XHigh must not unconditionally own coordination') }
    }
    $target = Join-Path (Join-Path $codexHome 'agents') $profile.Name
    if ((Get-CuxSha256 $target) -ne (Get-CuxSha256 $profile.FullName)) { $errors.Add("Profile mismatch: $($profile.Name)") }
}

$override = Join-Path $codexHome 'AGENTS.override.md'
$agentsPath = Join-Path $codexHome 'AGENTS.md'
if (-not (Test-Path -LiteralPath $agentsPath -PathType Leaf)) { $errors.Add('Global AGENTS.md missing') }
else {
    $text = Get-CuxUtf8Text $agentsPath
    try {
        $installedBlock = Get-CuxManagedPolicyBlock $text '3'
        $candidateBlock = Get-CuxManagedPolicyBlock (Get-CuxUtf8Text (Join-Path $projectRoot 'AGENTS.md')) '3'
        if (-not [string]::Equals($installedBlock, $candidateBlock, [StringComparison]::Ordinal)) { $errors.Add('Installed CUX v3 AGENTS block differs from portable candidate') }
    } catch { $errors.Add($_.Exception.Message) }
    $activeText = if (Test-Path -LiteralPath $override -PathType Leaf) { Get-CuxUtf8Text $override } else { $text }
    if ($activeText -match 'CUX_GLOBAL_POLICY_V2') { $errors.Add('CUX v2 managed block remains active') }
    if ([Text.Encoding]::UTF8.GetByteCount($activeText) -ge 32768) { $errors.Add('Global AGENTS exceeds 32 KiB') }
}

$configPath = Join-Path $codexHome 'config.toml'
if (-not (Test-Path -LiteralPath $configPath)) { $errors.Add('config.toml missing') }
else {
    $configText = Get-CuxUtf8Text $configPath
    if ($configText -notmatch 'CUX_V3_DEVELOPER_BEGIN') { $errors.Add('CUX v3 developer instructions missing') }
    try {
        $expectedConfig = Get-CuxPatchedConfig $configText (Get-CuxUtf8Text (Join-Path $projectRoot 'developer-instructions.txt'))
        if (-not [string]::Equals($configText, $expectedConfig, [StringComparison]::Ordinal)) { $errors.Add('Installed managed developer_instructions differs from portable candidate') }
    } catch { $errors.Add("Managed config validation failed: $($_.Exception.Message)") }
    $latestJournal = Get-ChildItem -LiteralPath (Join-Path $codexHome 'cux-v3-backups') -Filter 'install-journal.json' -Recurse -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($latestJournal) {
        $state = Get-CuxUtf8Text $latestJournal.FullName | ConvertFrom-Json
        if ($state.status -ne 'complete') { $errors.Add('Latest install journal is not complete') }
        elseif ((Get-CuxConfigUnmanagedSha $configText) -ne $state.config_unmanaged_sha256) { $errors.Add('Unmanaged config content changed from approved plan') }
    }
}

foreach ($source in Get-CuxTreeFiles (Join-Path $projectRoot 'cux-v3')) {
    $relative = Get-CuxRelativePath (Join-Path $projectRoot 'cux-v3') $source.FullName
    $target = Join-Path (Join-Path $codexHome 'cux-v3') $relative
    $expectedSha256 = Get-CuxSha256 $source.FullName
    if ($relative.Replace('\','/') -eq 'registry.json') {
        $projectedRegistry = Get-CuxMachineRegistryProjectionText (Get-CuxUtf8Text $source.FullName) (Get-CuxMachineId $codexHome)
        $expectedSha256 = Get-CuxTextSha256 $projectedRegistry
    }
    if ((Get-CuxSha256 $target) -ne $expectedSha256) { $errors.Add("Runtime mismatch: $relative") }
}

$registryPath = Join-Path $codexHome 'cux-v3\registry.json'
if (Test-Path -LiteralPath $registryPath) {
    try { $registry = Get-CuxUtf8Text $registryPath | ConvertFrom-Json } catch { $registry = $null; $errors.Add('Installed registry is invalid JSON') }
    if ($registry) {
        $execution = $registry.routing_policy
        foreach ($routeError in @(Test-CuxExternalRouteRegistry -Registry $registry -CodexHome $codexHome)) { $errors.Add($routeError) }
        $sourceProfileNames = @($agentProfiles | ForEach-Object { $_.BaseName } | Sort-Object -Unique)
        $registeredProfileNames = @($registry.profiles.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object -Unique)
        if ($sourceProfileNames.Count -ne 28 -or $registeredProfileNames.Count -ne 28) { $errors.Add('Expected exactly 28 source and registered agent profiles') }
        foreach ($profileName in $sourceProfileNames) {
            $registeredProfile = $registry.profiles.PSObject.Properties[$profileName]
            if (-not $registeredProfile) { $errors.Add("Agent profile is missing from registry: $profileName"); continue }
            $profile = $agentProfiles | Where-Object { $_.BaseName -eq $profileName } | Select-Object -First 1
            $profileText = Get-CuxUtf8Text $profile.FullName
            $profileModel = [regex]::Match($profileText, '(?m)^model\s*=\s*"([^"]+)"\s*$')
            $profileEffort = [regex]::Match($profileText, '(?m)^model_reasoning_effort\s*=\s*"([^"]+)"\s*$')
            if (-not $profileModel.Success -or [string]$registeredProfile.Value.model -ne $profileModel.Groups[1].Value -or -not $profileEffort.Success -or [string]$registeredProfile.Value.effort -ne $profileEffort.Groups[1].Value) {
                $errors.Add("Agent profile model/effort differs from registry: $profileName")
            }
        }
        foreach ($profileName in $registeredProfileNames) { if ($profileName -notin $sourceProfileNames) { $errors.Add("Registry profile has no agent TOML: $profileName") } }
        if ([string]$registry.browser_execution.availability_scope -ne 'per_runtime_session') { $errors.Add('Browser availability must be scoped per runtime session') }
        if ($registry.browser_execution.child_iab_failure_disables_global_browser -ne $false) { $errors.Add('Child IAB failure must not disable global browser access') }
        if ([string]$registry.browser_execution.execution_owner -ne 'current_task_main') { $errors.Add('Browser execution owner must be current_task_main') }
        if ([string]$registry.browser_execution.strategy_owner -ne 'current_task_main') { $errors.Add('Browser strategy owner must be current_task_main') }
        if ($registry.browser_execution.subagent_browser_calls_allowed -ne $false) { $errors.Add('Subagent browser calls must be disabled') }
        if ($registry.PSObject.Properties['browser_operator']) { $errors.Add('Deprecated browser_operator registry block remains') }
        if ($registry.profiles.PSObject.Properties['cux_v3_terra_medium_browser_operator']) { $errors.Add('Deprecated browser operator profile remains') }
        if ([int]$registry.adaptive_routing.minimum_comparable_examples_per_route -lt 10 -or [int]$registry.adaptive_routing.minimum_total_events -lt 30) { $errors.Add('Adaptive-routing evidence thresholds are too low') }
        if ([string]$registry.adaptive_routing.internal_default -ne 'cux_v3_astra_xhigh_coordinator' -or [string]$registry.adaptive_routing.coding_fallback -ne 'cux_v3_luna_max_code_worker') { $errors.Add('GPT-6 internal route defaults are invalid') }
        if ([string]$execution.coordination_default -ne 'gpt-6.3-astra' -or [string]$execution.coordination_default_effort -ne 'xhigh' -or [string]$execution.coordination_default_profile -ne 'cux_v3_astra_xhigh_coordinator' -or [string]$execution.coordinator_model_fallback -ne 'gpt-6.2-sol' -or [string]$execution.coordinator_fallback_profile -ne 'cux_v3_sol_xhigh_coordinator') { $errors.Add('Main/coordinator defaults or Sol fallback are invalid') }
        $release = $execution.github_release
        if ([string]$release.profile -ne 'cux_v3_astra_max_release_worker' -or [string]$release.model -ne 'gpt-6.3-astra' -or [string]$release.effort -ne 'max' -or [string]$release.fallback_profile -ne 'cux_v3_sol_max_release_worker' -or [string]$release.fallback_model -ne 'gpt-6.2-sol' -or [string]$release.fallback_effort -ne 'max' -or $release.automatic_fallback_allowed -ne $false -or [int]$execution.efficiency.publisher_stage_extra_read_budget -ne 25 -or $execution.efficiency.publisher_read_budget_cumulative_across_resume -ne $true) { $errors.Add('Publisher default, Sol reserve, or 25-read stage cap is invalid') }
        $efficiency = $execution.efficiency
        $expectedAstraExemptions = @('main_xhigh','coordinator_xhigh','github_publisher_max','sensitive_scope_audit_high_xhigh','third_tier_code_repair_high_xhigh')
        $actualAstraExemptions = @($efficiency.standard_astra_role_approval_exemptions)
        if ($efficiency.capability_requires_explicit_human_approval -ne $true -or ($actualAstraExemptions -join '|') -ne ($expectedAstraExemptions -join '|') -or $efficiency.critical_max_coordinator_or_audit_requires_separate_human_approval -ne $true -or $efficiency.persistent_coordinator_subagent_requires_separate_human_approval -ne $true) { $errors.Add('Astra role-approval exemptions or critical Max/Persistent consent predicates are invalid') }
        if ([string]$registry.routing_policy.luna_coding.model -ne 'gpt-6-luna' -or [string]$registry.routing_policy.luna_coding.effort -ne 'max' -or [string]$registry.routing_policy.luna_coding.default_profile -ne 'cux_v3_luna_max_code_worker') { $errors.Add('GPT-6 Luna route must use the canonical max profile') }
        $caps = $execution.model_step_caps_per_run
        if ([string]$execution.spawn_fork_turns -ne 'none' -or $execution.fork_turns_all_allowed -ne $false -or [int]$caps.luna -ne 60 -or [int]$caps.terra -ne 60 -or [int]$caps.sol_high_code -ne 100 -or [int]$caps.sol_xhigh_code -ne 100 -or [int]$caps.sol_high_xhigh_audit -ne 30 -or [int]$caps.astra_high_xhigh_audit -ne 40) { $errors.Add('Invalid CUX fork/model-step caps') }
        if ([int]$execution.audit_read_budget_cumulative_per_stage -ne 30 -or [string]$execution.model_step_counter -ne 'actual_runtime_metadata_excludes_user_turns_and_tool_calls' -or $execution.cap_carries_across_compaction_resume -ne $true -or $execution.main_stops_own_agent_at_cap -ne $true -or $execution.new_work_after_cap_allowed -ne $false -or $execution.native_hard_interception_claimed -ne $false) { $errors.Add('Invalid CUX cap accounting or enforcement contract') }
        if ($execution.luna_coding.all_ordinary_code_scopes_start_here -ne $true -or [int]$execution.luna_coding.max_model_steps_per_run -ne 60 -or [string]$execution.luna_coding.after_first_failed_code_attempt -ne 'terra_initial_exact_scope_attempt_plus_one_focused_repair') { $errors.Add('Ordinary code must start on the Luna Max route') }
        foreach ($effort in @('medium','high','xhigh')) {
            $entry = $registry.profiles.PSObject.Properties["cux_v3_terra_${effort}_worker"]
            if (-not $entry -or [string]$entry.Value.model -ne 'gpt-6.1-terra' -or [string]$entry.Value.effort -ne $effort) { $errors.Add("Invalid Terra worker registry profile: $effort") }
        }
        if ([int]$registry.routing_policy.terra.context_window -ne 500000 -or [string]$registry.routing_policy.terra.capability_source -ne 'user_declared_not_provider_verified' -or @($registry.routing_policy.terra.modalities).Count -ne 2 -or 'text' -notin $registry.routing_policy.terra.modalities -or 'image' -notin $registry.routing_policy.terra.modalities) { $errors.Add('Invalid Terra declared capability contract') }
        $terra = $registry.routing_policy.terra
        if ([int]$terra.luna_code_failure_repair_attempts -ne 1 -or [string]$terra.sol_high_after_luna_repair_failure -ne 'after_two_terra_attempts_exact_narrow_nontrivial_defect_no_retry' -or [int]$terra.direct_terra_repair_attempts_after_initial_failure -ne 1 -or [string]$terra.sol_high_after_terra_failure -ne 'direct_path_second_failed_iteration_or_luna_path_second_terra_attempt_narrow_nontrivial_defect' -or [int]$terra.max_model_steps_per_run -ne 60) { $errors.Add('Terra/Luna repair ladder is invalid') }
        foreach ($trigger in @('heavy_crossmodule_migration_gt_5_related_files','complex_external_api_integration','deep_contract_changing_refactor')) { if ($trigger -notin $terra.direct_entry_triggers) { $errors.Add("Missing direct Terra entry trigger: $trigger") } }
        if (@($terra.implementation_triggers).Count -ne 1 -or $terra.implementation_triggers[0] -ne 'first_failed_luna_code_scope' -or $terra.retry_other_terra_effort_after_failure -ne $false) { $errors.Add('Terra implementation must be Luna-first and avoid effort retry') }
        $audit = $registry.routing_policy.independent_audit
        if ([string]$audit.default_model -ne 'gpt-6.3-astra' -or [string]$audit.default_effort -ne 'high' -or [string]$audit.default_profile -ne 'cux_v3_astra_high_release_review' -or [string]$audit.fallback_model -ne 'gpt-6.2-sol' -or [string]$audit.fallback_profiles[0] -ne 'cux_v3_sol_high_worker' -or [string]$audit.fallback_profiles[1] -ne 'cux_v3_sol_xhigh_coordinator' -or [string]$audit.critical_max_profile -ne 'cux_v3_astra_max_review' -or [string]$audit.critical_max_requires_base_class -ne 'critical' -or $audit.critical_max_requires_separate_human_approval -ne $true) { $errors.Add('Independent audit defaults, Sol reserve, or critical Max consent are invalid') }
        if ($audit.read_only -ne $true -or $audit.ready_packet_only -ne $true -or [int]$audit.max_model_steps_per_run -ne 40 -or [int]$audit.cumulative_read_budget_per_stage -ne 30) { $errors.Add('Astra High/XHigh audit caps or packet gate are invalid') }
        if ([int]$audit.fallback_max_model_steps_per_run -ne 30 -or [int]$audit.fallback_cumulative_read_budget_per_stage -ne 12) { $errors.Add('Sol High/XHigh audit fallback caps are invalid') }
        if ($registry.routing_policy.astra_release_review.read_only -ne $true -or $registry.routing_policy.astra_release_review.ready_packet_only -ne $true -or [int]$registry.routing_policy.astra_release_review.max_model_steps_per_run -ne 40 -or [int]$registry.routing_policy.astra_release_review.cumulative_read_budget_per_stage -ne 30) { $errors.Add('Astra High/XHigh review caps or packet gate are invalid') }
        foreach ($profileEntry in $registry.profiles.PSObject.Properties) {
            if ([string]$profileEntry.Value.model -notin @('gpt-6.2-sol','gpt-6-luna','gpt-6.3-astra','gpt-6.1-terra')) { $errors.Add("Legacy model in registry: $($profileEntry.Name)") }
            if ([string]$profileEntry.Value.model -eq 'gpt-6.1-terra' -or $profileEntry.Name -like 'cux_v3_terra_*') {
                if ($profileEntry.Name -notmatch '^cux_v3_terra_(medium|high|xhigh)_worker$') { $errors.Add("Terra registry profile must be a worker: $($profileEntry.Name)") }
                elseif ([string]$profileEntry.Value.model -ne 'gpt-6.1-terra' -or [string]$profileEntry.Value.effort -ne $Matches[1]) { $errors.Add("Invalid Terra registry worker: $($profileEntry.Name)") }
            }
            if ([string]$profileEntry.Value.model -eq 'gpt-6-luna' -and [string]$profileEntry.Value.effort -ne 'max') { $errors.Add("GPT-6 Luna registry profile must use max effort: $($profileEntry.Name)") }
        }
    }
}
$hooksFile = Join-Path $codexHome 'hooks.json'
$promptHookConfigured = $false
if (-not (Test-Path -LiteralPath $hooksFile -PathType Leaf)) { $errors.Add('CODEX_HOME/hooks.json missing') }
else {
    try { $null = Assert-CuxPromptHookInstalled -HooksPath $hooksFile -CodexHome $codexHome; $promptHookConfigured = $true }
    catch { $errors.Add("CUX prompt hook validation failed: $($_.Exception.Message)") }
}
$configHooks = if (Test-Path -LiteralPath $configPath) { (Get-CuxUtf8Text $configPath) -match '(?m)^\s*hooks\s*=|(?m)^\s*\[hooks\]' } else { $false }
$automationCount = if (Test-Path -LiteralPath (Join-Path $codexHome 'automations')) { @(Get-ChildItem -LiteralPath (Join-Path $codexHome 'automations') -Recurse -File -ErrorAction SilentlyContinue).Count } else { 0 }
[ordered]@{ status = if ($errors.Count) { 'FAIL' } else { 'PASS' }; errors = @($errors); codex_home = $codexHome; new_session_required = $true; hook_review_required = $true; hooks_json_exists = (Test-Path -LiteralPath $hooksFile); cux_prompt_hook_configured = $promptHookConfigured; config_mentions_hooks = $configHooks; automation_files = $automationCount } | ConvertTo-Json -Depth 5
if ($errors.Count) { exit 1 }

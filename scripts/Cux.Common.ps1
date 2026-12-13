Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-CuxCodexHome {
    if ($env:CODEX_HOME) { return [IO.Path]::GetFullPath($env:CODEX_HOME) }
    $profileRoot = [Environment]::GetFolderPath('UserProfile')
    return [IO.Path]::GetFullPath((Join-Path $profileRoot '.codex'))
}

function Get-CuxSha256([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Get-CuxTextSha256([string]$Text) {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Text)
    return Get-CuxBytesSha256 $bytes
}

function Get-CuxBytesSha256([byte[]]$Bytes) {
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { $hash = $algorithm.ComputeHash($Bytes) } finally { $algorithm.Dispose() }
    return ([BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
}

function Get-CuxUtf8Text([string]$Path) {
    return [IO.File]::ReadAllText($Path, [Text.UTF8Encoding]::new($false))
}

function Get-CuxUtf8Lines([string]$Path) {
    return [IO.File]::ReadAllLines($Path, [Text.UTF8Encoding]::new($false))
}

function Get-CuxRelativePath([string]$Root, [string]$Path) {
    $rootPath = [IO.Path]::GetFullPath($Root).TrimEnd([char[]]@('\','/'))
    $fullPath = [IO.Path]::GetFullPath($Path)
    if ($fullPath.Equals($rootPath, [StringComparison]::OrdinalIgnoreCase)) { return '.' }
    $prefix = $rootPath + [IO.Path]::DirectorySeparatorChar
    if (-not $fullPath.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Path is outside relative root: $Path"
    }
    return $fullPath.Substring($prefix.Length)
}

function Write-CuxAtomicText([string]$Path, [string]$Text) {
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent | Out-Null }
    $temp = Join-Path $parent ('.cux-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    [IO.File]::WriteAllText($temp, $Text, [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $temp -Destination $Path -Force
}

function ConvertTo-CuxTomlString([string]$Text) {
    return $Text.Replace('\', '\\').Replace('"', '\"').Replace("`r", '').Replace("`n", '\n')
}

function Get-CuxPatchedAgents([string]$Current, [string]$Candidate) {
    $candidateBegin = ([regex]::Matches($Candidate, '<!-- BEGIN CUX_GLOBAL_POLICY_V3 -->')).Count
    $candidateEnd = ([regex]::Matches($Candidate, '<!-- END CUX_GLOBAL_POLICY_V3 -->')).Count
    if ($candidateBegin -ne 1 -or $candidateEnd -ne 1) { throw 'Candidate AGENTS must contain exactly one CUX v3 block' }
    $presentVersions = @()
    foreach ($version in @('2','3')) {
        $begin = "<!-- BEGIN CUX_GLOBAL_POLICY_V$version -->"
        $end = "<!-- END CUX_GLOBAL_POLICY_V$version -->"
        $beginCount = ([regex]::Matches($Current, [regex]::Escape($begin))).Count
        $endCount = ([regex]::Matches($Current, [regex]::Escape($end))).Count
        if ($beginCount -ne $endCount -or $beginCount -gt 1) { throw "Unbalanced or duplicate CUX v$version markers" }
        if ($beginCount -eq 1) { $presentVersions += $version }
    }
    if ($presentVersions.Count -gt 1) { throw 'Both CUX v2 and v3 blocks are present; manual review required' }
    $candidateText = $Candidate.TrimEnd("`r","`n")
    if ($presentVersions.Count -eq 1) {
        $version = $presentVersions[0]
        $pattern = "(?s)<!-- BEGIN CUX_GLOBAL_POLICY_V$version -->.*?<!-- END CUX_GLOBAL_POLICY_V$version -->"
        return [regex]::Replace($Current, $pattern, [Text.RegularExpressions.MatchEvaluator]{ param($m) $candidateText }, 1)
    }
    if (-not $Current) { return $candidateText + "`r`n" }
    $separator = if ($Current.EndsWith("`r`n`r`n") -or $Current.EndsWith("`n`n")) { '' } elseif ($Current.EndsWith("`r`n") -or $Current.EndsWith("`n")) { "`r`n" } else { "`r`n`r`n" }
    return $Current + $separator + $candidateText + "`r`n"
}

function Get-CuxManagedPolicyBlock([string]$Text, [string]$Version = '3') {
    $begin = "<!-- BEGIN CUX_GLOBAL_POLICY_V$Version -->"
    $end = "<!-- END CUX_GLOBAL_POLICY_V$Version -->"
    if (([regex]::Matches($Text, [regex]::Escape($begin))).Count -ne 1 -or ([regex]::Matches($Text, [regex]::Escape($end))).Count -ne 1) {
        throw "CUX v$Version marker count is not one"
    }
    $match = [regex]::Match($Text, "(?s)" + [regex]::Escape($begin) + ".*?" + [regex]::Escape($end))
    if (-not $match.Success) { throw "CUX v$Version managed block is malformed" }
    return $match.Value
}

function Get-CuxPatchedConfig([string]$Current, [string]$DeveloperText) {
    $pattern = '(?m)^developer_instructions[ \t]*=[ \t]*"(?:[^"\\]|\\.)*"[ \t]*(?=\r?$)'
    $matches = [regex]::Matches($Current, $pattern)
    if ($matches.Count -gt 1) { throw 'Multiple developer_instructions assignments' }
    $replacement = 'developer_instructions = "' + (ConvertTo-CuxTomlString $DeveloperText.Trim()) + '"'
    if ($matches.Count -eq 1) {
        if ($matches[0].Value -notmatch 'CUX_V(?:2|3)_DEVELOPER_BEGIN') { throw 'Existing developer_instructions is not CUX-managed; refusing overwrite' }
        $patched = [regex]::Replace($Current, $pattern, [Text.RegularExpressions.MatchEvaluator]{ param($m) $replacement }, 1)
    } else {
        $patched = $replacement + "`r`n" + $Current
    }
    $firstSection = [regex]::Match($patched, '(?m)^[ \t]*\[')
    $headLength = if ($firstSection.Success) { $firstSection.Index } else { $patched.Length }
    $head = $patched.Substring(0, $headLength)
    $tail = $patched.Substring($headLength)
    foreach ($setting in @(@{key='model';value='gpt-6.2-sol'},@{key='model_reasoning_effort';value='xhigh'})) {
        $settingPattern = '(?m)^' + $setting.key + '[ \t]*=[ \t]*"[^"\r\n]*"[ \t]*(?=\r?$)'
        $settingMatches = [regex]::Matches($head, $settingPattern)
        if ($settingMatches.Count -gt 1) { throw "Multiple top-level $($setting.key) assignments" }
        $settingLine = $setting.key + ' = "' + $setting.value + '"'
        if ($settingMatches.Count -eq 1) {
            $head = [regex]::Replace($head, $settingPattern, [Text.RegularExpressions.MatchEvaluator]{ param($m) $settingLine }, 1)
        } else {
            $head += $settingLine + "`r`n"
        }
    }
    return $head + $tail
}

function Get-CuxConfigUnmanagedSha([string]$Text) {
    $pattern = '(?m)^developer_instructions[ \t]*=[ \t]*"(?:[^"\\]|\\.)*"[ \t]*(?=\r?$)'
    $normalized = [regex]::Replace($Text, $pattern, 'developer_instructions = "<CUX_MANAGED>"', 1)
    $firstSection = [regex]::Match($normalized, '(?m)^[ \t]*\[')
    $headLength = if ($firstSection.Success) { $firstSection.Index } else { $normalized.Length }
    $head = $normalized.Substring(0, $headLength)
    $tail = $normalized.Substring($headLength)
    foreach ($key in @('model','model_reasoning_effort')) {
        $settingPattern = '(?m)^' + $key + '[ \t]*=[ \t]*"[^"\r\n]*"[ \t]*(?=\r?$)'
        $head = [regex]::Replace($head, $settingPattern, ($key + ' = "<CUX_MANAGED>"'), 1)
    }
    # This machine's approved root setting is runtime-specific; omit only its exact scalar line and line ending.
    $approvedSettingPattern = [regex]::new('(?m)^[ \t]*project_doc_max_bytes[ \t]*=[ \t]*65536[ \t]*(?:\r\n|\n|\r|$)')
    $head = $approvedSettingPattern.Replace($head, '', 1)
    $normalized = $head + $tail

    # The desktop app rotates this runtime pipe path when it restarts. Its value is
    # connection state, not a user-managed setting, so compare only its presence in
    # the exact node_repl environment section. All other config bytes remain hashed.
    $sectionPattern = '(?ms)(?<header>^\s*\[mcp_servers\.node_repl\.env\]\s*(?:\r?\n|$))(?<body>.*?)(?=^\s*\[|\z)'
    $normalized = [regex]::Replace($normalized, $sectionPattern, [Text.RegularExpressions.MatchEvaluator]{
        param($sectionMatch)
        $body = [regex]::Replace(
            $sectionMatch.Groups['body'].Value,
            '(?m)^\s*SKY_CUA_NATIVE_PIPE_DIRECTORY\s*=\s*[^\r\n]*$',
            'SKY_CUA_NATIVE_PIPE_DIRECTORY = "<CUX_RUNTIME_VALUE>"'
        )
        return $sectionMatch.Groups['header'].Value + $body
    })
    return Get-CuxTextSha256 $normalized
}

function Copy-CuxAtomicFile([string]$Source, [string]$Destination) {
    $parent = Split-Path -Parent $Destination
    if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent | Out-Null }
    $temp = Join-Path $parent ('.cux-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    Copy-Item -LiteralPath $Source -Destination $temp
    Move-Item -LiteralPath $temp -Destination $Destination -Force
}

function Assert-CuxTargetUnderHome([string]$Target, [string]$CodexHome) {
    Assert-CuxPathUnderRoot -Target $Target -Root $CodexHome
}

function Assert-CuxPathUnderRoot([string]$Target, [string]$Root, [switch]$AllowRoot) {
    $resolved = [IO.Path]::GetFullPath($Target)
    $rootPath = [IO.Path]::GetFullPath($Root).TrimEnd([char[]]@('\','/'))
    if ($resolved.Equals($rootPath, [StringComparison]::OrdinalIgnoreCase)) {
        if (-not $AllowRoot) { throw "Root itself is not an allowed target: $Root" }
    } elseif (-not $resolved.StartsWith(($rootPath + [IO.Path]::DirectorySeparatorChar), [StringComparison]::OrdinalIgnoreCase)) {
        throw "Target outside allowed root: $Target"
    }
    Assert-CuxNoReparse $resolved
}

function Resolve-CuxSafeRelativePath([string]$Root, [string]$Relative) {
    if ([string]::IsNullOrWhiteSpace($Relative) -or [IO.Path]::IsPathRooted($Relative)) { throw "Unsafe relative path: $Relative" }
    $segments = @($Relative.Replace('\','/').Split('/'))
    if ($segments.Count -eq 0 -or @($segments | Where-Object { $_ -in @('', '.', '..') }).Count) { throw "Unsafe relative path: $Relative" }
    $resolved = [IO.Path]::GetFullPath((Join-Path $Root ($segments -join [IO.Path]::DirectorySeparatorChar)))
    Assert-CuxPathUnderRoot -Target $resolved -Root $Root
    return $resolved
}

function Get-CuxPathKind([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return 'missing' }
    if (Test-Path -LiteralPath $Path -PathType Leaf) { return 'file' }
    return 'other'
}

function Assert-CuxExpectedFileHash([string]$Path, [AllowNull()][string]$ExpectedSha256, [string]$Context = 'Target') {
    $kind = Get-CuxPathKind $Path
    if ([string]::IsNullOrEmpty($ExpectedSha256)) {
        if ($kind -ne 'missing') { throw "$Context was expected to be absent but is $kind`: $Path" }
        return
    }
    if ($ExpectedSha256 -notmatch '^[a-f0-9]{64}$') { throw "$Context has an invalid expected SHA256: $Path" }
    if ($kind -ne 'file') { throw "$Context was expected to be a file but is $kind`: $Path" }
    if ((Get-CuxSha256 $Path) -ne $ExpectedSha256) { throw "$Context hash mismatch: $Path" }
}

function Assert-CuxNoReparse([string]$Path) {
    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse point is not allowed: $current" }
        }
        $parent = Split-Path -Parent $current
        if (-not $parent -or $parent -eq $current) { break }
        $current = $parent
    }
}

function Get-CuxMachineId([string]$CodexHome) {
    $seed = [Environment]::MachineName + '|' + [Environment]::UserName + '|' + [IO.Path]::GetFullPath($CodexHome).ToLowerInvariant()
    return (Get-CuxTextSha256 $seed).Substring(0, 24)
}

function Get-CuxMachineRegistryProjectionText([string]$RegistryText, [string]$MachineId) {
    if ($MachineId -notmatch '^[a-f0-9]{24}$') { throw 'Invalid machine ID for registry projection' }
    try { $registry = $RegistryText | ConvertFrom-Json } catch { throw 'Registry projection source is invalid JSON' }
    if (-not $registry.external_routes) { throw 'Registry projection source has no external_routes' }

    $changed = $false
    foreach ($routeProperty in $registry.external_routes.PSObject.Properties) {
        $route = $routeProperty.Value
        if ($route.enabled -eq $true -and [string]$route.verified_machine_id -ne $MachineId) {
            $route.enabled = $false
            $route.status = 'verified_other_machine_pending_local_recheck'
            $changed = $true
        }
    }
    if (-not $changed) { return $RegistryText }
    return (($registry | ConvertTo-Json -Depth 20) + "`n")
}

function Test-CuxPortableManifest([string]$ProjectRoot) {
    $manifestPath = Join-Path $ProjectRoot 'manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'manifest.json is missing' }
    $manifest = Get-CuxUtf8Text $manifestPath | ConvertFrom-Json
    if ($manifest.schema_version -ne 1 -or $manifest.kit_version -ne '3.0.0') { throw 'Unsupported portable manifest version' }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $entries = @($manifest.files)
    foreach ($entry in $entries) {
        $relative = [string]$entry.path
        if ($relative.Contains('\')) { throw "Non-portable manifest path: $relative" }
        $target = Resolve-CuxSafeRelativePath -Root $ProjectRoot -Relative $relative
        if (-not $seen.Add($relative)) { throw "Duplicate manifest entry: $relative" }
        if ([string]$entry.sha256 -notmatch '^[a-f0-9]{64}$') { throw "Invalid manifest SHA256: $relative" }
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { throw "Manifest file missing: $relative" }
        $actual = Get-CuxSha256 $target
        if ($actual -ne $entry.sha256) { throw "Manifest mismatch: $relative" }
        if ([long]$entry.size -ne (Get-Item -LiteralPath $target -Force).Length) { throw "Manifest size mismatch: $relative" }
    }
    $expected = @(Get-CuxPortableSourceFiles $ProjectRoot)
    if ($entries.Count -ne $expected.Count) { throw "Manifest file count mismatch: expected $($expected.Count), found $($entries.Count)" }
    foreach ($source in $expected) {
        $relative = (Get-CuxRelativePath $ProjectRoot $source.FullName).Replace('\','/')
        if (-not $seen.Contains($relative)) { throw "Manifest entry missing: $relative" }
    }
    return $manifest
}

function Get-CuxPortableSourceFiles([string]$ProjectRoot) {
    foreach ($item in Get-ChildItem -LiteralPath $ProjectRoot -Recurse -File -Force | Sort-Object FullName) {
        $relative = (Get-CuxRelativePath $ProjectRoot $item.FullName).Replace('\', '/')
        if ($relative -in @('manifest.json', 'AGENTS.before.md', 'AGENTS.override.md', 'config.before.toml')) { continue }
        if ($relative -match '(^|/)__pycache__(/|$)|\.(pyc|pyo)$') { continue }
        if ($relative -match '(^|/)quality-log\.txt$|(^|/)\.quality-log\.archive/') { continue }
        if ($relative -like 'AGENTS.md.backup-*') { continue }
        if ($relative.StartsWith('backups/') -or $relative.StartsWith('orchestration-kit/') -or $relative.StartsWith('public-overrides/') -or $relative.StartsWith('.git/')) { continue }
        if ($relative.StartsWith('shared-state/') -and $relative -ne 'shared-state/README.md') { continue }
        Assert-CuxNoReparse $item.FullName
        $item
    }
}

function Get-CuxTreeFiles([string]$Root) {
    if (-not (Test-Path -LiteralPath $Root)) { return @() }
    return @(Get-ChildItem -LiteralPath $Root -Recurse -File | Where-Object {
        $relative = (Get-CuxRelativePath $Root $_.FullName).Replace('\', '/')
        $relative -notmatch '(^|/)__pycache__(/|$)|\.(pyc|pyo)$'
    } | Sort-Object FullName)
}

function Get-CuxRetiredAssetRelativePaths {
    return @(
        'agents/cux_v3_terra_medium_browser_operator.toml',
        'agents/cux_v3_terra_high_review.toml',
        'agents/cux_v3_terra_xhigh_review.toml',
        'agents/cux_terra_high_worker.toml',
        'agents/cux_terra_high_review.toml',
        'agents/cux_terra_medium_browser_operator.toml'
    )
}

function Get-CuxAllowedCoordinatorProfiles([string]$BaseClass, [string[]]$TaskFlags = @()) {
    if ($BaseClass -notin @('simple','standard','complex','critical')) { throw "Invalid base class: $BaseClass" }
    foreach ($flag in @($TaskFlags)) {
        if ($flag -notin @('bulk','long','ambiguous','high_risk')) { throw "Invalid task flag: $flag" }
    }
    $profiles = @('adequate_current_main','cux_v3_sol_medium_coordinator','cux_v3_sol_high_coordinator','cux_v3_sol_xhigh_coordinator','cux_v3_astra_xhigh_coordinator')
    if ($BaseClass -in @('complex','critical') -or @($TaskFlags).Count -gt 0) {
        $profiles += @('cux_v3_astra_medium_coordinator','cux_v3_astra_high_coordinator')
    }
    if ($BaseClass -eq 'critical') { $profiles += @('cux_v3_sol_max_coordinator','cux_v3_astra_max_coordinator') }
    if ($BaseClass -in @('complex','critical') -and @($TaskFlags) -contains 'long') { $profiles += 'cux_v3_astra_persistent_coordinator' }
    return $profiles
}

function Assert-CuxAstraApproval([string]$CoordinatorProfile, [string]$BaseClass, $ApprovalsScope) {
    if ($CoordinatorProfile -notin @('cux_v3_astra_max_coordinator','cux_v3_astra_max_review','cux_v3_astra_persistent_coordinator')) {
        return [pscustomobject]@{ required=$false; approved=$true; profile=$CoordinatorProfile }
    }
    if ($CoordinatorProfile -in @('cux_v3_astra_max_coordinator','cux_v3_astra_max_review') -and $BaseClass -ne 'critical') {
        throw 'Astra Max coordinator/review may only be proposed for base_class=critical'
    }
    if ($CoordinatorProfile -eq 'cux_v3_astra_persistent_coordinator' -and $BaseClass -notin @('complex','critical')) {
        throw 'Astra Persistent may only be proposed for base_class=complex or critical'
    }
    if ($null -eq $ApprovalsScope -or $ApprovalsScope -is [string] -or $ApprovalsScope -isnot [Collections.IEnumerable]) {
        throw 'approvals_scope must be an array'
    }
    $all = @($ApprovalsScope)
    if (@($all | Where-Object { $_ -isnot [string] }).Count) { throw 'approvals_scope entries must be strings' }
    $escaped = [regex]::Escape($CoordinatorProfile)
    $matching = @($all | Where-Object { [string]$_ -match ('^astra_escalation_approved=' + $escaped + '; reason=\S(?:.*\S)?$') })
    if ($matching.Count -ne 1) {
        throw "Astra Max coordinator/review or Persistent coordinator requires exactly one explicit task approval: astra_escalation_approved=$CoordinatorProfile; reason=<non-empty>"
    }
    return [pscustomobject]@{ required=$true; approved=$true; profile=$CoordinatorProfile }
}

function ConvertFrom-CuxLegacyTaskClass([string]$TaskClass) {
    switch ($TaskClass) {
        'simple'    { return [pscustomobject]@{ base_class='simple'; task_flags=@() } }
        'bulk'      { return [pscustomobject]@{ base_class='standard'; task_flags=@('bulk') } }
        'standard'  { return [pscustomobject]@{ base_class='standard'; task_flags=@() } }
        'complex'   { return [pscustomobject]@{ base_class='complex'; task_flags=@() } }
        'long'      { return [pscustomobject]@{ base_class='complex'; task_flags=@('long') } }
        'ambiguous' { return [pscustomobject]@{ base_class='complex'; task_flags=@('ambiguous') } }
        'high_risk' { return [pscustomobject]@{ base_class='complex'; task_flags=@('high_risk') } }
        'critical'  { return [pscustomobject]@{ base_class='critical'; task_flags=@() } }
        default { throw "Invalid legacy task class: $TaskClass" }
    }
}

function Assert-CuxResearchDecision($Decisions) {
    if ($null -eq $Decisions -or $Decisions -is [string] -or $Decisions -isnot [Collections.IEnumerable]) {
        throw 'decisions must be an array'
    }
    $all = @($Decisions)
    if (@($all | Where-Object { $_ -isnot [string] }).Count) { throw 'decisions entries must be strings' }
    $research = @($all | Where-Object { $_ -match '^research_decision=' })
    if ($research.Count -ne 1) { throw 'decisions must contain exactly one research_decision entry' }
    if ([string]$research[0] -notmatch '^research_decision=(required|skipped); reason=(\S(?:.*\S)?)$') {
        throw 'research_decision is malformed or has an empty reason'
    }
    return [pscustomobject]@{ decision=$Matches[1]; reason=$Matches[2] }
}

function Assert-CuxInferenceDecision($Decisions) {
    if ($null -eq $Decisions -or $Decisions -is [string] -or $Decisions -isnot [Collections.IEnumerable]) {
        throw 'decisions must be an array'
    }
    $all = @($Decisions)
    if (@($all | Where-Object { $_ -isnot [string] }).Count) { throw 'decisions entries must be strings' }
    $inference = @($all | Where-Object { $_ -match '^inference_decision=' })
    if ($inference.Count -ne 1) { throw 'decisions must contain exactly one inference_decision entry' }
    if ([string]$inference[0] -notmatch '^inference_decision=(required|none); reason=(\S(?:.*\S)?)$') {
        throw 'inference_decision is malformed or has an empty reason'
    }
    return [pscustomobject]@{ decision=$Matches[1]; reason=$Matches[2] }
}

function Assert-CuxExternalRouteDecision($Decisions, $AssignedRoutes) {
    if ($null -eq $Decisions -or $Decisions -is [string] -or $Decisions -isnot [Collections.IEnumerable]) {
        throw 'decisions must be an array'
    }
    $all = @($Decisions)
    if (@($all | Where-Object { $_ -isnot [string] }).Count) { throw 'decisions entries must be strings' }
    $external = @($all | Where-Object { $_ -match '^external_route_decision=' })
    if ($external.Count -ne 1) { throw 'decisions must contain exactly one external_route_decision entry' }
    if ([string]$external[0] -notmatch '^external_route_decision=(used|skipped|blocked); route=(browser_ai|antigravity_cli|gemini_ai_studio_api|gemini_vertex_api|none); reason=(\S(?:.*\S)?)$') {
        throw 'external_route_decision is malformed or has an empty reason'
    }
    $decision = $Matches[1]
    $route = $Matches[2]
    $reason = $Matches[3]
    if ($decision -eq 'skipped' -and $route -ne 'none') { throw 'skipped external route must use route=none' }
    if ($decision -in @('used','blocked') -and $route -eq 'none') { throw "$decision external route must name a concrete route" }
    $routes = @($AssignedRoutes)
    if ($decision -in @('used','blocked') -and $route -notin $routes) { throw "external route decision is not present in assigned_routes: $route" }
    return [pscustomobject]@{ decision=$decision; route=$route; reason=$reason }
}

function Assert-CuxRouteSelection($InferenceDecision, $ExternalRouteDecision, $ApprovalsScope) {
    # Internal inference needs neither Antigravity-first nor micro_nonseparable.
    if ($ExternalRouteDecision.decision -eq 'skipped') { return }
    $route = [regex]::Escape([string]$ExternalRouteDecision.route)
    $approved = @($ApprovalsScope | Where-Object {
        $_ -is [string] -and $_ -match ('^external_route_approved=' + $route + '; reason=\S(?:.*\S)?$')
    })
    if ($approved.Count -ne 1) { throw 'External route requires exactly one explicit current-task approval' }
}

# Backward-compatible symbol for older callers; it no longer enforces route order.
function Assert-CuxAntigravityFirst($InferenceDecision, $ExternalRouteDecision, $ResearchDecision, [string]$BaseClass, $TaskFlags, $ApprovalsScope = @()) {
    Assert-CuxRouteSelection $InferenceDecision $ExternalRouteDecision $ApprovalsScope
}

function Assert-CuxNoSensitiveContent($Value, [string]$Location = '$') {
    if ($null -eq $Value) { return }
    if ($Value -is [string]) {
        $patterns = @(
            '(?i)(?:^|[\s"''])[a-z]:\\',
            '(?i)\\\\[^\\\s]+\\',
            '(?i)(?:^|[\s"''])/(?:users|home|root)/',
            '(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----',
            '(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key|cookie|authorization|session[_-]?id|thread[_-]?id)\s*[:=]\s*\S+',
            '(?i)\bbearer\s+[a-z0-9._~+/-]+=*',
            '\beyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b',
            '(?i)[?&](?:token|key|secret|signature|sig|auth)=[^&\s]+'
        )
        foreach ($pattern in $patterns) {
            if ($Value -match $pattern) { throw "Sensitive content rejected at $Location" }
        }
        return
    }
    if ($Value -is [Collections.IDictionary]) {
        foreach ($key in $Value.Keys) { Assert-CuxNoSensitiveContent $Value[$key] ($Location + '.' + [string]$key) }
        return
    }
    if ($Value -is [Collections.IEnumerable]) {
        $index = 0
        foreach ($item in $Value) { Assert-CuxNoSensitiveContent $item ($Location + '[' + $index + ']'); $index++ }
        return
    }
    if ($Value -is [psobject] -and @($Value.PSObject.Properties).Count -gt 0 -and $Value -isnot [ValueType]) {
        foreach ($property in $Value.PSObject.Properties) { Assert-CuxNoSensitiveContent $property.Value ($Location + '.' + $property.Name) }
    }
}

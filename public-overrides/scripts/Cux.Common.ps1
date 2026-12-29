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
    if ($Candidate.IndexOf('<!-- END CUX_GLOBAL_POLICY_V3 -->', [StringComparison]::Ordinal) -lt $Candidate.IndexOf('<!-- BEGIN CUX_GLOBAL_POLICY_V3 -->', [StringComparison]::Ordinal)) { throw 'Candidate AGENTS markers are reversed' }
    $presentVersions = @()
    foreach ($version in @('2','3')) {
        $begin = "<!-- BEGIN CUX_GLOBAL_POLICY_V$version -->"
        $end = "<!-- END CUX_GLOBAL_POLICY_V$version -->"
        $beginCount = ([regex]::Matches($Current, [regex]::Escape($begin))).Count
        $endCount = ([regex]::Matches($Current, [regex]::Escape($end))).Count
        if ($beginCount -ne $endCount -or $beginCount -gt 1) { throw "Unbalanced or duplicate CUX v$version markers" }
        if ($beginCount -eq 1 -and $Current.IndexOf($end, [StringComparison]::Ordinal) -lt $Current.IndexOf($begin, [StringComparison]::Ordinal)) { throw "Reversed CUX v$version markers" }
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

function Test-CuxConfigRootDeveloper([string]$Text, [AllowNull()][object]$After = $null) {
    $python = Get-CuxPromptHookPythonExecutable
    $code = @'
import json, sys, tomllib
try:
    before, after = json.loads(sys.stdin.buffer.read().decode('utf-8'))
    data = tomllib.loads(before)
    if after is not None:
        updated = tomllib.loads(after)
        if 'developer_instructions' not in updated:
            sys.exit(1)
        data.pop('developer_instructions', None)
        updated.pop('developer_instructions')
        if data != updated:
            sys.exit(1)
        print('1')
        sys.exit(0)
    print('1' if 'developer_instructions' in data else '0')
except Exception:
    sys.exit(1)
'@
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $python
    foreach ($arg in @('-I', '-B', '-c', $code)) { $start.ArgumentList.Add($arg) }
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.StandardInputEncoding = [Text.UTF8Encoding]::new($false)
    $process = [Diagnostics.Process]::Start($start)
    try {
        $process.StandardInput.Write((ConvertTo-Json -InputObject @($Text, $After) -Compress))
        $process.StandardInput.Close()
        $result = $process.StandardOutput.ReadToEnd().Trim()
        $null = $process.StandardError.ReadToEnd()
        $process.WaitForExit()
        if ($process.ExitCode -ne 0 -or $result -notin @('0','1')) { throw 'Config is not valid TOML' }
        return $result -eq '1'
    } finally {
        if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
    }
}

function Get-CuxPatchedConfig([string]$Current, [string]$DeveloperText) {
    $hasRootDeveloper = Test-CuxConfigRootDeveloper $Current
    $key = '(?:developer_instructions|"developer_instructions"|''developer_instructions'')'
    $pattern = '(?m)^(?<prefix>[ \t]*' + $key + '[ \t]*=[ \t]*")(?<value>(?:[^"\\]|\\.)*)(?<suffix>"[ \t]*)(?=\r?$)'
    $firstSection = [regex]::Match($Current, '(?m)^[ \t]*\[')
    $headLength = if ($firstSection.Success) { $firstSection.Index } else { $Current.Length }
    $head = $Current.Substring(0, $headLength)
    $tail = $Current.Substring($headLength)
    $lineMatches = [regex]::Matches($head, $pattern)
    if ($lineMatches.Count -ne [int]$hasRootDeveloper) { throw 'Existing developer_instructions is not a supported single-line TOML basic string' }
    $candidate = ConvertTo-CuxTomlString $DeveloperText.Trim()
    if (([regex]::Matches($candidate, 'CUX_V3_DEVELOPER_BEGIN')).Count -ne 1 -or ([regex]::Matches($candidate, 'CUX_V3_DEVELOPER_END')).Count -ne 1) {
        throw 'Candidate developer instructions must contain one CUX v3 block'
    }
    if ($lineMatches.Count -eq 1) {
        $rawValue = $lineMatches[0].Groups['value'].Value
        $managedMarkers = @(
            @{begin='CUX_V2_DEVELOPER_BEGIN';end='CUX_V2_DEVELOPER_END'},
            @{begin='CUX_V3_DEVELOPER_BEGIN';end='CUX_V3_DEVELOPER_END'}
        )
        $present = @()
        foreach ($marker in $managedMarkers) {
            $beginCount = ([regex]::Matches($rawValue, [regex]::Escape($marker.begin))).Count
            $endCount = ([regex]::Matches($rawValue, [regex]::Escape($marker.end))).Count
            if ($beginCount -ne $endCount -or $beginCount -gt 1) { throw 'Existing developer_instructions has unbalanced CUX markers' }
            if ($beginCount -eq 1) {
                if ($rawValue.IndexOf($marker.begin, [StringComparison]::Ordinal) -gt $rawValue.IndexOf($marker.end, [StringComparison]::Ordinal)) { throw 'Existing developer_instructions CUX markers are reversed' }
                $present += $marker
            }
        }
        if ($present.Count -ne 1) { throw 'Existing developer_instructions is not a single CUX-managed block; refusing overwrite' }
        $managedPattern = [regex]::Escape($present[0].begin) + '.*?' + [regex]::Escape($present[0].end)
        $patchedValue = [regex]::Replace($rawValue, $managedPattern, [Text.RegularExpressions.MatchEvaluator]{ param($m) $candidate }, 1)
        $patchedHead = [regex]::Replace($head, $pattern, [Text.RegularExpressions.MatchEvaluator]{
            param($m)
            return $m.Groups['prefix'].Value + $patchedValue + $m.Groups['suffix'].Value
        }, 1)
        $patched = $patchedHead + $tail
    } else {
        $patched = 'developer_instructions = "' + $candidate + '"' + "`r`n" + $Current
    }
    if (-not (Test-CuxConfigRootDeveloper $Current $patched)) { throw 'Patched config is invalid or changed unrelated settings' }
    return $patched
}

function Get-CuxConfigUnmanagedSha([string]$Text) {
    $hasRootDeveloper = Test-CuxConfigRootDeveloper $Text
    $key = '(?:developer_instructions|"developer_instructions"|''developer_instructions'')'
    $pattern = '(?m)^(?<prefix>[ \t]*' + $key + '[ \t]*=[ \t]*")(?<value>(?:[^"\\]|\\.)*)(?<suffix>"[ \t]*)(?<ending>\r?\n|\r|$)'
    $firstSection = [regex]::Match($Text, '(?m)^[ \t]*\[')
    $headLength = if ($firstSection.Success) { $firstSection.Index } else { $Text.Length }
    $head = $Text.Substring(0, $headLength)
    $tail = $Text.Substring($headLength)
    $lineMatches = [regex]::Matches($head, $pattern)
    if ($lineMatches.Count -ne [int]$hasRootDeveloper) { throw 'Existing developer_instructions is not a supported single-line TOML basic string' }
    $normalizedHead = $head
    if ($lineMatches.Count -eq 1) {
        $rawValue = $lineMatches[0].Groups['value'].Value
        $managedMarkers = @(
            @{begin='CUX_V2_DEVELOPER_BEGIN';end='CUX_V2_DEVELOPER_END'},
            @{begin='CUX_V3_DEVELOPER_BEGIN';end='CUX_V3_DEVELOPER_END'}
        )
        $present = @()
        foreach ($marker in $managedMarkers) {
            $beginCount = ([regex]::Matches($rawValue, [regex]::Escape($marker.begin))).Count
            $endCount = ([regex]::Matches($rawValue, [regex]::Escape($marker.end))).Count
            if ($beginCount -ne $endCount -or $beginCount -gt 1) { throw 'Existing developer_instructions has unbalanced CUX markers' }
            if ($beginCount -eq 1) {
                if ($rawValue.IndexOf($marker.begin, [StringComparison]::Ordinal) -gt $rawValue.IndexOf($marker.end, [StringComparison]::Ordinal)) { throw 'Existing developer_instructions CUX markers are reversed' }
                $present += $marker
            }
        }
        if ($present.Count -ne 1) { throw 'Existing developer_instructions is not a single CUX-managed block' }
        $managedPattern = [regex]::Escape($present[0].begin) + '.*?' + [regex]::Escape($present[0].end)
        $outsideValue = [regex]::Replace($rawValue, $managedPattern, '', 1)
        if ($outsideValue.Length -eq 0) {
            $linePattern = '(?m)^[ \t]*' + $key + '[ \t]*=[ \t]*"(?:[^"\\]|\\.)*"[ \t]*(?:\r\n|\n|\r|$)'
            $normalizedHead = [regex]::Replace($head, $linePattern, '', 1)
        } else {
            $normalizedValue = [regex]::Replace($rawValue, $managedPattern, '<CUX_MANAGED>', 1)
            $normalizedHead = [regex]::Replace($head, $pattern, [Text.RegularExpressions.MatchEvaluator]{
                param($m)
                return $m.Groups['prefix'].Value + $normalizedValue + $m.Groups['suffix'].Value + $m.Groups['ending'].Value
            }, 1)
        }
    }
    $normalized = $normalizedHead + $tail
    $firstSection = [regex]::Match($normalized, '(?m)^[ \t]*\[')
    $headLength = if ($firstSection.Success) { $firstSection.Index } else { $normalized.Length }
    $head = $normalized.Substring(0, $headLength)
    $tail = $normalized.Substring($headLength)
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

function Get-CuxStrictUtf8Text([string]$Path) {
    $encoding = [Text.UTF8Encoding]::new($false, $true)
    return $encoding.GetString([IO.File]::ReadAllBytes($Path))
}

function Test-CuxWindowsAbsolutePath([string]$Path) {
    return $Path -match '^(?:[A-Za-z]:[\\/]|\\\\[^\\/]+[\\/][^\\/]+)'
}

function ConvertTo-CuxHookArgument([string]$Value, [switch]$Windows) {
    if ($Windows) {
        return "'" + $Value.Replace("'", "''") + "'"
    }
    return "'" + $Value.Replace("'", "'\''") + "'"
}

function Get-CuxPromptHookCommand([string]$PythonExecutable, [string]$HookPath) {
    $pythonIsWindows = Test-CuxWindowsAbsolutePath $PythonExecutable
    $hookIsWindows = Test-CuxWindowsAbsolutePath $HookPath
    if ($pythonIsWindows -ne $hookIsWindows) { throw 'Python executable and hook path use different path formats' }
    if (-not $pythonIsWindows -and (-not $PythonExecutable.StartsWith('/') -or -not $HookPath.StartsWith('/'))) {
        throw 'Python executable and hook path must be absolute'
    }
    $pythonArgument = ConvertTo-CuxHookArgument $PythonExecutable -Windows:$pythonIsWindows
    $hookArgument = ConvertTo-CuxHookArgument $HookPath -Windows:$pythonIsWindows
    if ($pythonIsWindows) { return '& ' + $pythonArgument + ' -I -B ' + $hookArgument }
    return $pythonArgument + ' -I -B ' + $hookArgument
}

function Get-CuxPythonVersion([string]$PythonExecutable) {
    if (-not (Test-Path -LiteralPath $PythonExecutable -PathType Leaf)) { throw "Python executable is missing: $PythonExecutable" }
    $versionText = & $PythonExecutable -I -B -c "import sys; print('%d.%d' % (sys.version_info[0], sys.version_info[1]))" 2>$null
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0 -or [string]$versionText -notmatch '^\s*(\d+)\.(\d+)\s*$') {
        throw "Python executable did not report a version: $PythonExecutable"
    }
    $major = [int]$Matches[1]
    $minor = [int]$Matches[2]
    if ($major -lt 3 -or ($major -eq 3 -and $minor -lt 11)) { throw "CUX prompt hook requires Python 3.11+: $PythonExecutable" }
    return "$major.$minor"
}

function Get-CuxPromptHookPythonExecutable {
    $runningOnWindows = [Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT
    $commandName = if ($runningOnWindows) { 'python.exe' } else { 'python3' }
    $commands = @(Get-Command -Name $commandName -CommandType Application -ErrorAction SilentlyContinue)
    foreach ($command in $commands) {
        $candidate = [string]$command.Source
        if (-not $candidate -or -not [IO.Path]::IsPathRooted($candidate)) { continue }
        $candidate = [IO.Path]::GetFullPath($candidate)
        try { $null = Get-CuxPythonVersion $candidate; return $candidate } catch { continue }
    }
    throw "A usable absolute $commandName for Python 3.11+ was not found on PATH"
}

function ConvertFrom-CuxHookArgument([string]$Value, [switch]$Windows) {
    if ($Windows) {
        if (-not ($Value.StartsWith("'") -and $Value.EndsWith("'") -and $Value.Length -ge 2)) { throw 'Windows hook command argument is not single-quoted for PowerShell' }
        $inner = $Value.Substring(1, $Value.Length - 2)
        if ([regex]::IsMatch($inner, "(?<!')'(?!')")) { throw 'Windows hook command contains an invalid PowerShell quote escape' }
        return $inner.Replace("''", "'")
    }
    if (-not ($Value.StartsWith("'") -and $Value.EndsWith("'") -and $Value.Length -ge 2)) {
        throw 'POSIX hook command argument is not shell-quoted'
    }
    $inner = $Value.Substring(1, $Value.Length - 2)
    return $inner.Replace("'\''", "'")
}

function Get-CuxPromptHookInterpreter([string]$Command, [string]$HookPath) {
    $windows = Test-CuxWindowsAbsolutePath $HookPath
    $hookArgument = ConvertTo-CuxHookArgument $HookPath -Windows:$windows
    $suffix = ' -I -B ' + $hookArgument
    $comparison = if ($windows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    $prefix = if ($windows) { '& ' } else { '' }
    if (-not $Command.StartsWith($prefix, $comparison) -or -not $Command.EndsWith($suffix, $comparison)) { throw 'Prompt hook command does not target the managed script with -I -B' }
    $pythonArgument = $Command.Substring($prefix.Length, $Command.Length - $prefix.Length - $suffix.Length)
    $pythonPath = ConvertFrom-CuxHookArgument $pythonArgument -Windows:$windows
    if ($windows) {
        if (-not (Test-CuxWindowsAbsolutePath $pythonPath)) { throw 'Prompt hook Python path is not absolute' }
    } elseif (-not $pythonPath.StartsWith('/')) { throw 'Prompt hook Python path is not absolute' }
    return $pythonPath
}

function Set-CuxPreToolHook([Collections.IDictionary]$Hooks, [string]$CodexHome, [string]$PythonExecutable, [switch]$Verify) {
    $hookPath = if (Test-CuxWindowsAbsolutePath $CodexHome) {
        [IO.Path]::Combine($CodexHome, 'cux-v3', 'tools', 'cux_zones_pretool_hook.py').Replace('/','\')
    } else {
        [IO.Path]::GetFullPath((Join-Path $CodexHome 'cux-v3/tools/cux_zones_pretool_hook.py'))
    }
    if ($Verify -and -not (Test-Path -LiteralPath $hookPath -PathType Leaf)) { throw 'Installed CUX PreToolUse script is missing' }
    $baseCommand = Get-CuxPromptHookCommand $PythonExecutable $hookPath
    $command = $baseCommand + ' --auto-mode'
    if (-not $Hooks.Contains('PreToolUse')) { $Hooks['PreToolUse'] = @() }
    $groups = $Hooks['PreToolUse']
    if ($groups -isnot [Collections.IList] -or $groups -is [string]) { throw 'PreToolUse must be an array' }
    $matches = 0
    $keptGroups = [Collections.Generic.List[object]]::new()
    foreach ($group in $groups) {
        if ($group -isnot [Collections.IDictionary]) { throw 'PreToolUse group must be an object' }
        if (-not $group.Contains('hooks')) { $keptGroups.Add($group); continue }
        if ($group['hooks'] -isnot [Collections.IList] -or $group['hooks'] -is [string]) { throw 'PreToolUse handlers must be an array' }
        $keptHandlers = [Collections.Generic.List[object]]::new()
        foreach ($handler in $group['hooks']) {
            if ($handler -isnot [Collections.IDictionary]) { throw 'PreToolUse handler must be an object' }
            if ($handler['command'] -isnot [string] -or $handler['command'].IndexOf('cux_zones_pretool_hook.py', [StringComparison]::OrdinalIgnoreCase) -lt 0) { $keptHandlers.Add($handler); continue }
            $legacyEnforce = $handler['command'] -ceq ($baseCommand + ' --mode enforce')
            $validCommand = $handler['command'] -ceq $command -or $legacyEnforce -or $handler['command'] -ceq ($baseCommand + ' --mode warn')
            $failure = if ($legacyEnforce) { 'block' } else { 'continue' }
            if (@($group.Keys | Where-Object { $_ -cne 'matcher' -and $_ -cne 'hooks' }).Count -ne 0 -or
                ($group.Contains('matcher') -and $group['matcher'] -cne '*') -or $handler.Count -ne 5 -or
                $handler['type'] -cne 'command' -or -not $validCommand -or ($Verify -and $handler['command'] -cne $command) -or
                ($handler['timeout'] -isnot [int] -and $handler['timeout'] -isnot [long]) -or $handler['timeout'] -ne 30 -or
                $handler['async'] -isnot [bool] -or $handler['async'] -ne $false -or $handler['onFailure'] -cne $failure) {
                throw 'CUX PreToolUse hook configuration drift'
            }
            $matches++
        }
        if ($keptHandlers.Count -gt 0 -or $group['hooks'].Count -eq 0) {
            $group['hooks'] = @($keptHandlers.ToArray())
            $keptGroups.Add($group)
        }
    }
    if ($Verify -and $matches -ne 1) { throw 'Exactly one CUX PreToolUse hook is required' }
    if (-not $Verify) {
        $keptGroups.Add([ordered]@{matcher='*';hooks=@([ordered]@{type='command';command=$command;timeout=30;async=$false;onFailure='continue'})})
        $Hooks['PreToolUse'] = @($keptGroups.ToArray())
    }
}

function Get-CuxPatchedHooks([AllowNull()][object]$Current, [string]$CodexHome, [string]$PythonExecutable) {
    if ($null -eq $Current) {
        $document = [ordered]@{}
    } else {
        if ($Current -isnot [string]) { throw 'Existing hooks.json content must be text' }
        try { $document = ConvertFrom-Json -InputObject ([string]$Current) -AsHashtable -ErrorAction Stop }
        catch { throw 'CODEX_HOME/hooks.json is invalid UTF-8 JSON' }
    }
    if ($document -isnot [Collections.IDictionary]) { throw 'hooks.json root must be an object' }
    if (-not $document.Contains('hooks')) { $document['hooks'] = [ordered]@{} }
    $hooks = $document['hooks']
    if ($hooks -isnot [Collections.IDictionary]) { throw 'hooks.json hooks property must be an object' }
    if (-not $hooks.Contains('UserPromptSubmit')) { $hooks['UserPromptSubmit'] = @() }
    $eventGroups = $hooks['UserPromptSubmit']
    if ($eventGroups -isnot [Collections.IList] -or $eventGroups -is [string]) { throw 'hooks.json UserPromptSubmit property must be an array' }

    $hookPath = if (Test-CuxWindowsAbsolutePath $CodexHome) {
        [IO.Path]::Combine($CodexHome, 'cux-v3', 'tools', 'cux_prompt_hook.py').Replace('/','\')
    } else {
        [IO.Path]::GetFullPath((Join-Path (Join-Path $CodexHome 'cux-v3') 'tools/cux_prompt_hook.py'))
    }
    $command = Get-CuxPromptHookCommand $PythonExecutable $hookPath
    $normalizedTarget = if (Test-CuxWindowsAbsolutePath $hookPath) { $hookPath.Replace('/','\') } else { $hookPath }
    $normalizedHookArgument = ConvertTo-CuxHookArgument $hookPath -Windows:(Test-CuxWindowsAbsolutePath $hookPath)
    if (Test-CuxWindowsAbsolutePath $hookPath) { $normalizedHookArgument = $normalizedHookArgument.Replace('/','\') }
    $comparison = if (Test-CuxWindowsAbsolutePath $hookPath) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    $hookMatches = [Collections.Generic.List[object]]::new()

    foreach ($group in $eventGroups) {
        if ($group -isnot [Collections.IDictionary]) { throw 'UserPromptSubmit hook group must be an object' }
        if (-not $group.Contains('hooks')) { continue }
        $handlers = $group['hooks']
        if ($handlers -isnot [Collections.IList] -or $handlers -is [string]) { throw 'UserPromptSubmit hook group hooks property must be an array' }
        foreach ($handler in $handlers) {
            if ($handler -isnot [Collections.IDictionary]) { throw 'UserPromptSubmit hook handler must be an object' }
            $handlerCommand = $handler['command']
            if ($handlerCommand -isnot [string]) { continue }
            $normalizedCommand = if ($comparison -eq [StringComparison]::OrdinalIgnoreCase) { $handlerCommand.Replace('/','\') } else { $handlerCommand }
            if ($normalizedCommand.IndexOf($normalizedTarget, $comparison) -lt 0 -and $normalizedCommand.IndexOf($normalizedHookArgument, $comparison) -lt 0) { continue }
            if ([string]$handler['type'] -cne 'command') { throw 'CUX prompt hook path conflicts with a non-command handler' }
            if (-not [string]::Equals($handlerCommand, $command, $comparison)) { throw 'Existing hook references the CUX script with a different command; refusing to alter it' }
            if ($group.Contains('matcher')) { throw 'Existing CUX prompt hook is inside a filtered group; refusing to alter it' }
            if ([int]$handler['timeout'] -ne 30 -or [string]$handler['statusMessage'] -cne 'CUX rotation' -or $handler['async'] -eq $true -or $handler.Contains('commandWindows')) {
                throw 'Existing hook references the CUX script with conflicting settings'
            }
            $hookMatches.Add([pscustomobject]@{ Group=$group; Handler=$handler })
        }
    }
    if ($hookMatches.Count -gt 1) { throw 'Multiple UserPromptSubmit hooks already target the managed CUX script' }

    $handler = [ordered]@{type='command';command=$command;timeout=30;statusMessage='CUX rotation'}
    if ($hookMatches.Count -eq 0) {
        $groups = [Collections.Generic.List[object]]::new()
        foreach ($group in $eventGroups) { $groups.Add($group) }
        $groups.Add([ordered]@{hooks=@($handler)})
        $hooks['UserPromptSubmit'] = @($groups.ToArray())
    }
    Set-CuxPreToolHook $hooks $CodexHome $PythonExecutable
    return ((ConvertTo-Json -InputObject $document -Depth 100) + "`n")
}

function Assert-CuxPromptHookInstalled([string]$HooksPath, [string]$CodexHome) {
    if (-not (Test-Path -LiteralPath $HooksPath -PathType Leaf)) { throw 'CODEX_HOME/hooks.json is missing' }
    try { $document = ConvertFrom-Json -InputObject (Get-CuxStrictUtf8Text $HooksPath) -AsHashtable -ErrorAction Stop }
    catch { throw 'CODEX_HOME/hooks.json is invalid UTF-8 JSON' }
    if ($document -isnot [Collections.IDictionary] -or $document['hooks'] -isnot [Collections.IDictionary]) { throw 'hooks.json root or hooks property is invalid' }
    $hookConfig = $document['hooks']
    $groups = $hookConfig['UserPromptSubmit']
    if ($groups -isnot [Collections.IList] -or $groups -is [string]) { throw 'UserPromptSubmit hook array is missing or invalid' }
    $hookPath = [IO.Path]::GetFullPath((Join-Path (Join-Path $CodexHome 'cux-v3') 'tools/cux_prompt_hook.py'))
    if (-not (Test-Path -LiteralPath $hookPath -PathType Leaf)) { throw 'Installed CUX prompt hook script is missing' }
    $normalizedTarget = if (Test-CuxWindowsAbsolutePath $hookPath) { $hookPath.Replace('/','\') } else { $hookPath }
    $normalizedHookArgument = ConvertTo-CuxHookArgument $hookPath -Windows:(Test-CuxWindowsAbsolutePath $hookPath)
    if (Test-CuxWindowsAbsolutePath $hookPath) { $normalizedHookArgument = $normalizedHookArgument.Replace('/','\') }
    $comparison = if (Test-CuxWindowsAbsolutePath $hookPath) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    $hookMatches = [Collections.Generic.List[object]]::new()
    foreach ($group in $groups) {
        if ($group -isnot [Collections.IDictionary]) { throw 'UserPromptSubmit hook group must be an object' }
        if (-not $group.Contains('hooks')) { continue }
        $handlers = $group['hooks']
        if ($handlers -isnot [Collections.IList] -or $handlers -is [string]) { throw 'UserPromptSubmit hook group hooks property is invalid' }
        foreach ($handler in $handlers) {
            if ($handler -isnot [Collections.IDictionary]) { throw 'UserPromptSubmit hook handler must be an object' }
            if ($handler['command'] -isnot [string]) { continue }
            $normalizedCommand = if ($comparison -eq [StringComparison]::OrdinalIgnoreCase) { $handler['command'].Replace('/','\') } else { $handler['command'] }
            if ($normalizedCommand.IndexOf($normalizedTarget, $comparison) -ge 0 -or $normalizedCommand.IndexOf($normalizedHookArgument, $comparison) -ge 0) {
                if ($group.Contains('matcher')) { throw 'CUX prompt hook is inside a filtered UserPromptSubmit group' }
                $hookMatches.Add($handler)
            }
        }
    }
    if ($hookMatches.Count -ne 1) { throw 'Exactly one unfiltered CUX UserPromptSubmit hook is required' }
    $handler = $hookMatches[0]
    if ([string]$handler['type'] -cne 'command' -or [int]$handler['timeout'] -ne 30 -or [string]$handler['statusMessage'] -cne 'CUX rotation' -or $handler['async'] -eq $true -or $handler.Contains('commandWindows')) {
        throw 'CUX UserPromptSubmit hook settings are invalid'
    }
    $pythonPath = Get-CuxPromptHookInterpreter ([string]$handler['command']) $hookPath
    $null = Get-CuxPythonVersion $pythonPath
    $expectedCommand = Get-CuxPromptHookCommand $pythonPath $hookPath
    if ([string]$handler['command'] -cne $expectedCommand) { throw 'CUX UserPromptSubmit hook command is not canonical' }
    Set-CuxPreToolHook $hookConfig $CodexHome $pythonPath -Verify
    return $true
}

function Get-CuxConfigOutputHash([string]$Path, [string]$Current, [string]$After) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ([string]::Equals($Current, $After, [StringComparison]::Ordinal)) { return Get-CuxBytesSha256 $bytes }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 239 -and $bytes[1] -eq 187 -and $bytes[2] -eq 191) {
        $After = [char]0xfeff + $After
    }
    return Get-CuxTextSha256 $After
}

function Invoke-CuxInstallTransaction([string]$Action, [string]$HomePath, [Collections.IDictionary]$Request) {
    $python = Get-CuxPromptHookPythonExecutable
    $bridge = Join-Path (Split-Path -Parent $PSScriptRoot) 'cux-v3/tools/cux_artifacts_install.py'
    $Request.action = $Action
    $Request.home = $HomePath
    $Request.retired = @(Get-CuxRetiredAssetRelativePaths)
    $OutputEncoding = [Text.UTF8Encoding]::new($false)
    $response = (ConvertTo-Json -InputObject $Request -Depth 20 -Compress) | & $python -I -B $bridge
    $code = $LASTEXITCODE
    if (-not $response) { throw "Installation transaction failed ($Action)" }
    $result = $response | ConvertFrom-Json
    if ($code -ne 0) { throw "Installation transaction failed ($Action): $($result.error)" }
    return $result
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

function Invoke-CuxRoutingStore([ValidateSet('read','record','review')][string]$Operation, [object]$Request) {
    $python = Get-CuxPromptHookPythonExecutable
    $bridge = Join-Path (Split-Path -Parent $PSScriptRoot) 'cux-v3/tools/cux_artifacts_routing.py'
    $inputJson = $Request | ConvertTo-Json -Compress -Depth 20
    $response = $inputJson | & $python -I -B $bridge $Operation
    if ($LASTEXITCODE -ne 0) { throw "Project routing storage failed: $Operation" }
    return ($response | ConvertFrom-Json)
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
        if ($relative -match '(^|/)(\.cux|\.git)(/|$)') { throw "Service path is not a portable manifest entry: $relative" }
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
    $pending = [Collections.Generic.Stack[string]]::new()
    $pending.Push([IO.Path]::GetFullPath($ProjectRoot))
    $files = @()
    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        Assert-CuxNoReparse $directory
        foreach ($item in Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop) {
            Assert-CuxNoReparse $item.FullName
            if ($item.Name -eq '.git') { continue }
            if ($item.Name -eq '.cux') {
                if (-not $item.PSIsContainer) { throw "Service path is not a directory: $($item.FullName)" }
                continue
            }
            if ($item.PSIsContainer) {
                $pending.Push($item.FullName)
            } else { $files += $item }
        }
    }
    foreach ($item in $files | Sort-Object FullName) {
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

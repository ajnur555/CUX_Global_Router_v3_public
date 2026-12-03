[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-z0-9][a-z0-9.-]{1,100}$')][string]$Model,
    [ValidateRange(30,600)][int]$TimeoutSeconds = 120
)

$ErrorActionPreference = 'Stop'
$codexHome = if ($env:CODEX_HOME) { [IO.Path]::GetFullPath($env:CODEX_HOME) } else { Join-Path ([Environment]::GetFolderPath('UserProfile')) '.codex' }
$schedulerModule = Join-Path $codexHome 'cux-v3\tools\Cux.ProviderScheduler.psm1'
if (-not (Test-Path -LiteralPath $schedulerModule -PathType Leaf)) { throw 'CUX provider scheduler is required before Antigravity smoke.' }
Import-Module $schedulerModule -Force
$quotaHold = Get-CuxProviderHold -Provider antigravity
if ($quotaHold.active) { throw "paused_provider_quota antigravity resume_after_utc=$($quotaHold.resume_after_utc)" }
$command = Get-Command 'agy' -ErrorAction SilentlyContinue
$agyPath = if ($null -ne $command) { $command.Source } else { Join-Path $env:LOCALAPPDATA 'agy\bin\agy.exe' }
if (-not (Test-Path -LiteralPath $agyPath -PathType Leaf)) {
    throw 'Official Antigravity CLI was not found. Restart PowerShell/Codex after installation or verify %LOCALAPPDATA%\agy\bin\agy.exe.'
}

$catalogEffort = if ($Model -match '-(low|medium|high)$') { $Matches[1] } else { $null }
$tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd([char[]]@('\','/'))
$smokeName = 'agy-codex-smoke-' + [Guid]::NewGuid().ToString('N')
$smokeDirectory = [IO.Path]::GetFullPath((Join-Path $tempRoot $smokeName))
$smokeParent = [IO.Directory]::GetParent($smokeDirectory).FullName.TrimEnd([char[]]@('\','/'))
if (-not $smokeParent.Equals($tempRoot, [StringComparison]::OrdinalIgnoreCase) -or $smokeName -notmatch '^agy-codex-smoke-[0-9a-f]{32}$') {
    throw 'Refusing to create an unvalidated Antigravity smoke directory.'
}

$proxyNames = @('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','http_proxy','https_proxy','all_proxy')
$savedProxy = @{}
$created = $false
function Invoke-HiddenAgy {
    param(
        [Parameter(Mandatory=$true)][string]$Executable,
        [Parameter(Mandatory=$true)][string[]]$ArgumentList,
        [Parameter(Mandatory=$true)][string]$WorkingDirectory
    )

    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $Executable
    foreach ($argument in $ArgumentList) { [void]$psi.ArgumentList.Add([string]$argument) }
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $psi
    try {
        if (-not $process.Start()) { throw 'Antigravity hidden process start failed.' }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        [pscustomobject]@{
            ExitCode = $process.ExitCode
            Output = @((@($stdout -split "`r?`n") + @($stderr -split "`r?`n")) | Where-Object { $null -ne $_ })
        }
    } finally {
        try { $process.StandardOutput.Dispose() } catch { }
        try { $process.StandardError.Dispose() } catch { }
        $process.Dispose()
    }
}

function Get-RedactedDiagnosticTail {
    param([object[]]$Lines, [int]$MaximumCharacters = 2000)
    $text = (($Lines | ForEach-Object { [string]$_ }) -join "`n").Trim()
    if ([string]::IsNullOrWhiteSpace($text)) { return '' }
    foreach ($pattern in @(
        '(?im)(authorization\s*[:=]\s*(?:bearer\s+)?)[^\s,;]+',
        '(?im)((?:api[_-]?key|token|secret|password|cookie|session|conversation[_-]?id)\s*[:=]\s*)[^\s,;]+',
        '(?im)("(?:api[_-]?key|token|secret|password|cookie|session|conversation[_-]?id)"\s*:\s*")[^"]*',
        '(?i)AIza[0-9A-Za-z_-]{20,}',
        '(?i)sk-[0-9A-Za-z_-]{16,}'
    )) {
        $text = [regex]::Replace($text, $pattern, '${1}[REDACTED]')
    }
    if ($text.Length -gt $MaximumCharacters) { $text = $text.Substring($text.Length - $MaximumCharacters) }
    $text
}
try {
    foreach ($name in $proxyNames) {
        $value = [Environment]::GetEnvironmentVariable($name, 'Process')
        $savedProxy[$name] = $value
        if ($value -match '^(?i:https?://)?127\.0\.0\.1:9/?$') {
            [Environment]::SetEnvironmentVariable($name, $null, 'Process')
        }
    }

    New-Item -ItemType Directory -Path $smokeDirectory -ErrorAction Stop | Out-Null
    $created = $true
    $logPath = Join-Path $smokeDirectory 'agy-diagnostic.log'

    $versionProcess = Invoke-HiddenAgy -Executable $agyPath -ArgumentList @('--version') -WorkingDirectory $smokeDirectory
    $versionOutput = @($versionProcess.Output)
    if ($versionProcess.ExitCode -ne 0) { throw 'Antigravity version check failed.' }

    $modelsProcess = Invoke-HiddenAgy -Executable $agyPath -ArgumentList @('models') -WorkingDirectory $smokeDirectory
    $modelsOutput = @($modelsProcess.Output)
    $modelsExitCode = $modelsProcess.ExitCode
    if ($modelsExitCode -ne 0) {
        $catalogTail = Get-RedactedDiagnosticTail -Lines $modelsOutput
        throw "Antigravity model catalog check failed. If normal PowerShell works, rerun this read-only helper with scoped host approval; do not disable Codex protection globally. Diagnostic: $catalogTail"
    }
    $catalogText = (($modelsOutput | ForEach-Object { [string]$_ }) -join "`n")
    if ($catalogText -notmatch ('(?im)(^|\s)' + [regex]::Escape($Model) + '(\s|$)')) {
        throw "Requested model '$Model' is absent from the fresh Antigravity catalog."
    }

    $arguments = @(
        '--print', 'Reply with exactly: CONNECTION_OK',
        '--output-format', 'json',
        '--print-timeout', ('{0}s' -f $TimeoutSeconds),
        '--sandbox',
        '--add-dir', $smokeDirectory,
        '--mode', 'plan',
        '--disable-slash-commands',
        '--log-file', $logPath,
        '--model', $Model
    )
    if ($null -ne $catalogEffort) { $arguments += @('--effort', $catalogEffort) }

    $smokeProcess = Invoke-HiddenAgy -Executable $agyPath -ArgumentList $arguments -WorkingDirectory $smokeDirectory
    $smokeOutput = @($smokeProcess.Output)
    $smokeExitCode = $smokeProcess.ExitCode
    if ($smokeExitCode -ne 0) {
        $smokeTail = Get-RedactedDiagnosticTail -Lines $smokeOutput
        throw "Antigravity headless smoke failed with exit code $smokeExitCode. Diagnostic: $smokeTail"
    }

    $parsed = $null
    for ($index = $smokeOutput.Count - 1; $index -ge 0; $index--) {
        $candidate = ([string]$smokeOutput[$index]).Trim()
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        try {
            $parsed = $candidate | ConvertFrom-Json -ErrorAction Stop
            break
        } catch { }
    }
    if ($null -eq $parsed) { throw 'Antigravity headless smoke returned no valid JSON line.' }
    if ([string]$parsed.status -notmatch '^(?i:success|completed|ok)$') { throw 'Antigravity headless smoke returned an unsuccessful status.' }
    $normalizedResponse = ([string]$parsed.response).Trim()
    if ($normalizedResponse -ne 'CONNECTION_OK') {
        $responseTail = Get-RedactedDiagnosticTail -Lines @([string]$parsed.response) -MaximumCharacters 500
        throw "Antigravity headless smoke did not return the expected response after whitespace normalization. Diagnostic: $responseTail"
    }

    [ordered]@{
        status = 'PASS'
        executable = $agyPath
        version = (($versionOutput | ForEach-Object { [string]$_ }) -join ' ').Trim()
        catalog_status = 'PASS'
        model = $Model
        effort = if ($null -ne $catalogEffort) { $catalogEffort } else { 'provider_default' }
        smoke_status = 'PASS'
        response = $normalizedResponse
        temporary_artifacts_removed = $true
    } | ConvertTo-Json -Depth 4
} finally {
    foreach ($name in $proxyNames) {
        [Environment]::SetEnvironmentVariable($name, $savedProxy[$name], 'Process')
    }
    if ($created -and (Test-Path -LiteralPath $smokeDirectory)) {
        $verifiedPath = [IO.Path]::GetFullPath($smokeDirectory)
        $verifiedParent = [IO.Directory]::GetParent($verifiedPath).FullName.TrimEnd([char[]]@('\','/'))
        if (-not $verifiedParent.Equals($tempRoot, [StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($verifiedPath) -notmatch '^agy-codex-smoke-[0-9a-f]{32}$') {
            throw 'Refusing to remove an unvalidated Antigravity smoke directory.'
        }
        Remove-Item -LiteralPath $verifiedPath -Recurse -Force
    }
}

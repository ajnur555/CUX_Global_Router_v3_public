[CmdletBinding()]
param(
    [string]$TargetCodexHome = $(if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $env:USERPROFILE '.codex' })
)

$ErrorActionPreference = 'Stop'
$kitRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$template = Join-Path $kitRoot 'templates\AGENTS.manual-only.md'
$projectOverride = Join-Path $kitRoot 'AGENTS.override.md'
$codexHome = [IO.Path]::GetFullPath($TargetCodexHome)
$root = [IO.Path]::GetPathRoot($codexHome)
if ($codexHome.TrimEnd('\') -eq $root.TrimEnd('\')) { throw 'Refusing a filesystem root as CODEX_HOME' }
if (-not (Test-Path -LiteralPath $codexHome -PathType Container)) { throw 'CODEX_HOME does not exist' }
if (-not (Test-Path -LiteralPath $template -PathType Leaf)) { throw 'Manual-mode template is missing' }

$templateText = [IO.File]::ReadAllText($template)
$marker = '{{CUX_KIT_ROOT}}'
if ($templateText.IndexOf($marker) -lt 0 -or $templateText.IndexOf($marker) -ne $templateText.LastIndexOf($marker)) {
    throw 'Template must contain exactly one kit-root placeholder'
}
$overrideText = $templateText.Replace($marker, $kitRoot)
$cleanupMarker = "`n## Ресурсы: закрыть за собой"
$cleanupIndex = $templateText.IndexOf($cleanupMarker, [StringComparison]::Ordinal)
$legacyOverrideText = if ($cleanupIndex -ge 0) { $templateText.Substring(0, $cleanupIndex).Replace($marker, $kitRoot) } else { $null }
$overrideBytes = [Text.UTF8Encoding]::new($false).GetBytes($overrideText)
$sha256 = [Security.Cryptography.SHA256]::Create()
try { $overrideHash = [BitConverter]::ToString($sha256.ComputeHash($overrideBytes)).Replace('-', '') }
finally { $sha256.Dispose() }
$targets = @($projectOverride, (Join-Path $codexHome 'AGENTS.override.md'))
# Exact portable templates from a4215c1/49356c7; never accept customized cleanup text.
$cleanupTemplateHashes = @('FC4C4AB459A2CF6B876AD3033ED49C784E0495AC4B0963C38BFFAEC7DA54CD76', '582758CF0FDC0965B0715F9D900C54D38170FB03DE6F3DA5670ED525E072D6A9')
foreach ($target in $targets) {
    if (Test-Path -LiteralPath $target) {
        $currentText = [IO.File]::ReadAllText($target)
        $normalizedBytes = [Text.UTF8Encoding]::new($false).GetBytes($currentText.Replace($kitRoot, $marker))
        $hasher = [Security.Cryptography.SHA256]::Create()
        try { $normalizedHash = [BitConverter]::ToString($hasher.ComputeHash($normalizedBytes)).Replace('-', '') }
        finally { $hasher.Dispose() }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash -ne $overrideHash -and
            ($null -eq $legacyOverrideText -or -not [string]::Equals($currentText, $legacyOverrideText, [StringComparison]::Ordinal)) -and
            $cleanupTemplateHashes -notcontains $normalizedHash) {
            throw "Existing override differs; review it manually: $target"
        }
    }
}

$skillsRoot = [IO.Path]::GetFullPath((Join-Path $codexHome 'skills'))
$disabledRoot = [IO.Path]::GetFullPath((Join-Path $codexHome 'disabled-skills\cux-manual-only'))
if (-not $skillsRoot.StartsWith($codexHome + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Invalid skills root' }
if (-not $disabledRoot.StartsWith($codexHome + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Invalid disabled root' }
$skillNames = @('antigravity-route', 'gemini-routing')
foreach ($name in $skillNames) {
    $source = [IO.Path]::GetFullPath((Join-Path $skillsRoot $name))
    $destination = [IO.Path]::GetFullPath((Join-Path $disabledRoot $name))
    if (-not $source.StartsWith($skillsRoot + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Invalid skill source' }
    if (-not $destination.StartsWith($disabledRoot + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Invalid skill destination' }
    if ((Test-Path -LiteralPath $source) -and (Test-Path -LiteralPath $destination)) {
        throw "Both active and disabled copies exist: $name"
    }
}

$backupRoot = Join-Path $codexHome ('backups\cux-manual-only-' + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$null = New-Item -ItemType Directory -Path $backupRoot
$globalAgents = Join-Path $codexHome 'AGENTS.md'
if (Test-Path -LiteralPath $globalAgents -PathType Leaf) {
    Copy-Item -LiteralPath $globalAgents -Destination (Join-Path $backupRoot 'AGENTS.before.md')
}
for ($targetIndex = 0; $targetIndex -lt $targets.Count; $targetIndex++) {
    $target = $targets[$targetIndex]
    if (Test-Path -LiteralPath $target -PathType Leaf) {
        Copy-Item -LiteralPath $target -Destination (Join-Path $backupRoot ("override-$targetIndex.before.md"))
    }
    if (-not (Test-Path -LiteralPath $target) -or (Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash -ne $overrideHash) {
        [IO.File]::WriteAllBytes($target, $overrideBytes)
    }
    if ((Get-FileHash -Algorithm SHA256 -LiteralPath $target).Hash -ne $overrideHash) {
        throw "Override readback failed: $target"
    }
}

$null = New-Item -ItemType Directory -Force -Path $disabledRoot
foreach ($name in $skillNames) {
    $source = Join-Path $skillsRoot $name
    $destination = Join-Path $disabledRoot $name
    if (Test-Path -LiteralPath $source -PathType Container) {
        Move-Item -LiteralPath $source -Destination $destination
        if ((Test-Path -LiteralPath $source) -or -not (Test-Path -LiteralPath $destination -PathType Container)) {
            throw "Skill move readback failed: $name"
        }
    }
}

[pscustomobject]@{
    status = 'manual_only'
    codex_home = $codexHome
    override_sha256 = $overrideHash
    disabled_skills = $skillNames
    backup = $backupRoot
    restart_required = $true
}

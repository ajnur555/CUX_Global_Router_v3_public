[CmdletBinding()]
param(
    [string]$TargetCodexHome = $(if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $env:USERPROFILE '.codex' })
)

. (Join-Path $PSScriptRoot 'Cux.Common.ps1')
$null = Test-CuxPortableManifest ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..')))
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
$before = @{}
foreach ($target in $targets) {
    Assert-CuxNoReparse $target
    $before[$target] = Get-CuxSha256 $target
    if (Test-Path -LiteralPath $target) {
        $currentText = [IO.File]::ReadAllText($target)
        $normalizedBytes = [Text.UTF8Encoding]::new($false).GetBytes($currentText.Replace($kitRoot, $marker))
        $hasher = [Security.Cryptography.SHA256]::Create()
        try { $normalizedHash = [BitConverter]::ToString($hasher.ComputeHash($normalizedBytes)).Replace('-', '') }
        finally { $hasher.Dispose() }
        if ($before[$target] -ne $overrideHash -and
            ($null -eq $legacyOverrideText -or -not [string]::Equals($currentText, $legacyOverrideText, [StringComparison]::Ordinal)) -and
            $cleanupTemplateHashes -notcontains $normalizedHash) {
            throw "Existing override differs; review it manually: $target"
        }
    }
}
if (-not $IsWindows) { throw 'Manual mode is Windows-only' }

Invoke-CuxInstallTransaction 'manual' $codexHome @{
    before=$before; template=$overrideText; sha256=$overrideHash.ToLowerInvariant()
}

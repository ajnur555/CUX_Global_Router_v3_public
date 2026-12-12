[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$kitRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$scriptPath = Join-Path $kitRoot 'scripts\set-cux-manual-mode.ps1'
$template = [IO.File]::ReadAllText((Join-Path $kitRoot 'templates\AGENTS.manual-only.md'))
$section = "`n## Ресурсы: закрыть за собой"
$index = $template.IndexOf($section, [StringComparison]::Ordinal)
if ($index -lt 0) { throw 'Missing global cleanup section' }
$expected = $template.Replace('{{CUX_KIT_ROOT}}', $kitRoot)
$legacy = $template.Substring(0, $index).Replace('{{CUX_KIT_ROOT}}', $kitRoot)
$policy = [IO.File]::ReadAllText((Join-Path $kitRoot 'cux-v3\policies\PROCESS_LIFECYCLE.md'))
foreach ($invariant in @('PID + время старта', 'try/finally', 'thread/unsubscribe', 'reconciliation/readback', 'cleanup: stopped', 'MCP тоже закрывается', 'enabled=false', 'не архивируй/удаляй пользовательские задачи')) {
    if (-not $policy.Contains($invariant)) { throw "Missing lifecycle invariant: $invariant" }
}
if (-not ([IO.File]::ReadAllText((Join-Path $kitRoot 'AGENTS.md'))).Contains('PROCESS_LIFECYCLE.md')) { throw 'CUX entry point does not reference lifecycle policy' }
if ((Get-Item -LiteralPath (Join-Path $kitRoot 'AGENTS.md')).Length -ge 32768) { throw 'CUX AGENTS exceeds 32 KiB' }
$separator = [IO.Path]::DirectorySeparatorChar
$tempParent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd($separator)
$testRoot = Join-Path $tempParent ('cux-lifecycle-test-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $testRoot
$utf8 = [Text.UTF8Encoding]::new($false)
try {
    $target = Join-Path $testRoot 'AGENTS.override.md'
    $custom = $legacy + "`nCustom user rule must be preserved.`n"
    [IO.File]::WriteAllText($target, $custom, $utf8)
    $rejected = $false
    try { $null = & $scriptPath -TargetCodexHome $testRoot } catch {
        if ($_.Exception.Message -notmatch 'Existing override differs') { throw }
        $rejected = $true
    }
    if (-not $rejected -or [IO.File]::ReadAllText($target) -cne $custom) { throw 'Customized override was not preserved' }
    if (-not $IsWindows) {
        [IO.File]::WriteAllText($target, $legacy, $utf8)
        $legacyBytes = [Convert]::ToBase64String([IO.File]::ReadAllBytes($target))
        $projectOverride = Join-Path $kitRoot 'AGENTS.override.md'
        $projectExisted = Test-Path -LiteralPath $projectOverride
        $projectHash = if ($projectExisted) { (Get-FileHash -LiteralPath $projectOverride -Algorithm SHA256).Hash } else { $null }
        $rejected = $false
        try { $null = & $scriptPath -TargetCodexHome $testRoot } catch {
            if ($_.Exception.Message -cne 'Invalid skills root') { throw }
            $rejected = $true
        }
        if (-not $rejected -or [Convert]::ToBase64String([IO.File]::ReadAllBytes($target)) -cne $legacyBytes) { throw 'POSIX refusal changed legacy override' }
        foreach ($name in @('backups', 'skills', 'disabled-skills')) {
            if (Test-Path -LiteralPath (Join-Path $testRoot $name)) { throw "POSIX refusal created $name" }
        }
        if ((Test-Path -LiteralPath $projectOverride) -ne $projectExisted -or
            ($projectExisted -and (Get-FileHash -LiteralPath $projectOverride -Algorithm SHA256).Hash -cne $projectHash)) { throw 'POSIX refusal changed project override' }
        [pscustomobject]@{status='PASS'; checks=@('lifecycle_invariants','custom_override_preserved','posix_refusal_no_mutation')}
        return
    }
    $cleanupV1 = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'fixtures\manual-cleanup-v1.md')).Replace('{{CUX_KIT_ROOT}}', $kitRoot)
    [IO.File]::WriteAllText($target, $cleanupV1, $utf8)
    $upgraded = & $scriptPath -TargetCodexHome $testRoot
    if ([IO.File]::ReadAllText($target) -cne $expected -or [IO.File]::ReadAllText((Join-Path $upgraded.backup 'override-1.before.md')) -cne $cleanupV1) { throw 'Cleanup v1 migration or backup failed' }
    [IO.File]::WriteAllText($target, $legacy, $utf8)
    $result = & $scriptPath -TargetCodexHome $testRoot
    if ($result.status -ne 'manual_only' -or [IO.File]::ReadAllText($target) -cne $expected) { throw 'Legacy neutral override upgrade failed' }
    if ([IO.File]::ReadAllText((Join-Path $result.backup 'override-1.before.md')) -cne $legacy) { throw 'Legacy backup readback failed' }
    $repeat = & $scriptPath -TargetCodexHome $testRoot
    if ($repeat.override_sha256 -ne $result.override_sha256) { throw 'Manual installer is not idempotent' }
    Remove-Item -LiteralPath $target
    $fresh = & $scriptPath -TargetCodexHome $testRoot
    if ($fresh.status -ne 'manual_only' -or [IO.File]::ReadAllText($target) -cne $expected) { throw 'Fresh neutral override install failed' }
    [pscustomobject]@{status='PASS'; checks=@('lifecycle_invariants','agents_size','custom_override_preserved','cleanup_v1_upgrade_backup','legacy_upgrade_backup','idempotent','fresh_install')}
} finally {
    $resolved = [IO.Path]::GetFullPath($testRoot)
    if (-not $resolved.StartsWith($tempParent + $separator + 'cux-lifecycle-test-', [StringComparison]::OrdinalIgnoreCase)) { throw 'Unsafe test cleanup path' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}

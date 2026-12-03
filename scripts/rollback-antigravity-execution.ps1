[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$BackupPath,
    [switch]$Preview,
    [switch]$Apply
)

if ($Preview -eq $Apply) {
    throw 'Specify exactly one of -Preview or -Apply'
}

$tool = Join-Path (Join-Path $PSScriptRoot '..\cux-v3\tools') 'rollback-antigravity-execution.ps1'
if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) {
    $tool = Join-Path $PSScriptRoot 'rollback-antigravity-execution.ps1'
}

& (Join-Path (Join-Path $PSScriptRoot '..\cux-v3\tools') 'rollback-antigravity-execution.ps1') @PSBoundParameters

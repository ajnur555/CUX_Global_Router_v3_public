param([Parameter(Mandatory=$true)][string]$BackupPath, [switch]$Preview, [switch]$Apply)
. (Join-Path $PSScriptRoot 'Cux.Common.ps1')
if ($Preview -eq $Apply) { throw 'Specify exactly one of -Preview or -Apply' }
$backup = [IO.Path]::GetFullPath($BackupPath)
$codexHome = Get-CuxCodexHome
if (-not (Test-Path -LiteralPath $codexHome -PathType Container)) { throw 'CODEX_HOME directory missing' }
Assert-CuxNoReparse $codexHome
$null = Test-CuxPortableManifest ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..')))
$action = if ($Preview) { 'preview' } else { 'rollback' }
Invoke-CuxInstallTransaction $action $codexHome @{backup=$backup} | ConvertTo-Json -Depth 6

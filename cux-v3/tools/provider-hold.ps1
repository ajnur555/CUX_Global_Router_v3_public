[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('Status','Set','Clear')][string]$Action,
    [ValidatePattern('^[a-z0-9][a-z0-9._-]{1,80}$')][string]$Provider = 'antigravity',
    [ValidateSet('user_reported','provider_response')][string]$Source = 'user_reported',
    [string]$ResumeAfterUtc,
    [switch]$Confirmed
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Cux.ProviderScheduler.psm1') -Force

$result = switch ($Action) {
    'Status' { Get-CuxProviderHold -Provider $Provider }
    'Set' { Set-CuxProviderHold -Provider $Provider -Source $Source -ResumeAfterUtc $ResumeAfterUtc }
    'Clear' { Clear-CuxProviderHold -Provider $Provider -Confirmed:$Confirmed }
}
$result | ConvertTo-Json -Compress -Depth 4

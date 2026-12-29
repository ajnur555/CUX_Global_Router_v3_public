[CmdletBinding()]
param(
    [switch]$OldWritersStopped,
    [switch]$OldVersionDisabled,
    [switch]$LocalUnsynchronized,
    [switch]$LegacyHomesComplete
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Cux.ProviderScheduler.psm1') -Force
Confirm-CuxProviderTransition -OldWritersStopped:$OldWritersStopped -OldVersionDisabled:$OldVersionDisabled -LocalUnsynchronized:$LocalUnsynchronized -LegacyHomesComplete:$LegacyHomesComplete | ConvertTo-Json -Compress

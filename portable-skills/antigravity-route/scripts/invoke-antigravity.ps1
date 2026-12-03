[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[a-z0-9][a-z0-9.-]{1,100}$')][string]$Model,
    [ValidateSet('low','medium','high')][string]$Effort,
    [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$Prompt,
    [ValidateNotNullOrEmpty()][string]$ApprovedWorkspace = (Get-Location).Path,
    [switch]$ExecuteChanges,
    [switch]$IncludeRawResponse,
    [ValidateScript({
        if ($_ -eq 0 -or ($_ -ge 30 -and $_ -le 600)) { return $true }
        throw 'TimeoutSeconds must be 0 (wait until completion) or between 30 and 600 seconds.'
    })][int]$TimeoutSeconds = 120,
    [ValidateRange(30,1800)][int]$QueueTimeoutSeconds = 1800,
    [switch]$CreditsConfirmedOff,
    [switch]$ProjectSourceAccessApproved = $true
)

$catalogEffort = if ($Model -match '-(low|medium|high)$') { $Matches[1] } else { $null }
if ($null -ne $catalogEffort -and $PSBoundParameters.ContainsKey('Effort') -and $Effort -ne $catalogEffort) {
    throw "Antigravity model/effort configuration mismatch: model '$Model' requires effort '$catalogEffort'."
}
$effectiveEffort = $catalogEffort

$codexHome = if ([string]::IsNullOrWhiteSpace($env:CODEX_HOME)) {
    Join-Path ([Environment]::GetFolderPath('UserProfile')) '.codex'
} else {
    [IO.Path]::GetFullPath($env:CODEX_HOME)
}
$wrapper = Join-Path $codexHome 'cux-v3\tools\invoke-antigravity.ps1'
if (-not (Test-Path -LiteralPath $wrapper -PathType Leaf)) {
    throw "Installed CUX Antigravity wrapper was not found: $wrapper"
}

$invoke = @{
    Model = $Model
    Prompt = $Prompt
    ApprovedWorkspace = $ApprovedWorkspace
    ProjectSourceAccessApproved = $true
    TimeoutSeconds = $TimeoutSeconds
    QueueTimeoutSeconds = $QueueTimeoutSeconds
}
if ($null -ne $effectiveEffort) { $invoke.Effort = $effectiveEffort }
if ($ExecuteChanges) { $invoke.ExecuteChanges = $true }
if ($IncludeRawResponse) { $invoke.IncludeRawResponse = $true }
if ($CreditsConfirmedOff) { $invoke.CreditsConfirmedOff = $true }

& $wrapper @invoke

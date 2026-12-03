param(
    [Parameter(Mandatory=$true)][string]$InputPath,
    [Parameter(Mandatory=$true)][string]$OutputPath
)
. (Join-Path $PSScriptRoot 'Cux.Common.ps1')
$inputFull = [IO.Path]::GetFullPath($InputPath)
$outputFull = [IO.Path]::GetFullPath($OutputPath)
if (-not (Test-Path -LiteralPath $inputFull -PathType Leaf)) { throw 'Handoff candidate is missing' }
if ($inputFull.Equals($outputFull, [StringComparison]::OrdinalIgnoreCase)) { throw 'Sanitizer never overwrites its source' }
try { $handoff = Get-CuxUtf8Text $inputFull | ConvertFrom-Json } catch { throw 'Handoff candidate JSON is invalid' }
$required = @('schema_version','sync_eligible','task_alias','revision','from_machine_id','to_machine_id','base_class','task_flags','coordinator_profile','released','summary','decisions','evidence_aliases','open_issues','next_action','timestamp')
$allowed = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
foreach ($name in $required) { $null = $allowed.Add($name) }
foreach ($property in $handoff.PSObject.Properties) { if (-not $allowed.Contains($property.Name)) { throw "Unknown handoff field: $($property.Name)" } }
foreach ($name in $required) { if (-not $handoff.PSObject.Properties[$name]) { throw "Missing handoff field: $name" } }
if ($handoff.schema_version -ne 4 -or $handoff.sync_eligible -ne $true -or $handoff.released -ne $true) { throw 'Handoff must be released sync-eligible schema v4' }
if ([string]$handoff.task_alias -notmatch '^[a-z0-9_.-]{2,80}$' -or [int]$handoff.revision -lt 1) { throw 'Handoff identity is invalid' }
if ([string]$handoff.from_machine_id -notmatch '^[a-f0-9]{24}$' -or [string]$handoff.to_machine_id -notmatch '^[a-f0-9]{24}$') { throw 'Handoff machine identifiers are invalid' }
if ($handoff.base_class -notin @('simple','standard','complex','critical')) { throw 'Handoff base_class is invalid' }
$flags = @($handoff.task_flags)
if (@($flags | Where-Object { $_ -notin @('bulk','long','ambiguous','high_risk') }).Count -or @($flags | Sort-Object -Unique).Count -ne $flags.Count) { throw 'Handoff flags are invalid or duplicated' }
if ([string]$handoff.coordinator_profile -notin @(Get-CuxAllowedCoordinatorProfiles ([string]$handoff.base_class) $flags)) { throw 'Handoff coordinator does not match deterministic routing' }
$null = Assert-CuxResearchDecision $handoff.decisions
Assert-CuxNoSensitiveContent $handoff
Write-CuxAtomicText $outputFull (($handoff | ConvertTo-Json -Depth 10) + "`n")
[ordered]@{status='SAFE_PROJECTION_WRITTEN'; source_unchanged=$true; output=$outputFull; sha256=(Get-CuxSha256 $outputFull)} | ConvertTo-Json

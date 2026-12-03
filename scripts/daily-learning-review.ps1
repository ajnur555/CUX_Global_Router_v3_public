param([switch]$WriteReport, [switch]$Diagnostic)
. (Join-Path $PSScriptRoot 'Cux.Common.ps1')
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$codexHome = Get-CuxCodexHome
$machineId = Get-CuxMachineId $codexHome
$report = (& (Join-Path $PSScriptRoot 'routing-report.ps1') -WindowDays 365) | ConvertFrom-Json
$proposals = @()
foreach ($signatureGroup in $report.rows | Group-Object { $_.task_signature + '|' + $_.base_class + '|' + (@($_.task_flags) -join ',') }) {
    $eligible = @($signatureGroup.Group | Where-Object { $_.eligible_hint })
    if ($eligible.Count -lt 2) { continue }
    $ranked = @($eligible | Sort-Object @{Expression='objective_score';Descending=$true}, @{Expression='weighted_success_rate';Descending=$true})
    $best = $ranked[0]; $second = $ranked[1]
    $scoreDelta = [double]$best.objective_score - [double]$second.objective_score
    $successDelta = [double]$best.weighted_success_rate - [double]$second.weighted_success_rate
    if ($scoreDelta -ge 0.10 -and $successDelta -ge 0) {
        $flagsText = @($best.task_flags) -join ','
        $policyLine = "- Advisory learned preference for task_signature=$($best.task_signature), base_class=$($best.base_class), flags=[$flagsText]: prefer $($best.coordinator_profile) over $($second.coordinator_profile) only while current capability and availability checks pass."
        $proposals += [ordered]@{
            task_signature=$best.task_signature; base_class=$best.base_class; task_flags=@($best.task_flags)
            proposed_preference=$best.coordinator_profile; compared_with=$second.coordinator_profile
            comparable_examples=[ordered]@{proposed=$best.objective_examples; compared=$second.objective_examples}
            objective_score_delta=[Math]::Round($scoreDelta,4); success_delta=[Math]::Round($successDelta,4)
            objective_metrics=@('outcome','tests_passed','rework_count','regression_count','attempts')
            target_file='cux-v3/policies/ROUTING.md'
            exact_diff="--- a/cux-v3/policies/ROUTING.md`n+++ b/cux-v3/policies/ROUTING.md`n@@ advisory learned preferences @@`n+$policyLine`n"
            action='proposal_only_wait_for_explicit_user_confirmation'
        }
    }
}
$sufficientData = ([int]$report.objective_events -ge [int]$report.minimum_total_objective_events)
$status = if (-not $sufficientData) { 'INSUFFICIENT_DATA' } elseif ($proposals.Count) { 'PROPOSALS_READY' } else { 'NO_MATERIAL_CHANGE' }
$daily = [ordered]@{
    schema_version=2; generated_at=[DateTimeOffset]::UtcNow.ToString('o'); reviewer_machine_id=$machineId
    source_machine_logs=@(Get-ChildItem -LiteralPath (Join-Path $projectRoot 'shared-state\routing-events') -Filter '*.jsonl' -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
    accepted_events=$report.accepted_events; objective_events=$report.objective_events; minimum_total_objective_events=$report.minimum_total_objective_events
    minimum_comparable_examples_per_route=$report.minimum_comparable_examples_per_route; skipped_events=$report.skipped_events; malformed_events=$report.malformed_events
    proposals=@($proposals); policy_changes_applied=$false; self_modification_allowed=$false; requires_user_confirmation=$true; creates_schedule=$false; status=$status
}
$shouldWrite = $WriteReport -and ($Diagnostic -or $proposals.Count -gt 0)
if ($shouldWrite) {
    $directory = Join-Path $projectRoot 'shared-state\daily-reviews'
    if (-not (Test-Path -LiteralPath $directory)) { New-Item -ItemType Directory -Path $directory | Out-Null }
    $file = Join-Path $directory ((Get-Date).ToString('yyyy-MM-dd') + '-' + $machineId + '.json')
    Write-CuxAtomicText $file (($daily | ConvertTo-Json -Depth 10) + "`n")
    [ordered]@{status=$status; report=$file; proposals=$proposals.Count; rules_changed=$false; schedule_created=$false; requires_user_confirmation=$true; diagnostic=[bool]$Diagnostic} | ConvertTo-Json
} elseif ($WriteReport) {
    [ordered]@{status=('QUIET_' + $status); report=$null; proposals=0; rules_changed=$false; schedule_created=$false; requires_user_confirmation=$false; diagnostic=$false} | ConvertTo-Json
} else {
    $daily | ConvertTo-Json -Depth 10
}

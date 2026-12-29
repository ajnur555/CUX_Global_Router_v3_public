param([ValidateRange(1,3650)][int]$WindowDays = 365)
. (Join-Path $PSScriptRoot 'Cux.Common.ps1')
$machineId = Get-CuxMachineId (Get-CuxCodexHome)
$store = Invoke-CuxRoutingStore 'read' ([pscustomobject]@{})
$cutoff = [DateTimeOffset]::UtcNow.AddDays(-$WindowDays)
$now = [DateTimeOffset]::UtcNow
$minimumComparable = 10
$minimumTotal = 30
$events = @()
$inputLines = 0; $skippedEvents = 0; $malformedEvents = 0; $legacyEvents = 0
$skipReasons = @{}; $malformedSamples = @()
$seenEventIds = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)

function Add-SkipReason([string]$Reason) {
    if (-not $skipReasons.ContainsKey($Reason)) { $skipReasons[$Reason] = 0 }
    $skipReasons[$Reason]++
}

function Get-CuxMetricSum($Items, [scriptblock]$Selector) {
    $sum = 0.0
    foreach ($item in @($Items)) { $sum += [double](& $Selector $item) }
    return $sum
}

if ($store.present) {
    foreach ($file in @([pscustomobject]@{Name='routing-events.jsonl'; Content=[string]$store.content})) {
        $lineNumber = 0
        $lines = @($file.Content -split "`n")
        if ($lines.Count -gt 0 -and $lines[-1] -eq '') {
            if ($lines.Count -eq 1) { $lines = @() } else { $lines = @($lines[0..($lines.Count - 2)]) }
        }
        foreach ($line in $lines) {
            $lineNumber++; $inputLines++
            $reason = $null; $isMalformed = $false; $objectiveComplete = $false
            if (-not $line.Trim()) { $reason = 'blank_line' }
            else { try { $event = $line | ConvertFrom-Json } catch { $reason = 'invalid_json'; $isMalformed = $true } }
            if (-not $reason) {
                $timestamp = [DateTimeOffset]::MinValue
                $timestampValid = [DateTimeOffset]::TryParse([string]$event.timestamp, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$timestamp)
                if ($event.schema_version -notin @(3,4)) { $reason = 'unsupported_schema'; $isMalformed = $true }
                elseif ([string]$event.machine_id -cne $machineId) { $reason = 'machine_id_mismatch'; $isMalformed = $true }
                elseif ([string]$event.event_id -notmatch '^[a-f0-9-]{8,64}$') { $reason = 'invalid_event_id'; $isMalformed = $true }
                elseif ([string]$event.task_signature -notmatch '^[a-z0-9_.-]{2,80}$') { $reason = 'invalid_task_signature'; $isMalformed = $true }
                elseif ([string]$event.coordinator_profile -notmatch '^(adequate_current_main|cux_v3_[a-z0-9_]{3,80})$') { $reason = 'invalid_coordinator_profile'; $isMalformed = $true }
                elseif ($event.outcome -notin @('success','partial','failure','blocked')) { $reason = 'invalid_outcome'; $isMalformed = $true }
                elseif (-not $timestampValid) { $reason = 'invalid_timestamp'; $isMalformed = $true }
                elseif ($timestamp -gt $now.AddMinutes(5)) { $reason = 'future_timestamp'; $isMalformed = $true }
                elseif (-not $seenEventIds.Add([string]$event.event_id)) { $reason = 'duplicate_event_id'; $isMalformed = $true }
                elseif ($timestamp -lt $cutoff) { $reason = 'outside_window' }
            }
            if (-not $reason -and $event.schema_version -eq 3) {
                try { $classification = ConvertFrom-CuxLegacyTaskClass ([string]$event.task_class) } catch { $reason = 'invalid_legacy_task_class'; $isMalformed = $true }
                if (-not $reason) {
                    if (($event.retries -isnot [int] -and $event.retries -isnot [long]) -or [int]$event.retries -lt 0 -or [int]$event.retries -gt 20) { $reason = 'invalid_legacy_retries'; $isMalformed = $true }
                    else {
                        $event | Add-Member -NotePropertyName base_class -NotePropertyValue $classification.base_class
                        $event | Add-Member -NotePropertyName task_flags -NotePropertyValue @($classification.task_flags)
                        $event | Add-Member -NotePropertyName attempts -NotePropertyValue ([int]$event.retries + 1)
                        $event | Add-Member -NotePropertyName rework_count -NotePropertyValue $null
                        $event | Add-Member -NotePropertyName regression_count -NotePropertyValue $null
                        $legacyEvents++
                    }
                }
            } elseif (-not $reason) {
                $flags = @($event.task_flags)
                if ($event.base_class -notin @('simple','standard','complex','critical')) { $reason = 'invalid_base_class'; $isMalformed = $true }
                elseif (@($flags | Where-Object { $_ -notin @('bulk','long','ambiguous','high_risk') }).Count -or @($flags | Sort-Object -Unique).Count -ne $flags.Count) { $reason = 'invalid_task_flags'; $isMalformed = $true }
                elseif (($event.attempts -isnot [int] -and $event.attempts -isnot [long]) -or [int]$event.attempts -lt 1 -or [int]$event.attempts -gt 20) { $reason = 'invalid_attempts'; $isMalformed = $true }
                elseif (($event.rework_count -isnot [int] -and $event.rework_count -isnot [long]) -or [int]$event.rework_count -lt 0 -or [int]$event.rework_count -gt 20) { $reason = 'invalid_rework_count'; $isMalformed = $true }
                elseif (($event.regression_count -isnot [int] -and $event.regression_count -isnot [long]) -or [int]$event.regression_count -lt 0 -or [int]$event.regression_count -gt 20) { $reason = 'invalid_regression_count'; $isMalformed = $true }
                elseif ($null -ne $event.tests_passed -and $event.tests_passed -isnot [bool]) { $reason = 'invalid_tests_passed'; $isMalformed = $true }
                else { $objectiveComplete = $true }
            }
            if ($reason) {
                $skippedEvents++; if ($isMalformed) { $malformedEvents++ }; Add-SkipReason $reason
                if ($isMalformed -and $malformedSamples.Count -lt 50) { $malformedSamples += [ordered]@{file=$file.Name; line=$lineNumber; reason=$reason} }
                continue
            }
            $ageDays = [Math]::Max(0.0, ($now - $timestamp).TotalDays)
            $events += [pscustomobject]@{ event=$event; weight=[Math]::Pow(0.5, $ageDays / 90.0); objective_complete=$objectiveComplete }
        }
    }
}

$objectiveEvents = @($events | Where-Object objective_complete)
$groups = $events | Group-Object { $_.event.task_signature + '|' + $_.event.base_class + '|' + (@($_.event.task_flags | Sort-Object) -join ',') + '|' + $_.event.coordinator_profile }
$rows = foreach ($group in $groups) {
    $objective = @($group.Group | Where-Object objective_complete)
    $weightedTotal = Get-CuxMetricSum $objective { param($x) $x.weight }
    $weightedSuccess = Get-CuxMetricSum @($objective | Where-Object { $_.event.outcome -eq 'success' }) { param($x) $x.weight }
    $tested = @($objective | Where-Object { $null -ne $_.event.tests_passed })
    $testedWeight = Get-CuxMetricSum $tested { param($x) $x.weight }
    $testsPassedWeight = Get-CuxMetricSum @($tested | Where-Object { $_.event.tests_passed -eq $true }) { param($x) $x.weight }
    $attempts = if ($weightedTotal -gt 0) { (Get-CuxMetricSum $objective { param($x) $x.weight * [double]$x.event.attempts }) / $weightedTotal } else { 0.0 }
    $rework = if ($weightedTotal -gt 0) { (Get-CuxMetricSum $objective { param($x) $x.weight * [double]$x.event.rework_count }) / $weightedTotal } else { 0.0 }
    $regressions = if ($weightedTotal -gt 0) { (Get-CuxMetricSum $objective { param($x) $x.weight * [double]$x.event.regression_count }) / $weightedTotal } else { 0.0 }
    $successRate = if ($weightedTotal -gt 0) { $weightedSuccess / $weightedTotal } else { 0.0 }
    $testRate = if ($testedWeight -gt 0) { $testsPassedWeight / $testedWeight } else { $null }
    $objectiveScore = $null
    if ($weightedTotal -gt 0) {
        $objectiveScore = 0.55 * $successRate + 0.15 * (1.0 / (1.0 + $rework)) + 0.15 * (1.0 / (1.0 + $regressions)) + 0.15 * (1.0 / [Math]::Max(1.0, $attempts))
        if ($null -ne $testRate) { $objectiveScore = 0.45 * $successRate + 0.2 * $testRate + 0.125 * (1.0 / (1.0 + $rework)) + 0.125 * (1.0 / (1.0 + $regressions)) + 0.1 * (1.0 / [Math]::Max(1.0, $attempts)) }
    }
    $parts = $group.Name.Split('|', 4)
    [ordered]@{
        task_signature=$parts[0]; base_class=$parts[1]; task_flags=[string[]]$(if ($parts[2]) { $parts[2].Split(',') } else { @() }); coordinator_profile=$parts[3]
        examples=$group.Count; objective_examples=$objective.Count
        weighted_success_rate=[Math]::Round($successRate,4); weighted_test_pass_rate=if ($null -ne $testRate) { [Math]::Round($testRate,4) } else { $null }
        weighted_mean_attempts=[Math]::Round($attempts,3); weighted_mean_rework=[Math]::Round($rework,3); weighted_mean_regressions=[Math]::Round($regressions,3)
        objective_score=if ($null -ne $objectiveScore) { [Math]::Round($objectiveScore,4) } else { $null }
        eligible_hint=($objective.Count -ge $minimumComparable -and $objectiveEvents.Count -ge $minimumTotal)
    }
}
$reasonRows = foreach ($key in $skipReasons.Keys | Sort-Object) { [ordered]@{reason=$key; count=$skipReasons[$key]} }
[ordered]@{
    generated_at=[DateTimeOffset]::UtcNow.ToString('o'); advisory_only=$true; minimum_comparable_examples_per_route=$minimumComparable; minimum_total_objective_events=$minimumTotal
    age_half_life_days=90; input_lines=$inputLines; accepted_events=$events.Count; objective_events=$objectiveEvents.Count; legacy_v3_events=$legacyEvents
    skipped_events=$skippedEvents; malformed_events=$malformedEvents; skipped_reasons=@($reasonRows); malformed_samples=@($malformedSamples)
    subjective_quality_used_for_preference=$false; source_machine_logs=@(if ($store.present) { 'routing-events.jsonl' }); rows=@($rows | Sort-Object task_signature,base_class,coordinator_profile)
} | ConvertTo-Json -Depth 8

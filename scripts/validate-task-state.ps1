param([Parameter(Mandatory=$true)][string]$Path)
. (Join-Path $PSScriptRoot 'Cux.Common.ps1')
$fullPath = [IO.Path]::GetFullPath($Path)
if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) { throw 'Task-state file is missing' }
try { $state = Get-CuxUtf8Text $fullPath | ConvertFrom-Json } catch { throw 'Task-state JSON is invalid' }
$required = @('schema_version','sync_eligible','task_id','revision','objective','base_class','task_flags','owner_machine_id','constraints','sources','approvals_scope','decisions','coordinator','handoff','browser_state','assigned_routes','completed_work','evidence','open_issues','status','next_action','updated_at')
$allowed = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
foreach ($name in $required) { $null = $allowed.Add($name) }
foreach ($property in $state.PSObject.Properties) { if (-not $allowed.Contains($property.Name)) { throw "Unknown task-state field: $($property.Name)" } }
foreach ($name in $required) { if (-not $state.PSObject.Properties[$name]) { throw "Missing task-state field: $name" } }
if ($state.schema_version -ne 4 -or $state.sync_eligible -ne $false) { throw 'Task state must be local schema v4' }
if ([string]$state.task_id -notmatch '^[A-Za-z0-9_.-]{1,120}$' -or [int]$state.revision -lt 1 -or [string]::IsNullOrWhiteSpace([string]$state.objective)) { throw 'Task identity/objective is invalid' }
if ($state.base_class -notin @('simple','standard','complex','critical')) { throw 'Task base_class is invalid' }
$flags = @($state.task_flags)
if (@($flags | Where-Object { $_ -notin @('bulk','long','ambiguous','high_risk') }).Count -or @($flags | Sort-Object -Unique).Count -ne $flags.Count) { throw 'Task flags are invalid or duplicated' }
$research = Assert-CuxResearchDecision $state.decisions
$inference = Assert-CuxInferenceDecision $state.decisions
$externalRoute = Assert-CuxExternalRouteDecision $state.decisions $state.assigned_routes
Assert-CuxRouteSelection $inference $externalRoute $state.approvals_scope
$allowedCoordinator = @(Get-CuxAllowedCoordinatorProfiles ([string]$state.base_class) $flags)
if (-not $state.coordinator -or [string]::IsNullOrWhiteSpace([string]$state.coordinator.profile) -or [string]$state.coordinator.profile -notin $allowedCoordinator) { throw 'Task coordinator does not match deterministic routing' }
$astraApproval = Assert-CuxAstraApproval ([string]$state.coordinator.profile) ([string]$state.base_class) $state.approvals_scope
if ($state.status -notin @('in_progress','paused','blocked','complete')) { throw 'Task status is invalid' }
[ordered]@{status='VALID'; path=$fullPath; schema_version=4; research_decision=$research.decision; inference_decision=$inference.decision; external_route_decision=$externalRoute.decision; external_route=$externalRoute.route; base_class=$state.base_class; task_flags=$flags; coordinator_profile=$state.coordinator.profile; astra_approval_required=$astraApproval.required; astra_approval_verified=$astraApproval.approved} | ConvertTo-Json -Depth 5

# Vector/PDF reconstruction acceptance

This policy applies to sewing-pattern reconstruction, vector/PDF normalization, nesting, grading, page imposition and any task where a model generates or edits geometry. A provider response, generated script, expected component count or machine report is never sufficient evidence by itself.

## Provider and artifact state

- Classify `429`, `503`, `RESOURCE_EXHAUSTED` and `high demand` as temporary provider overload and follow the shared wait circuit. A retired/deprecated model is `permanent_capability_failure`; refresh the catalog and select the next allowed available model. Neither condition is a semantic failure, and neither silently authorizes internal Codex fallback.
- A timeout or channel failure after a tool may have written files is `partial_artifact_outcome_unknown`. Stop generation, inventory only the declared output paths, record path/size/hash/mtime, and run read-only syntax/render checks before deciding success, failure or rollback. Do not rerun blindly.
- A partial script or artifact left by timeout, quota failure or interrupted execution is never a deliverable merely because the path exists. Parse/compile it first; any syntax error, truncated block or incomplete declared output is `partial_artifact_invalid` and blocks execution until a separately verified mechanical repair is applied.
- Every claimed file change requires an actual before/after diff or hash plus readback. `changes_count=0`, unchanged hash or absent path means `not_changed`, regardless of model prose. Main applies a separately supplied patch only after validating exact target/scope; never report the provider's claimed edit as applied evidence.

## Detector and geometry gates

- Expected group/detail count is necessary when specified but never sufficient. Forced top-N/area-rank, fixed fingerprint or similar heuristic cannot convert ambiguous segmentation into PASS. Record unmatched, merged and split candidates explicitly.
- Fewer detected regions than required, any required empty index/size, any unassigned orphan or ambiguous object without an explicit disposition, or any zero/non-finite clearance warning is a hard FAIL. Report detected/expected counts and orphan numerator/denominator/percentage; never hide them behind an aggregate score.
- After a failed area-rank/fingerprint strategy, do not retry the same strategy with only thresholds changed. Change representation or method and state the new falsifiable hypothesis.
- For malformed or structurally unreliable PDFs, normalize through an available deterministic route such as `mutool`, Ghostscript or SVG conversion. Preserve the original. Record tool/version/command, output hash and page/object counts. Assign vector objects to details using reviewable spatial masks/anchors and containment/connectivity evidence; do not rely only on draw order, area rank or bounding-box proximity.
- SVG closed-subpath extraction is a representation hypothesis, not a default truth. If expected garment boundaries are fragmented across open vector segments and closed-subpath readback produces no plausible top-level contours, record `failed_representation_open_path_fragmentation`; do not retry by merely lowering area/closure thresholds. The next allowed approach is raster spatial ownership masks or connected regions followed by assignment of the original vector objects. Report every orphan and ambiguous vector/object instead of silently attaching it to the nearest region.
- Unless the user specifies stricter values, placed details require minimum clearance `>= 4.0 mm`. Compute this from final output geometry, not source estimates. NaN, missing or non-finite values fail closed.
- Any finite positive measured gap below the required threshold is also a hard FAIL: `min_inter_region_clearance_mm < required_clearance_mm` forces `qa_passed=false`. This implication applies to final layouts, reconstructed geometry and diagnostic/source sheets alike; describing the value as a warning, diagnostic condition or input limitation cannot waive the gate. A response that reports the below-threshold value while claiming `qa_passed=true` is `semantic_acceptance_contract_failure` and must be rejected before artifact generation or delivery. Downstream may separately rearrange details and run a fresh complete QA; it must not reinterpret the failed measurement as PASS.
- Reject intersections/overlaps between distinct placed details, duplicate contours, long stray segments/diagonals, orphan objects and implausible bbox/area/aspect/connectivity. Each accepted detail must have a stable identity and reasonable bbox, area and connected contour structure; internal marks must be assigned to their owning detail without cross-detail bridges.
- Grading/nesting must preserve topology and homologous boundaries; a count match with distorted, merged or non-homologous geometry is failure.
- Every final contour and mark must remain within declared safe page/detail bounds. The number and identity of accepted size contours must match the required size mapping; clipped, out-of-bounds, missing or extra contours fail acceptance.

## Visual and independent acceptance

- Render every output page at a reviewable resolution and build a labelled contact sheet. Inspect all pages for clipping, scale, stray lines, crossings, duplicated/missing details, chaotic internal lines and unusable layout before PASS.
- Geometry checks and visual QA are independent gates. Machine QA that conflicts with the rendered evidence is failed acceptance criteria. Visual evidence cannot waive a failed numeric clearance/intersection/topology check either.
- Code produced by Vertex, Gemini, Antigravity, browser AI or Codex must pass the same deterministic geometry tests and independent visual review. Provider self-review is not independent evidence.
- A report may set `qa_passed=true` only when every mandatory numeric, structural and visual criterion passed. Enforce the Boolean invariant `qa_passed == all(mandatory_gates_passed)`; warnings never override a false mandatory gate. The report must include exact failing pages/details and measured values; aggregation must not hide any failure.

## Required handoff

The executor returns non-empty `deliverable|decision`, `evidence`, `checks`, `limitations`, `next_action`. For every artifact include exact path, SHA-256, actual diff or creation record, tool/model, and whether the result was generated, mechanically applied, rendered and visually reviewed. Include source-to-output mapping, page count, detected/expected detail counts, minimum clearance, intersection/duplicate/stray-line results and contact-sheet path/hash. Main rejects unverifiable success claims and reports the precise failed gate.
Public PDF reports use de-identified project data.

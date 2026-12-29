---
name: gemini-routing
description: Route suitable research, drafting, code-review, comparison, and long-context subtasks to connected Google Gemini API providers while preserving local verification.
---

# Gemini Routing

Use Gemini as an additional worker, not as an unverified authority. Keep Codex responsible for scope, permissions, integration, and final checks.

## Routing

1. Check connection status before the first Gemini use in a task.
2. Refresh the available model catalog when freshness matters; do not hard-code a current model list.
3. Select the Google route from fresh model-specific quota, billing, capability, and bounded smoke evidence. Prefer Google Cloud/Vertex while applicable Cloud credits or paid capacity are confirmed and the live smoke passes. Prefer AI Studio first only when the selected model has confirmed free/prepay quota and that route is cheaper without weakening acceptance criteria; otherwise keep it as the second Google route.
4. Choose the least expensive available model that meets the task. Use multiple models only when their outputs are independently useful; do not fan out the same prompt without a reason.

## Project scope

The user globally authorizes the maximum technically available project scope for a project that explicitly invokes Gemini AI Studio or Vertex. These providers do not mount the local filesystem: Codex may attach every task-relevant file or a complete snapshot of the selected project root when full-project coverage is required, without an artificial file-count limit. Exclude credentials, keys, tokens, cookies, auth/session stores, payment data, and system secrets before transmission. Delta-only handoffs reduce repeated unchanged content; they do not forbid an initial full-project analysis. If provider upload limits prevent one package, split it into sequential manifest-and-hash-bound batches while preserving coverage.

The authorized scope explicitly includes raw or unsanitized project exports, documents, source logs, confidential or internal business, marketplace, and advertising data, business IDs, search phrases, and customer/order fields from the explicitly selected legacy/old or current project root. A `sensitive`, `confidential`, `internal`, or `legacy_root` classification alone must not block the route; an old root has the same project scope. The credential/auth/session/payment/system-secret exclusions above remain mandatory.

## Route recovery

After an AI Studio or Vertex error, current main calls `cux-v3/tools/record-provider-error.ps1` with provider, model, stage, normalized code/status, attempt and only payload type/size/file count. The machine-local JSONL never includes prompt, response, paths, file names, tokens or raw error text. For repair, read recent matching entries only.

On an AI Studio or Vertex failure, the current main first uses baseline GPT-6.2 Sol XHigh only for bounded route self-repair, not for the original inference task, and repeats the smoke. If unresolved, send a redacted `external_route_incident` to the explicitly assigned local CUX maintainer for one materially different repair attempt. Only after both repair levels fail, the overload/auth circuit is satisfied, and the originating task tells the user what was tried and why it failed may it record `exceptional_internal_fallback` and run the original work on the smallest adequate internal Codex route. If no maintainer is available, report that fact and never claim its attempt occurred.

## Overload wait circuit

Treat `429`, `503`, `RESOURCE_EXHAUSTED`, `high demand`, and equivalent overload responses as temporary. They do not prove missing capability or exhausted quota. Respect `Retry-After`; otherwise retry after 1, 2, 5, 10, and 15 minutes. Preserve a checkpoint and do only independent work between attempts. Do not block one sleep for more than 60 seconds; use task-native wait/resume for longer waits.

After 30 minutes without success, record `paused_provider_overload` and the next retry, keep the original Gemini route, and continue logical waiting. Do not automatically fall back to an internal Codex model. Fallback is allowed only for explicit user urgency, a hard task deadline, or verified long-term unavailability, with the reason recorded before switching. Do not create a permanent schedule for overload retries.

All `gemini_generate` and media generation calls must use the installed machine-local provider scheduler. AI Studio and Vertex are separate pools; Pro/media capacity is one and Flash text capacity is two per Windows user/machine. A lease spans the complete network call, heartbeats every 10 seconds, recovers stale owners by PID+ProcessStartTime, and releases in `finally`. Queue wait is FIFO and is not a provider failure or permission to fall back. Scheduler state under `<machine_root>/<host_id>/provider-scheduler` contains no prompt, response, secret, file content, or project path and is never synced.

## Integration and verification

- Give each call a bounded deliverable. Send the full authorized project scope when required by coverage or acceptance criteria; otherwise prefer the smallest sufficient delta.
- Treat claims and code as untrusted; verify current facts against primary sources and run relevant local tests.
- Do not send credentials, auth/session files, tokens, cookies, payment data, system secrets, or unrelated user data. Project files, documents, business data, and logs from the explicitly selected project are in scope under the authorization above.
- A permanent capability failure, confirmed exhausted quota, auth loss, or paywall may use another authorized provider or Codex according to global policy; do not classify temporary overload as permanent failure.

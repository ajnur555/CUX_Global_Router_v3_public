# Shared state

This directory documents the legacy format. Existing logs are read-only. Keep new events and daily reviews under `<project_root>/.cux/telemetry/<host_id>/` for the confirmed project and host.

Do not place full task states, prompts, source documents, code, personal paths, credentials, cookies, tokens, session IDs, browser profiles or Codex databases in this directory.

Each host writes `routing-events.jsonl` and stores requested reports under `daily-reviews/`. New events use schema v4. The reader can also interpret v3 lines in the selected log. Aggregate and diagnostic reports are regenerated and are not committed as a shared mutable source of truth. Review writes nothing for insufficient/no-material-change data unless `-Diagnostic` is explicit.

Before sharing a handoff projection, validate the local task state and run the content-level fail-closed sanitizer. A schema-valid object with a personal path, credential/token/session-like value or private-key material is not sync-safe.

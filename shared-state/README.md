# Shared state

Only de-identified per-machine routing event logs and explicit sanitized handoff projections may be stored here.

Do not place full task states, prompts, source documents, code, personal paths, credentials, cookies, tokens, session IDs, browser profiles or Codex databases in this directory.

Each machine writes only `routing-events/<machine-id>.jsonl`. New events use schema v4; legacy v3 lines remain immutable and are read through the migration adapter. Aggregate and diagnostic reports are regenerated and are not committed as a shared mutable source of truth. Review writes nothing for insufficient/no-material-change data unless `-Diagnostic` is explicit.

Before a handoff projection enters this directory, validate the local task state and run the content-level fail-closed sanitizer. A schema-valid object with a personal path, credential/token/session-like value or private-key material is not sync-safe.

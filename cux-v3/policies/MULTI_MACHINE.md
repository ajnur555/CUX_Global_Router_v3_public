# Multi-machine synchronization

The Yandex Disk project is the source of truth. Every machine installs a local bootstrap into its own CODEX_HOME. Never sync CODEX_HOME wholesale.

Safe to sync: this portable kit, schemas, policies, profile templates, per-machine de-identified routing event logs and explicit sanitized handoff projections with `sync_eligible=true`.

Never sync: auth.json, credentials, browser profiles/cookies, `.sandbox-secrets`, session/thread databases, logs databases, API keys or machine-local locks.

Full task state is local by default because it may contain source paths or sensitive context. Each local state contains `revision`, `owner_machine_id`, coordinator ID and status. Only the owner machine writes an active task. Transfer requires a completed turn, an executable validation of the local state, release and revision increment. A candidate projection must pass `scripts/sanitize-handoff.ps1`, which recursively inspects values inside strings/arrays and fails closed on personal paths, credentials, tokens, cookies, authorization/session/thread identifiers, private-key material or secret query parameters. The sanitizer never overwrites the source and writes a new projection only after all checks pass. Field-name allowlisting alone is insufficient. If Yandex Disk creates a conflicted copy, stop that task and reconcile manually; do not merge coordinator IDs automatically.

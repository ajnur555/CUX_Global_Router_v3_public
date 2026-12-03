# Legacy schema v3 (read-only)

This directory preserves the routing-event v3 contract used by synchronized historical JSONL. New state and event writers emit schema v4 only. The v3 reader adapter normalizes legacy `task_class` values as documented in `policies/ROUTING.md`; it never rewrites old logs and never treats missing rework/regression metrics as objective-complete evidence.

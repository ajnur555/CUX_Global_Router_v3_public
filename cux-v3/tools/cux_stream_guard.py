"""Check a task card and a unified Git diff without invoking Git."""

import argparse
import ast
import fnmatch
import json
import re
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath


STATUSES = {"WIP", "PARKED", "DONE", "PLANNED", "STALE_WIP"}
SHA = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")
FULL_SHA = re.compile(r"[0-9a-fA-F]{40}\Z")
CHILD = re.compile(
    r"\b(?:child_process|subprocess)\b|"
    r"\b(?:spawn|spawnSync|execFile|execFileSync|fork|Popen)\s*\(|"
    r"\b(?:cp|childProcess)\s*\.\s*exec(?:Sync)?\s*\("
)
BARE_EXEC = re.compile(r"(?<![\w$.])\bexec(?:Sync)?\s*\(")
DEPLOY = ("*deploy*", "*infra*", "*terraform*", "*ansible*", "*kubernetes*", "*helm*", ".github/workflows/*", "*backup*")
RUNTIME = ("*services/*", "*service/*", "*workers/*", "*worker/*", "*runtime/*", "*server/*", "*server.*", "*service.*", "*worker.*")


def uses_child_process(text):
    return bool(CHILD.search(text)) or any(
        not re.search(r"\.\s*$", text[:match.start()]) for match in BARE_EXEC.finditer(text)
    )


def read_json(path):
    with path.open(encoding="utf-8-sig") as f:
        value = json.load(f)
    if not isinstance(value, dict):
        raise ValueError(f"{path.name}: expected JSON object")
    return value


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("updated_at must be a timezone-aware ISO timestamp")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("updated_at must include a timezone")
    return dt.astimezone(timezone.utc)


def clean_path(value):
    if not isinstance(value, str) or not value or "\\" in value:
        raise ValueError("expected a relative slash-separated path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or re.match(r"^[A-Za-z]:", value):
        raise ValueError("expected a relative path without traversal")
    return str(path)


def git_path(value, prefix=False):
    if value.startswith('"'):
        try:
            value = ast.literal_eval("b" + value).decode("utf-8")
        except (ValueError, SyntaxError, UnicodeError):
            raise ValueError("invalid quoted Git path") from None
    if value == "/dev/null":
        return None
    if prefix and value.startswith(("a/", "b/")):
        value = value[2:]
    return clean_path(value)


def parse_diff(data):
    """Return changed paths and added lines, including both sides of renames."""
    files = []
    current = None
    in_hunk = False
    remaining = None
    def finish_hunk():
        if remaining is not None and remaining != [0, 0]:
            raise ValueError("incomplete diff hunk")
    for line in data.splitlines():
        if line.startswith("diff --git "):
            finish_hunk()
            if current is not None and not current["change"]:
                raise ValueError("diff file has no change")
            header = line[len("diff --git "):]
            # Git leaves spaces unquoted in many headers. Prefer the ---/+++ or
            # rename headers when present; this also handles mode-only changes.
            if header.startswith('"'):
                match = re.fullmatch(r'("(?:\\.|[^"\\])*") (.+)', header)
                if not match:
                    raise ValueError("invalid diff header")
                a, b = match.groups()
            else:
                parts = re.split(r' (?=b/|"b/)', header, maxsplit=1)
                if len(parts) != 2:
                    raise ValueError("invalid diff header")
                a, b = parts
            current = {"old": git_path(a, True), "new": git_path(b, True), "added": [], "change": False}
            files.append(current)
            in_hunk = False
            remaining = None
        elif current is None:
            if line.strip():
                raise ValueError("expected unified Git diff")
        elif line.startswith("@@ "):
            finish_hunk()
            match = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?:.*)$", line)
            if not match:
                raise ValueError("invalid diff hunk header")
            remaining = [int(match.group(2) or 1), int(match.group(4) or 1)]
            in_hunk = True
            current["change"] = True
        elif in_hunk:
            if line == r"\ No newline at end of file":
                continue
            if not line or line[0] not in " +-":
                raise ValueError("invalid diff hunk line")
            if line[0] in " -":
                remaining[0] -= 1
            if line[0] in " +":
                remaining[1] -= 1
            if min(remaining) < 0:
                raise ValueError("diff hunk exceeds declared size")
            if line.startswith("+"):
                current["added"].append(line[1:])
        elif line.startswith("--- "):
            current["old"] = git_path(line[4:].split("\t", 1)[0], True)
        elif line.startswith("+++ "):
            current["new"] = git_path(line[4:].split("\t", 1)[0], True)
        elif line.startswith(("rename from ", "copy from ")):
            current["old"] = git_path(line.split(" ", 2)[2])
            current["change"] = True
        elif line.startswith(("rename to ", "copy to ")):
            current["new"] = git_path(line.split(" ", 2)[2])
        elif line.startswith("deleted file mode "):
            current["new"] = None
            current["change"] = True
        elif line.startswith("new file mode "):
            current["old"] = None
            current["change"] = True
        elif line.startswith(("old mode ", "new mode ", "Binary files ")):
            current["change"] = True
        elif line and not line.startswith(("index ", "similarity index ", "dissimilarity index ")):
            raise ValueError("unexpected diff metadata")
    finish_hunk()
    if not files:
        raise ValueError("diff contains no file headers")
    if not current["change"]:
        raise ValueError("diff file has no change")
    return files


def classify(path, overrides):
    name = path.lower()
    for kind in ("deploy", "runtime"):
        extra = overrides.get(kind, [])
        if not isinstance(extra, list):
            raise ValueError("paths entries must be lists of glob patterns")
        patterns = (DEPLOY if kind == "deploy" else RUNTIME) + tuple(extra)
        if not isinstance(patterns, (list, tuple)) or not all(isinstance(p, str) for p in patterns):
            raise ValueError("paths entries must be lists of glob patterns")
        if any(fnmatch.fnmatchcase(name, p.lower()) for p in patterns):
            return kind
    return "application"


def check(card, tasks_dir, stage, diff=None, now=None):
    now = now or datetime.now(timezone.utc)
    errors, warnings, findings = [], [], []
    def deny(code, message):
        errors.append({"code": code, "message": message})

    stream = card.get("stream")
    if stage != "wip":
        for key in ("id", "module", "stream", "status", "base"):
            if not isinstance(card.get(key), str) or not card[key].strip():
                deny("CARD", f"missing or invalid {key}")
        if stream not in ("A", "B", "C", "D", "E"):
            deny("CARD", "stream must be A–E")
        if not isinstance(card.get("status"), str) or card["status"] not in STATUSES:
            deny("CARD", "invalid status")
        base = card.get("base")
        if not isinstance(base, str) or not (base == "origin/main" or (
                re.fullmatch(r"origin/release/[^\s~^:?*\[\\]+", base)
                and all(part not in ("", ".", "..") and not part.startswith(".")
                        and not part.endswith((".", ".lock")) for part in base.split("/"))
                and ".." not in base and "@{" not in base)):
            deny("BASE", "base must be origin/main or origin/release/...")
        try:
            updated = timestamp(card.get("updated_at"))
            if updated > now:
                deny("CARD", "updated_at is in the future")
        except (ValueError, TypeError):
            deny("CARD", "invalid updated_at")

    if not tasks_dir.is_dir():
        deny("REGISTRY", "tasks-dir is not a directory")
    else:
        for path in sorted(tasks_dir.glob("*.json")):
            try:
                task = read_json(path)
                for key in ("id", "module", "status"):
                    if not isinstance(task.get(key), str) or not task[key]:
                        raise ValueError(f"invalid {key}")
                if task["status"] not in STATUSES:
                    raise ValueError("invalid status")
                age = (now - timestamp(task.get("updated_at"))).total_seconds() / 3600
                if age < 0:
                    raise ValueError("updated_at is in the future")
                if task["status"] != "STALE_WIP" and (task["status"] != "WIP" or age <= 24):
                    continue
                level = "PARK_OR_FINISH" if age > 72 else "STALE_WIP"
                findings.append({"id": task["id"], "module": task["module"], "state": level})
                if stage == "wip" or (task["module"] == card.get("module") and task["id"] != card.get("id")):
                    deny("WIP_TTL", f'{task["id"]}: {level} in module')
                else:
                    warnings.append({"code": "WIP_TTL", "message": f'{task["id"]}: {level}'})
            except (OSError, ValueError, TypeError) as exc:
                deny("REGISTRY", f"{path.name}: {exc}")

    if stage != "wip":
        # Facts are supplied by the caller. Missing facts are never green.
        if (stream != "E" or stage in ("pre-install", "release")) and card.get("tracking_parity") is not True:
            deny("CB-4", "tracking parity must be confirmed; reconcile in E")
        if stream == "D" and card.get("resource_incident") is not False:
            deny("CB-2", "resource incident status must be clear")
        if stage in ("pre-install", "release"):
            if stream in ("C", "D"):
                runtime, main = card.get("runtime_sha"), card.get("main_sha")
                if (card.get("rollback") is not False or not isinstance(runtime, str)
                        or not isinstance(main, str) or not FULL_SHA.fullmatch(runtime)
                        or not FULL_SHA.fullmatch(main) or runtime.lower() != main.lower()):
                    deny("CB-1", "rollback must be clear and runtime SHA must match main SHA")
            if not isinstance(card.get("migrations"), bool):
                deny("CB-3", "migrations must be boolean")
            elif card["migrations"] and (card.get("backup_verified") is not True or card.get("wal_within_rpo") is not True):
                deny("CB-3", "migration requires verified backup and WAL within RPO")
            if diff is None:
                deny("DIFF", "diff required")
            else:
                files = parse_diff(diff)
                changed = {p for f in files for p in (f["old"], f["new"]) if p}
                declared = card.get("changed_files")
                if not isinstance(declared, list) or not all(isinstance(p, str) for p in declared):
                    deny("DIFF", "changed_files must list every changed path")
                elif {clean_path(p) for p in declared} != changed:
                    deny("DIFF", "changed_files differs from diff")
                overrides = card.get("paths", {})
                if not isinstance(overrides, dict):
                    raise ValueError("paths must be an object")
                kinds = {classify(p, overrides) for p in changed}
                if stream in ("B", "C", "D", "E") and "deploy" in kinds:
                    deny("SCOPE", "deploy or infrastructure changes require stream A")
                if stream == "A" and "deploy" in kinds and len(kinds) > 1:
                    deny("SCOPE", "stream A cannot mix application and deploy changes")
                for f in files:
                    path = f["new"] or f["old"]
                    kind = classify(path, overrides)
                    added = "\n".join(f["added"])
                    if kind == "deploy" and SHA.search(added):
                        deny("G3", f"{path}: added hardcoded SHA")
                    if stream != "A" and kind == "runtime" and uses_child_process(added):
                        deny("G2", f"{path}: added child process use outside stream A")
    return {"ok": not errors, "stage": stage, "errors": errors, "warnings": warnings, "findings": findings}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", required=True, choices=("plan", "pre-install", "release", "wip"))
    parser.add_argument("--card", type=Path)
    parser.add_argument("--tasks-dir", required=True, type=Path)
    parser.add_argument("--diff", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.stage != "wip" and args.card is None:
            raise ValueError("--card is required for this stage")
        card = read_json(args.card) if args.card else {}
        diff = args.diff.read_text(encoding="utf-8-sig") if args.diff else None
        result = check(card, args.tasks_dir, args.stage, diff)
    except (OSError, ValueError, TypeError) as exc:
        result = {"ok": False, "stage": args.stage, "errors": [{"code": "INPUT", "message": str(exc)}], "warnings": [], "findings": []}
    print(json.dumps(result, ensure_ascii=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

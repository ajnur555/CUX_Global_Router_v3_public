"""Check a task card and a unified Git diff without invoking Git."""

import argparse
import ast
import difflib
import fnmatch
import hashlib
import importlib.util
import json
import os
import posixpath
import re
import shlex
import subprocess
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


def read_json(path, raw=None):
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate JSON key: {key}")
            obj[key] = value
        return obj
    value = json.loads((path.read_bytes() if raw is None else raw).decode("utf-8-sig"), object_pairs_hook=unique)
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


_VERIFIED_INVENTORY = object()


def release_directory(source):
    """Return the release root of an absolute bind source, if recognizable."""
    source = source.lstrip("-+")
    if not source.startswith("/"):
        return None
    parts = PurePosixPath(source).parts
    for i, part in enumerate(parts[1:], 1):
        if part.lower() in ("release", "releases", "versions") and i + 1 < len(parts):
            return str(PurePosixPath(*parts[:i + 2]))
    for i, part in enumerate(parts[1:], 1):
        if re.fullmatch(r"(?:v\d+(?:\.\d+)*|\d+\.\d+(?:\.\d+)*)(?:[-+][\w.-]+)?|[0-9a-fA-F]{7,64}", part):
            return str(PurePosixPath(*parts[:i + 1]))
    return None


def overlay_sources(path, lines, new_file, deploy):
    """Read added bind sources, excluding destination paths and options."""
    logical = []
    pending = ""
    for line in lines:
        pending += line.strip()
        if pending.endswith("\\"):
            pending = pending[:-1] + " "
        else:
            logical.append(pending)
            pending = ""
    if pending:
        logical.append(pending)
    name = PurePosixPath(path).name
    overlay = (new_file and name.lower().endswith(".conf") and
               (name.lower().startswith("zz-") or "overlay" in path.lower()))
    service = next((part[:-len(".service.d")] for part in PurePosixPath(path).parts
                    if part.lower().endswith(".service.d")), None) if new_file else None
    roots = set()
    files = set()
    for line in logical:
        if line.lstrip().startswith("#"):
            continue
        match = re.match(r"^\s*Bind(?:ReadOnly)?Paths\s*=\s*(.*)$", line, re.I)
        if match:
            values = [match.group(1)]
        elif deploy:
            # Keep quoted templates intact and read bare generator arguments up to redirection.
            values = []
            for piece in re.findall(r"'[^']*'|\"[^\"]*\"|#[^\n]*|[^'\"#]+", line):
                if piece.startswith("#"):
                    break
                if piece.startswith(("'", '"')):
                    values.extend(re.findall(r"^\s*Bind(?:ReadOnly)?Paths\s*=(.*)", piece[1:-1], re.I))
                else:
                    values.extend(re.findall(
                        r"(?<!\S)Bind(?:ReadOnly)?Paths=([^\s<>|;&]+(?:\s+[-+]?/[^\s<>|;&]*)*)", piece, re.I))
            if not values and overlay and line.startswith(("/", "'", '"')):
                values = [line]
        elif overlay and line.startswith(("/", "'", '"')):
            values = [line]
        else:
            continue
        for value in values:
            try:
                words = shlex.split(value, comments=True)
            except ValueError:
                # A partial diff may contain only part of a quoted directive.
                words = value.replace('"', "").replace("'", "").split()
            for word in words:
                parts = word.split(":")
                source = parts[0].lstrip("-+")
                root = release_directory(source)
                if root:
                    roots.add(root)
                if (service or overlay) and len(parts) > 1 and source.startswith("/"):
                    destination = parts[1]
                    if not destination.startswith("/") or destination == source:
                        continue
                    if service and any(PurePosixPath(destination).is_relative_to(base) for base in
                                       (f"/var/lib/{service}", f"/var/log/{service}")):
                        continue
                    if overlay or any(destination.startswith(f"{base}/{service}/") for base in
                                      ("/opt", "/srv", "/usr/local/lib", "/usr/share")):
                        files.add((source, root))
    # A new overlay with multiple unversioned file sources also layers files.
    unversioned_overlay = len(files) > 1 and any(root is None for _, root in files)
    return roots, unversioned_overlay


def overlay_service(path):
    """Associate a service unit and its drop-ins without merging other units."""
    parts = PurePosixPath(path).parts
    for i, part in enumerate(parts):
        if part.endswith(".service.d"):
            return str(PurePosixPath(*parts[:i], part[:-2]))
    return path


def valid_overlay_exception(card, registry):
    exception = card.get("emergency_overlay_exception")
    if not isinstance(exception, dict) or exception.get("reason") not in (
            "SEV-1", "P0", "approved_urgent_window"):
        return None
    if exception["reason"] == "approved_urgent_window":
        ref = exception.get("approval_ref")
        if not isinstance(ref, str) or not ref.strip():
            return None
    target = exception.get("consolidation_task_id")
    matches = [task for task in registry if task["id"] == target]
    if (isinstance(target, str) and target.strip() and target != card.get("id")
            and len(matches) == 1 and matches[0].get("stream") == "A"
            and matches[0]["status"] in ("PLANNED", "WIP")):
        return target
    return None


def sibling_module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def valid_git_base(base):
    return isinstance(base, str) and (base == "origin/main" or (
        re.fullmatch(r"origin/release/[^\s~^:?*\[\\]+", base) is not None
        and all(part not in ("", ".", "..") and not part.startswith(".")
                and not part.endswith((".", ".lock")) for part in base.split("/"))
        and ".." not in base and "@{" not in base))


def check(card, tasks_dir, stage, diff=None, now=None, *, inventory_verification=None, zone_data=None):
    now = now or datetime.now(timezone.utc)
    errors, warnings, findings = [], [], []
    registry = []
    def deny(code, message):
        errors.append({"code": code, "message": message})

    stream = card.get("stream")
    closed = "closed_inventory" in card
    if closed and inventory_verification is not _VERIFIED_INVENTORY:
        deny("INVENTORY", "closed inventory requires verified CLI inputs")
    if stage != "wip":
        for key in ("id", "module", "stream", "status", "base"):
            if not isinstance(card.get(key), str) or not card[key].strip():
                deny("CARD", f"missing or invalid {key}")
        if stream not in ("A", "B", "C", "D", "E"):
            deny("CARD", "stream must be A–E")
        if not isinstance(card.get("status"), str) or card["status"] not in STATUSES:
            deny("CARD", "invalid status")
        if card.get("closed_inventory") is None and not valid_git_base(card.get("base")):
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
                registry.append(task)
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
        if card.get("tracking_parity") is not True:
            if stage == "plan" and stream in ("A", "B", "C") and card.get("base") == "origin/main":
                warnings.append({"code": "CB-4_DEV_PREP_ONLY", "message": "DEV preparation only; pre-install and release remain blocked by CB-4 until tracking_parity is true"})
            elif not (stage == "plan" and stream == "E"):
                deny("CB-4", "tracking parity must be confirmed; reconcile in E")
        if stream == "D" and card.get("resource_incident") is not False:
            deny("CB-2", "resource incident status must be clear")
        if stage == "plan" and stream == "D":
            runtime, main = card.get("runtime_sha"), card.get("main_sha")
            if card.get("rollback") is True or (isinstance(runtime, str) and isinstance(main, str)
                                                and runtime.lower() != main.lower()):
                deny("CB-1", "rollback must be clear and runtime SHA must match main SHA")
        if stage in ("pre-install", "release"):
            if stream in ("C", "D"):
                runtime, main = card.get("runtime_sha"), card.get("main_sha")
                pattern = re.compile(r"[0-9a-f]{64}\Z") if closed else FULL_SHA
                if (card.get("rollback") is not False or not isinstance(runtime, str)
                        or not isinstance(main, str) or not pattern.fullmatch(runtime)
                        or not pattern.fullmatch(main) or runtime.lower() != main.lower()
                        or (closed and main != card.get("base"))):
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
                elif len(set(declared)) != len(declared) or {clean_path(p) for p in declared} != changed:
                    deny("DIFF", "changed_files differs from diff")
                overrides = card.get("paths", {})
                if not isinstance(overrides, dict):
                    raise ValueError("paths must be an object")
                kinds = {classify(p, overrides) for p in changed}
                if stream in ("B", "C", "D", "E") and "deploy" in kinds:
                    deny("SCOPE", "deploy or infrastructure changes require stream A")
                if stream == "A" and "deploy" in kinds and len(kinds) > 1:
                    deny("SCOPE", "stream A cannot mix application and deploy changes")
                overlays, file_overlays = {}, set()
                for f in files:
                    path = f["new"] or f["old"]
                    kind = classify(path, overrides)
                    added = "\n".join(f["added"])
                    if kind == "deploy" and SHA.search(added):
                        deny("G3", f"{path}: added hardcoded SHA")
                    if (kind == "deploy" and not path.lower().endswith((".md", ".rst"))
                            or path.lower().endswith((".conf", ".service"))):
                        roots, file_overlay = overlay_sources(path, f["added"], f["old"] is None, kind == "deploy")
                        if roots:
                            overlays.setdefault(overlay_service(path), set()).update(roots)
                        if file_overlay:
                            file_overlays.add(overlay_service(path))
                    if stream != "A" and kind == "runtime" and uses_child_process(added):
                        deny("G2", f"{path}: added child process use outside stream A")
                layered = sorted(file_overlays | {path for path, roots in overlays.items() if len(roots) > 1})
                if layered:
                    target = valid_overlay_exception(card, registry)
                    message = ", ".join(layered) + ": layered release sources"
                    if target:
                        warnings.append({"code": "G3", "message": message + "; emergency consolidation: " + target})
                    else:
                        deny("G3", message)
    result = {"ok": not errors, "stage": stage, "errors": errors, "warnings": warnings, "findings": findings}
    if zone_data is not None and stage != "wip":
        zones = sibling_module("cux_zones")
        files = parse_diff(diff) if diff and stage in ("pre-install", "release") else []
        scope, issues = zones.check_zones(card, stage, *zone_data, files, dependency_graph)
        if scope is not None:
            result["zone_scope"] = scope
            (warnings if scope["mode"] == "warn" else errors).extend(issues)
            result["ok"] = not errors
    return result


PY_EXT = (".py",)
JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
SCRIPT_EXT = PY_EXT + JS_EXT + (".sh", ".bash", ".ps1", ".cmd", ".bat")
JS_LEXEME = re.compile(
    r"//[^\r\n\u2028\u2029]*|/\*[\s\S]*?\*/|"
    r"""'(?:\\(?:\r\n|[\s\S])|[^'\\\r\n])*'|"(?:\\(?:\r\n|[\s\S])|[^"\\\r\n])*"|"""
    r"`(?:\\[\s\S]|[^`\\])*`|[A-Za-z_$][\w$]*|\+\+|--|=>|\S"
)
JS_REGEXP = re.compile(
    r"/(?:[^/\\\[\r\n\u2028\u2029]|\\[^\r\n\u2028\u2029]|"
    r"\[(?:[^\]\\\r\n\u2028\u2029]|\\[^\r\n\u2028\u2029])*\])+/[a-z]*"
)
JS_REGEXP_PREFIX = set("([{=,:;!?+-*/%&|^~") | {
    "=>", "return", "throw", "case", "yield", "await", "typeof", "void", "delete",
    "instanceof", "in", "of", "default", "do", "else",
}


def js_imports(source):
    """Find static module specifiers in code, ignoring comments and other strings."""
    tokens = []
    pos = 0
    while match := JS_LEXEME.search(source, pos):
        # A slash after an operand is division. Only consume a regexp at an expression start.
        if match.group() == "/" and (not tokens or tokens[-1] in JS_REGEXP_PREFIX):
            match = JS_REGEXP.match(source, match.start()) or match
        pos = match.end()
        if not match.group().startswith(("//", "/*")):
            tokens.append(match.group())
    for i, token in enumerate(tokens):
        if token not in ("import", "export", "require"):
            continue
        if i and tokens[i - 1] in (".", "?."):
            continue
        j = i + 1
        if j >= len(tokens):
            continue
        if token in ("require", "import") and tokens[j] == "(":
            j += 1
            if j + 1 >= len(tokens) or tokens[j + 1] != ")":
                continue
        elif token == "require":
            continue
        elif token == "import" and tokens[j][:1] in ("'", '"'):
            pass
        else:
            while j < len(tokens) and tokens[j] not in ("from", ";"):
                # Another statement or string cannot belong to this declaration.
                if tokens[j] in ("import", "export") or tokens[j][:1] in ("'", '"', "`"):
                    break
                j += 1
            if j >= len(tokens) or tokens[j] != "from":
                continue
            j += 1
        if j < len(tokens) and tokens[j][:1] in ("'", '"'):
            yield tokens[j][1:-1]


def git_read(repo, *args, data=None):
    env = os.environ.copy()
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0")
    try:
        result = subprocess.run(
            ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", "-C", str(repo), *args],
            input=data, capture_output=True, env=env, timeout=120, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"Git read failed: {exc}") from exc
    if result.returncode:
        raise ValueError("Git read failed: " + result.stderr.decode("utf-8", "replace").strip())
    return result.stdout


def git_tree(repo, sha):
    if not isinstance(sha, str) or not FULL_SHA.fullmatch(sha):
        raise ValueError("base and target must be full 40-character commit SHAs")
    resolved = git_read(repo, "rev-parse", "--verify", sha + "^{commit}").decode().strip()
    if resolved.lower() != sha.lower():
        raise ValueError("revision must identify a commit directly")
    tree = {}
    for entry in git_read(repo, "ls-tree", "-r", "-l", "-z", "--full-tree", resolved).split(b"\0"):
        if not entry:
            continue
        meta, name = entry.split(b"\t", 1)
        mode, kind, oid, size = meta.split()
        if kind == b"blob" and mode in (b"100644", b"100755"):
            tree[name.decode("utf-8", "surrogateescape")] = (oid.decode(), None if size == b"BAD" else int(size), mode.decode())
    return tree


def git_blobs(repo, trees, paths):
    sizes = {entry[0]: entry[1] for tree in trees for path, entry in tree.items() if path in paths}
    if any(size is None for size in sizes.values()):
        raise ValueError("required Git blob has unavailable size (BAD)")
    if not sizes:
        return {}
    ids = sorted(sizes)
    raw = git_read(repo, "cat-file", "--batch", data=("\n".join(ids) + "\n").encode())
    blobs, offset = {}, 0
    for oid in ids:
        end = raw.index(b"\n", offset)
        header = raw[offset:end].split()
        if header != [oid.encode(), b"blob", str(sizes[oid]).encode()]:
            raise ValueError("unexpected Git blob response")
        offset = end + 1
        blobs[oid] = raw[offset:offset + sizes[oid]]
        offset += sizes[oid] + 1
    return blobs


def dependency_graph(files, contents, gaps, revision):
    """Resolve static local imports to tracked files without loading project code."""
    graph = {p: set() for p in files if p.endswith(PY_EXT + JS_EXT)}
    py_names = {}
    for path in sorted(graph):
        if path.endswith(PY_EXT):
            name = path[:-3].replace("/", ".")
            if name.endswith(".__init__"):
                name = name[:-9]
            py_names.setdefault(name, set()).add(path)
            if name.startswith("src."):
                py_names.setdefault(name[4:], set()).add(path)

    def python_target(name):
        matches = py_names.get(name, set())
        return next(iter(matches)) if len(matches) == 1 else None

    for path in sorted(graph):
        source = contents.get(path)
        if source is None:
            continue
        if path.endswith(PY_EXT):
            try:
                nodes = ast.walk(ast.parse(source, filename=path))
            except (SyntaxError, ValueError, UnicodeError):
                gaps.append({"revision": revision, "path": path, "reason": "python_parse"})
                continue
            for node in nodes:
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        target = python_target(alias.name)
                        if target and target != path:
                            graph[path].add(target)
                elif isinstance(node, ast.ImportFrom):
                    parts = path.split("/")[:-1]
                    if node.level:
                        if node.level > len(parts):
                            gaps.append({"revision": revision, "path": path, "reason": "relative_python_import"})
                            continue
                        prefix = parts[:len(parts) - node.level + 1]
                        name = ".".join(prefix + ([node.module] if node.module else []))
                    else:
                        name = node.module or ""
                    for alias in node.names:
                        child = python_target(name + "." + alias.name) if name else python_target(alias.name)
                        target = child or python_target(name)
                        if target and target != path:
                            graph[path].add(target)
                    if node.level and not python_target(name) and not any(
                        python_target(name + "." + a.name) for a in node.names
                    ):
                        gaps.append({"revision": revision, "path": path, "reason": "unresolved_python_import"})
        else:
            for spec in js_imports(source):
                if not spec.startswith("."):
                    continue
                base = posixpath.normpath(posixpath.join(posixpath.dirname(path), spec))
                candidates = [base] + [base + ext for ext in JS_EXT]
                if base.endswith((".js", ".mjs", ".cjs")):
                    candidates += [posixpath.splitext(base)[0] + ext for ext in JS_EXT]
                candidates += [base + "/index" + ext for ext in JS_EXT]
                target = next((p for p in candidates if p in graph), None)
                if target and target != path:
                    graph[path].add(target)
                elif target is None:
                    gaps.append({"revision": revision, "path": path, "reason": "unresolved_js_import", "specifier": spec})
    return graph


def cyclic_edges(graph):
    """Find edges within strongly connected components using iterative DFS."""
    seen, order = set(), []
    for root in sorted(graph):
        if root in seen:
            continue
        seen.add(root)
        stack = [(root, iter(sorted(graph[root])))]
        while stack:
            node, children = stack[-1]
            child = next(children, None)
            if child is None:
                order.append(node)
                stack.pop()
            elif child not in seen:
                seen.add(child)
                stack.append((child, iter(sorted(graph[child]))))
    reverse = {p: set() for p in graph}
    for path, targets in graph.items():
        for target in targets:
            reverse[target].add(path)
    components = {}
    for root in reversed(order):
        if root in components:
            continue
        components[root] = root
        stack = [root]
        while stack:
            for child in reverse[stack.pop()]:
                if child not in components:
                    components[child] = root
                    stack.append(child)
    return {(p, q) for p, targets in graph.items() for q in targets if components[p] == components[q]}


def tangle_report(repo, base, target):
    trees = [git_tree(repo, sha) for sha in (base, target)]
    paths = set().union(*(set(tree) for tree in trees))
    # Bound analysis of individual files; Git's numstat still supplies the LOC balance.
    limit = 2 * 1024 * 1024
    relevant = {p for p in paths if p.lower().endswith(SCRIPT_EXT) or trees[0].get(p) != trees[1].get(p)}
    for path in relevant:
        for tree in trees:
            if path in tree and tree[path][1] is None:
                raise ValueError(f"{path}: required Git blob has unavailable size (BAD)")
    eligible = {p for p in relevant if all(tree.get(p, ("", 0))[1] <= limit for tree in trees)}
    blobs = git_blobs(repo, trees, eligible)
    gaps = []
    sources, duplicates = [], []
    for revision, tree in zip(("base", "target"), trees):
        contents, groups = {}, {}
        for path, (oid, _, _) in sorted(tree.items()):
            if path not in relevant:
                continue
            if path not in eligible:
                gaps.append({"revision": revision, "path": path, "reason": "file_over_2_mib"})
                continue
            data = blobs[oid]
            if b"\0" in data:
                continue
            try:
                source = data.decode("utf-8-sig")
            except UnicodeDecodeError:
                if path.endswith(SCRIPT_EXT):
                    gaps.append({"revision": revision, "path": path, "reason": "non_utf8"})
                continue
            contents[path] = source
            if path.endswith(SCRIPT_EXT) and source.strip():
                digest = hashlib.sha256(source.replace("\r\n", "\n").encode()).hexdigest()
                groups.setdefault(digest, []).append(path)
        sources.append(contents)
        duplicates.append([group for group in groups.values() if len(group) > 1])
    graphs = [dependency_graph(tree, src, gaps, rev) for tree, src, rev in zip(trees, sources, ("base", "target"))]
    edges = [{(p, q) for p, targets in graph.items() for q in targets} for graph in graphs]
    cycles = [cyclic_edges(graph) for graph in graphs]
    sizes = []
    for path, source in sorted(sources[1].items()):
        lines = len(source.splitlines())
        old = len(sources[0].get(path, "").splitlines())
        if lines > 800 and lines > old:
            sizes.append({"path": path, "base_lines": old, "target_lines": lines})
    new_duplicates = [group for group in duplicates[1]
                      if not any(set(group) <= set(old) for old in duplicates[0])]
    large_delta = sum(
        int(len(sources[1].get(p, "").splitlines()) > 800)
        - int(len(sources[0].get(p, "").splitlines()) > 800)
        for p in eligible
    )
    duplicate_pairs = [sum(len(g) * (len(g) - 1) // 2 for g in groups) for groups in duplicates]
    added = removed = 0
    for row in git_read(repo, "diff", "--no-ext-diff", "--no-textconv", "--no-renames",
                        "--numstat", "-z", base, target, "--").split(b"\0"):
        if row:
            plus, minus, _ = row.split(b"\t", 2)
            if plus == b"-" or minus == b"-":
                continue
            added += int(plus)
            removed += int(minus)
    return {
        "ok": True, "base": base.lower(), "target": target.lower(),
        "loc": {"added": added, "removed": removed, "net": added - removed},
        "delta": {"files_over_800": large_delta, "imports": len(edges[1]) - len(edges[0]),
                  "cyclic_edges": len(cycles[1]) - len(cycles[0]),
                  "duplicate_pairs": duplicate_pairs[1] - duplicate_pairs[0]},
        "growing_files_over_800": sizes,
        "new_imports": [list(edge) for edge in sorted(edges[1] - edges[0])],
        "new_cyclic_edges": [list(edge) for edge in sorted(cycles[1] - cycles[0])],
        "new_duplicate_groups": sorted(new_duplicates),
        "gaps": sorted(gaps, key=lambda gap: json.dumps(gap, sort_keys=True)),
        "limitations": ["Static Python and relative JS/TS imports only; aliases and dynamic imports may be missed.",
                        "Cycles are reported as newly cyclic edges, including edges through unchanged files.",
                        "Duplicates use whole-script content with normalized line endings; binary files do not count in LOC.",
                        "Files over 2 MiB and non-UTF-8 sources may be omitted from analysis."],
    }


def inventory_tangle(states):
    """Report the same bounded static metrics as the Git revision report."""
    gaps, graphs, sources, duplicates = [], [], [], []
    relevant = {p for p in states[0].keys() | states[1].keys()
                if p.endswith(SCRIPT_EXT) or states[0].get(p) != states[1].get(p)}
    for revision, files in zip(("base", "target"), states):
        contents, groups = {}, {}
        for path, data in sorted(files.items()):
            if path not in relevant:
                continue
            if len(data) > 2 * 1024 * 1024:
                gaps.append({"revision": revision, "path": path, "reason": "file_over_2_mib"})
                continue
            if b"\0" in data:
                continue
            try:
                contents[path] = data.decode("utf-8-sig")
            except UnicodeDecodeError:
                if path.endswith(SCRIPT_EXT):
                    gaps.append({"revision": revision, "path": path, "reason": "non_utf8"})
                continue
            if path.endswith(SCRIPT_EXT) and contents[path].strip():
                sha = hashlib.sha256(contents[path].replace("\r\n", "\n").encode()).hexdigest()
                groups.setdefault(sha, []).append(path)
        graphs.append(dependency_graph(files, contents, gaps, revision))
        sources.append(contents)
        duplicates.append([group for group in groups.values() if len(group) > 1])
    edges = [{(p, q) for p, targets in graph.items() for q in targets} for graph in graphs]
    cycles = [cyclic_edges(graph) for graph in graphs]
    sizes = [{"path": p, "base_lines": len(sources[0].get(p, "").splitlines()),
              "target_lines": len(s.splitlines())} for p, s in sorted(sources[1].items())
             if len(s.splitlines()) > 800 and len(s.splitlines()) > len(sources[0].get(p, "").splitlines())]
    pairs = [sum(len(g) * (len(g) - 1) // 2 for g in groups) for groups in duplicates]
    large = sum(int(len(sources[1].get(p, "").splitlines()) > 800)
                - int(len(sources[0].get(p, "").splitlines()) > 800) for p in relevant)
    added = removed = 0
    for path in relevant:
        old, new = states[0].get(path, b""), states[1].get(path, b"")
        if old == new or b"\0" in old + new:
            continue
        for op, a, b, c, d in difflib.SequenceMatcher(None, old.splitlines(), new.splitlines(), autojunk=False).get_opcodes():
            if op != "equal":
                removed += b - a
                added += d - c
    return {"ok": True, "loc": {"added": added, "removed": removed, "net": added - removed},
            "delta": {"files_over_800": large, "imports": len(edges[1]) - len(edges[0]),
                      "cyclic_edges": len(cycles[1]) - len(cycles[0]), "duplicate_pairs": pairs[1] - pairs[0]},
            "growing_files_over_800": sizes, "new_imports": sorted(edges[1] - edges[0]),
            "new_cyclic_edges": sorted(cycles[1] - cycles[0]),
            "new_duplicate_groups": sorted(g for g in duplicates[1] if not any(set(g) <= set(old) for old in duplicates[0])),
            "gaps": sorted(gaps, key=lambda gap: json.dumps(gap, sort_keys=True)),
            "limitations": ["Static Python and relative JS/TS imports only; dynamic imports and aliases may be missed.",
                            "Files over 2 MiB and non-UTF-8 sources may be omitted from analysis."]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", choices=("plan", "pre-install", "release", "wip"))
    parser.add_argument("--card", type=Path)
    parser.add_argument("--tasks-dir", type=Path)
    parser.add_argument("--diff", type=Path)
    parser.add_argument("--base-approval", type=Path, help="Independent approval file for a JSONL base inventory")
    parser.add_argument("--tangle-report", action="store_true")
    parser.add_argument("--base")
    parser.add_argument("--target")
    parser.add_argument("--repo", type=Path)
    parser.add_argument("--version", action="version", version="CUX guard Q76.4-2")
    args = parser.parse_args(argv)
    try:
        if args.tangle_report:
            if any((args.stage, args.card, args.tasks_dir, args.diff, args.base_approval)):
                raise ValueError("--tangle-report cannot be combined with stage options")
            result = tangle_report(args.repo or Path.cwd(), args.base, args.target)
            print(json.dumps(result, ensure_ascii=True, sort_keys=True))
            return 0
        if not args.stage or args.tasks_dir is None or args.base:
            raise ValueError("--stage and --tasks-dir are required for stage checks")
        if args.stage != "wip" and args.card is None:
            raise ValueError("--card is required for this stage")
        if args.stage == "wip" and args.target is not None:
            raise ValueError("--target is not applicable to wip")
        card_bytes = args.card.read_bytes() if args.card else None
        card = read_json(args.card, card_bytes) if args.card else {}
        zone_data = None
        if args.base_approval and "closed_inventory" not in card:
            raise ValueError("--base-approval requires a closed inventory")
        diff_bytes = args.diff.read_bytes() if args.diff else None
        diff = diff_bytes.decode("utf-8-sig") if diff_bytes is not None else None
        if "closed_inventory" in card:
            if args.repo or args.target:
                raise ValueError("closed inventory cannot be combined with --repo or --target")
            spec = importlib.util.spec_from_file_location("cux_inventory", Path(__file__).with_name("cux_inventory.py"))
            inventory = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(inventory)
            config = card["closed_inventory"]
            if args.base_approval and (not isinstance(config, dict) or config.get("base_format", "json") != "jsonl"):
                raise ValueError("--base-approval applies only to JSONL")
            approval_bytes = inventory.read_approval(args.base_approval) if args.base_approval else None
            def verify_inventory():
                return inventory.verify(config, args.stage, diff, args.base_approval, (args.card, args.diff))
            states, manifests = verify_inventory()
            zone_data = states
            if card.get("module") != config["component"]:
                raise ValueError("card module differs from inventory component")
            if "project" in card and card["project"] != config["project"]:
                raise ValueError("card project differs from inventory project")
            if card.get("status") not in STATUSES or not isinstance(card.get("id"), str) or not card["id"].strip():
                raise ValueError("closed card requires valid id and status")
            if card.get("updated_at") != config["wip"]["updated_at"]:
                raise ValueError("card and versioned WIP timestamps differ")
            timestamp(config["wip"]["updated_at"])
            age = (datetime.now(timezone.utc) - timestamp(config["wip"]["updated_at"])).total_seconds() / 3600
            if age < 0 or (args.stage == "wip" and (card.get("status") == "STALE_WIP" or (card.get("status") == "WIP" and age > 24))):
                raise ValueError("closed WIP timestamp is future or stale")
            if not isinstance(card.get("base"), str) or card["base"] != manifests[0][0]:
                raise ValueError("closed base must match approved inventory SHA-256")
            if args.stage in ("pre-install", "release") and not diff:
                raise ValueError("full content diff required")
            changed = {p for p in states[0].keys() | states[1].keys()
                       if states[0].get(p) != states[1].get(p)}
            declared = card.get("changed_files")
            if (not isinstance(declared, list) or not all(isinstance(p, str) for p in declared)
                    or len(declared) != len(set(declared)) or set(declared) != changed):
                raise ValueError("changed_files differs from actual inventory changes")
        elif args.stage != "wip":
            cwd = Path.cwd().resolve()
            if args.repo is not None or args.target is not None or any((p / ".git").exists() for p in (cwd, *cwd.parents)):
                zones = sibling_module("cux_zones")
                base = card.get("base")
                zone_data, diff = zones.git_inputs(args.repo, args.target, base if valid_git_base(base) else None,
                                                   args.stage, diff,
                                                   git_read, git_tree, git_blobs, parse_diff)
        result = check(card, args.tasks_dir, args.stage, diff,
                       zone_data=zone_data,
                       inventory_verification=_VERIFIED_INVENTORY if "closed_inventory" in card else None)
        if "closed_inventory" in card:
            result["tangle"] = inventory_tangle(states)
            if result["tangle"]["new_cyclic_edges"]:
                result["errors"].append({"code": "TANGLE", "message": "new cyclic dependencies"})
                result["ok"] = False
            if (args.card.read_bytes() != card_bytes
                    or (args.diff and args.diff.read_bytes() != diff_bytes)
                    or verify_inventory() != (states, manifests)
                    or (args.base_approval and inventory.read_approval(args.base_approval) != approval_bytes)):
                raise ValueError("closed inventory inputs changed during stage check")
    except (OSError, ValueError, TypeError) as exc:
        result = {"ok": False, "stage": args.stage, "errors": [{"code": "INPUT", "message": str(exc)}], "warnings": [], "findings": []}
    print(json.dumps(result, ensure_ascii=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Responsibility boundaries for the optional project zone contract."""

import fnmatch
import json
import difflib
import os
import re
import sys
from pathlib import Path, PurePosixPath

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import cux_artifacts_telemetry as telemetry
import cux_zones_security as security

LOCK_FILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
              "Cargo.lock", "poetry.lock", "go.sum", "composer.lock"}


def lock_file(path):
    return bool(path) and PurePosixPath(path).name in LOCK_FILES


def code_for_loc(path, data):
    parts = PurePosixPath(path).parts
    name = parts[-1].lower()
    if (lock_file(path) or "tests" in parts or fnmatch.fnmatchcase(name, "test_*.py")
            or ".test." in name or ".spec." in name or name.endswith((".json", ".md"))):
        return False
    return (name.endswith((".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
                           ".ps1", ".psm1", ".sh", ".bash", ".zsh", ".cmd", ".bat",
                           ".c", ".h", ".cpp", ".hpp", ".cs", ".go", ".rs", ".java",
                           ".kt", ".rb", ".php", ".swift", ".sql", ".html", ".css", ".scss"))
            or name in ("dockerfile", "makefile") or data.startswith(b"#!"))


def _fixture_path(path):
    return any(part.lower() in ("fixture", "fixtures", "__fixtures__")
               for part in PurePosixPath(path.replace("\\", "/")).parts)


def _source_splice(expression, source_vars):
    for left in source_vars:
        left_ref = re.escape(left)
        for right in source_vars - {left}:
            right_ref = re.escape(right)
            if (re.search(rf"\b{left_ref}\b\s*(?:\+|\.\s*(?:concat|replace)\s*\()[^;]*\b{right_ref}\b", expression)
                    or (re.search(rf"\$\{{\s*{left_ref}\s*\}}", expression)
                        and re.search(rf"\$\{{\s*{right_ref}\s*\}}", expression))):
                return True
    return False


def _test_statements(text):
    js_test = re.compile(r"^\s*(?:test|it)(?:\.(?:only|skip|concurrent))*\s*\(")
    py_test = re.compile(r"^(\s*)(?:async\s+)?def\s+test_\w+\s*\(")
    tokens = re.compile(
        r"""(?P<quoted>'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`)"""
        r"|(?P<comment>//[^\n]*|#[^\n]*|/\*[\s\S]*?\*/)"
        r"|(?P<join>\n\s*\+(?!\+))"
        r"|(?P<end>[;\n])"
    )
    scope = indent = None
    depth = start = 0
    raw, visible = [], []
    for token in tokens.finditer(text + "\n"):
        segment = text[start:token.start()]
        raw.append(segment)
        visible.append(segment)
        start = token.end()
        if token.lastgroup == "quoted":
            literal = token.group()
            raw.append(literal)
            # Preserve interpolation references without exposing string punctuation as code.
            masked = [" "] * len(literal)
            if literal.startswith("`"):
                for ref in re.finditer(r"\$\{\s*[\w$]+\s*\}", literal):
                    masked[ref.start():ref.end()] = ref.group()
            visible.append("".join(masked))
            continue
        if token.lastgroup == "comment":
            raw.append(" ")
            visible.append(" ")
            continue
        if token.lastgroup == "join":
            raw.append(" + ")
            visible.append(" + ")
            continue

        line, code = "".join(raw), "".join(visible)
        raw.clear()
        visible.clear()
        if not code.strip():
            continue
        header = py_test.match(code)
        js_header = js_test.match(code)
        if header:
            scope, indent, depth = token.start(), len(header.group(1)), 0
        elif js_header:
            scope, indent, depth = token.start(), None, 0
        elif indent is not None and len(code) - len(code.lstrip()) <= indent:
            scope = indent = None

        depth += code.count("(") - code.count(")")
        in_js_test = scope is not None and indent is None
        tail = line.rstrip()
        continued = tail.endswith("+") and not tail.endswith("++")
        if token.group() == "\n" and (continued or depth > int(in_js_test)):
            raw.append(line + " ")
            visible.append(code + " ")
            depth = 1 if in_js_test else 0
            continue
        if js_header:
            callback = re.search(r"(?:=>|function\s*\([^)]*\))\s*\{", code)
            if callback:
                line, code = line[callback.end():], code[callback.end():]
        yield scope, line, code
        if in_js_test and depth <= 0:
            scope = None
        if scope is None:
            depth = 0


def _fake_source_test(path, added):
    if not isinstance(path, str) or not isinstance(added, list) or not security.is_test_source_path(path):
        return False

    lines = [line for line in added if isinstance(line, str)]
    code_path = re.compile(r"['\"`]([^'\"`\r\n]*\.(?:js|mjs|cjs|ts|tsx|jsx|py))['\"`]", re.I)
    reader = re.compile(r"\b(?:readFileSync|readFile|read_text|readText|open)\s*\([^)]*\)", re.I)
    assignment = re.compile(r"^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*(.*)$")
    marker = re.compile(r"\b(?:indexOf|index|find)\s*\(\s*(['\"`])(?:async\s+)?(?:function|def|class)\b", re.I)
    ast_or_lint = re.compile(
        r"\b(?:ast\s*\.\s*parse|(?:acorn|babel|espree|meriyah|swc|parser)\s*\.\s*parse|"
        r"(?:ts|typescript)\s*\.\s*createSourceFile|createSourceFile|lintText|ESLint)\s*\(((?:[^()]|\([^()]*\))*)\)",
        re.I,
    )
    vm_call = re.compile(r"\bvm\s*\.\s*runIn[A-Za-z]*\s*\(([^\n)]*)", re.I)
    vm_script = re.compile(r"\bnew\s+vm\s*\.\s*Script\s*\(([^\n)]*)", re.I)
    py_exec = re.compile(r"\bexec\s*\(([^\n)]*)", re.I)

    path_vars, source_vars, extracted_vars = set(), set(), set()
    marked, sliced = set(), set()
    # Each assignment has its own identity, even when a test shadows an outer name.
    splices = {}
    unparsed_splices = set()
    outer = path_vars, source_vars, extracted_vars, marked, sliced, splices
    current_scope = None
    for position, (scope, line, code) in enumerate(_test_statements("\n".join(lines))):
        if scope != current_scope:
            bindings = outer if scope is None else tuple(values.copy() for values in outer)
            path_vars, source_vars, extracted_vars, marked, sliced, splices = bindings
            current_scope = scope

        assigned = assignment.match(line)
        target, rhs = assigned.groups() if assigned else (None, line)
        if assigned:
            code = code[assigned.start(2):]
        extracted = False
        for var in source_vars:
            receiver = rf"\b{re.escape(var)}\s*\.\s*"
            if (re.search(receiver + r"(?:slice|substring)\s*\(", code)
                    or re.search(rf"\b{re.escape(var)}\s*\[[^\]\n]*:[^\]\n]*\]", code)):
                sliced.add(var)
                extracted = True
            if re.search(receiver + r"(?:indexOf|index|find)\s*\(", code) and marker.search(rhs):
                marked.add(var)
        if marked & sliced:
            return True

        # Only the actual AST/lint argument is exempt. Track assigned splices until used.
        for match in ast_or_lint.finditer(code):
            for var, origin in splices.items():
                if re.search(rf"\b{re.escape(var)}\b", match.group(1)):
                    unparsed_splices.discard(origin)
        expression = ast_or_lint.sub("", code)
        splice = _source_splice(expression, source_vars)
        if splice and not target:
            return True
        for pattern in (vm_call, vm_script, py_exec):
            for match in pattern.finditer(code):
                if splice or any(re.search(rf"\b{re.escape(var)}\b", match.group(1))
                                 for var in marked | sliced | extracted_vars | splices.keys()):
                    return True

        if target:
            # Evaluate the right-hand side before replacing the old binding.
            literals = code_path.findall(rhs)
            direct_path = any(not security.is_test_source_path(value) and not _fixture_path(value) for value in literals)
            reads_source = reader.search(code) and (
                direct_path or (not literals and any(re.search(rf"\b{re.escape(var)}\b", code)
                                                     for var in path_vars))
            )
            splices.pop(target, None)
            for names in (path_vars, source_vars, extracted_vars, marked, sliced):
                names.discard(target)
            if splice:
                splices[target] = position
                unparsed_splices.add(position)
            if extracted:
                extracted_vars.add(target)
            if reads_source:
                source_vars.add(target)
            elif direct_path:
                path_vars.add(target)
    return bool(unparsed_splices)


def path_parts(value, glob=False):
    if (not isinstance(value, str) or not value or "\\" in value or ":" in value
            or value.startswith("/") or str(PurePosixPath(value)) != value
            or any(p in ("", ".", "..") for p in value.split("/"))
            or (not glob and any(c in value for c in "*?"))):
        raise ValueError(f"invalid zone path: {value!r}")
    return value.split("/")


def matches(path, pattern):
    parts, mask = path_parts(path), path_parts(pattern, glob=True)

    def match(i, j):
        if j == len(mask):
            return i == len(parts)
        if mask[j] == "**":
            return match(i, j + 1) or (i < len(parts) and match(i + 1, j))
        return i < len(parts) and fnmatch.fnmatchcase(parts[i], mask[j]) and match(i + 1, j + 1)

    return match(0, 0)


def policy(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate zone key: {key}")
            result[key] = value
        return result

    obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if not isinstance(obj, dict) or obj.get("mode") not in ("warn", "enforce"):
        raise ValueError("zones mode must be warn or enforce")
    zones = obj.get("zones")
    if not isinstance(zones, dict) or not zones:
        raise ValueError("zones must be a nonempty object")
    for name, zone in zones.items():
        if not isinstance(name, str) or not name or not isinstance(zone, dict):
            raise ValueError("invalid zone")
        for key in ("clean_zone", "legacy_freeze"):
            if not isinstance(zone.get(key), list):
                raise ValueError(f"{name}: {key} must be a list")
            for pattern in zone[key]:
                path_parts(pattern, glob=True)
        if "streams" in zone and (not isinstance(zone["streams"], list)
                                  or any(s not in ("A", "B", "C", "D", "E") for s in zone["streams"])):
            raise ValueError(f"{name}: invalid streams")
        for key in ("shared", "requires_extra_approval"):
            if key in zone and not isinstance(zone[key], bool):
                raise ValueError(f"{name}: {key} must be boolean")
        if "security_sensitive" in zone and not isinstance(zone["security_sensitive"], bool):
            raise ValueError(f"{name}: security_sensitive must be boolean")
        if "performance_sensitive" in zone and not isinstance(zone["performance_sensitive"], bool):
            raise ValueError(f"{name}: performance_sensitive must be boolean")
        zone.setdefault("performance_sensitive", False)
    return obj


def in_zone(path, patterns):
    return any(matches(path, p) for p in patterns)


def zone_path_owners(zones, path):
    """Return every matching zone and kind, using the canonical glob rules."""
    path_parts(path)
    return [(name, kind) for name, zone in zones.items()
            for kind in ("clean_zone", "legacy_freeze")
            if in_zone(path, zone[kind])]


def authorize_zone_paths(zones, card, paths):
    """Check path ownership, streams and referenced approval for each target."""
    module, stream = card.get("module"), card.get("stream")
    extra = card.get("extra_allowed_paths", [])
    if not isinstance(extra, list):
        raise ValueError("extra_allowed_paths must be a list")
    for path in extra:
        path_parts(path)
    approved = isinstance(card.get("approval_ref"), str) and bool(card["approval_ref"].strip())
    issues = []
    for path in sorted(set(paths)):
        owned = zone_path_owners(zones, path)
        if not owned:
            issues.append(("UNMAPPED_PATH", path))
            continue
        if len(owned) != 1:
            issues.append(("AMBIGUOUS_ZONE", path))
            continue
        owner, kind = owned[0]
        zone = zones[owner]
        if owner != module and path not in extra:
            issues.append(("ZONE_BOUNDARY", path))
        if "streams" in zone and stream not in zone["streams"]:
            issues.append(("ZONE_BOUNDARY", f"stream is not allowed for {owner}"))
        if zone.get("requires_extra_approval") and not approved:
            issues.append(("ZONE_BOUNDARY", f"{owner} requires approval_ref"))
    return issues


def text_lines(data):
    """Count UTF-8 text lines using the same convention as Tangle reports."""
    if data is None or b"\0" in data:
        return None
    try:
        return len(data.decode("utf-8-sig").splitlines())
    except UnicodeDecodeError:
        return None


def text_source(path, data):
    name = PurePosixPath(path).name.lower()
    return (name.endswith((".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
                           ".ps1", ".psm1", ".psd1", ".sh", ".bash", ".zsh", ".cmd", ".bat",
                           ".c", ".h", ".cpp", ".hpp", ".cs", ".go", ".rs", ".java", ".kt",
                           ".rb", ".php", ".swift", ".sql", ".html", ".css", ".scss", ".xml", ".svg",
                           ".json", ".jsonl", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
                           ".md", ".rst", ".txt", ".patch", ".diff"))
            or name in (".gitignore", ".gitattributes", ".editorconfig", "dockerfile", "makefile")
            or data.startswith((b"#!", b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff", b"\0\0\xfe\xff")))


def git_inputs(repo, target, base, stage, diff, read, tree, blobs, parse):
    """Read the approved base and actual Git target, including working changes."""
    explicit = repo is not None or target is not None
    if target is not None and (not isinstance(target, str) or not re.fullmatch(r"[0-9a-fA-F]{40}", target)):
        raise ValueError("target must be a full 40-character commit SHA")
    root = Path(repo or Path.cwd()).resolve()
    if not explicit:
        root = next((p for p in (root, *root.parents) if (p / ".git").exists()), None)
        if root is None:
            return None, diff
    top = Path(read(root, "rev-parse", "--show-toplevel").decode().strip()).resolve()
    if top != root:
        raise ValueError("--repo must identify the Git root")
    if base is None:
        if explicit or (root / "cux-zones.json").exists():
            raise ValueError("zones require a valid card base")
        return None, diff
    try:
        base = read(root, "rev-parse", "--verify", base + "^{commit}").decode().strip()
    except ValueError:
        if explicit or (root / "cux-zones.json").exists():
            raise
        return None, diff
    old_tree = tree(root, base)
    new_tree = tree(root, target) if target is not None else None
    if "cux-zones.json" not in old_tree and (
            "cux-zones.json" not in new_tree if new_tree is not None else not (root / "cux-zones.json").exists()):
        return None, diff
    actual = diff
    changed = set()
    if stage in ("pre-install", "release"):
        args = ["diff", "--no-ext-diff", "--no-textconv", "--find-renames", base]
        if target:
            args.append(target)
        actual = read(root, *args, "--").decode("utf-8-sig")
        if not target:
            untracked = read(root, "ls-files", "--others", "--exclude-standard", "-z")
            for entry in untracked.split(b"\0"):
                if not entry:
                    continue
                path = entry.decode("utf-8", "surrogateescape")
                changed.add(path)
                data = working_bytes(root, path)
                actual += f"diff --git a/{path} b/{path}\nnew file mode 100644\n"
                try:
                    source = data.decode("utf-8")
                    if "\0" in source:
                        raise UnicodeError()
                except UnicodeError:
                    actual += f"Binary files /dev/null and b/{path} differ\n"
                    continue
                for line in difflib.unified_diff([], source.splitlines(keepends=True), "/dev/null", "b/" + path):
                    actual += line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
        def paths(text):
            return {p for f in parse(text) for p in (f["old"], f["new"]) if p} if text else set()
        if diff is None or paths(diff) != paths(actual):
            raise ValueError("supplied diff paths differ from Git changes")
        changed |= paths(actual)

    suffixes = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
    def relevant(path):
        return path == "cux-zones.json" or (stage in ("pre-install", "release") and (path in changed or path.endswith(suffixes)))

    def contents(entries):
        data = blobs(root, [entries], {p for p in entries if relevant(p)})
        return {p: data[entry[0]] if relevant(p) else None for p, entry in entries.items()
                if relevant(p) or stage in ("pre-install", "release")}

    before = contents(old_tree)
    if new_tree is not None:
        after = contents(new_tree)
    else:
        names = read(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
        after = {}
        for entry in names.split(b"\0"):
            if entry:
                path = entry.decode("utf-8", "surrogateescape")
                if (relevant(path) or stage in ("pre-install", "release")) and (root / path).exists():
                    after[path] = working_bytes(root, path) if relevant(path) else None
    return (before, after), actual


def working_bytes(root, path):
    path_parts(path)
    file = root / path
    if any(p.is_symlink() for p in file.parents if p != root and root in p.parents):
        raise ValueError(f"linked directory: {path}")
    if file.is_symlink():
        return os.fsencode(os.readlink(file))
    return file.read_bytes()


def security_issues(card, stage, files, before_zones, target_zones):
    if stage not in ("pre-install", "release"):
        return []
    issues = []
    reviewed = isinstance(card.get("security_review_ref"), str) and bool(card["security_review_ref"].strip())
    gated_paths = set()

    def sensitive(path, policy_zones):
        return any(zone.get("security_sensitive") is True
                   and (in_zone(path, zone["clean_zone"]) or in_zone(path, zone["legacy_freeze"]))
                   for zone in policy_zones.values())

    for file in files:
        old_path, new_path = file["old"], file["new"]
        touched_sensitive = ((old_path and sensitive(old_path, before_zones))
                             or (new_path and sensitive(new_path, target_zones)))
        if touched_sensitive and not reviewed and (old_path, new_path) not in gated_paths:
            gated_paths.add((old_path, new_path))
            issues.append({"code": "SECURITY_GATE_REQUIRED",
                           "message": f"{old_path or '(new)'} -> {new_path or '(deleted)'}: security_review_ref required"})
        path = new_path or old_path
        if _fake_source_test(path, file.get("added", [])):
            issues.append({"code": "FAKE_SOURCE_TEST", "message": f"{path}: source text used as a test"})
        issues.extend(security.scan_added(path, file.get("added", []), reviewed))
    return issues


@telemetry.capture("cux_zones", 1)
def check_zones(card, stage, before, after, files, graph, cycles=None, service=None):
    """Use the base policy throughout a change, including policy deletion."""
    name = "cux-zones.json"
    raw = before.get(name)
    if raw is None:
        raw = after.get(name)
    if raw is None:
        return None, security_issues(card, stage, files, {}, {})
    base_config = policy(before[name]) if before.get(name) is not None else None
    target_config = policy(after[name]) if after.get(name) is not None else base_config
    config = base_config or target_config
    zones, mode = config["zones"], config["mode"]
    module = card.get("module")
    zone = zones.get(module) if isinstance(module, str) else None
    extra = card.get("extra_allowed_paths", [])
    if not isinstance(extra, list):
        raise ValueError("extra_allowed_paths must be a list")
    for path in extra:
        path_parts(path)
    scope = {"clean_zone": zone["clean_zone"] if zone else [],
             "legacy_freeze": zone["legacy_freeze"] if zone else [],
             "extra_allowed_paths": extra, "mode": mode}
    issues = security_issues(card, stage, files,
                             base_config["zones"] if base_config else {}, target_config["zones"])
    if service is not None:
        had_files = bool(files)
        before = {path: data for path, data in before.items() if not service(path)}
        after = {path: data for path, data in after.items() if not service(path)}
        files = [dict(file,
                      old=None if file["old"] and service(file["old"]) else file["old"],
                      new=None if file["new"] and service(file["new"]) else file["new"])
                 for file in files if ((file["old"] and not service(file["old"]))
                                       or (file["new"] and not service(file["new"])))]
        if had_files and not files:
            return scope, issues

    def report(code, message):
        issues.append({"code": code, "message": message})

    changed = {p for f in files for p in (f["old"], f["new"]) if p}
    config_only = (card.get("allow_zones_edit") is True and
                   (changed == {name} if stage in ("pre-install", "release")
                    else card.get("changed_files") == [name]))
    if not zone and not config_only:
        report("ZONE_BOUNDARY", f"no zone for module {module}")
    elif zone and not config_only and "streams" in zone and card.get("stream") not in zone["streams"]:
        report("ZONE_BOUNDARY", f"stream is not allowed for {module}")
    approved = isinstance(card.get("approval_ref"), str) and bool(card["approval_ref"].strip())
    if zone and not config_only and zone.get("requires_extra_approval") and not approved:
        report("ZONE_BOUNDARY", f"{module} requires approval_ref")
    if stage not in ("pre-install", "release"):
        return scope, issues
    if name in changed and card.get("allow_zones_edit") is not True:
        report("ZONES_FILE_PROTECTED", name)
    def owners(path, policy_zones=zones):
        return zone_path_owners(policy_zones, path)

    coverage_issues = set()
    map_repair = (card.get("allow_zones_edit") is True and name in changed
                  and after.get(name) is not None and before.get(name) != after.get(name))

    def coverage(paths, policy_zones, historical=False):
        for path in sorted(paths):
            owned = owners(path, policy_zones)
            if not owned and path != name:
                if historical and map_repair and path not in changed:
                    continue
                coverage_issues.add(("UNMAPPED_PATH", path))
            elif len(owned) > 1:
                coverage_issues.add(("AMBIGUOUS_ZONE", f"{path}: {owned}"))

    coverage(set(before) | changed, zones, historical=True)
    coverage(set(after), target_config["zones"])
    for code, message in sorted(coverage_issues):
        report(code, message)
    root_owners = owners(name)
    root_policy = zones
    if not root_owners and map_repair:
        root_policy = target_config["zones"]
        root_owners = owners(name, root_policy)
    stream = card.get("stream")
    root_stream_allowed = (len(root_owners) == 1 and stream in ("A", "B", "C", "D", "E")
                           and ("streams" not in root_policy[root_owners[0][0]]
                                or stream in root_policy[root_owners[0][0]]["streams"]))
    # The caller verifies the referenced approval. Only an in-place, map-only
    # edit with complete target coverage can use structural checks for LOC.
    protected_map_edit = (
        config_only and approved and root_stream_allowed and mode == target_config["mode"] == "enforce"
        and len(files) == 1 and files[0]["old"] == files[0]["new"] == name
        and before.get(name) is not None and after.get(name) is not None
        and before[name] != after[name] and not coverage_issues
        and len(owners(name, target_config["zones"])) == 1
        and owners(name, target_config["zones"])[0][1] == "clean_zone"
        and all(kind != "legacy_freeze" for _, kind in owners(name))
    )
    if name in changed:
        scope["protected_map_loc"] = {"base": text_lines(before.get(name)),
                                      "target": text_lines(after.get(name)),
                                      "structural_checks": protected_map_edit}
    for code, message in authorize_zone_paths(zones, card, changed - {name}):
        if code == "ZONE_BOUNDARY" and not any(i["code"] == code and i["message"] == message for i in issues):
            report(code, message)
    for file in files:
        old_path, new_path = file["old"], file["new"]
        old_data, new_data = before.get(old_path), after.get(new_path)
        old, new = text_lines(old_data), text_lines(new_data)
        for path, data, count, other_count in ((old_path, old_data, old, new),
                                               (new_path, new_data, new, old)):
            if data is not None and count is None and (text_source(path, data) or other_count):
                report("ANALYSIS_GAP", f"{path}: unsupported text encoding for LOC")
        if new is not None and new_path:
            generated_lock = lock_file(new_path) and (not old_path or lock_file(old_path))
            clean = (any(kind == "clean_zone" for _, kind in owners(new_path)) or
                     any(kind == "clean_zone" for _, kind in owners(new_path, target_config["zones"])) or
                     (lock_file(new_path) and old_path and
                      any(kind == "clean_zone" for _, kind in owners(old_path))))
            if clean and new > 2500 and code_for_loc(new_path, new_data):
                report("CLEAN_LOC_WARN", f"{new_path}: {new} > 2500")
            if new_path == name or generated_lock:
                continue
            old_frozen = old_path and not lock_file(old_path) and any(kind == "legacy_freeze" for _, kind in owners(old_path))
            new_frozen = any(kind == "legacy_freeze" for _, kind in owners(new_path))
            if old_frozen or new_frozen:
                # A copy leaves its source in place and creates a new destination.
                baseline = old if old is not None and not lock_file(old_path) else 0
                if new_frozen and old_path != new_path and old_path in after:
                    baseline = text_lines(before.get(new_path)) or 0
                if new > baseline:
                    report("LEGACY_RATCHET", f"{old_path} -> {new_path}: {baseline} -> {new}")

    def edges(contents, revision):
        sources = {}
        gaps = []
        for path, data in contents.items():
            if path.endswith((".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
                if len(data) > 2 * 1024 * 1024:
                    gaps.append({"revision": revision, "path": path, "reason": "file_over_2_mib"})
                    continue
                if b"\0" in data:
                    gaps.append({"revision": revision, "path": path, "reason": "binary_script"})
                    continue
                try:
                    sources[path] = data.decode("utf-8-sig")
                except UnicodeDecodeError:
                    gaps.append({"revision": revision, "path": path, "reason": "non_utf8"})
                    continue
        result = graph(contents, sources, gaps, revision)
        return result, gaps

    renames = {f["old"]: f["new"] for f in files if f["old"] and f["new"] and f["old"] != f["new"]
               and f["old"] not in after}
    def clean_owners(path):
        policy_zones = zones
        owned = owners(path)
        if map_repair and not owned:
            policy_zones = target_config["zones"]
            owned = owners(path, policy_zones)
        return [(n, policy_zones[n]) for n, kind in owned if kind == "clean_zone"]

    def forbidden(src, dst):
        return any(a != b and not target.get("shared")
                   for a, _ in clean_owners(src) for b, target in clean_owners(dst))

    old_graph, old_gaps = edges(before, "base")
    new_graph, new_gaps = edges(after, "target")
    old_pairs = {(p, q) for p, targets in old_graph.items() for q in targets}
    new_pairs = {(p, q) for p, targets in new_graph.items() for q in targets}
    old_edges = {(renames.get(p, p), renames.get(q, q)) for p, q in old_pairs
                 if forbidden(p, q)}
    for src, dst in sorted(new_pairs - old_edges):
        if forbidden(src, dst):
            report("CLEAN_ZONE_ISOLATION", f"{src} -> {dst}")
    if cycles is not None:
        for src, dst in sorted(cycles(new_graph) - cycles(old_graph)):
            if owners(src) or owners(dst):
                report("TANGLE", f"new cyclic dependency: {src} -> {dst}")

    def gap_key(gap, renamed=False):
        path = gap["path"]
        return (renames.get(path, path) if renamed else path, gap["reason"], gap.get("specifier"))

    previous = {gap_key(g, True) for g in old_gaps}
    for gap in new_gaps:
        if owners(gap["path"]) and gap_key(gap) not in previous:
            report("ANALYSIS_GAP", f"{gap['path']}: {gap['reason']} {gap.get('specifier', '')}".rstrip())
    return scope, issues


if __name__ == "__main__":
    telemetry.wrap("cux_zones", lambda: None)()

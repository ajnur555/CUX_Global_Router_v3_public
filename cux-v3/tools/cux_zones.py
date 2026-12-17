"""Responsibility boundaries for the optional project zone contract."""

import fnmatch
import json
import difflib
import os
import re
from pathlib import Path, PurePosixPath


def path_parts(value, glob=False):
    if (not isinstance(value, str) or not value or "\\" in value or ":" in value
            or value.startswith("/") or str(PurePosixPath(value)) != value
            or any(p in ("", ".", "..") for p in value.split("/"))
            or (not glob and any(c in value for c in "*?[]"))):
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
    return obj


def in_zone(path, patterns):
    return any(matches(path, p) for p in patterns)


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
        return {p: data[entry[0]] for p, entry in entries.items() if relevant(p)}

    before = contents(old_tree)
    if new_tree is not None:
        after = contents(new_tree)
    else:
        names = read(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
        after = {}
        for entry in names.split(b"\0"):
            if entry:
                path = entry.decode("utf-8", "surrogateescape")
                if relevant(path) and (root / path).exists():
                    after[path] = working_bytes(root, path)
    return (before, after), actual


def working_bytes(root, path):
    path_parts(path)
    file = root / path
    if any(p.is_symlink() for p in file.parents if p != root and root in p.parents):
        raise ValueError(f"linked directory: {path}")
    if file.is_symlink():
        return os.fsencode(os.readlink(file))
    return file.read_bytes()


def check_zones(card, stage, before, after, files, graph):
    """Use the base policy throughout a change, including policy deletion."""
    name = "cux-zones.json"
    raw = before.get(name)
    if raw is None:
        raw = after.get(name)
    if raw is None:
        return None, []
    config = policy(raw)
    if after.get(name) is not None:
        policy(after[name])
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
    issues = []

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
    touched_owners = set()
    for path in sorted(changed):
        if path == name:
            continue
        touched_owners.update(n for n, z in zones.items()
                              if any(in_zone(path, z[k]) for k in ("clean_zone", "legacy_freeze")))
        if not any(in_zone(path, z[k]) for z in zones.values() for k in ("clean_zone", "legacy_freeze")) and path not in extra:
            report("UNMAPPED_PATH", path)
        elif not (in_zone(path, scope["clean_zone"]) or in_zone(path, scope["legacy_freeze"]) or path in extra):
            report("ZONE_BOUNDARY", path)
    for owner in sorted(touched_owners - {module} if isinstance(module, str) else touched_owners):
        owned = zones[owner]
        if "streams" in owned and card.get("stream") not in owned["streams"]:
            report("ZONE_BOUNDARY", f"stream is not allowed for {owner}")
        if owned.get("requires_extra_approval") and not approved:
            report("ZONE_BOUNDARY", f"{owner} requires approval_ref")
    for file in files:
        old_path, new_path = file["old"], file["new"]
        if any(p and in_zone(p, z["legacy_freeze"]) for z in zones.values() for p in (old_path, new_path)):
            old = len(before.get(old_path, b"").splitlines())
            new = len(after.get(new_path, b"").splitlines())
            if new > old:
                report("LEGACY_RATCHET", f"{old_path} -> {new_path}: {old} -> {new}")

    def edges(contents, revision):
        sources = {}
        for path, data in contents.items():
            if path.endswith((".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
                try:
                    sources[path] = data.decode("utf-8-sig")
                except UnicodeDecodeError:
                    continue
        gaps = []
        result = graph(contents, sources, gaps, revision)
        return {(p, q) for p, targets in result.items() for q in targets}

    renames = {f["old"]: f["new"] for f in files if f["old"] and f["new"] and f["old"] != f["new"]}
    def forbidden(src, dst):
        sources = [n for n, z in zones.items() if in_zone(src, z["clean_zone"])]
        targets = [n for n, z in zones.items() if in_zone(dst, z["clean_zone"])]
        return any(a != b and not zones[b].get("shared") for a in sources for b in targets)

    old_edges = {(renames.get(p, p), renames.get(q, q)) for p, q in edges(before, "base")
                 if forbidden(p, q)}
    for src, dst in sorted(edges(after, "target") - old_edges):
        if forbidden(src, dst):
            report("CLEAN_ZONE_ISOLATION", f"{src} -> {dst}")
    return scope, issues

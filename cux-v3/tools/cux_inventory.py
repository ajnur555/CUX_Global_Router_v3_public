"""Closed component inventory verification. All paths refer to the caller's local contour."""

import difflib
import argparse
import hashlib
import json
import os
import re
import stat
from pathlib import Path, PurePosixPath

VERSION = "Q76.4-1"
HASH = re.compile(r"[0-9a-f]{64}\Z")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def relative(name):
    if (not isinstance(name, str) or not name or "\\" in name or ":" in name
            or any(ord(c) < 32 or c in '<>"|?*' for c in name) or str(PurePosixPath(name)) != name
            or name.startswith("/") or any(
                p in (".", "..") or p.endswith((" ", "."))
                or re.fullmatch(r"(?i:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\..*)?", p)
                for p in name.split("/"))):
        raise ValueError(f"unsafe inventory path: {name!r}")
    return name


def checked(path):
    """Reject links, junctions and other reparse points along the entire path."""
    path = Path(os.path.abspath(path))
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError(f"linked path: {part}")
    return path


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_manifest(path, project, component):
    raw = checked(path).read_bytes()
    obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object)
    if not isinstance(obj, dict) or set(obj) != {"project", "component", "files"}:
        raise ValueError("invalid inventory structure")
    if (obj["project"], obj["component"]) != (project, component):
        raise ValueError("inventory scope differs")
    files = obj["files"]
    if not isinstance(files, dict):
        raise ValueError("inventory files must be an object")
    seen = set()
    for name, sha in files.items():
        relative(name)
        if name.casefold() in seen or not isinstance(sha, str) or not HASH.fullmatch(sha):
            raise ValueError(f"duplicate path or invalid SHA-256: {name}")
        seen.add(name.casefold())
    return digest(raw), files


def snapshot(root):
    root = checked(root)
    if not root.is_dir():
        raise ValueError("inventory root is not a directory")
    files, seen = {}, set()
    def visit(directory):
        for item in sorted(directory.iterdir()):
            checked(item)
            name = relative(item.relative_to(root).as_posix())
            if name.casefold() in seen:
                raise ValueError(f"ambiguous path: {name}")
            seen.add(name.casefold())
            mode = item.lstat().st_mode
            if stat.S_ISDIR(mode):
                visit(item)
            elif stat.S_ISREG(mode) and item.stat().st_nlink == 1:
                files[name] = item.read_bytes()
            else:
                raise ValueError(f"unsupported file: {name}")
    visit(root)
    return files


def full_diff(before, after):
    """Canonical UTF-8 unified diff, including missing final newline markers."""
    out = []
    for name in sorted(before.keys() | after.keys()):
        if before.get(name) == after.get(name):
            continue
        try:
            old = before.get(name, b"").decode("utf-8").splitlines(keepends=True)
            new = after.get(name, b"").decode("utf-8").splitlines(keepends=True)
        except UnicodeDecodeError as exc:
            raise ValueError(f"changed non-UTF-8 file: {name}") from exc
        if any("\0" in line for line in old + new):
            raise ValueError(f"changed binary file: {name}")
        out.append(f"diff --git a/{name} b/{name}\n")
        if name not in before:
            out.append("new file mode 100644\n")
        if name not in after:
            out.append("deleted file mode 100644\n")
        lines = list(difflib.unified_diff(old, new, "a/" + name if name in before else "/dev/null",
                                         "b/" + name if name in after else "/dev/null", lineterm="\n"))
        if not lines:
            # Empty-file additions and deletions still need a path and change marker.
            lines = [f"--- {'a/' + name if name in before else '/dev/null'}\n",
                     f"+++ {'b/' + name if name in after else '/dev/null'}\n"]
        for line in lines:
            out.append(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n")
    return "".join(out)


def verify(config, stage, diff):
    if not isinstance(config, dict):
        raise ValueError("closed_inventory must be an object")
    for key in ("base_root", "target_root", "base_manifest", "target_manifest"):
        if not isinstance(config.get(key), str) or not config[key].strip():
            raise ValueError(f"missing or invalid {key}")
    project, component = config.get("project"), config.get("component")
    if not all(isinstance(s, str) and s.strip() for s in (project, component)):
        raise ValueError("project and component required")
    consent = config.get("consent")
    if (config.get("no_clean_git_base") is not True or not isinstance(consent, dict)
            or consent.get("approved") is not True
            or (consent.get("project"), consent.get("component")) != (project, component)):
        raise ValueError("explicit closed inventory consent required")
    roots = [checked(config[k]) for k in ("base_root", "target_root")]
    if roots[0] == roots[1] or roots[0] in roots[1].parents or roots[1] in roots[0].parents:
        raise ValueError("inventory roots must be separate")
    manifests = [load_manifest(config[k], project, component) for k in ("base_manifest", "target_manifest")]
    if consent.get("base_sha256") != manifests[0][0]:
        raise ValueError("consent does not match base inventory SHA-256")
    state = config.get("wip")
    if not isinstance(state, dict) or not all(isinstance(state.get(k), str) and state[k].strip()
                                              for k in ("owner", "version", "reference", "updated_at")):
        raise ValueError("versioned WIP owner, version, reference and updated_at required")
    if state["reference"] != manifests[1][0]:
        raise ValueError("WIP reference must match target inventory SHA-256")
    states = [snapshot(root) for root in roots]
    names = {}
    for name in states[0].keys() | states[1].keys():
        parts = name.split("/")
        for count in range(1, len(parts) + 1):
            path = "/".join(parts[:count])
            folded = path.casefold()
            if folded in names and names[folded] != path:
                raise ValueError(f"ambiguous path across inventories: {path}")
            names[folded] = path
    for (_, expected), actual in zip(manifests, states):
        if {p: digest(data) for p, data in actual.items()} != expected:
            raise ValueError("inventory differs from actual files")
    if diff is None or diff != full_diff(*states):
        raise ValueError("full content diff differs from inventories")
    # Read the manifests and roots again after constructing the diff.
    for root, manifest, original, key in zip(roots, manifests, states, ("base_manifest", "target_manifest")):
        if load_manifest(config[key], project, component) != manifest or snapshot(root) != original:
            raise ValueError("inventory inputs changed during verification")
    return states, manifests


def main():
    parser = argparse.ArgumentParser(description="Create a closed inventory or its canonical diff")
    sub = parser.add_subparsers(dest="action", required=True)
    manifest = sub.add_parser("manifest")
    manifest.add_argument("root")
    manifest.add_argument("project")
    manifest.add_argument("component")
    manifest.add_argument("--output", required=True)
    delta = sub.add_parser("diff")
    delta.add_argument("base_root")
    delta.add_argument("target_root")
    delta.add_argument("--output", required=True)
    args = parser.parse_args()
    roots = [checked(args.root)] if args.action == "manifest" else [checked(args.base_root), checked(args.target_root)]
    output = Path(os.path.abspath(args.output))
    checked(output.parent)
    output_parts = tuple(part.casefold() for part in output.parts)
    if any(output_parts[:len(root.parts)] == tuple(part.casefold() for part in root.parts) for root in roots):
        raise ValueError("output must be outside inventory roots")
    if args.action == "manifest":
        result = {"project": args.project, "component": args.component,
                  "files": {p: digest(data) for p, data in snapshot(args.root).items()}}
        data = (json.dumps(result, ensure_ascii=True, sort_keys=True, indent=2) + "\n").encode("utf-8")
    else:
        data = full_diff(snapshot(args.base_root), snapshot(args.target_root)).encode("utf-8")
    with output.open("xb") as stream:
        stream.write(data)


if __name__ == "__main__":
    main()

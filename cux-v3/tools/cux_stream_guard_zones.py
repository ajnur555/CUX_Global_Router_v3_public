"""Apply zone checks without changing other stream guard gates."""


import os
import re
import subprocess
from pathlib import Path


FULL_SHA = re.compile(r"[0-9a-fA-F]{40}\Z")


def valid_git_base(base):
    return isinstance(base, str) and (base == "origin/main" or (
        re.fullmatch(r"origin/release/[^\s~^:?*\[\\]+", base) is not None
        and all(part not in ("", ".", "..") and not part.startswith(".")
                and not part.endswith((".", ".lock")) for part in base.split("/"))
        and ".." not in base and "@{" not in base))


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


def zone_git_inputs(zones, repo, target, base, stage, diff, parse_diff):
    data, actual = zones.git_inputs(repo, target, base if valid_git_base(base) else None,
                                    stage, diff, git_read, git_tree, git_blobs, parse_diff)
    if data is None or not valid_git_base(base):
        return data, actual
    try:
        import cux_artifacts_project as project
        ctx = project.resolve_project_context()
        root = Path(git_read(repo or Path.cwd(), "rev-parse", "--show-toplevel").decode().strip()).resolve(strict=True)
        if root != ctx.project_root:
            return data, actual
        links = set()
        for revision in (base, target) if target else (base,):
            for entry in git_read(root, "ls-tree", "-r", "-z", "--full-tree", revision).split(b"\0"):
                if entry:
                    meta, name = entry.split(b"\t", 1)
                    if meta.split()[0] in (b"120000", b"160000"):
                        links.add(name.decode("utf-8", "surrogateescape"))
        return ZoneData(data, root, links), actual
    except (OSError, ValueError, UnicodeError):
        return data, actual


class ZoneData(tuple):
    def __new__(cls, data, root, links):
        value = super().__new__(cls, data)
        value.root, value.links = root, links
        return value


def service_path(path, data):
    if not isinstance(data, ZoneData) or not isinstance(path, str):
        return False
    parts = path.split("/")
    if len(parts) < 2 or parts[0] != ".cux" or any(p in ("", ".", "..") for p in parts):
        return False
    if any("/".join(parts[:i]) in data.links for i in range(1, len(parts) + 1)):
        return False
    candidate = data.root.joinpath(*parts)
    try:
        for parent in (candidate, *candidate.parents):
            if parent == data.root:
                break
            if parent.name == ".git" or (parent / ".git").exists():
                return False
        return candidate.resolve(strict=False) == candidate
    except (OSError, RuntimeError):
        return False


def product_paths(paths, data):
    return {path for path in paths if not service_path(path, data)}


def product_files(files, data):
    result = []
    for file in files:
        old, new = file["old"], file["new"]
        old = None if old and service_path(old, data) else old
        new = None if new and service_path(new, data) else new
        if old or new:
            result.append(dict(file, old=old, new=new))
    return result


def apply_zones(result, card, stage, diff, zone_data, parse_diff, graph, cycles, check_zones, parsed_files=None):
    files = parsed_files
    if files is None:
        files = parse_diff(diff) if diff and stage in ("pre-install", "release") else []
    scope, issues = check_zones(card, stage, *(zone_data or ({}, {})), files, graph, cycles,
                                service=lambda path: service_path(path, zone_data))
    if scope is not None:
        result["zone_scope"] = scope
    hard_codes = {"FAKE_SOURCE_TEST", "SECURITY_GATE_REQUIRED", "SECURITY_RED_FLAG"}
    for issue in issues:
        target = (result["warnings"] if issue["code"] not in hard_codes and scope is not None
                  and (scope["mode"] == "warn" or issue["code"] == "CLEAN_LOC_WARN") else result["errors"])
        target.append(issue)
    result["ok"] = not result["errors"]

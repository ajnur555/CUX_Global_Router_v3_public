"""Apply zone checks without changing other stream guard gates."""


import os
import re
import subprocess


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
    return zones.git_inputs(repo, target, base if valid_git_base(base) else None,
                            stage, diff, git_read, git_tree, git_blobs, parse_diff)


def apply_zones(result, card, stage, diff, zone_data, parse_diff, graph, cycles, check_zones, parsed_files=None):
    files = parsed_files
    if files is None:
        files = parse_diff(diff) if diff and stage in ("pre-install", "release") else []
    scope, issues = check_zones(card, stage, *(zone_data or ({}, {})), files, graph, cycles)
    if scope is not None:
        result["zone_scope"] = scope
    hard_codes = {"FAKE_SOURCE_TEST", "SECURITY_GATE_REQUIRED", "SECURITY_RED_FLAG"}
    for issue in issues:
        target = (result["warnings"] if issue["code"] not in hard_codes and scope is not None
                  and (scope["mode"] == "warn" or issue["code"] == "CLEAN_LOC_WARN") else result["errors"])
        target.append(issue)
    result["ok"] = not result["errors"]

"""Synchronous PreToolUse zone guard and operator-owned assignment binding.

The operator issues/revokes bindings outside agent tools. This is a local trust
boundary, not protection against the OS user, other processes, or unhooked tools.
"""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cux_artifacts_telemetry as telemetry
import cux_zones

_STATE = Path(os.environ.get("CODEX_HOME") or (Path.home() / ".codex")) / "cux-zone-bindings"
_DENY = {"hookSpecificOutput": {"hookEventName": "PreToolUse",
         "permissionDecision": "deny", "permissionDecisionReason": "CUX_ZONE_DENIED"}}
_ID = re.compile(r"[A-Za-z0-9_./:-]{1,80}\Z")
_ACTION_FIELDS = {"session_id", "agent_id", "project_id", "owner_id", "root", "worktree",
                  "card_path", "role", "checkpoint", "approval_confirmed", "legacy_confirmed"}


def _solo_role(role):
    aliases = _read_json(Path(__file__).resolve().parent.parent / "registry.json")["solo_role_aliases"]
    if not isinstance(aliases, dict) or not aliases or not all(isinstance(k, str) and isinstance(v, str) for k, v in aliases.items()):
        raise ValueError("invalid solo roles")
    return isinstance(role, str) and role.strip().casefold() in aliases


def _object(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate key")
            value[key] = item
        return value
    result = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(result, dict):
        raise ValueError("object required")
    return result


def _id(value):
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError("invalid identity")
    return value


def _state_path(session, agent):
    _id(session)
    if agent is not None:
        _id(agent)
    # Each principal has its own file, avoiding lost updates between agents.
    name = session.encode().hex() + "-" + (agent.encode().hex() if agent else "main")
    if len(name) > 240:
        raise ValueError("identity too long")
    return _STATE / (name + ".json")


def _absolute(value, *, directory=False, case_probe=None):
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise ValueError("absolute path required")
    path = Path(value)
    resolved = path.resolve(strict=directory)
    lexical = Path(os.path.abspath(path))
    if not _same_path(lexical, resolved, case_probe):
        raise ValueError("linked or noncanonical path")
    if directory and not resolved.is_dir():
        raise ValueError("directory required")
    return resolved


def _read_json(path):
    return _object(path.read_text(encoding="utf-8-sig"))


def _card_valid(card):
    return (all(isinstance(card.get(k), str) and card[k].strip()
                for k in ("id", "module", "stream", "updated_at"))
            and card.get("status") in ("PLANNED", "WIP"))


def binding_action(action, data):
    """Issue, refresh or revoke a binding; the hook reads roles only from that binding."""
    if action in ("issue", "refresh"):
        if set(data) != _ACTION_FIELDS:
            raise ValueError("invalid binding fields")
    elif action == "revoke":
        if set(data) != {"session_id", "agent_id", "owner_id"}:
            raise ValueError("invalid revocation fields")
    else:
        raise ValueError("invalid binding action")
    _id(data["owner_id"])
    if not _STATE.is_absolute():
        raise ValueError("CODEX_HOME must be absolute")
    target = _state_path(data["session_id"], data["agent_id"])
    _STATE.mkdir(parents=True, exist_ok=True)
    lock = target.with_suffix(".lock")
    lock.mkdir()  # A second operator must retry after the first completes.
    try:
        if action == "revoke":
            old = _read_json(target)
            if (set(old) != _ACTION_FIELDS | {"card", "policy"}
                    or _id(old.get("owner_id")) != data["owner_id"]
                    or old.get("session_id") != data["session_id"]
                    or old.get("agent_id") != data["agent_id"]):
                raise ValueError("owner mismatch")
            target.unlink()
            return
        if action == "refresh" and target.exists():
            old = _read_json(target)
            if (set(old) != _ACTION_FIELDS | {"card", "policy"}
                    or any(old.get(key) != data[key] for key in
                           ("session_id", "agent_id", "owner_id", "project_id", "role", "root", "worktree"))):
                raise ValueError("binding identity mismatch")
        elif target.exists():
            raise ValueError("revoke existing binding first")
        _id(data["project_id"])
        case_probe = Path(data["worktree"]) / "cux-zones.json"
        worktree = _absolute(data["worktree"], directory=True, case_probe=case_probe)
        root = _absolute(data["root"], directory=True, case_probe=case_probe)
        if (_inside(_STATE.resolve(), root, case_probe)
                or _inside(_STATE.resolve(), worktree, case_probe)):
            raise ValueError("binding state must be outside project and worktree")
        card_path = _absolute(data["card_path"])
        checkpoint = _absolute(data["checkpoint"])
        if (checkpoint.name != "CHECKPOINT.md" or _inside(checkpoint, root, case_probe)
                or _inside(checkpoint, worktree, case_probe) or _inside(checkpoint, _STATE.resolve())):
            raise ValueError("checkpoint must be a separate task checkpoint")
        role = data["role"]
        if role not in ("executor", "worker", "reviewer", "publisher") and not _solo_role(role):
            raise ValueError("invalid role")
        if not isinstance(data["approval_confirmed"], bool) or not isinstance(data["legacy_confirmed"], bool):
            raise ValueError("approval confirmation required")
        card = _read_json(card_path)
        if not _card_valid(card):
            raise ValueError("invalid active card")
        policy_text = (worktree / "cux-zones.json").read_text(encoding="utf-8-sig")
        cux_zones.policy(policy_text.encode("utf-8"))
        record = dict(data, root=str(root), worktree=str(worktree), card_path=str(card_path),
                      checkpoint=str(checkpoint), card=card, policy=policy_text)
        fd, tmp = tempfile.mkstemp(prefix=".binding-", dir=_STATE)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
                json.dump(record, stream, ensure_ascii=False, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, target)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    finally:
        lock.rmdir()


def _read_binding(event):
    if not _STATE.is_absolute():
        raise ValueError("CODEX_HOME must be absolute")
    record = _read_json(_state_path(event["session_id"], event.get("agent_id")))
    if set(record) != _ACTION_FIELDS | {"card", "policy"}:
        raise ValueError("incomplete binding")
    _id(record["project_id"])
    _id(record["owner_id"])
    if (not isinstance(record["approval_confirmed"], bool)
            or not isinstance(record["legacy_confirmed"], bool)
            or not isinstance(record["card"], dict) or not isinstance(record["policy"], str)):
        raise ValueError("invalid binding metadata")
    role = record["role"]
    if role not in ("executor", "worker", "reviewer", "publisher") and not _solo_role(role):
        raise ValueError("invalid binding role")
    if record.get("session_id") != event["session_id"] or record.get("agent_id") != event.get("agent_id"):
        raise ValueError("identity mismatch")
    worktree = _absolute(record["worktree"], directory=True)
    case_probe = worktree / "cux-zones.json"
    root = _absolute(record["root"], directory=True, case_probe=case_probe)
    cwd = _absolute(event.get("workspace_cwd") or event["cwd"], directory=True,
                    case_probe=case_probe)
    checkpoint = _absolute(record["checkpoint"])
    if (checkpoint.name != "CHECKPOINT.md" or _inside(checkpoint, root, case_probe)
            or _inside(checkpoint, worktree, case_probe) or _inside(checkpoint, _STATE.resolve())):
        raise ValueError("invalid checkpoint")
    if not (_inside(cwd, root, case_probe) or _inside(cwd, worktree, case_probe)):
        raise ValueError("cwd mismatch")
    return record


def _inside(path, parent, case_probe=None):
    try:
        path_text, parent_text = os.path.abspath(path), os.path.abspath(parent)
        if os.path.commonpath((path_text, parent_text)) == parent_text:
            return True
        if _case_insensitive(case_probe):
            path_text, parent_text = path_text.casefold(), parent_text.casefold()
        return os.path.commonpath((path_text, parent_text)) == parent_text
    except ValueError:
        return False


def _case_insensitive(case_probe):
    """Detect the worktree volume's case behavior from its existing zone map."""
    if case_probe is None:
        return False
    case_probe = Path(case_probe)
    alias = case_probe.with_name(case_probe.name.swapcase())
    try:
        original_stat = os.lstat(case_probe)
        alias_stat = os.lstat(alias)
    except OSError:
        return False
    if not original_stat.st_ino or (original_stat.st_dev, original_stat.st_ino) != (
            alias_stat.st_dev, alias_stat.st_ino):
        return False
    return True


def _same_path(path, other, case_probe=None):
    left, right = os.path.abspath(path), os.path.abspath(other)
    return left == right or (_case_insensitive(case_probe)
                             and left.casefold() == right.casefold())


def _relative(path, parent, case_probe=None):
    path_parts = Path(os.path.abspath(path)).parts
    parent_parts = Path(os.path.abspath(parent)).parts
    if len(path_parts) < len(parent_parts):
        raise ValueError("outside worktree")
    insensitive = _case_insensitive(case_probe)
    matches = lambda left, right: left.casefold() == right.casefold() if insensitive else left == right
    if not all(matches(left, right) for left, right in zip(path_parts, parent_parts)):
        raise ValueError("outside worktree")
    return Path(*path_parts[len(parent_parts):]).as_posix() if len(path_parts) > len(parent_parts) else ""


def _lexical_target(raw, cwd):
    if not isinstance(raw, str) or not raw or "\0" in raw:
        raise ValueError("invalid target")
    path = Path(raw)
    if not path.is_absolute():
        path = cwd / path
    return path


def _target(raw, cwd, case_probe=None):
    path = _lexical_target(raw, cwd)
    resolved = path.resolve(strict=False)
    lexical = Path(os.path.abspath(path))
    if not _same_path(lexical, resolved, case_probe):
        raise ValueError("linked or noncanonical target")
    return resolved


def _patch_targets(text):
    if not isinstance(text, str):
        raise ValueError("missing patch")
    lines = text.splitlines()
    if len(lines) < 3 or lines[0] != "*** Begin Patch" or lines[-1] != "*** End Patch":
        raise ValueError("invalid patch")
    entries, entry = [], None
    for line in lines[1:-1]:
        if line.startswith("*** Environment ID: ") and not entry and line == lines[1]:
            continue
        if line.startswith(("*** Add File: ", "*** Update File: ", "*** Delete File: ")):
            kind, path = line[4:].split(": ", 1)
            entry = {"kind": kind, "paths": [path], "added": 0, "removed": 0}
            entries.append(entry)
        elif line.startswith("*** Move to: "):
            if not entry or entry["kind"] != "Update File" or len(entry["paths"]) != 1:
                raise ValueError("invalid move")
            entry["paths"].append(line[13:])
        elif line == "*** End of File" or line.startswith("@@"):
            if not entry:
                raise ValueError("orphan patch section")
        elif entry and line.startswith(("+", "-", " ")):
            entry["added"] += line.startswith("+")
            entry["removed"] += line.startswith("-")
        else:
            raise ValueError("unrecognised patch")
    if not entries:
        raise ValueError("empty patch")
    return entries


def _tool_kind(name):
    if not isinstance(name, str):
        return None
    name = name.casefold()
    if name in ("apply_patch", "functions.apply_patch", "functions__apply_patch"):
        return "patch"
    if (name == "spawn_agent" or name in ("collaboration.spawn_agent", "collaboration__spawn_agent")
            or (name.startswith("mcp__") and name.endswith("__spawn_agent"))
            or (name.startswith("mcp.") and name.endswith(".spawn_agent"))):
        return "spawn"
    return None


def _project_map(event):
    """Prefer the worktree root map; outside Git only the workspace's own map applies."""
    value = event.get("workspace_cwd") or event["cwd"]
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise ValueError("absolute path required")
    cwd = Path(os.path.abspath(value))
    if not cwd.is_dir():
        raise ValueError("directory required")
    candidates = []
    for parent in (cwd, *cwd.parents):
        candidates.append(parent)
        if (parent / ".git").exists():
            for directory in reversed(candidates):
                path = directory / "cux-zones.json"
                if path.exists():
                    return path
            return None
    path = cwd / "cux-zones.json"
    return path if path.exists() else None


def _owners(zones, rel, case_insensitive=False):
    if not case_insensitive:
        return cux_zones.zone_path_owners(zones, rel)
    return [(name, kind) for name, zone in zones.items()
            for kind in ("clean_zone", "legacy_freeze")
            if any(cux_zones.matches(rel.casefold(), pattern.casefold()) for pattern in zone[kind])]


def _authorize_zone_paths(zones, card, paths, case_insensitive):
    if not case_insensitive:
        return cux_zones.authorize_zone_paths(zones, card, paths)
    folded_zones = {name: dict(zone,
                               clean_zone=[path.casefold() for path in zone["clean_zone"]],
                               legacy_freeze=[path.casefold() for path in zone["legacy_freeze"]])
                    for name, zone in zones.items()}
    folded_card = dict(card)
    extra = card.get("extra_allowed_paths", [])
    if isinstance(extra, list):
        folded_card["extra_allowed_paths"] = [path.casefold() if isinstance(path, str) else path
                                              for path in extra]
    return cux_zones.authorize_zone_paths(folded_zones, folded_card,
                                           [path.casefold() for path in paths])


def _binding_exists(event):
    return _state_path(event["session_id"], event.get("agent_id")).exists()


def _effective_mode(event):
    if _tool_kind(event.get("tool_name")) is None:
        return None
    path = _project_map(event)
    if path is not None:
        return cux_zones.policy(path.read_bytes())["mode"]
    return "enforce" if _binding_exists(event) else None


def _validate_card(record, mode=None):
    card = _read_json(_absolute(record["card_path"]))
    if card != record.get("card") or not _card_valid(card):
        raise ValueError("card changed or inactive")
    worktree = _absolute(record["worktree"], directory=True)
    policy_text = (worktree / "cux-zones.json").read_text(encoding="utf-8-sig")
    if policy_text != record.get("policy"):
        raise ValueError("zone map changed")
    config = cux_zones.policy(policy_text.encode("utf-8"))
    if mode is not None and config["mode"] != mode:
        raise ValueError("hook and map modes differ")
    zone = config["zones"].get(card["module"])
    if not zone or ("streams" in zone and card["stream"] not in zone["streams"]):
        raise ValueError("card zone or stream invalid")
    if zone.get("requires_extra_approval") and not (
            record["approval_confirmed"] and isinstance(card.get("approval_ref"), str)
            and card["approval_ref"].strip()):
        raise ValueError("card zone approval missing")
    return card, config["zones"]


def evaluate(event, mode=None):
    if not isinstance(event, dict) or event.get("hook_event_name") != "PreToolUse":
        raise ValueError("invalid event")
    tool, args = event.get("tool_name"), event.get("tool_input")
    kind = _tool_kind(tool)
    if kind is None:
        return
    map_path = _project_map(event)
    bound = _binding_exists(event)
    if map_path is None and not bound:
        return
    if not isinstance(args, dict):
        raise ValueError("invalid tool metadata")
    record = _read_binding(event) if bound else None
    if kind == "spawn":
        if event.get("agent_id") is not None or (record and _solo_role(record["role"])):
            raise ValueError("nested or solo spawn")
        return
    remote = event.get("tool_target_is_remote")
    if remote is not None and not isinstance(remote, bool):
        raise ValueError("invalid remote target")
    if remote is True:
        raise ValueError("remote target is not locally verifiable")
    case_probe = map_path if map_path is not None else Path(record["worktree"]) / "cux-zones.json"
    cwd = _absolute(event["cwd"], directory=True, case_probe=case_probe)
    entries = _patch_targets(args.get("command"))
    if record is None:
        config = cux_zones.policy(map_path.read_bytes())
        worktree = map_path.parent
        for item in entries:
            for raw in item["paths"]:
                original = _lexical_target(raw, cwd)
                lexical = Path(os.path.abspath(original))
                for path in dict.fromkeys((lexical, original.resolve(strict=False))):
                    if not _inside(path, worktree, map_path):
                        continue
                    rel = _relative(path, worktree, map_path)
                    if not rel:
                        continue
                    case_insensitive = _case_insensitive(map_path)
                    if (path.name == "CHECKPOINT.md"
                            or case_insensitive and path.name.casefold() == "checkpoint.md"):
                        continue
                    owners = _owners(config["zones"], rel, case_insensitive)
                    is_map = (rel.casefold() == "cux-zones.json" if case_insensitive
                              else rel == "cux-zones.json")
                    if (is_map or any(
                            kind == "legacy_freeze" or config["zones"][name].get("requires_extra_approval")
                            for name, kind in owners)):
                        raise ValueError("protected path requires binding")
        return
    checkpoint = _absolute(record["checkpoint"])
    worktree = _absolute(record["worktree"], directory=True, case_probe=case_probe)
    resolved = [(_target(path, cwd, case_probe), item) for item in entries for path in item["paths"]]
    for item in entries:
        if len(item["paths"]) == 2 and _target(item["paths"][1], cwd, case_probe).exists():
            raise ValueError("move destination already exists")
    product = [(path, item) for path, item in resolved
               if not _same_path(path, checkpoint, case_probe)]
    if not product:
        return
    card, zones = _validate_card(record, mode)
    if record.get("role") not in ("executor", "worker"):
        raise ValueError("role cannot write product")
    relative = []
    for path, item in product:
        if not _inside(path, worktree, case_probe) or _same_path(path, worktree, case_probe):
            raise ValueError("outside worktree")
        rel = _relative(path, worktree, case_probe)
        case_insensitive = _case_insensitive(case_probe)
        cux_zones.path_parts(rel)
        is_map = (rel.casefold() == "cux-zones.json" if case_insensitive
                  else rel == "cux-zones.json")
        if is_map:
            if not (len(product) == 1 and card.get("allow_zones_edit") is True
                    and record.get("approval_confirmed") is True
                    and isinstance(card.get("approval_ref"), str) and card["approval_ref"].strip()):
                raise ValueError("zone map requires separate approval")
            continue
        owned = _owners(zones, rel, case_insensitive)
        approved = (isinstance(card.get("approval_ref"), str) and bool(card["approval_ref"].strip()))
        if any(kind == "legacy_freeze" for _, kind in owned):
            if not approved or record.get("legacy_confirmed") is not True or item["added"] > item["removed"]:
                raise ValueError("legacy ratchet or approval")
            if len(item["paths"]) == 2 and _same_path(
                    path, _target(item["paths"][1], cwd, case_probe), case_probe):
                source = _target(item["paths"][0], cwd, case_probe)
                if (not _inside(source, worktree, case_probe) or not any(
                        kind == "legacy_freeze" for _, kind in _owners(
                            zones, _relative(source, worktree, case_probe),
                            _case_insensitive(case_probe)))):
                    raise ValueError("move into legacy increases frozen code")
        if (any(name != card["module"] or zones[name].get("requires_extra_approval") for name, _ in owned)
                and (not approved or record.get("approval_confirmed") is not True)):
            raise ValueError("approval not confirmed")
        relative.append((rel, case_insensitive))
    if any(_authorize_zone_paths(zones, card, [rel], case_insensitive)
           for rel, case_insensitive in relative):
        raise ValueError("zone denied")


def main(argv=None):
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--mode", choices=("enforce", "warn"))
    group.add_argument("--auto-mode", action="store_true")
    group.add_argument("--binding", choices=("issue", "refresh", "revoke"))
    args = parser.parse_args(argv)
    mode = args.mode
    try:
        data = _object(sys.stdin.read())
        if args.binding:
            binding_action(args.binding, data)
            return 0
        if args.auto_mode:
            mode = _effective_mode(data)
            if mode is None:
                return 0
        evaluate(data, mode)
    except (ValueError, KeyError, TypeError, OSError, UnicodeError):
        if args.binding:
            print("CUX binding operation failed", file=sys.stderr)
            return 2
        mode = mode or "enforce"
        output = _DENY if mode == "enforce" else {"systemMessage": "CUX_ZONE_DENIED"}
        telemetry.emit({"category": "pretool", "mode": mode,
                        "outcome": "deny" if mode == "enforce" else "warn"})
        print(json.dumps(output, separators=(",", ":")))
        return 0
    if mode:
        telemetry.emit({"category": "pretool", "mode": mode, "outcome": "pass"})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

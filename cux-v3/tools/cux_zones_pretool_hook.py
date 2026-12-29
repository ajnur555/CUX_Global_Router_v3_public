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

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cux_artifacts_telemetry as telemetry
import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_zones
from cux_stream_guard_zones import git_read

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


def _unit(ctx, session, agent):
    return "zone-bindings/" + ctx.host_id + "/" + _state_path(session, agent).name


def _checkpoint_path(ctx, record):
    task = project._identifier(record["card"]["id"], "task id")
    relative = "tasks/" + task + "/CHECKPOINT.md"
    expected = project.project_artifact_path(ctx, relative)
    actual = _absolute(record["checkpoint"])
    if not _same_path(actual, expected) or not _same_path(_absolute(record["root"], directory=True), ctx.project_root):
        raise ValueError("checkpoint or confirmed project mismatch")
    return actual


def _checkpoint(ctx, record):
    task = project._identifier(record["card"]["id"], "task id")
    relative = "tasks/" + task + "/CHECKPOINT.md"
    project._require_shared_owner(ctx, relative, project._relative_parts(relative))
    return _checkpoint_path(ctx, record)


def _record(files):
    if not isinstance(files, dict) or set(files) != {"."} or not isinstance(files["."], bytes):
        raise ValueError("invalid binding unit")
    return _object(files["."].decode("utf-8"))


def _worktree(value):
    worktree = _absolute(value, directory=True)
    top = Path(git_read(worktree, "rev-parse", "--show-toplevel").decode("utf-8").strip())
    if not top.is_absolute() or not _same_path(worktree, top.resolve(strict=True)):
        raise ValueError("worktree must be the Git root")
    return worktree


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
    ctx = project.resolve_project_context()
    if ctx.thread_id != data["session_id"]:
        raise ValueError("confirmed main session required")
    unit = _unit(ctx, data["session_id"], data["agent_id"])
    current = migration.read_unit(ctx, unit, allow_new=True)
    old = _record(current) if current is not None else None
    revoked = old is not None and old.get("revoked") is True
    if old is not None and (old.get("session_id") != data["session_id"]
                            or old.get("agent_id") != data["agent_id"]
                            or old.get("owner_id") != data["owner_id"]):
        raise ValueError("binding owner mismatch")
    if action == "revoke":
        if old is None or revoked:
            raise ValueError("active binding required")
        if set(old) != _ACTION_FIELDS | {"card", "policy"} or old.get("project_id") != ctx.project_id:
            raise ValueError("binding identity mismatch")
        next_record = {"revoked": True, "session_id": data["session_id"],
                       "agent_id": data["agent_id"], "owner_id": data["owner_id"]}
    else:
        if old is not None and not revoked:
            if action != "refresh" or set(old) != _ACTION_FIELDS | {"card", "policy"}:
                raise ValueError("revoke existing binding first")
            if any(old.get(key) != data[key] for key in
                   ("session_id", "agent_id", "owner_id", "project_id", "role", "root", "worktree")):
                raise ValueError("binding identity mismatch")
        if revoked and action == "refresh":
            raise ValueError("revoked binding requires new issue")
        _id(data["project_id"])
        if data["project_id"] != ctx.project_id:
            raise ValueError("confirmed project mismatch")
        case_probe = Path(data["worktree"]) / "cux-zones.json"
        worktree = _worktree(data["worktree"])
        root = _absolute(data["root"], directory=True, case_probe=case_probe)
        card_path = _absolute(data["card_path"])
        role = data["role"]
        if role not in ("executor", "worker", "reviewer", "publisher") and not _solo_role(role):
            raise ValueError("invalid role")
        if not isinstance(data["approval_confirmed"], bool) or not isinstance(data["legacy_confirmed"], bool):
            raise ValueError("approval confirmation required")
        card = _read_json(card_path)
        if not _card_valid(card):
            raise ValueError("invalid active card")
        if old is not None and not revoked and old.get("card", {}).get("id") != card["id"]:
            raise ValueError("legacy task does not match new task")
        policy_text = (worktree / "cux-zones.json").read_text(encoding="utf-8-sig")
        cux_zones.policy(policy_text.encode("utf-8"))
        next_record = dict(data, root=str(root), worktree=str(worktree), card_path=str(card_path),
                           card=card, policy=policy_text)
        next_record["checkpoint"] = str(_checkpoint(ctx, next_record))
    encoded = json.dumps(next_record, ensure_ascii=False, sort_keys=True).encode("utf-8")
    migration.write_unit(ctx, unit, {".": encoded}, expected=current)


def _read_binding(event):
    ctx, files = migration.read_zone_binding(event)
    record = _record(files)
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
    worktree = _worktree(record["worktree"])
    case_probe = worktree / "cux-zones.json"
    root = _absolute(record["root"], directory=True, case_probe=case_probe)
    cwd = _absolute(event.get("workspace_cwd") or event["cwd"], directory=True,
                    case_probe=case_probe)
    if record["project_id"] != ctx.project_id:
        raise ValueError("confirmed project mismatch")
    # read_zone_binding already verified this exact task's owner against the
    # trusted parent session, including for a direct worker.
    _checkpoint_path(ctx, record)
    if not (_inside(cwd, root, case_probe) or _inside(cwd, worktree, case_probe)):
        raise ValueError("cwd mismatch")
    record["_project_root"] = ctx.project_root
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
    _, files = migration.read_zone_binding(event)
    return files is not None


def _check_task_path(path, task_root, case_probe):
    if not _inside(path, task_root, case_probe) or _same_path(path, task_root, case_probe):
        raise ValueError("service path is outside the assigned task")
    for parent in (path, *path.parents):
        if _same_path(parent, task_root, case_probe):
            break
        if (parent / ".git").exists() or parent.name == ".git":
            raise ValueError("nested worktree requires its own assignment")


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
    ctx, files = migration.read_zone_binding(event)
    bound = files is not None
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
        service_root = ctx.project_root / ".cux"
        for item in entries:
            for raw in item["paths"]:
                original = _lexical_target(raw, cwd)
                lexical = Path(os.path.abspath(original))
                resolved = original.resolve(strict=False)
                for path in dict.fromkeys((lexical, resolved)):
                    if _inside(path, service_root, map_path):
                        if not _same_path(lexical, resolved, map_path):
                            raise ValueError("linked service target")
                        if _inside(worktree, service_root, map_path) and _inside(path, worktree, map_path):
                            _worktree(str(worktree))
                        else:
                            relative = _relative(path, service_root, map_path)
                            parts = project._relative_parts(relative)
                            if len(parts) < 3 or parts[0] != "tasks":
                                raise ValueError("service path requires an assigned task")
                            project._require_shared_owner(ctx, relative, parts)
                            _check_task_path(path, service_root / "tasks" / parts[1], map_path)
                            continue
                    if not _inside(path, worktree, map_path):
                        continue
                    rel = _relative(path, worktree, map_path)
                    if not rel:
                        continue
                    case_insensitive = _case_insensitive(map_path)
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
    project_root = record["_project_root"]
    resolved = [(_target(path, cwd, case_probe), item) for item in entries for path in item["paths"]]
    for item in entries:
        if len(item["paths"]) == 2 and _target(item["paths"][1], cwd, case_probe).exists():
            raise ValueError("move destination already exists")
    def service(path):
        # A candidate worktree nested inside the project's service tree remains
        # product: evaluate it from its own worktree, not its parent task.
        if not _same_path(worktree, project_root, case_probe) and _inside(path, worktree, case_probe):
            return False
        service_root = project_root / ".cux"
        if not _inside(path, service_root, case_probe) or _same_path(path, service_root, case_probe):
            return False
        _check_task_path(path, checkpoint.parent, case_probe)
        return True

    product = [(path, item) for path, item in resolved if not service(path)]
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
    group.add_argument("--binding-check", action="store_true")
    args = parser.parse_args(argv)
    mode = args.mode
    try:
        data = _object(sys.stdin.read())
        if args.binding:
            binding_action(args.binding, data)
            return 0
        if args.binding_check:
            record = _read_binding(dict(data, cwd=str(Path.cwd())))
            if any(record.get(key) != data.get(key) for key in _ACTION_FIELDS):
                raise ValueError("assigned binding does not match launch")
            _validate_card(record)
            return 0
        if args.auto_mode:
            mode = _effective_mode(data)
            if mode is None:
                return 0
        evaluate(data, mode)
    except (ValueError, KeyError, TypeError, OSError, UnicodeError):
        if args.binding or args.binding_check:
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

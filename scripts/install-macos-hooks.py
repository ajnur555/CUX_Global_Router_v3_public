"""Merge managed hooks while preserving unrelated configuration."""

import json
import re
import shlex
from pathlib import Path

HOOK_EVENT = "UserPromptSubmit"
HOOK_STATUS = "CUX rotation"
HOOK_TIMEOUT = 30
HOOK_NAME = "cux_prompt_hook.py"


def _parse_command(command):
    if not isinstance(command, str):
        return None
    try:
        return shlex.split(command)
    except ValueError:
        return None


def _patch_pretool(document, prompt_tokens, kit_root, InstallError):
    target = str(Path(prompt_tokens[-1]).with_name("cux_zones_pretool_hook.py"))
    command = shlex.join([prompt_tokens[0], "-I", "-B", target, "--auto-mode"])
    handler = {"type": "command", "command": command, "timeout": 30,
               "async": False, "onFailure": "continue"}
    hooks = document["hooks"]
    groups = hooks.setdefault("PreToolUse", [])
    if not isinstance(groups, list):
        raise InstallError("hooks.json PreToolUse property must be an array")
    kept_groups = []
    for group in groups:
        if not isinstance(group, dict) or not isinstance(group.get("hooks", []), list):
            raise InstallError("Invalid PreToolUse hook group")
        kept_handlers = []
        for existing in group.get("hooks", []):
            if not isinstance(existing, dict):
                raise InstallError("Invalid PreToolUse hook handler")
            text = existing.get("command")
            if isinstance(text, str) and "cux_zones_pretool_hook.py" in text:
                tokens = _parse_command(text)
                valid_commands = ([prompt_tokens[0], "-I", "-B", target, "--auto-mode"],
                                  [prompt_tokens[0], "-I", "-B", target, "--mode", "warn"],
                                  [prompt_tokens[0], "-I", "-B", target, "--mode", "enforce"])
                failure = "block" if tokens == valid_commands[2] else "continue"
                if (set(group) - {"matcher", "hooks"}
                        or group.get("matcher") not in (None, "*")
                        or tokens not in valid_commands
                        or set(existing) != set(handler)
                        or existing.get("type") != "command"
                        or existing.get("timeout") != 30
                        or existing.get("async") is not False
                        or existing.get("onFailure") != failure
                        or type(existing.get("timeout")) is not int
                        or type(existing.get("async")) is not bool):
                    raise InstallError("CUX PreToolUse hook configuration drift")
            else:
                kept_handlers.append(existing)
        if kept_handlers or not group.get("hooks"):
            kept_groups.append({**group, "hooks": kept_handlers} if "hooks" in group else group)
    kept_groups.append({"matcher": "*", "hooks": [handler]})
    hooks["PreToolUse"] = kept_groups

def patch_hooks(current_bytes, command, kit_root, InstallError):
    if current_bytes is None:
        document = {}
    else:
        try:
            document = json.loads(current_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise InstallError("CODEX_HOME/hooks.json is invalid UTF-8 JSON") from exc
    if not isinstance(document, dict):
        raise InstallError("CODEX_HOME/hooks.json root must be an object")
    hooks = document.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise InstallError("hooks.json hooks property must be an object")
    event = hooks.setdefault(HOOK_EVENT, [])
    if not isinstance(event, list):
        raise InstallError("hooks.json UserPromptSubmit property must be an array")

    # shlex handles paths with spaces and non-ASCII characters.
    intended_tokens = _parse_command(command)
    if not intended_tokens or Path(intended_tokens[-1]).name != HOOK_NAME:
        raise InstallError("Generated CUX hook command is invalid")
    intended_path = intended_tokens[-1]
    matches = []
    for group_index, group in enumerate(event):
        if not isinstance(group, dict):
            continue
        handlers = group.get("hooks", [])
        if not isinstance(handlers, list):
            raise InstallError("UserPromptSubmit hook group has an invalid hooks array")
        for handler_index, handler in enumerate(handlers):
            if not isinstance(handler, dict):
                continue
            tokens = _parse_command(handler.get("command"))
            if handler.get("type") != "command" or not tokens:
                if handler.get("statusMessage") == HOOK_STATUS:
                    raise InstallError("Ambiguous CUX prompt hook command")
                continue
            if not tokens or tokens[-1] != intended_path:
                continue
            executable = tokens[0].rsplit("/", 1)[-1]
            managed = (len(tokens) == 4 and tokens[1:3] == ["-I", "-B"]
                       and (tokens[0] == intended_tokens[0]
                            or re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", executable)))
            if not managed:
                if (handler.get("statusMessage") == HOOK_STATUS
                        or tokens[0] == intended_tokens[0]
                        or re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", executable)):
                    raise InstallError("Ambiguous CUX prompt hook command")
                continue
            if (set(group) != {"hooks"}
                    or set(handler) - {"type", "command", "timeout", "statusMessage", "async"}
                    or handler.get("async", False) is not False):
                raise InstallError("CUX prompt hook must be global and synchronous")
            matches.append((group_index, handler_index))
    if len(matches) > 1:
        raise InstallError("Multiple CUX prompt hooks already target the managed script")
    new_handler = {"type": "command", "command": command, "timeout": HOOK_TIMEOUT, "statusMessage": HOOK_STATUS}
    if matches:
        group_index, handler_index = matches[0]
        group = event[group_index]
        handlers = group["hooks"]
        handlers[handler_index].update(new_handler)
    else:
        event.append({"hooks": [new_handler]})
    _patch_pretool(document, intended_tokens, kit_root, InstallError)
    return (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

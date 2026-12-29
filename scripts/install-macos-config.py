"""Byte-preserving CUX developer-instruction insertion and rollback."""

import json


def patch(current, developer_text, parse, merge, error):
    settings = parse(current, label="CODEX_HOME/config.toml")
    if "developer_instructions" in settings:
        value = settings["developer_instructions"]
        if merge(value, developer_text) != value:
            raise error("Existing CUX developer instructions cannot be reversibly replaced")
        return current
    ending = "\r\n" if "\r\n" in current else "\n"
    added = "developer_instructions = " + json.dumps(developer_text, ensure_ascii=False) + ending
    result = added + current
    if parse(result, label="updated config.toml").get("developer_instructions") != developer_text:
        raise error("Updated developer_instructions did not round-trip")
    return result


def insertion(before, after, error):
    if before is None:
        return None
    length = len(after) - len(before)
    if length <= 0 or after[length:] != before:
        raise error("Config change is not an exactly reversible insertion")
    return {"offset": 0, "length": length}


def restore(current, change, expected_hash, sha256, error):
    if not isinstance(change, dict) or set(change) != {"offset", "length"}:
        raise error("Config insertion metadata is invalid")
    offset, length = change["offset"], change["length"]
    if type(offset) is not int or type(length) is not int or offset < 0 or length <= 0 or offset + length > len(current):
        raise error("Config insertion range is invalid")
    result = current[:offset] + current[offset + length:]
    if sha256(result) != expected_hash:
        raise error("Config insertion is not reversible")
    return result

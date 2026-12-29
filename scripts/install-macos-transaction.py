"""Machine-local Keep Last 1 for the two editions of the macOS installer."""

import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys
import tempfile

TOOLS = str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)
import cux_handoff_machine as machine
import cux_artifacts_install as shared

config = runpy.run_path(str(Path(__file__).with_name("install-macos-config.py")))
InstallError = api.InstallError
sha256 = api.sha256
ABSENT = (None, None)
INTEGRATIONS = {"AGENTS.md", "hooks.json", "config.toml"}


def _location(home):
    try:
        ctx = machine.binding.resolve_project_context()
        host = machine.root(ctx)
    except (OSError, ValueError) as exc:
        raise InstallError("Cannot verify the machine backup root") from exc
    base = host.parent
    cloud = {"dropbox", "onedrive", "SyncedFolder", "mobile documents", "cloudstorage", "google drive", ".cux"}
    if (any(part.casefold() in cloud for part in base.parts)
            or any(base.is_relative_to(root) or root.is_relative_to(base)
                   for root in (ctx.project_root, home, Path(TOOLS).parents[1]))):
        raise InstallError("Machine backup root overlaps a working or synchronized directory")
    for directory in (home, host, host / "backups", host / "backups" / "macos"):
        api._assert_no_symlink(directory)
        try:
            info = directory.lstat()
        except FileNotFoundError:
            if directory == home:
                raise InstallError("CODEX_HOME directory is missing")
            continue
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & (0o022 if directory == home else 0o077)):
            raise InstallError(f"Unsafe owner or permissions: {directory}")
    return host / "backups" / "macos" / "transaction.json"


def _expect(path, state, message):
    if api._file_state(path) != state:
        raise InstallError(f"{message}: {path}")


def _identity(path):
    info = path.lstat()
    return [info.st_dev, info.st_ino]


def _remove(path, expected):
    _expect(path, expected, "File changed before removal")
    try:
        path.unlink()
    finally:
        _expect(path, ABSENT, "Removal could not be confirmed")


def write_new(path, data):
    """Plans and new snapshots are exclusive creations, never staging copies."""
    api._assert_no_symlink(path)
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        _expect(path, (sha256(data), 0o600), "New file verification failed")
    except BaseException:
        path.unlink(missing_ok=True)
        _expect(path, ABSENT, "Failed creation left a file")
        raise


def _atomic_write(path, data, *, mode, expected, before_replace=None):
    """Only an approved apply or rollback may replace a file using a neighbour."""
    _expect(path, expected, "Target changed before replacement")
    path.parent.mkdir(parents=True, exist_ok=True)
    api._assert_no_symlink(path.parent)
    descriptor, name = tempfile.mkstemp(prefix=".cux-", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    identity = None
    intended = (sha256(data), mode)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            identity = _identity(temporary)
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        if before_replace is not None:
            before_replace(path, identity)
        _expect(path, expected, "Target changed during replacement")
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        try:
            if os.path.lexists(temporary) and _identity(temporary) == identity:
                temporary.unlink()
        finally:
            actual = api._file_state(path)
            if temporary.name in os.listdir(path.parent):
                raise InstallError(f"Temporary file remains: {temporary}")
            if actual not in (expected, intended):
                raise InstallError(f"Unexpected target after replacement: {path}")
    if actual != intended or _identity(path) != identity:
        raise InstallError(f"Replacement could not be confirmed: {path}")


def _pairs(items):
    result = dict(items)
    if len(result) != len(items):
        raise InstallError("Duplicate JSON key")
    return result


def _state(entry, side):
    return entry[side + "_sha256"], entry[side + "_mode"]


def _changed(entry):
    return entry["before_sha256"] != entry["after_sha256"]


def _snapshots(entries):
    return {entry["snapshot"]: entry["saved_sha256"] for entry in entries if entry["snapshot"]}


def _inverse(entry, original, installed):
    name = entry["target"]
    try:
        if name == "config.toml":
            return config["insertion"](original, installed, InstallError), None
        if name == "AGENTS.md":
            change, saved = shared.policy_inverse(original, installed)
            return change, saved
        if name == "hooks.json":
            return None, shared.hooks_inverse(original, installed)
    except ValueError as exc:
        raise InstallError(f"Unconfirmed or irreversible integration: {name}") from exc
    return None, original


def _restore(entry, current, saved):
    if entry["target"] == "config.toml":
        return config["restore"](current, entry["insertion"], entry["before_sha256"], sha256, InstallError)
    change = {"relative": entry["target"], "before_sha256": entry["before_sha256"], **(entry["insertion"] or {})}
    try:
        return shared.original(change, current, saved)
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        raise InstallError(f"Cannot restore the original: {entry['target']}") from exc


def _describe(entry, home, outputs):
    name = entry["target"]
    target = api._target_path(home, name)
    digest, mode = api._file_state(target)
    if digest != entry["before_sha256"]:
        raise InstallError(f"Target changed during preparation: {name}")
    default_mode = 0o600 if name in ("config.toml", "hooks.json") else 0o644
    entry.update(before_mode=mode, after_mode=mode if mode is not None else default_mode,
                 snapshot=None, saved_sha256=None, insertion=None)
    if not _changed(entry) or digest is None:
        return
    raw = api._read_optional(target)
    if raw is None or sha256(raw) != digest:
        raise InstallError(f"Target changed during preparation: {name}")
    if entry["kind"] == "asset":
        if digest != entry["source_sha256"] and digest not in shared.PREVIOUS.get(entry["source"], ()):
            raise InstallError(f"Unconfirmed prior CUX asset: {name}")
    entry["insertion"], saved = _inverse(entry, raw, outputs.get(name))
    if _restore(entry, outputs.get(name), saved) != raw:
        raise InstallError(f"Cannot restore the original bytes: {name}")
    if saved is not None:
        entry["saved_sha256"] = sha256(saved)
        entry["snapshot"] = "snapshot-" + entry["saved_sha256"]


def finish_plan(plan, outputs):
    home = Path(plan["codex_home"])
    path = _location(home)
    revision = None
    if api._owned_file(path) is not None:
        old, data, _ = _load_transaction(path, home=home)
        revision = sha256(data)
        if old["status"] != "applied":
            _check_targets(home, old["entries"], "before")
    elif path.parent.exists() and os.listdir(path.parent):
        raise InstallError("Missing transaction for existing machine backup")
    plan.update(backup_directory=str(path.parent), owner_uid=os.getuid(), previous_transaction_sha256=revision)
    for entry in plan["entries"]:
        _describe(entry, home, outputs)
    return plan


def _valid_hash(value):
    return isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value)


def _validate_entries(entries, path):
    if not isinstance(entries, list) or not entries:
        raise InstallError("Missing transaction inventory")
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise InstallError("Invalid transaction entry")
        name = api._relative(entry.get("target"), field="transaction target")
        if name.casefold() in seen:
            raise InstallError(f"Duplicate transaction target: {name}")
        seen.add(name.casefold())
        if name in INTEGRATIONS:
            if entry["kind"] != "integration" or entry["source"] != (None if name == "hooks.json" else name):
                raise InstallError("Invalid integration source")
        else:
            source = api._relative(entry["source"], field="transaction source")
            expected = "portable-skills/" + name[7:] if name.startswith("skills/") else name
            if (entry["kind"] != "asset" or source != expected
                    or not (name.startswith(("cux-v3/", "skills/")) or re.fullmatch(r"agents/cux_v3_[^/]+\.toml", name))
                    or not _valid_hash(entry["source_sha256"])
                    or (name != "cux-v3/registry.json" and entry["source_sha256"] != entry["after_sha256"])):
                raise InstallError(f"Invalid managed asset: {name}")
        before, mode = _state(entry, "before")
        after, installed_mode = _state(entry, "after")
        if (not _valid_hash(after) or type(installed_mode) is not int or not 0 <= installed_mode <= 0o777
                or not installed_mode & stat.S_IRUSR
                or (before is None and mode is not None)
                or (before is not None and (not _valid_hash(before) or type(mode) is not int or mode != installed_mode))):
            raise InstallError(f"Invalid hashes or permissions: {name}")
        change = entry["insertion"]
        saved, saved_hash = entry["snapshot"], entry["saved_sha256"]
        if not _changed(entry) or before is None:
            if saved is not None or saved_hash is not None or change is not None:
                raise InstallError(f"Unexpected rollback content: {name}")
            continue
        if name in ("config.toml", "AGENTS.md"):
            if (not isinstance(change, dict) or set(change) != {"offset", "length"}
                    or type(change["offset"]) is not int or type(change["length"]) is not int
                    or change["offset"] < 0 or change["length"] <= 0
                    or (name == "config.toml" and (change["offset"] != 0 or saved is not None))):
                raise InstallError(f"Invalid managed insertion: {name}")
        elif change is not None or saved is None or (entry["kind"] == "asset" and saved_hash != before):
            raise InstallError(f"Missing original bytes: {name}")
        if saved is not None:
            if not _valid_hash(saved_hash) or saved != "snapshot-" + saved_hash:
                raise InstallError(f"Invalid snapshot binding: {name}")
            _expect(path.parent / saved, (saved_hash, 0o600), "Backup is missing or changed")
        elif saved_hash is not None:
            raise InstallError(f"Missing snapshot: {name}")
    if not {name.casefold() for name in INTEGRATIONS}.issubset(seen) or len(seen) <= len(INTEGRATIONS):
        raise InstallError("Incomplete transaction inventory")


def _load_transaction(path, approved_sha256=None, *, home):
    home = api._absolute(home)
    path = api._absolute(path)
    if path != _location(home):
        raise InstallError("Transaction outside the verified machine backup location")
    api._check_global_override(home)
    data = api._read_optional(path)
    if data is None or api._file_state(path) != (sha256(data), 0o600):
        raise InstallError("Transaction file is missing, changed or not private")
    if approved_sha256 is not None and sha256(data) != approved_sha256:
        raise InstallError("Approved transaction SHA-256 mismatch")
    try:
        record = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs)
        if (not isinstance(record, dict) or record["schema_version"] != api.SCHEMA_VERSION
                or record["status"] not in ("applying", "partial_failure", "applied")
                or record["codex_home"] != str(home) or record["machine_id"] != api._machine_id(home)
                or record["owner_uid"] != os.getuid() or record["backup_directory"] != str(path.parent)
                or record["hook_command"] != api._hook_command(home, record["python_executable"])
                or not _valid_hash(record["source_manifest_sha256"])):
            raise InstallError("Invalid transaction identity, version or status")
        plan = {key: value for key, value in record.items()
                if key not in {"approved_plan_sha256", "status", "written"}}
        if sha256(api.plan_bytes(plan)) != record["approved_plan_sha256"]:
            raise InstallError("Transaction does not match the approved plan")
        _validate_entries(record["entries"], path)
        if set(os.listdir(path.parent)) != {"transaction.json", *_snapshots(record["entries"])}:
            raise InstallError("Unrecognized files in the installer backup")
        changed = {str(home / entry["target"]) for entry in record["entries"] if _changed(entry)}
        written = record["written"]
        if (not isinstance(written, dict) or not set(written).issubset(changed)
                or (record["status"] == "applied" and set(written) != changed)
                or any(not isinstance(value, list) or len(value) != 2 or any(type(n) is not int for n in value)
                       for value in written.values())):
            raise InstallError("Invalid transaction write inventory")
    except (ValueError, KeyError, TypeError) as exc:
        raise InstallError("Invalid transaction file") from exc
    return record, data, path


def _check_targets(home, entries, side):
    for entry in entries:
        target = api._target_path(home, entry["target"])
        _expect(target, _state(entry, side), f"Unexpected {side} state")


def _payloads(entries, outputs, kit, home, machine_id):
    """Check all sources and capture only exact approved before-images, before writing."""
    snapshots = {}
    for entry in entries:
        name = entry["target"]
        target = api._target_path(home, name)
        _expect(target, _state(entry, "before"), "Target changed after prepare")
        if entry["snapshot"]:
            raw = api._read_optional(target)
            if raw is None or sha256(raw) != entry["before_sha256"]:
                raise InstallError(f"Original changed before backup: {name}")
            change, saved = _inverse(entry, raw, outputs.get(name))
            if change != entry["insertion"] or saved is None or sha256(saved) != entry["saved_sha256"]:
                raise InstallError(f"Reversible content changed: {name}")
            snapshots[entry["snapshot"]] = saved
        if entry["kind"] == "asset":
            data = api._source_path(kit, entry["source"]).read_bytes()
            if sha256(data) != entry["source_sha256"]:
                raise InstallError(f"Source changed: {name}")
            if entry["transform"] == "machine_registry_projection_v1":
                data = api._project_registry(data, machine_id)
            outputs[name] = data
        if sha256(outputs[name]) != entry["after_sha256"]:
            raise InstallError(f"Prepared output changed: {name}")
    return snapshots


def _publish(path, record, snapshots, prior):
    """Publish the recovery inventory before the first target changes."""
    directory = path.parent
    for parent in (directory.parent.parent, directory.parent, directory):
        parent.mkdir(mode=0o700, exist_ok=True)
    home = Path(record["codex_home"])
    if path != _location(home):
        raise InstallError("Machine backup location changed")
    old = {}
    if prior is not None:
        previous, _, _ = _load_transaction(path, prior, home=home)
        old = _snapshots(previous["entries"])
    expected = (prior, 0o600) if prior else ABSENT
    data = api.plan_bytes(record)
    created = []
    try:
        for name, raw in snapshots.items():
            if name not in old:
                write_new(directory / name, raw)
                created.append(name)
        _validate_entries(record["entries"], path)
        _atomic_write(path, data, mode=0o600, expected=expected)
    finally:
        # A failed directory sync may follow a successful rename. Read back before pruning.
        actual = api._file_state(path)
        if actual == (sha256(data), 0o600):
            for name in old.keys() - snapshots.keys():
                _remove(directory / name, (old[name], 0o600))
        elif actual == expected:
            for name in created:
                _remove(directory / name, (sha256(snapshots[name]), 0o600))
        else:
            raise InstallError("Unresolved machine transaction status")
    return sha256(data)


def _result(action, path, digest, entries, count):
    return {
        "status": "APPLIED" if action == "apply" else "UPDATED",
        "transaction": str(path), "transaction_sha256": digest, "backup": str(path.parent),
        "assets": sum(entry["kind"] == "asset" for entry in entries), "changed_files": count,
        "hook_review_required": True, "new_session_required": True,
    }


def apply_plan(plan, approved_sha256, kit_root, code_home, *, action="apply"):
    if action not in ("apply", "update"):
        raise InstallError("Action must be apply or update")
    kit, home = api._absolute(kit_root), api._absolute(code_home)
    entries, outputs = api._verify_plan(plan, approved_sha256, kit, home)
    path = _location(home)
    if str(path.parent) != plan["backup_directory"]:
        raise InstallError("Machine backup location changed")
    prior = plan["previous_transaction_sha256"]
    changed = [entry for entry in entries if _changed(entry)]
    if not changed and prior:
        verified = verify_transaction(path, home)
        if verified["transaction_sha256"] != prior:
            raise InstallError("Prior transaction changed")
        return _result(action, path, prior, entries, 0)
    snapshots = _payloads(entries, outputs, kit, home, plan["machine_id"])
    record = dict(plan, approved_plan_sha256=approved_sha256, status="applying", written={})
    digest = _publish(path, record, snapshots, prior)

    def bind_replacement(target, identity):
        # If interrupted at rename, rollback can distinguish this inode from a later creation.
        nonlocal digest
        record["written"][str(target)] = identity
        pending = api.plan_bytes(record)
        _atomic_write(path, pending, mode=0o600, expected=(digest, 0o600))
        digest = sha256(pending)

    try:
        for entry in changed:
            name = entry["target"]
            target = api._target_path(home, name)
            _atomic_write(target, outputs[name], mode=entry["after_mode"], expected=_state(entry, "before"),
                          before_replace=bind_replacement)
        _check_targets(home, entries, "after")
    except BaseException as exc:
        record["written"] = {name: inode for name, inode in record["written"].items()
                             if Path(name).exists() and _identity(Path(name)) == inode}
        record["status"] = "partial_failure"
        data = api.plan_bytes(record)
        _atomic_write(path, data, mode=0o600, expected=(digest, 0o600))
        raise InstallError(f"Apply failed; rollback state is {path} (sha256 {sha256(data)}): {exc}") from exc
    record["status"] = "applied"
    data = api.plan_bytes(record)
    _atomic_write(path, data, mode=0o600, expected=(digest, 0o600))
    return _result(action, path, sha256(data), entries, len(changed))


def verify_transaction(transaction_path, code_home):
    home = api._absolute(code_home)
    record, data, path = _load_transaction(transaction_path, home=home)
    if record["status"] != "applied":
        raise InstallError("Transaction is not complete")
    _check_targets(home, record["entries"], "after")
    if any(_identity(Path(name)) != identity for name, identity in record["written"].items()):
        raise InstallError("Installed file replaced after installation")
    return {"status": "VERIFIED", "transaction": str(path), "transaction_sha256": sha256(data),
            "verified_files": len(record["entries"]), "hook_review_required": True}


def rollback_transaction(transaction_path, approved_sha256, code_home):
    home = api._absolute(code_home)
    if not _valid_hash(approved_sha256):
        raise InstallError("Approved transaction SHA-256 mismatch")
    record, data, path = _load_transaction(transaction_path, approved_sha256, home=home)
    actions = []
    for entry in record["entries"]:
        target = api._target_path(home, entry["target"])
        current = api._file_state(target)
        if current == _state(entry, "before"):
            continue
        if current != _state(entry, "after") or record["written"].get(str(target)) != _identity(target):
            raise InstallError(f"Target changed after install; rollback refused: {target}")
        original = None
        if entry["before_sha256"] is not None:
            saved = api._read_optional(path.parent / entry["snapshot"]) if entry["snapshot"] else None
            if shared.digest(saved) != entry["saved_sha256"]:
                raise InstallError(f"Backup changed: {target}")
            original = _restore(entry, api._read_optional(target), saved)
        actions.append((target, original, entry))
    _expect(path, (sha256(data), 0o600), "Transaction changed during rollback")
    for target, original, entry in actions:
        if _identity(target) != record["written"][str(target)]:
            raise InstallError("Target changed during rollback")
        expected = _state(entry, "after")
        if original is None:
            _remove(target, expected)
        else:
            _atomic_write(target, original, mode=entry["before_mode"], expected=expected)
    _check_targets(home, record["entries"], "before")
    return {"status": "ROLLED_BACK", "transaction": str(path), "transaction_sha256": sha256(data),
            "restored_files": len(actions)}

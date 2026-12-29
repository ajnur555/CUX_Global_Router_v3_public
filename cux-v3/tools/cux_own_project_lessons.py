"""Addressed role lessons and project-local sync through the existing own-project client.

One JSON object is read from stdin.  ``assignment`` is supplied by the caller from
the approved active task; this module does not infer a role from a process name.
"""
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path

if sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import cux_own_project as own
import cux_artifacts_binding as project_binding
import cux_artifacts_migration as project_migration
import cux_artifacts_project as project_artifacts
import cux_project_cli
import cux_project_routes as routes
import cux_routine_client as core


LESSON_MAX_LINES = 100
ZONE_MAX_LINES = 120
DOCUMENT_MAX_BYTES = 262144
SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z", re.ASCII)
LESSON_ID = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\Z", re.ASCII)
ENTRY_MARKER = re.compile(
    r"<!-- cux-lesson id=((?:[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})) revision=([1-9][0-9]*) -->",
    re.ASCII,
)
COMMENT_MARKER = re.compile(r"\[\[cux-lesson:([0-9a-f-]{32,36}):r([1-9][0-9]*)\]\]", re.ASCII)
MARKDOWN_LINK = re.compile(r"\[[^\]\r\n]{1,100}\]\([^\s()<>]{1,240}\)")
SYNC_CONTRACT_PREFIX = "<!-- cux-lesson-sync-v1 "
SYNC_SCHEMA = "cux-own-project-lessons-sync/v1"
LEGACY_IMPORT_SCHEMA = "cux-own-project-lessons-legacy-import/v1"
_PROCESS_WRITER_LOCK = threading.Lock()


class LessonInputError(ValueError):
    pass


class LessonWriterBusy(LessonInputError):
    pass


def _unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise LessonInputError("duplicate JSON field")
        result[key] = value
    return result


def _exact_keys(value, required, optional=()):
    return (type(value) is dict and set(required) <= set(value)
            and not (set(value) - set(required) - set(optional)))


def _clean_text(value, field, limit=500):
    if type(value) is not str:
        raise LessonInputError("invalid lesson text")
    value = " ".join(value.split())
    if not value or len(value) > limit or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise LessonInputError("invalid lesson text")
    return value


def _link(value):
    if type(value) is not str or not MARKDOWN_LINK.fullmatch(value):
        raise LessonInputError("a linked decision reference is required")
    return value


def _scope(document):
    if type(document) is not dict or not {"action", "root", "assignment"} <= set(document):
        raise LessonInputError("invalid request")
    assignment = document["assignment"]
    if not _exact_keys(assignment, ("writer_id", "role", "zone", "contracts"),
                       ("tracker_record_id",)):
        raise LessonInputError("invalid assignment")
    writer_id = assignment["writer_id"]
    if type(writer_id) is not str or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", writer_id, re.ASCII):
        raise LessonInputError("invalid writer assignment")
    role = assignment["role"]
    zone = assignment["zone"]
    contracts = assignment["contracts"]
    if (type(role) is not str or not SLUG.fullmatch(role)
            or type(zone) is not str or not SLUG.fullmatch(zone)
            or type(contracts) is not list or len(contracts) > 16
            or any(type(item) is not str or not SLUG.fullmatch(item) for item in contracts)
            or len(set(contracts)) != len(contracts)):
        raise LessonInputError("invalid assigned scope")
    if "tracker_record_id" in assignment and not core._hex_id(assignment["tracker_record_id"]):
        raise LessonInputError("invalid assigned record")
    raw_root = document["root"]
    if type(raw_root) is not str:
        raise LessonInputError("invalid project root")
    root = Path(raw_root)
    if not root.is_absolute():
        raise LessonInputError("project root must be absolute")
    try:
        root = root.resolve(strict=True)
    except OSError:
        raise LessonInputError("project root unavailable") from None
    if not root.is_dir():
        raise LessonInputError("project root unavailable")
    return root, assignment


def _under_root(path, root):
    try:
        path.resolve(strict=False).relative_to(root)
    except (OSError, ValueError):
        raise LessonInputError("document path escapes the project root") from None


def _no_links(root, path):
    for part in (root, *[root.joinpath(*path.relative_to(root).parts[:i])
                          for i in range(1, len(path.relative_to(root).parts) + 1)]):
        if part.is_symlink() or getattr(part, "is_junction", lambda: False)():
            raise LessonInputError("linked path is not permitted")
        if part.exists() and part.resolve(strict=True) != part:
            raise LessonInputError("redirected path is not permitted")


def _document_path(root, kind, slug):
    if kind not in {"lessons", "zones", "api"} or not SLUG.fullmatch(slug):
        raise LessonInputError("invalid document path")
    folder = root / "docs" / kind
    target = folder / (slug + ".md")
    _no_links(root, target)
    if (root / "docs").is_symlink() or folder.is_symlink():
        raise LessonInputError("assigned document directory link is not permitted")
    _under_root(folder, root)
    _under_root(target, root)
    if folder.exists() and not folder.is_dir():
        raise LessonInputError("document directory unavailable")
    if target.is_symlink():
        raise LessonInputError("document link is not permitted")
    if target.exists() and target.resolve(strict=True).parent != folder.resolve(strict=True):
        raise LessonInputError("document path escapes its assigned directory")
    return target


def _read_text(path, *, missing_ok=True):
    if not path.exists():
        if missing_ok:
            return None
        raise LessonInputError("required document is missing")
    if path.is_symlink():
        raise LessonInputError("document link is not permitted")
    try:
        with path.open("rb") as stream:
            raw = stream.read(DOCUMENT_MAX_BYTES + 1)
        if len(raw) > DOCUMENT_MAX_BYTES:
            raise LessonInputError("document exceeds the compactness limit")
        return raw.decode("utf-8", errors="strict")
    except (OSError, UnicodeError):
        raise LessonInputError("document is unavailable") from None


def _line_count(text):
    return len(text.splitlines())


def _read_assigned(root, assignment, *, include_lesson=True, include_zone=True, contracts=()):
    result = {}
    selected = []
    if include_lesson:
        selected.append(("lesson", "lessons", assignment["role"], LESSON_MAX_LINES))
    if include_zone:
        selected.append(("zone", "zones", assignment["zone"], ZONE_MAX_LINES))
    for contract in contracts:
        if contract not in assignment["contracts"]:
            raise LessonInputError("contract is not explicitly assigned")
        selected.append(("api:" + contract, "api", contract, None))
    for output_key, kind, slug, max_lines in selected:
        path = _document_path(root, kind, slug)
        text = _read_text(path)
        if text is not None and max_lines is not None and _line_count(text) > max_lines:
            raise LessonInputError("assigned document exceeds its line limit")
        result[output_key] = {"path": f"docs/{kind}/{slug}.md", "text": text}
    return result


def _artifact_context(root):
    try:
        ctx = project_artifacts.resolve_project_context()
    except (project_binding.BindingError, project_artifacts.ProjectArtifactPathError,
            OSError, TypeError, ValueError):
        raise LessonInputError("confirmed lesson project binding is unavailable") from None
    bound_root = getattr(ctx, "project_root", None)
    if (not isinstance(bound_root, Path)
            or os.path.normcase(os.path.abspath(os.fspath(bound_root)))
            != os.path.normcase(os.path.abspath(os.fspath(root)))):
        raise LessonInputError("request root differs from the confirmed project root")
    try:
        owner = project_binding.shared_owner_for(ctx, "tasks/lessons/owner-check")
    except (project_binding.BindingError, OSError, TypeError, ValueError):
        owner = None
    if owner != getattr(ctx, "host_id", None):
        raise LessonInputError("lesson state owner is absent or belongs to another host")
    return ctx


def _state_relative(lesson_id, revision):
    return f"tasks/lessons/{lesson_id}-r{revision}.json"


def _legacy_marker_relative(lesson_id, revision):
    return f"tasks/lessons/legacy/{lesson_id}-r{revision}.json"


def _state_path(root, lesson_id, revision, *, create=False):
    ctx = _artifact_context(root)
    try:
        return project_artifacts.project_artifact_path(
            ctx, _state_relative(lesson_id, revision), create_parent=create
        )
    except (project_artifacts.ProjectArtifactOwnerError,
            project_artifacts.ProjectArtifactPathError, OSError):
        raise LessonInputError("project lesson state path is unavailable") from None


def _legacy_state_path(root, lesson_id, revision):
    return root / "docs" / "lessons" / ".sync" / f"{lesson_id}-r{revision}.json"


def _legacy_state_info(root, lesson_id, revision):
    path = _legacy_state_path(root, lesson_id, revision)
    _no_links(root, path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise LessonInputError("legacy sync state is unavailable") from None
    if (stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
            or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
        raise LessonInputError("legacy sync state is not a private regular file")
    return path, info


@contextmanager
def _legacy_writer_lock(root):
    path = root / "docs" / "lessons" / ".cux-lessons-writer.lock"
    _no_links(root, path)
    try:
        before = path.lstat()
    except FileNotFoundError:
        yield False
        return
    except OSError:
        raise LessonInputError("legacy writer lock is unavailable") from None
    if (stat.S_ISLNK(before.st_mode) or getattr(before, "st_file_attributes", 0) & 0x400
            or not stat.S_ISREG(before.st_mode) or before.st_nlink != 1):
        raise LessonInputError("legacy writer lock is not a private regular file")
    descriptor = None
    locked = False
    try:
        descriptor = os.open(
            path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        )
        opened = os.fstat(descriptor)
        current = path.lstat()
        if ((before.st_dev, before.st_ino) != (opened.st_dev, opened.st_ino)
                or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino)
                or opened.st_nlink != 1 or not stat.S_ISREG(opened.st_mode)):
            raise LessonInputError("legacy writer lock changed while opening")
        project_artifacts._require_current_owner(path, opened)
        if os.name == "nt":
            if opened.st_size < 1:
                raise LessonInputError("legacy writer lock has no lock byte")
            import msvcrt
            os.lseek(descriptor, 0, os.SEEK_SET)
            try:
                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
                locked = True
            except OSError:
                raise LessonWriterBusy("another legacy lesson operation is active") from None
        else:
            import fcntl
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
            except OSError:
                raise LessonWriterBusy("another legacy lesson operation is active") from None
        yield True
    except (project_artifacts.ProjectArtifactOwnerError,
            project_artifacts.ProjectArtifactPathError, OSError) as exc:
        if isinstance(exc, LessonWriterBusy):
            raise
        raise LessonInputError("legacy writer lock is unavailable") from None
    finally:
        try:
            if locked and descriptor is not None:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(descriptor, 0, os.SEEK_SET)
                    msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            if descriptor is not None:
                os.close(descriptor)


@contextmanager
def _writer_lock(root, lesson_id=None, revision=None):
    ctx = _artifact_context(root)
    if ((lesson_id is None) != (revision is None)
            or (lesson_id is not None and
                (type(lesson_id) is not str or not LESSON_ID.fullmatch(lesson_id)
                 or type(revision) is not int or revision < 1))):
        raise LessonInputError("invalid lesson identity for writer lock")
    if not _PROCESS_WRITER_LOCK.acquire(blocking=False):
        raise LessonWriterBusy("another lesson operation is active")
    try:
        with _legacy_writer_lock(root) as legacy_locked:
            if (lesson_id is not None
                    and _legacy_state_info(root, lesson_id, revision) is not None
                    and not legacy_locked):
                raise LessonInputError("legacy sync state has no verified writer lock")
            try:
                with project_artifacts.project_lock(
                        ctx, "tasks/lessons/writer", blocking=False):
                    yield legacy_locked
            except project_artifacts.ProjectArtifactLockBusy:
                raise LessonWriterBusy("another lesson operation is active") from None
            except (project_artifacts.ProjectArtifactOwnerError,
                    project_artifacts.ProjectArtifactPathError, OSError):
                raise LessonInputError("project lesson writer lock is unavailable") from None
    finally:
        _PROCESS_WRITER_LOCK.release()


def _atomic_write(path, text, root):
    raw = text.encode("utf-8", errors="strict")
    if len(raw) > DOCUMENT_MAX_BYTES:
        raise LessonInputError("document exceeds the compactness limit")
    parent = path.parent
    _no_links(root, path)
    parent.mkdir(parents=True, exist_ok=True)
    _under_root(parent, root)
    if parent.is_symlink() or path.is_symlink():
        raise LessonInputError("document link is not permitted")
    temp_path = None
    try:
        fd, name = tempfile.mkstemp(prefix=".cux-lessons-", dir=str(parent))
        temp_path = Path(name)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
    except OSError:
        raise LessonInputError("document write failed") from None
    finally:
        if temp_path is not None and temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass


def _parse_state(raw, lesson_id, revision):
    if raw is None:
        return None
    try:
        if len(raw) > DOCUMENT_MAX_BYTES:
            raise LessonInputError("sync state exceeds the compactness limit")
        state = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_unique_fields)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise LessonInputError("sync state is incomplete or invalid") from None
    required = {"schema", "writer_id", "lesson_id", "revision", "record_id", "attempted", "delivery"}
    keys = set(state) if type(state) is dict else set()
    if (type(state) is not dict or keys not in (required, required | {"write_intent"})
            or state.get("schema") != SYNC_SCHEMA
            or type(state.get("writer_id")) is not str
            or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", state["writer_id"], re.ASCII)
            or state.get("lesson_id") != lesson_id or type(state.get("revision")) is not int
            or state["revision"] != revision
            or (state["record_id"] is not None and not core._hex_id(state["record_id"]))
            or type(state["attempted"]) is not bool
            or state["delivery"] not in {"local_only", "local_pending", "attempted", "synced", "conflict"}
            or (state["delivery"] == "local_only" and (state["record_id"] is not None or state["attempted"]))):
        raise LessonInputError("sync state is incomplete or invalid")
    if "write_intent" in state:
        intent = state["write_intent"]
        intent_keys = {"assignment", "lesson", "source_sha256", "target_sha256"}
        source_hash = intent.get("source_sha256") if type(intent) is dict else None
        target_hash = intent.get("target_sha256") if type(intent) is dict else None
        if (type(intent) is not dict or set(intent) != intent_keys
                or type(intent.get("assignment")) is not dict
                or not _exact_keys(intent["assignment"], ("writer_id", "role", "zone", "contracts"),
                                   ("tracker_record_id",))
                or type(intent.get("lesson")) is not dict
                or intent["assignment"].get("writer_id") != state["writer_id"]
                or intent["lesson"].get("id") != lesson_id
                or intent["lesson"].get("revision") != revision
                or (source_hash is not None and
                    (type(source_hash) is not str or not re.fullmatch(r"[0-9a-f]{64}", source_hash, re.ASCII)))
                or type(target_hash) is not str
                or not re.fullmatch(r"[0-9a-f]{64}", target_hash, re.ASCII)):
            raise LessonInputError("sync state is incomplete or invalid")
    return state


def _read_project_artifact(ctx, relative):
    try:
        raw = project_artifacts.read_project_artifact(ctx, relative)
    except FileNotFoundError:
        return None
    except (project_artifacts.ProjectArtifactOwnerError,
            project_artifacts.ProjectArtifactPathError, OSError):
        raise LessonInputError("project lesson state is unavailable") from None
    if len(raw) > DOCUMENT_MAX_BYTES:
        raise LessonInputError("project lesson state exceeds the compactness limit")
    return raw


def _write_project_artifact(ctx, relative, raw):
    try:
        project_artifacts.atomic_write_project_artifact(ctx, relative, raw)
    except (project_artifacts.ProjectArtifactOwnerError,
            project_artifacts.ProjectArtifactPathError, OSError, TypeError):
        raise LessonInputError("project lesson state write failed") from None


def _legacy_state_bytes(root, lesson_id, revision, *, legacy_locked):
    source = _legacy_state_info(root, lesson_id, revision)
    if source is None:
        return None
    if not legacy_locked:
        raise LessonInputError("legacy sync state has no verified writer lock")
    path, before = source
    if before.st_size > DOCUMENT_MAX_BYTES:
        raise LessonInputError("legacy sync state exceeds the compactness limit")
    try:
        raw, identity = project_migration._read_exact(path)
        after = path.lstat()
    except (project_migration.MigrationError, FileNotFoundError, OSError):
        raise LessonInputError("legacy sync state changed or is unavailable") from None
    if ((after.st_dev, after.st_ino) != identity or after.st_nlink != 1
            or not stat.S_ISREG(after.st_mode) or len(raw) > DOCUMENT_MAX_BYTES):
        raise LessonInputError("legacy sync state changed during read")
    return raw


def _legacy_marker(raw, lesson_id, revision):
    try:
        marker = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_unique_fields)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise LessonInputError("legacy sync migration marker is invalid") from None
    if (type(marker) is not dict
            or set(marker) != {"schema", "lesson_id", "revision", "legacy_sha256"}
            or marker.get("schema") != LEGACY_IMPORT_SCHEMA
            or marker.get("lesson_id") != lesson_id
            or type(marker.get("revision")) is not int or marker["revision"] != revision
            or type(marker.get("legacy_sha256")) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", marker["legacy_sha256"], re.ASCII)):
        raise LessonInputError("legacy sync migration marker is invalid")
    return marker


def _write_legacy_marker(ctx, lesson_id, revision, legacy_raw):
    marker = {"schema": LEGACY_IMPORT_SCHEMA, "lesson_id": lesson_id, "revision": revision,
              "legacy_sha256": hashlib.sha256(legacy_raw).hexdigest()}
    relative = _legacy_marker_relative(lesson_id, revision)
    encoded = json.dumps(marker, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n"
    _write_project_artifact(ctx, relative, encoded)
    if _read_project_artifact(ctx, relative) != encoded.encode("utf-8"):
        raise LessonInputError("legacy sync migration marker readback differs")
    return marker


def _read_state(root, lesson_id, revision, *, legacy_locked=False):
    ctx = _artifact_context(root)
    relative = _state_relative(lesson_id, revision)
    marker_relative = _legacy_marker_relative(lesson_id, revision)
    state_raw = _read_project_artifact(ctx, relative)
    marker_raw = _read_project_artifact(ctx, marker_relative)
    legacy_raw = _legacy_state_bytes(root, lesson_id, revision, legacy_locked=legacy_locked)
    marker = _legacy_marker(marker_raw, lesson_id, revision) if marker_raw is not None else None
    if marker is not None:
        if state_raw is None:
            raise LessonInputError("sync state is missing after migration")
        if (legacy_raw is not None
                and hashlib.sha256(legacy_raw).hexdigest() != marker["legacy_sha256"]):
            raise LessonInputError("legacy sync state conflicts with its migrated revision")
        return _parse_state(state_raw, lesson_id, revision)
    if state_raw is not None:
        if legacy_raw is not None:
            if state_raw != legacy_raw:
                raise LessonInputError("legacy and project sync states conflict")
            _write_legacy_marker(ctx, lesson_id, revision, legacy_raw)
        return _parse_state(state_raw, lesson_id, revision)
    if legacy_raw is None:
        return None
    state = _parse_state(legacy_raw, lesson_id, revision)
    _write_project_artifact(ctx, relative, legacy_raw)
    if _read_project_artifact(ctx, relative) != legacy_raw:
        raise LessonInputError("migrated sync state readback differs")
    current_legacy = _legacy_state_bytes(root, lesson_id, revision, legacy_locked=legacy_locked)
    if current_legacy != legacy_raw:
        raise LessonInputError("legacy sync state changed during migration")
    _write_legacy_marker(ctx, lesson_id, revision, legacy_raw)
    return state


def _write_state(root, state):
    ctx = _artifact_context(root)
    relative = _state_relative(state["lesson_id"], state["revision"])
    marker_relative = _legacy_marker_relative(state["lesson_id"], state["revision"])
    marker = _read_project_artifact(ctx, marker_relative)
    existing = _read_project_artifact(ctx, relative)
    if marker is not None and existing is None:
        raise LessonInputError("sync state is missing after migration")
    text = json.dumps(state, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n"
    _write_project_artifact(ctx, relative, text)


def _new_state(lesson_id, revision, writer_id, record_id=None):
    return {"schema": SYNC_SCHEMA, "writer_id": writer_id, "lesson_id": lesson_id, "revision": revision,
            "record_id": record_id, "attempted": False,
            "delivery": "local_pending" if record_id is not None else "local_only"}


def _document_sha256(text):
    if text is None:
        return None
    return hashlib.sha256(text.encode("utf-8", errors="strict")).hexdigest()


def _write_intent(assignment, lesson, source, target):
    return {"assignment": dict(assignment), "lesson": dict(lesson),
            "source_sha256": _document_sha256(source),
            "target_sha256": _document_sha256(target)}


def _matching_write_intent(state, assignment, lesson, existing, updated, status):
    intent = state.get("write_intent")
    if (type(intent) is not dict or intent["assignment"] != assignment
            or intent["lesson"] != lesson):
        return False
    if status == "written":
        return (intent["source_sha256"] == _document_sha256(existing)
                and intent["target_sha256"] == _document_sha256(updated))
    return status == "duplicate" and intent["target_sha256"] == _document_sha256(existing)


def _lesson_record(lesson):
    common = {"id", "revision", "reason", "approval"}
    if type(lesson) is not dict or not common <= set(lesson):
        raise LessonInputError("invalid lesson card")
    if set(lesson) - (common | {"evidence", "situation", "avoid", "solution", "decision_ref"}):
        raise LessonInputError("invalid lesson card")
    lesson_id = lesson["id"]
    revision = lesson["revision"]
    if type(lesson_id) is not str or not LESSON_ID.fullmatch(lesson_id):
        raise LessonInputError("invalid stable lesson ID")
    if type(revision) is not int or revision < 1:
        raise LessonInputError("invalid lesson revision")
    approval = lesson["approval"]
    if not _exact_keys(approval, ("architect_ref",)):
        raise LessonInputError("architect approval is required")
    architect_ref = _link(approval["architect_ref"])
    evidence = lesson.get("evidence")
    if type(evidence) is not str:
        raise LessonInputError("invalid lesson basis")
    if lesson["reason"] == "anti_trap":
        if evidence not in {"double_block", "questionnaire_2", "arch_rejected", "human_edit"}:
            raise LessonInputError("anti-trap basis is not permitted")
        required = {"situation", "avoid", "solution", "decision_ref"}
        if not required <= set(lesson):
            raise LessonInputError("incomplete anti-trap card")
        situation = _clean_text(lesson["situation"], "situation")
        avoid = _clean_text(lesson["avoid"], "avoid")
        solution = _clean_text(lesson["solution"], "solution")
        decision_ref = _link(lesson["decision_ref"])
        body = (f"**Анти-грабли · {evidence}**: ситуация: {situation}; не делать: {avoid}; "
                f"решение: {solution}; основание: {decision_ref}; виза: {architect_ref}")
    elif lesson["reason"] == "golden_move":
        if evidence not in {"human_mark", "architect_approved_line"}:
            raise LessonInputError("reference basis is not permitted")
        if not {"situation", "solution", "decision_ref"} <= set(lesson):
            raise LessonInputError("incomplete reference card")
        situation = _clean_text(lesson["situation"], "situation")
        solution = _clean_text(lesson["solution"], "solution")
        decision_ref = _link(lesson["decision_ref"])
        body = (f"**Эталонный ход · {evidence}**: ситуация: {situation}; принятый ход: {solution}; "
                f"отметка/принятая строка: {decision_ref}; виза: {architect_ref}")
    else:
        raise LessonInputError("unknown lesson basis")
    marker = f"<!-- cux-lesson id={lesson_id} revision={revision} -->"
    line = marker + " " + body
    return lesson_id, revision, line


def _entry_records(text):
    matches = list(ENTRY_MARKER.finditer(text))
    records = []
    ids = set()
    for index, match in enumerate(matches):
        lesson_id = match.group(1)
        revision = int(match.group(2))
        if lesson_id in ids:
            raise LessonInputError("lesson file contains a duplicate stable ID")
        ids.add(lesson_id)
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        body = text[match.end():end].strip().removesuffix(" ·").strip()
        records.append((lesson_id, revision, match.group(0) + " " + body))
    prefix = text[:matches[0].start()] if matches else text
    return prefix, records


def _links_in(text):
    return MARKDOWN_LINK.findall(text)


def _can_replace_state(state, assignment):
    return (state is not None and "write_intent" not in state
            and state["writer_id"] == assignment["writer_id"]
            and (state["delivery"] == "synced" or
                 (state["delivery"] == "local_only" and
                  assignment.get("tracker_record_id") is None)))


def _upsert_lesson(existing, assignment, lesson_id, revision, line, root, *, legacy_locked=False):
    role = assignment["role"]
    if existing is None or not existing.strip():
        prefix = f"# Уроки роли: {role}\n"
        records = []
    else:
        prefix, records = _entry_records(existing)
        if not records and prefix.strip() != f"# Уроки роли: {role}":
            raise LessonInputError("lesson file is not in the supported format")
        if records and not prefix.strip().startswith("# "):
            raise LessonInputError("lesson file is not in the supported format")
    match_index = next((i for i, record in enumerate(records) if record[0] == lesson_id), None)
    if match_index is not None:
        old_id, old_revision, old_line = records[match_index]
        old_links = _links_in(old_line)
        new_links = _links_in(line)
        if old_revision == revision:
            merged = line
            for link in old_links:
                if link not in _links_in(merged):
                    merged += " · ссылка сохранена: " + link
            if old_line == merged:
                return existing, "duplicate"
            raise LessonInputError("same lesson revision has conflicting content")
        if revision != old_revision + 1:
            raise LessonInputError("lesson revision is not the next revision")
        old_state = _read_state(root, old_id, old_revision, legacy_locked=legacy_locked)
        if not _can_replace_state(old_state, assignment):
            raise LessonInputError("previous revision cannot be replaced")
        for link in old_links:
            if link not in new_links:
                line += " · ссылка сохранена: " + link
                new_links.append(link)
        records[match_index] = (old_id, revision, line)
    else:
        records.append((lesson_id, revision, line))

    header_lines = prefix.rstrip().splitlines() if prefix.strip() else [f"# Уроки роли: {role}"]
    if not header_lines or header_lines[0] != f"# Уроки роли: {role}":
        raise LessonInputError("lesson file role does not match the assignment")
    record_lines = [record[2] for record in records]
    while len(header_lines) + 1 + len(record_lines) > LESSON_MAX_LINES:
        for index in range(len(record_lines) - 1):
            pair = record_lines[index:index + 2]
            parsed = [_entry_records(item)[1] for item in pair]
            compact = []
            for old_id, old_revision, old_line in (record for item in parsed for record in item):
                state = _read_state(root, old_id, old_revision, legacy_locked=legacy_locked)
                if not _can_replace_state(state, assignment):
                    break
                compact.append(old_line)
            if len(compact) == sum(map(len, parsed)) and len(compact) >= 2:
                merged = " · ".join(compact)
                if len(merged) <= 2048:
                    record_lines[index:index + 2] = [merged]
                    break
        else:
            raise LessonInputError("lesson file cannot be compacted without losing pending records")
    rendered = "\n".join(header_lines) + "\n"
    if record_lines:
        rendered += "\n" + "\n".join(record_lines) + "\n"
    if _line_count(rendered) > LESSON_MAX_LINES:
        raise LessonInputError("lesson file exceeds its line limit")
    return rendered, "written"


def _validate_contract(root, assignment, slug, profile):
    if slug not in assignment["contracts"]:
        return None
    path = _document_path(root, "api", slug)
    text = _read_text(path)
    if text is None:
        return None
    first = text.splitlines()[0] if text.splitlines() else ""
    if not first.startswith(SYNC_CONTRACT_PREFIX) or not first.endswith(" -->"):
        return None
    payload = first[len(SYNC_CONTRACT_PREFIX):-4]
    try:
        contract = json.loads(payload, object_pairs_hook=_unique_fields)
    except (ValueError, TypeError, RecursionError):
        return None
    required = {"profile", "comment_format", "comment_field", "comments_field",
                "comment_record_id_field", "record_field", "record_id_field", "confirmed_ref"}
    if (not _exact_keys(contract, required)
            or type(contract["profile"]) is not str or contract["profile"] not in routes.PROFILES
            or contract["profile"] == "reader"
            or type(contract["comment_format"]) is not str
            or contract["comment_format"] != "plain_text"
            or any(type(contract[key]) is not str
                   or not re.fullmatch(r"[a-z][a-z0-9_]{0,31}", contract[key], re.ASCII)
                   for key in ("comment_field", "comments_field", "comment_record_id_field",
                               "record_field", "record_id_field"))
            or len({contract[key] for key in ("comments_field", "record_field")}) != 2
            or type(contract["confirmed_ref"]) is not str
            or not MARKDOWN_LINK.fullmatch(contract["confirmed_ref"])):
        return None
    return contract if profile == contract["profile"] else None


def _entry_for(text, lesson_id, revision):
    _, records = _entry_records(text)
    found = [record for record in records if record[0] == lesson_id and record[1] == revision]
    if len(found) != 1:
        return None
    return found[0][2]


def _comment_marker(lesson_id, revision):
    return f"[[cux-lesson:{lesson_id}:r{revision}]]"


def _remote_matches(data, record_id, contract, lesson_id, revision, expected_body):
    record = data.get(contract["record_field"]) if type(data) is dict else None
    if type(record) is not dict or record.get(contract["record_id_field"]) != record_id:
        raise LessonInputError("project record readback is incomplete")
    comments = data.get(contract["comments_field"])
    if type(comments) is not list:
        raise LessonInputError("project comment readback is incomplete")
    marker = _comment_marker(lesson_id, revision)
    exact = []
    later = False
    same_id = []
    for item in comments:
        if type(item) is not dict or item.get(contract["comment_record_id_field"]) != record_id:
            raise LessonInputError("project comment readback is incomplete")
        value = item.get(contract["comment_field"])
        if type(value) is not str:
            raise LessonInputError("project comment readback is incomplete")
        for found in COMMENT_MARKER.finditer(value):
            if found.group(1) != lesson_id:
                continue
            remote_revision = int(found.group(2))
            same_id.append(remote_revision)
            if remote_revision > revision:
                later = True
            if found.group(0) == marker:
                exact.append(value)
    if later:
        return "conflict", None
    if exact:
        return ("duplicate", None) if all(value == expected_body for value in exact) else ("conflict", None)
    return "absent", max(same_id) if same_id else None


def _project_call(binding, action, path, body=None):
    request = {"action": action, "path": path, "binding": binding}
    if body is not None:
        request["body"] = body
    return cux_project_cli.execute(request)


def _checked_sync_state(root, assignment, lesson_id, revision, record_id, *, legacy_locked):
    state = _read_state(root, lesson_id, revision, legacy_locked=legacy_locked)
    if state is None:
        raise LessonInputError("sync state is missing")
    if state["writer_id"] != assignment["writer_id"]:
        raise LessonInputError("sync state belongs to a different assigned writer")
    if "write_intent" in state:
        raise LessonInputError("local lesson write requires recovery")
    if state["record_id"] not in (None, record_id):
        raise LessonInputError("sync state targets a different assigned record")
    return state


def _current_sync_result(state, lesson_id, revision):
    if state["delivery"] == "synced":
        return {"status": "duplicate", "lesson_id": lesson_id, "revision": revision}
    if state["delivery"] == "conflict":
        return {"status": "conflict", "reason": "remote_revision_or_content_differs"}
    if state["attempted"]:
        return {"status": "reconcile_required", "reason": "prior_post_absent_after_get"}
    return {"status": "reconcile_required", "reason": "sync_state_changed_during_request"}


def _claim_sync(root, assignment, lesson_id, revision, record_id, expected, line,
                *, allow_retry=False):
    with _writer_lock(root, lesson_id, revision) as legacy_locked:
        docs = _read_assigned(root, assignment, include_lesson=True, include_zone=False)
        current_doc = docs["lesson"]["text"]
        current_line = None if current_doc is None else _entry_for(current_doc, lesson_id, revision)
        if current_line != line:
            return None, {"status": "local_waiting", "reason": "lesson_changed_during_sync"}
        state = _checked_sync_state(
            root, assignment, lesson_id, revision, record_id, legacy_locked=legacy_locked
        )
        if state != expected:
            return None, _current_sync_result(state, lesson_id, revision)
        if state["attempted"] and not allow_retry:
            return None, {"status": "reconcile_required", "reason": "prior_post_absent_after_get"}
        state["record_id"] = record_id
        state["attempted"] = True
        state["delivery"] = "attempted"
        _write_state(root, state)
        return state, None


def _finish_sync(root, assignment, lesson_id, revision, record_id, expected, line,
                 delivery, status, reason=None):
    with _writer_lock(root, lesson_id, revision) as legacy_locked:
        docs = _read_assigned(root, assignment, include_lesson=True, include_zone=False)
        current_doc = docs["lesson"]["text"]
        current_line = None if current_doc is None else _entry_for(current_doc, lesson_id, revision)
        if current_line != line:
            return {"status": "local_waiting", "reason": "lesson_changed_during_sync"}
        state = _checked_sync_state(
            root, assignment, lesson_id, revision, record_id, legacy_locked=legacy_locked
        )
        if state != expected:
            return _current_sync_result(state, lesson_id, revision)
        state["record_id"] = record_id
        state["delivery"] = delivery
        _write_state(root, state)
    result = {"status": status, "lesson_id": lesson_id, "revision": revision}
    if reason is not None:
        result["reason"] = reason
    return result


def _sync(document, root, assignment):
    lesson_id = document.get("lesson_id")
    revision = document.get("revision")
    if (type(lesson_id) is not str or not LESSON_ID.fullmatch(lesson_id)
            or type(revision) is not int or revision < 1):
        return _sync_locked(document, root, assignment)
    ctx = _artifact_context(root)
    try:
        with project_artifacts.project_lock(
                ctx, f"tasks/lessons/sync/{lesson_id}-r{revision}", blocking=False):
            return _sync_locked(document, root, assignment)
    except project_artifacts.ProjectArtifactLockBusy:
        raise LessonWriterBusy("another sync for this lesson revision is active") from None
    except (project_artifacts.ProjectArtifactOwnerError,
            project_artifacts.ProjectArtifactPathError, OSError):
        raise LessonInputError("project lesson sync lock is unavailable") from None


def _sync_locked(document, root, assignment):
    optional = {"contract", "record_id", "binding", "retry_after_get"}
    if set(document) - {"action", "root", "assignment", "lesson_id", "revision"} - optional:
        raise LessonInputError("invalid sync request")
    lesson_id = document.get("lesson_id")
    revision = document.get("revision")
    if (type(lesson_id) is not str or not LESSON_ID.fullmatch(lesson_id)
            or type(revision) is not int or revision < 1):
        raise LessonInputError("invalid lesson identity")
    record_id = document.get("record_id", assignment.get("tracker_record_id"))
    if record_id is None or not core._hex_id(record_id):
        return {"status": "local_waiting", "reason": "assigned_tracker_record_unavailable"}
    if assignment.get("tracker_record_id") != record_id:
        raise LessonInputError("tracker record is not the assigned target")
    contract_slug = document.get("contract")
    binding = document.get("binding")
    if type(contract_slug) is not str or not SLUG.fullmatch(contract_slug) or type(binding) is not dict:
        return {"status": "local_waiting", "reason": "confirmed_sync_contract_or_binding_unavailable"}
    retry = document.get("retry_after_get", False)
    if type(retry) is not bool:
        raise LessonInputError("invalid retry option")
    if not _exact_keys(binding, ("identity", "direction", "kind"),
                       ("predecessor", "operation", "roles")):
        raise LessonInputError("invalid existing project binding")
    identity = binding["identity"]
    if type(identity) is not dict or type(identity.get("profile")) is not str:
        raise LessonInputError("invalid existing project binding")
    if contract_slug not in assignment["contracts"]:
        return {"status": "local_waiting", "reason": "sync_contract_not_assigned"}
    with _writer_lock(root, lesson_id, revision) as legacy_locked:
        docs = _read_assigned(root, assignment, include_lesson=True, include_zone=True,
                              contracts=(contract_slug,))
        lesson_doc = docs["lesson"]["text"]
        if lesson_doc is None:
            return {"status": "local_waiting", "reason": "lesson_not_on_disk"}
        line = _entry_for(lesson_doc, lesson_id, revision)
        if line is None:
            raise LessonInputError("assigned lesson revision is not on disk")
        contract = _validate_contract(root, assignment, contract_slug, identity["profile"])
        if contract is None:
            return {"status": "local_waiting", "reason": "confirmed_sync_contract_or_profile_unavailable"}
        state = _checked_sync_state(
            root, assignment, lesson_id, revision, record_id, legacy_locked=legacy_locked
        )
        if state["delivery"] == "synced":
            return {"status": "duplicate", "lesson_id": lesson_id, "revision": revision}
        snapshot = dict(state)
    marker = _comment_marker(lesson_id, revision)
    body = marker + " " + line
    path = f"/api/records/{record_id}"
    comment_path = path + "/comments"
    try:
        remote = _project_call(binding, "get", path)
    except (own.OwnProjectError, OSError, ValueError, TypeError, KeyError):
        if snapshot["delivery"] == "conflict":
            return {"status": "conflict", "reason": "remote_revision_or_content_differs"}
        if snapshot["attempted"]:
            return {"status": "reconcile_required", "reason": "prior_post_absent_after_get"}
        return _finish_sync(root, assignment, lesson_id, revision, record_id, snapshot, line,
                            "local_pending", "local_waiting", "assigned_get_unavailable")
    found, previous_revision = _remote_matches(remote, record_id, contract, lesson_id, revision, body)
    if found == "conflict":
        return _finish_sync(root, assignment, lesson_id, revision, record_id, snapshot, line,
                            "conflict", "conflict", "remote_revision_or_content_differs")
    if found == "duplicate":
        return _finish_sync(root, assignment, lesson_id, revision, record_id, snapshot, line,
                            "synced", "duplicate")
    if snapshot["delivery"] == "conflict":
        return {"status": "conflict", "reason": "remote_revision_or_content_differs"}
    if snapshot["attempted"] and not retry:
        return {"status": "reconcile_required", "reason": "prior_post_absent_after_get"}
    if previous_revision is not None and previous_revision >= revision:
        return _finish_sync(root, assignment, lesson_id, revision, record_id, snapshot, line,
                            "conflict", "conflict", "remote_revision_or_content_differs")
    if identity["profile"] != contract["profile"] or identity["profile"] == "reader":
        return {"status": "local_waiting", "reason": "assigned_profile_cannot_write_comments"}
    claimed, stale = _claim_sync(
        root, assignment, lesson_id, revision, record_id, snapshot, line,
        allow_retry=retry,
    )
    if stale is not None:
        return stale
    post_error = None
    try:
        _project_call(binding, "post", comment_path, {contract["comment_field"]: body})
    except own.WriteUncertain:
        post_error = "uncertain"
    except (own.OwnProjectError, OSError, ValueError, TypeError, KeyError):
        post_error = "unavailable"
    readback_available = True
    try:
        readback = _project_call(binding, "get", path)
        found, _ = _remote_matches(readback, record_id, contract, lesson_id, revision, body)
    except (own.OwnProjectError, OSError, ValueError, TypeError, KeyError, LessonInputError):
        found = "absent"
        readback_available = False
    if found == "duplicate":
        return _finish_sync(root, assignment, lesson_id, revision, record_id, claimed, line,
                            "synced", "synced")
    if found == "conflict":
        return _finish_sync(root, assignment, lesson_id, revision, record_id, claimed, line,
                            "conflict", "conflict", "post_readback_differs")
    if post_error == "unavailable" and readback_available:
        return _finish_sync(root, assignment, lesson_id, revision, record_id, claimed, line,
                            "attempted", "local_waiting", "assigned_comment_write_unavailable")
    reason = "post_outcome_uncertain" if post_error == "uncertain" else "post_readback_did_not_confirm"
    return _finish_sync(root, assignment, lesson_id, revision, record_id, claimed, line,
                        "attempted", "reconcile_required", reason)


def execute(document):
    root, assignment = _scope(document)
    action = document["action"]
    if action == "load":
        if set(document) != {"action", "root", "assignment"}:
            raise LessonInputError("invalid load request")
        return {"status": "ok", "documents": _read_assigned(root, assignment,
                contracts=assignment["contracts"])}
    if action == "write":
        if set(document) != {"action", "root", "assignment", "lesson"}:
            raise LessonInputError("invalid write request")
        try:
            lesson_id, revision, line = _lesson_record(document["lesson"])
            with _writer_lock(root, lesson_id, revision) as legacy_locked:
                path = _document_path(root, "lessons", assignment["role"])
                existing = _read_text(path)
                updated, status = _upsert_lesson(
                    existing, assignment, lesson_id, revision, line, root,
                    legacy_locked=legacy_locked,
                )
                state = _read_state(root, lesson_id, revision, legacy_locked=legacy_locked)
                if status == "duplicate" and state is None:
                    raise LessonInputError("sync state is missing")
                if state is not None and state["writer_id"] != assignment["writer_id"]:
                    raise LessonInputError("sync state belongs to a different assigned writer")
                if state is not None and "write_intent" in state:
                    if not _matching_write_intent(
                            state, assignment, document["lesson"], existing, updated, status):
                        raise LessonInputError("interrupted local lesson write differs from the original request")
                    if status == "written":
                        _atomic_write(path, updated, root)
                    state.pop("write_intent")
                    _write_state(root, state)
                    return {"status": status, "lesson_id": lesson_id, "revision": revision,
                            "sync_status": state["delivery"],
                            "path": f"docs/lessons/{assignment['role']}.md"}
                if status == "written" and state is not None:
                    raise LessonInputError("sync state already exists for a missing lesson revision")
                if state is None:
                    state = _new_state(lesson_id, revision, assignment["writer_id"], assignment.get("tracker_record_id"))
                    state["write_intent"] = _write_intent(assignment, document["lesson"], existing, updated)
                    _write_state(root, state)
                if status == "written":
                    _atomic_write(path, updated, root)
                    state.pop("write_intent", None)
                    _write_state(root, state)
                return {"status": status, "lesson_id": lesson_id, "revision": revision,
                        "sync_status": state["delivery"], "path": f"docs/lessons/{assignment['role']}.md"}
        except LessonWriterBusy:
            return {"status": "writer_busy"}
    if action == "sync":
        try:
            return _sync(document, root, assignment)
        except LessonWriterBusy:
            return {"status": "writer_busy"}
    raise LessonInputError("unknown action")


def main():
    if len(sys.argv) != 1:
        print('{"status":"refused","reason":"arguments_not_accepted"}')
        return 2
    try:
        document = json.load(sys.stdin, object_pairs_hook=_unique_fields)
        result = execute(document)
        print(json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(",", ":")))
        return 0
    except (LessonInputError, own.OwnProjectError, ValueError, TypeError, KeyError,
            OSError, UnicodeError, RecursionError):
        print('{"status":"refused","reason":"request_or_local_state_unavailable"}')
        return 1


if __name__ == "__main__":
    sys.exit(main())

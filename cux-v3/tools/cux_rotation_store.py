"""Project-scoped rotation state, with one attested pair per main session."""
import hashlib
import json
import re

import cux_artifacts_migration as migration
import cux_artifacts_project as project


class RotationStore:
    def __init__(self, sid, transcript_path=None, runtime_id=None):
        self.ctx = project.resolve_project_context(session_id=sid, transcript_path=transcript_path,
                                                   runtime_id=runtime_id)
        if self.ctx.thread_id != sid:
            raise ValueError("rotation session differs from project binding")
        self.sid = sid
        self.unit = f"rotation/{self.ctx.host_id}/{sid}"
        self.names = (sid + ".json", sid + ".sticky.json")

    def _read(self):
        marker, _ = migration._read_marker(self.ctx, self.unit)
        if marker.get("thread_id") != self.sid or set(marker.get("sources", {})) != set(self.names):
            raise ValueError("rotation pair composition differs from its evidence")
        files = migration.read_unit(self.ctx, self.unit, allow_new=True)
        if files is not None and set(files) != set(self.names):
            raise ValueError("rotation pair composition differs from its revision")
        return files

    def lock(self):
        return project.project_lock(self.ctx, self.unit + "/.rotation")

    def read(self):
        files = self._read()
        records = []
        for name in self.names:
            raw = files[name] if files is not None else None
            if raw is None:
                records.append({})
                continue
            if not isinstance(raw, bytes) or len(raw) > 1024 * 1024:
                raise ValueError("invalid rotation state size")
            data = json.loads(raw.decode("utf-8"), object_pairs_hook=migration._pairs)
            if (not isinstance(data, dict) or data.get("session_id") != self.sid
                    or ("sticky_rotation_required" in data and type(data["sticky_rotation_required"]) is not bool)
                    or ("sticky_reasons" in data and (not isinstance(data["sticky_reasons"], list)
                        or any(not isinstance(item, str) or not item for item in data["sticky_reasons"])) )):
                raise ValueError("invalid rotation state identity or sticky schema")
            records.append(data)
        return records

    def read_surviving_sticky(self):
        """Read only the sticky member of a proven complete project revision."""
        migration._unit(self.ctx, self.unit)
        marker, raw_marker = migration._read_marker(self.ctx, self.unit)
        hashes = marker.get("hashes")
        if (marker.get("thread_id") != self.sid or marker.get("state") != "complete"
                or "target" in marker or marker.get("kind") not in {"new", "legacy"}
                or not isinstance(marker.get("sources"), dict)
                or set(marker["sources"]) != set(self.names)
                or not isinstance(hashes, dict) or set(hashes) != set(self.names)
                or any(value is not None and (not isinstance(value, str)
                       or not re.fullmatch(r"[0-9a-f]{64}", value)) for value in hashes.values())
                or not isinstance(hashes[self.names[1]], str)):
            raise ValueError("unproven rotation sticky revision")
        raw = project.read_project_artifact(self.ctx, migration._member(self.unit, self.names[1]))
        if len(raw) > 1024 * 1024 or hashlib.sha256(raw).hexdigest() != hashes[self.names[1]]:
            raise ValueError("rotation sticky revision differs")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=migration._pairs)
        valid_reasons = {"latest_step_input_tokens>=650000", "session_file_bytes>=650MiB",
                         "modelsteps>=585", "latest_step_input_tokens>=180000",
                         "session_file_bytes>=50MiB", "latest_step_input_tokens>=260000",
                         "session_file_bytes>=300MiB", "latest_step_input_tokens>=500000",
                         "session_file_bytes>=500MiB", "modelsteps>=450"}
        if (not isinstance(data, dict) or data.get("session_id") != self.sid
                or type(data.get("sticky_rotation_required")) is not bool
                or not isinstance(data.get("sticky_reasons"), list)
                or any(not isinstance(item, str) or item not in valid_reasons
                       for item in data["sticky_reasons"])
                or not data["sticky_reasons"] or not data["sticky_rotation_required"]):
            raise ValueError("invalid surviving rotation sticky state")
        if project.read_project_artifact(self.ctx, migration._marker(self.unit)) != raw_marker:
            raise ValueError("rotation revision changed during sticky read")
        return {key: data[key] for key in ("sticky_rotation_required", "sticky_reasons")}

    def write(self, sticky, data):
        prior = self._read()
        marker, _ = migration._read_marker(self.ctx, self.unit)
        if marker["state"] == "authorized" and marker["kind"] == "legacy":
            if migration.migrate_unit(self.ctx, self.unit) != prior:
                raise ValueError("rotation legacy revision changed")
        files = dict(prior) if prior is not None else dict.fromkeys(self.names)
        files[self.names[1 if sticky else 0]] = json.dumps(
            data, separators=(",", ":"), sort_keys=True).encode("utf-8")
        migration.write_unit(self.ctx, self.unit, files, expected=prior)

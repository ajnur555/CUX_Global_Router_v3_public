"""Parse the timestamp from one native session_meta JSONL record.

The parser deliberately avoids locale-sensitive date handling and reads no
session content beyond the single record supplied to it.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import re
import sys
from typing import Tuple, Union
from uuid import UUID

MAX_RECORD_BYTES = 256 * 1024
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_ISO8601 = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})"
)
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class NativeEpochError(ValueError):
    """A stable, non-sensitive validation error for this helper."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise NativeEpochError("duplicate_json_key")
        result[key] = value
    return result


def _line_text(raw_record: Union[bytes, str]) -> str:
    if isinstance(raw_record, bytes):
        if len(raw_record) > MAX_RECORD_BYTES:
            raise NativeEpochError("record_too_large")
        try:
            line = raw_record.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise NativeEpochError("invalid_utf8") from exc
    elif isinstance(raw_record, str):
        try:
            size = len(raw_record.encode("utf-8", errors="strict"))
        except UnicodeEncodeError as exc:
            raise NativeEpochError("invalid_utf8") from exc
        if size > MAX_RECORD_BYTES:
            raise NativeEpochError("record_too_large")
        line = raw_record
    else:
        raise NativeEpochError("record_type_invalid")

    if line.endswith("\n"):
        line = line[:-1]
        if line.endswith("\r"):
            line = line[:-1]
    if "\n" in line or "\r" in line:
        raise NativeEpochError("multiple_records")
    return line


def _timestamp_values(value: object) -> Tuple[str, int]:
    if not isinstance(value, str):
        raise NativeEpochError("timestamp_missing_or_invalid")
    match = _ISO8601.fullmatch(value)
    if match is None:
        raise NativeEpochError("timestamp_invalid")

    year, month, day, hour, minute, second = (int(part) for part in match.groups()[:6])
    fraction = match.group(7) or ""
    zone_text = match.group(8)
    if zone_text == "-00:00":
        raise NativeEpochError("timezone_unknown")
    try:
        if zone_text == "Z":
            zone = timezone.utc
        else:
            offset_hour = int(zone_text[1:3])
            offset_minute = int(zone_text[4:6])
            if offset_hour > 23 or offset_minute > 59:
                raise ValueError("invalid UTC offset")
            offset = timedelta(hours=offset_hour, minutes=offset_minute)
            if zone_text[0] == "-":
                offset = -offset
            zone = timezone(offset)
        local = datetime(year, month, day, hour, minute, second,
                         int((fraction + "000000")[:6]), tzinfo=zone)
        utc = local.astimezone(timezone.utc)
        elapsed = utc - _EPOCH
    except (OverflowError, ValueError) as exc:
        raise NativeEpochError("timestamp_invalid") from exc

    utc_text = (
        f"{utc.year:04d}-{utc.month:02d}-{utc.day:02d}T"
        f"{utc.hour:02d}:{utc.minute:02d}:{utc.second:02d}"
        f"{'.' + fraction if fraction else ''}Z"
    )
    unix_seconds = elapsed.days * 86400 + elapsed.seconds
    return utc_text, unix_seconds


def parse_native_session_meta(raw_record: Union[bytes, str], expected_thread_id: str) -> dict:
    """Return UTC and integer Unix seconds for a matching native first record."""
    if not isinstance(expected_thread_id, str) or _UUID.fullmatch(expected_thread_id) is None:
        raise NativeEpochError("expected_thread_id_invalid")
    expected_id = str(UUID(expected_thread_id))

    line = _line_text(raw_record)
    try:
        record = json.loads(line, object_pairs_hook=_unique_json_object)
    except NativeEpochError:
        raise
    except json.JSONDecodeError as exc:
        raise NativeEpochError("invalid_json") from exc
    if not isinstance(record, dict) or record.get("type") != "session_meta":
        raise NativeEpochError("not_session_meta")

    payload = record.get("payload")
    if not isinstance(payload, dict):
        raise NativeEpochError("payload_invalid")
    if "id" not in payload:
        raise NativeEpochError("thread_id_missing")
    identifiers = []
    for container, key in (
        (record, "id"),
        (payload, "id"),
        (payload, "session_id"),
    ):
        if key not in container:
            continue
        value = container[key]
        if not isinstance(value, str) or _UUID.fullmatch(value) is None:
            raise NativeEpochError("thread_id_invalid")
        identifiers.append(str(UUID(value)))
    distinct_ids = set(identifiers)
    if not distinct_ids:
        raise NativeEpochError("thread_id_missing")
    if len(distinct_ids) != 1:
        raise NativeEpochError("thread_id_conflict")
    if next(iter(distinct_ids)) != expected_id:
        raise NativeEpochError("thread_id_mismatch")

    created_at_utc, created_at_unix_seconds = _timestamp_values(payload.get("timestamp"))
    return {
        "thread_id": expected_id,
        "created_at_utc": created_at_utc,
        "created_at_unix_seconds": created_at_unix_seconds,
    }


def main(argv=None, *, stdin=None, stdout=None, stderr=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--thread-id", required=True,
                        help="expected actual native session thread UUID")
    args = parser.parse_args(argv)
    source = stdin if stdin is not None else sys.stdin.buffer
    output = stdout if stdout is not None else sys.stdout
    errors = stderr if stderr is not None else sys.stderr
    try:
        raw_record = source.readline(MAX_RECORD_BYTES + 1)
        result = parse_native_session_meta(raw_record, args.thread_id)
    except NativeEpochError as exc:
        errors.write(json.dumps({"error": exc.code}, separators=(",", ":")) + "\n")
        return 2
    except OSError:
        errors.write('{"error":"stdin_read_failed"}\n')
        return 2
    output.write(json.dumps(result, separators=(",", ":"), sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

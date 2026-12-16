"""Bounded JSON projection for long Codex history records."""

import json
import re

USAGE_FIELDS = ("input_tokens", "cached_input_tokens", "output_tokens",
                "reasoning_output_tokens", "total_tokens")

_STRING_SPECIAL = re.compile(r'["\\\x00-\x1f]')
_NUMBER_END = re.compile(r'[\s,}\]]')
_USAGE_PATHS = {("type",), ("payload", "type")}
for _prefix in ((), ("payload",)):
    for _container in (_prefix, _prefix + ("info",)):
        for _field in ("input_tokens",):
            _USAGE_PATHS.add(_container + ("last_token_usage", _field))
        for _field in USAGE_FIELDS:
            _USAGE_PATHS.add(_container + ("total_token_usage", _field))


class UsageJSON:
    """Validate a long JSON record while retaining only usage metadata."""

    def __init__(self, chunks, paths=None):
        self.chunks = iter(chunks)
        self.buf = ""
        self.pos = 0
        self.paths = _USAGE_PATHS if paths is None else paths
        self.oversized = set()

    def peek(self):
        while self.pos == len(self.buf):
            self.buf = next(self.chunks, "")
            self.pos = 0
            if not self.buf:
                # The decoder can yield empty chunks at UTF-8 boundaries.
                for self.buf in self.chunks:
                    if self.buf:
                        break
                else:
                    return ""
        return self.buf[self.pos]

    def take(self):
        char = self.peek()
        if char:
            self.pos += 1
        return char

    def whitespace(self):
        while self.peek() and self.peek() in " \t\r\n":
            self.pos += 1

    def string(self, capture=False):
        if self.take() != '"':
            raise ValueError("expected JSON string")
        raw = ['"'] if capture else None
        size = 1

        def append(part):
            nonlocal raw, size
            if raw is not None:
                size += len(part)
                if size > 256:
                    raw = None
                else:
                    raw.append(part)

        while self.peek():
            match = _STRING_SPECIAL.search(self.buf, self.pos)
            end = match.start() if match else len(self.buf)
            if raw is not None:
                append(self.buf[self.pos:end])
            self.pos = end
            if not match:
                continue
            char = self.take()
            append(char)
            if char == '"':
                return json.loads("".join(raw)) if raw is not None else None
            if char != "\\":
                raise ValueError("control character in JSON string")
            escape = self.take()
            append(escape)
            if escape == "u":
                for _ in range(4):
                    digit = self.take()
                    if not digit or digit not in "0123456789abcdefABCDEF":
                        raise ValueError("invalid JSON escape")
                    append(digit)
            elif not escape or escape not in '"\\/bfnrt':
                raise ValueError("invalid JSON escape")
        raise ValueError("unfinished JSON string")

    def value(self, path=(), depth=0):
        if depth > 64:
            raise ValueError("JSON nesting limit")
        self.whitespace()
        char = self.peek()
        wanted = path in self.paths
        if char == "{":
            result = {}
            self.take()
            self.whitespace()
            if self.peek() == "}":
                self.take()
                return result
            while True:
                self.whitespace()
                key = self.string(True)
                self.whitespace()
                if self.take() != ":":
                    raise ValueError("expected JSON colon")
                child = path + (key,) if path is not None and key is not None else None
                val = self.value(child, depth + 1)
                if child is not None and (child in self.paths or
                        any(p[:len(child)] == child for p in self.paths)):
                    result[key] = val
                self.whitespace()
                sep = self.take()
                if sep == "}":
                    return result
                if sep != ",":
                    raise ValueError("expected JSON object separator")
        if char == "[":
            self.take()
            self.whitespace()
            if self.peek() == "]":
                self.take()
                return None
            while True:
                self.value(None, depth + 1)
                self.whitespace()
                sep = self.take()
                if sep == "]":
                    return None
                if sep != ",":
                    raise ValueError("expected JSON array separator")
        if char == '"':
            value = self.string(wanted)
            if wanted and value is None:
                self.oversized.add(path)
            return value
        token = ""
        while self.peek() and not _NUMBER_END.fullmatch(self.peek()):
            token += self.take()
            if len(token) > 128:
                raise ValueError("JSON scalar limit")
        if not token:
            raise ValueError("expected JSON value")
        value = json.loads(token)
        return value if wanted else None

    def parse(self):
        result = self.value()
        self.whitespace()
        if self.peek():
            raise ValueError("trailing JSON data")
        return result

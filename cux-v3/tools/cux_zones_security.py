"""Security checks for added lines in a zone diff."""

import re
from pathlib import PurePosixPath


_TEXT_CODE_SUFFIXES = (
    ".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs",
    ".java", ".kt", ".cs", ".rb", ".php", ".swift", ".sh", ".bash", ".ps1",
    ".psm1", ".cmd", ".bat", ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg",
    ".conf", ".properties", ".env", ".service", ".xml",
)

_TOKEN_PATTERNS = (
    re.compile(r"\bgh" + r"[pousr]_" + r"[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgithub" + r"_pat_" + r"[A-Za-z0-9_]{20,}\b", re.I),
    re.compile(r"\bsk" + "-" + r"[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAK" + r"IA" + r"[A-Z0-9]{16}\b"),
    re.compile(r"\bAS" + r"IA" + r"[A-Z0-9]{16}\b"),
    re.compile(r"\bxox" + r"[baprs]-" + r"[A-Za-z0-9-]{20,}\b"),
    re.compile(r"\bAI" + r"za" + r"[A-Za-z0-9_-]{30,}\b"),
    re.compile(r"\bgl" + r"pat-" + r"[A-Za-z0-9_-]{20,}\b", re.I),
)
_PEM_PRIVATE_KEY = re.compile(
    r"-{5}\s*BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE" + r"\s+KEY\s*-{5}", re.I
)
_PLACEHOLDER = re.compile(
    r"(?:<[^>\r\n]+>|(?:^|[_-])(?:example|placeholder|redacted|dummy|fake|change[_ -]?me|your[_ -]?(?:token|key|secret))(?=$|[_-]))",
    re.I,
)
_PLACEHOLDER_X = re.compile(r"X{3,}")
_TLS_BYPASS_PATTERNS = (
    re.compile(r"\b(?:['\"])?verify(?:['\"])?\s*[:=]\s*False\b", re.I),
    re.compile(r"\bssl\s*\.\s*CERT_NONE\b", re.I),
    re.compile(r"\b(?:['\"])?NODE_TLS_REJECT_UNAUTHORIZED(?:['\"])?\s*[:=]\s*(?:['\"]0['\"]|0(?!\d))", re.I),
    re.compile(r"\b(?:['\"])?InsecureSkipVerify(?:['\"])?\s*[:=]\s*true\b", re.I),
    re.compile(
        r"\b(?:['\"])?(?:skip|disable|bypass)[\w.]*?(?:signature|auth(?:orization|entication)?)[\w.]*"
        r"(?:['\"])?"
        r"\s*[:=]\s*(?:true|1|yes)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:['\"])?(?:signature|auth(?:orization|entication)?)[\w.]*?(?:skip|disable|bypass)[\w.]*"
        r"(?:['\"])?"
        r"\s*[:=]\s*(?:true|1|yes)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:['\"])?(?:verify|validate|check|require)[\w.]*?(?:signature|auth(?:orization|entication)?)[\w.]*"
        r"(?:['\"])?"
        r"\s*[:=]\s*(?:false|0|no)\b",
        re.I,
    ),
)


def is_test_source_path(path):
    if not isinstance(path, str):
        return False
    parts = PurePosixPath(path.replace("\\", "/")).parts
    name = parts[-1].lower() if parts else ""
    return (any(part.lower() == "tests" for part in parts)
            or (name.startswith("test_") and name.endswith(".py"))
            or ".test." in name or ".spec." in name)


def _is_placeholder(value):
    lower = value.lower()
    return bool(_PLACEHOLDER.search(value) or _PLACEHOLDER_X.search(value)
                or re.fullmatch(r"x{20,}", lower))


def _has_secret(text):
    if _PEM_PRIVATE_KEY.search(text):
        return True
    for pattern in _TOKEN_PATTERNS:
        for match in pattern.finditer(text):
            if not _is_placeholder(match.group()):
                return True
    return False


def _has_security_bypass(text):
    return any(pattern.search(text) for pattern in _TLS_BYPASS_PATTERNS)


def _is_code_source(path, lines):
    name = PurePosixPath(path.replace("\\", "/")).name.lower()
    if name == ".env" or name.startswith(".env."):
        return True
    if name.endswith((".md", ".rst", ".txt", ".patch", ".diff")):
        return False
    return (name.endswith(_TEXT_CODE_SUFFIXES) or "." not in name
            or name in ("dockerfile", "makefile", "procfile", "caddyfile")
            or bool(lines and lines[0].lstrip().startswith("#!")))


def scan_added(path, added, reviewed=False):
    """Return red-flag issues without echoing added secret material."""
    if not isinstance(path, str) or not isinstance(added, list) or is_test_source_path(path):
        return []
    lines = [line for line in added if isinstance(line, str)]
    text = "\n".join(lines)
    issues = []
    if _has_secret(text):
        issues.append({"code": "SECURITY_RED_FLAG", "message": f"{path}: added private key or token"})
    if (_is_code_source(path, lines) and _has_security_bypass(text) and not reviewed):
        issues.append({"code": "SECURITY_RED_FLAG", "message": f"{path}: added security bypass requires security_review_ref"})
    return issues

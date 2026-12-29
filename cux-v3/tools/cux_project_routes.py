"""Project API method/path/profile contract from project_access.py.

The server additionally enforces record ownership and other object-level rights.
This client-side check cannot grant those rights.
"""
import re
import unicodedata
from pathlib import Path
import sys

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)

PROFILES = frozenset(("author", "reader", "coordinator", "designer", "security"))
ID = r"[0-9a-f]{32}"
UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
NO_QUERY = object()


def _valid_search(q):
    if type(q) is not str or not q.strip() or any(unicodedata.category(c) == "Cc" for c in q):
        return False
    try:
        q.encode("utf-8", errors="strict")
    except UnicodeError:
        return False
    return True


def allowed(method, path, profile, *, q=NO_QUERY):
    if (type(profile) is not str or profile not in PROFILES or type(method) is not str
            or type(path) is not str or not re.fullmatch(r"/[A-Za-z0-9._~/-]*", path)
            or any(part in (".", "..", "capture", "captures") for part in path.split("/"))):
        return False
    if method == "GET" and path == "/api/project/intake":
        return _valid_search(q)
    if q is not NO_QUERY:
        return False
    if path == "/api/project/workspace-registrations":
        return profile == "author" and method == "POST"
    if re.fullmatch(rf"/api/project/workspace-registrations/{UUID}", path):
        return profile == "author" and method == "GET"
    if re.fullmatch(r"/api/project/center(?:/.*)?", path):
        if method == "GET":
            return True
        if method == "POST" and re.fullmatch(rf"/api/project/center/publications/{ID}/approve", path):
            return profile in {"author", "designer", "security"}
        if method == "POST" and path == "/api/project/center/publications/claim-next":
            return profile == "coordinator"
        if method == "POST" and re.fullmatch(rf"/api/project/center/publications/{ID}/(?:fail|handover-stop|append-ready)", path):
            return profile == "coordinator"
        if method == "POST" and re.fullmatch(rf"/api/project/center/requests/{ID}/readonly-metadata", path):
            return profile != "reader"
        if method == "POST" and path == "/api/project/center/confirm":
            return True
        if method == "POST" and re.fullmatch(rf"/api/project/center/requests/{ID}/(?:take|finish|adopt-successor)", path):
            return True
        return (profile != "reader" and method in {"POST", "PUT"} and bool(re.fullmatch(
            rf"/api/project/center/(?:access-issues/{ID}/receipt|requests(?:/{ID}/(?:take|finish))?|assets/{ID}(?:/links)?|uploads(?:/{ID}/(?:chunks/[0-9]+|finish))?)", path)))
    if method == "POST" and re.fullmatch(rf"/api/project/successions/{ID}/confirm", path):
        return True
    routes = {
        "GET": [r"/api/project", r"/api/project/successions", r"/api/project/audit", rf"/api/project/receipts/{ID}",
                r"/api/project/workflow", r"/api/project/preflight", r"/api/project/source", r"/api/project/responsibility",
                r"/api/project/handoffs", rf"/api/project/handoffs/{ID}", r"/api/project/directions",
                rf"/api/project/directions/{ID}", rf"/api/project/directions/receipts/{ID}",
                r"/api/project/identifiers", r"/api/project/resolve", r"/api/project/modules",
                r"/api/project/ready", r"/api/project/policy", r"/api/project/releases", rf"/api/project/releases/{ID}",
                rf"/api/project/records/{ID}/context", rf"/api/project/operations/receipts/{ID}",
                r"/api/project/work-hygiene", r"/api/project/work-hygiene/scopes", r"/api/project/work-hygiene/modules",
                r"/api/project/work-hygiene/preflight", rf"/api/project/work-hygiene/records/{ID}/reconciliation",
                rf"/api/project/work-hygiene/resolutions/receipts/{ID}", rf"/api/project/work-hygiene/decisions/receipts/{ID}",
                r"/api/project/execution", rf"/api/project/handoffs/{ID}/disposition",
                rf"/api/project/handoffs/{ID}/revalidation", rf"/api/project/records/{ID}/site-operations",
                r"/api/records", rf"/api/records/{ID}", rf"/api/records/{ID}/revisions/[1-9][0-9]*", rf"/api/attachments/{ID}"],
        "POST": [r"/api/records", rf"/api/records/{ID}/comments", rf"/api/records/{ID}/attachments",
                 r"/api/project/merge", rf"/api/project/records/{ID}/(?:intake|clarifications)",
                 r"/api/project/work-hygiene/preflight", r"/api/project/work-hygiene/decisions",
                 r"/api/project/work-hygiene/resolutions", rf"/api/project/work-hygiene/records/{ID}/scope",
                 r"/api/project/releases", rf"/api/project/releases/{ID}/(?:collect|publish|cancel)",
                 rf"/api/project/handoffs/{ID}/return", r"/api/project/coordinator-packages",
                 rf"/api/project/handoffs/{ID}/revalidate", rf"/api/project/records/{ID}/site-operations",
                 rf"/api/project/handoffs/{ID}/disposition", r"/api/project/assign", r"/api/project/handoffs",
                 rf"/api/project/handoffs/{ID}/(?:send|accept|stage)"],
        "PUT": [rf"/api/project/modules/{ID}/contract", rf"/api/project/records/{ID}/scope",
                rf"/api/project/records/{ID}/execution"],
        "PATCH": [rf"/api/records/{ID}"], "DELETE": [rf"/api/records/{ID}"],
    }
    return (method == "GET" or profile != "reader") and any(
        re.fullmatch(pattern, path) for pattern in routes.get(method, ()))

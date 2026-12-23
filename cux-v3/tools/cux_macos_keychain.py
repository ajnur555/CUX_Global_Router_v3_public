"""Current-user Keychain adapter for protected credentials."""
import os
import re
import secrets
import sys
from pathlib import Path

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)


def keychain(account, *, value=None, delete_matching=None, error):
    """Use one exact generic-password item in the current user's default Keychain."""
    if sys.platform != "darwin" or not re.fullmatch(r"[0-9a-f]{64}", account):
        raise error("current-user Keychain is unavailable")
    import ctypes
    import pwd
    from ctypes import byref, c_char_p, c_int32, c_uint32, c_void_p

    security = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
    core = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
    security.SecKeychainCopyDomainDefault.argtypes = [c_uint32, ctypes.POINTER(c_void_p)]
    security.SecKeychainCopyDomainDefault.restype = c_int32
    security.SecKeychainGetPath.argtypes = [c_void_p, ctypes.POINTER(c_uint32), c_void_p]
    security.SecKeychainGetPath.restype = c_int32
    security.SecKeychainFindGenericPassword.argtypes = [c_void_p, c_uint32, c_char_p, c_uint32,
        c_char_p, ctypes.POINTER(c_uint32), ctypes.POINTER(c_void_p), ctypes.POINTER(c_void_p)]
    security.SecKeychainFindGenericPassword.restype = c_int32
    security.SecKeychainAddGenericPassword.argtypes = [c_void_p, c_uint32, c_char_p, c_uint32,
        c_char_p, c_uint32, c_void_p, ctypes.POINTER(c_void_p)]
    security.SecKeychainAddGenericPassword.restype = c_int32
    security.SecKeychainItemFreeContent.argtypes = [c_void_p, c_void_p]
    security.SecKeychainItemFreeContent.restype = c_int32
    security.SecKeychainItemDelete.argtypes = [c_void_p]
    security.SecKeychainItemDelete.restype = c_int32
    core.CFRelease.argtypes = [c_void_p]
    core.CFRelease.restype = None
    chain = c_void_p()
    if security.SecKeychainCopyDomainDefault(0, byref(chain)) != 0 or not chain.value:
        raise error("current-user Keychain is unavailable")
    try:
        path_buffer = ctypes.create_string_buffer(4096)
        path_size = c_uint32(len(path_buffer))
        if security.SecKeychainGetPath(chain, byref(path_size), path_buffer) != 0:
            raise error("current-user Keychain path unavailable")
        path = Path(os.fsdecode(path_buffer.value)).resolve()
        keychains = (Path(pwd.getpwuid(os.getuid()).pw_dir) / "Library" / "Keychains").resolve()
        if (path.parent != keychains or path.stat().st_uid != os.getuid()
                or keychains.stat().st_uid != os.getuid()):
            raise error("default Keychain is outside the current user scope")
        service, account_bytes = b"CUX.Routine", account.encode("ascii")
        if value is not None:
            if not isinstance(value, bytes) or not value or len(value) > 4096:
                raise error("invalid Keychain credential")
            buffer = ctypes.create_string_buffer(value)
            status = security.SecKeychainAddGenericPassword(chain, len(service), service,
                len(account_bytes), account_bytes, len(value), buffer, None)
            if status != 0:
                raise error("Keychain item cannot be created; reconcile exact binding")
            return None
        length, data, item = c_uint32(), c_void_p(), c_void_p()
        status = security.SecKeychainFindGenericPassword(chain, len(service), service,
            len(account_bytes), account_bytes, byref(length), byref(data),
            byref(item) if delete_matching is not None else None)
        if status == -25300:
            return None
        try:
            if status != 0 or not data.value:
                raise error("Keychain item is unavailable")
            if not 0 < length.value <= 4096:
                raise error("Keychain credential is invalid")
            raw = ctypes.string_at(data, length.value)
            if delete_matching is None:
                return raw
            if not item.value or not secrets.compare_digest(raw, delete_matching):
                raise error("pre-grant credential mismatch")
            if security.SecKeychainItemDelete(item) != 0:
                raise error("pre-grant Keychain cleanup failed")
        finally:
            if data.value:
                security.SecKeychainItemFreeContent(None, data)
            if item.value:
                core.CFRelease(item)
    finally:
        core.CFRelease(chain)

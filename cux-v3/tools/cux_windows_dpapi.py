"""Windows CurrentUser DPAPI adapter for protected credentials."""
import os
import sys
from pathlib import Path

if sys.flags.isolated:
    _tools_dir = str(Path(__file__).resolve().parent)
    if _tools_dir not in sys.path:
        sys.path.insert(0, _tools_dir)


def local_appdata(*, error):
    """Resolve the user's Windows known folder independently of request and environment."""
    if os.name != "nt":
        raise error("Windows protected folder is required")
    import ctypes
    import uuid
    from ctypes import wintypes

    guid = (ctypes.c_ubyte * 16).from_buffer_copy(
        uuid.UUID("f1b32785-6fba-4fcf-9d55-7b8e7f157091").bytes_le)
    result = ctypes.c_wchar_p()
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    get_folder = shell.SHGetKnownFolderPath
    get_folder.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE,
                           ctypes.POINTER(ctypes.c_wchar_p)]
    get_folder.restype = ctypes.c_long
    if get_folder(ctypes.byref(guid), 0, None, ctypes.byref(result)) != 0:
        raise error("Windows protected folder is unavailable")
    try:
        if not result.value:
            raise error("Windows protected folder is unavailable")
        return result.value
    finally:
        free = ctypes.WinDLL("ole32").CoTaskMemFree
        free.argtypes = [ctypes.c_void_p]
        free.restype = None
        free(ctypes.cast(result, ctypes.c_void_p))


def read_file(path, *, limit, error):
    """Read an opened Windows file only if its handle resolves to the requested path."""
    if os.name != "nt":
        raise error("Windows protected file is required")
    import ctypes
    import ntpath
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    create.restype = wintypes.HANDLE
    handle = create(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise error("protected file cannot be opened")
    try:
        get_name = kernel.GetFinalPathNameByHandleW
        get_name.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
        get_name.restype = wintypes.DWORD
        buf = ctypes.create_unicode_buffer(32768)
        length = get_name(handle, buf, len(buf), 0)
        if not length or length >= len(buf):
            raise error("protected file path is unavailable")
        actual = buf.value
        if actual.startswith("\\\\?\\UNC\\"):
            actual = "\\\\" + actual[8:]
        elif actual.startswith("\\\\?\\"):
            actual = actual[4:]
        if ntpath.normcase(ntpath.normpath(actual)) != ntpath.normcase(ntpath.normpath(str(path))):
            raise error("protected file is redirected")
        # The handle does not follow a final reparse point; its contents must be a regular file.
        class FileInfo(ctypes.Structure):
            _fields_ = [("attributes", wintypes.DWORD), ("times", wintypes.FILETIME * 3),
                        ("volume", wintypes.DWORD), ("size_high", wintypes.DWORD),
                        ("size_low", wintypes.DWORD), ("links", wintypes.DWORD),
                        ("index_high", wintypes.DWORD), ("index_low", wintypes.DWORD)]
        info = FileInfo()
        get_info = kernel.GetFileInformationByHandle
        get_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(FileInfo)]
        get_info.restype = wintypes.BOOL
        if not get_info(handle, ctypes.byref(info)) or info.attributes & 0x410:
            raise error("protected file is not a regular file")
        data = ctypes.create_string_buffer(limit + 1)
        count = wintypes.DWORD()
        read = kernel.ReadFile
        read.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                         ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        read.restype = wintypes.BOOL
        if not read(handle, data, limit + 1, ctypes.byref(count), None) or not 0 < count.value <= limit:
            raise error("protected file is unreadable or oversized")
        return data.raw[:count.value]
    finally:
        close = kernel.CloseHandle
        close.argtypes = [wintypes.HANDLE]
        close.restype = wintypes.BOOL
        close(handle)


def dpapi(data, *, protect, error, entropy=b""):
    """Use Windows CurrentUser DPAPI, never the machine-wide option."""
    if os.name != "nt":
        raise error("Windows CurrentUser DPAPI is required")
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    free = kernel.LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    if type(entropy) is not bytes:
        raise error("invalid Windows DPAPI optional entropy")
    data_buffer = ctypes.create_string_buffer(data)
    input_blob = Blob(len(data), ctypes.cast(data_buffer, ctypes.POINTER(ctypes.c_ubyte)))
    entropy_buffer = ctypes.create_string_buffer(entropy)
    extra = Blob(len(entropy), ctypes.cast(entropy_buffer, ctypes.POINTER(ctypes.c_ubyte)))
    output_blob = Blob()
    function = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    function.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                         ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
                         ctypes.POINTER(Blob)]
    function.restype = wintypes.BOOL
    try:
        if not function(ctypes.byref(input_blob), None, ctypes.byref(extra) if entropy else None,
                        None, None, 1, ctypes.byref(output_blob)):
            raise error("Windows DPAPI operation failed")
        return ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        if output_blob.pbData:
            ctypes.memset(output_blob.pbData, 0, output_blob.cbData)
            free(output_blob.pbData)
        ctypes.memset(data_buffer, 0, ctypes.sizeof(data_buffer))
        ctypes.memset(entropy_buffer, 0, ctypes.sizeof(entropy_buffer))

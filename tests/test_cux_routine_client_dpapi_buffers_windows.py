"""Windows CurrentUser DPAPI adapter with synthetic data only."""
import hashlib
import re
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_windows_dpapi as dpapi
import cux_routine_client_device_grants as wire
from cux_routine_evidence_legacy import LEGACY_DCS1_ENTROPY_CONTEXT_PREFIX


@unittest.skipUnless(sys.platform == "win32", "Windows CurrentUser DPAPI required")
class WindowsDpapiTests(unittest.TestCase):
    def test_roundtrip_with_optional_entropy(self):
        value = b"synthetic-example"
        entropy = b"synthetic-entropy"
        protected = dpapi.dpapi(value, protect=True, error=ValueError, entropy=entropy)
        self.assertEqual(dpapi.dpapi(protected, protect=False, error=ValueError,
                                    entropy=entropy), value)

    def test_wrong_entropy_fails_closed(self):
        protected = dpapi.dpapi(b"synthetic-example", protect=True, error=ValueError,
                                entropy=b"synthetic-entropy")
        with self.assertRaises(ValueError):
            dpapi.dpapi(protected, protect=False, error=ValueError,
                        entropy=b"different-entropy")

    def test_synthetic_designer_and_separate_standard_slot(self):
        context = (LEGACY_DCS1_ENTROPY_CONTEXT_PREFIX +
                   "example-appointment/example-thread/example-workspace").encode("ascii")
        self.assertEqual(hashlib.sha256(context).hexdigest(),
                         "9adb7c6ac8aead4e64047e902063b4b86e6eda6bcfad6360670f9f1d30449221")
        entropy = hashlib.sha256(context).digest()
        historical = b"dcs1." + b"a" * 64
        self.assertIsNotNone(re.fullmatch(rb"dcs1\.[0-9a-f]{64}", historical))
        blob = dpapi.dpapi(historical, protect=True, error=ValueError, entropy=entropy)
        self.assertEqual(dpapi.dpapi(blob, protect=False, error=ValueError,
                                    entropy=entropy), historical)
        with self.assertRaises(ValueError):
            dpapi.dpapi(blob, protect=False, error=ValueError)
        standard = b"b" * 43
        self.assertIsNotNone(wire._KEY_FORMAT.fullmatch(standard.decode("ascii")))
        separate = dpapi.dpapi(standard, protect=True, error=ValueError)
        self.assertEqual(dpapi.dpapi(separate, protect=False, error=ValueError), standard)

    def test_powershell_currentuser_securestring_native_format(self):
        result = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
             "$s = ConvertTo-SecureString 'synthetic-example' -AsPlainText -Force; "
             "ConvertFrom-SecureString -SecureString $s"],
            capture_output=True, check=True, timeout=30, text=True,
        )
        protected = bytes.fromhex(result.stdout.strip())
        clear = dpapi.dpapi(protected, protect=False, error=ValueError)
        self.assertEqual(clear.decode("utf-16-le"), "synthetic-example")

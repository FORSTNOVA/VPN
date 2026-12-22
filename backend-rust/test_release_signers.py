"""Offline regression tests for the two Android update paths."""
import unittest
from pathlib import Path
from unittest.mock import patch

import verify_release as release


class SigningProfiles(unittest.TestCase):
    def test_published_certificates(self):
        # Keep both historical update paths independently verifiable.
        self.assertEqual(release.signing_certificate("dev50"),
                         "6b1f5a9eb54a297b5f0074969696b4d4ead62e41e63ca61b5217b873e60ed061")
        self.assertEqual(release.signing_certificate("dev51"),
                         "d9786fcc67494c7e958726da3c18930ec1fa34c45b35e3b2701b284482cdb6d4")

    def test_invalid_profile_fails_closed(self):
        entry = "dev50=" + "a" * 64 + "\n"
        for text in ("", "dev50=bad\n", entry * 2):
            with self.subTest(text=text), patch.object(Path, "read_text", return_value=text):
                with self.assertRaises(ValueError):
                    release.signing_certificate("dev50")

    def test_apk_signer_must_match_exactly_one_certificate(self):
        expected = release.signing_certificate("dev50")
        other = release.signing_certificate("dev51")
        for certificates in ((), (other,), (expected, other), (expected,)):
            output = "".join(f"Signer #{i} certificate SHA-256 digest: {cert}\n"
                             for i, cert in enumerate(certificates, start=1))
            badge = "package: name='com.smartvpn.client' versionCode='115' versionName='0.5.4-dev.56'"
            with self.subTest(certificates=certificates), patch.object(
                    release.subprocess, "check_output", side_effect=[output, badge]) as invoke:
                args = (Path("test.apk"), Path("tools"), expected)
                if certificates == (expected,):
                    self.assertEqual(release.android_metadata(*args),
                                     ("com.smartvpn.client", 115, "0.5.4-dev.56"))
                else:
                    with self.assertRaisesRegex(ValueError, "signing mismatch"):
                        release.android_metadata(*args)
                    self.assertEqual(invoke.call_count, 1)


if __name__ == "__main__":
    unittest.main()

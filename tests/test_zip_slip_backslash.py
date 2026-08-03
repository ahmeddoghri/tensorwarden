import io
import unittest
import zipfile

from tensorwarden.core import scan_bytes


def _zip_with_member(name: str, content: bytes = b"payload") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(name, content)
    return buffer.getvalue()


class ZipSlipBackslashTest(unittest.TestCase):
    """The archive path-traversal check parsed member names with
    PurePosixPath, which only splits on forward slashes. A zip-slip payload
    using backslashes -- the way real zip-slip exploits routinely target
    Windows extractors, and the way many .pt/.pth checkpoint consumers
    actually run -- parsed as a single, harmless-looking path component and
    slipped past both the ".." check and the absolute-path check
    undetected."""

    def test_backslash_relative_traversal_is_caught(self):
        data = _zip_with_member("..\\..\\..\\outside.bin")
        report = scan_bytes("evil.pt", data)
        self.assertEqual(report["decision"], "quarantine")
        codes = {item["code"] for item in report["findings"]}
        self.assertIn("archive_path_traversal", codes)

    def test_windows_drive_letter_absolute_path_is_caught(self):
        data = _zip_with_member("C:\\Windows\\System32\\evil.dll")
        report = scan_bytes("evil.pt", data)
        self.assertEqual(report["decision"], "quarantine")
        codes = {item["code"] for item in report["findings"]}
        self.assertIn("archive_path_traversal", codes)

    def test_forward_slash_traversal_still_caught(self):
        data = _zip_with_member("../outside.bin")
        report = scan_bytes("evil.pt", data)
        self.assertEqual(report["decision"], "quarantine")
        codes = {item["code"] for item in report["findings"]}
        self.assertIn("archive_path_traversal", codes)

    def test_legitimate_nested_member_is_still_accepted(self):
        data = _zip_with_member("data/weights.bin")
        report = scan_bytes("safe.pt", data)
        self.assertEqual(report["decision"], "accept")
        self.assertEqual(report["findings"], [])


if __name__ == "__main__":
    unittest.main()

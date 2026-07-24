import tempfile
import unittest
from pathlib import Path

from tensorwarden.core import DEMO, analyze, scan_bytes, scan_path


class TensorWardenTests(unittest.TestCase):
    def test_demo_quarantines_two_artifacts(self):
        result = analyze(DEMO)
        self.assertEqual(result["artifact_count"], 3)
        self.assertEqual(result["accepted"], 1)
        self.assertEqual(result["quarantined"], 2)

    def test_pickle_is_inspected_without_loading(self):
        report = scan_bytes("unsafe.pkl", b"cos\nsystem\n(S'echo blocked'\ntR.")
        self.assertEqual(report["decision"], "quarantine")
        self.assertTrue(any(item["code"] == "executable_pickle_opcode" for item in report["findings"]))

    def test_unknown_extension_is_not_silently_accepted(self):
        report = scan_bytes("model.bin", b"weights")
        self.assertEqual(report["decision"], "accept")
        self.assertEqual(report["findings"][0]["severity"], "medium")

    def test_real_file_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.pkl"
            path.write_bytes(b"N.")
            report = scan_path(path)
        self.assertEqual(report["metadata"]["format"], "pickle")
        self.assertEqual(report["decision"], "accept")


if __name__ == "__main__":
    unittest.main()

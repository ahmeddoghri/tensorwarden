"""Scan the files people actually have, not just hand-built fixtures."""
import io
import pickletools
import unittest
import zipfile
from pathlib import Path

from tensorwarden.core import scan_bytes

FIXTURES = Path(__file__).parent / "fixtures"


def _scan(name: str):
    return scan_bytes(name, (FIXTURES / name).read_bytes())


class RealCheckpointTest(unittest.TestCase):
    def test_an_ordinary_state_dict_is_accepted(self):
        # Every torch checkpoint contains GLOBAL/REDUCE/BINPERSID opcodes:
        # that is how a tensor is rebuilt. Calling those critical quarantined
        # 100% of real PyTorch files and made the scanner unusable.
        report = _scan("state_dict.pt")
        criticals = [item for item in report["findings"] if item["severity"] == "critical"]
        self.assertEqual(criticals, [])
        self.assertEqual(report["decision"], "accept")

    def test_a_pickled_full_model_is_quarantined_for_the_right_reason(self):
        report = _scan("full_model.pt")
        self.assertEqual(report["decision"], "quarantine")
        messages = " ".join(item["message"] for item in report["findings"] if item["severity"] == "critical")
        self.assertIn("torch.nn.modules", messages)

    def test_a_dangerous_global_inside_an_otherwise_normal_checkpoint_is_caught(self):
        # Take the accepted checkpoint and smuggle os.system into its pickle.
        source = (FIXTURES / "state_dict.pt").read_bytes()
        buffer = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(source)) as original, zipfile.ZipFile(buffer, "w") as tampered:
            for info in original.infolist():
                payload = original.read(info)
                if info.filename.endswith("data.pkl"):
                    payload = b"cos\nsystem\n(S'echo pwned'\ntR."
                tampered.writestr(info.filename, payload)
        report = scan_bytes("tampered.pt", buffer.getvalue())
        self.assertEqual(report["decision"], "quarantine")
        messages = " ".join(item["message"] for item in report["findings"])
        self.assertIn("system", messages)

    def test_the_allowlist_is_fail_closed(self):
        # A symbol from an allowed module that is not itself allowed stays critical.
        payload = pickletools.optimize(b"ctorch._utils\n_rebuild_tensor_v2\n.")
        self.assertEqual(scan_bytes("ok.pkl", payload)["decision"], "accept")
        sneaky = b"ctorch._utils\n_not_a_real_helper\n."
        self.assertEqual(scan_bytes("sneaky.pkl", sneaky)["decision"], "quarantine")


if __name__ == "__main__":
    unittest.main()

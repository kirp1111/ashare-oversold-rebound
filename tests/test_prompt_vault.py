import shutil
import tempfile
import unittest
from pathlib import Path
from prompt_vault import ROOT, verify


class TestPromptVault(unittest.TestCase):
    def test_catalog(self):
        current, blobs = verify()
        self.assertEqual(len(blobs), 2)
        self.assertEqual(len(current), 1)
        self.assertEqual(current, {("REBOUND", "4.3.2")})
        self.assertEqual((ROOT / "VERSION").read_text().strip(), "4.3.2")
        versions = {v["version"]: v["prompt_sha256"] for v, _ in blobs}
        self.assertEqual(versions, {
            "2": "ea6ff07a64f9f64982ab1ebb8549f0f038b9b2cba24d97974e2378fa0deb5c17",
            "4.3.2": "028795fd0d871a8725c491ab9355da1f0de6e06d2601c9307415f1d62e148802",
        })

    def test_reject_plaintext(self):
        with tempfile.TemporaryDirectory() as work:
            tmp = Path(work)
            shutil.copytree(ROOT / "prompts", tmp / "prompts")
            (tmp / "prompts" / "example.txt").write_text("synthetic")
            with self.assertRaisesRegex(ValueError, "plaintext"):
                verify(tmp)

    def test_reject_changed_record(self):
        with tempfile.TemporaryDirectory() as work:
            tmp = Path(work)
            shutil.copytree(ROOT / "prompts", tmp / "prompts")
            f = next((tmp / "prompts").rglob("prompt.enc"))
            f.write_bytes(f.read_bytes() + b"X")
            with self.assertRaisesRegex(ValueError, "Changed ciphertext"):
                verify(tmp)

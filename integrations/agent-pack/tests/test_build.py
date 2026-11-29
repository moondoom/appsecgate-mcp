import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path


class TestReleaseBuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root = Path(__file__).resolve().parent.parent
        cls.builder = cls.root / "build.py"

    def _build(self, output, *args):
        subprocess.run(
            [sys.executable, str(self.builder), "--output", str(output), *args],
            check=True,
            capture_output=True,
            text=True,
        )

    def test_reproducible_archive_and_sidecar(self):
        with tempfile.TemporaryDirectory() as td:
            first = Path(td) / "first.zip"
            second = Path(td) / "second.zip"
            self._build(first)
            self._build(second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            digest = hashlib.sha256(first.read_bytes()).hexdigest()
            sidecar = first.with_suffix(".zip.sha256").read_text(encoding="utf-8")
            self.assertEqual(sidecar, f"{digest}  first.zip\n")
            with zipfile.ZipFile(first) as archive:
                names = archive.namelist()
                self.assertIn("agent-pack-0.2.0/scripts/setup", names)
                self.assertIn("agent-pack-0.2.0/tests/test_skills.py", names)
                self.assertFalse(any("/dist/" in name for name in names))
                self.assertFalse(any("__pycache__" in name for name in names))

    def test_registry_digest_is_embedded_without_source_change(self):
        digest = "sha256:" + "d" * 64
        with tempfile.TemporaryDirectory() as td:
            output = Path(td) / "pack.zip"
            self._build(output, "--image-digest", digest)
            with zipfile.ZipFile(output) as archive:
                data = json.loads(
                    archive.read("agent-pack-0.2.0/manifest/compatibility.json")
                )
            self.assertEqual(data["image_digest"], digest)
            source = json.loads(
                (self.root / "manifest" / "compatibility.json").read_text(encoding="utf-8")
            )
            self.assertNotEqual(source["image_digest"], digest)


if __name__ == "__main__":
    unittest.main()

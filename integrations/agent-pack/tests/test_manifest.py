import json
import tempfile
import unittest
from pathlib import Path

from pack.manifest import (
    CompatibilityManifest,
    ManifestError,
    check_compatibility,
    sha256_file,
    verify_checksum,
)

GOOD = {
    "manifest_version": 1,
    "pack_version": "0.2.0",
    "mcp_contract_version": "1.0.0",
    "server_version_range": ">=0.1.0,<0.3.0",
    "image_digest": "sha256:" + "a" * 64,
    "client_version_range": {"kimi": ">=1.0.0,<2.0.0", "generic": None},
    "checksums": {"pack.zip": "b" * 64},
}


class TestManifest(unittest.TestCase):
    def test_load_good(self):
        m = CompatibilityManifest.from_dict(GOOD)
        self.assertEqual(m.pack_version, "0.2.0")
        self.assertEqual(m.client_version_range["generic"], None)

    def test_missing_field(self):
        bad = {k: v for k, v in GOOD.items() if k != "image_digest"}
        with self.assertRaises(ManifestError) as ctx:
            CompatibilityManifest.from_dict(bad)
        self.assertIn("image_digest", str(ctx.exception))

    def test_floating_tag_rejected(self):
        bad = dict(GOOD, image_digest="latest")
        with self.assertRaises(ManifestError):
            CompatibilityManifest.from_dict(bad)

    def test_bad_checksum(self):
        bad = dict(GOOD, checksums={"x": "zz"})
        with self.assertRaises(ManifestError):
            CompatibilityManifest.from_dict(bad)

    def test_check_compatibility_ok(self):
        m = CompatibilityManifest.from_dict(GOOD)
        problems = check_compatibility(
            m,
            pack_version="0.2.0",
            server_version="0.2.0",
            contract_version="1.0.0",
            local_image_digest=GOOD["image_digest"],
            client="kimi",
            client_version="1.1.0",
        )
        self.assertEqual(problems, [])

    def test_check_compatibility_problems(self):
        m = CompatibilityManifest.from_dict(GOOD)
        problems = check_compatibility(
            m,
            pack_version="0.2.0",
            server_version=None,
            contract_version="9.9.9",
            local_image_digest="sha256:" + "c" * 64,
            client="kimi",
            client_version="2.5.0",
        )
        joined = "; ".join(problems)
        self.assertIn("server_version missing", joined)
        self.assertIn("mcp_contract_version mismatch", joined)
        self.assertIn("image digest mismatch", joined)
        self.assertIn("outside", joined)

    def test_checksum_verify(self):
        m = CompatibilityManifest.from_dict(GOOD)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "pack.zip"
            p.write_bytes(b"data")
            digest = sha256_file(p)
            m2 = CompatibilityManifest.from_dict(
                dict(GOOD, checksums={"pack.zip": digest})
            )
            self.assertTrue(verify_checksum(m2, "pack.zip", p))
            self.assertFalse(verify_checksum(m, "pack.zip", p))
            self.assertFalse(verify_checksum(m2, "unknown", p))

    def test_repo_manifest_is_valid(self):
        from pack import PACK_VERSION

        root = Path(__file__).resolve().parent.parent
        m = CompatibilityManifest.load(root / "manifest" / "compatibility.json")
        self.assertEqual(m.manifest_version, 1)
        self.assertEqual(m.pack_version, PACK_VERSION)
        self.assertEqual(m.mcp_contract_version, "1.0.0")


if __name__ == "__main__":
    unittest.main()

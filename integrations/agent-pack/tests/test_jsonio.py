import tempfile
import unittest
from pathlib import Path

from pack.jsonio import BackupSet, JsonIoError, atomic_write_json, read_json


class TestJsonIo(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_read_missing_returns_empty(self):
        self.assertEqual(read_json(self.dir / "nope.json"), {})

    def test_read_invalid(self):
        p = self.dir / "bad.json"
        p.write_text("{nope")
        with self.assertRaises(JsonIoError):
            read_json(p)

    def test_atomic_write(self):
        p = self.dir / "cfg.json"
        atomic_write_json(p, {"a": 1})
        self.assertEqual(read_json(p), {"a": 1})
        self.assertTrue(p.exists())

    def test_backup_restore_existing(self):
        p = self.dir / "cfg.json"
        p.write_text('{"old": true}')
        bs = BackupSet(backup_dir=self.dir / "bak")
        bs.capture(p)
        p.write_text('{"new": true}')
        failures = bs.restore()
        self.assertEqual(failures, [])
        self.assertEqual(read_json(p), {"old": True})

    def test_backup_restore_removes_new_file(self):
        p = self.dir / "fresh.json"
        bs = BackupSet(backup_dir=self.dir / "bak")
        bs.capture(p)
        p.write_text("{}")
        self.assertEqual(bs.restore(), [])
        self.assertFalse(p.exists())

    def test_restore_only_touched(self):
        p1 = self.dir / "a.json"
        p2 = self.dir / "b.json"
        p1.write_text("{}")
        p2.write_text('{"keep": 1}')
        bs = BackupSet(backup_dir=self.dir / "bak")
        bs.capture(p1)
        p1.write_text('{"x": 1}')
        p2.write_text('{"changed": 2}')
        bs.restore()
        self.assertEqual(read_json(p2), {"changed": 2})


if __name__ == "__main__":
    unittest.main()

import tempfile
import unittest
from pathlib import Path

from pack.clients import (
    SetupRefused,
    apply_entry,
    build_server_entry,
    check_existing,
    entry_project_id,
    entry_project_root,
    find_entries,
)


class TestClients(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name).resolve()

    def tearDown(self):
        self.td.cleanup()

    def _entry(self, pid="p1"):
        return build_server_entry(
            self.root, pid, "alias", "sha256:" + "a" * 64, self.root / ".state"
        )

    def test_entry_shape_read_only(self):
        e = self._entry()
        self.assertIn(f"{self.root}:/project:ro", e["args"])
        self.assertIn("--network", e["args"])
        self.assertEqual(entry_project_id(e), "p1")
        self.assertEqual(entry_project_root(e), str(self.root))

    def test_find_entries_by_name_and_image(self):
        cfg = {"mcpServers": {"appsecgate": self._entry(), "other": {"command": "x"}}}
        self.assertEqual(list(find_entries(cfg)), ["appsecgate"])

    def test_mismatch_refused_with_migration_plan(self):
        cfg = {"mcpServers": {"appsecgate": self._entry(pid="other-project")}}
        with self.assertRaises(SetupRefused) as ctx:
            check_existing({self.root / ".mcp.json": cfg}, "p1")
        self.assertTrue(ctx.exception.migration_plan)

    def test_duplicate_refused(self):
        e = self._entry()
        cfg1 = {"mcpServers": {"appsecgate": e}}
        cfg2 = {"mcpServers": {"appsecgate": e}}
        with self.assertRaises(SetupRefused) as ctx:
            check_existing({self.root / "a.json": cfg1, self.root / "b.json": cfg2}, "p1")
        self.assertIn("ambiguous", ctx.exception.reason)

    def test_same_entry_idempotent(self):
        e = self._entry()
        cfg = {"mcpServers": {"appsecgate": e}}
        check_existing({self.root / ".mcp.json": cfg}, "p1")

    def test_apply_preserves_unrelated(self):
        cfg = {
            "mcpServers": {"other": {"command": "x", "args": ["--flag"]}},
            "theme": "dark",
            "nested": {"a": [1, 2]},
        }
        out = apply_entry(cfg, self._entry())
        self.assertEqual(out["mcpServers"]["other"], {"command": "x", "args": ["--flag"]})
        self.assertEqual(out["theme"], "dark")
        self.assertEqual(out["nested"], {"a": [1, 2]})
        self.assertIn("appsecgate", out["mcpServers"])


if __name__ == "__main__":
    unittest.main()

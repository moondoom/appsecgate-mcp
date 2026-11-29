"""Regression: canonical project identity (16 lowercase hex) in generated entries.

The server accepts only canonical project ids ([0-9a-f]{16}) and derives them
as sha256('alias:'+alias)[:16] / sha256('git:'+repo-name)[:16] /
sha256(realpath(root))[:16] (appsecgate_mcp.server.project_identity, T9).
The pack must emit exactly the same id on the host, because the container
sees the project at /project and takes the explicit APPSECGATE_PROJECT_ID
as-is.
"""

import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from pack import state
from pack.cli import setup_main
from pack.clients import build_server_entry, entry_project_id
from pack.identity import derive_project_identity, is_canonical_id
from pack.jsonio import read_json

DIGEST = "sha256:" + "a" * 64
PID_RE = __import__("re").compile(r"^[0-9a-f]{16}$")


class IdentityCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name).resolve() / "proj"
        self.root.mkdir()

    def tearDown(self):
        self.td.cleanup()

    def _mk_git(self, origin=None):
        git = self.root / ".git"
        git.mkdir()
        if origin is not None:
            (git / "config").write_text(
                f'[remote "origin"]\n\turl = {origin}\n', encoding="utf-8")

    def test_git_origin_identity_matches_server_algorithm(self):
        self._mk_git("https://example.com/org/my-repo.git")
        pid, alias = derive_project_identity(self.root)
        self.assertEqual(pid, hashlib.sha256(b"git:my-repo").hexdigest()[:16])
        self.assertEqual(alias, "my-repo")
        self.assertTrue(PID_RE.fullmatch(pid))

    def test_git_dirname_identity_matches_server_algorithm(self):
        self._mk_git()  # .git without origin -> directory name
        pid, alias = derive_project_identity(self.root)
        self.assertEqual(pid, hashlib.sha256(b"git:proj").hexdigest()[:16])
        self.assertEqual(alias, "proj")

    def test_scp_style_origin(self):
        self._mk_git("git@example.com:org/scp-repo.git")
        pid, _ = derive_project_identity(self.root)
        self.assertEqual(pid, hashlib.sha256(b"git:scp-repo").hexdigest()[:16])

    def test_path_fallback_matches_server_algorithm(self):
        pid, alias = derive_project_identity(self.root)
        expected = hashlib.sha256(str(self.root.resolve()).encode()).hexdigest()[:16]
        self.assertEqual(pid, expected)
        self.assertEqual(alias, self.root.name)

    def test_alias_identity_matches_server_algorithm(self):
        pid, alias = derive_project_identity(self.root, explicit_alias="my-alias")
        self.assertEqual(pid, hashlib.sha256(b"alias:my-alias").hexdigest()[:16])
        self.assertEqual(alias, "my-alias")

    def test_canonical_stability(self):
        self._mk_git("https://example.com/org/my-repo.git")
        a = derive_project_identity(self.root)
        b = derive_project_identity(self.root)
        self.assertEqual(a, b)
        self.assertTrue(is_canonical_id(a[0]))

    def test_explicit_canonical_override_kept(self):
        pid, _ = derive_project_identity(self.root, explicit_id="0123456789abcdef")
        self.assertEqual(pid, "0123456789abcdef")

    def test_invalid_override_rejected(self):
        for bad in ("p1", "/some/path", "UPPERCASE16HEXX", "0123456789abcdef0",
                    "g123456789abcde", "0" * 15):
            with self.assertRaises(ValueError):
                derive_project_identity(self.root, explicit_id=bad)

    def test_generated_config_carries_canonical_id(self):
        """End-to-end via setup_main --plan-only/--approve-plan: the written
        MCP entry's APPSECGATE_PROJECT_ID is canonical and equals the
        server-equivalent derivation."""
        self._mk_git("https://example.com/org/gen-repo.git")
        os.environ[state.STATE_ENV] = str(self.root.parent / "pack-state")
        os.environ["APPSECGATE_TRIVY_CACHE_DIR"] = str(self.root.parent / "tcache")
        manifest = self.root.parent / "manifest.json"
        manifest.write_text(json.dumps({
            "manifest_version": 1,
            "pack_version": "0.2.0",
            "mcp_contract_version": "1.0.0",
            "server_version_range": ">=0.1.0,<0.3.0",
            "image_digest": DIGEST,
            "client_version_range": {"generic": None},
        }))
        cfg = self.root / ".mcp.json"
        argv = ["--project", str(self.root), "--config", str(cfg),
                "--manifest", str(manifest), "--json"]
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = setup_main([*argv, "--plan-only"])
            self.assertEqual(code, 0)
            digest = json.loads(buf.getvalue())["digest"]
            from unittest import mock
            with mock.patch("pack.cli.run_doctor") as rd:
                rd.return_value.to_dict.return_value = {"ready": True}
                buf = io.StringIO()
                with redirect_stdout(buf):
                    code = setup_main([*argv, "--approve-plan", digest])
            self.assertEqual(code, 0)
            entry = read_json(cfg)["mcpServers"]["appsecgate"]
            pid = entry_project_id(entry)
            self.assertIsNotNone(pid)
            self.assertTrue(PID_RE.fullmatch(pid), pid)
            expected = hashlib.sha256(b"git:gen-repo").hexdigest()[:16]
            self.assertEqual(pid, expected)
        finally:
            os.environ.pop(state.STATE_ENV, None)
            os.environ.pop("APPSECGATE_TRIVY_CACHE_DIR", None)

    def test_cli_invalid_override_refused_cleanly(self):
        os.environ[state.STATE_ENV] = str(self.root.parent / "pack-state2")
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = setup_main([
                    "--project", str(self.root), "--project-id", "not-canonical",
                    "--config", str(self.root / ".mcp.json"), "--plan-only",
                    "--json",
                ])
            self.assertEqual(code, 2)
            out = json.loads(buf.getvalue())
            self.assertTrue(out["refused"])
            self.assertIn("canonical", out["reason"])
            self.assertTrue(out["migration_plan"])
        finally:
            os.environ.pop(state.STATE_ENV, None)

    def test_entry_keeps_hardening_and_ro_mount(self):
        pid, _ = derive_project_identity(self.root)
        entry = build_server_entry(self.root, pid, "demo", DIGEST,
                                   self.root.parent / "pack-state")
        args = [str(a) for a in entry["args"]]
        self.assertIn(f"{self.root}:/project:ro", args)
        self.assertIn("--network", args)
        self.assertIn("none", args)
        self.assertEqual(entry_project_id(entry), pid)


if __name__ == "__main__":
    unittest.main()

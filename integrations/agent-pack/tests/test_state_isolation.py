"""Regression: per-project pack/server state lives outside the scanned project.

Root cause fixed here: the hardened profile mounts pack state at /data and
the server writes scan_cache.db / shown_findings.db there. When that state
was inside the project, scan_diff saw the new files as untracked changes and
every scan self-invalidated (check_gate returned stale_scan). These tests
pin the invariant: state dir resolves outside the project, deterministically
per project, and no state writes ever appear inside the project tree — so
two consecutive scan_diff runs cannot self-invalidate.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from pack import state
from pack.clients import build_server_entry
from pack.doctor import run_doctor
from pack.jsonio import atomic_write_json
from pack.mcpclient import run_mcp_session

FAKE = Path(__file__).parent / "fake_mcp_server.py"
DIGEST = "sha256:" + "a" * 64


class StateIsolationCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        base = Path(self.td.name).resolve()
        self.root = base / "project"
        self.root.mkdir()
        (self.root / "app.py").write_text("print('x')\n", encoding="utf-8")
        self.home = base / "home"
        self.home.mkdir()
        self.old_home = os.environ.get("HOME")
        os.environ["HOME"] = str(self.home)
        os.environ.pop(state.STATE_ENV, None)
        os.environ["APPSECGATE_TRIVY_CACHE_DIR"] = str(base / "trivy-cache")
        (base / "trivy-cache").mkdir()

    def tearDown(self):
        if self.old_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self.old_home
        os.environ.pop("APPSECGATE_TRIVY_CACHE_DIR", None)
        self.td.cleanup()

    def test_default_state_dir_outside_project_and_deterministic(self):
        st = state.state_dir(self.root)
        self.assertFalse(state.is_project_scoped(self.root, st),
                         f"state dir {st} must not be inside {self.root}")
        # Deterministic per-project isolation: same root -> same dir,
        # different root -> different dir.
        self.assertEqual(st, state.state_dir(self.root))
        other = self.root.parent / "other-project"
        other.mkdir()
        self.assertNotEqual(st, state.state_dir(other))
        self.assertFalse(state.is_project_scoped(other, st))

    def test_no_state_writes_inside_project(self):
        """Simulate a server session: files written to the /data mount source
        must never appear inside the scanned project tree."""
        st = state.state_dir(self.root)
        entry = build_server_entry(self.root, "p1", "demo", DIGEST, st)
        args = [str(a) for a in entry["args"]]
        data_src = next(a[: -len(":/data")] for a in args if a.endswith(":/data"))
        self.assertFalse(state.is_project_scoped(self.root, Path(data_src)))
        before = {p for p in self.root.rglob("*")}
        st.mkdir(parents=True)
        # Server-side writes (scan cache, shown findings journal).
        (st / "scan_cache.db").write_bytes(b"cache")
        (st / "shown_findings.db").write_bytes(b"shown")
        after = {p for p in self.root.rglob("*")}
        self.assertEqual(before, after)

    def _doctor(self, mode):
        manifest = self.root.parent / "manifest.json"
        manifest.write_text(json.dumps({
            "manifest_version": 1,
            "pack_version": "0.2.0",
            "mcp_contract_version": "1.0.0",
            "server_version_range": ">=0.1.0,<0.3.0",
            "image_digest": DIGEST,
            "client_version_range": {"generic": None},
        }))
        cfg = self.root.parent / "mcp.json"
        entry = build_server_entry(self.root, "p1", "demo", DIGEST,
                                   state.state_dir(self.root))
        atomic_write_json(cfg, {"mcpServers": {"appsecgate": entry}})

        def runner(command, env=None, timeout=60.0):
            fake_env = dict(env or os.environ, FAKE_MCP_MODE=mode)
            return run_mcp_session([sys.executable, str(FAKE)], env=fake_env,
                                   timeout=timeout)

        return run_doctor(
            client_name="generic",
            project_root=self.root,
            manifest_path=manifest,
            config_override=str(cfg),
            mcp_runner=runner,
            docker_checker=lambda: True,
            digest_probe=lambda repo: DIGEST,
        )

    def test_two_consecutive_scans_do_not_self_invalidate(self):
        """Two full doctor runs (scan_diff + check_gate each) with server
        state written between them: both must be ready with a completable
        gate, because no state lands inside the project."""
        report1 = self._doctor("ok")
        self.assertTrue(report1.ready, [c for c in report1.checks if not c.ok])
        gate1 = next(c for c in report1.checks if c.name == "check_gate_after_scan")
        self.assertTrue(gate1.ok)
        # Server state written by the first scan session (outside project).
        st = state.state_dir(self.root)
        st.mkdir(parents=True, exist_ok=True)
        (st / "scan_cache.db").write_bytes(b"cache")
        (st / "shown_findings.db").write_bytes(b"shown")
        report2 = self._doctor("ok")
        self.assertTrue(report2.ready, [c for c in report2.checks if not c.ok])
        gate2 = next(c for c in report2.checks if c.name == "check_gate_after_scan")
        self.assertTrue(gate2.ok, gate2.reason)


if __name__ == "__main__":
    unittest.main()

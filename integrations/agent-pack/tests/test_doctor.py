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


class DoctorCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name).resolve()
        self.state_td = tempfile.TemporaryDirectory()
        # Pack state must live outside the scanned project tree.
        self.state = Path(self.state_td.name).resolve() / "pack-state"
        os.environ[state.STATE_ENV] = str(self.state)
        self.cache = self.root / ".trivy-cache"
        self.cache.mkdir()
        os.environ["APPSECGATE_TRIVY_CACHE_DIR"] = str(self.cache)
        self.cfg = self.root / ".mcp.json"
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(json.dumps({
            "manifest_version": 1,
            "pack_version": "0.2.0",
            "mcp_contract_version": "1.0.0",
            "server_version_range": ">=0.1.0,<0.3.0",
            "image_digest": DIGEST,
            "client_version_range": {"generic": None},
        }))
        entry = build_server_entry(self.root, "p1", "demo", DIGEST, self.state)
        atomic_write_json(self.cfg, {"mcpServers": {"appsecgate": entry,
                                                    "other": {"command": "x"}}})

    def tearDown(self):
        os.environ.pop(state.STATE_ENV, None)
        os.environ.pop("APPSECGATE_TRIVY_CACHE_DIR", None)
        self.td.cleanup()
        self.state_td.cleanup()

    def _runner(self, mode):
        def runner(command, env=None, timeout=60.0):
            fake_env = dict(env or os.environ, FAKE_MCP_MODE=mode)
            return run_mcp_session([sys.executable, str(FAKE)], env=fake_env,
                                   timeout=timeout)
        return runner

    def _doctor(self, mode="ok", **kw):
        args = dict(
            client_name="generic",
            project_root=self.root,
            manifest_path=self.manifest,
            config_override=str(self.cfg),
            mcp_runner=self._runner(mode),
            docker_checker=lambda: True,
            digest_probe=lambda repo: DIGEST,
        )
        args.update(kw)
        return run_doctor(**args)

    def _check(self, report, name):
        return next(c for c in report.checks if c.name == name)

    def test_ready_end_to_end(self):
        report = self._doctor("ok")
        self.assertTrue(report.ready,
                        [c for c in report.checks if not c.ok])
        for name in ("config_parseable", "server_entry", "hardened_profile",
                     "project_binding", "read_only_mount", "state_isolated",
                     "docker_available", "trivy_cache_writable", "image_present",
                     "mcp_session", "get_config", "scan_diff",
                     "check_gate_after_scan", "manifest_valid",
                     "versions_and_digest"):
            self.assertTrue(self._check(report, name).ok, name)

    def test_missing_versions_not_ready(self):
        report = self._doctor("no_versions")
        self.assertFalse(report.ready)
        compat = self._check(report, "versions_and_digest")
        self.assertFalse(compat.ok)
        self.assertIn("server_version missing", compat.reason)

    def test_scan_error_not_ready_and_gate_skipped(self):
        report = self._doctor("scan_error")
        self.assertFalse(report.ready)
        self.assertFalse(self._check(report, "scan_diff").ok)
        self.assertFalse(self._check(report, "check_gate_after_scan").ok)

    def test_stale_gate_not_ready_freshness_not_call_success(self):
        """check_gate that answers with can_complete=false (stale_scan) is not
        evidence of a fresh scan; doctor must be not_ready even though the
        call itself succeeded and should_fail is false (warn-only)."""
        report = self._doctor("stale_gate")
        self.assertFalse(report.ready)
        gate = self._check(report, "check_gate_after_scan")
        self.assertFalse(gate.ok)
        self.assertIn("stale_scan", gate.reason)

    def test_state_dir_inside_project_not_ready(self):
        os.environ[state.STATE_ENV] = str(self.root / ".appsecgate" / "agent-pack")
        report = self._doctor("ok")
        self.assertFalse(report.ready)
        check = self._check(report, "state_isolated")
        self.assertFalse(check.ok)
        self.assertIn("inside the project", check.reason)

    def test_embedded_scan_error_not_ready(self):
        report = self._doctor("scan_embedded_error")
        self.assertFalse(report.ready)
        check = self._check(report, "scan_diff")
        self.assertFalse(check.ok)
        self.assertIn("scanner crashed", check.reason)

    def test_missing_entry(self):
        atomic_write_json(self.cfg, {"mcpServers": {}})
        report = self._doctor()
        self.assertFalse(report.ready)
        self.assertFalse(self._check(report, "server_entry").ok)

    def test_project_mismatch_is_project_category(self):
        other = self.root / "other"
        other.mkdir()
        entry = build_server_entry(other, "p1", "demo", DIGEST, self.state)
        atomic_write_json(self.cfg, {"mcpServers": {"appsecgate": entry}})
        report = self._doctor()
        check = self._check(report, "project_binding")
        self.assertFalse(check.ok)
        self.assertEqual(check.category, "project")

    def test_image_missing_gives_pull_action(self):
        report = self._doctor("ok", digest_probe=lambda repo: None)
        self.assertFalse(report.ready)
        check = self._check(report, "image_present")
        self.assertFalse(check.ok)
        self.assertIn(f"docker pull moondoom/appsecgate-mcp@{DIGEST}",
                      check.next_action)

    def test_digest_mismatch_not_ready(self):
        report = self._doctor("ok",
                              digest_probe=lambda repo: "sha256:" + "b" * 64)
        self.assertFalse(report.ready)
        self.assertIn("image digest mismatch",
                      self._check(report, "versions_and_digest").reason)

    def test_kimi_client_version_checked_when_bounded(self):
        self.manifest.write_text(json.dumps({
            "manifest_version": 1,
            "pack_version": "0.2.0",
            "mcp_contract_version": "1.0.0",
            "server_version_range": ">=0.1.0,<0.3.0",
            "image_digest": DIGEST,
            "client_version_range": {"kimi": ">=1.0.0,<2.0.0", "generic": None},
        }))
        report = self._doctor("ok", client_name="kimi")
        self.assertFalse(report.ready)
        self.assertIn("client_version for kimi unknown",
                      self._check(report, "versions_and_digest").reason)
        report = self._doctor("ok", client_name="kimi", client_version="1.2.3")
        self.assertTrue(report.ready, [c for c in report.checks if not c.ok])
        report = self._doctor("ok", client_name="kimi", client_version="2.5.0")
        self.assertFalse(report.ready)
        self.assertIn("outside",
                      self._check(report, "versions_and_digest").reason)

    def test_unparseable_config(self):
        self.cfg.write_text("{broken")
        report = self._doctor()
        self.assertFalse(report.ready)
        self.assertEqual(self._check(report, "config_parseable").category, "setup")

    def test_machine_readable_shape(self):
        report = self._doctor("ok")
        data = report.to_dict()
        self.assertIn("ready", data)
        for c in data["checks"]:
            self.assertIn(c["category"],
                          {"setup", "project", "environment",
                           "compatibility", "scanner"})


if __name__ == "__main__":
    unittest.main()

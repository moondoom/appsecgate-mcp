import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from pack import state
from pack.cli import doctor_main, setup_main
from pack.jsonio import read_json

DIGEST = "sha256:" + "a" * 64


class CliCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name).resolve()
        os.environ[state.STATE_ENV] = str(self.root / ".state")
        os.environ["APPSECGATE_TRIVY_CACHE_DIR"] = str(self.root / ".trivy-cache")
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(json.dumps({
            "manifest_version": 1,
            "pack_version": "0.2.0",
            "mcp_contract_version": "1.0.0",
            "server_version_range": ">=0.1.0,<0.3.0",
            "image_digest": DIGEST,
            "client_version_range": {"generic": None},
        }))
        self.base = ["--project", str(self.root), "--project-id", "1a2b3c4d5e6f7081",
                     "--project-alias", "demo", "--config",
                     str(self.root / ".mcp.json"), "--manifest",
                     str(self.manifest), "--json"]

    def tearDown(self):
        os.environ.pop(state.STATE_ENV, None)
        os.environ.pop("APPSECGATE_TRIVY_CACHE_DIR", None)
        self.td.cleanup()

    def _run(self, fn, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = fn(argv)
        out = buf.getvalue().strip()
        return code, json.loads(out[out.index("{"):]) if "{" in out else {}

    def test_plan_only_then_approve(self):
        code, out = self._run(setup_main, self.base + ["--plan-only"])
        self.assertEqual(code, 0)
        self.assertTrue(out["plan_only"])
        self.assertFalse((self.root / ".mcp.json").exists())
        digest = out["digest"]
        with mock.patch("pack.cli.run_doctor") as rd:
            rd.return_value.to_dict.return_value = {"ready": True}
            code, out = self._run(setup_main,
                                  self.base + ["--approve-plan", digest])
        self.assertEqual(code, 0, out)
        self.assertTrue(out["applied"])
        cfg = read_json(self.root / ".mcp.json")
        self.assertIn("appsecgate", cfg["mcpServers"])
        # Replay refused.
        code, out = self._run(setup_main, self.base + ["--approve-plan", digest])
        self.assertEqual(code, 2)
        self.assertTrue(out["refused"])

    def test_interactive_decline_changes_nothing(self):
        with mock.patch("builtins.input", return_value="no"):
            code, out = self._run(setup_main, self.base)
        self.assertEqual(code, 1)
        self.assertFalse(out["applied"])
        self.assertFalse((self.root / ".mcp.json").exists())

    def test_interactive_accept_with_doctor_rollback(self):
        with mock.patch("builtins.input", return_value="yes"), \
                mock.patch("pack.cli.run_doctor") as rd:
            rd.return_value.to_dict.return_value = {"ready": False}
            code, out = self._run(setup_main, self.base)
        self.assertEqual(code, 1)
        self.assertTrue(out["rolled_back"])
        self.assertFalse((self.root / ".mcp.json").exists())

    def test_doctor_not_ready_exit_3(self):
        code, out = self._run(doctor_main, self.base)
        self.assertEqual(code, 3)
        self.assertFalse(out["ready"])

    def test_doctor_forwards_client_version(self):
        with mock.patch("pack.cli.run_doctor") as rd:
            rd.return_value.to_dict.return_value = {"ready": True}
            code, out = self._run(
                doctor_main, self.base + ["--client-version", "1.2.3"])
        self.assertEqual(code, 0, out)
        self.assertEqual(rd.call_args.kwargs.get("client_version"), "1.2.3")

    def test_setup_doctor_fn_forwards_client_version(self):
        code, out = self._run(setup_main, self.base + ["--plan-only"])
        self.assertEqual(code, 0)
        digest = out["digest"]
        with mock.patch("pack.cli.run_doctor") as rd:
            rd.return_value.to_dict.return_value = {"ready": True}
            code, out = self._run(
                setup_main,
                self.base + ["--approve-plan", digest,
                             "--client-version", "1.2.3"])
        self.assertEqual(code, 0, out)
        self.assertTrue(out["applied"])
        self.assertEqual(rd.call_args.kwargs.get("client_version"), "1.2.3")

    def test_malformed_pending_plan_refused_cleanly(self):
        code, out = self._run(setup_main, self.base + ["--plan-only"])
        self.assertEqual(code, 0)
        digest = out["digest"]
        plan_path = self.root / ".state" / "plans" / f"{digest}.json"
        plan_path.write_text(json.dumps({"client": "generic"}))  # missing fields
        code, out = self._run(setup_main,
                              self.base + ["--approve-plan", digest])
        self.assertEqual(code, 2)
        self.assertTrue(out["refused"])
        self.assertIn("malformed", out["reason"])


if __name__ == "__main__":
    unittest.main()

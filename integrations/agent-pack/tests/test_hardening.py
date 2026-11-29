import tempfile
import unittest
from pathlib import Path

from pack.clients import (
    REQUIRED_SECURITY_ARGS,
    build_server_entry,
    entry_hardening_problems,
    entry_project_root,
)

DIGEST = "sha256:" + "a" * 64


class HardeningCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name).resolve()
        self.state = self.root / ".state"
        self.cache = self.root / ".trivy-cache"
        self.entry = build_server_entry(self.root, "p1", "demo", DIGEST, self.state,
                                        self.cache)

    def tearDown(self):
        self.td.cleanup()

    def test_canonical_security_args_present(self):
        args = self.entry["args"]
        for required in REQUIRED_SECURITY_ARGS:
            for i in range(len(args) - len(required) + 1):
                if tuple(args[i : i + len(required)]) == required:
                    break
            else:
                self.fail(f"missing {' '.join(required)}")
        self.assertEqual(entry_hardening_problems(self.entry), [])

    def test_project_passed_after_image(self):
        args = self.entry["args"]
        image_idx = next(i for i, a in enumerate(args) if a.startswith("moondoom/"))
        tail = args[image_idx + 1 :]
        self.assertEqual(tail, ["serve", "--transport", "stdio",
                                "--project", "/project"])

    def test_mount_matches_project_flag(self):
        self.assertEqual(entry_project_root(self.entry), str(self.root))
        self.assertIn(f"{self.root}:/project:ro", self.entry["args"])

    def test_data_home_env(self):
        self.assertEqual(self.entry["env"]["APPSECGATE_MCP_HOME"], "/data")
        self.assertIn("APPSECGATE_MCP_HOME=/data", self.entry["args"])
        self.assertIn(f"{self.state}:/data", self.entry["args"])

    def test_regression_missing_project_flag(self):
        entry = dict(self.entry)
        args = list(entry["args"])
        i = args.index("--project")
        del args[i : i + 2]
        entry["args"] = args
        problems = entry_hardening_problems(entry)
        self.assertTrue(any("--project /project" in p for p in problems))

    def test_regression_missing_hardening_flags(self):
        entry = dict(self.entry)
        args = [a for a in entry["args"] if a not in ("--read-only", "--cap-drop", "ALL")]
        entry["args"] = args
        problems = entry_hardening_problems(entry)
        self.assertTrue(any("--read-only" in p for p in problems))
        self.assertTrue(any("--cap-drop ALL" in p for p in problems))

    def test_regression_missing_data_home(self):
        entry = dict(self.entry, env={"APPSECGATE_PROJECT_ID": "p1"})
        problems = entry_hardening_problems(entry)
        self.assertTrue(any("APPSECGATE_MCP_HOME" in p for p in problems))

    def test_trivy_cache_mounted(self):
        self.assertIn(f"{self.cache}:/home/appsecgate/.cache/trivy",
                      self.entry["args"])

    def test_regression_missing_trivy_cache_mount(self):
        entry = dict(self.entry)
        entry["args"] = [a for a in entry["args"]
                         if not a.endswith(":/home/appsecgate/.cache/trivy")]
        problems = entry_hardening_problems(entry)
        self.assertTrue(any("Trivy cache" in p for p in problems))

    def test_no_shell_no_latest(self):
        joined = " ".join(self.entry["args"])
        self.assertNotIn("latest", joined)
        self.assertIn(DIGEST, joined)


if __name__ == "__main__":
    unittest.main()

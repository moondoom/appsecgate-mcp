import os
import sys
import unittest
from pathlib import Path

from pack.mcpclient import McpError, run_mcp_session

FAKE = Path(__file__).parent / "fake_mcp_server.py"


def run_fake(mode):
    env = dict(os.environ, FAKE_MCP_MODE=mode)
    return run_mcp_session([sys.executable, str(FAKE)], env=env, timeout=30.0)


class TestMcpClient(unittest.TestCase):
    def test_full_session_ok(self):
        result = run_fake("ok")
        self.assertEqual(result.errors, [])
        self.assertIn("get_config", result.tools)
        for call in ("get_config", "scan_diff", "check_gate"):
            self.assertIn(call, result.calls)

    def test_scan_error_blocks_gate(self):
        result = run_fake("scan_error")
        self.assertNotIn("check_gate", result.calls)
        self.assertTrue(any("scan_diff" in e for e in result.errors))

    def test_spawn_failure(self):
        with self.assertRaises(McpError):
            run_mcp_session(["/nonexistent-binary-xyz"], timeout=5.0)


if __name__ == "__main__":
    unittest.main()

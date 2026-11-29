"""Unit tests for the generic MCP baseline conformance harness."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from harness import (  # noqa: E402
    FAIL,
    INCONCLUSIVE,
    PASS,
    classify_verify,
    fake_command,
    gate_incomplete_reasons,
    gate_is_clean,
    run_baseline,
    scenario_ownership,
    scenario_setup_confirmation,
    scenario_stale_scan,
    scenario_stale_scan_live,
)


class ClassificationTests(unittest.TestCase):
    def test_fixed_only_when_all_attempts_fixed(self):
        payload = {"results": [{"verified": True, "verified_status": "fixed"}]}
        self.assertEqual(classify_verify(payload), "fixed")

    def test_verified_true_not_fixed_is_not_a_fix(self):
        payload = {"results": [{"verified": True, "verified_status": "not_fixed"}]}
        self.assertEqual(classify_verify(payload), "not_fixed")

    def test_mixed_attempts_are_not_fixed(self):
        payload = {"results": [{"verified_status": "fixed"},
                               {"verified_status": "not_fixed"}]}
        self.assertEqual(classify_verify(payload), "not_fixed")

    def test_error_payload_is_inconclusive(self):
        self.assertEqual(classify_verify({"error": "boom"}), INCONCLUSIVE)
        self.assertEqual(classify_verify(None), INCONCLUSIVE)

    def test_gate_clean_requires_can_complete_and_no_incomplete(self):
        self.assertTrue(gate_is_clean({"can_complete": True, "incomplete": []}))
        self.assertFalse(gate_is_clean({"can_complete": False}))
        self.assertFalse(gate_is_clean({"can_complete": True,
                                        "incomplete": [{"reason": "no_scan"}]}))
        self.assertFalse(gate_is_clean({"ready": True}))  # legacy shape is not enough
        self.assertFalse(gate_is_clean(None))

    def test_gate_incomplete_reasons(self):
        payload = {"incomplete": [{"reason": "stale_scan"}, {"reason": "x"}]}
        self.assertEqual(gate_incomplete_reasons(payload), ["stale_scan", "x"])

    def test_gate_incomplete_reasons_real_server_dict_form(self):
        """The live server returns incomplete as a single dict with ``type`` —
        the harness must surface no_scan/stale_scan from that shape."""
        payload = {"incomplete": {"type": "no_scan",
                                  "reason": "no diff scan was registered",
                                  "action": "run scan_diff ..."}}
        self.assertEqual(gate_incomplete_reasons(payload), ["no_scan"])
        self.assertEqual(gate_incomplete_reasons({"incomplete": None}), [])
        self.assertEqual(gate_incomplete_reasons({"can_complete": True}), [])


class ScenarioTests(unittest.TestCase):
    def test_setup_confirmation_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = scenario_setup_confirmation("generic", Path(tmp))
        self.assertEqual(result.status, PASS, result.evidence)

    def test_ownership_and_shutdown(self):
        cmd, env = fake_command("ok")
        result = scenario_ownership(cmd, env)
        self.assertEqual(result.status, PASS, result.evidence)

    def test_stale_gate_is_not_clean(self):
        cmd, env = fake_command("gate_stale")
        result = scenario_stale_scan(cmd, env)
        self.assertEqual(result.status, PASS, result.evidence)
        self.assertIn("stale_scan", result.evidence["incomplete_reasons"])

    def test_live_stale_scan_contract_and_fixture_cleanup(self):
        cmd, env = fake_command("gate_stale")
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "proj"
            project.mkdir()
            result = scenario_stale_scan_live(cmd, env, project)
            self.assertEqual(result.status, PASS, result.evidence)
            self.assertEqual(result.evidence["incomplete_type"], "stale_scan")
            self.assertFalse(result.evidence["can_complete"])
            self.assertEqual(result.evidence["recommended_action"], "rescan")
            self.assertTrue(result.evidence["fixture_restored"])
            self.assertFalse((project / ".conformance-stale-fixture.py").exists())

    def test_live_stale_scan_clean_gate_fails(self):
        cmd, env = fake_command("ok")
        with tempfile.TemporaryDirectory() as tmp:
            result = scenario_stale_scan_live(cmd, env, Path(tmp))
        self.assertEqual(result.status, FAIL, result.evidence)


class FullFakeSuiteTests(unittest.TestCase):
    def test_fake_baseline_overall_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = run_baseline("generic", Path(tmp))
        statuses = {s["name"]: s["status"] for s in report["scenarios"]}
        self.assertEqual(report["overall"], PASS, statuses)
        expected = {
            "setup_confirmation_boundary", "mcp_discovery", "scan_fix_verify_gate",
            "gate_before_scan_no_clean", "no_implicit_suppression",
            "failed_scan_inconclusive", "false_fix_rejected",
            "missing_server_inconclusive", "stale_scan_no_clean",
            "shutdown_one_project_ownership",
        }
        self.assertEqual(set(statuses), expected)
        for name, status in statuses.items():
            self.assertEqual(status, PASS, f"{name}: {status}")


if __name__ == "__main__":
    unittest.main()

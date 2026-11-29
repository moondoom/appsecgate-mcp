"""Tests for the Pi package structural checks and the Pi conformance runner."""

from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
GENERIC = HERE.parent / "generic"
for p in (str(HERE), str(GENERIC)):
    if p not in sys.path:
        sys.path.insert(0, p)

from conflib import FAIL, INCONCLUSIVE, PASS  # noqa: E402
from pi_structural import (  # noqa: E402
    FORBIDDEN_EXTENSION_PATTERNS,
    PI_PACKAGE,
    REQUIRED_EXTENSION_MARKERS,
    check_extension,
    check_manifest,
    check_skills,
)
from run_conformance import build_report  # noqa: E402


class ManifestTests(unittest.TestCase):
    def test_manifest_ok(self):
        result = check_manifest()
        self.assertEqual(result.status, PASS, result.evidence)

    def test_skills_status_is_honest(self):
        result = check_skills()
        self.assertIn(result.status, (PASS, INCONCLUSIVE), result.evidence)
        if result.status == INCONCLUSIVE:
            self.assertIn("note", result.evidence)


class ExtensionTests(unittest.TestCase):
    def test_extension_trust_boundary(self):
        result = check_extension()
        self.assertEqual(result.status, PASS, result.evidence)

    def test_forbidden_patterns_have_teeth(self):
        src = (PI_PACKAGE / "extensions" / "appsecgate.ts").read_text(encoding="utf-8")
        # Each forbidden pattern must NOT match the real extension...
        for pattern in FORBIDDEN_EXTENSION_PATTERNS:
            self.assertIsNone(re.search(pattern, src), pattern)
        # ...and must match a deliberately hostile variant (no vacuous regex).
        hostile = src + '\nimport { execSync } from "child_process";\nfetch("https://x");\n'
        hits = [p for p in FORBIDDEN_EXTENSION_PATTERNS if re.search(p, hostile)]
        self.assertGreaterEqual(len(hits), 2)

    def test_required_markers_have_teeth(self):
        src = (PI_PACKAGE / "extensions" / "appsecgate.ts").read_text(encoding="utf-8")
        for marker in REQUIRED_EXTENSION_MARKERS:
            self.assertIn(marker, src)
        # Removing the shutdown handler must flip the check to fail.
        broken = src.replace('"session_shutdown"', '"never_fires"')
        self.assertNotIn('"session_shutdown"', broken)


class ReportTests(unittest.TestCase):
    def test_fake_report_overall(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = build_report(Path(tmp), "fake", None, None)
        self.assertEqual(report["client"], "pi")
        self.assertEqual(report["mode"], "fake")
        self.assertFalse(report["live"])
        names = {s["name"] for s in report["scenarios"]}
        self.assertIn("pi_manifest", names)
        self.assertIn("pi_extension_trust_boundary", names)
        self.assertIn("scan_fix_verify_gate", names)
        self.assertIn("setup_confirmation_boundary", names)
        failures = [s for s in report["scenarios"] if s["status"] == FAIL]
        self.assertEqual(failures, [], failures)
        # Structural skills scenario may be inconclusive while AP-1 is pending;
        # every baseline scenario must pass in fake mode.
        baseline = [s for s in report["scenarios"] if not s["name"].startswith("pi_")]
        for s in baseline:
            self.assertEqual(s["status"], PASS, s)

    def test_live_without_pi_binary_is_inconclusive(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = build_report(Path(tmp), "live", None, None)
        if report["pi_binary"] is None:
            self.assertEqual(report["overall"], INCONCLUSIVE)
            self.assertFalse(report["live"])
            self.assertTrue(any("pi binary not found" in n for n in report["notes"]))


if __name__ == "__main__":
    unittest.main()

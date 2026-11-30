import unittest
from pathlib import Path


class TestSetupSkillBootstrap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parent.parent
        cls.skill = (root / "skills" / "appsecgate-setup" / "SKILL.md").read_text(
            encoding="utf-8"
        )

    def test_versioned_release_is_verified_before_extraction(self):
        self.assertIn("PACK_VERSION=0.2.0", self.skill)
        self.assertIn("RELEASE_VERSION=0.2.0-rc2", self.skill)
        self.assertIn(
            "https://github.com/moondoom/appsecgate-mcp/releases/download/v$RELEASE_VERSION",
            self.skill,
        )
        checksum = self.skill.index("sha256sum --check")
        extraction = self.skill.index("python3 -m zipfile -e")
        self.assertLess(checksum, extraction)
        chmod = self.skill.index('chmod u+x "$PACK/scripts/setup"')
        executable_check = self.skill.index('test -x "$PACK/scripts/setup"')
        self.assertLess(extraction, chmod)
        self.assertLess(chmod, executable_check)
        self.assertIn('assert p["pack_version"] == sys.argv[2]', self.skill)

    def test_bootstrap_has_consent_boundary_and_absolute_pack_path(self):
        self.assertIn("obtain explicit user\nconfirmation before running it", self.skill)
        self.assertIn("Never guess `<pack>`", self.skill)
        self.assertIn('"$PACK/scripts/setup" --client <client>', self.skill)
        self.assertIn('"$PACK/scripts/doctor" --client <client>', self.skill)
        self.assertIn("do not fall back to `main`", self.skill)

    def test_pi_native_package_bootstrap_is_explicit(self):
        self.assertIn('pi install "$PACK/clients/pi"', self.skill)
        self.assertIn("only after explicit confirmation", self.skill)


class TestAppSecGateSkillMultiProject(unittest.TestCase):
    """Static checks for the ADR-0027 multi-project protocol section."""

    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parent.parent
        cls.skill = (root / "skills" / "appsecgate" / "SKILL.md").read_text(
            encoding="utf-8"
        )

    def test_multi_project_section_is_conditional(self):
        self.assertIn("ADR-0027", self.skill)
        self.assertIn("list_projects", self.skill)
        idx = self.skill.index("Multi-project HTTP mode")
        window = self.skill[idx : idx + 600]
        self.assertIn("ONLY", window)
        # single-project workflows remain the default
        self.assertIn("follow the single-project workflows above exactly", window)

    def test_no_docker_and_delegated_isolation_contract(self):
        self.assertIn("Docker socket", self.skill)
        self.assertIn("host mounts", self.skill)
        self.assertIn("operator preconfigures", self.skill)
        self.assertIn("You MAY explicitly call `register_project`", self.skill)
        self.assertIn("operational project isolation is YOUR responsibility", self.skill)
        self.assertIn("only user-authorized paths", self.skill)

    def test_exact_project_id_required(self):
        self.assertIn("EXACT `project_id`", self.skill)
        self.assertIn("Never substitute an alias, a path, a wildcard", self.skill)
        self.assertIn("no implicit", self.skill)
        for tool in (
            "scan_project",
            "scan_file",
            "scan_diff",
            "get_scan_findings",
            "verify_fix*",
            "submit_feedback",
            "suppress_finding",
            "check_gate",
            "emit_scan_started",
            "emit_scan_completed",
        ):
            self.assertIn(tool, self.skill)

    def test_bounded_parallelism_and_isolation(self):
        self.assertIn("ONE active scan per project", self.skill)
        self.assertIn("never cross projects", self.skill)
        self.assertIn("per-project", self.skill)
        self.assertIn("SELECT-only", self.skill)


if __name__ == "__main__":
    unittest.main()

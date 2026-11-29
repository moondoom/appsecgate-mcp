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
        self.assertIn("RELEASE_VERSION=0.2.0-rc1", self.skill)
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


if __name__ == "__main__":
    unittest.main()

import os
import tempfile
import unittest
from pathlib import Path

from pack import state
from pack.clients import SetupRefused
from pack.jsonio import read_json
from pack.plan import ApprovalError, Plan
from pack.setup_core import (
    apply_plan,
    build_plan,
    load_approved_plan,
    save_plan_only,
)

DIGEST = "sha256:" + "a" * 64


class SetupCase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name).resolve()
        self.state = self.root / ".pack-state"
        os.environ[state.STATE_ENV] = str(self.state)
        self.cache = self.root / ".trivy-cache"
        os.environ["APPSECGATE_TRIVY_CACHE_DIR"] = str(self.cache)

    def tearDown(self):
        os.environ.pop(state.STATE_ENV, None)
        os.environ.pop("APPSECGATE_TRIVY_CACHE_DIR", None)
        self.td.cleanup()

    def _plan(self, pid="p1", now=1_000_000):
        return build_plan(
            client_name="generic",
            project_root=self.root,
            project_id=pid,
            project_alias="demo",
            image_digest=DIGEST,
            config_override=str(self.root / ".mcp.json"),
        )


class TestPlanDigest(SetupCase):
    def test_digest_is_deterministic_and_binds_fields(self):
        plan = self._plan()
        payload = plan.payload()
        self.assertEqual(plan.digest(), Plan.from_payload(payload).digest())
        tampered = dict(payload, project_id="evil")
        self.assertNotEqual(Plan.from_payload(tampered).digest(), plan.digest())

    def test_expiry(self):
        plan = self._plan()
        self.assertFalse(plan.is_expired(now=plan.created_at))
        self.assertTrue(plan.is_expired(now=plan.expires_at))


class TestApply(SetupCase):
    def test_no_confirmation_no_change(self):
        plan = self._plan()
        result = apply_plan(plan, confirm=lambda _: False)
        self.assertFalse(result.applied)
        self.assertFalse((self.root / ".mcp.json").exists())

    def test_confirmed_apply_writes_only_entry(self):
        cfg = self.root / ".mcp.json"
        cfg.write_text('{"mcpServers": {"other": {"command": "x"}}, "k": 1}')
        plan = self._plan()
        result = apply_plan(plan, confirm=lambda _: True)
        self.assertTrue(result.applied)
        data = read_json(cfg)
        self.assertIn("other", data["mcpServers"])
        self.assertIn("appsecgate", data["mcpServers"])
        self.assertEqual(data["k"], 1)
        # State and Trivy cache dirs are pre-created by setup, never by docker.
        self.assertTrue(self.cache.is_dir())
        self.assertTrue(self.state.is_dir())

    def test_rollback_when_doctor_not_ready(self):
        cfg = self.root / ".mcp.json"
        cfg.write_text('{"original": true}')
        plan = self._plan()
        result = apply_plan(
            plan, confirm=lambda _: True, doctor_fn=lambda: {"ready": False}
        )
        self.assertFalse(result.applied)
        self.assertTrue(result.rolled_back)
        self.assertEqual(read_json(cfg), {"original": True})

    def test_no_rollback_when_doctor_ready(self):
        plan = self._plan()
        result = apply_plan(
            plan, confirm=lambda _: True, doctor_fn=lambda: {"ready": True}
        )
        self.assertTrue(result.applied)
        self.assertFalse(result.rolled_back)
        self.assertTrue(result.doctor_ready)

    def test_mismatch_refused_at_plan_time(self):
        plan = self._plan()
        apply_plan(plan, confirm=lambda _: True)
        with self.assertRaises(SetupRefused):
            self._plan(pid="different")


class TestPlanOnlyApproval(SetupCase):
    def test_plan_only_stores_and_approve_applies_once(self):
        plan = self._plan()
        save_plan_only(plan)
        self.assertFalse((self.root / ".mcp.json").exists())
        digest = plan.digest()
        approved = load_approved_plan(digest, self.root)
        self.assertEqual(approved.digest(), digest)
        result = apply_plan(approved, confirm=lambda _: True)
        self.assertTrue(result.applied)
        # Replay is refused: the pending plan was consumed.
        with self.assertRaises(ApprovalError):
            load_approved_plan(digest, self.root)

    def test_missing_digest_refused(self):
        with self.assertRaises(ApprovalError):
            load_approved_plan("0" * 64, self.root)

    def test_tampered_pending_plan_refused(self):
        plan = self._plan()
        path = save_plan_only(plan)
        import json

        payload = json.loads(path.read_text())
        payload["project_id"] = "evil"
        path.write_text(json.dumps(payload))
        with self.assertRaises(ApprovalError) as ctx:
            load_approved_plan(plan.digest(), self.root)
        self.assertIn("digest mismatch", str(ctx.exception))

    def test_malformed_pending_plan_refused_without_traceback(self):
        plan = self._plan()
        path = save_plan_only(plan)
        # Valid JSON object but missing required plan fields: must be a clean
        # ApprovalError refusal, not a KeyError traceback.
        path.write_text('{"client": "generic"}')
        with self.assertRaises(ApprovalError) as ctx:
            load_approved_plan(plan.digest(), self.root)
        self.assertIn("malformed", str(ctx.exception))

    def test_expired_plan_refused(self):
        plan = self._plan()
        plan.expires_at = plan.created_at - 1  # already expired
        save_plan_only(plan)
        with self.assertRaises(ApprovalError) as ctx:
            load_approved_plan(plan.digest(), self.root)
        self.assertIn("expired", str(ctx.exception))

    def test_wrong_project_root_refused(self):
        plan = self._plan()
        save_plan_only(plan)
        other = self.root / "other"
        other.mkdir()
        os.environ[state.STATE_ENV] = str(self.state)  # same state dir
        with self.assertRaises(ApprovalError):
            load_approved_plan(plan.digest(), other)


if __name__ == "__main__":
    unittest.main()

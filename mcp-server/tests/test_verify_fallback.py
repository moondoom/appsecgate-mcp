"""fingerprint-fallback в verify_fix при коллизии logical_id (баг E2E 2026-11-28).

finding_identity хранит один last_fingerprint на logical_id, поэтому у дублей
одного правила в одном scope (функция/line-bucket) привязан только один
fingerprint. verify для непривязанного fingerprint сверяет точное совпадение
(`match="fingerprint"`) вместо ошибки `no logical_id for finding`.
"""

from __future__ import annotations

from pathlib import Path

from appsecgate_mcp import server
from appsecgate_mcp.models.finding import Category, Finding, ScanResult, Severity
from appsecgate_mcp.storage.db import Database
from appsecgate_mcp.storage.query import init_views
from appsecgate_mcp.storage.stores import (
    FindingContextStore,
    FindingIdentityStore,
    FixAttemptsStore,
    ProjectsStore,
    ShownFindingsStore,
    SuppressionStore,
)


def _finding(fp: str, *, file_path: str = "a.py") -> Finding:
    return Finding(
        fingerprint=fp,
        rule_id="test.rule",
        severity=Severity.HIGH,
        file_path=file_path,
        line_start=1,
        line_end=1,
        message="m",
        scanner="semgrep",
        category=Category.SAST,
        snippet="hashlib.md5(...)",
    )


def _setup(tmp_path: Path) -> tuple[Database, ShownFindingsStore, FixAttemptsStore]:
    db = Database(tmp_path / "shown.db")
    db.connect()
    shown = ShownFindingsStore(db, "pid-1")
    shown.init_schema()
    FindingIdentityStore(db).init_schema()
    FindingContextStore(db).init_schema()
    ProjectsStore(db).init_schema()
    SuppressionStore(db).init_schema()
    attempts = FixAttemptsStore(db)
    attempts.init_schema()
    init_views(db)
    return db, shown, attempts


class _StubCoordinator:
    """Stub-координатор: перескан возвращает заданные находки."""

    def __init__(self, findings: list[Finding]) -> None:
        self._findings = findings

    async def scan(self, files, mode="file", *, persist=True) -> ScanResult:
        return ScanResult(findings=list(self._findings))


class _StubState:
    def __init__(self, shown, attempts, coordinator) -> None:
        self.shown_store = shown
        self.fix_attempts_store = attempts
        self.project_id = "pid-1"
        self.session_id = "sess-1"
        self.coordinator = coordinator


def _collision_state(tmp_path, monkeypatch, shown, attempts, rescan_findings):
    """fp-1 и fp-2 делят logical_id: identity привязана только к fp-2."""
    st = _StubState(shown, attempts, _StubCoordinator(rescan_findings))
    st.project_path = str(tmp_path)

    async def ensure(project_path=None):
        return st

    monkeypatch.setattr(server, "_ensure_session", ensure)
    return st


def _shared_logical_id() -> str:
    """Реальный logical_id находки _finding (source пуст → bucket L0)."""
    return server.compute_logical_id("test.rule", "a.py", 1, "")


async def test_verify_fix_fingerprint_fallback_after_identity_collision(tmp_path, monkeypatch):
    """Коллизия logical_id: verify для непривязанного fingerprint больше не error."""
    db, shown, attempts = _setup(tmp_path)
    lid = _shared_logical_id()
    await shown.record_shown(_finding("fp-1"), logical_id=lid)
    await shown.record_shown(_finding("fp-2"), logical_id=lid)  # перезаписал привязку
    _collision_state(tmp_path, monkeypatch, shown, attempts, rescan_findings=[])

    out = await server.verify_fix_batch(
        [
            {"finding_id": "fp-1", "status": "fixed"},
            {"finding_id": "fp-2", "status": "fixed"},
        ]
    )
    assert out["status"] == "ok"
    assert out["summary"] == {"fixed": 2}
    by_fp = {r["fingerprint"]: r for r in out["results"]}
    assert by_fp["fp-1"]["match"] == "fingerprint"  # fallback: identity не привязана
    assert by_fp["fp-2"]["match"] == "logical_id"
    assert (await shown.find("fp-1"))["status"] == "FIXED"
    assert (await shown.find("fp-2"))["status"] == "FIXED"
    db.close()


async def test_verify_fix_fingerprint_fallback_detects_present(tmp_path, monkeypatch):
    """Fallback видит присутствие точного fingerprint: fixed → not_fixed (REOPENED)."""
    db, shown, attempts = _setup(tmp_path)
    lid = _shared_logical_id()
    await shown.record_shown(_finding("fp-1"), logical_id=lid)
    await shown.record_shown(_finding("fp-2"), logical_id=lid)
    _collision_state(tmp_path, monkeypatch, shown, attempts, rescan_findings=[_finding("fp-1")])

    out = await server.verify_fix("fp-1", "fixed")
    assert out["status"] == "ok"
    assert out["verified_status"] == "not_fixed"
    assert out["match"] == "fingerprint"
    assert out["new_fingerprints"] == ["fp-1"]
    assert (await shown.find("fp-1"))["status"] == "REOPENED"
    db.close()


async def test_verify_fix_fallback_duplicate_scenario(tmp_path, monkeypatch):
    """Сценарий .env из E2E: дубликат удалён, оригинал остался.

    verify(fp-1=fixed) при живом fp-2 → fixed (точный fingerprint отсутствует);
    verify(fp-2=fixed) → not_fixed (logical_id-матч видит fp-2 в перескане).
    """
    db, shown, attempts = _setup(tmp_path)
    lid = _shared_logical_id()
    await shown.record_shown(_finding("fp-1"), logical_id=lid)
    await shown.record_shown(_finding("fp-2"), logical_id=lid)
    _collision_state(tmp_path, monkeypatch, shown, attempts, rescan_findings=[_finding("fp-2")])

    out = await server.verify_fix_batch(
        [
            {"finding_id": "fp-1", "status": "fixed"},
            {"finding_id": "fp-2", "status": "fixed"},
        ]
    )
    by_fp = {r["fingerprint"]: r for r in out["results"]}
    assert by_fp["fp-1"]["verified_status"] == "fixed"
    assert by_fp["fp-1"]["match"] == "fingerprint"
    assert by_fp["fp-2"]["verified_status"] == "not_fixed"
    assert by_fp["fp-2"]["match"] == "logical_id"
    assert (await shown.find("fp-1"))["status"] == "FIXED"
    assert (await shown.find("fp-2"))["status"] == "REOPENED"
    db.close()

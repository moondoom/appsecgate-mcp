"""Тесты этапа 2 (верификация): fix_attempts, verify_fix, verify_fix_batch и views."""

from __future__ import annotations

from pathlib import Path

from appsecgate_mcp import server
from appsecgate_mcp.models.finding import Category, Finding, ScanResult, Severity
from appsecgate_mcp.storage.db import Database
from appsecgate_mcp.storage.query import init_views, run_query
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


def _setup(tmp_path: Path) -> tuple[Database, Path, ShownFindingsStore, FixAttemptsStore]:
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
    return db, db.path, shown, attempts


class _StubCoordinator:
    def __init__(self) -> None:
        self.scan_calls: dict[str, int] = {}

    async def scan(self, files, mode="file", *, persist=True) -> ScanResult:
        for f in files:
            self.scan_calls[f] = self.scan_calls.get(f, 0) + 1
        return ScanResult()


class _StubState:
    def __init__(self, shown, attempts, db) -> None:
        self.shown_store = shown
        self.fix_attempts_store = attempts
        self.project_id = "pid-1"
        self.session_id = "sess-1"
        self.coordinator = _StubCoordinator()


async def test_verify_fix_batch_rescans_file_once(tmp_path, monkeypatch):
    db, _path, shown, attempts = _setup(tmp_path)
    await shown.record_shown(_finding("fp-1"), logical_id="lid-1")
    await shown.record_shown(_finding("fp-2", file_path="b.py"), logical_id="lid-2")
    st = _StubState(shown, attempts, db)
    st.project_path = str(tmp_path)

    async def ensure(project_path=None):
        return st

    monkeypatch.setattr(server, "_ensure_session", ensure)

    out = await server.verify_fix_batch(
        [
            {"finding_id": "fp-1", "status": "fixed"},
            {"finding_id": "fp-2", "status": "fixed"},
        ]
    )
    assert out["status"] == "ok"
    assert st.coordinator.scan_calls == {"a.py": 1, "b.py": 1}
    assert out["summary"] == {"fixed": 2}
    db.close()


async def test_verify_fix_batch_same_file_single_rescan(tmp_path, monkeypatch):
    db, _path, shown, attempts = _setup(tmp_path)
    await shown.record_shown(_finding("fp-1"), logical_id="lid-1")
    await shown.record_shown(_finding("fp-1b"), logical_id="lid-1b")
    st = _StubState(shown, attempts, db)
    st.project_path = str(tmp_path)

    async def ensure(project_path=None):
        return st

    monkeypatch.setattr(server, "_ensure_session", ensure)

    out = await server.verify_fix_batch(
        [
            {"finding_id": "fp-1", "status": "fixed"},
            {"finding_id": "fp-1b", "status": "fixed"},
        ]
    )
    assert out["status"] == "ok"
    assert st.coordinator.scan_calls == {"a.py": 1}
    db.close()


async def test_verify_fix_batch_limit(tmp_path, monkeypatch):
    db, _path, shown, attempts = _setup(tmp_path)
    st = _StubState(shown, attempts, db)
    st.project_path = str(tmp_path)

    async def ensure(project_path=None):
        return st

    monkeypatch.setattr(server, "_ensure_session", ensure)

    out = await server.verify_fix_batch(
        [{"finding_id": f"fp-{i}", "status": "fixed"} for i in range(21)]
    )
    assert out["status"] == "error"
    assert "20" in out["reason"]
    db.close()


async def test_verify_fix_wont_fix_records_attempt(tmp_path, monkeypatch):
    db, _path, shown, attempts = _setup(tmp_path)
    await shown.record_shown(_finding("fp-1"), logical_id="lid-1")
    st = _StubState(shown, attempts, db)
    st.project_path = str(tmp_path)

    async def ensure(project_path=None):
        return st

    monkeypatch.setattr(server, "_ensure_session", ensure)

    out = await server.verify_fix("fp-1", "wont_fix", note="accepted risk")
    assert out["status"] == "ok"
    assert out["verified_status"] == "wont_fix"
    assert st.coordinator.scan_calls == {}
    attempts_list = await attempts.list_for("pid-1", "fp-1")
    assert len(attempts_list) == 1
    assert attempts_list[0]["verified_status"] == "WONT_FIX"
    assert attempts_list[0]["note"] == "accepted risk"
    row = await shown.find("fp-1")
    assert row["status"] == "WONT_FIX"
    db.close()


async def test_verify_fix_response_contract(tmp_path, monkeypatch):
    """T12: `status` — транспорт, `verified_status` — результат верификации."""
    db, _path, shown, attempts = _setup(tmp_path)
    await shown.record_shown(_finding("fp-1"), logical_id="lid-1")

    class _StubHitCoordinator(_StubCoordinator):
        async def scan(self, files, mode="file", *, persist=True) -> ScanResult:
            for f in files:
                self.scan_calls[f] = self.scan_calls.get(f, 0) + 1
            return ScanResult(findings=[_finding("fp-1", file_path="a.py")])

    st = _StubState(shown, attempts, db)
    st.coordinator = _StubHitCoordinator()
    st.project_path = str(tmp_path)

    async def ensure(project_path=None):
        return st

    monkeypatch.setattr(server, "_ensure_session", ensure)
    monkeypatch.setattr(
        server,
        "compute_logical_id",
        lambda rule_id, file_path, line_start, source: "lid-1",
    )

    out = await server.verify_fix("fp-1", "not_fixed", note="")
    # Контракт: status = транспорт операции, НЕ результат верификации.
    assert out["status"] == "ok"
    assert out["verified_status"] == "not_fixed"
    assert out["verified"] is True  # reported == verified_status
    assert out["new_fingerprints"] == ["fp-1"]
    assert set(out) == {
        "status",
        "logical_id",
        "fingerprint",
        "reported_status",
        "verified_status",
        "verified",
        "new_fingerprints",
        "match",  # logical_id | fingerprint (fallback при коллизии identity)
        "reason",
    }
    db.close()


async def test_verify_fix_batch_response_contract(tmp_path, monkeypatch):
    """T12: batch-конверт — результаты в `results[]` + `summary` по verified_status."""
    db, _path, shown, attempts = _setup(tmp_path)
    await shown.record_shown(_finding("fp-1"), logical_id="lid-1")

    class _StubHitCoordinator(_StubCoordinator):
        async def scan(self, files, mode="file", *, persist=True) -> ScanResult:
            for f in files:
                self.scan_calls[f] = self.scan_calls.get(f, 0) + 1
            return ScanResult(findings=[_finding("fp-1", file_path="a.py")])

    st = _StubState(shown, attempts, db)
    st.coordinator = _StubHitCoordinator()
    st.project_path = str(tmp_path)

    async def ensure(project_path=None):
        return st

    monkeypatch.setattr(server, "_ensure_session", ensure)
    monkeypatch.setattr(
        server,
        "compute_logical_id",
        lambda rule_id, file_path, line_start, source: "lid-1",
    )

    out = await server.verify_fix_batch(
        [{"finding_id": "fp-1", "status": "not_fixed", "note": "still there"}]
    )
    assert out["status"] == "ok"
    assert out["summary"] == {"not_fixed": 1}
    result = out["results"][0]
    assert result["verified_status"] == "not_fixed"
    assert result["verified"] is True
    assert result["reported_status"] == "not_fixed"
    db.close()


async def test_verify_fix_invalid_status(tmp_path, monkeypatch):
    db, _path, shown, attempts = _setup(tmp_path)
    st = _StubState(shown, attempts, db)
    st.project_path = str(tmp_path)

    async def ensure(project_path=None):
        return st

    monkeypatch.setattr(server, "_ensure_session", ensure)

    out = await server.verify_fix("fp-1", "false_positive")
    assert out["status"] == "error"
    assert "invalid status" in out["reason"]
    db.close()


async def test_verify_fix_unknown_finding(tmp_path, monkeypatch):
    db, _path, shown, attempts = _setup(tmp_path)
    st = _StubState(shown, attempts, db)
    st.project_path = str(tmp_path)

    async def ensure(project_path=None):
        return st

    monkeypatch.setattr(server, "_ensure_session", ensure)

    out = await server.verify_fix("nope", "fixed")
    assert out["status"] == "error"
    assert "finding not found" in out["reason"]
    db.close()


async def test_v_verification_coverage(tmp_path):
    db, path, shown, attempts = _setup(tmp_path)
    await shown.record_shown(_finding("fp-1"), logical_id="lid-1")
    await shown.record_shown(_finding("fp-2"), logical_id="lid-2")
    await attempts.record(
        project_id="pid-1",
        logical_id="lid-1",
        fingerprint="fp-1",
        rule_id="test.rule",
        file_path="a.py",
        reported_status="fixed",
        verified_status="fixed",
        note="",
        session_id="sess-1",
    )
    result = run_query(path, "SELECT * FROM v_verification_coverage", None, "pid-1")
    assert result["row_count"] == 1
    row = result["rows"][0]
    assert row["total_findings"] == 2
    assert row["attempted_findings"] == 1
    assert row["coverage_pct"] == 50.0
    db.close()


async def test_v_attempts_view(tmp_path):
    db, path, shown, attempts = _setup(tmp_path)
    await shown.record_shown(_finding("fp-1"), logical_id="lid-1")
    await attempts.record(
        project_id="pid-1",
        logical_id="lid-1",
        fingerprint="fp-1",
        rule_id="test.rule",
        file_path="a.py",
        reported_status="fixed",
        verified_status="fixed",
        note="done",
        session_id="sess-1",
    )
    result = run_query(path, "SELECT * FROM v_attempts", None, "pid-1")
    assert result["row_count"] == 1
    assert result["rows"][0]["logical_id"] == "lid-1"
    assert result["rows"][0]["verified_status"] == "fixed"
    db.close()


async def test_retention_purges_stale_shown_only(tmp_path):
    db, _path, shown, _attempts = _setup(tmp_path)
    # Прямая вставка строк с заданными last_shown_at/status (record_shown ставит now).
    await db.execute(
        "INSERT INTO shown_findings"
        " (fingerprint, project_id, rule_id, file_path, severity, scanner, category,"
        "  status, status_updated_at, missed_scan_count,"
        "  first_seen_at, last_seen_at, scan_count,"
        "  first_shown_at, last_shown_at, show_count)"
        " VALUES (?, 'pid-1', 'test.rule', 'a.py', 'high', 'semgrep', 'sast',"
        "  ?, ?, 0, ?, ?, 1, ?, ?, 1)",
        (
            "fp-old",
            "SHOWN",
            "2024-01-01T00:00:00+00:00",
            "2024-01-01T00:00:00+00:00",
            "2024-01-01T00:00:00+00:00",
            "2024-01-01T00:00:00+00:00",
            "2024-01-01T00:00:00+00:00",
        ),
    )
    await db.execute(
        "INSERT INTO shown_findings"
        " (fingerprint, project_id, rule_id, file_path, severity, scanner, category,"
        "  status, status_updated_at, missed_scan_count,"
        "  first_seen_at, last_seen_at, scan_count,"
        "  first_shown_at, last_shown_at, show_count)"
        " VALUES (?, 'pid-1', 'test.rule', 'a.py', 'high', 'semgrep', 'sast',"
        "  ?, ?, 0, ?, ?, 1, ?, ?, 1)",
        (
            "fp-fixed",
            "FIXED",
            "2024-01-01T00:00:00+00:00",
            "2024-01-01T00:00:00+00:00",
            "2024-01-01T00:00:00+00:00",
            "2024-01-01T00:00:00+00:00",
            "2024-01-01T00:00:00+00:00",
        ),
    )
    removed = await shown.purge_stale_shown(cutoff="2024-06-01T00:00:00+00:00")
    assert removed == 1
    assert await shown.find("fp-old") is None
    assert (await shown.find("fp-fixed"))["status"] == "FIXED"
    db.close()


async def test_versioned_views_exist(tmp_path):
    db, path, _shown, _attempts = _setup(tmp_path)
    for name in ("v_findings", "v_attempts", "v_summary", "v_verification_coverage", "v_projects"):
        result = run_query(path, f"SELECT * FROM {name}_v1", None, "pid-1")
        assert isinstance(result["rows"], list)
    db.close()


async def test_verify_fix_wont_fix_requires_note(tmp_path, monkeypatch):
    db, _path, shown, attempts = _setup(tmp_path)
    await shown.record_shown(_finding("fp-1"), logical_id="lid-1")
    st = _StubState(shown, attempts, db)
    st.project_path = str(tmp_path)

    async def ensure(project_path=None):
        return st

    monkeypatch.setattr(server, "_ensure_session", ensure)

    out = await server.verify_fix("fp-1", "wont_fix", note="")
    assert out["status"] == "error"
    assert "requires a note" in out["reason"]
    db.close()


# ---------------------------------------------------------------------------
# fingerprint-fallback при коллизии logical_id (баг E2E 2026-11-28)
# ---------------------------------------------------------------------------
class _StubCoordinatorWithFindings:
    """Stub-координатор: перескан возвращает заданные находки."""

    def __init__(self, findings: list[Finding]) -> None:
        self._findings = findings
        self.scan_calls: dict[str, int] = {}

    async def scan(self, files, mode="file", *, persist=True) -> ScanResult:
        for f in files:
            self.scan_calls[f] = self.scan_calls.get(f, 0) + 1
        return ScanResult(findings=list(self._findings))


def _collision_state(tmp_path, monkeypatch, shown, attempts, db, rescan_findings):
    """fp-1 и fp-2 делят logical_id (дубль правила в одном scope): identity
    привязана только к fp-2 (последний upsert), fp-1 — без привязки."""
    st = _StubState(shown, attempts, db)
    st.project_path = str(tmp_path)
    st.coordinator = _StubCoordinatorWithFindings(rescan_findings)

    async def ensure(project_path=None):
        return st

    monkeypatch.setattr(server, "_ensure_session", ensure)
    return st


def _shared_logical_id() -> str:
    """Реальный logical_id находки _finding (source пуст → bucket L0)."""
    return server.compute_logical_id("test.rule", "a.py", 1, "")


async def test_verify_fix_fingerprint_fallback_after_identity_collision(tmp_path, monkeypatch):
    """Коллизия logical_id: verify для непривязанного fingerprint больше не error."""
    db, _path, shown, attempts = _setup(tmp_path)
    lid = _shared_logical_id()
    await shown.record_shown(_finding("fp-1"), logical_id=lid)
    await shown.record_shown(_finding("fp-2"), logical_id=lid)  # перезаписал привязку
    _collision_state(tmp_path, monkeypatch, shown, attempts, db, rescan_findings=[])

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
    db, _path, shown, attempts = _setup(tmp_path)
    lid = _shared_logical_id()
    await shown.record_shown(_finding("fp-1"), logical_id=lid)
    await shown.record_shown(_finding("fp-2"), logical_id=lid)
    _collision_state(
        tmp_path, monkeypatch, shown, attempts, db, rescan_findings=[_finding("fp-1")]
    )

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
    db, _path, shown, attempts = _setup(tmp_path)
    lid = _shared_logical_id()
    await shown.record_shown(_finding("fp-1"), logical_id=lid)
    await shown.record_shown(_finding("fp-2"), logical_id=lid)
    _collision_state(
        tmp_path, monkeypatch, shown, attempts, db, rescan_findings=[_finding("fp-2")]
    )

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

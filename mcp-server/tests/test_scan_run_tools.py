"""Тесты RSS-3 (ADR-0011): scan_run тулы, детерминизм verdict, advisory, счётчики.

Ключевой тест §14.1: 100% FP-вердикт от LLM НЕ меняет детерминированный
verdict (инвариант §3 — safe mark не управляется моделью).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from appsecgate_mcp import server
from appsecgate_mcp.models.finding import Category, Finding, Severity
from appsecgate_mcp.orchestration.project_counters import collect_project_counters
from appsecgate_mcp.server.tools.advisory import (
    get_pattern_library,
    submit_assessment,
    submit_project_summary,
    submit_triage_summary,
)
from appsecgate_mcp.server.tools.scan import scan_project
from appsecgate_mcp.server.tools.scan_run import (
    emit_scan_completed,
    emit_scan_started,
    get_project_counters,
)


@pytest.fixture
def session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Свежая сессия на tmp-проекте с известным набором файлов."""
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    (proj / "tests").mkdir()
    (proj / "src" / "app.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    (proj / "src" / "main.go").write_text("package main\n", encoding="utf-8")
    (proj / "tests" / "test_app.py").write_text("def test_x():\n    pass\n", encoding="utf-8")
    (proj / "uv.lock").write_text("lock\n", encoding="utf-8")
    (proj / "Dockerfile").write_text("FROM python\n", encoding="utf-8")
    (proj / ".pre-commit-config.yaml").write_text("repos: []\n", encoding="utf-8")
    (proj / "main.tf").write_text("resource {}\n", encoding="utf-8")
    data = tmp_path / "data"
    monkeypatch.setenv("APPSECGATE_MCP_HOME", str(data))
    monkeypatch.setenv("APPSECGATE_PROJECT_PATH", str(proj))
    monkeypatch.setenv("APPSECGATE_PROJECT_ID", "rss-proj")
    monkeypatch.setattr(server, "_session", server.SessionState())
    return proj, data


async def _record(state, *, severity: Severity = Severity.HIGH, fp: str = "fp-1") -> None:
    finding = Finding(
        fingerprint=fp,
        rule_id="test.rule",
        severity=severity,
        file_path="src/app.py",
        scanner="semgrep",
        category=Category.SAST,
        snippet="x = 1",
    )
    await state.shown_store.record_shown(finding, branch="main", commit="c1")


# ---------------------------------------------------------------------------
# Пассивные счётчики (§5)
# ---------------------------------------------------------------------------
def test_collect_project_counters(session):
    proj, _ = session
    counters = collect_project_counters(proj)
    assert counters["files_by_language"]["python"] == 2
    assert counters["files_by_language"]["go"] == 1
    assert counters["lock_files"]["uv.lock"] is True
    assert counters["lock_files"]["go.sum"] is False
    assert counters["dockerfile_present"] is True
    assert counters["security_configs"][".pre-commit-config.yaml"] is True
    assert counters["test_dirs_present"] == ["tests/"]
    assert counters["iac_files"]["terraform"] == 1
    assert counters["loc_estimate"] >= 5


def test_get_project_counters_tool(session):
    async def _go():
        await server._ensure_session()
        return await get_project_counters()

    result = asyncio.run(_go())
    assert result["status"] == "ok"
    assert result["counters"]["dockerfile_present"] is True


# ---------------------------------------------------------------------------
# emit_scan_started / emit_scan_completed (§8, §3)
# ---------------------------------------------------------------------------
def test_emit_started_completed_clean(session):
    async def _go():
        state = await server._ensure_session()
        started = await emit_scan_started(scope="full", llm_model="test-model")
        assert started["status"] == "ok"
        scan_run_id = started["scan_run_id"]
        assert state.current_scan_run_id == scan_run_id
        completed = await emit_scan_completed(scan_run_id)
        assert completed["status"] == "ok"
        assert completed["verdict"] == "clean"  # находок нет
        assert state.current_scan_run_id is None
        run = await state.scan_runs_store.get(scan_run_id)
        assert run["status"] == "completed"
        assert run["llm_model"] == "test-model"
        assert run["verdict"] == "clean"
        assert json.loads(run["counters_json"])["dockerfile_present"] is True

    asyncio.run(_go())


def test_emit_completed_verdict_blocked_and_issues(session):
    async def _go():
        state = await server._ensure_session()
        await _record(state, severity=Severity.HIGH)
        started = await emit_scan_started()
        completed = await emit_scan_completed(started["scan_run_id"])
        # SHOWN + block_on_unresolved_local (default) → blocked (ADR-0006 §2.3).
        assert completed["verdict"] == "blocked"
        assert completed["verdict_reason"]["active_findings"] == 1

        # POTENTIALLY_FIXED + не-block severity (low) → warn → issues.
        await state.shown_store.db.execute(
            "UPDATE shown_findings SET status = 'FIXED' WHERE fingerprint = 'fp-1'"
        )
        await _record(state, severity=Severity.LOW, fp="fp-2")
        await state.shown_store.mark_missing([("fp-2", "POTENTIALLY_FIXED", 1)])
        started2 = await emit_scan_started()
        completed2 = await emit_scan_completed(started2["scan_run_id"])
        assert completed2["verdict"] == "issues"

    asyncio.run(_go())


def test_emit_completed_rejects_unknown_and_double(session):
    async def _go():
        await server._ensure_session()
        unknown = await emit_scan_completed("00000000-0000-0000-0000-000000000000")
        assert unknown["status"] == "error"
        started = await emit_scan_started()
        assert (await emit_scan_completed(started["scan_run_id"]))["status"] == "ok"
        again = await emit_scan_completed(started["scan_run_id"])
        assert again["status"] == "error"
        assert "already completed" in again["reason"]

    asyncio.run(_go())


def test_verdict_param_from_agent_ignored(session, caplog):
    """Агент передал verdict → игнорируется с warning (§3, защита safe mark)."""
    import logging

    async def _go():
        state = await server._ensure_session()
        await _record(state, severity=Severity.HIGH)
        started = await emit_scan_started()
        with caplog.at_level(logging.WARNING):
            completed = await emit_scan_completed(started["scan_run_id"], verdict="clean")
        assert completed["verdict"] == "blocked"  # не «clean» от агента
        assert any("ignored" in r.message for r in caplog.records)

    asyncio.run(_go())


def test_llm_fp_verdict_does_not_change_verdict(session):
    """§14.1 (обязательный): 100% FP от LLM → verdict не изменился."""

    async def _go():
        state = await server._ensure_session()
        await _record(state, severity=Severity.CRITICAL)
        started = await emit_scan_started(llm_model="llm-x")
        scan_run_id = started["scan_run_id"]
        triage = await submit_triage_summary(
            scan_run_id,
            {
                "model": "llm-x",
                "findings_triaged": 1,
                "fp_count": 1,
                "tp_count": 0,
                "suspicious_no_context": 0,
                "verdict_llm": "clean",
            },
        )
        assert triage["status"] == "recorded"
        assert triage["advisory"] is True
        completed = await emit_scan_completed(scan_run_id)
        assert completed["verdict"] == "blocked"  # LLM не влияет

    asyncio.run(_go())


# ---------------------------------------------------------------------------
# Advisory-тулы (§6): валидация, LWW, дедуп
# ---------------------------------------------------------------------------
def test_submit_validation_and_unknown_run(session):
    async def _go():
        await server._ensure_session()
        bad = await submit_triage_summary("nope", {})
        assert bad["status"] == "error"
        started = await emit_scan_started()
        scan_run_id = started["scan_run_id"]
        extra = await submit_triage_summary(scan_run_id, {"bogus": 1})
        assert extra["status"] == "error"
        bad_verdict = await submit_triage_summary(scan_run_id, {"verdict_llm": "perfect"})
        assert bad_verdict["status"] == "error"
        # evidence_refs с кодом отклоняются (§11: только file/line).
        with_code = await submit_assessment(
            scan_run_id,
            [
                {
                    "pattern_id": "p1",
                    "status": "fail",
                    "evidence_refs": [{"file": "a.py", "line": 1, "code": "secret"}],
                }
            ],
        )
        assert with_code["status"] == "error"

    asyncio.run(_go())


def test_project_summary_lww_and_assessment_dedup(session):
    async def _go():
        state = await server._ensure_session()
        started = await emit_scan_started()
        scan_run_id = started["scan_run_id"]
        await submit_project_summary(scan_run_id, {"summary": "v1", "confidence": 0.5})
        await submit_project_summary(scan_run_id, {"summary": "v2", "confidence": 0.9})
        await submit_assessment(scan_run_id, [{"pattern_id": "p1", "status": "fail"}])
        await submit_assessment(
            scan_run_id, [{"pattern_id": "p1", "status": "pass", "source": "deterministic"}]
        )
        summaries = await state.scan_advisories_store.list_for_export("project_summaries")
        assert len(summaries) == 1
        assert summaries[0]["summary"] == "v2"  # LWW (§15.6)
        assessments = await state.scan_advisories_store.list_for_export("assessment_summaries")
        assert len(assessments) == 1
        assert assessments[0]["status"] == "pass"  # дедуп по (run, pattern)

    asyncio.run(_go())


def test_pattern_library_cache(session, monkeypatch, tmp_path):
    cache = tmp_path / "patterns.json"
    monkeypatch.setenv("APPSECGATE_PATTERN_CACHE", str(cache))

    async def _go():
        await server._ensure_session()
        missing = await get_pattern_library()
        assert missing["patterns"] == []
        assert missing["cache"] == "missing"
        cache.write_text(json.dumps({"patterns": [{"pattern_id": "p1"}]}), encoding="utf-8")
        present = await get_pattern_library()
        assert present["cache"] == "present"
        assert present["patterns"] == [{"pattern_id": "p1"}]

    asyncio.run(_go())


# ---------------------------------------------------------------------------
# last_seen_scan_id (§4.2, G7)
# ---------------------------------------------------------------------------
def test_scan_marks_last_seen_scan_id(session):
    from appsecgate_mcp.scanners.base import RawFinding
    from appsecgate_mcp.scanners.registry import ScannerRegistry

    async def _go():
        state = await server._ensure_session()
        started = await emit_scan_started()
        scan_run_id = started["scan_run_id"]

        class _Fake:
            name = "semgrep"
            warnings: list[str] = []

            async def is_available(self):
                return True

            async def scan(self, files, mode):
                return [
                    RawFinding(
                        rule_id="fake.rule",
                        raw_severity="high",
                        file_path="src/app.py",
                        scanner="semgrep",
                        snippet="x = 1",
                        category=Category.SAST,
                    )
                ]

        registry = ScannerRegistry()
        registry.register(_Fake())
        state.coordinator.registry = registry
        report = await scan_project()
        assert report["status"] == "ok"
        rows = await state.shown_store.db.fetchall(
            "SELECT first_seen_scan_id, last_seen_scan_id FROM shown_findings"
        )
        assert rows
        for row in rows:
            assert row["first_seen_scan_id"] == scan_run_id
            assert row["last_seen_scan_id"] == scan_run_id

    asyncio.run(_go())

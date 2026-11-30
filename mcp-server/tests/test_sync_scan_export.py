"""RSS-6 (ADR-0011 §9/§7.1): sync export scan-событий и pull pattern-library."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from appsecgate_mcp.importer.cli import _init_stores
from appsecgate_mcp.models.finding import Category, Finding, Severity
from appsecgate_mcp.storage.stores import ScanAdvisoriesStore, ScanRunsStore
from appsecgate_mcp.sync.export import export_events
from appsecgate_mcp.sync.pull import pull_master

_PID = "rss-sync-proj"


def _edge_db(tmp_path: Path):
    data = tmp_path / "data"
    data.mkdir()
    db, shown, _supp, _remote, _ctx, _projects = _init_stores(data / "shown_findings.db", _PID)
    runs = ScanRunsStore(db, _PID)
    runs.init_schema()
    advisories = ScanAdvisoriesStore(db, _PID)
    advisories.init_schema()
    return data, db, shown, runs, advisories


def _seed_run(runs, advisories, shown) -> str:
    async def _go() -> str:
        await runs.create_run(
            "run-1",
            branch="main",
            commit_sha="c1",
            scope="full",
            llm_model="qwen-test",
            agent_version="agent-1",
            mcp_version="0.1.0",
        )
        await runs.complete_run(
            "run-1",
            status="completed",
            scanner_versions={"semgrep": "1.187.0"},
            ruleset_hash="sha256:abc",
            counters={"loc_estimate": 42},
            verdict="blocked",
            verdict_reason={"active_findings": 1},
            warnings=[],
        )
        await advisories.put_triage_summary(
            "run-1",
            model="qwen-test",
            findings_triaged=2,
            fp_count=1,
            tp_count=1,
            suspicious_no_context=0,
            verdict_llm="issues",
        )
        await advisories.put_project_summary(
            "run-1",
            model="qwen-test",
            summary="Demo project",
            languages_detected=["python"],
            frameworks=["FastAPI"],
            confidence=0.9,
        )
        await advisories.put_assessments(
            "run-1",
            [
                {
                    "pattern_id": "p1",
                    "status": "fail",
                    "source": "llm",
                    "evidence_refs": [{"file": "src/a.py", "line": 1}],
                    "confidence": 0.7,
                }
            ],
        )
        finding = Finding(
            fingerprint="fp-1",
            rule_id="test.rule",
            severity=Severity.HIGH,
            file_path="src/a.py",
            scanner="semgrep",
            category=Category.SAST,
            snippet="x = 1",
        )
        await shown.record_shown(finding, branch="main", commit="c1")
        await shown.mark_scan_seen(["fp-1"], "run-1")
        return "run-1"

    return asyncio.run(_go())


def test_export_scan_events(tmp_path: Path):
    data, db, shown, runs, advisories = _edge_db(tmp_path)
    _seed_run(runs, advisories, shown)
    db.close()

    result = export_events(data / "shown_findings.db", _PID)
    by_type: dict[str, list[dict]] = {}
    for event in result.events:
        by_type.setdefault(event["event_type"], []).append(event)

    (started,) = by_type["scan_started"]
    assert started["scan_run_id"] == "run-1"
    assert started["scan_scope"] == "full"
    assert started["model"] == "qwen-test"
    assert started["agent_version"] == "agent-1"

    (completed,) = by_type["scan_completed"]
    assert completed["repo_verdict"] == "blocked"
    assert completed["counters"] == {"loc_estimate": 42}
    assert completed["scanner_versions"] == {"semgrep": "1.187.0"}
    assert completed["scan_status"] == "completed"

    (triage,) = by_type["triage_summary"]
    assert triage["advisory"] is True
    assert triage["fp_count"] == 1
    assert triage["verdict_llm"] == "issues"

    (summary,) = by_type["project_summary"]
    assert summary["summary"] == "Demo project"
    assert summary["confidence_score"] == 0.9

    (assessment,) = by_type["assessment_summary"]
    assert assessment["pattern_id"] == "p1"
    assert assessment["pattern_status"] == "fail"
    assert assessment["evidence_refs"] == [{"file": "src/a.py", "line": 1}]

    # Finding-события несут связку со scan_run (§9).
    (discovered,) = by_type["discovered"]
    assert discovered["scan_run_id"] == "run-1"

    # Идемпотентность: повторный экспорт даёт те же client_event_id.
    again = export_events(data / "shown_findings.db", _PID)
    assert [e["client_event_id"] for e in result.events] == [
        e["client_event_id"] for e in again.events
    ]


def test_export_running_run_emits_only_started(tmp_path: Path):
    data, db, _shown, runs, _advisories = _edge_db(tmp_path)

    async def _go():
        await runs.create_run("run-hung", branch="main", commit_sha="c1", scope="diff")

    asyncio.run(_go())
    db.close()

    result = export_events(data / "shown_findings.db", _PID)
    types = [e["event_type"] for e in result.events]
    assert types == ["scan_started"]  # hung detection: без scan_completed


def _start_master(patterns_status: int = 200):
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/v1/pattern-library":
                if patterns_status != 200:
                    self.send_error(patterns_status)
                    return
                payload = {"patterns": [{"pattern_id": "p1", "status": "active"}]}
            elif path == "/v1/suppressions":
                payload = {"project": _PID, "suppressions": []}
            else:
                payload = {"project": _PID, "policy": None, "at": None}
            body = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_pull_pattern_library_writes_cache(tmp_path: Path, monkeypatch):
    cache = tmp_path / "cache" / "patterns.json"
    monkeypatch.setenv("APPSECGATE_PATTERN_CACHE", str(cache))
    data = tmp_path / "data"
    data.mkdir()
    server = _start_master()
    try:
        result = pull_master(f"http://127.0.0.1:{server.server_port}", _PID, "key", data, timeout=5)
    finally:
        server.shutdown()
    assert result.patterns == 1
    cached = json.loads(cache.read_text(encoding="utf-8"))
    assert cached["patterns"] == [{"pattern_id": "p1", "status": "active"}]
    assert "synced_at" in cached


def test_pull_pattern_library_failure_keeps_old_cache(tmp_path: Path, monkeypatch):
    cache = tmp_path / "cache" / "patterns.json"
    cache.parent.mkdir(parents=True)
    cache.write_text(json.dumps({"patterns": [{"pattern_id": "old"}]}), encoding="utf-8")
    monkeypatch.setenv("APPSECGATE_PATTERN_CACHE", str(cache))
    data = tmp_path / "data"
    data.mkdir()
    server = _start_master(patterns_status=500)
    try:
        result = pull_master(f"http://127.0.0.1:{server.server_port}", _PID, "key", data, timeout=5)
    finally:
        server.shutdown()
    # Fail-soft: suppressions/policy применены, кэш паттернов — прежний.
    assert result.patterns is None
    assert json.loads(cache.read_text(encoding="utf-8"))["patterns"] == [{"pattern_id": "old"}]

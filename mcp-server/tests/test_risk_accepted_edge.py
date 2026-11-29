"""RISK_ACCEPTED на edge (ADR-0025 §4.2, RBAC-08): gate-строка, lifecycle,
master→edge контракт.

RISK_ACCEPTED — управляемое approval-решение master: edge его не авторит
(локального эмитента нет), статус приходит только через `GET /v1/findings`
в CI-режиме. Gate: skip/reason=risk_accepted безусловно (до severity-гейта,
без branch-условия). Терминален до ``unsuppressed``; negative-merge и
positive-merge его не трогают. Неутверждённые решения не достигают edge:
master отдаёт только folded-состояния, отсутствие записи → обычный ряд.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

from appsecgate_mcp.config.models import CiGateConfig, Config
from appsecgate_mcp.models.finding import (
    Category,
    Finding,
    ScanMeta,
    Severity,
)
from appsecgate_mcp.orchestration.gate import GateEngine, decide
from appsecgate_mcp.orchestration.reconcile import negative_merge
from appsecgate_mcp.orchestration.shown_source import (
    MasterShownSource,
    ShownRecord,
    fetch_findings,
)
from appsecgate_mcp.storage.db import Database
from appsecgate_mcp.storage.stores import FindingIdentityStore, ShownFindingsStore


def _finding(severity: Severity = Severity.HIGH, fp: str = "fp") -> Finding:
    return Finding(
        fingerprint=fp,
        rule_id="r",
        severity=severity,
        file_path="a.py",
        scanner="semgrep",
        category=Category.SAST,
    )


def _record(status: str, **kw: Any) -> ShownRecord:
    return ShownRecord(fingerprint="fp", status=status, **kw)


# --- Gate-строка (ADR-0025 §4.2) -------------------------------------------


def test_gate_risk_accepted_skips_low_severity():
    d = decide(_finding(Severity.LOW), _record("RISK_ACCEPTED"), cfg=CiGateConfig(), branch="main")
    assert (d.action, d.reason) == ("skip", "risk_accepted")


def test_gate_risk_accepted_skips_block_severity():
    """Skip до severity-гейта: принятый риск закрывает и critical."""
    d = decide(
        _finding(Severity.CRITICAL),
        _record("RISK_ACCEPTED"),
        cfg=CiGateConfig(),
        branch="main",
    )
    assert (d.action, d.reason) == ("skip", "risk_accepted")


def test_gate_risk_accepted_skips_without_branch_condition():
    """В отличие от WONT_FIX — branch-агностично: чужая/<unknown>/None ветка."""
    for record_branch, ci_branch in (
        ("other", "feature/x"),
        ("<unknown>", "feature/x"),
        ("feature/x", None),
    ):
        d = decide(
            _finding(Severity.LOW),
            _record("RISK_ACCEPTED", last_seen_branch=record_branch),
            cfg=CiGateConfig(),
            branch=ci_branch,
        )
        assert (d.action, d.reason) == ("skip", "risk_accepted")


def test_gate_risk_accepted_not_configurable():
    """Нет конфига, ослабляющего RISK_ACCEPTED (в отличие от wont_fix_action)."""
    d = decide(
        _finding(Severity.LOW),
        _record("RISK_ACCEPTED"),
        cfg=CiGateConfig(wont_fix_action="block"),
        branch="main",
    )
    assert (d.action, d.reason) == ("skip", "risk_accepted")


def test_gate_other_statuses_not_regressed():
    """Соседние ряды §2.3 не изменились."""
    cfg = CiGateConfig()
    assert decide(_finding(Severity.LOW), _record("SHOWN"), cfg=cfg, branch="m").action == "block"
    d = decide(
        _finding(Severity.LOW),
        _record("WONT_FIX", last_seen_branch="other"),
        cfg=cfg,
        branch="feature/x",
    )
    assert (d.action, d.reason) == ("block", "wont_fix_other_branch")
    d = decide(
        _finding(Severity.CRITICAL),
        _record("SUPPRESSED", suppression_scope="ci"),
        cfg=cfg,
        branch="m",
    )
    assert (d.action, d.reason) == ("block", "ci_severity")


# --- Master → edge контракт (GET /v1/findings → GateEngine) -----------------


class _MasterStub:
    """HTTP-стаб master (stdlib http.server), как в test_shown_source."""

    def __init__(self, respond: Callable[[str], tuple[int, Any]]) -> None:
        self.respond = respond
        self._server: HTTPServer | None = None

    def start(self) -> str:
        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                stub = self.server.stub  # type: ignore[attr-defined]
                status, body = stub.respond(self.path)
                raw = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):  # noqa: ARG002
                pass

        self._server = HTTPServer(("127.0.0.1", 0), _Handler)
        self._server.stub = self  # type: ignore[attr-defined]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self._server.server_port}"

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()


async def test_master_risk_accepted_record_skips_gate():
    """Сквозной путь: ответ master → fetch_findings → GateEngine → skip."""
    stub = _MasterStub(
        lambda path: (
            200,
            {
                "project": "p1",
                "findings": [
                    {"fp": "fp-acc", "status": "RISK_ACCEPTED", "severity": "critical"},
                    {"fp": "fp-open", "status": "SHOWN", "severity": "high"},
                ],
            },
        )
    )
    url = stub.start()
    try:
        records = fetch_findings(url, "p1", "key")
    finally:
        stub.stop()
    source = MasterShownSource(records)
    engine = GateEngine(Config(), shown_store=source, branch="main")

    accepted = await engine.evaluate(_finding(Severity.CRITICAL, "fp-acc"), mode="ci")
    assert (accepted.action, accepted.reason) == ("skip", "risk_accepted")
    opened = await engine.evaluate(_finding(Severity.LOW, "fp-open"), mode="ci")
    assert (opened.action, opened.reason) == ("block", "unresolved_local")


async def test_unapproved_decision_has_no_effect():
    """Pending/rejected approval не меняет /v1/findings: записи нет → обычный ряд."""
    stub = _MasterStub(lambda path: (200, {"project": "p1", "findings": []}))
    url = stub.start()
    try:
        records = fetch_findings(url, "p1", "key")
    finally:
        stub.stop()
    engine = GateEngine(Config(), shown_store=MasterShownSource(records), branch="main")
    d = await engine.evaluate(_finding(Severity.LOW, "fp-pending"), mode="ci")
    assert (d.action, d.reason) == ("warn", "ci_new")


# --- Edge lifecycle: unsuppressed / merge -----------------------------------


async def _store(tmp_path, project_id: str = "pid-1") -> ShownFindingsStore:
    db = Database(tmp_path / "shown.db")
    db.connect()
    FindingIdentityStore(db).init_schema()
    shown = ShownFindingsStore(db, project_id)
    shown.init_schema()
    return shown


async def _set_risk_accepted(shown: ShownFindingsStore, fp: str) -> None:
    """Ставит RISK_ACCEPTED напрямую SQL: edge не авторит статус (нет эмитента),
    строка моделирует запись, уже привезённую из master-контура."""
    await shown.db.execute(
        "UPDATE shown_findings SET status='RISK_ACCEPTED' WHERE fingerprint=?", (fp,)
    )


async def test_unsuppress_reopens_risk_accepted(tmp_path):
    """RISK_ACCEPTED терминален до unsuppressed → SHOWN (ADR-0025 §4.2)."""
    shown = await _store(tmp_path)
    await shown.record_shown(_finding(fp="fp-1"), branch="main")
    await _set_risk_accepted(shown, "fp-1")

    await shown.unsuppress("fp-1")
    row = await shown.find("fp-1")
    assert row is not None
    assert row["status"] == "SHOWN"


async def test_positive_merge_keeps_risk_accepted(tmp_path):
    """Повторное появление в скане НЕ reopen'ит принятый риск (в отличие от FIXED)."""
    shown = await _store(tmp_path)
    await shown.record_shown(_finding(fp="fp-1"), branch="main")
    await _set_risk_accepted(shown, "fp-1")

    await shown.record_shown(_finding(fp="fp-1"), branch="main")
    row = await shown.find("fp-1")
    assert row is not None
    assert row["status"] == "RISK_ACCEPTED"
    assert row["scan_count"] == 2


async def test_negative_merge_keeps_risk_accepted(tmp_path):
    """Отсутствие в охвате НЕ переводит принятый риск в POTENTIALLY_FIXED (К7)."""
    shown = await _store(tmp_path)
    await shown.record_shown(_finding(fp="fp-1"), branch="main")
    await _set_risk_accepted(shown, "fp-1")

    await negative_merge(
        shown,
        project_id="pid-1",
        scope_files=["a.py"],
        scanned_set={"a.py"},
        found_fingerprints=set(),
        branch="main",
        git_ok=True,
        meta=ScanMeta(),
        global_scope=False,
    )
    row = await shown.find("fp-1")
    assert row is not None
    assert row["status"] == "RISK_ACCEPTED"


# --- SARIF (ADR-0024 §6 + ADR-0025) ------------------------------------------


def test_sarif_risk_accepted_excluded_by_default_and_includable():
    from appsecgate_mcp.exporter.sarif import (
        ExportFinding,
        build_sarif,
        parse_include,
    )

    finding = ExportFinding(
        fingerprint="fp-acc",
        rule_id="r",
        severity="critical",
        file_path="a.py",
        scanner="semgrep",
        status="RISK_ACCEPTED",
    )
    # По умолчанию закрытое состояние не экспортируется (зеркало gate skip).
    assert build_sarif([finding])["runs"][0]["results"] == []
    # --include=risk_accepted вытаскивает запись с level=none (§6).
    doc = build_sarif([finding], include=parse_include("risk_accepted"))
    results = doc["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["level"] == "none"
    assert results[0]["properties"]["appsecgate_status"] == "RISK_ACCEPTED"


def test_status_from_decision_maps_risk_accepted():
    from appsecgate_mcp.orchestration.gate import GateDecision
    from appsecgate_mcp.server.ci import _status_from_decision

    decision = GateDecision("fp", "skip", "risk_accepted")
    assert _status_from_decision(decision) == "RISK_ACCEPTED"

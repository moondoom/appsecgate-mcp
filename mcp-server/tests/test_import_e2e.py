"""E2E ADR-0021 §8: import → check_gate → guided triage над импортированными.

Проверяет, что импортированные находки видны gate (`check_gate` scope=full)
и доступны триажу (`get_fix_context`, `get_scan_findings` + inventory hash)
наравне с native, а import остаётся CLI-only (не MCP-тул).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from appsecgate_mcp import server
from appsecgate_mcp.config.models import Config
from appsecgate_mcp.importer.cli import import_main
from appsecgate_mcp.scanners.registry import ScannerRegistry
from appsecgate_mcp.server.tools.context import get_fix_context
from appsecgate_mcp.server.tools.gate import check_gate
from appsecgate_mcp.server.tools.inventory import get_scan_findings

FIXTURES = Path(__file__).parent / "fixtures" / "sarif"
PROJECT_ID = "e2e-import-proj"


def _project(tmp_path: Path) -> Path:
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "runner.py").write_text(
        "import subprocess\nsubprocess.run('x', shell=True)\n", encoding="utf-8"
    )
    (proj / "src" / "app.py").write_text("x = 1\nassert x > 0\n", encoding="utf-8")
    return proj


@pytest.fixture
def session_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Проект + data-dir + свежая сессия сервера на тех же данных, что import."""
    proj = _project(tmp_path)
    data = tmp_path / "data"
    monkeypatch.setenv("APPSECGATE_MCP_HOME", str(data))
    monkeypatch.setenv("APPSECGATE_PROJECT_PATH", str(proj))
    monkeypatch.setenv("APPSECGATE_PROJECT_ID", PROJECT_ID)
    monkeypatch.setattr(server, "_session", server.SessionState())
    return proj, data


def _import(proj: Path, data: Path, fixture: str) -> int:
    return import_main(
        [
            "--format",
            "sarif",
            "--scanner",
            "bandit",
            "--project",
            str(proj),
            "--data-dir",
            str(data),
            "--project-id",
            PROJECT_ID,
            str(FIXTURES / fixture),
        ]
    )


def _imported_fingerprint(data: Path, rule_id: str) -> str:
    import sqlite3

    db = sqlite3.connect(f"file:{data}/shown_findings.db?mode=ro", uri=True)
    (fp,) = db.execute(
        "SELECT fingerprint FROM shown_findings WHERE rule_id = ?", (rule_id,)
    ).fetchone()
    db.close()
    return fp


def test_e2e_import_gate_triage(session_env):
    """import → check_gate видит находку → triage-инструменты работают по ней."""
    proj, data = session_env
    assert _import(proj, data, "minimal.sarif") == 0
    fp = _imported_fingerprint(data, "B602")

    async def _flow() -> None:
        state = await server._ensure_session()
        assert state.project_id == PROJECT_ID

        # Gate: scope=full объединяет native-скан (пусто) с импортированными.
        gate = await check_gate(scope="full", policy="block")
        assert gate["should_fail"] is True
        assert fp in gate["blocked_fps"]  # high → ci block_on, unresolved local

        # Triage: контекст для LLM-агента собирается по импортированной находке.
        context = await get_fix_context(finding_id=fp)
        assert context["status"] == "ok"
        assert context["context"]["finding"]["rule_id"] == "B602"

        # Native scan_project не «съедает» импортированные находки, а
        # get_scan_findings включает их в инвентарь и inventory hash (§2.1).
        report = await server.scan_project()
        assert report["status"] == "ok"
        inventory = await get_scan_findings(scope="full", cursor=0, limit=50)
        assert inventory["status"] == "ok"
        assert fp in inventory["finding_ids"]
        assert inventory["total"] == len(inventory["finding_ids"])
        # После native-скана находка остаётся SHOWN (не POTENTIALLY_FIXED).
        gate_after = await check_gate(scope="full", policy="block")
        assert fp in gate_after["blocked_fps"]

    asyncio.run(_flow())


def test_no_import_mcp_tool_and_no_sarif_scanner():
    """Import — только CLI: ни MCP-тула, ни sarif-адаптера в реестре сканеров."""
    tools = asyncio.run(server.mcp.list_tools())
    assert "import" not in {t.name for t in tools}
    registry = ScannerRegistry.from_config(Config())
    assert set(registry.names()) <= {"semgrep", "gitleaks", "trufflehog", "trivy"}
    assert not any(name.startswith("sarif:") for name in registry.names())


def test_cli_dispatches_import(monkeypatch: pytest.MonkeyPatch):
    """`appsecgate-mcp import ...` маршрутизируется в importer.cli.import_main."""
    from appsecgate_mcp import cli as root_cli

    called: dict[str, list[str]] = {}

    def fake_import_main(argv: list[str]) -> int:
        called["argv"] = argv
        return 0

    monkeypatch.setattr("appsecgate_mcp.importer.cli.import_main", fake_import_main)
    with pytest.raises(SystemExit) as exc:
        root_cli.main(["import", "report.sarif"])
    assert exc.value.code == 0
    assert called["argv"] == ["report.sarif"]


def test_import_summary_lists_provenance(session_env, capsys: pytest.CaptureFixture):
    """Сводка import несёт sha256 файла, tool/version и счётчики (ADR-0021 §6)."""
    proj, data = session_env
    assert _import(proj, data, "minimal.sarif") == 0
    out = capsys.readouterr().out
    assert "sha256=" in out
    assert "tool=Bandit 1.7.4" in out
    assert "imported=1" in out
    # sha256 из вывода совпадает с хэшем файла.
    import hashlib

    digest = hashlib.sha256((FIXTURES / "minimal.sarif").read_bytes()).hexdigest()
    assert digest[:12] in out
    # Проверяем, что metadata в БД — валидный JSON с provenance.
    import sqlite3

    db = sqlite3.connect(f"file:{data}/shown_findings.db?mode=ro", uri=True)
    (meta_json,) = db.execute("SELECT metadata_json FROM finding_context").fetchone()
    db.close()
    metadata = json.loads(meta_json)
    assert metadata["sarif"]["tool_version"] == "1.7.4"

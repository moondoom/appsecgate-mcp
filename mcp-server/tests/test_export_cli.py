"""Тесты `appsecgate-mcp export` (ADR-0024 MS-8b, §9 test plan).

Покрывает: артефакт из локальных БД без scanner-процессов, явную ошибку при
пустом состоянии, отказ при output-пути внутри проекта, валидацию --include,
экспорт suppressed (local/ci) с учётом scope.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from appsecgate_mcp.exporter.cli import export_main
from appsecgate_mcp.models.finding import Category, Finding, Severity, Suppression
from appsecgate_mcp.storage.db import Database
from appsecgate_mcp.storage.migrations import ensure_schema_version
from appsecgate_mcp.storage.stores import (
    FindingContextStore,
    FindingIdentityStore,
    RemoteSuppressionStore,
    ShownFindingsStore,
    SuppressionStore,
)

PROJECT_ID = "proj-1"


def _project(tmp_path: Path) -> Path:
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "src").mkdir()
    (proj / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    return proj


def _finding(**overrides) -> Finding:
    base = {
        "fingerprint": "fp1",
        "rule_id": "rule.one",
        "severity": Severity.HIGH,
        "file_path": "src/app.py",
        "line_start": 2,
        "line_end": 4,
        "message": "desc",
        "snippet": "x = 1",
        "scanner": "semgrep",
        "category": Category.SAST,
    }
    return Finding(**(base | overrides))


def _seed(data_dir: Path, *, suppressed_local: bool = False, suppressed_ci: bool = False) -> None:
    """Пишет одну находку (+ опциональные suppression) в локальные БД."""
    import asyncio

    async def _run() -> None:
        db = Database(data_dir / "shown_findings.db")
        db.connect()
        ensure_schema_version(db)
        FindingIdentityStore(db).init_schema()
        shown = ShownFindingsStore(db, PROJECT_ID)
        shown.init_schema()
        suppression = SuppressionStore(db, PROJECT_ID)
        suppression.init_schema()
        remote = RemoteSuppressionStore(db, PROJECT_ID)
        remote.init_schema()
        context = FindingContextStore(db)
        context.init_schema()
        finding = _finding()
        await shown.record_shown(finding, logical_id="lid1")
        await context.upsert(PROJECT_ID, "lid1", finding)
        if suppressed_local:
            await suppression.create(Suppression(fingerprint="fp1", reason="local ok"))
            await shown.mark_suppressed("fp1", "local ok")
        if suppressed_ci:
            await remote.replace_all(
                [Suppression(fingerprint="fp1", reason="ci policy", scope="ci")]
            )
        db.close()

    asyncio.run(_run())


def _args(proj: Path, data: Path, output: Path, *extra: str) -> list[str]:
    return [
        "--format",
        "sarif",
        "--project",
        str(proj),
        "--project-id",
        PROJECT_ID,
        "--data-dir",
        str(data),
        "--output",
        str(output),
        *extra,
    ]


def _read(doc_path: Path) -> dict:
    return json.loads(doc_path.read_text(encoding="utf-8"))


def test_export_writes_artifact_without_scanner_processes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    data.mkdir()
    _seed(data)
    output = tmp_path / "out" / "appsecgate.sarif"

    def _no_spawn(*args, **kwargs):  # G2: ноль scanner-процессов
        raise AssertionError("subprocess must not be spawned during export")

    monkeypatch.setattr(subprocess, "run", _no_spawn)
    monkeypatch.setattr(subprocess, "Popen", _no_spawn)

    assert export_main(_args(proj, data, output)) == 0
    doc = _read(output)
    assert doc["version"] == "2.1.0"
    (run,) = doc["runs"]
    (result,) = run["results"]
    assert result["ruleId"] == "rule.one"
    assert result["level"] == "error"
    assert result["partialFingerprints"] == {"appsecgateFingerprint/v1": "fp1"}
    region = result["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] == 2
    assert region["snippet"]["text"] == "x = 1"


def test_export_empty_state_explicit_error(tmp_path: Path, capsys: pytest.CaptureFixture):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    data.mkdir()
    code = export_main(_args(proj, data, tmp_path / "out.sarif"))
    assert code == 2
    assert "local state is empty" in capsys.readouterr().err
    assert not (tmp_path / "out.sarif").exists()


def test_export_output_inside_project_rejected(tmp_path: Path, capsys: pytest.CaptureFixture):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    data.mkdir()
    _seed(data)
    code = export_main(_args(proj, data, proj / "in.sarif"))
    assert code == 2
    assert "inside the project" in capsys.readouterr().err


def test_export_include_validation_rejects_unknown(tmp_path: Path, capsys: pytest.CaptureFixture):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    data.mkdir()
    _seed(data)
    code = export_main(_args(proj, data, tmp_path / "out.sarif", "--include", "bogus"))
    assert code == 2
    assert "unknown --include" in capsys.readouterr().err


def test_export_suppression_scope_matrix(tmp_path: Path):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    data.mkdir()
    _seed(data, suppressed_ci=True)
    output = tmp_path / "out.sarif"
    # ci-scope suppression исключает находку по умолчанию…
    assert export_main(_args(proj, data, output)) == 0
    assert _read(output)["runs"][0]["results"] == []
    # …и вытаскивается --include suppressed с level none (ADR-0024 §6).
    assert export_main(_args(proj, data, output, "--include", "suppressed")) == 0
    (result,) = _read(output)["runs"][0]["results"]
    assert result["level"] == "none"
    props = result["properties"]
    assert props["appsecgate_status"] == "SUPPRESSED"
    assert props["appsecgate_suppression_scope"] == "ci"


def test_export_local_suppressed_still_exported(tmp_path: Path):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    data.mkdir()
    _seed(data, suppressed_local=True)
    output = tmp_path / "out.sarif"
    assert export_main(_args(proj, data, output)) == 0
    (result,) = _read(output)["runs"][0]["results"]
    assert result["level"] == "error"
    assert result["properties"]["appsecgate_status"] == "SUPPRESSED"
    assert result["properties"]["appsecgate_suppression_scope"] == "local"


def test_export_deterministic_byte_identical(tmp_path: Path):
    proj = _project(tmp_path)
    data = tmp_path / "data"
    data.mkdir()
    _seed(data)
    first = tmp_path / "a.sarif"
    second = tmp_path / "b.sarif"
    assert export_main(_args(proj, data, first)) == 0
    assert export_main(_args(proj, data, second)) == 0
    assert first.read_bytes() == second.read_bytes()

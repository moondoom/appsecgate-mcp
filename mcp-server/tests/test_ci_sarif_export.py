"""Тесты `appsecgate-mcp ci --sarif-output` (ADR-0024 §2.1, MS-8b).

Покрывает: артефакт пишется на обоих исходах gate (block/pass), статусы
выводятся из gate-решений (persist=False), fail-closed exit 2 при ошибке
записи, валидация --include, excluded-by-default ci/global suppressions.
"""

from __future__ import annotations

import json
import subprocess

import pytest

from appsecgate_mcp.models.finding import Category
from appsecgate_mcp.normalization.fingerprint import FingerprintGenerator
from appsecgate_mcp.orchestration import ci as ci_module
from appsecgate_mcp.orchestration.shown_source import MasterFindingsError, ShownRecord
from appsecgate_mcp.scanners.base import BaseScanner, RawFinding
from appsecgate_mcp.scanners.registry import ScannerRegistry
from appsecgate_mcp.server.ci import ci_main


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)


class _FakeScanner(BaseScanner):
    name = "fake"

    def __init__(self, findings) -> None:
        super().__init__()
        self._findings = findings

    async def is_available(self) -> bool:
        return True

    async def scan(self, files, mode):
        return [rf for rf in self._findings if rf.file_path in files]


def _registry(findings) -> ScannerRegistry:
    registry = ScannerRegistry()
    registry.register(_FakeScanner(findings))
    return registry


def _rf(*, raw_severity: str = "low") -> RawFinding:
    return RawFinding(
        rule_id="r",
        raw_severity=raw_severity,
        file_path="b.py",
        scanner="fake",
        snippet="x = 1",
        category=Category.SAST,
    )


FP = FingerprintGenerator().generate_for("r", "b.py", "x = 1")


@pytest.fixture()
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init")
    _git(root, "config", "user.email", "t@t.t")
    _git(root, "config", "user.name", "t")
    (root / "base.txt").write_text("base\n")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "base")
    _git(root, "branch", "base")
    (root / "b.py").write_text("b = 1\n")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "add b.py")
    return root


@pytest.fixture()
def master(monkeypatch):
    def _install(records: list[ShownRecord] | None = None):
        monkeypatch.setattr(ci_module, "fetch_findings", lambda *a, **k: records or [])

    return _install


def _args(repo, out, *extra: str) -> list[str]:
    return [
        "--project",
        str(repo),
        "--base-ref",
        "base",
        "--master-url",
        "http://master.test",
        "--project-id",
        "p1",
        "--sarif-output",
        str(out),
        *extra,
    ]


def _results(path) -> list[dict]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    return doc["runs"][0]["results"]


def test_ci_sarif_written_on_block_outcome(repo, master, tmp_path):
    master()
    out = tmp_path / "out.sarif"
    code = ci_main(_args(repo, out), registry=_registry([_rf(raw_severity="high")]))
    assert code == 1  # блок не превращается в ошибку и не гасится
    (result,) = _results(out)
    assert result["level"] == "error"
    assert result["ruleId"] == "r"
    assert result["properties"]["appsecgate_status"] == "SHOWN"


def test_ci_sarif_written_on_pass_outcome(repo, master, tmp_path):
    master()
    out = tmp_path / "out.sarif"
    code = ci_main(_args(repo, out), registry=_registry([_rf(raw_severity="medium")]))
    assert code == 0
    (result,) = _results(out)
    assert result["level"] == "warning"


def test_ci_sarif_maps_master_statuses(repo, master, tmp_path):
    master(
        records=[
            ShownRecord(fingerprint=FP, verified_status="fixed"),
        ]
    )
    out = tmp_path / "out.sarif"
    code = ci_main(_args(repo, out), registry=_registry([_rf(raw_severity="medium")]))
    assert code == 0
    assert _results(out) == []  # FIXED по умолчанию исключён (ADR-0024 §6)
    code = ci_main(
        _args(repo, out, "--include", "fixed"), registry=_registry([_rf(raw_severity="medium")])
    )
    assert code == 0
    (result,) = _results(out)
    assert result["level"] == "none"
    assert result["properties"]["appsecgate_status"] == "FIXED"


def test_ci_sarif_unwritable_output_fail_closed(repo, master, tmp_path, capsys):
    master()
    out_dir = tmp_path / "adir"
    out_dir.mkdir()
    code = ci_main(_args(repo, out_dir), registry=_registry([_rf(raw_severity="medium")]))
    assert code == 2  # fail-closed: запрошенный артефакт не произведён
    assert "sarif export failed" in capsys.readouterr().err


def test_ci_sarif_include_validation(repo, master, tmp_path, capsys):
    master()
    code = ci_main(
        _args(repo, tmp_path / "out.sarif", "--include", "bogus"),
        registry=_registry([_rf(raw_severity="medium")]),
    )
    err = capsys.readouterr().err
    assert code == 2
    assert "sarif export failed" in err
    assert "unknown --include" in err


def test_ci_sarif_output_inside_project_rejected(repo, master, tmp_path, capsys):
    master()
    code = ci_main(_args(repo, repo / "in.sarif"), registry=_registry([_rf(raw_severity="medium")]))
    assert code == 2
    assert "inside the project" in capsys.readouterr().err


def test_ci_sarif_suppressed_ci_scope_excluded(repo, master, tmp_path):
    master(records=[ShownRecord(fingerprint=FP, suppression_scope="ci")])
    out = tmp_path / "out.sarif"
    code = ci_main(_args(repo, out), registry=_registry([_rf(raw_severity="medium")]))
    assert code == 0
    assert _results(out) == []
    code = ci_main(
        _args(repo, out, "--include", "suppressed"),
        registry=_registry([_rf(raw_severity="medium")]),
    )
    assert code == 0
    (result,) = _results(out)
    assert result["level"] == "none"
    assert result["properties"]["appsecgate_status"] == "SUPPRESSED"


def test_ci_sarif_no_export_on_infra_error(repo, tmp_path, monkeypatch):
    out = tmp_path / "out.sarif"

    def _boom(*args, **kwargs):
        raise MasterFindingsError("GET /v1/findings: HTTP 500")

    monkeypatch.setattr(ci_module, "fetch_findings", _boom)
    code = ci_main(_args(repo, out), registry=_registry([_rf()]))
    assert code == 2
    assert not out.exists()

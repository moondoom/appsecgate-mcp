"""Изоляция negative-merge для SARIF-импорта (ADR-0021 §4).

- re-import реконсилирует только находки своего ``sarif:<name>``;
- native-скан (semgrep/gitleaks/...) не трогает находки ``sarif:*`` —
  их жизненным циклом управляет только re-import.
"""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

from appsecgate_mcp.config.models import Config
from appsecgate_mcp.importer.cli import _init_stores, import_main
from appsecgate_mcp.models.finding import Category
from appsecgate_mcp.orchestration.coordinator import ScanCoordinator
from appsecgate_mcp.scanners.base import RawFinding
from appsecgate_mcp.scanners.registry import ScannerRegistry

FIXTURES = Path(__file__).parent / "fixtures" / "sarif"


def _project(tmp_path: Path) -> Path:
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "app.py").write_text("x = 1\nassert x > 0\n", encoding="utf-8")
    (proj / "src" / "runner.py").write_text("import subprocess\n", encoding="utf-8")
    return proj


def _rows(data: Path) -> dict[str, dict]:
    db = sqlite3.connect(f"file:{data}/shown_findings.db?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    rows = {r["rule_id"]: dict(r) for r in db.execute("SELECT * FROM shown_findings")}
    db.close()
    return rows


class _FakeNativeScanner:
    """Минимальный native-сканер (semgrep-like) для coordinator.scan."""

    name = "semgrep"

    def __init__(self, findings):
        self._findings = findings
        self.warnings: list[str] = []

    async def is_available(self) -> bool:
        return True

    async def scan(self, files, mode):
        return list(self._findings)


def _native_finding(rule_id: str, file_path: str) -> RawFinding:
    return RawFinding(
        rule_id=rule_id,
        raw_severity="high",
        file_path=file_path,
        scanner="semgrep",
        snippet="x = 1",
        category=Category.SAST,
    )


def _native_scan(proj: Path, data: Path, findings: list[RawFinding]) -> None:
    """Native scan (mode=project) поверх тех же stores, что использует import."""
    db, shown, suppression, remote, context, _projects = _init_stores(
        data / "shown_findings.db", "p1"
    )

    async def _go() -> None:
        registry = ScannerRegistry()
        registry.register(_FakeNativeScanner(findings))
        coordinator = ScanCoordinator(
            Config(),
            registry,
            suppression_store=suppression,
            remote_suppression_store=remote,
            shown_store=shown,
            context_store=context,
            project_root=str(proj),
            project_id="p1",
        )
        await coordinator.scan(["src/app.py"], mode="project")

    asyncio.run(_go())
    db.close()


def _import_minimal(proj: Path, data: Path) -> None:
    code = import_main(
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
            "p1",
            str(FIXTURES / "minimal.sarif"),
        ]
    )
    assert code == 0


def test_import_does_not_reconcile_native_findings(tmp_path: Path):
    """Re-import реконсилирует только свой sarif:<name>; native-находки не трогает."""
    proj = _project(tmp_path)
    data = tmp_path / "data"
    _native_scan(proj, data, [_native_finding("native.rule", "src/app.py")])
    _import_minimal(proj, data)
    rows = _rows(data)
    assert rows["native.rule"]["status"] == "SHOWN"  # import его не реконсилил
    assert rows["B602"]["status"] == "SHOWN"


def test_native_scan_does_not_reconcile_sarif_findings(tmp_path: Path):
    """Native scan_project не трогает sarif:* находки (их циклом управляет re-import)."""
    proj = _project(tmp_path)
    data = tmp_path / "data"
    _import_minimal(proj, data)
    # Native scan находит свою находку, но не находки импорта: sarif:* не
    # должны уйти в POTENTIALLY_FIXED (ADR-0021 §4).
    _native_scan(proj, data, [_native_finding("native.rule", "src/app.py")])
    rows = _rows(data)
    assert rows["B602"]["status"] == "SHOWN"
    assert rows["native.rule"]["status"] == "SHOWN"
    # Контроль: native negative-merge работает — исчезнувшая native-находка
    # помечается POTENTIALLY_FIXED, sarif:* по-прежнему нет.
    _native_scan(proj, data, [])
    rows = _rows(data)
    assert rows["native.rule"]["status"] == "POTENTIALLY_FIXED"
    assert rows["B602"]["status"] == "SHOWN"

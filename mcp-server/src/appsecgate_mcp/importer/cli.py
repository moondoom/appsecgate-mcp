"""CLI-подкоманда `appsecgate-mcp import` (ADR-0021).

Запускается НА ХОСТЕ против data-dir проекта, как `sync`: без сети, без LLM,
без записи в файлы проекта (инварианты №1–№3 не затрагиваются). Не MCP-тул:
единственная точка входа — эта команда (ADR-0021 §7).

Находки каждого SARIF run проходят стандартный pipeline ScanCoordinator
(fingerprint, dedup, suppression-фильтры, shown journal, negative-merge),
поэтому gate/agent/sync видят их как находки сканера `sarif:<name>`.

Exit code: 0 = импорт выполнен (возможны skip с причинами),
2 = битый файл/инфраструктурная ошибка (без записи в БД).
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path

from appsecgate_mcp.config.loader import ConfigLoader
from appsecgate_mcp.importer.sarif import (
    RunMapping,
    SarifParseError,
    load_sarif,
    map_run,
    scanner_names,
)
from appsecgate_mcp.logging_setup import configure_logging
from appsecgate_mcp.models.finding import Category, ScanResult
from appsecgate_mcp.orchestration.coordinator import ScanCoordinator
from appsecgate_mcp.scanners.base import BaseScanner, RawFinding
from appsecgate_mcp.scanners.registry import ScannerRegistry
from appsecgate_mcp.server.project_identity import _resolve_project_identity
from appsecgate_mcp.storage.db import Database
from appsecgate_mcp.storage.migrations import ensure_schema_version
from appsecgate_mcp.storage.stores import (
    FindingContextStore,
    FindingIdentityStore,
    ProjectsStore,
    RemoteSuppressionStore,
    ShownFindingsStore,
    SuppressionStore,
)

logger = logging.getLogger(__name__)


class _SarifImportScanner(BaseScanner):
    """Псевдо-сканер: возвращает находки, разобранные из SARIF (без subprocess).

    Нужен, чтобы импорт прошёл через ScanCoordinator без изменений pipeline
    (ADR-0021 §2: «flow through the existing pipeline unchanged»).
    """

    def __init__(self, name: str, findings: list[RawFinding], *, project_path: str) -> None:
        super().__init__(project_path=project_path)
        self.name = name
        self._findings = findings

    async def is_available(self) -> bool:
        return True

    async def scan(self, files: list[str], mode: str) -> list[RawFinding]:
        return list(self._findings)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="appsecgate-mcp import",
        description="Импорт SARIF-отчёта внешнего сканера в findings funnel (ADR-0021)",
    )
    parser.add_argument("report", help="Путь к SARIF-файлу")
    parser.add_argument(
        "--format",
        required=True,
        choices=["sarif"],
        help="Формат отчёта (v1 — только sarif)",
    )
    parser.add_argument(
        "--scanner",
        required=True,
        help="Имя источника; находки записываются как сканер sarif:<name>",
    )
    parser.add_argument(
        "--category",
        default=Category.SAST.value,
        choices=[c.value for c in Category],
        help="Категория импортируемых находок (по умолчанию sast)",
    )
    parser.add_argument(
        "--project",
        default=os.environ.get("APPSECGATE_PROJECT_PATH") or os.getcwd(),
        help="Корень проекта (нормализация путей, git-контекст, конфиг)",
    )
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("APPSECGATE_DATA_DIR")
        or os.environ.get("APPSECGATE_MCP_HOME")
        or str(Path.home() / ".appsecgate-mcp"),
        help="Каталог локальных БД (shown_findings.db)",
    )
    parser.add_argument("--project-id", default=None, help="Явный project_id (T9)")
    parser.add_argument("--project-alias", default=None, help="Явный alias проекта (T9)")
    parser.add_argument(
        "--log-level",
        default=os.environ.get("APPSECGATE_LOG_LEVEL", "INFO"),
        help="Уровень логирования. По умолчанию INFO.",
    )
    parser.add_argument(
        "--log-file",
        default=os.environ.get("APPSECGATE_LOG_FILE"),
        help="Файл лога с ротацией. Без него логи пишутся только в stderr.",
    )
    return parser


def _init_stores(db_path: Path, project_id: str):
    """Создаёт БД и store'ы, необходимые pipeline (минимум SessionState._init_storage).

    ``ensure_schema_version`` обязателен: без него БД, созданная импортом,
    при первом открытии serve-сессией была бы дропнута как legacy
    (schema_version mismatch, ADR-0005 §2.7).
    """
    db = Database(db_path)
    db.connect()
    ensure_schema_version(db)
    FindingIdentityStore(db).init_schema()
    shown = ShownFindingsStore(db, project_id)
    shown.init_schema()
    suppression = SuppressionStore(db, project_id)
    suppression.init_schema()
    remote = RemoteSuppressionStore(db, project_id)
    remote.init_schema()
    context = FindingContextStore(db)
    context.init_schema()
    projects = ProjectsStore(db)
    projects.init_schema()
    return db, shown, suppression, remote, context, projects


async def _import_run(
    coordinator: ScanCoordinator, mapping: RunMapping, scanner: str
) -> ScanResult:
    """Прогоняет один SARIF run через стандартный scan-pipeline (mode=project)."""
    registry = ScannerRegistry()
    registry.register(
        _SarifImportScanner(scanner, mapping.findings, project_path=str(coordinator.project_root))
    )
    coordinator.registry = registry
    scope_files = sorted({f.file_path for f in mapping.findings})
    return await coordinator.scan(scope_files, mode="project", negative_scanner=scanner)


async def _import_async(args: argparse.Namespace) -> int:
    report_path = Path(args.report)
    try:
        report = load_sarif(report_path)
    except SarifParseError as exc:
        print(f"appsecgate import: error: {exc}", file=sys.stderr)
        return 2

    project = Path(args.project).resolve()
    if not project.is_dir():
        print(f"appsecgate import: error: project not found: {project}", file=sys.stderr)
        return 2
    explicit_id = (args.project_id or "").strip() or None
    explicit_alias = (args.project_alias or "").strip() or None
    project_id, project_alias = _resolve_project_identity(
        str(project), explicit_id=explicit_id, explicit_alias=explicit_alias
    )

    data_dir = Path(args.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    db, shown, suppression, remote, context, projects = _init_stores(
        data_dir / "shown_findings.db", project_id
    )
    try:
        await projects.upsert(project_id, project_alias or "", str(project))
        config = ConfigLoader().load(project, project_id=project_id)
        config.data_dir = str(data_dir)
        category = Category(args.category)
        coordinator = ScanCoordinator(
            config,
            ScannerRegistry(),
            suppression_store=suppression,
            remote_suppression_store=remote,
            shown_store=shown,
            identity_store=FindingIdentityStore(db),
            context_store=context,
            project_root=str(project),
            project_id=project_id,
        )

        names = scanner_names(report, args.scanner)
        lines = [
            f"appsecgate import: file={report_path} sha256={report.sha256[:12]}… "
            f"runs={len(report.runs)} project_id={project_id}"
        ]
        total_imported = 0
        skip_counts: dict[str, int] = {}
        for run, name in zip(report.runs, names, strict=True):
            mapping = map_run(
                run,
                scanner=name,
                category=category,
                severity_map=config.import_.severity_map,
                project_root=project,
            )
            for skip in mapping.skips:
                skip_counts[skip.reason] = skip_counts.get(skip.reason, 0) + 1
            result = await _import_run(coordinator, mapping, name)
            total_imported += len(result.findings)
            counts = result.reconcile.counts if result.reconcile else {}
            tool = run.driver_name or "?"
            version = f" {run.driver_version}" if run.driver_version else ""
            skips = sum(1 for s in mapping.skips)
            lines.append(
                f"  run {run.index} scanner={name} tool={tool}{version}: "
                f"results={len(run.results)} imported={len(result.findings)} skipped={skips} "
                f"new={counts.get('new', 0)} reaffirmed={counts.get('reaffirmed', 0)} "
                f"potentially_fixed={counts.get('potentially_fixed', 0)} "
                f"suppressed={counts.get('suppressed', 0)}"
            )
            for warning in result.meta.warnings:
                lines.append(f"  warning: {warning}")
        skip_summary = (
            " (" + ", ".join(f"{k}={v}" for k, v in sorted(skip_counts.items())) + ")"
            if skip_counts
            else ""
        )
        lines.append(
            f"appsecgate import: total imported={total_imported} skipped={sum(skip_counts.values())}{skip_summary}"
        )
        print("\n".join(lines))
        return 0
    finally:
        db.close()


def import_main(argv: list[str] | None = None) -> int:
    """Точка входа: `appsecgate-mcp import --format sarif --scanner <name> report.sarif`."""
    args = _build_parser().parse_args(argv)
    configure_logging(args.log_level, args.log_file)
    logger.info("import start report=%s scanner=%s", args.report, args.scanner)
    return asyncio.run(_import_async(args))

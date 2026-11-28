"""CLI-подкоманда `appsecgate-mcp export` (ADR-0024 §2.2, MS-8b).

One-shot экспорт локального состояния в SARIF 2.1.0. Запускается НА ХОСТЕ
против data-dir проекта: скан не стартует, scanner-бинарники не вызываются,
сети/LLM нет (G2, инварианты №1–№3). Не MCP-тул; единственная точка входа —
эта команда (плюс флаг `ci --sarif-output`, см. `server/ci.py`).

Exit code: 0 = артефакт записан, 2 = пустое состояние / битый путь / ошибка записи.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path

from appsecgate_mcp.exporter.collect import collect_export_findings
from appsecgate_mcp.exporter.sarif import (
    INCLUDE_VALUES,
    build_sarif,
    dump_sarif,
    parse_include,
    validate_output_path,
)
from appsecgate_mcp.logging_setup import configure_logging
from appsecgate_mcp.server.project_identity import _resolve_project_identity
from appsecgate_mcp.storage.db import Database
from appsecgate_mcp.storage.migrations import ensure_schema_version
from appsecgate_mcp.storage.stores import (
    FindingContextStore,
    FindingIdentityStore,
    RemoteSuppressionStore,
    ShownFindingsStore,
    SuppressionStore,
)

logger = logging.getLogger(__name__)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="appsecgate-mcp export",
        description="Экспорт локального состояния находок в SARIF 2.1.0 (ADR-0024)",
    )
    parser.add_argument(
        "--format",
        required=True,
        choices=["sarif"],
        help="Формат артефакта (v1 — только sarif)",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Путь артефакта; обязан лежать ВНЕ проекта (G6)",
    )
    parser.add_argument(
        "--project",
        default=os.environ.get("APPSECGATE_PROJECT_PATH") or os.getcwd(),
        help="Корень проекта (идентичность, config)",
    )
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("APPSECGATE_DATA_DIR")
        or os.environ.get("APPSECGATE_MCP_HOME")
        or str(Path("~").expanduser() / ".appsecgate-mcp"),
        help="Каталог локальных БД (shown_findings.db)",
    )
    parser.add_argument("--project-id", default=None, help="Явный project_id (T9)")
    parser.add_argument("--project-alias", default=None, help="Явный alias проекта (T9)")
    parser.add_argument(
        "--include",
        default=None,
        help=(
            "Дополнительно экспортировать состояния (comma-list, ADR-0024 §6): "
            f"{', '.join(INCLUDE_VALUES)}"
        ),
    )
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
    """Открывает/создаёт БД и таблицы, необходимые сбору (как importer._init_stores)."""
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
    return db


async def _export_async(args: argparse.Namespace) -> int:
    project = Path(args.project).resolve()
    if not project.is_dir():
        print(f"appsecgate export: error: project not found: {project}", file=sys.stderr)
        return 2
    try:
        include = parse_include(args.include)
    except ValueError as exc:
        print(f"appsecgate export: error: {exc}", file=sys.stderr)
        return 2
    try:
        output = validate_output_path(str(project), args.output)
    except ValueError as exc:
        print(f"appsecgate export: error: {exc}", file=sys.stderr)
        return 2

    explicit_id = (args.project_id or "").strip() or None
    explicit_alias = (args.project_alias or "").strip() or None
    project_id, _ = _resolve_project_identity(
        str(project), explicit_id=explicit_id, explicit_alias=explicit_alias
    )

    db = _init_stores(Path(args.data_dir) / "shown_findings.db", project_id)
    try:
        findings = await collect_export_findings(db, project_id)
    finally:
        db.close()
    if not findings:
        print(
            "appsecgate export: error: local state is empty (no prior scan); run a scan first",
            file=sys.stderr,
        )
        return 2

    document = build_sarif(findings, include=include)
    text = dump_sarif(document)
    try:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    except OSError as exc:
        print(f"appsecgate export: error: cannot write artifact: {exc}", file=sys.stderr)
        return 2
    results = len(document["runs"][0]["results"])
    print(f"appsecgate export: file={output} results={results} project_id={project_id}")
    return 0


def export_main(argv: list[str] | None = None) -> int:
    """Точка входа: `appsecgate-mcp export --format sarif --output <path>`."""
    args = _build_parser().parse_args(argv)
    configure_logging(args.log_level, args.log_file)
    logger.info("export start project=%s output=%s", args.project, args.output)
    return asyncio.run(_export_async(args))

"""CLI-подкоманда `appsecgate-mcp ci` (Фаза 2, ADR-0004 MS-6).

Запускает CI-оценку diff проекта против base-ветки и печатает результат:
text — человекочитаемая сводка, ndjson — построчный JSON для пайплайнов.
«Показанное» CI всегда тянет с master (`GET /v1/findings`); без master
(или при его недоступности) — exit 2 (fail-closed).
Exit code: 0 = pass, 1 = blocked, 2 = инфраструктурная ошибка.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from pathlib import Path

from appsecgate_mcp.logging_setup import configure_logging
from appsecgate_mcp.models.finding import Finding, ScanResult
from appsecgate_mcp.orchestration.ci import CiResult, run_ci
from appsecgate_mcp.orchestration.gate import GateDecision, GateSummary

logger = logging.getLogger(__name__)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="appsecgate-mcp ci",
        description="CI-оценка diff по gates (Фаза 2, ADR-0004 MS-6)",
    )
    parser.add_argument(
        "--project",
        default=os.environ.get("APPSECGATE_PROJECT_PATH")
        or os.environ.get("APPSECGATE_WORKSPACE")
        or ".",
        help="Корень проекта для сканирования",
    )
    parser.add_argument(
        "--base-ref",
        default=None,
        help=(
            "Базовая ветка для diff (`git diff <ref>...HEAD`). "
            "По умолчанию gates.ci.diff_base_ref (origin/main)."
        ),
    )
    parser.add_argument(
        "--master-url",
        default=os.environ.get("APPSECGATE_MASTER_URL"),
        help="Базовый URL master; обязателен (или APPSECGATE_MASTER_URL)",
    )
    parser.add_argument(
        "--api-key",
        default=os.environ.get("APPSECGATE_MASTER_API_KEY"),
        help="API-ключ проекта (Authorization: Bearer; APPSECGATE_MASTER_API_KEY)",
    )
    parser.add_argument(
        "--project-id",
        default=os.environ.get("APPSECGATE_PROJECT_ID"),
        help="ID проекта на master; обязателен (или APPSECGATE_PROJECT_ID)",
    )
    parser.add_argument(
        "--master-timeout",
        type=float,
        default=30,
        help="Таймаут запроса к master, секунд",
    )
    parser.add_argument(
        "--format",
        choices=["text", "ndjson"],
        default="text",
        help="text — сводка; ndjson — построчный JSON для пайплайнов",
    )
    parser.add_argument(
        "--sarif-output",
        default=None,
        help=(
            "Путь SARIF 2.1.0 артефакта (ADR-0024 §2.1): пишется после скана "
            "на обоих исходах gate; обязан лежать вне проекта"
        ),
    )
    parser.add_argument(
        "--include",
        default=None,
        help=(
            "Дополнительные состояния для SARIF "
            "(comma-list: suppressed,fixed,wont_fix,risk_accepted)"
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


def _decisions_index(summary: GateSummary) -> dict[str, GateDecision]:
    return {
        d.fingerprint: d
        for d in (*summary.blocked, *summary.warned, *summary.informed, *summary.skipped)
    }


def _findings_index(result: ScanResult) -> dict[str, Finding]:
    return {f.fingerprint: f for f in result.findings}


def _format_text(result: CiResult) -> str:
    if result.error:
        return f"appsecgate ci: error: {result.error}"
    assert result.summary is not None and result.result is not None
    summary = result.summary
    meta = result.result.meta
    lines = [
        "appsecgate ci: "
        f"scanned={len(meta.scanned_files)} scanners={','.join(meta.scanners_ran) or '-'}"
    ]
    for warning in result.warnings:
        lines.append(f"warning: {warning}")
    lines.append(
        f"total={summary.total} blocked={summary.block_count} "
        f"warned={len(summary.warned)} info={len(summary.informed)} "
        f"skipped={summary.skip_count}"
    )
    by_fp = _findings_index(result.result)
    for decision in summary.blocked:
        finding = by_fp.get(decision.fingerprint)
        if finding is not None:
            loc = f"{finding.file_path}:{finding.line_start}"
            lines.append(
                f"BLOCK [{decision.reason}] {finding.severity.value} {finding.rule_id} {loc}"
            )
        else:
            lines.append(f"BLOCK [{decision.reason}] ({decision.fingerprint})")
    lines.append("result: blocked" if summary.should_fail else "result: pass")
    return "\n".join(lines)


def _finding_json(finding: Finding, decision: GateDecision | None) -> dict:
    return {
        "type": "finding",
        "fp": finding.fingerprint,
        "rule_id": finding.rule_id,
        "file": finding.file_path,
        "line_start": finding.line_start,
        "line_end": finding.line_end,
        "severity": finding.severity.value,
        "scanner": finding.scanner,
        "category": finding.category.value,
        "decision": decision.action if decision else "info",
        "reason": decision.reason if decision else "ci_info",
    }


def _format_ndjson(result: CiResult) -> str:
    if result.error:
        return json.dumps({"type": "error", "error": result.error}, ensure_ascii=False)
    assert result.summary is not None and result.result is not None
    summary = result.summary
    meta = result.result.meta
    header = {
        "type": "summary",
        "mode": "ci",
        "total": summary.total,
        "blocked": summary.block_count,
        "warned": len(summary.warned),
        "info": len(summary.informed),
        "skipped": summary.skip_count,
        "by_reason": summary.by_reason,
        "should_fail": summary.should_fail,
        "scanned_files": meta.scanned_files,
        "scanners_ran": meta.scanners_ran,
        "warnings": result.warnings,
    }
    lines = [json.dumps(header, ensure_ascii=False)]
    decisions = _decisions_index(summary)
    for finding in result.result.findings:
        lines.append(
            json.dumps(
                _finding_json(finding, decisions.get(finding.fingerprint)), ensure_ascii=False
            )
        )
    return "\n".join(lines)


def _status_from_decision(decision: GateDecision | None) -> str:
    """Статус lifecycle для SARIF из gate-решения (ADR-0024 §2.1 clarification).

    CI сканирует с ``persist=False``: persisted-чтения локальной БД нет,
    статус выводится из решения гейта по состоянию master (ADR-0004 §6).
    """
    if decision is None:
        return "SHOWN"
    mapping = {
        "unconfirmed_fix": "POTENTIALLY_FIXED",
        "unconfirmed_fix_critical": "POTENTIALLY_FIXED",
        "fixed": "FIXED",
        "suppressed": "SUPPRESSED",
        "wont_fix": "WONT_FIX",
        "wont_fix_other_branch": "WONT_FIX",
        "reopened": "REOPENED",
        "risk_accepted": "RISK_ACCEPTED",
    }
    return mapping.get(decision.reason, "SHOWN")


def _write_sarif(args: argparse.Namespace, result: CiResult) -> str | None:
    """Пишет SARIF-артефакт из результата скана; возвращает текст ошибки или None."""
    from appsecgate_mcp.exporter.sarif import (
        ExportFinding,
        build_sarif,
        dump_sarif,
        parse_include,
        validate_output_path,
    )

    try:
        include = parse_include(args.include)
        output = validate_output_path(args.project, args.sarif_output)
    except ValueError as exc:
        return str(exc)
    assert result.result is not None and result.summary is not None
    decisions = _decisions_index(result.summary)
    findings = [
        ExportFinding(
            fingerprint=f.fingerprint,
            rule_id=f.rule_id,
            severity=f.severity.value,
            file_path=f.file_path,
            line_start=f.line_start,
            line_end=f.line_end,
            message=f.message,
            snippet=f.snippet,
            scanner=f.scanner,
            category=f.category.value,
            status=_status_from_decision(decisions.get(f.fingerprint)),
        )
        for f in result.result.findings
    ]
    text = dump_sarif(build_sarif(findings, include=include))
    try:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    except OSError as exc:
        return f"cannot write artifact: {exc}"
    return None


def ci_main(argv: list[str], *, registry=None) -> int:
    """Точка входа `appsecgate-mcp ci <args>`; возвращает exit code.

    ``registry`` — инъекция реестра сканеров (тесты); None — из конфига.
    """
    args = _build_parser().parse_args(argv)
    configure_logging(args.log_level, args.log_file)
    logger.info("ci start project=%s", args.project)
    key_arg = args.api_key or ""

    result = asyncio.run(
        run_ci(
            project_path=args.project,
            base_ref=args.base_ref,
            master_url=args.master_url,
            master_api_key=key_arg,
            project_id=args.project_id,
            master_timeout=args.master_timeout,
            registry=registry,
        )
    )

    if args.format == "ndjson":
        sys.stdout.write(_format_ndjson(result) + "\n")
    else:
        sys.stdout.write(_format_text(result) + "\n")
    logger.info("ci done exit=%s", result.exit_code)

    # ADR-0024 §2.1: артефакт после скана на обоих исходах gate; ошибка
    # экспорта fail-closed → exit 2 (ни один block не превращается в pass).
    if args.sarif_output and result.error is None:
        export_error = _write_sarif(args, result)
        if export_error is not None:
            sys.stderr.write(f"appsecgate ci: sarif export failed: {export_error}\n")
            return 2
    return result.exit_code

"""Парсинг SARIF 2.1.0 и маппинг результатов в RawFinding (ADR-0021 §3–§5).

Импортёр никогда не выдумывает данные: отсутствующие поля остаются
отсутствующими (`line_start=1` для file-level находок — явное правило ADR).
`partialFingerprints` и sha256 файла — high-entropy токены: redactor
маскирует их до записи в БД (инвариант №4), поэтому идентичностью не
являются и в metadata не сохраняются (см. `_provenance`).
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from appsecgate_mcp.models.finding import SARIF_SCANNER_PREFIX, Category
from appsecgate_mcp.scanners.base import RawFinding

# SARIF 2.1.0 §3.27.10: default level результата — "warning".
_DEFAULT_LEVEL = "warning"

SKIP_NO_RULE = "no_rule"
SKIP_NO_LOCATION = "no_location"
SKIP_PATH_OUTSIDE_ROOT = "path_outside_root"


class SarifParseError(Exception):
    """Файл не является валидным SARIF (битый JSON/структура) → exit 2, без записи."""


@dataclass
class SarifRule:
    """Правило из tool.driver.rules[]: дефолтный level и описание (rule doc)."""

    rule_id: str
    default_level: str | None = None
    description: str = ""


@dataclass
class SarifRun:
    """Один run SARIF-файла (multi-run файлы импортируются по одному скану на run)."""

    index: int
    driver_name: str | None
    driver_version: str | None
    rules: dict[str, SarifRule] = field(default_factory=dict)
    results: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class SarifReport:
    """Разобранный SARIF-файл: sha256 для provenance + список runs."""

    sha256: str
    runs: list[SarifRun]


@dataclass
class Skip:
    """Отклонённый результат с причиной (partial import явный, ADR-0021 §5)."""

    reason: str
    rule_id: str
    uri: str


@dataclass
class RunMapping:
    """Итог маппинга одного run: находки + учёт отклонённых."""

    findings: list[RawFinding]
    skips: list[Skip]


def load_sarif(path: str | Path) -> SarifReport:
    """Читает и валидирует SARIF-файл. Ошибки структуры — SarifParseError."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise SarifParseError(f"cannot read SARIF file: {exc}") from exc
    sha256 = hashlib.sha256(raw).hexdigest()
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SarifParseError(f"invalid JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise SarifParseError("not a SARIF document: top-level 'runs' array is missing")
    runs: list[SarifRun] = []
    for index, raw_run in enumerate(data["runs"]):
        if not isinstance(raw_run, dict):
            raise SarifParseError(f"runs[{index}] is not an object")
        driver = raw_run.get("tool", {}).get("driver", {})
        if not isinstance(driver, dict):
            raise SarifParseError(f"runs[{index}].tool.driver is not an object")
        rules = _parse_rules(driver.get("rules"))
        results = raw_run.get("results") or []
        if not isinstance(results, list):
            raise SarifParseError(f"runs[{index}].results is not an array")
        runs.append(
            SarifRun(
                index=index,
                driver_name=driver.get("name") or None,
                driver_version=driver.get("version") or None,
                rules=rules,
                results=[r for r in results if isinstance(r, dict)],
            )
        )
    if not runs:
        raise SarifParseError("SARIF document has zero runs")
    return SarifReport(sha256=sha256, runs=runs)


def _parse_rules(raw_rules: Any) -> dict[str, SarifRule]:
    """Разбирает tool.driver.rules[]; правила без id пропускаются."""
    rules: dict[str, SarifRule] = {}
    if not isinstance(raw_rules, list):
        return rules
    for raw in raw_rules:
        if not isinstance(raw, dict) or not raw.get("id"):
            continue
        level = raw.get("defaultConfiguration", {}).get("level")
        description = raw.get("shortDescription", {}).get("text", "")
        rules[raw["id"]] = SarifRule(
            rule_id=raw["id"],
            default_level=level if isinstance(level, str) else None,
            description=description if isinstance(description, str) else "",
        )
    return rules


def scanner_names(report: SarifReport, base_name: str) -> list[str]:
    """Имена сканеров по runs (ADR-0021 §9.3).

    Один run — ``sarif:<base>``. Multi-run: run с уникальным driver.name в
    файле — ``sarif:<driver.name>``; иначе (дубликаты, нет имени) —
    ``sarif:<base>:<run_index>`` (индекс различает).
    """
    if len(report.runs) == 1:
        return [f"{SARIF_SCANNER_PREFIX}{base_name}"]
    name_counts: dict[str, int] = {}
    for run in report.runs:
        if run.driver_name:
            name_counts[run.driver_name] = name_counts.get(run.driver_name, 0) + 1
    names: list[str] = []
    for run in report.runs:
        if run.driver_name and name_counts[run.driver_name] == 1:
            names.append(f"{SARIF_SCANNER_PREFIX}{run.driver_name}")
        else:
            names.append(f"{SARIF_SCANNER_PREFIX}{base_name}:{run.index}")
    return names


def map_run(
    run: SarifRun,
    *,
    scanner: str,
    category: Category,
    severity_map: dict[str, str],
    project_root: Path,
) -> RunMapping:
    """Маппит результаты run в RawFinding; отклонённые — в skips с причинами."""
    findings: list[RawFinding] = []
    skips: list[Skip] = []
    for result in run.results:
        rule_id = result.get("ruleId") or ""
        if not rule_id:
            skips.append(Skip(SKIP_NO_RULE, rule_id="", uri=_result_uri(result)))
            continue
        location = _first_location(result)
        if location is None:
            skips.append(Skip(SKIP_NO_LOCATION, rule_id=rule_id, uri=_result_uri(result)))
            continue
        uri, region = location
        rel_path = _normalize_uri(uri, project_root)
        if rel_path is None:
            skips.append(Skip(SKIP_PATH_OUTSIDE_ROOT, rule_id=rule_id, uri=uri))
            continue
        rule = run.rules.get(rule_id)
        level = result.get("level") or (rule.default_level if rule else None) or _DEFAULT_LEVEL
        severity = severity_map.get(str(level).strip().lower(), "info")
        line_start = _positive_int(region.get("startLine"), default=1)
        line_end = _positive_int(region.get("endLine"), default=line_start)
        snippet = region.get("snippet", {}).get("text") or ""
        message = result.get("message", {}).get("text") or ""
        findings.append(
            RawFinding(
                rule_id=rule_id,
                raw_severity=severity,
                file_path=rel_path,
                scanner=scanner,
                line_start=line_start,
                line_end=line_end,
                message=message,
                snippet=snippet,
                category=category,
                metadata=_provenance(run, level),
                remediation=None,
            )
        )
    return RunMapping(findings=findings, skips=skips)


def _result_uri(result: dict[str, Any]) -> str:
    """uri первой локации для отчёта о skip (пустая строка, если её нет)."""
    location = _first_location(result)
    return location[0] if location else ""


def _first_location(result: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    """(uri, region) первой physicalLocation; None — если структуры нет."""
    locations = result.get("locations")
    if not isinstance(locations, list) or not locations:
        return None
    physical = locations[0].get("physicalLocation") if isinstance(locations[0], dict) else None
    if not isinstance(physical, dict):
        return None
    artifact = physical.get("artifactLocation", {})
    uri = artifact.get("uri") if isinstance(artifact, dict) else None
    if not uri or not isinstance(uri, str):
        return None
    region = physical.get("region")
    return uri, region if isinstance(region, dict) else {}


def _normalize_uri(uri: str, project_root: Path) -> str | None:
    """URI артефакта → project-relative POSIX-путь; вне корня → None (ADR-0021 §5)."""
    text = uri.strip()
    if text.lower().startswith("file:"):
        text = unquote(urlparse(text).path)
    else:
        text = unquote(text)
    if not text:
        return None
    candidate = Path(text)
    root = project_root.resolve()
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(root).as_posix()
        except (OSError, ValueError):
            return None
    resolved = (root / candidate).resolve()
    try:
        rel = resolved.relative_to(root)
    except ValueError:
        return None
    return os.path.normpath(rel.as_posix())


def _positive_int(value: Any, *, default: int) -> int:
    """Положительное int из SARIF-поля; отсутствующее/битое → default (line_start=1)."""
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return number if number >= 1 else default


def _provenance(run: SarifRun, level: str) -> dict[str, Any]:
    """Provenance импорта в metadata находки (ADR-0021 §6); identity не является.

    Только несекретные поля: ``file_sha256`` и ``partialFingerprints`` — это
    high-entropy токены, их маскирует redactor (инвариант №4), поэтому в БД
    они не пишутся. Полный sha256 файла и счётчики — в выводе CLI-команды;
    хранение correlation-ключей для future cross-scanner merge (P1/P2) —
    отдельное решение политики redaction (см. ADR-0018 follow-ups).
    """
    sarif_meta: dict[str, Any] = {
        "tool_name": run.driver_name,
        "tool_version": run.driver_version,
        "run_index": run.index,
        "level": level,
    }
    return {"sarif": sarif_meta}

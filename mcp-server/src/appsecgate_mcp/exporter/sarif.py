"""SARIF 2.1.0 serializer (ADR-0024, MS-8a) — чистая функция findings+state → SARIF dict.

Правила:
- stdlib json только; без новых зависимостей (G5);
- no-enrichment: сериализуются только сохранённые (уже redacted) поля,
  источник проекта не перечитывается (ADR-0024 §5);
- детерминизм: results отсортированы (ruleId, uri, startLine, fp), rules по id,
  нет time-varying полей; ``dump_sarif`` даёт байт-идентичный вывод (G4, §8).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

from appsecgate_mcp import __version__

SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"
)
INFORMATION_URI = "https://github.com/moondoom/appsecgate-mcp"
SARIF_VERSION = "2.1.0"
FINGERPRINT_KEY = "appsecgateFingerprint/v1"

# ADR-0024 §4: точное обратное отображение ADR-0021 §3. Фиксированная константа,
# не конфиг: у экспорта ровно одна исходная онтология — наша.
SEVERITY_TO_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "none",
}

SEVERITY_RANK: dict[str, int] = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

# Допустимые значения --include (ADR-0024 §6; risk_accepted — ADR-0025 §4.2).
INCLUDE_VALUES = ("suppressed", "fixed", "wont_fix", "risk_accepted")

STATUS_SUPPRESSED = "SUPPRESSED"
STATUS_FIXED = "FIXED"
STATUS_WONT_FIX = "WONT_FIX"
STATUS_RISK_ACCEPTED = "RISK_ACCEPTED"
_DEFAULT_STATUSES = {"SHOWN", "REOPENED", "POTENTIALLY_FIXED"}


def parse_include(value: str | None) -> frozenset[str]:
    """Разбирает ``--include=suppressed,fixed,wont_fix`` в множество; плохие значения — ValueError."""
    if not value:
        return frozenset()
    items = {item.strip().lower() for item in value.split(",") if item.strip()}
    unknown = sorted(items - set(INCLUDE_VALUES))
    if unknown:
        raise ValueError(
            f"unknown --include value(s): {', '.join(unknown)} "
            f"(allowed: {', '.join(INCLUDE_VALUES)})"
        )
    return frozenset(items)


def validate_output_path(project_root: str, output: str) -> str:
    """Проверяет, что путь артефакта НЕ внутри проекта (G6, инвариант №1).

    Возвращает нормализованный абсолютный путь; внутри проекта — ValueError.
    """
    project = Path(project_root).resolve()
    out = Path(output).resolve()
    try:
        out.relative_to(project)
    except ValueError:
        return str(out)
    raise ValueError(f"output path is inside the project: {out} (must be outside)")


class ExportFinding(BaseModel):
    """Одна запись для экспорта: находка + lifecycle/suppression-состояние (§4/§6).

    Поля ``message``/``snippet`` — уже redacted значения из хранилища; экспорт
    их не обогащает и не перечитывает источник (no-enrichment, §5).
    """

    fingerprint: str
    rule_id: str
    severity: str  # critical | high | medium | low | info (хранимое значение)
    file_path: str  # project-relative, forward slashes
    line_start: int = 1
    line_end: int = 1
    message: str = ""
    snippet: str = ""
    scanner: str  # включая sarif:<name> для импортированных (ADR-0021)
    category: str = ""
    status: str = "SHOWN"  # SHOWN | POTENTIALLY_FIXED | FIXED | REOPENED | SUPPRESSED | WONT_FIX | RISK_ACCEPTED
    suppression_scope: str | None = None  # local | ci | global
    suppression_reason: str | None = None
    suppression_expires_at: str | None = None
    wont_fix_reason: str | None = None


def _is_expired(expires_at: str | None) -> bool:
    """Истёк ли suppression (та же семантика, что у gate._is_expired, ADR-0006 §2.2)."""
    if not expires_at:
        return False
    try:
        parsed = datetime.fromisoformat(expires_at)
    except ValueError:
        return False
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed <= datetime.now(UTC)


def _effective(finding: ExportFinding) -> tuple[str, str | None]:
    """Эффективное состояние для §6-фильтра: (status, suppression_scope).

    Истёкший suppression откатывается к underlying-состоянию (§6): scope
    отбрасывается, статус SUPPRESSED откатывается в SHOWN.
    """
    scope = finding.suppression_scope
    if scope is not None and _is_expired(finding.suppression_expires_at):
        scope = None
        status = "SHOWN" if finding.status == STATUS_SUPPRESSED else finding.status
        return status, None
    return finding.status, scope


def _is_default_exported(status: str, scope: str | None) -> bool:
    """Политика по умолчанию ADR-0024 §6 (зеркало CI-гейта)."""
    if scope in ("ci", "global"):
        # Активный ci/global suppression закрывает находку независимо от
        # underlying-статуса (гейт-строка 7 ADR-0006 §2.3).
        return False
    if status in _DEFAULT_STATUSES:
        return True
    if status == STATUS_SUPPRESSED:
        # Local-scope suppression экспортируется (двойной контур: находка
        # открыта); неизвестный scope — нет (консервативно, зеркало гейта).
        return scope == "local"
    return False


def _include_key(status: str, scope: str | None) -> str | None:
    """Ключ --include, который вытаскивает запись в экспорт (None — не вытаскивается)."""
    if scope in ("ci", "global") or status == STATUS_SUPPRESSED:
        return "suppressed"
    if status == STATUS_FIXED:
        return "fixed"
    if status == STATUS_WONT_FIX:
        return "wont_fix"
    if status == STATUS_RISK_ACCEPTED:
        return "risk_accepted"
    return None


def _result(finding: ExportFinding, status: str, scope: str | None, *, forced: bool) -> dict:
    """Один SARIF result (§4). forced — запись вытащена --include: level=none (§6)."""
    region: dict = {"startLine": finding.line_start, "endLine": finding.line_end}
    if finding.snippet:
        region["snippet"] = {"text": finding.snippet}
    properties: dict = {
        "appsecgate_status": status,
        "appsecgate_fp": finding.fingerprint,
        "appsecgate_severity": finding.severity,
        "appsecgate_scanner": finding.scanner,
    }
    if scope is not None:
        properties["appsecgate_suppression_scope"] = scope
    if status == STATUS_SUPPRESSED and finding.suppression_reason:
        properties["appsecgate_suppress_reason"] = finding.suppression_reason
    if status == STATUS_WONT_FIX and finding.wont_fix_reason:
        properties["appsecgate_wont_fix_reason"] = finding.wont_fix_reason
    return {
        "ruleId": finding.rule_id,
        "level": "none" if forced else SEVERITY_TO_LEVEL[finding.severity],
        "message": {"text": finding.message or finding.rule_id},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.file_path},
                    "region": region,
                }
            }
        ],
        # §7: только appsecgateFingerprint/v1; content-hashes не вводим (P1/P2).
        "partialFingerprints": {FINGERPRINT_KEY: finding.fingerprint},
        "properties": properties,
    }


def _sort_key(finding: ExportFinding) -> tuple[str, str, int, str]:
    return (finding.rule_id, finding.file_path, finding.line_start, finding.fingerprint)


def _rules(exported: list[ExportFinding]) -> list[dict]:
    """Один rule на distinct rule_id (§3); level — от максимальной severity правила."""
    by_rule: dict[str, list[ExportFinding]] = {}
    for finding in exported:
        by_rule.setdefault(finding.rule_id, []).append(finding)
    rules = []
    for rule_id in sorted(by_rule):
        group = by_rule[rule_id]
        top = max(group, key=lambda f: SEVERITY_RANK[f.severity])
        first = sorted(group, key=_sort_key)[0]
        rules.append(
            {
                "id": rule_id,
                "shortDescription": {"text": rule_id},
                "defaultConfiguration": {"level": SEVERITY_TO_LEVEL[top.severity]},
                "properties": {
                    "appsecgate_scanner": first.scanner,
                    "appsecgate_category": first.category,
                },
            }
        )
    return rules


def build_sarif(findings: list[ExportFinding], *, include: frozenset[str] = frozenset()) -> dict:
    """Собирает SARIF 2.1.0 документ: один run = текущее folded-состояние edge (§3)."""
    results: list[dict] = []
    exported: list[ExportFinding] = []
    for finding in sorted(findings, key=_sort_key):
        status, scope = _effective(finding)
        if scope in ("ci", "global"):
            status = STATUS_SUPPRESSED  # активный remote suppression доминирует (§6)
        if _is_default_exported(status, scope):
            results.append(_result(finding, status, scope, forced=False))
            exported.append(finding)
            continue
        key = _include_key(status, scope)
        if key is not None and key in include:
            results.append(_result(finding, status, scope, forced=True))
            exported.append(finding)
    return {
        "$schema": SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AppSecGate",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": _rules(exported),
                    }
                },
                "results": results,
            }
        ],
    }


def dump_sarif(document: dict) -> str:
    """Детерминированная сериализация: байт-идентичный вывод для одного состояния (§8)."""
    return json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n"

"""Запросы отчёта scan_project поверх shown_findings (ADR-0005 §2.5, PR-C).

Вынесены из ``ShownFindingsStore`` отдельным модулем, чтобы класс оставался
в пределах лимита строк (AGENTS.md «File Size Limits»). Функции принимают
``db``/``project_id`` явно и работают с той же таблицей ``shown_findings``.
"""

from __future__ import annotations

from typing import Any

from appsecgate_mcp.models.finding import Category, Finding, Severity
from appsecgate_mcp.storage.stores._time import _now


async def get_statuses(db: Any, fingerprints: list[str]) -> dict[str, str]:
    """Пред-скан статусы находок (классификация new/reaffirmed/reopened)."""
    if not fingerprints:
        return {}
    placeholders = ",".join("?" * len(fingerprints))
    rows = await db.fetchall(
        f"SELECT fingerprint, status FROM shown_findings WHERE fingerprint IN ({placeholders})",
        fingerprints,
    )
    return {r["fingerprint"]: r["status"] for r in rows}


async def list_imported_findings(db: Any, project_id: str, scanner_prefix: str) -> list[Finding]:
    """Импортированные (``sarif:*``) находки проекта (ADR-0021 §2.1).

    Gate (`check_gate` scope=full) и инвентарь агента (`get_scan_findings`)
    объединяют их с результатами native-скана: импорт — host-side команда,
    в `last_results` сессии такие находки не попадают. Строки shown_findings
    не хранят snippet/line — они остаются дефолтными (импортёр не выдумывает
    данные); gate и инвентарь работают по fingerprint/severity/scanner/category.
    """
    rows = await db.fetchall(
        "SELECT fingerprint, rule_id, file_path, severity, scanner, category, status "
        "FROM shown_findings WHERE project_id = ? AND scanner LIKE ? "
        "ORDER BY fingerprint",
        (project_id, f"{scanner_prefix}%"),
    )
    return [
        Finding(
            fingerprint=row["fingerprint"],
            rule_id=row["rule_id"],
            severity=Severity(row["severity"]),
            file_path=row["file_path"],
            scanner=row["scanner"],
            category=Category(row["category"]),
        )
        for row in rows
    ]


async def list_active_findings(db: Any, project_id: str) -> list[Finding]:
    """Активные (не FIXED) находки проекта как Finding — для verdict (ADR-0011 §3).

    Статусы SHOWN/REOPENED/POTENTIALLY_FIXED/SUPPRESSED/WONT_FIX/RISK_ACCEPTED:
    решение по
    каждой принимает gate-матрица (ADR-0006 §2.3), включая double-contour
    local-suppression.
    """
    rows = await db.fetchall(
        "SELECT fingerprint, rule_id, file_path, severity, scanner, category, status "
        "FROM shown_findings WHERE project_id = ? AND status != 'FIXED' "
        "ORDER BY fingerprint",
        (project_id,),
    )
    return [
        Finding(
            fingerprint=row["fingerprint"],
            rule_id=row["rule_id"],
            severity=Severity(row["severity"]),
            file_path=row["file_path"],
            scanner=row["scanner"],
            category=Category(row["category"]),
        )
        for row in rows
    ]


async def mark_shown(db: Any, fingerprints: list[str]) -> None:
    """K3: находка реально попала в ответ агенту (ADR-0005 §2.3).

    Заполняет ``first_shown_at`` (COALESCE — только при первом показе),
    ``last_shown_at`` и инкрементирует ``show_count``.
    """
    if not fingerprints:
        return
    now = _now()
    placeholders = ",".join("?" * len(fingerprints))
    await db.execute(
        f"UPDATE shown_findings SET "
        f"first_shown_at = COALESCE(first_shown_at, ?), last_shown_at = ?, "
        f"show_count = show_count + 1 "
        f"WHERE fingerprint IN ({placeholders})",
        (now, now, *fingerprints),
    )


async def mark_scan_seen(
    db: Any, project_id: str, fingerprints: list[str], scan_run_id: str
) -> None:
    """Проставляет first/last_seen_scan_id находкам, увиденным в прогоне (ADR-0011 §4.2).

    ``first_seen_scan_id`` фиксируется один раз (COALESCE), ``last_seen_scan_id``
    обновляется каждым прогоном, который «увидел» находку.
    """
    if not fingerprints:
        return
    placeholders = ",".join("?" * len(fingerprints))
    await db.execute(
        "UPDATE shown_findings SET first_seen_scan_id = COALESCE(first_seen_scan_id, ?), "
        f"last_seen_scan_id = ? WHERE project_id = ? AND fingerprint IN ({placeholders})",
        (scan_run_id, scan_run_id, project_id, *fingerprints),
    )


async def list_potentially_fixed(
    db: Any,
    project_id: str,
    branch: str | None,
    *,
    limit: int = 25,
) -> tuple[list[str], int, bool]:
    """Актуальные POTENTIALLY_FIXED проекта/ветки (§2.5, К18).

    Возвращает ``(fingerprints, total, truncated)``: fingerprint'ы отсортированы
    ``severity desc → last_seen_at desc``; ``total`` — полное число находок;
    ``truncated`` — True при превышении ``limit``.
    """
    severity_order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
    case_sql = (
        "CASE severity "
        + " ".join("WHEN ? THEN ?" for _ in severity_order)
        + " END DESC, last_seen_at DESC"
    )
    severity_params: list[Any] = []
    for sev, rank in severity_order.items():
        severity_params.extend((sev, rank))

    where_sql = "WHERE project_id = ? AND status = 'POTENTIALLY_FIXED'"
    where_params: list[Any] = [project_id]
    if branch and branch != "<unknown>":
        where_sql += " AND last_seen_branch = ?"
        where_params.append(branch)

    rows = await db.fetchall(
        f"SELECT fingerprint FROM shown_findings {where_sql} ORDER BY {case_sql} LIMIT ?",
        [*where_params, *severity_params, limit],
    )
    total_row = await db.fetchone(
        f"SELECT COUNT(*) AS n FROM shown_findings {where_sql}",
        where_params,
    )
    total = int(total_row["n"]) if total_row else 0
    return [r["fingerprint"] for r in rows], total, total > limit

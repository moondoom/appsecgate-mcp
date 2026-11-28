"""Приведение путей сканера к project-relative виду (выделено из coordinator).

Fingerprint считается от относительного пути и не должен зависеть от места
монтирования проекта (локально, Docker, CI) — поэтому пути нормализуются
до `_to_finding`. Вынесено в отдельный модуль по лимиту размера файла
(AGENTS.md «File Size Limits»).
"""

from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path

from appsecgate_mcp.models.finding import ScanMeta
from appsecgate_mcp.scanners.base import RawFinding


def to_relative(path: str, project_root: Path | None) -> str | None:
    """Абсолютный путь внутри корня -> относительный POSIX; вне корня -> None."""
    if not path:
        return path
    candidate = Path(path)
    if not candidate.is_absolute():
        return os.path.normpath(candidate.as_posix())
    if project_root is None:
        # Без корня проекта относительность не определить: путь не трогаем.
        return path
    try:
        return candidate.relative_to(project_root).as_posix()
    except ValueError:
        try:
            return candidate.resolve().relative_to(project_root).as_posix()
        except (OSError, ValueError):
            return None


def path_exists(rel: str, project_root: Path) -> bool:
    """True, если файл/каталог существует под корнем проекта (фильтр D-файлов)."""
    candidate = Path(rel)
    if not candidate.is_absolute():
        candidate = project_root / candidate
    return candidate.exists()


def relativize(
    raw_findings: list[RawFinding], project_root: Path | None, meta: ScanMeta
) -> list[RawFinding]:
    """Приводит file_path к относительному виду; вне корня проекта — исключает.

    Вызывается до `to_finding`, чтобы fingerprint считался от относительного пути.
    """
    if project_root is None:
        return raw_findings
    result: list[RawFinding] = []
    outside = 0
    for rf in raw_findings:
        rel = to_relative(rf.file_path, project_root)
        if rel is None:
            outside += 1
            continue
        if rel != rf.file_path:
            rf = replace(rf, file_path=rel)
        result.append(rf)
    if outside:
        meta.warnings.append(f"excluded {outside} finding(s) outside project root")
    return result

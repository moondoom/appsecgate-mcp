"""Канонизация и валидация путей регистрации (ADR-0027 §3.2).

Правила fail-closed:
- путь обязан существовать и быть каталогом;
- канонизация через resolve(): symlink, выводящий за allowed_root, отклоняется;
- канонический путь обязан лежать внутри хотя бы одного allowed_root;
- перекрытие (совпадение / вложенность в любую сторону) с другой активной
  регистрацией отклоняется.

Валидация выполняется на хосте при регистрации/обновлении и повторно supervisor'ом
непосредственно перед запуском worker'а (TOCTOU, ADR-0027 §3.2).
"""

from __future__ import annotations

from pathlib import Path

from appsecgate_mcp.multiproject.errors import (
    PathOutsideAllowedRootError,
    PathValidationError,
)


def canonicalize_path(path: str) -> str:
    """Возвращает канонический путь (resolve, симлинки раскрыты).

    Пустой путь отклоняется. Относительные пути запрещены: канонизация
    от cwd была бы недетерминированной для хост-операций.
    """
    if not path or not path.strip():
        raise PathValidationError("path is empty")
    candidate = Path(path.strip())
    if not candidate.is_absolute():
        raise PathValidationError(f"path is not absolute: {path}")
    return str(candidate.resolve())


def is_within(child: str, parent: str) -> bool:
    """True, если канонический ``child`` равен ``parent`` или лежит внутри него."""
    child_p = Path(child)
    parent_p = Path(parent)
    return child_p == parent_p or child_p.is_relative_to(parent_p)


def paths_overlap(first: str, second: str) -> bool:
    """True, если канонические пути совпадают или один содержит другой."""
    return is_within(first, second) or is_within(second, first)


def validate_project_path(path: str, allowed_roots: tuple[str, ...]) -> str:
    """Полная валидация пути проекта; возвращает канонический путь.

    Отклоняет: пустые/относительные пути, отсутствующие пути, не-каталоги,
    symlink-escape и пути вне всех allowed_root. ``allowed_roots`` должен
    содержать хотя бы один канонизируемый каталог.
    """
    if not allowed_roots:
        raise PathValidationError("allowed_roots is empty")
    canonical = canonicalize_path(path)
    resolved = Path(canonical)
    if not resolved.exists():
        raise PathValidationError(f"path does not exist: {path}")
    if not resolved.is_dir():
        raise PathValidationError(f"path is not a directory: {path}")
    roots = [Path(canonicalize_path(root)) for root in allowed_roots]
    for root in roots:
        if not root.is_dir():
            raise PathValidationError(f"allowed_root is not a directory: {root}")
    if not any(is_within(canonical, str(root)) for root in roots):
        raise PathOutsideAllowedRootError(f"path outside allowed_roots: {path}")
    return canonical

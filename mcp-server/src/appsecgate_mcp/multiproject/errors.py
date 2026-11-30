"""Исключения multi-project режима (ADR-0027).

Все ошибки детерминированно fail-closed: вызывающий получает типизированное
исключение, реестр и supervisor не меняют состояние молча.
"""

from __future__ import annotations


class RegistryError(ValueError):
    """Базовая ошибка операций с реестром проектов."""


class PathValidationError(RegistryError):
    """Путь не существует, не каталог, пустой или некорректный."""


class PathOutsideAllowedRootError(PathValidationError):
    """Канонический путь выходит за пределы allowed_root (включая symlink-escape)."""


class PathOverlapError(RegistryError):
    """Путь совпадает с или перекрывает другую активную регистрацию."""


class DuplicateAliasError(RegistryError):
    """Alias уже занят другой активной записью."""


class DuplicatePathError(RegistryError):
    """Точно такой же путь уже зарегистрирован активной записью."""


class InvalidProjectIdError(RegistryError):
    """Неканонический или явно заданный project_id (ID генерирует система)."""


class RevisionMismatchError(RegistryError):
    """expected_revision не совпал: запись изменена другой операцией."""


class UnknownProjectError(RegistryError):
    """project_id отсутствует в реестре или записа detached."""


class ConcurrentOperationError(RegistryError):
    """Другая операция уже изменяет реестр/запись (fail-closed)."""


class WorkerLimitError(RuntimeError):
    """Превышен лимит одновременно запущенных worker'ов."""


class ProjectSelectorError(RegistryError):
    """Неканонический, отсутствующий, detached/error или неизвестный project_id."""


class SessionLimitError(RuntimeError):
    """Превышен лимит одновременно открытых per-project сессий брокера."""


class ScanInProgressError(RuntimeError):
    """По проекту уже идёт скан: дубль отклоняется, а не порождает worker."""

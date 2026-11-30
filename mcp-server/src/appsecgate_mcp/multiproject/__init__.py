"""Multi-project mode (ADR-0027): atomic project registry + worker supervisor."""

from __future__ import annotations

from appsecgate_mcp.multiproject.broker import ProjectBroker
from appsecgate_mcp.multiproject.errors import (
    DuplicateAliasError,
    DuplicatePathError,
    InvalidProjectIdError,
    PathOutsideAllowedRootError,
    PathOverlapError,
    PathValidationError,
    ProjectSelectorError,
    RegistryError,
    RevisionMismatchError,
    ScanInProgressError,
    SessionLimitError,
    UnknownProjectError,
    WorkerLimitError,
)
from appsecgate_mcp.multiproject.paths import (
    canonicalize_path,
    is_within,
    paths_overlap,
    validate_project_path,
)
from appsecgate_mcp.multiproject.registry import (
    ProjectRecord,
    ProjectRegistry,
    ProjectStatus,
)
from appsecgate_mcp.multiproject.supervisor import (
    Supervisor,
    WorkerBackend,
    WorkerHandle,
    WorkerSpec,
)

__all__ = [
    "DuplicateAliasError",
    "DuplicatePathError",
    "InvalidProjectIdError",
    "PathOutsideAllowedRootError",
    "PathOverlapError",
    "PathValidationError",
    "ProjectBroker",
    "ProjectRecord",
    "ProjectRegistry",
    "ProjectSelectorError",
    "ProjectStatus",
    "RegistryError",
    "RevisionMismatchError",
    "ScanInProgressError",
    "SessionLimitError",
    "Supervisor",
    "UnknownProjectError",
    "WorkerBackend",
    "WorkerHandle",
    "WorkerLimitError",
    "WorkerSpec",
    "canonicalize_path",
    "is_within",
    "paths_overlap",
    "validate_project_path",
]

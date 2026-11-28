"""Пассивные счётчики проекта (ADR-0011 §5).

Детерминированный read-only обход файловой системы: языки, LOC-оценка,
lock-файлы, CI/security-конфиги, тестовые каталоги, IaC. Источник для тренда
«adoption процессов безопасности» без LLM. Счётчики попадают в
`scan_completed.counters`, но НИКОГДА — в `verdict` (инвариант §3).

Эвристики документированы (§11): язык — по расширению, LOC — число строк,
lock/CI/security — по именам путей.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

# Каталоги, которые не несут сигнала о проекте (вендор, кэши, VCS).
_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".next",
        "target",
    }
)

_LANGUAGE_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
    ".rb": "ruby",
    ".php": "php",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cs": "csharp",
    ".scala": "scala",
    ".kt": "kotlin",
    ".swift": "swift",
    ".sh": "shell",
    ".sql": "sql",
    ".html": "html",
    ".css": "css",
}

_LOCK_FILES: tuple[str, ...] = (
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "requirements.txt",
    "go.sum",
    "Cargo.lock",
    "Gemfile.lock",
    "composer.lock",
    "pom.xml",
)

_CI_CONFIGS: tuple[str, ...] = (
    ".github/workflows",
    ".gitlab-ci.yml",
    ".circleci",
    "Jenkinsfile",
    ".travis.yml",
    "azure-pipelines.yml",
)

_SECURITY_CONFIGS: tuple[str, ...] = (
    ".appsecgate-mcp/config.yaml",
    ".pre-commit-config.yaml",
    ".github/dependabot.yml",
    "gitleaks.toml",
    ".gitleaks.toml",
    "semgrep.yml",
    ".semgrep.yml",
    "trivy.yaml",
    "SECURITY.md",
)

_TEST_DIR_NAMES: frozenset[str] = frozenset({"tests", "test", "__tests__", "spec"})

_SBOM_NAMES: frozenset[str] = frozenset(
    {"sbom.json", "sbom.xml", "bom.json", "bom.xml", "cyclonedx.json"}
)

_IAC_SUFFIXES: dict[str, tuple[str, ...]] = {
    "terraform": (".tf",),
    "k8s": (".yaml", ".yml"),  # уточняется по пути (k8s/kubernetes в пути)
    "helm": (),  # по наличию Chart.yaml
}

# LOC считаем только по файлам до 1 МБ — гигантские генерённые файлы не читаем.
_MAX_LOC_FILE_BYTES = 1_000_000


def _iter_files(root: Path) -> list[Path]:
    """Детерминированный список файлов проекта (отсортированный, без вендора)."""
    result: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _EXCLUDED_DIRS)
        for name in sorted(filenames):
            result.append(Path(dirpath) / name)
    return result


def collect_project_counters(project_root: str | Path) -> dict[str, Any]:
    """Собирает пассивные счётчики проекта (read-only, детерминированно)."""
    root = Path(project_root).resolve()
    files = _iter_files(root) if root.is_dir() else []

    files_by_language: dict[str, int] = {}
    loc_estimate = 0
    lock_files = dict.fromkeys(_LOCK_FILES, False)
    test_dirs: set[str] = set()
    dockerfile_present = False
    sbom_present = False
    terraform_count = 0
    k8s_count = 0
    helm_count = 0

    for path in files:
        name = path.name
        suffix = path.suffix.lower()

        language = _LANGUAGE_BY_EXT.get(suffix)
        if language:
            files_by_language[language] = files_by_language.get(language, 0) + 1
            try:
                if path.stat().st_size <= _MAX_LOC_FILE_BYTES:
                    with path.open("rb") as fh:
                        loc_estimate += sum(1 for _ in fh)
            except OSError:
                pass

        if name in lock_files:
            lock_files[name] = True
        if name == "Dockerfile" or name.startswith("Dockerfile."):
            dockerfile_present = True
        if name.lower() in _SBOM_NAMES:
            sbom_present = True
        parts = set(path.relative_to(root).parts[:-1])
        for test_dir in parts & _TEST_DIR_NAMES:
            test_dirs.add(f"{test_dir}/")
        if suffix == ".tf":
            terraform_count += 1
        if name == "Chart.yaml":
            helm_count += 1
        if suffix in (".yaml", ".yml") and parts & {"k8s", "kubernetes", "manifests"}:
            k8s_count += 1

    ci_configs: dict[str, Any] = {}
    for config in _CI_CONFIGS:
        target = root / config
        if config == ".github/workflows":
            ci_configs[config] = (
                len(list(target.glob("*.yml"))) + len(list(target.glob("*.yaml")))
                if target.is_dir()
                else 0
            )
        else:
            ci_configs[config] = target.exists()

    security_configs = {config: (root / config).exists() for config in _SECURITY_CONFIGS}

    return {
        "files_by_language": dict(sorted(files_by_language.items())),
        "loc_estimate": loc_estimate,
        "lock_files": lock_files,
        "ci_configs": ci_configs,
        "security_configs": security_configs,
        "sbom_present": sbom_present,
        "test_dirs_present": sorted(test_dirs),
        "dockerfile_present": dockerfile_present,
        "iac_files": {"terraform": terraform_count, "k8s": k8s_count, "helm": helm_count},
    }

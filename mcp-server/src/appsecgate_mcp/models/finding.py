"""Базовые модели находок и результатов сканирования.

Единый формат `Finding`, в который нормализуются выводы всех сканеров
(Semgrep, Gitleaks, TruffleHog, Trivy), плюс вспомогательные структуры:
результаты скана и локальных suppression.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


def _utcnow_iso() -> str:
    return datetime.now(UTC).isoformat()


class Severity(StrEnum):
    """Уровень критичности находки.

    Используется и сортировкой, и GateEngine (локальный warn / CI block).
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# Чем выше число, тем «серьёзнее». Используется при сортировке результатов.
SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


class Category(StrEnum):
    """Категория находки — отображает тип сканера, который её создал."""

    SAST = "sast"
    SECRET = "secret"
    SCA = "sca"
    IAC = "iac"
    LICENSE = "license"


# Префикс сканеров импортированных находок (ADR-0021): `sarif:<name>`.
# Native-сканы (semgrep/gitleaks/trufflehog/trivy) НЕ реконсилируют такие
# находки negative-merge'ем — их жизненным циклом управляет только re-import.
SARIF_SCANNER_PREFIX = "sarif:"


class Finding(BaseModel):
    """Нормализованная находка — единый формат для всех сканеров."""

    fingerprint: str = ""  # Детерминированный ID (см. FingerprintGenerator)
    rule_id: str
    severity: Severity
    file_path: str  # относительный путь к файлу
    line_start: int = 1
    line_end: int = 1
    message: str = ""
    scanner: str  # semgrep | gitleaks | trufflehog | trivy
    category: Category
    snippet: str = ""  # нормализуемый для fingerprint фрагмент кода
    metadata: dict[str, Any] = Field(default_factory=dict)
    remediation: str | None = None

    def with_fingerprint(self, fingerprint: str) -> Finding:
        """Возвращает self с проставленным fingerprint (fluent API)."""
        self.fingerprint = fingerprint
        return self

    def sort_key(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)

    def display_id(self) -> str:
        """Короткий идентификатор для показа разработчику."""
        return self.fingerprint or f"{self.scanner}:{self.rule_id}:{self.file_path}"

    def short_rule_id(self) -> str:
        """Короткое человекочитаемое имя правила для сводок (T15).

        Берём последний сегмент ``rule_id`` после последней точки:
        ``opengrep.rb.gems.security.rule-…`` → ``rule-…``. Полный ``rule_id``
        остаётся в машиночитаемых полях ответа.
        """
        return self.rule_id.rsplit(".", 1)[-1] or self.rule_id


class ScannerError(BaseModel):
    """Информация о сканере, который не смог отработать."""

    scanner: str
    error: str


class ScanMeta(BaseModel):
    """Метаданные скана: что отработало, что пропущено, предупреждения."""

    mode: str = "file"  # file | diff | project
    duration_ms: float = 0.0
    scanned_files: list[str] = Field(default_factory=list)
    scanners_ran: list[str] = Field(default_factory=list)
    scanners_skipped: list[str] = Field(default_factory=list)
    errors: list[ScannerError] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    # Инвентаризационный хэш набора правил (дизайн v1 §1.5); None — правила не разрешены.
    ruleset_hash: str | None = None
    started_at: str | None = None
    finished_at: str | None = None
    scanner_raw: int = 0
    in_scope: int = 0
    dedup_level1: int = 0
    dedup_level2: int = 0
    suppressed: int = 0
    eligible: int = 0


class ReconcileReport(BaseModel):
    """Данные reconciliation-сверки для отчёта scan_project (ADR-0005 §2.5).

    ``counts`` — new / reaffirmed / reopened / potentially_fixed / suppressed.
    ``potentially_fixed_fingerprints`` — актуальные POTENTIALLY_FIXED
    проекта/ветки после merge (лимит 25, К18); ``requires_confirmation_truncated``
    — True при превышении лимита.
    """

    counts: dict[str, int] = Field(default_factory=dict)
    potentially_fixed_fingerprints: list[str] = Field(default_factory=list)
    potentially_fixed_total: int = 0
    requires_confirmation_truncated: bool = False
    branch: str | None = None
    commit: str | None = None


class ScanResult(BaseModel):
    """Результат сканирования, возвращаемый MCP-инструментам."""

    findings: list[Finding] = Field(default_factory=list)
    meta: ScanMeta = Field(default_factory=ScanMeta)
    # Данные сверки scan_project (§2.5); None для scan_file/scan_diff.
    reconcile: ReconcileReport | None = None

    @property
    def total(self) -> int:
        return len(self.findings)

    def to_summary(self) -> dict[str, Any]:
        """Компактная сводка для сериализации в MCP-ответ."""
        by_severity: dict[str, int] = {}
        for f in self.findings:
            key = f.severity.value
            by_severity[key] = by_severity.get(key, 0) + 1
        return {
            "total": self.total,
            "by_severity": by_severity,
            "scanners_ran": self.meta.scanners_ran,
            "scanners_skipped": self.meta.scanners_skipped,
            "warnings": self.meta.warnings,
            "duration_ms": self.meta.duration_ms,
        }


class Suppression(BaseModel):
    """Локальное подавление находки.

    Локальный suppression НЕ подавляет CI-находку (двойной контур gates):
    он только скрывает находку в локальном контуре.
    """

    fingerprint: str
    reason: str
    scope: str = "local"  # local | ci | global (Фаза 1 — только local)
    expires_at: str | None = None
    created_at: str = Field(default_factory=_utcnow_iso)

    def is_expired(self) -> bool:
        if not self.expires_at:
            return False
        expires = datetime.fromisoformat(self.expires_at)
        return expires < datetime.now(UTC)

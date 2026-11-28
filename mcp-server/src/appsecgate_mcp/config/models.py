"""Pydantic-модели конфигурации AppSecGate MCP."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from appsecgate_mcp.models.finding import Severity
from appsecgate_mcp.rules import DistributionMode, ResolvedRules


class _StrictModel(BaseModel):
    """Базовая модель конфигурации: лишние поля отвергаются, а не молча дропаются.

    `extra="forbid"` (AGENTS.md: «лишнее поле сломает валидацию») — неизвестный
    ключ в YAML/env ломает валидацию на любом уровне вложенности, а не теряется
    тихо и не попадает в записываемый `config.yaml`.
    """

    model_config = ConfigDict(extra="forbid")


class StackConfig(_StrictModel):
    """Определение стека проекта."""

    languages: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)


class RuleProfileConfig(_StrictModel):
    """Явный профиль правил для подпроекта (дизайн v1 §6.2).

    Декларация, не автоопределение: пользователь указывает путь и языки.
    """

    name: str = ""
    path: str = "."
    languages: list[str] = Field(default_factory=list)


class ScannerConfig(_StrictModel):
    """Настройки отдельного сканера."""

    enabled: bool = True
    tool: str = ""
    rulesets: list[str] = Field(default_factory=list)
    profiles: list[RuleProfileConfig] = Field(default_factory=list)
    severity_threshold: str = "medium"
    extra_options: dict[str, Any] = Field(default_factory=dict)


class ScannersConfig(_StrictModel):
    """Корневой блок scanners в config.yaml."""

    sast: ScannerConfig = Field(default_factory=ScannerConfig)
    secrets: ScannerConfig = Field(default_factory=ScannerConfig)
    sca: ScannerConfig = Field(default_factory=ScannerConfig)
    iac: ScannerConfig = Field(default_factory=ScannerConfig)


class GateRuleConfig(_StrictModel):
    """Правила gate: при каких severity что делать."""

    block_on: list[str] = Field(default_factory=list)
    warn_on: list[str] = Field(default_factory=list)
    info_on: list[str] = Field(default_factory=list)


class LocalGateConfig(GateRuleConfig):
    """Локальный gate — по умолчанию ничего не блокируем."""

    warn_on: list[str] = Field(default_factory=lambda: ["critical", "high", "medium"])
    block_on: list[str] = Field(default_factory=list)


class CiGateConfig(GateRuleConfig):
    """CI-gate — блокируем critical/high (используется для валидации конфига)."""

    block_on: list[str] = Field(default_factory=lambda: ["critical", "high"])
    warn_on: list[str] = Field(default_factory=lambda: ["medium"])
    block_on_unresolved_local: bool = True
    # Базовая ветка для diff в `appsecgate ci` (ADR-0003 §7, Q3). Перекрывается
    # аргументом CLI `--base-ref` и env `APPSECGATE_GATES_CI_DIFF_BASE_REF`.
    diff_base_ref: str = "origin/main"

    # Гейт-политики ADR-0006 §1.7 (PR-D). Безопасные дефолты: severity-гейт
    # не ослабляем (Q2), WONT_FIX скипается только на своей ветке (Q1),
    # local-подавление не скрывает (Q3).
    wont_fix_action: str = "skip-if-same-branch"  # skip | block | skip-if-same-branch
    potentially_fixed_on_block_severity: str = "block"  # block | warn
    new_finding_action: str = "warn"  # warn | block | info
    local_suppression_hides: bool = False


class GatesConfig(_StrictModel):
    """Двойной контур gates."""

    local: LocalGateConfig = Field(default_factory=LocalGateConfig)
    ci: CiGateConfig = Field(default_factory=CiGateConfig)


class SuppressRuleConfig(_StrictModel):
    """Одно правило подавления из config.yaml."""

    rule: str = ""
    paths: list[str] = Field(default_factory=list)
    reason: str = ""
    scope: str = "local"


class SLAConfig(_StrictModel):
    """Таймеры эскалации (не используются в Фазе 1, но валидируются)."""

    dev_response: str = "24h"
    dev_after_block: str = "48h"
    appsec_response: str = "5d"
    lead_response: str = "10d"


class RulesConfig(_StrictModel):
    """Настройки Rules Bundle (дизайн v1 §3.1).

    `path` — корень дефолтных правил; `distribution_mode` — режим поставки;
    `overrides` — inline overlay-настройки (disable/replace) поверх файловых.
    """

    path: str = ""
    distribution_mode: DistributionMode = DistributionMode.MIT
    overrides: dict[str, Any] = Field(default_factory=dict)
    profiles: list[RuleProfileConfig] = Field(default_factory=list)


class NetworkSyncConfig(_StrictModel):
    """Параметры онлайн-синхронизации (дизайн v1 §2.2)."""

    trivy_db: bool = True
    timeout_seconds: int = 30
    max_db_age_days: int = 30


class NetworkConfig(_StrictModel):
    """Режим работы сети: `offline` по умолчанию (дизайн v1 §2.1)."""

    mode: str = "offline"  # offline | online
    sync: NetworkSyncConfig = Field(default_factory=NetworkSyncConfig)

    def is_online(self) -> bool:
        """True, если включён онлайн-режим (регистр не важен)."""
        return self.mode.strip().lower() == "online"


# SARIF levels (закрытый enum по спецификации SARIF 2.1.0 §3.27.10).
_SARIF_LEVELS: frozenset[str] = frozenset({"error", "warning", "note", "none"})


class ImportConfig(_StrictModel):
    """Настройки импорта внешних отчётов (ADR-0021 §3).

    `severity_map` — маппинг SARIF level → каноническая severity AppSecGate.
    Дефолт — поставляемый маппинг из ADR; переопределяется через
    `.appsecgate-mcp/config.yaml` и валидируется `update_config`.
    """

    severity_map: dict[str, str] = Field(
        default_factory=lambda: {
            "error": "high",
            "warning": "medium",
            "note": "low",
            "none": "info",
        }
    )

    @field_validator("severity_map")
    @classmethod
    def _validate_severity_map(cls, value: dict[str, str]) -> dict[str, str]:
        allowed_severities = {s.value for s in Severity}
        normalized: dict[str, str] = {}
        for level, severity in value.items():
            lvl = level.strip().lower()
            sev = severity.strip().lower()
            if lvl not in _SARIF_LEVELS:
                raise ValueError(f"unknown SARIF level '{level}'")
            if sev not in allowed_severities:
                raise ValueError(f"unknown severity '{severity}'")
            normalized[lvl] = sev
        return normalized


class Config(_StrictModel):
    """Корневая модель конфигурации."""

    # populate_by_name: поле `import_` читается из ключа `import` (alias),
    # но принимается и имя поля (model_validate в тестах/коде).
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    version: int = 2
    stack: StackConfig = Field(default_factory=StackConfig)
    scanners: ScannersConfig = Field(default_factory=ScannersConfig)
    gates: GatesConfig = Field(default_factory=GatesConfig)
    suppress: list[SuppressRuleConfig] = Field(default_factory=list)
    sla: SLAConfig = Field(default_factory=SLAConfig)
    rules: RulesConfig = Field(default_factory=RulesConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    # ADR-0021: ключ YAML — `import` (зарезервированное слово Python → alias).
    import_: ImportConfig = Field(default_factory=ImportConfig, alias="import")

    # Не из YAML, заполняется загрузчиком
    project_path: str | None = None
    cache_dir: str = ""
    data_dir: str = ""
    resolved_rules: ResolvedRules | None = None
    rules_warnings: list[str] = Field(default_factory=list)

    @property
    def rules_path(self) -> str:
        """Корень дефолтных правил (для RuleResolver). Пусто — брать дефолт."""
        return self.rules.path or ""

    @property
    def distribution_mode(self) -> DistributionMode:
        """Режим поставки правил (`mit` | `commercial`)."""
        return self.rules.distribution_mode

    def severity_threshold_value(self, category: str) -> str:
        """Возвращает порог severity для категории сканера."""
        scanner = getattr(self.scanners, category)
        return (scanner.severity_threshold or "medium").lower()

    def enabled_scanner_categories(self) -> list[str]:
        """Категории сканеров, включённые в конфиге."""
        result = []
        for category in ("sast", "secrets", "sca", "iac"):
            scanner = getattr(self.scanners, category)
            if scanner.enabled:
                result.append(category)
        return result


def _default_config() -> Config:
    """Встроенная конфигурация по умолчанию (fallback, если файла нет)."""
    return Config()

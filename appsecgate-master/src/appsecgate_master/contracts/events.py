"""Контракт MasterEvent — единый формат push-события на master.

Источники спеки:
- ADR-0006 §1.4 — типы событий жизненного цикла (discovered … reopened).
- ADR-0004 §5.1 — поля события (project_key, client_event_id, at, …) и
  событие config_policy (справочная синхронизация политик).
- ADR-0006 §3.3 — snapshot-формат события (event_id, event, at, branch/commit).

Поля finding-событий обязательны: fp. Для suppressed обязателен scope,
для verify_* — verified_status. at/expires_at — только UTC (ISO-8601).

Секреты в note/reason отбрасываются на приёме (ADR-0004 §5.4, инвариант №4),
см. appsecgate_master.security.redact.
"""

from __future__ import annotations

import enum
import uuid as _uuid
from datetime import datetime, timedelta
from typing import Any, Literal

from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

SCHEMA_VERSION = 1

# Явный UTC-дельта для валидации (tzinfo.utcoffset(dt) может вернуть None).
_UTC = timedelta(0)


class EventType(enum.StrEnum):
    """Типы событий жизненного цикла (ADR-0006 §1.4) + config_policy (§5.1)."""

    DISCOVERED = "discovered"  # positive-merge новой находки (SHOWN)
    REAFFIRMED = "reaffirmed"  # positive-merge существующей
    NOT_FOUND_IN_SCOPE = "not_found_in_scope"  # negative-merge
    VERIFY_FIXED = "verify_fixed"  # verify_fix(reported=fixed), не найдена
    VERIFY_NOT_FIXED = "verify_not_fixed"  # verify_fix(not_fixed) или fixed→найдена
    VERIFY_WONT_FIX = "verify_wont_fix"  # verify_fix(reported=wont_fix)
    SUPPRESSED = "suppressed"  # suppress_finding(scope=local|ci|global)
    SUPPRESSION_EXPIRED = "suppression_expired"  # expires_at в прошлом
    UNSUPPRESSED = "unsuppressed"  # явное снятие suppression/WONT_FIX
    REOPENED = "reopened"  # positive-merge поверх FIXED (новый цикл)
    # ADR-0025 §4.2 (RBAC-5): governed risk acceptance; эмитится только
    # workflow после финального approval_approved risk_accept-запроса.
    RISK_ACCEPTED = "risk_accepted"
    CONFIG_POLICY = "config_policy"  # справочная синхронизация политик (§5.1)
    TRIAGE_VERDICTED = "triage_verdicted"  # версионированный LLM/human verdict
    # ADR-0011 §9: scan_run observability (scan-level, без fp).
    SCAN_STARTED = "scan_started"  # старт прогона (hung detection)
    SCAN_COMPLETED = "scan_completed"  # завершение: counters + deterministic verdict
    TRIAGE_SUMMARY = "triage_summary"  # advisory LLM-триаж прогона
    PROJECT_SUMMARY = "project_summary"  # advisory LLM-описание проекта
    ASSESSMENT_SUMMARY = "assessment_summary"  # advisory оценка pattern (на pattern)
    # ADR-0025 §4.1 (RBAC-4): approval workflows (агрегат approval_request).
    APPROVAL_REQUESTED = "approval_requested"  # создание запроса → PENDING
    APPROVAL_APPROVED = "approval_approved"  # аппрув шага; последний → APPROVED
    APPROVAL_REJECTED = "approval_rejected"  # отказ → REJECTED (terminal)
    APPROVAL_WITHDRAWN = "approval_withdrawn"  # отзыв запросчиком → WITHDRAWN

    @classmethod
    def finding_types(cls) -> set[EventType]:
        """Finding-события (исключая config_policy, scan-level и approvals)."""
        return set(cls) - {cls.CONFIG_POLICY} - cls.scan_types() - cls.approval_types()

    @classmethod
    def approval_types(cls) -> set[EventType]:
        """Approval-события ADR-0025 §4.1: агрегат keyed by (project, request_id)."""
        return {
            cls.APPROVAL_REQUESTED,
            cls.APPROVAL_APPROVED,
            cls.APPROVAL_REJECTED,
            cls.APPROVAL_WITHDRAWN,
        }

    @classmethod
    def scan_types(cls) -> set[EventType]:
        """Scan-level события ADR-0011 §9 (без fp, материализуются в scan_runs)."""
        return {
            cls.SCAN_STARTED,
            cls.SCAN_COMPLETED,
            cls.TRIAGE_SUMMARY,
            cls.PROJECT_SUMMARY,
            cls.ASSESSMENT_SUMMARY,
        }


class MasterEvent(BaseModel):
    """Одно push-событие. Валидируется при парсинге и перед записью в events."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = SCHEMA_VERSION
    # ID в event-log (§3.3). Присутствует в snapshot-событиях; на master
    # присваивается при приёме. Tie-break при равных at: (event_id | client_event_id).
    event_id: str | None = None
    # UUID push-события edge-сервера — ключ идемпотентного приёма (ADR-0004 §5.1).
    client_event_id: str
    # Алиасы под snapshot-формат §3.3: в снапшоте поле называется event/project_id,
    # в push-контракте (§5.1) — event_type/project_key. Оба варианта парсятся.
    project_key: str = Field(validation_alias=AliasChoices("project_key", "project_id"))
    event_type: EventType = Field(validation_alias=AliasChoices("event_type", "event"))
    # UTC ISO-8601: "2026-10-31T12:00:00Z" или "...+00:00".
    at: str

    # finding-контекст (discovered, reaffirmed, not_found_in_scope,
    # verify_*, suppressed, suppression_expired, unsuppressed, reopened)
    fp: str | None = None
    rule_id: str | None = None
    file: str | None = None
    line: int | None = None
    severity: str | None = None
    branch: str | None = None
    commit: str | None = None
    first_seen_branch: str | None = None
    first_seen_commit: str | None = None
    last_seen_branch: str | None = None
    last_seen_commit: str | None = None
    missed_scan_count: int | None = None

    # verify_fixed / verify_not_fixed / verify_wont_fix
    verified_status: Literal["fixed", "not_fixed", "wont_fix"] | None = None
    note: str | None = None

    # suppressed / unsuppressed / suppression_expired
    scope: Literal["local", "ci", "global"] | None = None
    reason: str | None = None
    expires_at: str | None = None
    created_by: str | None = None

    # config_policy (ADR-0004 §5.1): gates.ci.*, gates.local.*, rules.*
    policy: dict[str, Any] | None = None

    verdict_id: str | None = None
    supersedes_verdict_id: str | None = None
    run_id: str | None = None
    verdict: Literal["TRUE_POSITIVE", "FALSE_POSITIVE", "NEEDS_REVIEW"] | None = None
    confidence: int | None = Field(default=None, ge=0, le=100)
    confidence_level: Literal["high", "medium", "low", "speculative"] | None = None
    model_confidence_level: Literal["high", "medium", "low", "speculative"] | None = None
    model_verdict: Literal["TRUE_POSITIVE", "FALSE_POSITIVE", "NEEDS_REVIEW"] | None = None
    downgrade_reason: str | None = None
    failure_reason: (
        Literal["context_overflow", "timeout", "llm_error", "budget_exhausted"] | None
    ) = None
    failure_detail: str | None = None
    evidence_basis: (
        Literal[
            "direct_snippet",
            "direct_snippet_credential",
            "file_verified",
            "indirect_pattern",
            "test_or_fixture",
            "assumption",
            "placeholder_or_example",
            "manifest_version_match",
            "reachability_verified",
            "reachability_unverified",
            "cve_reference_only",
            "vex_upstream",
            "manifest_absent",
            "policy_rule_direct",
            "policy_rule_context",
            "override_possible",
            "hallucination_risk",
            "deployment_verified",
        ]
        | None
    ) = None
    evidence_quote: str | None = None
    source_file: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    read_event_id: str | None = None
    quote_hash: str | None = None
    reasoning: str | None = None
    prompt_mode: Literal["sast", "secrets", "cve", "iac"] | None = None
    verdict_source: Literal["model", "human"] | None = None
    actor_id: str | None = None
    revision_reason: (
        Literal[
            "initial",
            "ttl_expired",
            "legacy_confidence_missing",
            "manual",
            "prompt_updated",
            "ruleset_updated",
        ]
        | None
    ) = None
    review_status: Literal["unreviewed", "confirmed", "rejected"] | None = None
    explanation: str | None = None
    evidence: list[dict[str, Any]] | None = None
    agent_version: str | None = None
    model: str | None = None
    model_digest: str | None = None
    prompt_sha256: str | None = None
    tool_hashes: dict[str, str] | None = None
    scanner: str | None = None
    ruleset_hash: str | None = None
    rule_hash: str | None = None
    rule_hash_status: Literal["definition_sha256", "unavailable"] | None = None
    package: str | None = None
    ecosystem: str | None = None
    cve_id: str | None = None
    created_at: str | None = None

    # --- ADR-0011 §9: scan_run observability (scan-level события, без fp) ---
    # Связка finding-событий с прогоном (discovered/reaffirmed, опционально)
    # и ключ scan-level событий.
    scan_run_id: str | None = None
    scan_scope: Literal["full", "diff", "file"] | None = None
    scan_status: Literal["running", "completed", "partial", "failed"] | None = None
    started_at: str | None = None
    completed_at: str | None = None
    llm_backend: str | None = None
    mcp_version: str | None = None
    scanner_versions: dict[str, str] | None = None
    counters: dict[str, Any] | None = None
    # Детерминированный verdict репозитория (НЕ triage-verdict; §3 ADR-0011).
    repo_verdict: Literal["clean", "issues", "blocked", "unknown"] | None = None
    verdict_reason: dict[str, Any] | None = None
    warnings: list[str] | None = None
    # Advisory-флаги и поля LLM-сводок (§6): хранятся, на verdict не влияют.
    advisory: bool | None = None
    findings_triaged: int | None = None
    fp_count: int | None = None
    tp_count: int | None = None
    suspicious_no_context: int | None = None
    verdict_llm: Literal["clean", "issues", "blocked"] | None = None
    summary: str | None = None
    languages_detected: list[str] | None = None
    frameworks: list[str] | None = None
    # confidence для advisory-сводок — float 0..1 (у triage_verdicted свой int).
    confidence_score: float | None = Field(default=None, ge=0.0, le=1.0)
    pattern_id: str | None = None
    pattern_status: Literal["pass", "fail", "partial", "not_applicable", "unsure"] | None = None
    source: Literal["llm", "deterministic"] | None = None
    evidence_refs: list[dict[str, Any]] | None = None

    # --- ADR-0025 §4.1 (RBAC-4): approval workflows ---------------------
    # Агрегат approval_request keyed by (project, request_id). kind:
    # suppression (target fp+scope) | risk_accept (target fp) | diff
    # (target = composite (project, branch, commit) — provisional owner
    # ruling 2026-11-29, §10 question 5).
    request_id: str | None = None
    approval_kind: Literal["suppression", "risk_accept", "diff"] | None = None
    chain: list[str] | None = None  # ordered required approver roles (suppression)
    comment: str | None = None  # комментарий approve/reject
    # Снапшот actor'а и его роли на момент события (§5): fold детерминирован,
    # поздние demotion не переписывают историю. Выставляется сервером при
    # приёме workflow-событий, не доверяется клиенту.
    actor: str | None = None
    actor_role: str | None = None

    @field_validator("at", "expires_at", "started_at", "completed_at")
    @classmethod
    def _validate_utc(cls, value: str | None) -> str | None:
        if value is None:
            return value
        normalized = f"{value[:-1]}+00:00" if value.endswith("Z") else value
        try:
            dt = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise ValueError(f"not ISO-8601 datetime: {value!r}") from exc
        if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) != _UTC:
            raise ValueError(f"at/expires_at must be UTC (Z or +00:00): {value!r}")
        return value

    @field_validator("client_event_id", "event_id")
    @classmethod
    def _validate_uuid(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                _uuid.UUID(value)
            except ValueError as exc:
                raise ValueError(f"not a valid UUID: {value!r}") from exc
        return value

    @model_validator(mode="after")
    def _check_event_specific_fields(self) -> MasterEvent:
        if self.event_type is EventType.CONFIG_POLICY:
            return self
        if self.event_type in EventType.scan_types():
            return self._check_scan_event_fields()
        if self.event_type in EventType.approval_types():
            return self._check_approval_fields()
        if not self.fp:
            raise ValueError(f"finding event {self.event_type.value} requires fp")
        if self.event_type is EventType.SUPPRESSED and self.scope is None:
            raise ValueError("suppressed requires scope (local|ci|global)")
        if self.event_type is EventType.RISK_ACCEPTED and not self.request_id:
            raise ValueError("risk_accepted requires request_id (approval ссылка, ADR-0025 §4.2)")
        if self.event_type is EventType.VERIFY_WONT_FIX and not self.note:
            raise ValueError("verify_wont_fix requires note (причина WONT_FIX)")
        if self.event_type is EventType.UNSUPPRESSED and self.note is None:
            raise ValueError("unsuppressed requires note (причина снятия)")
        if self.event_type is EventType.TRIAGE_VERDICTED and not all(
            (self.verdict_id, self.run_id, self.verdict, self.verdict_source, self.review_status)
        ):
            raise ValueError("triage_verdicted requires verdict identity and classification")
        return self

    def _check_approval_fields(self) -> MasterEvent:
        """Обязательные поля approval-событий (ADR-0025 §4.1)."""
        if not self.request_id:
            raise ValueError(f"{self.event_type.value} requires request_id")
        if self.event_type is not EventType.APPROVAL_REQUESTED:
            return self
        if self.approval_kind is None:
            raise ValueError("approval_requested requires approval_kind")
        if self.approval_kind == "suppression" and not (self.fp and self.scope):
            raise ValueError("suppression request requires fp and scope")
        if self.approval_kind == "risk_accept" and not self.fp:
            raise ValueError("risk_accept request requires fp")
        if self.approval_kind == "diff" and not (self.branch and self.commit):
            raise ValueError("diff request requires branch and commit (composite diff id)")
        return self

    def _check_scan_event_fields(self) -> MasterEvent:
        """Обязательные поля scan-level событий (ADR-0011 §9)."""
        if not self.scan_run_id:
            raise ValueError(f"{self.event_type.value} requires scan_run_id")
        if self.event_type is EventType.SCAN_STARTED and not (
            self.branch and self.scan_scope and self.started_at
        ):
            raise ValueError("scan_started requires branch, scan_scope, started_at")
        if self.event_type is EventType.SCAN_COMPLETED and not (
            self.completed_at and self.scan_status and self.repo_verdict and self.counters
        ):
            raise ValueError(
                "scan_completed requires completed_at, scan_status, repo_verdict, counters"
            )
        if self.event_type is EventType.TRIAGE_SUMMARY and self.advisory is not True:
            raise ValueError("triage_summary requires advisory=true")
        if self.event_type is EventType.PROJECT_SUMMARY and self.advisory is not True:
            raise ValueError("project_summary requires advisory=true")
        if self.event_type is EventType.ASSESSMENT_SUMMARY and not (
            self.pattern_id and self.pattern_status and self.source and self.advisory is True
        ):
            raise ValueError(
                "assessment_summary requires pattern_id, pattern_status, source, advisory=true"
            )
        return self

    def sort_key(self) -> tuple[str, str]:
        """Порядок replay: (at, event_id), tie-break — client_event_id (ADR-0006 §3.3/§3.4).

        На master event_id присваивается при приёме (uuid4), поэтому tie-break
        для master-событий детерминирован по client_event_id.
        """
        return (self.at, self.event_id or self.client_event_id)

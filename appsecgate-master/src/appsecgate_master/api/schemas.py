"""Публичные request/response-модели master API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from appsecgate_master.contracts.events import MasterEvent


class AttributesModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class EventsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events: list[MasterEvent] = Field(min_length=1)


class IngestOutcomeResponse(BaseModel):
    client_event_id: str
    outcome: str


class EventsResponse(BaseModel):
    outcomes: list[IngestOutcomeResponse]


class FindingResponse(AttributesModel):
    project_key: str
    fp: str
    status: str | None
    severity: str | None
    first_seen_at: str | None
    last_seen_at: str | None
    first_seen_branch: str | None
    first_seen_commit: str | None
    last_seen_branch: str | None
    last_seen_commit: str | None
    scan_count: int
    missed_scan_count: int
    suppression_scope: str | None
    suppression_expires_at: str | None
    suppressed_at: str | None
    suppress_reason: str | None
    affects_ci: bool
    wont_fix_at: str | None
    wont_fix_reason: str | None
    verified_status: str | None
    verified_at: str | None
    status_updated_at: str | None
    last_seen_scan_id: str | None = None


class FindingsResponse(BaseModel):
    project: str
    findings: list[FindingResponse]


class SuppressionResponse(BaseModel):
    fp: str
    scope: Literal["ci", "global"]
    reason: str | None
    expires_at: str | None
    suppressed_at: str | None


class SuppressionsResponse(BaseModel):
    project: str
    suppressions: list[SuppressionResponse]


class ConfigResponse(BaseModel):
    project: str
    policy: dict[str, Any] | None
    at: str | None


class AuditEntryResponse(BaseModel):
    id: int
    client_event_id: str
    project_key: str
    fp: str | None
    event_type: str
    outcome: str
    received_at: str


class AuditResponse(BaseModel):
    project: str
    audit: list[AuditEntryResponse]


class HealthResponse(BaseModel):
    status: Literal["ok"]


# --- ADR-0011 §10: scan_run observability ---------------------------------


class ScanRunResponse(BaseModel):
    scan_run_id: str
    project_key: str
    branch: str
    commit_sha: str
    scope: str
    started_at: str
    completed_at: str | None
    status: str
    llm_model: str | None
    llm_backend: str | None
    agent_version: str
    mcp_version: str
    scanner_versions: dict[str, str]
    ruleset_hash: str
    verdict: str | None
    verdict_reason: dict[str, Any] | None
    warnings: list[str] | None


class ScansResponse(BaseModel):
    project: str
    scans: list[ScanRunResponse]


class ScanDetailResponse(BaseModel):
    project: str
    scan: ScanRunResponse
    # Advisory-блоки (§3): помечены advisory=true, на verdict не влияют.
    triage_summary: dict[str, Any] | None
    project_summary: dict[str, Any] | None
    assessments: list[dict[str, Any]]
    advisory: bool = True


class RepoStatusResponse(BaseModel):
    project: str
    branch: str | None
    verdict: str  # clean|issues|blocked|unknown
    scan_run_id: str | None
    completed_at: str | None
    commit: str | None
    prev_verdict: str | None
    changed_at: str | None


class ScanCountersResponse(BaseModel):
    project: str
    scan_run_id: str
    counters: dict[str, Any]


class TrendPoint(BaseModel):
    scan_run_id: str
    completed_at: str
    value: Any


class TrendsResponse(BaseModel):
    project: str
    metric: str
    points: list[TrendPoint]
    assessments: dict[str, dict[str, int]]  # pattern_id → {status: count}


class PatternResponse(BaseModel):
    pattern_id: str
    description: str
    cwe_refs: str | None
    detection_hint: str | None
    deterministic_rule_id: str | None
    status: str
    created_at: str
    promoted_at: str | None


class PatternLibraryResponse(BaseModel):
    patterns: list[PatternResponse]


class PatternPatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: str | None = None
    cwe_refs: str | None = None
    detection_hint: str | None = None
    deterministic_rule_id: str | None = None
    status: Literal["active", "deprecated", "promoted"] | None = None


class PromotionCandidateResponse(BaseModel):
    candidate_id: str
    pattern_id: str
    occurrence_count: int
    distinct_projects: int
    evidence_sample: list[Any] | None
    status: str
    created_at: str
    reviewed_at: str | None
    reviewed_by: str | None


class PromotionCandidatesResponse(BaseModel):
    candidates: list[PromotionCandidateResponse]


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]
    reviewed_by: str = Field(min_length=1)


class ReviewResponse(BaseModel):
    candidate_id: str
    status: str


# --- AG-9 (ADR-0009 §13): server-agent action log push ----------------------


class AgentActionEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    client_event_id: str = Field(min_length=1)
    tool: str = Field(min_length=1)
    status: str = Field(min_length=1)
    at: str  # UTC ISO-8601
    duration_sec: float | None = None


class AuditPushRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    entries: list[AgentActionEntry] = Field(min_length=1, max_length=1000)


class AuditPushResponse(BaseModel):
    project: str
    recorded: int
    duplicates: int


# --- ADR-0025 §7 (RBAC-4): approval workflows -------------------------------


class ApprovalCreateRequest(BaseModel):
    """Создание approval request (§4.1).

    kind suppression: fp + scope (ci → chain [maintainer], global →
    [maintainer, appsec]); risk_accept: fp; diff: branch + commit —
    durable composite diff id (provisional owner ruling 2026-11-29, §10 q5).
    ``client_event_id`` опционален (idempotency, ADR-0012 §6.6); без него
    сервер генерирует UUID.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal["suppression", "risk_accept", "diff"]
    fp: str | None = None
    scope: Literal["ci", "global"] | None = None
    branch: str | None = None
    commit: str | None = None
    reason: str | None = None
    expires_at: str | None = None
    client_event_id: str | None = None


class ApprovalResponse(BaseModel):
    request_id: str
    project_key: str
    kind: str
    state: str
    chain: list[str]
    current_step: str | None
    fp: str | None
    scope: str | None
    branch: str | None
    commit: str | None
    reason: str | None
    expires_at: str | None
    requester: str | None
    created_at: str | None
    resolver: str | None
    resolver_role: str | None
    resolved_at: str | None
    comment: str | None


class ApprovalCreateResponse(BaseModel):
    request: ApprovalResponse
    outcome: str  # accepted | duplicate (idempotent replay, ADR-0012 §6.6)


class ApprovalsResponse(BaseModel):
    approvals: list[ApprovalResponse]


class ApprovalDecisionRequest(BaseModel):
    """Комментарий approve/reject (ADR-0025 §4.1)."""

    model_config = ConfigDict(extra="forbid")

    comment: str | None = None


class ApprovalDecisionResponse(BaseModel):
    request: ApprovalResponse


# --- ADR-0025 §2.5 (RBAC-2): управление API-ключами -------------------------


class KeyCreateRequest(BaseModel):
    """Создание ключа: service (project+scope) или user-bound (user_id).

    Ровно одна ветка: ``project_key``+``scope`` для CI/service-агентов
    (expires_at обязателен, ≤ 90 дней — §2.5a) или ``user_id`` для
    workstation-агентов (гранты из project_memberships, §2.5b).
    """

    model_config = ConfigDict(extra="forbid")

    label: str = Field(min_length=1)
    project_key: str | None = None
    scope: Literal["reader", "writer", "admin"] | None = None
    user_id: int | None = None
    expires_at: str | None = None  # UTC ISO-8601
    scan_run_id: str | None = None  # optional per-run attribution (§2.5a)


class KeyResponse(BaseModel):
    key_id: str
    project_key: str | None
    user_id: int | None
    scope: str | None
    label: str
    created_by: str
    created_at: str
    expires_at: str | None
    revoked_at: str | None
    scan_run_id: str | None


class KeyCreateResponse(BaseModel):
    """Raw-ключ возвращается один раз при создании; дальше — только sha256."""

    key: str
    record: KeyResponse


class KeysResponse(BaseModel):
    keys: list[KeyResponse]


class KeyRevokeResponse(BaseModel):
    key_id: str
    revoked_at: str

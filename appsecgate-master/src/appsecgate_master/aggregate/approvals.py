"""Fold approval-событий в состояние запроса (ADR-0025 §4.1, RBAC-4).

Детерминированная state machine над тем же append-only ``events``:

    (none) --approval_requested--> PENDING(step=chain[0])
    PENDING --approval_approved--> PENDING(step=next) | APPROVED (последний шаг)
    PENDING --approval_rejected--> REJECTED      (terminal)
    PENDING --approval_withdrawn--> WITHDRAWN    (terminal)

Порядок — LWW по (at, event_id|client_event_id) (ADR-0006 §3.4 правило 5).
События после terminal — no-op (log append-only, состояние не меняется).
Повторный approval_requested при существующем состоянии — no-op;
re-request после REJECTED создаёт новый request_id (§4.1).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from appsecgate_master.contracts.events import EventType, MasterEvent

APPROVAL_STATES: tuple[str, ...] = ("PENDING", "APPROVED", "REJECTED", "WITHDRAWN")


@dataclass(slots=True)
class ApprovalState:
    """Текущее состояние агрегата (project_key, request_id)."""

    project_key: str
    request_id: str
    kind: str  # suppression | risk_accept | diff
    state: str = "PENDING"
    chain: list[str] = field(default_factory=list)  # required approver roles
    step_index: int = 0
    fp: str | None = None
    scope: str | None = None
    branch: str | None = None
    commit: str | None = None
    reason: str | None = None
    expires_at: str | None = None
    requester: str | None = None
    created_at: str | None = None
    resolver: str | None = None
    resolver_role: str | None = None
    resolved_at: str | None = None
    comment: str | None = None

    @property
    def current_step(self) -> str | None:
        """Требуемая роль текущего шага (None для terminal)."""
        if self.state != "PENDING" or self.step_index >= len(self.chain):
            return None
        return self.chain[self.step_index]


def fold_approval(
    events: Sequence[MasterEvent], *, project_key: str, request_id: str
) -> ApprovalState | None:
    """Пересчитать состояние запроса из его событий; None — запроса нет."""
    state: ApprovalState | None = None
    for event in sorted(events, key=MasterEvent.sort_key):
        if event.event_type is EventType.APPROVAL_REQUESTED:
            if state is not None:
                continue  # повторный requested — no-op (§4.1)
            state = ApprovalState(
                project_key=project_key,
                request_id=request_id,
                kind=str(event.approval_kind),
                chain=list(event.chain or []),
                fp=event.fp,
                scope=event.scope,
                branch=event.branch,
                commit=event.commit,
                reason=event.reason,
                expires_at=event.expires_at,
                requester=event.actor,
                created_at=event.at,
            )
        elif state is None or state.state != "PENDING":
            continue  # события без запроса или после terminal — no-op
        elif event.event_type is EventType.APPROVAL_APPROVED:
            state.step_index += 1
            if state.step_index >= len(state.chain):
                state.state = "APPROVED"
                state.resolver = event.actor
                state.resolver_role = event.actor_role
                state.resolved_at = event.at
                state.comment = event.comment
        elif event.event_type is EventType.APPROVAL_REJECTED:
            state.state = "REJECTED"
            state.resolver = event.actor
            state.resolver_role = event.actor_role
            state.resolved_at = event.at
            state.comment = event.comment
        elif event.event_type is EventType.APPROVAL_WITHDRAWN:
            state.state = "WITHDRAWN"
            state.resolver = event.actor
            state.resolver_role = event.actor_role
            state.resolved_at = event.at
    return state

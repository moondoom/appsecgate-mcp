"""RBAC-6 (ADR-0025 §5): fold-правило 7 (role-rank) + amended правило 3.

Decision-class события (suppressed, unsuppressed, risk_accepted,
verify_wont_fix) взвешиваются по рангу роли actor'а из снапшота actor_role
в payload: auditor > appsec > maintainer > developer; равные ранги — LWW
(правило 5). Scan-originated события не взвешиваются — ground truth.
Снапшот роли фиксирован в событии: demotion не переписывает историю.
"""

from __future__ import annotations

from helpers import BASE_AT, FP, make_event, prime, primed_state, shift_at

from appsecgate_master.aggregate.fold import fold_events
from appsecgate_master.security.policy import decision_rank


def test_rule7_higher_role_wins_regardless_of_order():
    """Maintainer suppress vs developer unsuppress: maintainer (2) побеждает
    независимо от порядка событий (правило 7)."""
    suppressed = make_event(
        "suppressed",
        scope="local",
        at=shift_at(BASE_AT, 5),
        actor="user:m",
        actor_role="maintainer",
    )
    unsuppressed = make_event(
        "unsuppressed", at=shift_at(BASE_AT, 6), note="снято", actor_role="developer"
    )
    events = prime("SHOWN") + [suppressed, unsuppressed]
    assert fold_events(events, project_key="proj", fp=FP).status == "SUPPRESSED"
    # Обратный порядок (unsuppressed раньше suppressed по at) — тот же исход.
    reversed_events = prime("SHOWN") + [
        unsuppressed.model_copy(update={"at": shift_at(BASE_AT, 4)}),
        suppressed,
    ]
    assert fold_events(reversed_events, project_key="proj", fp=FP).status == "SUPPRESSED"


def test_rule7_ties_fall_back_to_lww():
    """Равные ранги → правило 5: позднее по (at, id) побеждает."""
    suppress = make_event(
        "suppressed", scope="local", at=shift_at(BASE_AT, 6), actor_role="maintainer"
    )
    unsuppress = make_event(
        "unsuppressed", at=shift_at(BASE_AT, 7), note="снято", actor_role="maintainer"
    )
    state = fold_events(prime("SHOWN") + [suppress, unsuppress], project_key="proj", fp=FP)
    assert state.status == "SHOWN"


def test_rule7_edge_events_rank_zero_lose_to_role_decisions():
    """Edge-события без actor_role (ранг 0) проигрывают решению роли."""
    events = prime("SHOWN") + [
        make_event("verify_wont_fix", at=shift_at(BASE_AT, 5), note="wont"),  # rank 0
        make_event("unsuppressed", at=shift_at(BASE_AT, 6), note="снято", actor_role="maintainer"),
    ]
    state = fold_events(events, project_key="proj", fp=FP)
    assert state.status == "SHOWN"


def test_rule7_scan_events_are_never_weighted():
    """Ground truth: reaffirmed применяется независимо от decision-ранга (§5).

    Maintainer suppressed (2) держит SUPPRESSED против developer
    unsuppressed (1); reaffirmed — scan-событие, не взвешивается, и по
    amended правилу 3 реактивирует находку в REOPENED.
    """
    events = prime("SHOWN") + [
        make_event("suppressed", scope="ci", at=shift_at(BASE_AT, 5), actor_role="maintainer"),
        make_event("unsuppressed", at=shift_at(BASE_AT, 6), note="снято", actor_role="developer"),
    ]
    state = fold_events(events, project_key="proj", fp=FP)
    assert state.status == "SUPPRESSED"  # developer unsuppressed — no-op (правило 7)
    events.append(make_event("reaffirmed", at=shift_at(BASE_AT, 7)))
    state = fold_events(events, project_key="proj", fp=FP)
    assert state.status == "REOPENED"  # scan-событие не взвешивается


def test_amended_rule3_reaffirmed_reactivates_suppressed():
    """Amended правило 3: reaffirmed после suppressed → REOPENED (новый цикл)."""
    state, events = primed_state("SUPPRESSED")
    state = fold_events(
        events + [make_event("reaffirmed", at=shift_at(BASE_AT, 6))],
        project_key="proj",
        fp=FP,
    )
    assert state.status == "REOPENED"
    assert state.suppression_scope is None
    assert state.affects_ci is True
    assert state.scan_count == 2


def test_rule7_auditor_risk_accept_blocks_lower_role_reversal():
    """Auditor risk_accepted (4): developer unsuppressed позже — no-op."""
    events = prime("SHOWN") + [
        make_event(
            "risk_accepted", at=shift_at(BASE_AT, 5), actor_role="auditor", request_id="req-1"
        ),
        make_event("unsuppressed", at=shift_at(BASE_AT, 8), note="снято", actor_role="developer"),
    ]
    state = fold_events(events, project_key="proj", fp=FP)
    assert state.status == "RISK_ACCEPTED"
    # Auditor unsuppressed (4, tie → LWW) — снимает.
    events.append(
        make_event("unsuppressed", at=shift_at(BASE_AT, 9), note="снято", actor_role="auditor")
    )
    state = fold_events(events, project_key="proj", fp=FP)
    assert state.status == "SHOWN"


def test_role_snapshot_immutability_after_demotion():
    """Снапшот actor_role в payload — источник ранга; «demotion» пользователя
    не переписывает историю: fold детерминирован по записанному снапшоту."""
    events = prime("SHOWN") + [
        # Аппрув записан с ролью auditor — поздняя demotion до developer
        # (в memberships) на fold не влияет: fold читает только payload.
        make_event(
            "risk_accepted", at=shift_at(BASE_AT, 5), actor_role="auditor", request_id="req-1"
        ),
    ]
    first = fold_events(events, project_key="proj", fp=FP)
    assert first.status == "RISK_ACCEPTED"
    assert decision_rank("developer") < decision_rank("auditor")
    # Тот же event-log → тот же результат (детерминизм снапшота).
    second = fold_events(events, project_key="proj", fp=FP)
    assert second.status == first.status
    assert second.risk_accepted_at == first.risk_accepted_at


def test_decision_rank_unknown_and_missing_role_is_zero():
    assert decision_rank(None) == 0
    assert decision_rank("superuser") == 0
    assert decision_rank("maintainer") == 2
    assert decision_rank("auditor") == 4

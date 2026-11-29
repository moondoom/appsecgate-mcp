"""RBAC-5 (ADR-0025 §4.2/§4.3): RISK_ACCEPTED + approved-only suppression pull.

Матрица: risk_accepted валиден из SHOWN/POTENTIALLY_FIXED/REOPENED/FIXED →
RISK_ACCEPTED; из SUPPRESSED/WONT_FIX — no-op (нужен unsuppressed первым).
RISK_ACCEPTED терминален до unsuppressed → SHOWN. Workflow: финальный аппрув
risk_accept-запроса эмитит событие risk_accepted с request_id. Edge pull
/v1/suppressions отдаёт только APPROVED ci/global (контракт ADR-0004 §4.6
сохранён — меняется только фильтр).
"""

from __future__ import annotations

from api_helpers import PROJ_HEADERS, push
from helpers import BASE_AT, FP, make_event, prime, primed_state, shift_at

from appsecgate_master.aggregate.fold import fold_events

# ---------------------------------------------------------------------------
# Fold / matrix (unit)
# ---------------------------------------------------------------------------


def test_risk_accepted_valid_from_open_states():
    for status in ("SHOWN", "POTENTIALLY_FIXED", "REOPENED", "FIXED"):
        state, events = primed_state(status)
        state = fold_events(
            events
            + [
                make_event(
                    "risk_accepted",
                    at=shift_at(BASE_AT, 10),
                    request_id="req-approved-1",
                )
            ],
            project_key="proj",
            fp=FP,
        )
        assert state.status == "RISK_ACCEPTED", status
        assert state.risk_accepted_at == shift_at(BASE_AT, 10)
        assert state.risk_accept_request_id == "req-approved-1"


def test_risk_accepted_invalid_from_suppressed_and_wont_fix():
    """Из SUPPRESSED/WONT_FIX — no-op: нужен unsuppressed первым (§4.2)."""
    for status in ("SUPPRESSED", "WONT_FIX"):
        state, events = primed_state(status)
        state = fold_events(
            events
            + [
                make_event(
                    "risk_accepted",
                    at=shift_at(BASE_AT, 10),
                    request_id="req-approved-1",
                )
            ],
            project_key="proj",
            fp=FP,
        )
        assert state.status == status
        assert state.risk_accepted_at is None


def test_risk_accepted_terminal_until_unsuppressed():
    state, events = primed_state("RISK_ACCEPTED")
    for event_type in ("reaffirmed", "not_found_in_scope", "verify_fixed"):
        state = fold_events(
            events + [make_event(event_type, at=shift_at(BASE_AT, 10))],
            project_key="proj",
            fp=FP,
        )
        assert state.status == "RISK_ACCEPTED", event_type
    state = fold_events(
        events + [make_event("unsuppressed", at=shift_at(BASE_AT, 11), note="пересмотр")],
        project_key="proj",
        fp=FP,
    )
    assert state.status == "SHOWN"
    assert state.risk_accepted_at is None
    assert state.risk_accept_request_id is None


def test_risk_accepted_event_requires_request_id():
    try:
        make_event("risk_accepted", request_id=None)
    except ValueError as exc:
        assert "request_id" in str(exc)
    else:
        raise AssertionError("risk_accepted без request_id должен быть невалиден")


# ---------------------------------------------------------------------------
# REST: workflow risk_accept → событие risk_accepted; pull-фильтр (§4.3)
# ---------------------------------------------------------------------------


async def _user_headers(client, username: str, role: str) -> dict[str, str]:
    auth = client.app.state.auth
    user_id = await auth.create_user(username)
    await auth.set_membership(user_id, "proj", role)
    raw = client.post(
        "/v1/keys", headers=PROJ_HEADERS, json={"label": username, "user_id": user_id}
    )
    return {"Authorization": f"Bearer {raw.json()['key']}"}


async def test_risk_accept_approval_emits_risk_accepted_event(master_client):
    developer = await _user_headers(master_client, "ra-dev", "developer")
    auditor = await _user_headers(master_client, "ra-aud", "auditor")
    push(master_client, [make_event("discovered")])
    created = master_client.post(
        "/v1/approvals",
        params={"project": "proj"},
        headers=developer,
        json={"kind": "risk_accept", "fp": FP, "reason": "business decision"},
    )
    request_id = created.json()["request"]["request_id"]
    approved = master_client.post(
        f"/v1/approvals/{request_id}/approve", headers=auditor, json={"comment": "accepted"}
    )
    assert approved.json()["request"]["state"] == "APPROVED"
    state = await master_client.app.state.aggregates.get_state("proj", FP)
    assert state.status == "RISK_ACCEPTED"
    assert state.risk_accept_request_id == request_id
    assert state.risk_accepted_at is not None


async def test_suppressions_pull_serves_only_approved(master_client):
    """Edge pull: только APPROVED ci/global (§4.3); неаппрувнутое — не течёт."""
    developer = await _user_headers(master_client, "pull-dev", "developer")
    maintainer = await _user_headers(master_client, "pull-maint", "maintainer")
    push(master_client, [make_event("discovered")])
    # Edge-originated suppressed(ci) без аппрува — не попадает в pull.
    push(
        master_client,
        [make_event("suppressed", scope="ci", at=shift_at(BASE_AT, 5), reason="edge local")],
    )
    response = master_client.get(
        "/v1/suppressions", params={"project": "proj"}, headers=PROJ_HEADERS
    )
    assert response.status_code == 200
    assert response.json()["suppressions"] == []
    # APPROVED через workflow — попадает (контракт shape неизменен).
    created = master_client.post(
        "/v1/approvals",
        params={"project": "proj"},
        headers=developer,
        json={"kind": "suppression", "fp": FP, "scope": "ci", "reason": "governed"},
    )
    request_id = created.json()["request"]["request_id"]
    master_client.post(f"/v1/approvals/{request_id}/approve", headers=maintainer, json={})
    response = master_client.get(
        "/v1/suppressions", params={"project": "proj"}, headers=PROJ_HEADERS
    )
    suppressions = response.json()["suppressions"]
    assert [item["fp"] for item in suppressions] == [FP]
    assert suppressions[0]["scope"] == "ci"
    assert suppressions[0]["reason"] == "governed"


async def test_findings_filter_accepts_risk_accepted_state(master_client):
    developer = await _user_headers(master_client, "rs-dev", "developer")
    auditor = await _user_headers(master_client, "rs-aud", "auditor")
    push(master_client, [make_event("discovered")])
    created = master_client.post(
        "/v1/approvals",
        params={"project": "proj"},
        headers=developer,
        json={"kind": "risk_accept", "fp": FP},
    )
    request_id = created.json()["request"]["request_id"]
    master_client.post(f"/v1/approvals/{request_id}/approve", headers=auditor, json={})
    response = master_client.get(
        "/v1/findings", params={"project": "proj", "state": "RISK_ACCEPTED"}, headers=PROJ_HEADERS
    )
    assert response.status_code == 200
    assert [item["fp"] for item in response.json()["findings"]] == [FP]
    assert prime("SHOWN")  # sanity: helpers остались консистентны

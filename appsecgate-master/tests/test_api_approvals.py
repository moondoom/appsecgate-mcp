"""RBAC-4 (ADR-0025 §4.1/§7): approval workflows — REST + fold state machine.

Покрытие: create (chain по kind/scope), idempotency по client_event_id,
PENDING→APPROVED/REJECTED/WITHDRAWN, terminal-state rejection (409),
двухшаговая suppression-цепочка maintainer→appsec, запрет аппрувов для
service-ключей (§2.4), withdraw только requester, cross-project isolation,
lifecycle-эффект suppressed только после финального аппрува (§4.2).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from api_helpers import PROJ_HEADERS

from appsecgate_master.aggregate.approvals import fold_approval
from appsecgate_master.contracts.events import EventType, MasterEvent

# ---------------------------------------------------------------------------
# Хелперы: пользователи с memberships + user-bound ключи (RBAC-2)
# ---------------------------------------------------------------------------


async def _user_headers(client, username: str, memberships: dict[str, str]) -> dict[str, str]:
    auth = client.app.state.auth
    user_id = await auth.create_user(username)
    for project, role in memberships.items():
        await auth.set_membership(user_id, project, role)
    raw = client.post(
        "/v1/keys", headers=PROJ_HEADERS, json={"label": username, "user_id": user_id}
    )
    return {"Authorization": f"Bearer {raw.json()['key']}"}


def _create(client, headers: dict[str, str], payload: dict, project: str = "proj"):
    return client.post("/v1/approvals", params={"project": project}, headers=headers, json=payload)


def _approve(client, headers: dict[str, str], request_id: str, comment: str | None = None):
    return client.post(
        f"/v1/approvals/{request_id}/approve", headers=headers, json={"comment": comment}
    )


def _reject(client, headers: dict[str, str], request_id: str, comment: str | None = None):
    return client.post(
        f"/v1/approvals/{request_id}/reject", headers=headers, json={"comment": comment}
    )


async def _actors(client):
    developer = await _user_headers(client, "dev", {"proj": "developer"})
    maintainer = await _user_headers(client, "maint", {"proj": "maintainer"})
    appsec = await _user_headers(client, "sec", {"proj": "appsec"})
    auditor = await _user_headers(client, "aud", {"proj": "auditor"})
    return developer, maintainer, appsec, auditor


# ---------------------------------------------------------------------------
# Create + idempotency
# ---------------------------------------------------------------------------


async def test_create_suppression_request_pending_with_chain(master_client):
    developer, _, _, _ = await _actors(master_client)
    response = _create(
        master_client, developer, {"kind": "suppression", "fp": "fp1", "scope": "ci"}
    )
    assert response.status_code == 200
    body = response.json()["request"]
    assert body["state"] == "PENDING"
    assert body["chain"] == ["maintainer"]
    assert body["current_step"] == "maintainer"
    assert body["requester"].startswith("user:")
    assert response.json()["outcome"] == "accepted"


async def test_create_is_idempotent_by_client_event_id(master_client):
    developer, _, _, _ = await _actors(master_client)
    payload = {
        "kind": "suppression",
        "fp": "fp1",
        "scope": "ci",
        "client_event_id": "11111111-2222-3333-4444-555555555555",
    }
    first = _create(master_client, developer, payload)
    second = _create(master_client, developer, payload)
    assert first.json()["outcome"] == "accepted"
    assert second.json()["outcome"] == "duplicate"
    assert second.json()["request"]["request_id"] == first.json()["request"]["request_id"]


async def test_create_validation_errors(master_client):
    developer, _, _, _ = await _actors(master_client)
    assert _create(master_client, developer, {"kind": "suppression", "fp": "f"}).status_code == 422
    assert _create(master_client, developer, {"kind": "risk_accept"}).status_code == 422
    assert _create(master_client, developer, {"kind": "diff", "branch": "main"}).status_code == 422


async def test_auditor_cannot_request_approval(master_client):
    _, _, _, auditor = await _actors(master_client)
    response = _create(master_client, auditor, {"kind": "risk_accept", "fp": "fp1"})
    assert response.status_code == 403
    assert response.json()["detail"] == "permission denied: approval:request"


async def test_cross_project_isolation(master_client):
    developer = await _user_headers(master_client, "dev-iso", {"proj": "developer"})
    response = _create(
        master_client, developer, {"kind": "risk_accept", "fp": "fp1"}, project="other"
    )
    assert response.status_code == 403


# ---------------------------------------------------------------------------
# Approve / reject / withdraw state machine
# ---------------------------------------------------------------------------


async def test_approve_single_step_emits_suppression_effect(master_client):
    developer, maintainer, _, _ = await _actors(master_client)
    request_id = _create(
        master_client, developer, {"kind": "suppression", "fp": "fp1", "scope": "ci"}
    ).json()["request"]["request_id"]
    approved = _approve(master_client, maintainer, request_id, comment="ok")
    assert approved.status_code == 200
    body = approved.json()["request"]
    assert body["state"] == "APPROVED"
    assert body["resolver_role"] == "maintainer"
    assert body["comment"] == "ok"
    # Lifecycle-эффект: suppressed событие с request_id → fold активен (§4.2).
    state = await master_client.app.state.aggregates.get_state("proj", "fp1")
    assert state.status == "SUPPRESSED"
    assert state.suppression_scope == "ci"
    assert state.affects_ci is True
    suppressions = master_client.get(
        "/v1/suppressions", params={"project": "proj"}, headers=PROJ_HEADERS
    ).json()["suppressions"]
    assert [item["fp"] for item in suppressions] == ["fp1"]


async def test_two_step_global_chain_maintainer_then_appsec(master_client):
    developer, maintainer, appsec, auditor = await _actors(master_client)
    request_id = _create(
        master_client, developer, {"kind": "suppression", "fp": "fp2", "scope": "global"}
    ).json()["request"]["request_id"]
    # appsec не может перепрыгнуть шаг maintainer (§4.1 strict chain).
    assert _approve(master_client, appsec, request_id).status_code == 403
    first = _approve(master_client, maintainer, request_id)
    body = first.json()["request"]
    assert body["state"] == "PENDING"
    assert body["current_step"] == "appsec"
    # Промежуточный аппрув не эмитит lifecycle-эффект.
    state = await master_client.app.state.aggregates.get_state("proj", "fp2")
    assert state is None or state.status != "SUPPRESSED"
    final = _approve(master_client, appsec, request_id)
    assert final.json()["request"]["state"] == "APPROVED"
    state = await master_client.app.state.aggregates.get_state("proj", "fp2")
    assert state.status == "SUPPRESSED"
    assert state.suppression_scope == "global"
    assert state.affects_ci is True


async def test_terminal_states_reject_further_decisions(master_client):
    developer, maintainer, _, auditor = await _actors(master_client)
    request_id = _create(
        master_client, developer, {"kind": "suppression", "fp": "fp3", "scope": "ci"}
    ).json()["request"]["request_id"]
    assert _reject(master_client, maintainer, request_id, comment="no").status_code == 200
    assert _approve(master_client, maintainer, request_id).status_code == 409
    assert _reject(master_client, auditor, request_id).status_code == 409
    # Re-request после REJECTED — новый request_id, история не переписывается.
    re_request = _create(
        master_client, developer, {"kind": "suppression", "fp": "fp3", "scope": "ci"}
    )
    assert re_request.json()["request"]["state"] == "PENDING"
    assert re_request.json()["request"]["request_id"] != request_id


async def test_withdraw_only_by_requester_from_pending(master_client):
    developer, maintainer, _, _ = await _actors(master_client)
    request_id = _create(master_client, developer, {"kind": "risk_accept", "fp": "fp4"}).json()[
        "request"
    ]["request_id"]
    assert (
        master_client.post(f"/v1/approvals/{request_id}/withdraw", headers=maintainer).status_code
        == 403
    )
    withdrawn = master_client.post(f"/v1/approvals/{request_id}/withdraw", headers=developer)
    assert withdrawn.status_code == 200
    assert withdrawn.json()["request"]["state"] == "WITHDRAWN"
    assert (
        master_client.post(f"/v1/approvals/{request_id}/withdraw", headers=developer).status_code
        == 409
    )


async def test_service_keys_can_never_approve(master_client):
    """Аппрувы требуют user-bound identity (§2.4): audit называет человека."""
    developer, maintainer, _, _ = await _actors(master_client)
    writer = master_client.post(
        "/v1/keys",
        headers=PROJ_HEADERS,
        json={
            "label": "ci:writer",
            "project_key": "proj",
            "scope": "writer",
            "expires_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
        },
    ).json()["key"]
    service = {"Authorization": f"Bearer {writer}"}
    request_id = _create(
        master_client, developer, {"kind": "suppression", "fp": "fp5", "scope": "ci"}
    ).json()["request"]["request_id"]
    denied = _approve(master_client, service, request_id)
    assert denied.status_code == 403
    assert "permission denied" in denied.json()["detail"]


async def test_diff_approval_composite_subject_no_lifecycle_effect(master_client):
    developer, _, _, auditor = await _actors(master_client)
    request_id = _create(
        master_client,
        developer,
        {"kind": "diff", "branch": "main", "commit": "abc123"},
    ).json()["request"]["request_id"]
    approved = _approve(master_client, auditor, request_id)
    assert approved.status_code == 200
    body = approved.json()["request"]
    assert body["state"] == "APPROVED"
    assert body["branch"] == "main"
    assert body["commit"] == "abc123"


async def test_risk_accept_approve_only_auditor(master_client):
    developer, maintainer, _, auditor = await _actors(master_client)
    request_id = _create(master_client, developer, {"kind": "risk_accept", "fp": "fp6"}).json()[
        "request"
    ]["request_id"]
    assert _approve(master_client, maintainer, request_id).status_code == 403
    assert _approve(master_client, auditor, request_id).json()["request"]["state"] == "APPROVED"


async def test_unknown_request_404_and_list_filters(master_client):
    developer, maintainer, _, _ = await _actors(master_client)
    assert _approve(master_client, maintainer, "no-such-id").status_code == 404
    _create(master_client, developer, {"kind": "suppression", "fp": "fp7", "scope": "ci"})
    _create(master_client, developer, {"kind": "risk_accept", "fp": "fp8"})
    listing = master_client.get(
        "/v1/approvals", params={"project": "proj"}, headers=PROJ_HEADERS
    ).json()["approvals"]
    assert len(listing) >= 2
    pending = master_client.get(
        "/v1/approvals", params={"project": "proj", "state": "PENDING"}, headers=PROJ_HEADERS
    ).json()["approvals"]
    assert all(item["state"] == "PENDING" for item in pending)
    by_kind = master_client.get(
        "/v1/approvals",
        params={"project": "proj", "kind": "risk_accept"},
        headers=PROJ_HEADERS,
    ).json()["approvals"]
    assert [item["kind"] for item in by_kind] == ["risk_accept"] * len(by_kind)
    assert (
        master_client.get(
            "/v1/approvals", params={"project": "proj", "state": "BOGUS"}, headers=PROJ_HEADERS
        ).status_code
        == 422
    )


# ---------------------------------------------------------------------------
# Чистый fold (unit, без REST)
# ---------------------------------------------------------------------------


def _event(event_type: EventType, at: str, **kwargs) -> MasterEvent:
    base = {
        "client_event_id": f"00000000-0000-0000-0000-{abs(hash((event_type, at))) % 10**12:012d}",
        "project_key": "proj",
        "event_type": event_type,
        "at": at,
        "request_id": "req-1",
    }
    base.update(kwargs)
    return MasterEvent(**base)


def test_fold_duplicate_requested_is_noop():
    first = _event(
        EventType.APPROVAL_REQUESTED, "2026-11-29T00:00:00Z", approval_kind="risk_accept", fp="f"
    )
    second = _event(
        EventType.APPROVAL_REQUESTED,
        "2026-11-29T00:01:00Z",
        approval_kind="diff",
        branch="m",
        commit="c",
    )
    state = fold_approval([second, first], project_key="proj", request_id="req-1")
    assert state.kind == "risk_accept"  # LWW по (at, id): ранний requested побеждает
    assert state.state == "PENDING"


def test_fold_events_after_terminal_are_noop():
    events = [
        _event(
            EventType.APPROVAL_REQUESTED,
            "2026-11-29T00:00:00Z",
            approval_kind="risk_accept",
            fp="f",
            chain=["auditor"],
        ),
        _event(EventType.APPROVAL_REJECTED, "2026-11-29T00:01:00Z", actor="user:1"),
        _event(EventType.APPROVAL_APPROVED, "2026-11-29T00:02:00Z", actor="user:2"),
    ]
    state = fold_approval(events, project_key="proj", request_id="req-1")
    assert state.state == "REJECTED"
    assert state.resolver == "user:1"


def test_fold_chain_progression():
    events = [
        _event(
            EventType.APPROVAL_REQUESTED,
            "2026-11-29T00:00:00Z",
            approval_kind="suppression",
            fp="f",
            scope="global",
            chain=["maintainer", "appsec"],
        ),
        _event(
            EventType.APPROVAL_APPROVED,
            "2026-11-29T00:01:00Z",
            actor="user:m",
            actor_role="maintainer",
        ),
        _event(
            EventType.APPROVAL_APPROVED,
            "2026-11-29T00:02:00Z",
            actor="user:s",
            actor_role="appsec",
        ),
    ]
    state = fold_approval(events, project_key="proj", request_id="req-1")
    assert state.state == "APPROVED"
    assert state.resolver_role == "appsec"
    assert state.current_step is None

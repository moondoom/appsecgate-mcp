# ADR-0025: Master RBAC and approval workflows

**Status:** Accepted (owner approved implementation 2026-11-28); RBAC-1 implemented 2026-11-28, RBAC-2…RBAC-7 implemented 2026-11-29
**Date:** 2026-11-28
**File:** `docs/adr/ADR-0025-master-rbac-and-approval-workflows.md`
**Context:** Phase 3 (product vision §5.3). Phase 2 delivered the auth foundation (ADR-0012 §6.9): per-project API keys, RLS with a principal-agnostic `app.current_can_access_project()`, and empty `users`/`roles`/`project_memberships`/`sessions` tables created specifically so Phase 3 needs no schema migration. This ADR defines the role/permission model, the approval workflows, and their interaction with the event-sourced finding lifecycle (ADR-0006).
**Extends:** ADR-0012 §6.9 (auth foundation), ADR-0006 §2.1/§3.4 (lifecycle matrix and master fold)
**Related:** ADR-0004 §4.6 (suppression pull), ADR-0013/ADR-0015 (read-only master MCP)

---

## 1. Context

Product vision §5.3 defines Phase 3: a five-role permission matrix (Developer / Maintainer / AppSec / Auditor / Admin — see §2.1 for the renaming), approval workflows (suppression approval, diff-with-new-findings approval, risk acceptance), conflict resolution rules, and readiness criteria. The master already has: (a) API-key auth with scopes `reader`/`writer`/`admin` bound to a single `project_key` (ADR-0012 §6.9.2, `appsecgate-master/src/appsecgate_master/api/auth.py`); (b) append-only `events` + `audit_log` with a deterministic fold per `(project, fp)` (ADR-0006 §3.4); (c) a read-only master MCP (ADR-0013/0015).

Owner decisions fixing the boundaries of this ADR:

1. **No Web UI in this phase.** All management and interaction happen via REST API + master MCP + agents. Readiness criteria are adjusted accordingly (§9).
2. **ADR-0007 (per-branch state) is out of scope.** All approval states are branch-agnostic, matching the current global `(project, fp)` aggregate.
3. **Escalation funnel levels 3 (AppSec) and 4 (Maintainer/Auditor) are in scope conceptually** — the roles and approval actions that serve them — but SLA timers and auto-escalation are NOT in scope (no ADR exists for them; separate future stage).

### 1.1. Goals

| # | Goal | Metric |
|---|------|--------|
| G1 | Role-based authorization on every master REST endpoint and every master MCP tool | Deny-by-default; no endpoint without an explicit permission check |
| G2 | Single source of truth for the permission matrix | One versioned policy artifact; audit events record the policy version |
| G3 | Approval workflows as deterministic state machines over the existing event log | Request → approve/reject fully reconstructible from `events` |
| G4 | Backward compatibility for existing API keys | Phase 2 keys keep working unchanged |
| G5 | RLS and permission model identical in behavior on SQLite and PostgreSQL | Parity tests on both backends |

### 1.2. Non-goals

- Web UI / dashboard of any kind (Phase 4+).
- ADR-0007 per-branch state; approvals are per `(project, fp)` / per diff, not per branch.
- SLA timers, auto-escalation, notification delivery (future ADR).
- OIDC provider selection and session login flow (deferred; §10). Phase 3 identities are still authenticated by Bearer credentials — now possibly *user-bound* API keys.
- Changes to edge scanner MCP (`mcp-server/`); edge pulls suppressions exactly as in ADR-0004 §4.6, only the *filter* on what master serves changes (§5.3).

---

## 2. Authorization model

### 2.1. Roles

Five roles. Owner decision (2026-11-28): the product vision §5.3.1 names `lead`/`ciso` are renamed to **`maintainer`** and **`auditor`**. The `auditor` role keeps the `risk:accept` approval and `audit:view` rights of the old `ciso` row; the semantic shift is from an executive who owns business risk to an assurance role that *attests* risk acceptance and inspects the audit trail. This extends the ADR-0012 §6.9.2 draft seed (`admin`/`appsec`/`developer`/`viewer`): `viewer` is dropped in favor of `developer`, and `maintainer`/`auditor` are added. The `roles` table content is replaced at Phase 3 deployment (no migration constraint — the table is empty in Phase 2).

`developer`, `maintainer`, `appsec`, `auditor`, `admin`.

The §5.3.1 matrix applies with the rename: every `Lead` cell maps to `maintainer`, every `CISO` cell maps to `auditor` (including `suppression:approve`, `diff:approve`, `risk:accept`, `audit:view`; `policy:approve` also transfers to `auditor`).

### 2.2. Identity model: roles attach to principals, not to transport

A **principal** is either:

- `api_key:<id>` — machine/service identity (edge sync, CI, agents), or
- `user:<id>` — human identity, introduced in Phase 3. Authenticated in this phase by **user-bound API keys**: a row in `api_keys` gains a nullable `user_id` reference (new column — the only `ALTER TABLE` in this ADR; additive, nullable, does not break the ADR-0012 promise that RLS policies do not change).

Each principal resolves to a set of `(project_key, role)` grants:

- Service `api_key` (no `user_id`): legacy behavior — one implicit grant for its bound `project_key`, role derived from `scope` (§2.4).
- User-bound key: grants come from `project_memberships` for that user. A user may hold different roles in different projects.

This preserves the ADR-0012 principal-agnostic design: `SET LOCAL app.principal_type`, `app.principal_id`, `app.current_project` stay exactly as specified; the `user` branch of `app.current_can_access_project()` starts being exercised.

### 2.3. Two-layer enforcement

1. **RLS (PostgreSQL) / storage filter (SQLite): project isolation only.** Unchanged from ADR-0012. RLS answers "may this principal see rows of project X at all" and stays fail-closed (0 rows for foreign projects — never 403, to avoid disclosing existence).
2. **Permission checks (application layer): role × action.** Every REST handler and every master MCP tool declares the permission it requires; a dependency (REST) / wrapper (MCP) resolves the principal's role for the target project and denies by default. Unknown role, missing grant, or missing policy entry → `403` (within an authorized project; project isolation has already filtered cross-project access).

Rationale for keeping role checks out of RLS: RLS operates on rows, not on actions like "approve this suppression". Action-level authorization is application logic; RLS remains the last line of defense for isolation.

### 2.4. Backward compatibility: existing keys

Proposal: **existing per-project service keys map onto roles by scope:**

| Phase 2 `scope` | Phase 3 effective role | Justification |
|---|---|---|
| `reader` | `developer` (read subset) | CI and read-only consumers need findings/config read — exactly the read permissions every role has. Granting a read-only subset keeps least privilege. |
| `writer` | `developer` + event ingest | Edge sync pushes scan events and feedback; that is developer-level activity plus the service-only `event:ingest` permission, granted to writer scope as before. |
| `admin` | `admin` | Already the escape hatch; unchanged. |

Alternative considered — a dedicated `service` role: rejected, because it would add a sixth role not present in the product vision and would still need per-scope differentiation. Mapping scopes onto existing roles keeps one matrix. Service keys never receive approval permissions (`suppression:approve`, `risk:accept`, `diff:approve`) — approvals require a user-bound identity, so audit always names a human approver.

### 2.5. API-key issuance for agents

Agents are first-class API-key consumers in two deployment shapes. Both use the existing `api_keys` table and scope model from ADR-0012 §6.9.2 — no new tables, no new external dependencies. OIDC/workload-identity federation is recorded as a future option (§10), explicitly out of this phase.

**(a) Agents in CI pipelines** (triage, SARIF import, gate reporting):

- **Provisioning:** an `admin` (or Maintainer with `admin`-delegated key-management permission — final call in RBAC-2) creates the key via the key-management API. There is **no self-service key issuance**: a key can never mint or widen another key; `scope` of a created key must be ≤ the creator's own effective permissions. This closes the privilege-escalation path by construction.
- **Recommended role/scope:** `reader` (maps to developer read subset, §2.4) for triage/report-only agents; `writer` only for agents that ingest events (`event:ingest`). Pipeline agents never get approval permissions, matching the service-key rule above.
- **Scoping:** one key per `(project, pipeline)` — never a shared multi-project CI key; per-project binding is already enforced by the schema (`api_keys.project_key`) and RLS.
- **Lifetime:** prefer **ephemeral keys** minted per pipeline run with `expires_at` = run duration + margin (e.g. minutes to hours), revoked automatically on expiry. Long-lived CI keys are permitted only where the CI system cannot inject per-run secrets, and then must carry `expires_at` ≤ 90 days with owner-documented rotation.
- **Rotation/revocation:** rotation = create new key + revoke old (`revoked_at`); both operations are admin-only and audited (`auth_revoked` audit events already exist per ADR-0012 §6.9.5).
- **Attribution:** `label` is mandatory and must identify the pipeline (e.g. `ci:triage:<pipeline-id>`); audit `actor` is `api-key:<id>`, so every action is attributable to a specific agent identity. Per-run attribution (specific build) goes in the event payload (`scan_run_id` from ADR-0011 where applicable), not in the key.

**(b) Agents on developer workstations** (AI coding assistants talking to master MCP/REST):

- **Provisioning:** same admin-issued flow; the key is **user-bound** (`api_keys.user_id` set to the developer's `users` row), so the agent acts with the developer's own role grants from `project_memberships` — the agent can never exceed the developer it serves. Self-issuance by developers is out of scope in this phase (no UI); a workstation agent receives its key from an admin out-of-band.
- **Recommended role:** inherits the developer's grants (typically `developer`); nothing agent-specific is added to the matrix.
- **Lifetime:** long-lived per workstation is acceptable (revocable at any time), with `expires_at` recommended; loss of the machine → admin revokes one key, blast radius is one user × one project set.
- **Attribution:** audit `actor` is `user:<id>` (the bound user), and the key id distinguishes the agent's actions from the human's direct REST calls — both are attributable, per ADR-0012 §6.9.6 (`actor` carries either form).

Deterministic properties both cases rely on, all already present: sha256 key lookup, `revoked_at`/`expires_at` validation, fail-closed 401 on unknown/revoked/expired, scope ceiling on creation, append-only audit of issuance and auth events.

---

## 3. Permission matrix: single source of truth

The matrix of product vision §5.3.1 is adopted verbatim as the initial policy, with two additions: `event:ingest` (service keys) and `approval:request` (explicit, instead of implying it from `suppression:create:*`).

**Implementation decision: a code table, not config.** One Python module (e.g. `appsecgate_master/security/policy.py`) contains the permission enum and the `ROLE_PERMISSIONS` mapping as the single source of truth, carrying a `POLICY_VERSION` string. Rejected alternative — YAML/DB-backed policy editable at runtime: mutable policy would require its own audit trail, cache invalidation, and approval workflow; the product needs a *stable, reviewable* policy far more than runtime editability. Changing policy = code change = review + new `POLICY_VERSION`.

Auditability: every authorization-relevant audit entry (approve, reject, risk accept, denied action) records `policy_version` alongside `actor`, so "under which policy was this allowed" is answerable from `audit_log` alone.

Versioning rule: `POLICY_VERSION` is bumped on any change to the matrix; bumps are recorded in this ADR's changelog section in the implementing PR.

---

## 4. Approval workflows as deterministic state machines

### 4.1. General model

Approvals are **aggregates in the same event-sourcing store**, not side tables with mutable status. Per ADR-0006 §1.6, master is the canonical source; we add a new aggregate family `approval_request` keyed by `(project, request_id)`:

Events (append-only, same `events` table, new `EventType`s):

| Event | Emitter | Payload essentials |
|---|---|---|
| `approval_requested` | REST/MCP actor | `kind` (`suppression` \| `risk_accept` \| `diff`), target ref (`fp`+scope \| `fp` \| diff id), reason, `expires_at` (optional, for suppression) |
| `approval_approved` | approver role | request_id, comment |
| `approval_rejected` | approver role | request_id, comment |
| `approval_withdrawn` | original requester | request_id |

State machine per request (deterministic fold, LWW by `(at, event_id)` exactly as ADR-0006 §3.4 rule 5):

```
(none) --approval_requested--> PENDING
PENDING --approval_approved--> APPROVED      (terminal)
PENDING --approval_rejected--> REJECTED      (terminal)
PENDING --approval_withdrawn--> WITHDRAWN    (terminal)
```

Duplicate `approval_requested` with the same `client_event_id` dedups exactly like existing events (ADR-0012 §6.6). Re-request after REJECTED creates a *new* request_id — history is never rewritten.

Permission to approve, per workflow (product vision §5.3.2):

| Workflow | Request by | Approve/reject by |
|---|---|---|
| Suppression (scope `ci`, critical path) | Developer | Maintainer, then AppSec for `global` |
| Diff with new findings | Developer (implicit via CI/agent) | Maintainer (also AppSec/Auditor/Admin per `diff:approve`) |
| Risk acceptance | Maintainer or AppSec | Auditor (`risk:accept`; Admin retains per matrix) |

Two-step suppression chain `Developer → Maintainer → AppSec` is modeled as one request whose `kind=suppression` carries `chain=[maintainer, appsec]`: `approval_approved` by a Maintainer moves the request to `PENDING(step=appsec)`; only the final approval emits the downstream lifecycle effect (§4.2). This keeps one state machine instead of N ad-hoc chains.

### 4.2. Effect on the finding lifecycle: `RISK_ACCEPTED`

ADR-0006 §1.3 has no `RISK_ACCEPTED` state; `WONT_FIX` currently plays that role informally. **Decision: add `RISK_ACCEPTED` as a new first-class lifecycle status**, not as metadata on `WONT_FIX`. Justification: (a) `WONT_FIX` is a unilateral developer/edge action with branch-scoped gate semantics (ADR-0006 §2.3 `skip-if-same-branch`); risk acceptance is a *governed business decision* that must be branch-agnostic and carry an approver; (b) metadata would be invisible to the deterministic fold and untestable by the status matrix; (c) the product vision lifecycle (§4.5) already names `RISK_ACCEPTED` as a terminal state.

Changes to ADR-0006 §2.1 (proposed; finalized in the implementing PR):

- New event `risk_accepted` (emitter: approval workflow, only after final `approval_approved` of a `risk_accept` request; payload carries `request_id`).
- New column in the transition matrix: `risk_accepted` is valid from `SHOWN`, `POTENTIALLY_FIXED`, `REOPENED`, `FIXED` → `RISK_ACCEPTED`; invalid (rejected event) from `SUPPRESSED`, `WONT_FIX` (those need `unsuppressed` first, keeping intent explicit, mirroring ADR-0006 Q4).
- `RISK_ACCEPTED` is terminal until `unsuppressed` (→ `SHOWN`), same discipline as `WONT_FIX`.
- Gate matrix §2.3: `RISK_ACCEPTED` → **skip**, reason `risk_accepted`, no branch condition (unlike `WONT_FIX`); retention 30d from `status_updated_at`, same as other closed states, so an expired-view re-scan can re-raise.
- `suppressed` with scope `ci`/`global` **requires a prior APPROVED suppression request**; the edge-originated `suppressed(ci/global)` event without a matching approved request is accepted into the log (append-only never drops) but is inert in the fold (treated like scope `local`). This is the enforcement point of "local suppression must not silence CI".

### 4.3. Interaction with suppression pull (ADR-0004 §4.6)

Edge pulls `GET /v1/suppressions` (ci/global) and applies them locally. **Decision: master serves only APPROVED ci/global suppressions on this endpoint.** Pending or rejected requests are visible via the approvals API/MCP (for maintainer/AppSec queues) but never leak into the edge pull. This preserves the ADR-0004 §4.6 contract mechanically (same endpoint, same shape) while changing only the filter — no edge change required.

### 4.4. Audit

All four approval events land in the same append-only `events` + `audit_log` pipeline (ADR-0012 §6.6: event + audit + aggregate in one transaction). `actor` is `user:<id>` for approvals (service keys cannot approve, §2.4). Append-only triggers and the `NOSUPERUSER NOBYPASSRLS` application role already guarantee immutability on PostgreSQL; SQLite keeps the application-level equivalents.

---

## 5. Conflict resolution mapped onto the fold (ADR-0006 §3.4)

ADR-0006 §3.4 rules 1–6 resolve *event-type* conflicts deterministically. Product vision §5.3.3 adds *actor* conflicts. Mapping — what exactly changes in the fold:

| §5.3.3 conflict | Fold change |
|---|---|
| Developer vs Developer — first wins, rest notified | No fold change: first event wins by LWW `(at, event_id)` ordering (rule 5). "Notified" is out of scope (no notifications in this phase; visible via approvals API). |
| Developer vs Maintainer / vs AppSec; Maintainer vs AppSec — higher role wins | **New fold rule (proposed rule 7):** for conflicting *decision-class* events on the same `(project, fp)` — `suppressed`, `unsuppressed`, `risk_accepted`, `verify_wont_fix` — the event whose actor role ranks higher (auditor > appsec > maintainer > developer) wins regardless of `at`; ties fall back to rule 5 LWW. Scan-originated events (`discovered`, `reaffirmed`, `not_found_in_scope`, `verify_fixed`, `reopened`) are **never** role-weighted — ground truth beats opinion. |
| Any vs CI — CI wins | Already covered: scan/CI events are ground truth (rule 1/2) and outrank decision events except `suppressed(ci/global)` APPROVED and `risk_accepted`, which are the governed exceptions (rule 3 extended). |
| Suppression vs Confirmed — Confirmed wins | **Amendment to rule 3:** a `reaffirmed`/`reopened` after `suppressed` reactivates the finding (today only `reopened` starts a new cycle). The suppression event stays in the log; the fold treats the newer positive-merge as reopening. This closes the "suppress-then-still-present hides forever" hole. |

All other §3.4 mechanics (dedup, ordering, idempotency) are unchanged. The role of an event's actor is resolved at fold time from the event's `actor` field via the policy module — deterministic, no DB lookups in the fold path (role snapshot is carried in the event payload, recorded at ingest, so later role changes do not rewrite history).

---

## 6. RLS implications and SQLite parity

- **PostgreSQL:** RLS policies are untouched (ADR-0012 design goal G9). The `user` branch of `app.current_can_access_project()` activates once `project_memberships` is populated. `api_keys` gains nullable `user_id`; RLS on `api_keys` itself stays project-scoped for service keys and switches to membership check for user-bound keys — same policy expression, since it already delegates to the function. New tables (`approval_requests` aggregate is folded from `events`, so only the optional read-model/cache table, if any) get the same `project_isolation` policy.
- **SQLite:** no RLS. Parity is enforced at the storage layer: every store method takes the resolved principal context and applies the same project filter the RLS policy would. The existing backend-matrix test approach (ADR-0012 §11) is extended: identical authorization test-suite runs against both backends, asserting identical allow/deny/empty-result behavior.
- **Fail-closed parity:** on both backends, missing principal context → zero rows, never an error page with data.

---

## 7. API and MCP surface (design only)

New REST endpoints (versioned under `/v1`):

- `POST /v1/approvals` — create request (`approval:request`).
- `GET /v1/approvals?project=&state=&kind=` — list queue (any role with `finding:view:team`; scope-filtered by RLS).
- `POST /v1/approvals/{id}/approve` / `.../reject` / `.../withdraw` — per §4.1 permissions.
- `GET /v1/findings` and `/v1/suppressions` unchanged in shape; suppressions endpoint serves APPROVED-only (§4.3).
- `GET /v1/policy` — returns `POLICY_VERSION` and the effective matrix (`policy:view`).

Master MCP (read-only per ADR-0013/0015) gains read tools for the approvals queue and policy; write tools (approve/reject) are exposed on the MCP **only if** the MCP transport can carry a user-bound identity — otherwise approvals stay REST-only. Open question, §10.

`api/auth.py` `authenticate` is extended to resolve `(principal, role-grants)` instead of only `project_key`; `authorize_project` is complemented by `require_permission(perm)`.

---

## 8. Staged implementation plan (unit tests only; integration/E2E deferred until owner command)

| # | Content | Depends on |
|---|---|---|
| **RBAC-1** | Policy module: permission enum, `ROLE_PERMISSIONS`, `POLICY_VERSION`; `require_permission` dependency; deny-by-default wiring on all existing REST routes and read-only master MCP tools. Tests: every §5.3.1 matrix cell allow/deny; unknown role → 403. **Implemented 2026-11-28** (`security/policy.py`, POLICY_VERSION 1.0.0). | — |
| **RBAC-2** | Identity: `api_keys.user_id` column, user-bound key auth, membership resolution, scope→role mapping for legacy keys. Tests: legacy key regression matrix (§2.4); user key with memberships in two projects and different roles. **Implemented 2026-11-29** (`storage/stores/auth.py`, `api/routes_keys.py`, extended `api/auth.py` `AuthContext`; admin-only key-management endpoints `/v1/keys` with scope ceiling, ≤90-day cap for service keys, revocation; audit `auth_key_issued`/`auth_key_revoked`/`auth_revoked`/`auth_expired`; POLICY_VERSION 1.1.0 adds `key:manage` → admin). | RBAC-1 |
| **RBAC-3** | RLS/parity: activate `user` branch of `current_can_access_project`; SQLite store principal filtering; dual-backend parity suite. Tests: user without membership → empty result (not 403); unset context → 0 rows, both backends. **Implemented 2026-11-29** (RLS policies now delegate to `app.current_can_access_project()` per ADR-0012 §6.9.3 — `api_key` branch unchanged, `user` branch active via `project_memberships`; principal GUCs `app.principal_type`/`app.principal_id`/`app.current_project` set per request in REST `require_permission`/`authenticate` and master MCP middleware; SQLite parity via `AuthStore.can_access` — application-layer enforcement stays the single mechanism on SQLite). | RBAC-2 |
| **RBAC-4** | Approval event types + fold + request aggregate; REST endpoints §7. Tests: state machine transitions incl. duplicate/replay, terminal-state rejection, two-step suppression chain, dedup by `client_event_id`. **Implemented 2026-11-29** (events `approval_requested/approved/rejected/withdrawn` + `request_id` column on `events`; deterministic fold `aggregate/approvals.py`; read-model `approval_requests` (RLS `project_isolation` on PG); REST `/v1/approvals` + `/approve`/`/reject`/`/withdraw`; strict two-step suppression chain `maintainer → appsec` for scope `global`; final approval emits the lifecycle `suppressed` event carrying `request_id`; actor + role snapshot recorded server-side per event). | RBAC-1 |
| **RBAC-5** | Lifecycle extension: `RISK_ACCEPTED` status + `risk_accepted` event, matrix and gate changes (§4.2); approved-only suppression pull filter (§4.3). Tests: full §2.1 matrix re-run, gate row for `RISK_ACCEPTED`, unapproved ci/global suppression inert in fold, pull endpoint filter. **Implemented 2026-11-29** (`RISK_ACCEPTED` first-class status; transitions valid from SHOWN/POTENTIALLY_FIXED/REOPENED/FIXED, no-op from SUPPRESSED/WONT_FIX; terminal until `unsuppressed`; `risk_accepted` requires `request_id`; final risk_accept approval emits the event with actor/role snapshot; edge-originated `suppressed(ci/global)` without `request_id` is inert — `affects_ci=False`; re-suppression self-transition (SUPPRESSED, suppressed) updates the decision per LWW; `/v1/suppressions` serves only approved ci/global — ADR-0004 §4.6 shape unchanged). **Deviation:** the gate row (`RISK_ACCEPTED` → skip, reason `risk_accepted`) is enforced in the edge gate (`mcp-server`), which is outside this stage's change scope — documented here, edge change deferred to owner. | RBAC-4 |
| **RBAC-6** | Conflict resolution: fold rules 7 + amended rule 3 (§5). Tests: each §5 row as a fold scenario; role snapshot immutability after later role change. **Implemented 2026-11-29** (`ROLE_RANK` + `decision_rank` in policy; decision-class events `suppressed`/`unsuppressed`/`risk_accepted`/`verify_wont_fix` weighted by the actor_role snapshot rank — higher role wins regardless of `at`, ties fall back to rule 5 LWW; scan-originated events never weighted; matrix addition (SUPPRESSED, reaffirmed) → REOPENED closes "suppress-then-still-present hides forever"; POLICY_VERSION 1.2.0). | RBAC-5 |
| **RBAC-7** | Master MCP read tools for approvals/policy; permission wrapper on MCP tools. Tests: tool-level allow/deny per role. **Implemented 2026-11-29** (`list_approvals` — approval queue, `finding:view:team`, filters state/kind; `get_policy` — `POLICY_VERSION` + effective matrix, `policy:view`; per-role allow matrix over all five roles, unknown role → forbidden; user-bound keys supported via the single-membership MCP read model; multi-membership user → 401; revoked key → 401). MCP write tools remain OUT of scope — read-only MCP invariant per ADR-0013 (provisional, owner-ratified 2026-11-29, §10 question 2). | RBAC-4 |

Definition of done per stage: `make check` green; new unit tests in `appsecgate-master/tests/`; no integration/E2E runs until the owner explicitly commands them.

## 9. Readiness criteria (replaces §5.3.4 given "no Web UI")

- [ ] RBAC enforced on all REST endpoints and all master MCP tools (deny-by-default proven by tests).
- [ ] Approval workflows (suppression chain, diff approval, risk acceptance) operable end-to-end **via API + MCP + agents only**.
- [ ] Only APPROVED ci/global suppressions reach edge pull.
- [ ] `RISK_ACCEPTED` terminal state live in fold and gate.
- [ ] Append-only audit covers every approval action with actor + `policy_version`.
- [ ] 5 roles assigned in at least one real team (via API).

## 10. Open questions for the owner

1. ~~**User authentication transport**~~ — **RESOLVED (owner, 2026-11-28):** user-bound long-lived API keys are the Phase 3 transport (§2.2, §2.5b). OIDC/session login is deferred to a future phase and recorded here as a future option, not a commitment.
2. ~~**MCP write tools:** should approve/reject be exposed on the master MCP~~ — **RESOLVED (provisional, owner-ratified 2026-11-29):** MCP write tools for approvals are OUT of scope this phase; the master MCP stays strictly read-only per the ADR-0013 invariant. Approvals are REST-only. RBAC-7 delivered read tools only (`list_approvals`, `get_policy`).
3. **Roles seed:** confirm replacing the ADR-0012 draft seed roles (`viewer` dropped, `maintainer`/`auditor` added per owner rename) — the `roles` table is empty today, so this is a data decision, not a migration.
4. **Legacy `reader` scope mapping:** confirm `reader → developer(read)` vs a minimal read-only pseudo-role; this ADR proposes the former to keep one matrix.
5. ~~**Diff approval target identity:** what is the durable identifier of a "diff" for `diff:approve`~~ — **RESOLVED (provisional, owner-ratified 2026-11-29):** the durable diff identifier is the deterministic composite `(project_key, branch, commit_sha)`; the REST payload fields are `branch` + `commit` and the project is the request's `project_key`. Recorded in the event payload of `approval_requested` (`branch`, `commit`). If a future scan-run identity (ADR-0011 `scan_run_id`) supersedes it, the composite remains valid as a fallback subject.
6. **Role escalation on conflict:** §5 proposes role-snapshot-in-event for fold determinism; acceptable that a demoted user's past approvals remain valid (audit-consistent), or should demotion invalidate PENDING requests?

---

## 11. References

- `docs/product-vision.md` §4.4–4.6, §5.3 (roles, workflows, conflict rules)
- ADR-0012 §6.9 (auth foundation, RLS, failure modes)
- ADR-0006 §1.3, §2.1, §2.3, §3.4 (lifecycle, gate matrix, fold)
- ADR-0004 §4.6 (suppression pull), ADR-0013/ADR-0015 (master MCP)
- `appsecgate-master/src/appsecgate_master/api/auth.py`, `api/routes.py`

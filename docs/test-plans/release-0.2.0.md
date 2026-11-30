# TP: Product testing program for release 0.2.0

**ID:** REL-020
**Date:** 2026-11-29 (draft)
**Scope:** acceptance of the 0.2.0 release candidate across the four product
surfaces: (1) stdio MCP server, (2) Agent Pack (Kimi/Pi reference wrappers,
ADR-0022), (3) isolated-agent host deployment topologies, (4) persistent
streamable-HTTP MCP transport. Master/BI validation is covered separately by
`bi-corpus100.md` (SQL done; UI screenshots pending — release blocker B5).
**Related:** ADR-0014 (multi-mode image), ADR-0015/0019 (RO-agent/guided),
ADR-0022 (Agent Pack), ADR-0025 (RBAC), ADR-0026 (BI), `docs/e2e-test-plan.md`
(prior stdio E2E baseline), `../history/CHANGELOG.md` (0.2.0 content),
`../open-tasks.md` §Release blockers.

---

## 1. Non-negotiable security invariants (checked in every scenario)

Every scenario below MUST preserve all of the following; a violation of any
single one is an automatic FAIL regardless of functional outcome:

| Invariant | Check |
|---|---|
| AppSecGate MCP container **never receives `docker.sock`** (or any container-control API) | inspect container mounts + `security_opt` on every topology |
| Project mounted **read-only** (`:ro`); server never writes the source tree | mount flags; `update_config` returns `status: readonly` |
| `network_mode: none` (or `--network=none`) for the MCP container; **all** network I/O (master sync, LLM, rules download) happens in host-side processes | container network config; no outbound sockets from the container |
| State/cache volumes RW and isolated from the host project (`appsecgate-cache`, `appsecgate-data`) | mount table |
| **One project per session**: `project_id` fixed at session init; changing `project_path` mid-session is an error, not a warning | negative scenario S1-N3 |
| Non-root UID 1000, read-only rootfs, `cap-drop=ALL`, `no-new-privileges` | `docker inspect` |
| Secrets redacted **before** DB write | S1-4 secret fixture scan; DB row contains redaction marker |
| `query_findings_db` is SELECT-only on public views (no UPDATE/DELETE/ATTACH/PRAGMA) | negative SQL probes |
| The MCP server never calls an LLM (context package is data, not a prompt) | no LLM client in the container process; agent-mode LLM runs in the host-side CLI only |

## 2. Entry criteria (all must hold before execution starts)

1. Release candidate image `moondoom/appsecgate-mcp:0.2.0` built via
   `make docker-build` (canonical tag; manual `docker build` forbidden) and its
   digest recorded.
2. `make check` fully green on the RC commit (all three packages; blocker B1).
3. No open P0 defects; the release-blocker list in `docs/open-tasks.md` is the
   authoritative exit gate.
4. Test fixtures available offline (vuln-project polygon, SARIF sample,
   mock LLM via `make experiment-mock-llm` where an LLM is needed).
5. For S3/S4 topologies: a Docker host able to expose the daemon via the
   topology under test; credentials managed by the human operator, never
   written to the repo.
6. For S2 (Agent Pack): Kimi and Pi clients installed per
   `integrations/agent-pack/` README; conformance harness green locally.

## 3. Exit criteria (release gate)

| Criterion | Threshold | Blocker |
|---|---|---|
| S1 stdio core | 100% pass on all four supported clients' configs | B1 (resolved 2026-11-29: 714 mcp-server green) |
| S2 Agent Pack | conformance pass on Kimi AND Pi live (not mocks); metadata (`server_version`, `mcp_contract_version`) and pinning verified | B2 — **resolved on Linux 2026-11-29**: live Kimi CLI 2.8.1 14/0/0, live Pi 1.7.0 10/10 (LLM→MCP `get_config`, `no_scan`, genuine `stale_scan`); bounds Pi >=1.0.0,<2.0.0 |
| S2-OS | same conformance pass on one second OS (macOS or Windows), not only Linux | **WAIVED by owner for 0.2.0 (2026-11-29)** — post-0.2.0 follow-up; support stays Linux-only |
| S3 isolated-agent topologies | each topology in §5.3 passes its smoke subset with invariants intact | **PASS on Linux 2026-11-29**: host socket / DinD / SSH / mTLS 9/9 (daemon restored unix-only) |
| S4 streamable HTTP | persistent multi-client session pass; no regression vs stdio | **PASS 2026-11-29**: two independent localhost-only sessions |
| PostgreSQL operational behavior | green (owned by another agent; status tracked) | B4 — resolved 2026-11-29 (27 passed) |
| Grafana pg1 UI screenshots | produced and accepted by owner | **WAIVED by owner for 0.2.0 (2026-11-29)** — only SQL-level validation claimed; post-0.2.0 follow-up |
| Blind human review of 59 model-FPs | labeled; recall number published in R100 follow-up note | **WAIVED by owner for 0.2.0 (2026-11-29)** — recall remains unmeasured; post-0.2.0 follow-up |
| RC end-to-end on the final image | full pass recorded in a report under `docs/reports/` | B7 — **resolved 2026-11-29**: clean rebuilt scanner image `610ce5ccd352` + master `ca657646cfdb`; make check 1001 green; AP 84 green; 2× doctor 15/15 ready; gate fresh/completable; T-01/T-04/T-07 PASS |
| Registry digest + publish | image digest pinned; registry submissions per `docs/publishing.md` | B8 — RC2 pre-digest artifact checksum `11ac1cc1…ebe3`; registry digest and final release checksum fixed after publication; **explicitly left for the owner** |

Any criterion that cannot be executed blocks the release tag (warn-only does
not apply at release level).

## 4. Scenario S1 — stdio MCP core (canonical deployment)

Baseline: `docs/e2e-test-plan.md` (28/28 on the previous iteration) re-run on
the RC image, plus the 0.2.0 additions below.

- S1-1 Tool inventory: exactly the 24 tools listed in `README.md`
  §"MCP tools (24)" are registered; docstrings present (feeds Agent Pack
  AP-0 enumeration).
- S1-2 Scan loop: `scan_file`, `scan_diff` (staged+unstaged+untracked),
  `scan_project` (reconciliation report + TOP-10 + `requires_confirmation`).
- S1-3 Fix loop: `get_fix_context` (+batch ≤20), `verify_fix` /
  `verify_fix_batch` reading `verified_status` (contract T12), fingerprint
  fallback match for duplicate logical_id.
- S1-4 Secret redaction at write: gitleaks fixture → DB row redacted; fix
  context window masked.
- S1-5 Gate: `check_gate` advisory (never blocks locally), `suppress_finding`
  (suppress/unsuppress round trip), SARIF import → gate union, `ci` classic
  hard-gate with `--sarif-output` on both outcomes (pass and block).
- S1-6 Config: `get_config`/`update_config` — on `:ro` project returns
  `status: readonly` with recommendation (never writes); schema rejects
  unknown fields.
- S1-7 Observability: `emit_scan_started`/`emit_scan_completed` — agent-supplied
  verdict ignored with warning; `get_scan_history`, `export_snapshot`.
- S1-N negative: N1 blocked SQL verbs in `query_findings_db`; N2
  `read_project_file` outside project root rejected; N3 project change
  mid-session rejected (invariant 6).

Exit: 100% pass; `make check` green after.

## 5. Scenario S2 — Agent Pack (ADR-0022)

- S2-1 Conformance (per client): the canonical workflow replay
  (`scan → get_fix_context → check_gate → verify_fix`) passes through the
  wrapper with atomic writes and correct `verified_status` consumption.
- S2-2 Gate-completeness guards: `no_scan` and content-based `stale_scan`
  guards fire as specified (AGENT-PROTOCOL-1 baseline only — further guards
  are out of scope).
- S2-3 Metadata/pinning: additive `server_version` + `mcp_contract_version`
  returned; wrapper pins to the RC image digest; version-compat rules of
  ADR-0022 §9 verified (mismatch → explicit error, not silent degrade).
- S2-4 Live clients: run on **Kimi and Pi** (not mocks) — **PASSED on Linux
  2026-11-29** (Kimi CLI 2.8.1 14/0/0, Pi 1.7.0 10/10; support claimed only
  within these bounds: Pi >=1.0.0,<2.0.0).
- S2-5 Second OS: repeat S2-1…S2-3 on macOS **or** Windows (AP-0 requirement:
  Linux + one of the two).

## 6. Scenario S3 — isolated-agent host topologies

The AI agent (MCP client) and the AppSecGate container run on different
machines or isolation domains. The **agent host** may drive container
lifecycle; the **AppSecGate container itself never gets `docker.sock`**
(invariant, §1). Test each topology that is declared supported:

| Topology | What is tested |
|---|---|
| S3-A host socket | Agent host uses the local Docker API (its own host socket) to spawn the scanner container; verify the socket is never mounted **into** the scanner container |
| S3-B DinD | Agent inside a Docker-in-Docker sandbox spawns the scanner sibling/child container; project path mapping verified; invariants §1 rechecked inside DinD |
| S3-C remote Docker over mTLS | Agent connects to a remote Docker daemon secured with TLS client certificates; credentials stay operator-managed; scanner container hardened as usual |
| S3-D remote Docker over SSH | Same as S3-C via `DOCKER_HOST=ssh://…` transport |

Each topology runs a smoke subset: S1-2 (one scan_file + one scan_diff), S1-4
(redaction), S1-N1 (blocked SQL). Exit: topology passes with all invariants
intact, or the topology is marked unsupported in docs (never silently).

## 7. Scenario S4 — persistent streamable-HTTP MCP transport

`--transport streamable-http` serves `POST/GET /mcp` as a long-lived daemon
for multiple clients. **Not** to be confused with the master REST API served
via Docker Compose (`deploy-master.md`) — that is a separate service; no test
in S4 touches it.

- S4-1 Two concurrent clients hold independent sessions; `project_id` differs
  and never leaks across sessions (regression of the parallel-sessions E2E
  scenario, HTTP variant).
- S4-2 Long-lived session: server survives client disconnect/reconnect;
  session state (shown journal) consistent after reconnect.
- S4-3 The deprecated SSE alias prints `DeprecationWarning` and still maps to
  streamable-http behavior, or is documented removed (whichever the code
  ships — verify, do not assume).
- S4-4 Network exposure: the HTTP listener binds only where configured;
  container network policy for the scanning container is unchanged
  (invariant §1 — the HTTP daemon mode is a host-side deployment choice and
  must not weaken the documented offline default).

## 8. Execution record

Each pass records: date, executor, image digest, commit, scenario ID, result,
evidence link. The consolidated report for the 2026-11-29 pass is
`docs/reports/release-0.2.0-rc-2026-11-29.md` (live Agent Pack evidence,
topology matrix, doctor runs, security regression, final artifact checksum,
final local RC). The RC is **technically passed but not published**; the only
remaining blocker is B8 (registry digest + publish), explicitly left for the
owner. B3 (second OS), B5 (Grafana UI) and B6 (blind review) were **waived by
the owner for 0.2.0 on 2026-11-29** — not passed, not resolved by evidence —
and are post-0.2.0 follow-ups with their limitations preserved (Linux-only
Agent Pack, SQL-only Grafana validation, unmeasured recall).

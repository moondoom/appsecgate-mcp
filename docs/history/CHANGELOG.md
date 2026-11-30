# Changelog

All notable changes to this project are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/). Dates are UTC.

> 0.2.0 is **unreleased**: the release blockers in
> [`../open-tasks.md`](../open-tasks.md) (§"Release blockers 0.2.0") must all
> close before the tag is cut. Entries below describe work already merged on
> the main branch, not a shipped release.

## [0.2.0] — Unreleased (release candidate 2)

### Added

- Unified CLI `appsecgate-mcp` with `serve` / `sync` / `ci` / `agent` modes
  (ADR-0014); `agent --mode=ro` autonomous triage agent with deterministic
  controller (pending-ID tracking, loop detection, checkpoint resume, context
  compaction) and guided/free agent modes (ADR-0015, ADR-0019).
- Scan-run observability on edge and master: first-class `scan_runs`,
  deterministic repository verdict, advisory triage/project/assessment
  summaries, pattern library cache (ADR-0011, RSS-2…RSS-6, RSS-9).
- Master server package `appsecgate-master/`: append-only events, aggregate
  fold, audit log, REST API (ADR-0004, MS-2…MS-7); PostgreSQL 16 backend with
  RLS and API-key auth alongside SQLite WAL (ADR-0012, DB-1…DB-9).
- Read-only master MCP (`describe_schema`, `query_findings_db`, SELECT-only
  whitelisted views) (ADR-0013, MCP-M-1…MCP-M-7).
- RBAC and approval workflows on master: deny-by-default role matrix,
  user-bound API keys with membership resolution, admin-only key management,
  two-step suppression approval chain, first-class `RISK_ACCEPTED` status,
  role-ranked fold for decision events, MCP read tools
  `list_approvals` / `get_policy` (ADR-0025, RBAC-1…RBAC-7).
- BI dataset and dashboards (ADR-0026): versioned read-only `bi.*` SQL views
  (PostgreSQL only, role `appsecgate_bi_reader`), two Grafana
  dashboards-as-code (AppSec Overview, Projects Overview), seven master-MCP
  skills. SQL-level validation on corpus-100 data passed 2026-11-29; Grafana
  UI screenshot acceptance was waived by the owner for 0.2.0 (2026-11-29) —
  post-0.2.0 follow-up, only SQL-level validation is claimed.
- SARIF import of external scanner reports: `appsecgate-mcp import --format
  sarif` (host-side, scanner `sarif:<name>`, multi-run, scanner-scoped
  negative merge) (ADR-0021).
- SARIF 2.1.0 export for DefectDojo/ASOC: `appsecgate-mcp export --format
  sarif` and `ci --sarif-output` (ADR-0024, closes MS-8; live ASOC sync was
  cancelled by the owner — the artifact is the deliverable).
- `appsecgate-agent` package: deterministic server-agent report MVP without
  LLM plus NDJSON action log pushed to master `POST /v1/audit` (AG-5/AG-9).
- Guided-mode redesign acceptance: operating point E retained
  (4×1, mode_major, fixed batch, num_ctx 36864, timeout 600 s), per-finding
  NEEDS_REVIEW degradation, fuzzy verdict-ID remap, journal resume
  (ADR-0019/ADR-0020, GD-1…GD-17 status in `../open-tasks.md`).
- TTL verdict reuse with provenance and append-only revisions (ADR-0017);
  evidence-based confidence protocol Mode A with edge-computed `quote_hash`
  and deterministic evidence validation (ADR-0018).
- Research corpus closure: corpus-100 (vibe100) funnel/quality/cost analysis
  R100-01…R100-05 (`experiments/tp-0001/`), headline numbers reproduced 45/45.

### Changed

- Scanner image reduced from 3.26 GB to 1.55 GB. The Trivy DB is stored as a
  checksummed compressed seed and materialized into a writable cache with
  locking and atomic publication; cold/warm/offline and Java DB variants passed.
  Stable dependency/scanner layers leave application-only updates at about
  1.14 MB plus small rules/config layers.
- Added opt-in multi-project streamable HTTP (ADR-0027): stable project IDs,
  remote register/update/detach within operator allowed roots, mandatory
  per-project routing, isolated state, bounded parallel scans, bearer auth,
  and explicit DNS-rebinding Host allowlists. Validated from a separate agent
  container without Docker socket, source, or registry mounts.

- Edge gate documentation: `RISK_ACCEPTED → skip` row documented for the edge
  (mcp-server) gate matrix; the edge change itself is deferred by the owner
  (ADR-0025 §4.3).
- Master MCP view naming: the gate-policy view ships as `v_gate_policy`;
  earlier drafts of ADR-0013/ADR-0026 called it `v_config` (docs synced
  2026-11-29).
- Master-knowledge tools removed from guided mode (zero calls in 40 runs,
  GD-13); `read_project_file` in guided is gated behind
  `APPSECGATE_MODE_B=1`.

### Removed / cancelled (owner decisions)

- GOST/compliance track: fully removed from the active project; must not be
  reintroduced.
- Live ASOC synchronization (DefectDojo upload smoke, E2E push): cancelled
  2026-11-28; SARIF artifact export remains the integration surface.
- Corpus-300 (agent300) main run: cancelled on cost grounds; corpus-100 is
  the validation corpus. Makefile/roadmap references to `experiment-agent300-*`
  are being removed by the orchestrator (tracked in `docs/open-tasks.md`).
- ADR-0016 guided-sched lane architecture: superseded by ADR-0019
  (guided-sched never implemented; lane counters kept as telemetry only).

### Security

- Fixed HIGH: `export_snapshot` `project_id` injection. Explicit project
  identity (`--project-id` / `APPSECGATE_PROJECT_ID`) now passes centralized
  canonical validation — exactly 16 lowercase hex characters, matching the
  derived `sha256(...)[:16]` format; non-canonical input is rejected. Covered
  by 10 regression tests; no MCP tool signature change. Documented in
  `../deploy-agents.md` §"Project identity".

### Changed (0.2.0 follow-up fixes)

- Agent Pack state moved outside the scanned project tree, so the pack never
  pollutes the project being scanned; `doctor` checks gate `can_complete` and
  freshness. Live conformance passed on Linux (blocker B2 resolved
  2026-11-29): **84 unit tests green** locally and on both Linux hosts,
  generic baseline 13/13; live **Kimi CLI 2.8.1 (OAuth) 14 pass / 0 fail /
  0 skip** plus one recorded known gap (real setup/approval/apply/doctor and
  MCP scan/gate); live **Pi 1.7.0 10/10** via the owner-configured LiteLLM
  provider with upstream model `p/deepseek-v4-flash`, including an actual
  LLM→MCP `get_config`, the `no_scan` guard and a genuine file-modification
  `stale_scan` scenario. Two doctor runs on rebuilt 0.2.0 images: 15/15 ready
  each plus live malformed `project_id` rejection. Support is claimed only
  for Kimi CLI 2.8.1 and **Pi >=1.0.0,<2.0.0 on Linux** — no other versions
  or OS (second-OS conformance waived by the owner for 0.2.0, post-0.2.0
  follow-up). Evidence: `../reports/release-0.2.0-rc-2026-11-29.md`.
- Isolated-agent topology matrix passed on Linux: host socket, DinD, remote
  Docker over SSH, remote Docker over mTLS (9/9, daemon restored to
  unix-only), and streamable HTTP with two independent localhost-only
  sessions — all with invariants intact (no `docker.sock` in the scanner
  container, project `:ro`, `network none`). Deprecated SSE warning
  visibility is a minor follow-up, not a blocker.
- RC2 pre-publication artifact: `integrations/agent-pack/dist/agent-pack-0.2.0.zip`
  (119,211 bytes, 74 entries) builds reproducibly with SHA-256
  `11ac1cc1e709d8ec96c281424be769dc1c0ede8c83ad35031d8282b81496ebe3`
  and an external `.sha256`. The release workflow rebuilds it with the published
  registry digest, so the final release checksum is fixed under blocker B8.
- Test totals as of 2026-11-29: 714 mcp-server + 274 master (24 skipped) +
  13 agent = 1001 green via `make check`; PostgreSQL 16 operational
  conformance 27 passed (blocker B4 resolved).
- Final B9/B10 validation on 2026-11-30: 811 mcp-server + 274 master
  (24 skipped) + 13 agent = 1098 green; Agent Pack 93 green. Real HTTP scans,
  isolated per-project state/gates, path-move continuity, bearer and Host
  negative checks, cold/warm/offline/Java Trivy DB, and stdio doctor 15/15 all
  passed. B9 and B10 are resolved; only publication blocker B8 remains open.

### Known limitations (explicitly not claimed)

- Model recall is unmeasured: the 59 model-rejected (FALSE_POSITIVE) corpus-100
  findings have not been blind human-reviewed — the review was **waived by the
  owner for 0.2.0** (2026-11-29, post-0.2.0 follow-up); recall is not zero and
  not proven.
- Grafana UI acceptance on the corpus-100 (pg1) dataset was **waived by the
  owner for 0.2.0**; only SQL-level validation passed.
- Agent Pack support is claimed only within verified bounds: Kimi CLI 2.8.1
  and Pi >=1.0.0,<2.0.0 **on Linux**. Second-OS (macOS/Windows) conformance
  was **waived by the owner for 0.2.0**; no other clients, versions, or OS
  are claimed.
- Change-scoped DAST (ADR-0023) is roadmap-only draft; no DAST functionality
  ships in 0.2.0.
- Residual low/info follow-ups (not release blockers): freshness
  file-modification-during-scan TOCTOU observation (low) and the trusted-master
  status whitelist policy (info). Both recorded in `../open-tasks.md`; neither
  is a confirmed defect.
- Final local RC passed 2026-11-29 (blocker B7 resolved): clean rebuilt
  scanner image `moondoom/appsecgate-mcp:0.2.0` ID
  `sha256:610ce5ccd3528f45c1484db994725245c2fd7c11f067aa84e9fec155a42f4324`
  and master image ID `ca657646cfdb` actually used; `make check` 1001 green;
  Agent Pack 84 green; two doctor runs 15/15 ready with a fresh/completable
  gate; deterministic gate smoke T-01/T-04/T-07 all PASS. The only remaining
  release blocker is B8 (registry digest + publish), explicitly left for the
  owner; this does not imply registry publication or production sign-off.

[0.2.0]: https://github.com/moondoom/appsecgate-mcp/releases

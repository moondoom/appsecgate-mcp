# Release 0.2.0 RC — consolidated live evidence report

**Date:** 2026-11-29
**Status:** release candidate — **technically RC-passed, not published.** All
evidence-based gates closed (B1, B2, B4, B7, security HIGH fix); B3/B5/B6 were
**WAIVED/SKIPPED FOR 0.2.0 BY OWNER on 2026-11-29** — not passed, not resolved
by evidence; they are post-0.2.0 follow-ups and their limitations remain in
force (see §6). The only remaining release blocker is **B8 (registry digest +
publish), explicitly left for the owner**. This report does not imply registry
publication or production sign-off beyond the recorded evidence.
**Scope of evidence:** Agent Pack (ADR-0022), isolated-agent host topologies,
streamable-HTTP transport, doctor readiness, security regression. Everything
below is live evidence executed on the owner's hosts; no claims beyond what
was run. No internal addresses, provider endpoints, hostnames, or credentials
are recorded here (ADR publication policy).

## 1. Build and unit evidence

- `make check` green on the RC tree: **714 mcp-server + 274 master
  (24 skipped) + 13 agent = 1001 tests**.
- PostgreSQL 16 operational conformance: **27 passed** (blocker B4).
- Agent Pack suite: **84 unit tests green** locally and on both Linux hosts;
  generic unit baseline **13/13**; Pi fake (offline harness) pass.

## 2. Agent Pack live conformance (blocker B2 — resolved)

- **Kimi CLI 2.8.1 (OAuth): 14 pass / 0 fail / 0 skip**, plus one explicitly
  recorded known gap. Real flows exercised: setup, approval, apply, doctor,
  and live MCP scan/gate — all passed.
- **Pi 1.7.0** via the owner-configured LiteLLM provider with the exact
  upstream model `p/deepseek-v4-flash`: **10/10 pass**, including an actual
  LLM→MCP `get_config` call, the `no_scan` guard, and a genuine
  file-modification `stale_scan` scenario (not a synthetic stale flag).
- Doctor readiness on rebuilt 0.2.0 images: **two runs, 15/15 ready each**,
  with live rejection of a malformed `project_id` verified.
- Conclusion: B2 is closed for **Linux only**. Support is claimed solely for
  the verified client bounds — Kimi CLI 2.8.1 and **Pi >=1.0.0,<2.0.0**; no
  other client versions or operating systems are claimed (second OS waived
  for 0.2.0 by the owner — see §6).

## 3. Isolated-agent host topology matrix (Linux)

| Topology | Result | Notes |
|---|---|---|
| Host socket | PASS | agent host spawns the scanner container; the socket is never mounted into the AppSecGate container |
| Docker-in-Docker | PASS | sibling/child spawn inside DinD sandbox; invariants rechecked inside |
| Remote Docker over SSH | PASS | `DOCKER_HOST=ssh://…` transport |
| Remote Docker over mTLS | PASS (9/9) | daemon restored to unix-only after the pass |
| Streamable HTTP | PASS | two independent localhost-only sessions, no cross-session leakage |

Security invariants held in every topology: no `docker.sock` (or any
container-control API) inside the AppSecGate container, project mounted
`:ro`, `network none`, state/cache volumes RW, one project per session,
non-root UID 1000, `cap-drop=ALL`, `no-new-privileges`.

Follow-up (minor, not a blocker): the deprecated SSE alias prints its
warning, but warning visibility is a known cosmetic follow-up.

## 4. Security regression

- HIGH `export_snapshot` `project_id` injection — fixed by centralized
  canonical 16-lowercase-hex validation (`[0-9a-f]{16}`) with 10 regression
  tests (included in the 714); no MCP tool signature change. Live malformed
  `project_id` rejection confirmed during doctor runs (§2).

## 5. Release artifact

- `integrations/agent-pack/dist/agent-pack-0.2.0.zip`, 118,365 bytes,
  76 entries, reproducible SHA-256
  `0ba0fda0ee1e157c428c0eb6e6e527a3eaea3f5e9deb7bcf5183ce5857bc7092`;
  external `.sha256` created alongside.
- The final archive includes the Pi 1.x compatibility range and live gate
  harness fixes. A second rebuild was byte-identical; content checks found no
  credentials, internal addresses, caches, or repository metadata. Registry
  digest remains a placeholder until publication (B8).

## 6. Open blockers at this report date

| # | Blocker | Status |
|---|---|---|
| B8 | Registry digest + final artifact checksum + publish | final artifact checksum fixed (§5); registry digest placeholder, submissions pending — **explicitly left for the owner** |

Resolved and verified: B1 (`make check` 1001 green), B4 (PG conformance 27
passed), security HIGH fix, B2 (Agent Pack live Kimi/Pi on Linux), **B7**
(final local RC on the clean rebuilt images — see §2a).

### §2a. Final local RC (B7 — resolved 2026-11-29)

- Clean rebuilt images actually used: scanner
  `moondoom/appsecgate-mcp:0.2.0` image ID
  `sha256:610ce5ccd3528f45c1484db994725245c2fd7c11f067aa84e9fec155a42f4324`,
  master image ID `ca657646cfdb`.
- `make check` on the rebuilt tree: 714 mcp-server + 274 master (24 skipped)
  + 13 agent = 1001 green.
- Agent Pack suite: 84 green.
- Two local doctor runs: 15/15 ready each; gate fresh and completable.
- Deterministic gate smoke T-01/T-04/T-07: all PASS on the rebuilt images.

### Waived by owner for 0.2.0 (2026-11-29) — not passed, not resolved by evidence

The owner decided to skip all remaining checks requiring owner participation
and continue 0.2.0 preparation. These items are **post-0.2.0 follow-ups**, no
longer release gates; their limitations stay in force:

| # | Item | Limitation preserved |
|---|---|---|
| B3 | Second OS (macOS or Windows) Agent Pack conformance | Agent Pack support claimed **Linux only** (Kimi CLI 2.8.1, Pi >=1.0.0,<2.0.0); macOS/Windows not claimed |
| B5 | Grafana UI screenshots on pg1 (corpus-100) | only **SQL-level** dataset/dashboard validation was performed (2026-11-29); UI acceptance not executed |
| B6 | Blind human review of the 59 model-FP findings | model recall **remains unmeasured** — not zero, not proven; review pack ready (`experiments/tp-0001/r100_analysis/quality_review_pack.json`) |

## 7. Evidence policy

No claim in this report rests on unrun functionality. Where a scenario could
not be executed (second OS, Grafana UI, blind review), it is recorded as
waived by the owner for 0.2.0 — explicitly not passed and not skipped
silently.

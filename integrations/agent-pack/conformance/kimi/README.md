# Kimi conformance suite (AP-1)

Harness for the ADR-0022 §12 Full Agent Pack scenarios, runnable without a
Docker daemon or a Kimi CLI: a docker shim answers `inspect` with the pinned
manifest digest and turns `docker run` into a fake/fixture MCP server, so
the real subprocess paths of setup/doctor are exercised.

## Run

```sh
make -C integrations/agent-pack conformance-kimi
# or: python3 integrations/agent-pack/conformance/kimi/run.py
```

Exit 0 = no failed scenario. Statuses: `pass`, `fail`, `skip` (missing live
dependency), `known_gap` (core defect recorded for the orchestrator; does
not fail the suite).

## Scenarios (ADR-0022 §12 mapping)

| Scenario | §12 | What is proven |
|---|---|---|
| install_alone_no_side_effects | 1–2 | assemble+copy changes no project, runs no setup, no hardcoded MCP binding |
| explicit_confirmation | 3, 11 | plan-only writes nothing; decline applies nothing; unknown/tampered/replayed digests refused |
| preserve_settings | 4 | unrelated servers and settings survive apply |
| doctor_categories | 6 | ready / scanner failure / missing server metadata via real MCP calls |
| kimi_client_doctor | 5–6 | client=kimi with a versioned client is ready via the Python API |
| kimi_cli_apply_gap | — | KIMI-CLI-1: CLI doctor has no `--client-version`; `--client kimi` applies roll back (known gap) |
| idempotence_and_rollback | 12 | second apply keeps one entry; doctor failure restores original bytes |
| controlled_fix_verify | 7 | scan → context → fix → `verified_status=fixed` → final scan → gate |
| false_fix_rejected | 8 | `verified=true` + `verified_status=not_fixed` is never "fixed" |
| scanner_failure_never_clean | 8 | scanner error is inconclusive; gate afterwards is `no_scan` |
| gate_no_scan_and_stale | 9 | `no_scan`/`stale_scan` both `can_complete=false` with a rescan action |
| no_implicit_suppression | 10 | no `suppress_finding` call without an explicit user request; skill text binds it |
| hook_synthetic_firing | §6 | PostToolUse hook fires on a synthetic event with a valid result |
| hook_latency_budget | §6 | pre-registered 200 ms mean / 1000 ms max; slow synthetic hook recorded as warning |
| live_client_probe | §12 preamble | real `kimi --version` when the CLI exists; otherwise `skip` |

## Support claim

This suite is harness/mock only until `live_client_probe` runs green against
a real Kimi Code CLI environment. Per ADR-0022 §7.4, Kimi is **not** a
supported Full Agent Pack client before that.

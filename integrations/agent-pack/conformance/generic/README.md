# Generic MCP baseline conformance

Runnable, deterministic implementation of the ADR-0022 §12 baseline scenario
for the supported MCP baseline level — no native wrapper, no hooks:

1. **setup_confirmation_boundary** — plan-only stores a digest and changes
   nothing; a declined confirmation applies nothing; the approved one-time
   digest applies exactly that plan; replay is refused; unrelated MCP servers
   and settings are preserved.
2. **mcp_discovery** — real MCP initialize + tools/list; the nine core tools
   must be present.
3. **scan_fix_verify_gate** — scan runs before the gate; per-attempt
   `verified_status=fixed` is the only fix proof; the final gate must be a
   clean pass for a "done" claim.
4. **missing_server_inconclusive** / **failed_scan_inconclusive** — never a
   clean claim.
5. **false_fix_rejected** — `verified=true` + `verified_status=not_fixed` is
   reported "not fixed".
6. **gate_before_scan_no_clean** / **stale_scan_no_clean** — additive
   `no_scan` / `stale_scan` incomplete results with a rescan action; never a
   clean pass (fake server emulates the AP-0B server contract).
7. **no_implicit_suppression** — the workflow never calls `suppress_finding`
   without an explicit user request (asserted from the session call log).
8. **shutdown_one_project_ownership** — one MCP connection per project
   session; server processes terminate at shutdown; two projects get two
   distinct sessions.

## Run

```sh
make -C integrations/agent-pack/conformance/generic test               # unit suite
make -C integrations/agent-pack/conformance/generic conformance-fake   # full report, exit 0/1/3
python3 run_conformance.py --project <repo> --mode live [--client X]   # real image via config
```

Exit codes: `0` pass, `1` fail, `3` inconclusive. Reports are JSON and name
the client, mode, pack version, and per-scenario evidence. A named external
client earns the "supported" label only after the §7.5 compatibility smoke
(initialize/tools-list, `get_config`, real `scan_diff`, subsequent
`check_gate` — all pass, tested version recorded) is archived here.

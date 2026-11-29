# Canonical AppSecGate workflow (all clients)

The operational protocol is client-agnostic (ADR-0022 §4.2). The portable
`appsecgate` skill teaches the same nine core calls:
`scan_diff`, `scan_file`, `scan_project`, `get_fix_context_batch`,
`verify_fix_batch`, `check_gate`, `get_scan_findings`, `suppress_finding`,
`submit_feedback`.

## Coding / fix loop

```text
Edit/Write
  -> scan_file for fast feedback when useful
  -> get_fix_context_batch when remediation context is needed
  -> fix
  -> verify_fix_batch
  -> final scan_diff
  -> check_gate(scope="diff")
  -> follow recommended_action
  -> report the verified result
```

Full review: `scan_project` + `check_gate(scope="full")` replace the diff
operations. TOP-N output is not the complete inventory — page with
`get_scan_findings` when the full list is required.

## Non-negotiable semantics

- Only per-attempt `verified_status=fixed` confirms a fix.
  `verified=true` with `verified_status=not_fixed` means the finding is still
  present — it is **not** a fix.
- A scanner error or an incomplete scan is `inconclusive`, never "clean".
  An empty diff is valid only when the scan completed without scanner errors.
- A final `scan_diff` is required even when post-edit hooks exist.
- `check_gate` runs **after** its scan, never before. A gate call without a
  matching scan, or after covered content changed, returns an additive
  `no_scan` / `stale_scan` incomplete result with a rescan action — never a
  clean pass (server contract AP-0B).
- No suppression without an explicit user request. A user-requested
  suppression maps to `suppress_finding` with a reason and expiry; it is
  never inferred from the task.
- No "all fixed" or "clean" claim while blockers, verification failures, or
  scanner errors remain.
- Unavailable MCP tools mean AppSecGate verification was not performed —
  say so instead of substituting judgment.
- The agent's textual report is advisory. `appsecgate-mcp ci` remains the
  only deterministic protected-merge/release gate.

## Setup boundary

This workflow never installs or reconfigures anything. Configuration changes
happen only through the explicit `setup` confirmation boundary (interactive
`yes` or a one-time approved plan digest). If the AppSecGate tools are
missing, direct the user to `clients/generic/README.md` §1 — do not edit
client configuration from the workflow.

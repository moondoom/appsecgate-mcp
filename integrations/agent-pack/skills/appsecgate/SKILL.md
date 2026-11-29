---
name: appsecgate
description: >-
  Canonical AppSecGate scan/fix/verify/gate protocol for coding and review
  tasks. Use after editing code, before claiming a task is done, or when the
  user asks for a security scan, fix verification, or a gate decision.
  This skill never installs or reconfigures the product.
---

# AppSecGate operational protocol

Core tool set (nine calls): `scan_diff`, `scan_file`, `scan_project`,
`get_fix_context_batch`, `verify_fix_batch`, `check_gate`, `get_scan_findings`,
`suppress_finding`, `submit_feedback`. All remaining tools are documented in
`references/tools.md` (progressive disclosure, generated from live server
registrations).

## Coding workflow (diff scope)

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

## Full-review workflow (full scope)

`scan_project` replaces `scan_diff` and `check_gate(scope="full")` replaces the
diff gate. TOP-N output is never the complete inventory; page through
`get_scan_findings` when a complete inventory is required.

## Binding result semantics

- Only per-attempt `verified_status=fixed` confirms a fix.
  `verified=true` with `verified_status=not_fixed` means the finding is still
  present — it does NOT mean the fix was verified.
- A scanner error or an incomplete scan is `inconclusive`, never "clean".
- A final `scan_diff` is required even when post-edit hooks are enabled;
  hooks are reminders, not verification.
- `check_gate` runs only AFTER the matching scan. A gate call without a
  matching scan (`no_scan`), or after covered files or git state changed
  (`stale_scan`), or after a scan with scanner errors (`incomplete_scan`)
  returns an incomplete result with `can_complete=false` and
  `recommended_action=rescan` — never a clean pass. Follow the `action`.
- No suppression without an explicit user request. A user-requested
  suppression maps to `suppress_finding` with a reason and an expiry; it is
  never inferred from the task.
- No "all fixed" or "clean" claim is allowed while blockers, verification
  failures, or scanner errors remain.
- If the AppSecGate MCP tools are unavailable, AppSecGate verification was
  not performed — report that instead of a result.

## Reporting

Report what the tools returned: findings counts, per-attempt
`verified_status`, the gate `recommended_action`, and any `incomplete`
reason. Do not upgrade an incomplete or failed result into a pass.

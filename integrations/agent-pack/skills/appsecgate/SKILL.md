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

## Multi-project HTTP mode (conditional, ADR-0027)

This section applies ONLY when the connected server exposes multi-project
capability — an operator-preconfigured HTTP MCP service with a project
registry (e.g. a `list_projects` tool is present). If it is not present,
follow the single-project workflows above exactly; they are unchanged.
Never invent a `project_id` argument for a server that does not advertise
one.

What this mode changes for you:

- You need NO Docker socket, Docker CLI, daemon access, host mounts, or
  setup execution. The operator preconfigures the HTTP service and its outer
  `allowed_root` boundaries. You MAY explicitly call `register_project`,
  `update_project`, and `detach_project` for user-authorized paths inside
  those boundaries. Registration is never a side effect of scanning.
- TRUST CONTRACT: operational project isolation is YOUR responsibility, not
  the server's. The operator trusts you with every project under the
  allowlist; there are no per-project authorization decisions. Register or
  update only user-authorized paths, maintain correct ID/alias attribution,
  and never claim that the server isolates projects from you. The server
  enforces canonical paths, valid IDs, separate state, and read-only workers,
  but not your intent. If projects require mutually untrusted agents, ask the
  operator for separate single-project endpoints instead.
- Call `list_projects` first and pick an EXACT `project_id` from the
  returned registry page. Never substitute an alias, a path, a wildcard,
  or a remembered ID: missing, malformed, detached, or unknown IDs fail
  closed. Aliases are human labels, not an authorization or routing
  boundary.
- Pass that `project_id` on EVERY project-bound call: `scan_project`,
  `scan_file`, `scan_diff`, `get_scan_findings`, `get_fix_context*`,
  `verify_fix*`, `submit_feedback`, `suppress_finding`, `check_gate`,
  `export_snapshot`, scan-run events (`emit_scan_started`,
  `emit_scan_completed`, summaries/assessments), and project config reads
  or updates. There is no implicit "current project"; a call without an
  explicit `project_id` is an error, not a default.
- Parallelism: independent projects may be scanned in parallel, but at
  most ONE active scan per project. A duplicate scan request returns the
  existing run/lock state — do not retry-spawn workers.
- Isolation: findings, fix contexts, verifications, suppressions,
  feedback, gates, and scan runs never cross projects. A `finding_id`
  from project A is meaningless in project B. `query_findings_db` stays
  SELECT-only against the one selected project database.
- Reporting is deterministic and per-project: attribute every count,
  verification outcome, and gate result to its `project_id`; never merge
  results across projects into one summary.

Within one project, the workflows, binding result semantics, and
reporting rules above apply unchanged.

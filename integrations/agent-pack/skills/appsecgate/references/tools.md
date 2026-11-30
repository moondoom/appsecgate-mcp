# AppSecGate MCP tool reference

<!-- GENERATED FILE — do not edit by hand.
     Regenerate: make -C integrations/agent-pack references
     Source: mcp-server/src/appsecgate_mcp/server/tools/ live registrations.
     Drift between README, registrations, and this file fails the build. -->

24 tools in registration order. The nine core tools are in `../SKILL.md`; everything here is progressive disclosure.

## `submit_triage_summary`

```text
submit_triage_summary(scan_run_id: str, summary: dict[str, Any], project_id: str | None=None)
```

Submit advisory LLM triage summary for a scan run (never affects verdict).

## `submit_project_summary`

```text
submit_project_summary(scan_run_id: str, summary: dict[str, Any], project_id: str | None=None)
```

Submit advisory LLM project description for a scan run (LWW per run).

## `submit_assessment`

```text
submit_assessment(scan_run_id: str, assessments: list[dict[str, Any]], project_id: str | None=None)
```

Submit advisory pattern assessments (one per pattern; dedup by pattern_id).

## `get_pattern_library`

```text
get_pattern_library(project_id: str | None=None)
```

Return the local pattern library cache (last sync with master, ADR-0011 §7.1).

## `get_config`

```text
get_config(project_id: str | None=None)
```

Return the active (merged) session configuration.

Additive compatibility metadata (ADR-0022 §9): ``server_version`` —
версия пакета, ``mcp_contract_version`` — версия MCP-контракта tools.

## `update_config`

```text
update_config(updates: dict[str, Any], project_id: str | None=None)
```

Deep-merge updates into .appsecgate-mcp/config.yaml and reload the session.

The resulting config is validated against the same schema as ConfigLoader.load
before writing. Invalid results return status=invalid, file unchanged.

## `get_fix_context`

```text
get_fix_context(finding_id: str, project_id: str | None=None)
```

Return the ContextPack for a finding (finding + code window + rule doc).

## `get_fix_context_batch`

```text
get_fix_context_batch(finding_ids: list[str], project_id: str | None=None)
```

Return ContextPacks for multiple findings (limit 20).

## `submit_feedback`

```text
submit_feedback(finding_id: str, type: str, reason: str='', project_id: str | None=None)
```

Submit feedback on a finding.

type: FALSE_POSITIVE | CONFIRMED | WONT_FIX.

## `suppress_finding`

```text
suppress_finding(finding_id: str, reason: str, expires_at: str | None=None, action: str='suppress', project_id: str | None=None)
```

Create or remove a local suppression (does not affect CI gate in Phase 1).

``action``: ``suppress`` (default) | ``unsuppress``. ``unsuppress`` снимает
suppression/WONT_FIX (ADR-0006 §1.4, эмитент ``unsuppressed``): находка
возвращается в ``SHOWN``, suppression-запись удаляется.

## `read_project_file`

```text
read_project_file(path: str, start_line: int=1, end_line: int=200, project_id: str | None=None)
```

Read a bounded, redacted line range from a project file.

## `check_gate`

```text
check_gate(scope: GateScope='diff', policy: GatePolicy='block', project_id: str | None=None)
```

Evaluate findings from the latest scan of the given scope.

scope: file | diff | full. policy: warn | block | escalate | fix.
The result is advisory: policy controls recommended_action, while should_fail
always reflects the gate matrix. Uses local shown_findings state only.
Without a matching scan of this scope the result is incomplete (no_scan);
if covered files or git state changed since the scan it is stale_scan.
Incomplete results carry can_complete=false and recommended_action=rescan —
never a clean pass (ADR-0022 §13, AP-0).

## `get_scan_history`

```text
get_scan_history(limit: int=50, file_path: str | None=None, project_id: str | None=None)
```

Return the shown findings log (shown_findings.db) with verification attempts.

Paths in items are always relative to the project root. Rows with paths
outside the project are excluded. ``latest_attempt`` — most recent
``fix_attempts`` entry for the finding (or ``None``).

## `get_scan_findings`

```text
get_scan_findings(scope: str='full', cursor: int=0, limit: int=20, project_id: str | None=None)
```

Return a deterministic page of findings from the latest scan.

## `query_findings_db`

```text
query_findings_db(sql: str, params: list[Any] | None=None, project_id: str | None=None)
```

Read-only SELECT on public views (v_findings, v_summary, v_projects).

Project filter (project_id) and LIMIT 1000 are added by the server
automatically — do not specify them in SQL. WHERE/GROUP BY/ORDER BY/HAVING
are allowed, e.g. "SELECT severity, COUNT(*) AS n FROM v_findings
WHERE status = 'SHOWN' GROUP BY severity".

## `export_snapshot`

```text
export_snapshot(path: str, format: str='ndjson', project_id: str | None=None)
```

Export a snapshot of findings in ndjson format (parquet — Phase 2).

## `scan_file`

```text
scan_file(path: str, project_id: str | None=None)
```

Scan a single file and return normalized findings.

path — path to the file (absolute or relative to the project root).
project_id — canonical 16-hex project selector; required in multi-project
mode, must match the session project otherwise.

## `scan_diff`

```text
scan_diff(project_id: str | None=None)
```

Scan staged + unstaged + untracked changes in the current git repository.

project_id — canonical 16-hex project selector (multi-project mode).

## `scan_project`

```text
scan_project(project_id: str | None=None)
```

Full reconciliation: scan the whole project and return the §2.5 report.

Scans the entire project, persists all findings (positive + global
negative-merge by current branch) and returns counts + TOP-10 +
requires_confirmation + suggested_action. project_id — canonical 16-hex
project selector (required in multi-project mode).

## `emit_scan_started`

```text
emit_scan_started(scope: str='full', commit_sha: str | None=None, llm_model: str | None=None, llm_backend: str | None=None, agent_version: str='', project_id: str | None=None)
```

Start a scan run: returns scan_run_id (ADR-0011 §8).

branch/commit вычисляются сервером из git (детерминированные значения не
доверяются агенту); commit_sha используется как fallback вне git.

## `emit_scan_completed`

```text
emit_scan_completed(scan_run_id: str, counters: dict[str, Any] | None=None, warnings: list[str] | None=None, status: str='completed', verdict: str | None=None, project_id: str | None=None)
```

Complete a scan run with a deterministic verdict (ADR-0011 §3/§8).

verdict НЕ принимается от агента: вычисляется внутри из shown_findings +
GateEngine. Переданный verdict игнорируется с warning (защита от подделки
safe mark). counters: из get_project_counters() или собранные агентом;
если не переданы — считаются сервером детерминированно.

## `get_project_counters`

```text
get_project_counters(project_id: str | None=None)
```

Deterministic passive project counters (read-only walk, ADR-0011 §5).

## `verify_fix`

```text
verify_fix(finding_id: str, status: str, note: str='', project_id: str | None=None)
```

Verify a single finding: rescan the file and match by (logical_id).

status: fixed | not_fixed | wont_fix. ``wont_fix`` requires a note.
Matching — по logical_id (устойчив к сдвигу строк); если identity не
привязана (коллизия logical_id у дублей правила в одном scope) — fallback
на точный fingerprint (поле ``match`` в результате).

Response contract (T12) — agents MUST read ``verified_status``, not ``status``:
  - ``status``           — transport status of the operation: "ok" | "error".
  - ``verified_status``  — canonical verification result:
    fixed | not_fixed | wont_fix.
  - ``verified``         — bool: whether ``reported_status`` agrees with the
    rescan. ``verified=true`` with ``not_fixed`` means "finding is still
    present and the agent's claim was confirmed" — NOT "fix verified".
  - ``new_fingerprints`` — fingerprints still matching the same ``logical_id``
    after the rescan (empty when fixed or wont_fix).

## `verify_fix_batch`

```text
verify_fix_batch(attempts: list[dict[str, Any]], project_id: str | None=None)
```

Verify up to 20 findings; each file is rescanned once.

attempts: [{"finding_id": str, "status": fixed|not_fixed|wont_fix, "note": str}].

Response contract (T12) — agents MUST read per-attempt ``verified_status``,
not the top-level ``status``:
  - ``status``  — transport status of the operation: "ok" | "error".
  - ``results`` — per-attempt outcomes; each item carries ``verified_status``
    (fixed | not_fixed | wont_fix) and ``verified`` (reported == rescan).
  - ``summary`` — counts of outcomes keyed by ``verified_status``.

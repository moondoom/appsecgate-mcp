# Deploying AppSecGate MCP for AI Agents

Guide for connecting the MCP server to AI coding agents (completed task T2,
`docs/history/phase-1-2-completed.md`). Configuration examples are provided in this document;
copy them into your client's config directory. A local Continue config
(`.continue/mcpServers/appsecgate.yaml`) may be kept under `.gitignore` —
Continue remains a supported client, but is not used in development.

## 1. Canonical server name

The MCP server name determines the tool prefix visible in the client:

```
mcp__<server_name>__<tool_name>
```

The canonical name is **`appsecgate`** (no spaces). Example prefixes:

- `mcp__appsecgate__scan_file`
- `mcp__appsecgate__scan_project`
- `mcp__appsecgate__get_fix_context`
- …and so on for all tools.

Spaces and uppercase break the prefix in some clients. All documentation
and configs therefore use `appsecgate` verbatim.

## 2. Prerequisites

- Docker image built: `make docker-build` (from repo root).
  Published image: `moondoom/appsecgate-mcp:0.2.0`.
- The project being scanned is mounted `:ro` in the container.
- Network is disabled (`--network=none`) — scanner rules ship locally
  (Rules Bundle), the server is fully offline.
- For local (Docker-free) development: `uv run appsecgate-mcp`.

### Project identity (T9)

`project_id` is stable across sessions and environments:

- if the project is a git repository, the identity is derived from its name
  (`origin` URL, or the directory name) — no configuration needed, works with
  the `.:/workspace:ro` mount;
- to override it explicitly, pass `--project-alias <name>` (or
  `--project-id <id>`); the same flags are available as
  `APPSECGATE_PROJECT_ALIAS` / `APPSECGATE_PROJECT_ID` env vars.
  An explicit `--project-id` / `APPSECGATE_PROJECT_ID` value must be a
  canonical **16 lowercase hex characters** (`[0-9a-f]{16}`) — the same
  format the server derives itself (`sha256(...)[:16]`). Validation is
  centralized and rejects anything else (uppercase, wrong length,
  non-hex) instead of silently accepting a non-canonical identity. If you
  want a human-readable name, use `--project-alias`, which is hashed into
  the canonical form automatically.

## 3. Common config block

All client examples share the same Docker command. **Optionally** add
`--project-alias <repo-name>` so that different host repositories mapped to
`/workspace` keep independent `project_id` values even when they share the
`appsecgate-data` volume:

```yaml
# Shared block (identical for every client)
type: stdio
command: docker
args:
  - run
  - --rm
  - -i
  - --network=none
  - --read-only
  - --tmpfs=/tmp:size=100M,mode=1777
  - --cap-drop=ALL
  - --security-opt=no-new-privileges:true
  - -v
  - .:/workspace:ro
  - -v
  - appsecgate-cache:/home/appsecgate/.cache
  - -v
  - appsecgate-data:/home/appsecgate/.appsecgate-mcp
  - moondoom/appsecgate-mcp:0.2.0
  - --transport
  - stdio
  - --project
  - /workspace
```

Local (Docker-free) variant for development:

```yaml
type: stdio
command: uv
args:
  - run
  - --directory
  - /absolute/path/to/mcp-server
  - appsecgate-mcp
  - --transport
  - stdio
  - --project
  - /path/to/project
```

> **Caution:** local launch provides **no** isolation (read-only, tmpfs,
> network none). Always use the Docker image for actual use.

## 4. Clients

### Continue

Create `<project>/.continue/mcpServers/appsecgate.yaml`
(or `~/.continue/mcpServers/`) with the following content:

```yaml
name: appsecgate
version: 0.2.0
schema: v1
mcpServers:
  - name: appsecgate
    type: stdio
    command: docker
    args:
      - run
      - --rm
      - -i
      - --network=none
      - --read-only
      - --tmpfs=/tmp:size=100M,mode=1777
      - --cap-drop=ALL
      - --security-opt=no-new-privileges:true
      - -v
      - .:/workspace:ro
      - -v
      - appsecgate-cache:/home/appsecgate/.cache
      - -v
      - appsecgate-data:/home/appsecgate/.appsecgate-mcp
      - moondoom/appsecgate-mcp:0.2.0
      - --transport
      - stdio
      - --project
      - /workspace
    connectionTimeout: 600000
    requestOptions:
      timeout: 600000
```

### Claude Code

Project config file: `<project>/.mcp.json` (or via
`claude mcp add appsecgate -- docker run …`):

```json
{
  "mcpServers": {
    "appsecgate": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i", "--network=none", "--read-only",
        "--tmpfs=/tmp:size=100M,mode=1777", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "-v", ".:/workspace:ro",
        "-v", "appsecgate-cache:/home/appsecgate/.cache",
        "-v", "appsecgate-data:/home/appsecgate/.appsecgate-mcp",
        "moondoom/appsecgate-mcp:0.2.0",
        "--transport", "stdio", "--project", "/workspace"
      ]
    }
  }
}
```

### Cline

Cline (v4.x) reads MCP servers from its **global** config file
`~/.cline/data/settings/cline_mcp_settings.json` — a single file for the CLI,
desktop and VS Code extension. Legacy paths `.cline/mcp_settings.json` and
root-level `mcp_settings.json` are **no longer read**.

Add the `appsecgate` server to `~/.cline/data/settings/cline_mcp_settings.json`:

```json
{
  "mcpServers": {
    "appsecgate": {
      "type": "stdio",
      "command": "docker",
      "args": [
        "run", "--rm", "-i", "--network=none", "--read-only",
        "--tmpfs=/tmp:size=100M,mode=1777", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "-v", "/absolute/path/to/project:/workspace:ro",
        "-v", "appsecgate-cache:/home/appsecgate/.cache",
        "-v", "appsecgate-data:/home/appsecgate/.appsecgate-mcp",
        "moondoom/appsecgate-mcp:0.2.0",
        "--transport", "stdio", "--project", "/workspace"
      ],
      "cwd": "/absolute/path/to/project",
      "env": {},
      "disabled": false,
      "timeout": 600
    }
  }
}
```

Important:

- In the global config, use **absolute paths** for `-v` and `cwd` so the
  bind-mount does not depend on which workspace is open. Relative
  `.:/workspace:ro` only works for per-project `.mcp.json` (see below).
- `timeout` in Cline is specified in seconds (600 = 10 min).
- After editing, restart Cline (or reload the VS Code window) —
  the extension will re-read the config.
- On first connect, Cline may ask for a security confirmation —
  approve the `appsecgate` server.

Alternative (project-scoped): a project-level `.mcp.json` in the workspace root.
Cline reads it and shows servers in a separate MCP tab — each server must be
approved once in the UI. Claude Code uses the same file, so one `.mcp.json`
can serve both clients.

### Cursor

File: `<project>/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "appsecgate": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i", "--network=none", "--read-only",
        "--tmpfs=/tmp:size=100M,mode=1777", "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "-v", ".:/workspace:ro",
        "-v", "appsecgate-cache:/home/appsecgate/.cache",
        "-v", "appsecgate-data:/home/appsecgate/.appsecgate-mcp",
        "moondoom/appsecgate-mcp:0.2.0",
        "--transport", "stdio", "--project", "/workspace"
      ]
    }
  }
}
```

## 5. Finding field dictionary

The server returns findings in a machine-readable format; the agent
should present the "issue name" using `rule_id` + `message`.

| Field | Description | Example |
|---------------|---------|--------|
| `finding_id` | finding identifier for `get_fix_context`/`verify_fix`; **equals `fingerprint`** | `9f3a2c88d1b0e4aa` |
| `rule_id` | scanner rule name — the "issue name" (nomenclature varies per scanner) | `aws-access-token` |
| `rule` | short human-readable rule name (last segment of `rule_id`, T15); present in scan summaries alongside the full `rule_id` | `aws-access-token` |
| `message` | human-readable description from the scanner | `AWS Access Key detected` |
| `severity` | `critical` / `high` / `medium` / `low` / `info` | `high` |
| `category` | `sast` / `secret` / `sca` / `iac` | `secret` |
| `scanner` | which scanner found it: `semgrep` / `gitleaks` / `trufflehog` / `trivy` | `gitleaks` |
| `file_path` | relative path from project root | `src/secrets.py` |
| `line_start` / `line_end` | line range | `12` / `12` |
| `snippet` | code fragment (redacted for secrets) | `aws_key = "AKIA…"` |

Agent recommendation: in summary responses, refer to the issue as
`rule_id` (+ `message` in parentheses), for example:
`aws-access-token` (AWS Access Key detected) in `src/secrets.py:12`.

## Optional: external Semgrep rules

Run `appsecgate-mcp rules list` on the host, then install selected pinned
sources with an explicit language profile and license acceptance:

```bash
appsecgate-mcp rules install \
  --source semgrep --source trailofbits --profile agent300 --accept-licenses
```

Use `--languages python,javascript,go` instead of the profile for a custom
set. Files are filtered once during installation and stored under
`~/.appsecgate-mcp/rules`; unrelated languages and test fixtures are omitted.
No Docker rebuild is required. Add
`APPSECGATE_RULES_DISTRIBUTION_MODE=commercial` to the MCP container environment
and mount the same host data directory used by the install command. For the
named `appsecgate-data` volume, run the install command in a separate networked
container with that volume mounted at `/home/appsecgate/.appsecgate-mcp`.

Review the source licenses before `--accept-licenses`. Semgrep's official rules
permit internal use but not redistribution. `commercial` records this user
choice; it is not a commercial AppSecGate license. Use `rules remove` to remove
a managed source without deleting custom overlay bundles. See
`rules/.external-rules.json` for provenance and hashes.

## 6. Post-installation verification steps

1. Restart the client and open the MCP tool list.
2. Verify that tools with the `mcp__appsecgate__` prefix are visible
   (e.g. `mcp__appsecgate__scan_file`, `mcp__appsecgate__scan_project`).
3. Run `scan_file` on a test file in the project
   (e.g. `mcp-server/tests/fixtures/vuln-project/secrets.py`).
4. Expected response: `meta.scanners_ran` is non-empty, `findings` is a list
   of findings; `meta.errors` is empty.
5. `query_findings_db` for `project_id` — records appear after scan
   (`shown_findings`).
6. `update_config` on a `:ro` mount returns `status: readonly` with a
   recommendation — this is **not an error**. The change is not applied;
   settings can be changed by the user (edit `.appsecgate-mcp/config.yaml` in
   the host project or set `APPSECGATE_*` env vars).

## 7. Troubleshooting

| Symptom | Cause | Action |
|---------|---------|----------|
| Client: "failed to start" / empty response | Image not built or image name mismatch | `make docker-build`; verify the tag in config |
| Tools visible but response is a network error | Project cache in `/tmp` is too large (>100M) or bind-mount permission denied | Check tmpfs size and directory permissions |
| Tools NOT visible | Wrong server name / prefix | Name must be `appsecgate` (no spaces); prefix `mcp__appsecgate__` |
| Tools NOT visible (Cline) | Server not in `~/.cline/data/settings/cline_mcp_settings.json` (legacy path `.cline/mcp_settings.json` is not read) | Add the server to the global file and restart Cline/VS Code |
| `scan_file` returned empty `findings` | Rules did not resolve (offline, Rules Bundle empty) | Check `meta.warnings` and `ruleset_hash`; verify the bundle is in the image |
| `meta.errors` is non-empty | Scanner binary unavailable (semgrep/gitleaks/trivy) | Check the image: `docker run --rm moondoom/appsecgate-mcp semgrep --version` |
| `project_id mismatch` error | `project_path` changed within the same session | New project = new session (invariant #6) |

## 8. Orchestration modes

AppSecGate supports two modes over the same scanners, state machine and gate
matrix (ADR-0008):

| Mode | Decision | Best for | Guarantees |
|---|---|---|---|
| **Agent mode** | The AI agent calls MCP tools and follows `recommended_action` | Local triage, fixes, advisory reports | Adaptive, but LLM-dependent |
| **Classic hard-gate** | `appsecgate-mcp ci` returns an exit code | Protected merge and release | Deterministic and reproducible |

Agent policy is **advisory**: `should_fail` reports the matrix result, while
`policy` selects the recommended next action. It does not enforce a process
exit. For an enforced release or protected-merge decision, use classic mode.

Recommended agent sequence:

1. `scan_diff` or `scan_project`.
2. Get fix context, edit code when permitted, and run `verify_fix_batch`.
3. Call `check_gate(scope="diff", policy="block")` before reporting done.
4. Follow `recommended_action` and report blocked fingerprints with reasons.

Copy `mcp-server/examples/AGENTS.md` into a consumer project to provide these
rules to the agent. Never suppress findings without an explicit user request.
For a headless PR report, copy `.github/workflows/appsecgate-agent.yml`; it
runs Claude Code with only `scan_diff` and `check_gate` allowed. This job is
advisory and does not provide a trustworthy LLM-derived exit code.

### Server-agent report MVP

`appsecgate-agent` is a separate deterministic Python package with no LLM. It
calls `scan_diff`/`scan_project` and `check_gate` over MCP stdio, then renders
Markdown or NDJSON. See `appsecgate-agent/README.md` for the CLI contract and
`.github/workflows/appsecgate-server-agent.yml` for a scheduled report artifact.
Report mode exits `0` after a successful report and `2` on infrastructure
errors; use classic hard-gate when findings must block a pipeline.

### Classic hard-gate (Phase 2, ADR-0004 MS-6)

The same image runs as a deterministic CI gate. It scans the diff against the base branch
and fails the build on blockable findings (severity or "shown locally and not
fixed"). "Shown" always comes from the master server (`GET /v1/findings`):
no master / wrong key → exit 2 (fail-closed; the snapshot channel was removed
by owner decision on 2026-10-31). Exit codes: `0` pass, `1` blocked,
`2` infrastructure error.

```bash
docker run --rm --read-only \
  --tmpfs=/tmp:size=100M,mode=1777 \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  -e APPSECGATE_MASTER_URL="$APPSECGATE_MASTER_URL" \
  -e APPSECGATE_MASTER_API_KEY="$APPSECGATE_MASTER_API_KEY" \
  -e APPSECGATE_PROJECT_ID="$APPSECGATE_PROJECT_ID" \
  -v "$PWD":/workspace:ro \
  moondoom/appsecgate-mcp:0.2.0 \
  ci --project /workspace --base-ref "origin/main" --format text
```

Network is allowed for this CI step only (invariant #2 applies to the MCP
server, `network_mode: none`; CI is a separate host process). Options:
`--base-ref` (default: `gates.ci.diff_base_ref`, i.e. `origin/main`),
`--master-url`/`APPSECGATE_MASTER_URL`, `--api-key`/`APPSECGATE_MASTER_API_KEY`,
`--project-id`/`APPSECGATE_PROJECT_ID`, `--master-timeout` (default 30),
`--format text|ndjson`. Ready-to-use workflows:
`.github/workflows/appsecgate-ci.yml` (PR),
`.github/workflows/appsecgate-release.yml` (release),
`.github/workflows/appsecgate-cron.yml` (scheduled report). The current CLI
scans a diff, so release/cron examples use `HEAD~1`; full-project classic mode
is not implemented yet.

### "Shown" state (from master, not from project files)

CI no longer reads project files (invariant #1: the server never writes them;
the `.appsecgate-mcp/shown.ndjson` snapshot channel was removed). The gate
looks up each diff finding in the master-provided index: fingerprints with
`verified_status: fixed`/`wont_fix` or `suppression_scope: ci`/`global` skip
the `unresolved_local` block; everything else shown and not fixed blocks.


## 9. Sync to master (Phase 2, MS-3–MS-5)

The master server keeps a single source of truth for findings across machines
and CI (ADR-0004). The MCP server itself stays offline (invariant #2:
`network_mode: none`) — the **edge** process synchronizes local state from the host:

```bash
appsecgate-mcp sync \
  --data-dir "$HOME/.appsecgate-mcp" \
  --project-id "your-project-id" \
  --master-url https://appsecgate.example.com \
  --api-key "$APPSECGATE_MASTER_API_KEY"
```

What happens:

1. **Export** — reads `shown_findings.db` (local materialized state) and
   reconstructs lifecycle events (`discovered`, `reaffirmed`, `verify_fixed`,
   `suppressed`, …) per the ADR-0006 matrix. `client_event_id` is a
   deterministic UUID, so re-running produces the same events → idempotent.
2. **Outbox** — events are appended to `~/.appsecgate/sync/outbox.ndjson`
   (durable NDJSON queue, dedup by `client_event_id`). Push is filtered by
   project, so another project's events remain queued for their own API key.
3. **Push** — the queue is POSTed to `{master}/v1/events` (stdlib `urllib`,
   `Authorization: Bearer`). 2xx → removed from the queue; 4xx → quarantined
   to `outbox.ndjson.rejected`; 5xx/network → kept for the next run.
4. **Pull** — CI/global suppressions and the central policy are downloaded to
   the same data-dir. Remote suppressions live separately in
   `remote_suppressions` and apply on the next scan without overwriting local
   suppressions. Policy is stored in `master-policies/<project_id>.json` and
   applies to a new/restarted MCP session with precedence
   `default < project < master < env`.

`--project-id` may be omitted when the database contains exactly one project;
it is required for a multi-project database. For Docker, `--data-dir` must
point to the host location of the same data volume read by the MCP container.
Pull failure keeps the last downloaded state for offline use.

Options: `--batch-size`, `--timeout`, `--dry-run` (local export only: no HTTP,
outbox or pulled-file writes; `--format ndjson` for machine output). Exit codes:
`0` ok, `1` push or pull partially failed (retry next run), `2`
infrastructure/configuration error.

Env overrides: `APPSECGATE_MASTER_URL`, `APPSECGATE_MASTER_API_KEY`,
`APPSECGATE_SYNC_OUTBOX`, `APPSECGATE_DATA_DIR`. REST API is implemented in
MS-4; push/pull edge contract follows ADR-0004 §5.2.

| `update_config` returns `status: readonly` | Project is mounted `:ro` (canonical Docker) — not an error | The change is not applied. Ask the user to edit `.appsecgate-mcp/config.yaml` on the host, mount the project `rw` for local dev, or set `APPSECGATE_*` env vars |
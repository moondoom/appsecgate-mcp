# AppSecGate generic MCP baseline

A **supported distribution level** (ADR-0022 §7.3–7.4), not a reduced fallback:
generic `mcpServers` configuration + the portable `appsecgate` skill +
client-agnostic deterministic `setup`/`doctor` + the canonical workflow. No
native wrapper, hooks, or marketplace plugin are required or installed.

Applies to Claude Code, Codex CLI, Gemini CLI, OpenCode, Copilot (VS Code and
CLI), Roo Code, Zed, Cursor, Cline, Continue, and any MCP-compatible client
that reads a project-scoped `mcpServers` JSON config (`.mcp.json` or the
client's equivalent — pass `--config` to setup when the path differs).

## 1. Install (explicit, confirmed)

Configuration is written only by the deterministic stdlib setup, after an
explicit confirmation. Skill installation alone executes nothing.

```sh
# 1. Propose a plan; nothing changes. Prints a one-time plan digest.
integrations/agent-pack/scripts/setup --client generic \
  --project /path/to/repo --project-id my-project --plan-only

# 2. Apply exactly that plan (one-time digest; missing/expired/replayed refused).
integrations/agent-pack/scripts/setup --approve-plan <digest> --project /path/to/repo

# 3. Verify through real MCP calls (get_config, scan_diff, then check_gate).
integrations/agent-pack/scripts/doctor --client generic --project /path/to/repo
```

Interactive setup (without `--plan-only`) asks for typed `yes` instead of a
digest. Absence of a prompt is not consent. Setup preserves unrelated MCP
servers and settings, refuses project-id mismatches and duplicate AppSecGate
entries with a migration plan, and rolls back touched files if the post-apply
doctor is `not_ready`.

## 2. What setup writes

One project-scoped stdio entry (see `mcp-server.stdio.json` for the shape):

- the project root mounted read-only (`<project-root>:/project:ro`);
- `--network none` (the server is offline by invariant);
- an isolated per-project data directory mounted at `/data`;
- `APPSECGATE_PROJECT_ID` / `APPSECGATE_PROJECT_ALIAS` in `env`;
- the pinned image digest from the release compatibility manifest — never a
  floating `latest` tag.

One MCP server session serves exactly one project. There is no global
connection shared across projects and no project switching inside a session.

Streamable HTTP: the pinned release image speaks MCP stdio only. A streamable
HTTP entry (`url` + `headers`) is a valid generic-MCP shape for future server
builds that expose HTTP, but it is **not certified** for this release; use the
stdio recipe.

## 3. Operate

Point the client at the portable skill directory
`integrations/agent-pack/skills/appsecgate/` (installed per the client's
skill mechanism) and follow `WORKFLOW.md` — the canonical
scan/fix/verify/gate protocol, shared unchanged with every client level.

## 4. Conformance

The supported baseline scenario (ADR-0022 §12) is implemented in
`../../conformance/generic/` and runs without any native client:

```sh
make -C integrations/agent-pack/conformance/generic test          # unit suite
python3 integrations/agent-pack/conformance/generic/run_conformance.py \
  --project /path/to/repo --mode fake      # deterministic, no docker
```

`--mode live` derives the server command from the configured entry and
requires Docker plus the pinned image. A named client earns the "supported"
label only after the §7.5 compatibility smoke (initialize/tools-list,
`get_config`, real `scan_diff`, subsequent `check_gate`) is recorded with the
tested client version.

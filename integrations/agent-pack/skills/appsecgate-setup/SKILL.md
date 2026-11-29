---
name: appsecgate-setup
description: >-
  Install, configure, or repair AppSecGate MCP for the CURRENT project. Use
  only when the user explicitly asks to install or configure AppSecGate.
  Configuration changes are computed and applied by the deterministic stdlib
  setup with an explicit user confirmation — never by this skill itself.
---

# AppSecGate setup

This skill executes nothing by itself. All configuration changes go through
the deterministic setup/doctor executables in the Agent Pack; the user
confirms every plan before anything is written.

## Binding rules

- Never silently: edit client configuration, pull a Docker image, install
  dependencies, enable hooks or new permissions, change workspace trust,
  write master credentials, or modify `AGENTS.md` or project source files.
- Absence of a prompt is not consent.
- Project-specific values (project root, `project_id`, host paths, state
  directory) are produced by setup for the current project only. Never
  hardcode a global project root into shared or plugin-level configuration.
- Setup preserves unrelated MCP servers and existing client settings. It
  refuses project-id mismatches and duplicate AppSecGate entries with a
  migration plan instead of overwriting them.

## Steps

1. Detect the environment: Python 3.12+ on the host, Docker, the current
   project root, and any existing AppSecGate configuration
   (for Kimi Code: `.kimi-code/mcp.json` in the project root).
2. Build and surface a plan:

   ```sh
   <pack>/scripts/setup --client <client> --project <root> --plan-only
   ```

   Show the user the rendered plan and its system-computed digest. The plan
   binds the client, project root/id, exact configuration changes, pinned
   image digest, pack version, and an expiry.
3. Apply only after explicit confirmation:
   - interactive: run setup without `--plan-only`; it prints the plan and
     requires typing `yes`;
   - headless: `<pack>/scripts/setup --approve-plan <digest> --project <root>`.
     The digest is one-time; a missing, expired, or mismatched digest is
     refused.
4. Verify with real MCP calls:

   ```sh
   <pack>/scripts/doctor --client <client> --project <root>
   ```

   Report the per-category result (`setup`, `project`, `environment`,
   `compatibility`, `scanner`). Setup is complete only when doctor is ready.
5. If doctor is `not_ready`, follow each check's `next_action`. A missing
   image yields the exact approved pull command for the pinned digest —
   present it; never pull without user confirmation.

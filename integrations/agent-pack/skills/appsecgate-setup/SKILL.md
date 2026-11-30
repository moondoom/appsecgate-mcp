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

## Locate or bootstrap Agent Pack

A skills-only installation (for example, `npx skills add`) does not include the
setup/doctor executables or a native client package. Never guess `<pack>`.

If the current checkout contains `integrations/agent-pack/scripts/setup`, set
`PACK` to the absolute path of `integrations/agent-pack` and continue. Otherwise,
show the following exact Agent Pack 0.2.0 bootstrap plan and obtain explicit user
confirmation before running it. It writes only to the user cache, downloads over
HTTPS, verifies the release checksum before extraction, and does not configure a
project:

```sh
PACK_VERSION=0.2.0
RELEASE_VERSION=0.2.0-rc2
PACK_HOME="${XDG_CACHE_HOME:-$HOME/.cache}/appsecgate/agent-pack"
PACK="$PACK_HOME/$PACK_VERSION/agent-pack-$PACK_VERSION"
ARCHIVE="$PACK_HOME/$PACK_VERSION/agent-pack-$PACK_VERSION.zip"
RELEASE="https://github.com/moondoom/appsecgate-mcp/releases/download/v$RELEASE_VERSION"

if [ ! -x "$PACK/scripts/setup" ]; then
  mkdir -p "$PACK_HOME/$PACK_VERSION"
  curl --proto '=https' --tlsv1.2 --fail --location \
    "$RELEASE/agent-pack-$PACK_VERSION.zip" --output "$ARCHIVE"
  curl --proto '=https' --tlsv1.2 --fail --location \
    "$RELEASE/agent-pack-$PACK_VERSION.zip.sha256" --output "$ARCHIVE.sha256"
  (cd "$PACK_HOME/$PACK_VERSION" && sha256sum --check "$ARCHIVE.sha256")
  python3 -m zipfile -e "$ARCHIVE" "$PACK_HOME/$PACK_VERSION"
  chmod u+x "$PACK/scripts/setup" "$PACK/scripts/doctor"
fi
test -x "$PACK/scripts/setup" && test -x "$PACK/scripts/doctor"
python3 -c 'import json, sys; p = json.load(open(sys.argv[1], encoding="utf-8")); assert p["pack_version"] == sys.argv[2]' \
  "$PACK/manifest/compatibility.json" "$PACK_VERSION"
```

If the release is unavailable, the checksum fails, or a partial installation
blocks extraction, stop and report the error; do not fall back to `main`, a
floating version, or an unverified archive. Use this absolute `PACK` in every
command below.

## Steps

1. Detect the environment: Python 3.12+ on the host, Docker, the current
   project root, and any existing AppSecGate configuration
   (for Kimi Code: `.kimi-code/mcp.json` in the project root).
2. For Pi only, present `pi install "$PACK/clients/pi"` and install the native
   package only after explicit confirmation. Pi project trust still applies.
   Generic MCP clients need no wrapper; the Kimi plugin is optional for MCP
   setup and is required only for its native hooks and session integration.
3. Build and surface a plan:

   ```sh
   "$PACK/scripts/setup" --client <client> --project <root> --plan-only
   ```

   Show the user the rendered plan and its system-computed digest. The plan
   binds the client, project root/id, exact configuration changes, pinned
   image digest, pack version, and an expiry.
4. Apply only after explicit confirmation:
   - interactive: run setup without `--plan-only`; it prints the plan and
     requires typing `yes`;
   - headless: `"$PACK/scripts/setup" --approve-plan <digest> --project <root>`.
     The digest is one-time; a missing, expired, or mismatched digest is
     refused.
5. Verify with real MCP calls:

   ```sh
   "$PACK/scripts/doctor" --client <client> --project <root>
   ```

   Report the per-category result (`setup`, `project`, `environment`,
   `compatibility`, `scanner`). Setup is complete only when doctor is ready.
6. If doctor is `not_ready`, follow each check's `next_action`. A missing
   image yields the exact approved pull command for the pinned digest —
   present it; never pull without user confirmation.

# AppSecGate Pi Full Agent Pack (AP-2, ADR-0022 §7.2)

Project-scoped Pi package: an MCP-registering extension plus the shared
portable skills. Package installation and project resources remain subject to
Pi **project trust** — the package never changes trust, never runs setup, and
never writes configuration itself.

## Layout

- `package.json` — Pi package manifest (`keywords: ["pi-package"]`, host
  packages in `peerDependencies` only, no runtime dependencies).
- `extensions/appsecgate.ts` — on `session_start`, reads the project-scoped
  `.pi/mcp.json` entry **written by the deterministic setup** and calls
  `pi.registerMcpServer("appsecgate", …)` for the current session directory.
  It refuses (and registers nothing) when the entry is missing, binds a
  different project root, lacks the `:ro` mount, `--network none`, or a
  digest-pinned image. `session_shutdown` unregisters idempotently — one MCP
  connection per project session, no fixed global project root.
- `skills/` — **vendored at build time** from the shared portable skills in
  `integrations/agent-pack/skills/` (`appsecgate`, `appsecgate-setup`); see
  `make vendor`. The sources of truth stay shared with every client.

## Install and setup

A skills-first installation is also supported:

```sh
npx skills add https://github.com/moondoom/appsecgate-mcp \
  --skill appsecgate --skill appsecgate-setup --agent pi --yes
```

Then ask Pi to install AppSecGate for the current project. The setup skill
provides the exact versioned release URL, user-cache destination and checksum
verification for the Agent Pack. This skills command alone installs neither the
MCP server nor this extension.

```sh
# 1. Install the package into the trusted project (Pi project trust applies).
# The setup skill supplies PACK after an existing pack is located or the
# explicitly confirmed, checksum-verified release bootstrap completes.
pi install "$PACK/clients/pi"

# 2. Explicit, confirmed setup writes .pi/mcp.json (never automatic).
"$PACK/scripts/setup" --client pi --project . --plan-only
"$PACK/scripts/setup" --approve-plan <digest> --project .

# 3. Verify through real MCP calls.
"$PACK/scripts/doctor" --client pi --project .
```

Automatic skill loading is best effort. Explicit invocation
(`/skill:appsecgate`, `/skill:appsecgate-setup`) and the deterministic
setup/doctor above remain the supported path. `/appsecgate-status` reports
whether the MCP server is registered for the current project session.

## Local checks (no Pi installation required)

```sh
make -C integrations/agent-pack/clients/pi test     # structural + conformance (fake MCP)
make -C integrations/agent-pack/clients/pi vendor   # copy shared skills into ./skills
```

Live client conformance (`conformance/pi/run_conformance.py --mode live`)
additionally requires the `pi` binary; without it the suite reports
`inconclusive` and Pi keeps no "supported" label (ADR-0022 §7.4).

# AppSecGate Agent Pack — core (AP-0) + Kimi wrapper (AP-1)

Stdlib-only (Python 3.12+) deterministic `setup` and `doctor` per
`docs/adr/ADR-0022-agent-skill-and-plugin-distribution.md` §5–6, §9, plus
the portable Agent Skills and the Kimi Code reference plugin (AP-1).

**Support status:** no client is "Full Agent Pack supported" yet (ADR-0022
§7.4). The Kimi conformance suite is harness/mock only until a live Kimi
Code CLI run passes; see `conformance/kimi/README.md`.

## Layout

- `pack/` — the core library (no third-party dependencies)
  - `plan.py` — project-scoped setup plan; system-computed SHA-256 digest and
    expiry; one-time `--approve-plan <digest>` semantics
  - `setup_core.py` — plan build/apply with explicit confirmation, atomic
    writes, backups and rollback of only the touched files
  - `clients.py` — generic JSON `mcpServers` adapters; preserves unrelated
    servers/settings; refuses project-id mismatches and duplicates with a
    migration plan; generates the canonical hardened container profile:
    `--network none`, `--user 1000:1000`, `--read-only` rootfs,
    `--tmpfs /tmp:size=100M,mode=1777`, `--cap-drop ALL`,
    `--security-opt no-new-privileges`, project mounted `:ro` at `/project`
    with explicit `serve --transport stdio --project /project`,
    `APPSECGATE_MCP_HOME=/data` for isolated state, and a shared per-user
    Trivy DB cache mounted at `/home/appsecgate/.cache/trivy`
    (default `~/.cache/appsecgate/trivy`, override
    `APPSECGATE_TRIVY_CACHE_DIR`). Per-project state (server DBs mounted at
    `/data`, pending plans, backups) lives outside the scanned project tree
    at `~/.cache/appsecgate/agent-pack/projects/<name>-<hash>` (deterministic
    per-project key; override `APPSECGATE_PACK_STATE_DIR`) — state inside the
    project would make every `scan_diff` self-invalidate. Setup pre-creates
    the state and cache directories as the invoking user — docker never
    creates host dirs.
  - `doctor.py` — machine-readable `ready`/`not_ready` report with categories
    `setup`, `project`, `environment`, `compatibility`, `scanner`; the scanner
    category runs real MCP calls (`get_config`, `scan_diff`, then
    `check_gate(scope="diff")` — in that order); the gate check verifies
    actual freshness (`can_complete=true`, no `stale_scan`/`no_scan`
    incomplete payload), not just call success
  - `mcpclient.py` — minimal MCP stdio JSON-RPC client
  - `manifest.py` — release compatibility manifest: pinned `image_digest`
    (never a floating tag), `pack_version`, `mcp_contract_version`,
    `server_version_range`, per-client `client_version_range`, checksums
  - `state.py`, `jsonio.py`, `versions.py`, `cli.py`
- `scripts/setup`, `scripts/doctor` — standalone entrypoints
- `manifest/compatibility.json` — release manifest; **`image_digest` and
  `checksums` are placeholders until a release pipeline pins them**
- `skills/` — portable Agent Skills (AP-1)
  - `appsecgate/SKILL.md` — canonical scan → fix → verify → gate protocol;
    nine core tools, `verified_status` semantics, incomplete/no_scan/
    stale_scan never clean, suppression only on explicit user request
  - `appsecgate/references/tools.md` — **generated** progressive-disclosure
    tool reference (from live `mcp-server` registrations + README table;
    drift fails the build)
  - `appsecgate-setup/SKILL.md` — explicit-invocation setup guidance with a
    versioned, checksum-verified release bootstrap; the skill executes nothing,
    every retrieval and configuration change requires confirmation
  - `tools/generate_tool_reference.py` — stdlib generator/consistency check
- `clients/kimi/` — Kimi Code reference plugin (AP-1): manifest with the
  shared skills, text-only `sessionStart.skill`, one PostToolUse reminder
  hook, **no `mcpServers`** (project binding is setup-generated only);
  `build.py` assembles `dist/appsecgate/`; see `clients/kimi/README.md`
- `conformance/kimi/` — ADR-0022 §12 harness suite (docker shim + fake/
  fixture MCP servers; live Kimi CLI probe when available); see
  `conformance/kimi/README.md`
- `tests/` — stdlib `unittest` suite; `make -C integrations/agent-pack check`

## Usage

```sh
integrations/agent-pack/scripts/setup --client generic --project /path/to/repo \
  --plan-only          # prints a one-time plan digest; project identity is
                       # derived canonically (16-hex, server-equivalent)
integrations/agent-pack/scripts/setup --approve-plan <digest> --project /path/to/repo
integrations/agent-pack/scripts/doctor --client generic --project /path/to/repo
```

### Skills-first guided installation

Install only the portable skills when using an Agent Skills installer:

```sh
npx skills add https://github.com/moondoom/appsecgate-mcp \
  --skill appsecgate --skill appsecgate-setup --agent pi --yes
```

For Kimi Code, replace `--agent pi` with `--agent kimi-code-cli`. This command
does not install the MCP server or the Pi extension. Ask the agent to **install
AppSecGate for the current project**. The setup skill then locates an existing
pack or presents the exact 0.2.0-rc2 distribution bootstrap (pack version
0.2.0), verifies its
checksum, installs the native Pi package when applicable, and continues through
confirmed setup and doctor. Downloading the pack and installing a client package
are separate explicitly confirmed operations.

The bootstrap downloads these release assets into the user cache, never into the
scanned project:

```text
https://github.com/moondoom/appsecgate-mcp/releases/download/v0.2.0-rc2/agent-pack-0.2.0.zip
https://github.com/moondoom/appsecgate-mcp/releases/download/v0.2.0-rc2/agent-pack-0.2.0.zip.sha256
```

`--project-id` is an optional override and must be canonical
(`[0-9a-f]{16}`); otherwise setup refuses with a remediation plan. Without
an override, setup derives the same id the server would:
`sha256('alias:'+alias)[:16]` for `--project-alias`,
`sha256('git:'+repo-name)[:16]` from the git origin/directory name, else
`sha256(realpath(root))[:16]`.

Exit codes: setup `0` applied / `1` failed or rolled back / `2` refused;
doctor `0` ready / `3` not_ready. All output is JSON with `--json`.

Pass `--client-version <x.y.z>` to setup and doctor so doctor can check the
installed client against the manifest `client_version_range`; without it a
version-bounded client (e.g. kimi) is reported `not_ready` and setup rolls
back after the post-apply doctor.

## Make targets

| Target | What it does |
|--------|--------------|
| `make check` | tests + reference drift check + Kimi plugin build + Kimi conformance suite |
| `make test` | the core `unittest` suite |
| `make references` / `references-check` | regenerate / verify the tool reference |
| `make kimi-plugin` | assemble `clients/kimi/dist/appsecgate/` |
| `make conformance-kimi` | run the ADR-0022 §12 Kimi harness suite |
| `make dist` | build a reproducible base ZIP and external SHA-256 sidecar |

The installation skill executes nothing: configuration changes happen only
through an explicit interactive confirmation or a one-time approved plan
digest. Absence of a prompt is not consent.

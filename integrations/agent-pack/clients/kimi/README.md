# Kimi Code wrapper (AP-1 reference plugin)

Thin Kimi Code packaging over the shared Agent Pack core and skills
(ADR-0022 §7.1). The wrapper contains only client integration metadata and
one hook; the canonical skills live in `../../skills/`, the deterministic
setup/doctor in `../../pack/`.

**Support status: NOT yet "Full Agent Pack supported".** The conformance
suite in `../../conformance/kimi/` currently runs harness/mock scenarios
only; a live Kimi Code CLI run is still pending. See §7.4 of ADR-0022 —
no client receives the supported label before its full conformance suite
passes against the real client.

## Layout

- `kimi.plugin.json` — plugin manifest: the two shared skills,
  `sessionStart.skill: appsecgate` (text-only guidance; it executes no
  setup), and the single required `PostToolUse` reminder hook.
- `hooks/post_edit_reminder.py` — stdlib observation-only hook; prints the
  gate reminder after Edit/Write. Latency budget (pre-registered):
  200 ms mean / 1000 ms max per firing, enforced by the conformance suite.
- `build.py` — assembles a self-contained plugin into `dist/appsecgate/`
  (Kimi requires skills inside the plugin root).
- The manifest declares **no `mcpServers`**: project-specific values
  (project root, project_id, state dir, pinned image) are generated only by
  the confirmed per-project setup into `.kimi-code/mcp.json`. A global
  plugin install must not bind every workspace to one project root
  (ADR-0022 §7.1).

## Install (manual, per user)

```sh
python3 clients/kimi/build.py          # from integrations/agent-pack
# then inside Kimi Code:
#   /plugins install <abs path to integrations/agent-pack/clients/kimi/dist/appsecgate>
#   /reload
```

Installing the plugin runs no setup code and changes no project. In a new
session the `appsecgate` skill is loaded as text guidance; when the user
asks to set up AppSecGate, the `appsecgate-setup` skill drives
`../../scripts/setup` / `doctor` with an explicit confirmation boundary.

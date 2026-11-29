# Pi Full Agent Pack conformance

Full-suite conformance for the AP-2 reference package (ADR-0022 §7.2, §12).
Three layers:

1. **Structural** (`pi_structural.py`) — no Pi installation required:
   - `pi_manifest`: `package.json` valid, `keywords: ["pi-package"]`, semver
     version, declared extensions exist, `./skills` declared, no runtime
     dependencies, host packages only in `peerDependencies` with `"*"`.
   - `pi_shared_skills`: vendored `skills/` contains `appsecgate` and
     `appsecgate-setup` (`SKILL.md` each); `inconclusive` while the shared
     skills are AP-1 work in progress — vendoring is wired via
     `make -C clients/pi vendor` and the release build.
   - `pi_extension_trust_boundary`: the extension registers MCP for the
     current session directory (`ctx.cwd`), requires the `:ro` mount,
     `--network none`, digest-pinned image and `APPSECGATE_PROJECT_ID`;
     releases the registration on `session_shutdown`; and contains **no**
     config writes, process spawning, network access, trust modification, or
     fixed global project root.
2. **Baseline scenarios** (shared harness from `conformance/generic`) run
   with client `pi` (`.pi/mcp.json`): explicit setup/confirmation, real MCP
   discovery, scan/fix/verify/gate, missing server / failed scan / false fix
   → `inconclusive`, `no_scan`/`stale_scan`, no implicit suppression,
   shutdown/one-project ownership.
3. **Live client** (`--mode live`): requires the `pi` binary and the
   configured project entry. Without it the report is `inconclusive` — Pi is
   **not** labelled "supported" until the full live suite passes against a
   named Pi version (ADR-0022 §7.4).

## Run

```sh
make -C integrations/agent-pack/conformance/pi test               # unit suite
make -C integrations/agent-pack/conformance/pi conformance-fake   # full report
python3 run_conformance.py --project <repo> --mode live --client-version <pi-version>
```

Exit codes: `0` pass, `1` fail, `3` inconclusive.

"""Pi Full Agent Pack conformance suite (ADR-0022 §7.2, §12 full suite).

Layers:
1. structural checks on clients/pi (manifest, skills, extension trust
   boundary) — no Pi installation required;
2. the generic MCP baseline scenarios run with client "pi" (explicit
   setup/confirmation, real MCP discovery, scan/fix/verify/gate,
   missing-server/failed-scan/false-fix → inconclusive, no_scan/stale_scan,
   no implicit suppression, shutdown/one-project ownership);
3. ``--mode live`` additionally requires the ``pi`` binary and the configured
   project entry. Without a real Pi client the suite reports ``inconclusive``
   and Pi keeps no "supported" label (ADR-0022 §7.4).

    python3 run_conformance.py --project /path/to/repo --mode fake
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENERIC_DIR = HERE.parent / "generic"
for p in (str(HERE), str(GENERIC_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from conflib import FAIL, INCONCLUSIVE, PASS  # noqa: E402
from pi_structural import structural_scenarios  # noqa: E402
from suite import run_baseline, server_command_from_config  # noqa: E402

AGENT_PACK_ROOT = HERE.parents[1]
if str(AGENT_PACK_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_PACK_ROOT))

from pack import PACK_VERSION  # noqa: E402
from pack.mcpclient import McpError  # noqa: E402


def build_report(project: Path, mode: str, client_version: str | None,
                 config_override: str | None) -> dict:
    notes: list[str] = []
    scenarios = structural_scenarios()
    command = env = None
    pi_binary = shutil.which("pi")
    if mode == "live":
        if pi_binary is None:
            notes.append("pi binary not found; live client run skipped — "
                         "Pi is NOT certified until the full live suite passes")
        else:
            try:
                command, env = server_command_from_config("pi", project, config_override)
            except McpError as exc:
                notes.append(f"cannot derive live server command: {exc}")
    baseline = run_baseline("pi", project, command=command, env=env,
                            live=mode == "live" and command is not None)
    report_scenarios = [{"name": s.name, "status": s.status, "evidence": s.evidence}
                        for s in scenarios]
    report_scenarios.extend(baseline["scenarios"])
    overall = PASS
    if any(s["status"] == FAIL for s in report_scenarios):
        overall = FAIL
    elif any(s["status"] == INCONCLUSIVE for s in report_scenarios):
        overall = INCONCLUSIVE
    live = mode == "live" and pi_binary is not None and command is not None
    if mode == "live" and not live:
        overall = INCONCLUSIVE
    return {
        "client": "pi",
        "client_version": client_version,
        "pi_binary": pi_binary,
        "pack_version": PACK_VERSION,
        "mode": mode,
        "live": live,
        "overall": overall,
        "notes": notes,
        "scenarios": report_scenarios,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pi run_conformance")
    p.add_argument("--project", default=".")
    p.add_argument("--config", default=None)
    p.add_argument("--client-version", default=None)
    p.add_argument("--mode", choices=["fake", "live"], default="fake")
    p.add_argument("--out", default=None)
    args = p.parse_args(argv)
    report = build_report(Path(args.project).resolve(), args.mode,
                          args.client_version, args.config)
    text = json.dumps(report, indent=2, sort_keys=True)
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    return 0 if report["overall"] == "pass" else (1 if report["overall"] == "fail" else 3)


if __name__ == "__main__":
    raise SystemExit(main())

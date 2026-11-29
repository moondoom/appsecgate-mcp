"""CLI for the generic MCP baseline conformance suite (ADR-0022 §12).

    python3 run_conformance.py --project /path/to/repo --mode fake
    python3 run_conformance.py --project /path/to/repo --mode live \
        [--client generic] [--config PATH] [--out report.json]

Fake mode is deterministic and needs no Docker; it emulates the server
(including the AP-0B gate contract). Live mode derives the server command
from the configured project entry and exercises the real image; a missing
server or failed scan yields ``inconclusive``, never a clean claim.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from harness import run_baseline, server_command_from_config  # noqa: E402

AGENT_PACK_ROOT = Path(__file__).resolve().parents[2]
if str(AGENT_PACK_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_PACK_ROOT))

from pack import PACK_VERSION  # noqa: E402
from pack.mcpclient import McpError  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="run_conformance")
    p.add_argument("--client", default="generic")
    p.add_argument("--client-version", default=None)
    p.add_argument("--project", default=".")
    p.add_argument("--config", default=None)
    p.add_argument("--mode", choices=["fake", "live"], default="fake")
    p.add_argument("--out", default=None, help="also write the JSON report here")
    args = p.parse_args(argv)

    command = env = None
    notes: list[str] = []
    if args.mode == "live":
        try:
            command, env = server_command_from_config(args.client, Path(args.project),
                                                      args.config)
        except McpError as exc:
            command = None
            notes.append(f"cannot derive live server command: {exc}")
    report = run_baseline(args.client, Path(args.project).resolve(),
                          command=command, env=env, live=args.mode == "live")
    report["pack_version"] = PACK_VERSION
    report["client_version"] = args.client_version
    report["live"] = args.mode == "live" and command is not None
    report["notes"] = notes
    text = json.dumps(report, indent=2, sort_keys=True)
    print(text)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
    return 0 if report["overall"] == "pass" else (1 if report["overall"] == "fail" else 3)


if __name__ == "__main__":
    raise SystemExit(main())

"""Kimi Full Agent Pack conformance runner (ADR-0022 §12).

Executes the harness/mock scenario suite and prints a machine-readable JSON
report. Exit code 0 = no failed scenario. ``skip`` marks unavailable live
dependencies; ``known_gap`` marks defects recorded for the core owners,
which do not fail the suite but are always reported.

Support claim: until ``live_client_probe`` passes against a real Kimi Code
CLI and the full suite is green in that environment, Kimi is NOT a
supported Full Agent Pack client — this runner never upgrades that claim.
"""

from __future__ import annotations

import json
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from env import Harness  # noqa: E402
from scenarios_protocol import SCENARIOS as PROTOCOL_SCENARIOS  # noqa: E402
from scenarios_setup import SCENARIOS as SETUP_SCENARIOS  # noqa: E402


def main() -> int:
    h = Harness()
    started = time.monotonic()
    try:
        for scenario in (*SETUP_SCENARIOS, *PROTOCOL_SCENARIOS):
            try:
                scenario(h)
            except Exception as exc:  # a crashing scenario is a failed scenario
                traceback.print_exc()
                h.record(scenario.__name__, "fail", f"harness error: {exc}")
    finally:
        h.cleanup()

    failed = [r for r in h.results if r["status"] == "fail"]
    report = {
        "suite": "kimi-full-agent-pack",
        "adr": "ADR-0022 §12",
        "duration_s": round(time.monotonic() - started, 2),
        "live_client": any(
            r["name"] == "live_client_probe" and r["status"] == "pass" for r in h.results
        ),
        "scenarios": h.results,
        "summary": {
            "pass": sum(1 for r in h.results if r["status"] == "pass"),
            "fail": len(failed),
            "skip": sum(1 for r in h.results if r["status"] == "skip"),
            "known_gap": sum(1 for r in h.results if r["status"] == "known_gap"),
        },
        "support_claim": (
            "Kimi Full Agent Pack: harness/mock conformance only. NOT supported "
            "until the live Kimi CLI run passes the full suite."
        ),
    }
    print(json.dumps(report, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())

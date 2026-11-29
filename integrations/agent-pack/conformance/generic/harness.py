"""Facade for the generic MCP baseline conformance harness.

Implementation is split per repo file-size limits:
``conflib.py`` (transport + verdict computation), ``scenarios.py``
(individual ADR-0022 §12 scenarios), ``suite.py`` (report assembly).
"""

from __future__ import annotations

from conflib import (  # noqa: F401
    CORE_TOOLS,
    FAIL,
    INCONCLUSIVE,
    PASS,
    Scenario,
    classify_verify,
    extract_content,
    fake_command,
    gate_incomplete_reasons,
    gate_is_clean,
)
from scenarios import (  # noqa: F401
    scenario_discovery,
    scenario_ownership,
    scenario_setup_confirmation,
    scenario_stale_scan,
    scenario_stale_scan_live,
    scenario_workflow,
)
from suite import run_baseline, server_command_from_config  # noqa: F401

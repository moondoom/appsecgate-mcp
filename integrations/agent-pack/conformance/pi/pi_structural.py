"""Structural conformance checks for the Pi package (clients/pi).

These verify what can be verified without a Pi installation: manifest
shape, skill vendoring, and the extension's trust boundary (registers MCP
for the current session directory only; never writes config, never runs
setup, never touches project trust, no network, no fixed global root).
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

GENERIC_DIR = Path(__file__).resolve().parents[1] / "generic"
if str(GENERIC_DIR) not in sys.path:
    sys.path.insert(0, str(GENERIC_DIR))

from conflib import FAIL, INCONCLUSIVE, PASS, Scenario  # noqa: E402

PI_PACKAGE = Path(__file__).resolve().parents[2] / "clients" / "pi"
SHARED_SKILLS = Path(__file__).resolve().parents[2] / "skills"

HOST_PACKAGES = {
    "@earendil-works/pi-ai", "@earendil-works/pi-agent-core",
    "@earendil-works/pi-coding-agent", "@earendil-works/pi-tui", "typebox",
}

REQUIRED_EXTENSION_MARKERS = [
    'SERVER_NAME = "appsecgate"',
    "pi.registerMcpServer(",
    "pi.unregisterMcpServer(",
    '"session_start"',
    '"session_shutdown"',
    "ctx.cwd",
    ":/project:ro",
    "--network",
    "APPSECGATE_PROJECT_ID",
    "@sha256:",
]

# The extension must never: write config, auto-run setup, spawn processes,
# use the network, change trust, or bind a fixed global project root.
FORBIDDEN_EXTENSION_PATTERNS = [
    r"writeFileSync", r"child_process", r"execSync", r"\bspawn\b",
    r"\bfetch\(", r"https?://", r"setTrust", r"project_trust",
    r"homedir\(", r"\bapprove-plan\b",
]


def _load_manifest() -> tuple[dict | None, str]:
    path = PI_PACKAGE / "package.json"
    if not path.is_file():
        return None, f"{path} missing"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return None, f"package.json invalid: {exc}"
    return data, ""


def check_manifest() -> Scenario:
    data, error = _load_manifest()
    if data is None:
        return Scenario("pi_manifest", FAIL, {"error": error})
    ev: dict[str, bool | str] = {}
    ev["keywords_pi_package"] = "pi-package" in data.get("keywords", [])
    ev["semver_version"] = bool(re.fullmatch(r"\d+\.\d+\.\d+", str(data.get("version", ""))))
    pi = data.get("pi", {})
    ext_globs = pi.get("extensions", [])
    declared = [g for g in ext_globs if not g.startswith("!")]
    ev["extensions_declared"] = bool(declared)
    matched = sorted((PI_PACKAGE / "extensions").glob("*.ts"))
    ev["extensions_exist"] = bool(matched)
    ev["skills_declared"] = "./skills" in pi.get("skills", [])
    deps = data.get("dependencies", {})
    ev["no_runtime_dependencies"] = not deps
    peers = data.get("peerDependencies", {})
    ev["host_packages_peer_only"] = (
        not (HOST_PACKAGES & set(deps))
        and all(v == "*" for k, v in peers.items() if k in HOST_PACKAGES)
    )
    ok = all(v is True for v in ev.values())
    return Scenario("pi_manifest", PASS if ok else FAIL, ev)


def check_skills() -> Scenario:
    vendored = PI_PACKAGE / "skills"
    expected = {"appsecgate", "appsecgate-setup"}
    if vendored.is_dir():
        found = {p.name for p in vendored.iterdir()
                 if p.is_dir() and (p / "SKILL.md").is_file()}
        missing = sorted(expected - found)
        status = PASS if not missing else FAIL
        return Scenario("pi_shared_skills", status,
                        {"vendored": sorted(found), "missing": missing})
    if SHARED_SKILLS.is_dir():
        return Scenario("pi_shared_skills", INCONCLUSIVE,
                        {"note": "shared skills exist but are not vendored; "
                                 "run `make -C clients/pi vendor` (or the release build)"})
    return Scenario("pi_shared_skills", INCONCLUSIVE,
                    {"note": "shared skills ../../skills not present yet (AP-1 in "
                             "progress); manifest declares ./skills and vendoring is "
                             "wired in the package Makefile"})


def check_extension() -> Scenario:
    files = sorted((PI_PACKAGE / "extensions").glob("*.ts"))
    if not files:
        return Scenario("pi_extension_trust_boundary", FAIL, {"error": "no extension .ts"})
    src = "\n".join(f.read_text(encoding="utf-8") for f in files)
    missing = [m for m in REQUIRED_EXTENSION_MARKERS if m not in src]
    forbidden = [p for p in FORBIDDEN_EXTENSION_PATTERNS if re.search(p, src)]
    ev = {"files": [f.name for f in files], "missing_markers": missing,
          "forbidden_patterns": forbidden}
    ok = not missing and not forbidden
    return Scenario("pi_extension_trust_boundary", PASS if ok else FAIL, ev)


def structural_scenarios() -> list[Scenario]:
    return [check_manifest(), check_skills(), check_extension()]

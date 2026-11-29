"""Assemble the Kimi plugin directory from the canonical pack sources.

The Kimi plugin must be self-contained (skills inside the plugin root), so
this copies the shared ``skills/`` and the wrapper's manifest/hooks into
``clients/kimi/dist/appsecgate/`` deterministically. Stdlib only; the build
executes nothing from the copied content.
"""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

WRAPPER = Path(__file__).resolve().parent
PACK_ROOT = WRAPPER.parent.parent
DIST = WRAPPER / "dist" / "appsecgate"

SKILL_NAMES = ("appsecgate", "appsecgate-setup")


def build() -> dict:
    if DIST.exists():
        shutil.rmtree(DIST)
    (DIST / "skills").mkdir(parents=True)
    (DIST / "hooks").mkdir(parents=True)

    shutil.copy2(WRAPPER / "kimi.plugin.json", DIST / "kimi.plugin.json")
    for name in SKILL_NAMES:
        shutil.copytree(PACK_ROOT / "skills" / name, DIST / "skills" / name)
    shutil.copy2(
        WRAPPER / "hooks" / "post_edit_reminder.py", DIST / "hooks" / "post_edit_reminder.py"
    )

    manifest = json.loads((DIST / "kimi.plugin.json").read_text(encoding="utf-8"))
    problems = []
    for name in SKILL_NAMES:
        if not (DIST / "skills" / name / "SKILL.md").is_file():
            problems.append(f"missing skill {name}")
    if manifest.get("sessionStart", {}).get("skill") not in SKILL_NAMES:
        problems.append("sessionStart.skill does not reference a bundled skill")
    if manifest.get("mcpServers"):
        problems.append("manifest must not declare mcpServers (ADR-0022 §7.1)")
    if problems:
        shutil.rmtree(DIST)
        raise SystemExit(f"plugin assembly refused: {'; '.join(problems)}")
    files = sorted(str(p.relative_to(DIST)) for p in DIST.rglob("*") if p.is_file())
    return {"plugin_root": str(DIST), "files": files}


if __name__ == "__main__":
    result = build()
    print(json.dumps(result, indent=2))
    if not result["files"]:
        sys.exit(1)

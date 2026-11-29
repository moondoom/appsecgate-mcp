"""Generate the skill tool reference from live MCP server registrations.

Sources of truth, cross-checked (ADR-0022 §4.2 — drift fails the build):
  a) README.md ``## MCP tools (N)`` table;
  b) live registrations: ``@mcp.tool`` functions + docstrings parsed with AST
     from ``mcp-server/src/appsecgate_mcp/server/tools/`` (no server import,
     no side effects);
  c) ``skills/appsecgate/references/tools.md`` (this generator's output);
  d) the nine core tools named in ``skills/appsecgate/SKILL.md``.

Stdlib only. ``--check`` verifies the committed reference is up to date;
without it the reference is rewritten deterministically.
"""

from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
TOOLS_DIR = REPO_ROOT / "mcp-server" / "src" / "appsecgate_mcp" / "server" / "tools"
README = REPO_ROOT / "README.md"
SKILL = REPO_ROOT / "integrations" / "agent-pack" / "skills" / "appsecgate" / "SKILL.md"
REFERENCE = (
    REPO_ROOT / "integrations" / "agent-pack" / "skills" / "appsecgate" / "references" / "tools.md"
)

CORE_TOOLS = (
    "scan_diff",
    "scan_file",
    "scan_project",
    "get_fix_context_batch",
    "verify_fix_batch",
    "check_gate",
    "get_scan_findings",
    "suppress_finding",
    "submit_feedback",
)

_README_ROW = re.compile(r"^\|\s*`([a-z_]+)`\s*\|")
_README_HEADER = re.compile(r"^## MCP tools \((\d+)\)")


class DriftError(Exception):
    pass


def _registration_order() -> list[str]:
    """Module import order in tools/__init__.py = FastMCP registration order."""
    tree = ast.parse((TOOLS_DIR / "__init__.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "appsecgate_mcp.server.tools":
            return [alias.name for alias in node.names if alias.name != "annotations"]
    raise DriftError("cannot find tool module imports in tools/__init__.py")


def _module_tools(module: str) -> list[tuple[str, str, str]]:
    """(name, signature, docstring) for each @mcp.tool function in a module."""
    path = TOOLS_DIR / f"{module}.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    out = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for dec in node.decorator_list:
            func = dec.func if isinstance(dec, ast.Call) else dec
            if (
                isinstance(func, ast.Attribute)
                and func.attr == "tool"
                and isinstance(func.value, ast.Name)
                and func.value.id == "mcp"
            ):
                out.append((node.name, ast.unparse(node.args), ast.get_docstring(node) or ""))
    return out


def live_tools() -> list[tuple[str, str, str]]:
    tools: list[tuple[str, str, str]] = []
    for module in _registration_order():
        tools.extend(_module_tools(module))
    return tools


def readme_tools() -> tuple[int, list[str]]:
    count = -1
    names: list[str] = []
    in_section = False
    for line in README.read_text(encoding="utf-8").splitlines():
        m = _README_HEADER.match(line)
        if m:
            count = int(m.group(1))
            in_section = True
            continue
        if in_section and line.startswith("## "):
            break
        if in_section:
            row = _README_ROW.match(line)
            if row:
                names.append(row.group(1))
    return count, names


def render(tools: list[tuple[str, str, str]]) -> str:
    lines = [
        "# AppSecGate MCP tool reference",
        "",
        "<!-- GENERATED FILE — do not edit by hand.",
        "     Regenerate: make -C integrations/agent-pack references",
        "     Source: mcp-server/src/appsecgate_mcp/server/tools/ live registrations.",
        "     Drift between README, registrations, and this file fails the build. -->",
        "",
        f"{len(tools)} tools in registration order. The nine core tools are in"
        " `../SKILL.md`; everything here is progressive disclosure.",
        "",
    ]
    for name, signature, doc in tools:
        lines.append(f"## `{name}`")
        lines.append("")
        lines.append("```text")
        lines.append(f"{name}({signature})")
        lines.append("```")
        lines.append("")
        if doc:
            lines.append(doc)
            lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="fail on drift, do not write")
    args = parser.parse_args()

    tools = live_tools()
    live_names = [t[0] for t in tools]
    problems: list[str] = []

    if len(set(live_names)) != len(live_names):
        problems.append("duplicate live tool registrations")

    count, readme_names = readme_tools()
    if count != len(readme_names):
        problems.append(f"README header says {count} tools, table lists {len(readme_names)}")
    if set(readme_names) != set(live_names):
        problems.append(
            "README table != live registrations: "
            f"only in README: {sorted(set(readme_names) - set(live_names))}, "
            f"only in code: {sorted(set(live_names) - set(readme_names))}"
        )

    skill_text = SKILL.read_text(encoding="utf-8")
    for name in CORE_TOOLS:
        if name not in live_names:
            problems.append(f"core tool {name} missing from live registrations")
        if f"`{name}`" not in skill_text:
            problems.append(f"core tool {name} missing from SKILL.md")

    content = render(tools)
    if args.check:
        if not REFERENCE.is_file():
            problems.append(f"{REFERENCE} missing; run the generator")
        elif REFERENCE.read_text(encoding="utf-8") != content:
            problems.append(f"{REFERENCE} is stale; regenerate it")
    else:
        REFERENCE.parent.mkdir(parents=True, exist_ok=True)
        REFERENCE.write_text(content, encoding="utf-8")
        print(f"wrote {REFERENCE} ({len(tools)} tools)")

    if problems:
        for p in problems:
            print(f"DRIFT: {p}", file=sys.stderr)
        return 1
    print(f"tool reference consistent: {len(tools)} tools")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

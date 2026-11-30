"""Сверка документации с реальным состоянием MCP-сервера.

Список инструментов в README должен совпадать с mcp.list_tools(). Расхождение
валит тест, а значит и make check.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

from appsecgate_mcp.server import mcp

README = Path(__file__).resolve().parents[2] / "README.md"


def _readme_tool_names() -> set[str]:
    text = README.read_text(encoding="utf-8")
    header_match = re.search(r"## MCP tools \((\d+)\)", text)
    assert header_match, "в README нет заголовка «## MCP tools (17)»"
    section_start = header_match.end()
    next_header = re.search(r"\n## ", text[section_start:])
    section_text = (
        text[section_start : section_start + next_header.start()]
        if next_header
        else text[section_start:]
    )
    # Only table rows count: a tool is documented as the backticked name in the
    # first cell of a `| `name` | ... |` row. Backticked prose inside
    # description cells (e.g. `project_id`) is not a tool name.
    return set(re.findall(r"^\|\s*`([a-z_]+)`\s*\|", section_text, flags=re.MULTILINE))


def _registered_tool_names() -> set[str]:
    tools = asyncio.run(mcp.list_tools())
    return {tool.name for tool in tools}


def test_readme_tools_match_list_tools() -> None:
    assert _readme_tool_names() == _registered_tool_names()


def test_exactly_twenty_four_tools() -> None:
    # 17 базовых + 7 observability/advisory (ADR-0011, RSS-3).
    assert len(_registered_tool_names()) == 24


def test_hooks_are_not_mcp_tools() -> None:
    registered = _registered_tool_names()
    assert not {"session_start", "pre_tool_use", "post_tool_use"} & registered


def test_tool_table_parser_ignores_prose_backticks() -> None:
    # Backticked prose in description cells or plain text must not be parsed
    # as a documented tool, while a missing or extra table row is detected.
    section = (
        "| Tool | What it does |\n"
        "|------|--------------|\n"
        "| `scan_file` | Scan a file; pass `project_id` in multi-project mode. |\n"
        "\n"
        "Outside the table, `fake_tool` is just prose.\n"
    )
    rows = set(re.findall(r"^\|\s*`([a-z_]+)`\s*\|", section, flags=re.MULTILINE))
    assert rows == {"scan_file"}


def test_multi_project_tools_documented_separately() -> None:
    # ADR-0027 opt-in multi-project mode adds four management tools (28 total).
    # They are documented outside the single-project table and must not be
    # counted as single-project tools.
    multi_project_tools = {
        "list_projects",
        "register_project",
        "update_project",
        "detach_project",
    }
    text = README.read_text(encoding="utf-8")
    for name in multi_project_tools:
        assert f"`{name}`" in text, f"{name} is not documented in README.md"
    assert not (multi_project_tools & _readme_tool_names())

"""Регистрация MCP-тулов.

Порядок импорта модулей = порядок регистрации тулов в FastMCP
(совпадает с порядком в исходном ``server.py``).
"""

from __future__ import annotations

from appsecgate_mcp.server.tools import (  # noqa: F401
    advisory,
    config,
    context,
    feedback,
    files,
    gate,
    history,
    inventory,
    multiproject_mgmt,
    query,
    scan,
    scan_run,
    verify,
)

"""Импорт SARIF-отчётов внешних сканеров (ADR-0021).

Host-side команда `appsecgate-mcp import` — парсер, а не сканер: без сети,
без LLM, без записи в проект. Находки проходят стандартный pipeline
(fingerprint, dedup, suppression, shown journal, negative-merge).
"""

from appsecgate_mcp.importer.sarif import (
    SarifParseError,
    load_sarif,
    map_run,
    scanner_names,
)

__all__ = ["SarifParseError", "load_sarif", "map_run", "scanner_names"]

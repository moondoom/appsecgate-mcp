"""Action log server-agent (AG-9, ADR-0009 §13): локальный журнал + push на master.

Каждый вызов MCP-тула фиксируется записью ``{client_event_id, tool, status,
duration_sec, at}``. Журнал пишется локально (NDJSON) и опционально пушится
на master (``POST /v1/audit``); ``client_event_id`` даёт идемпотентность
повторного push.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(slots=True)
class ActionLog:
    """Журнал действий одного прогона server-agent."""

    scope: str
    policy: str
    run_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    started_at: str = field(default_factory=_utc_now)
    entries: list[dict[str, Any]] = field(default_factory=list)

    def record(self, tool: str, status: str, duration_sec: float) -> None:
        self.entries.append(
            {
                "client_event_id": str(uuid.uuid4()),
                "run_id": self.run_id,
                "tool": tool,
                "status": status,
                "duration_sec": round(duration_sec, 3),
                "at": _utc_now(),
            }
        )

    def write_ndjson(self, path: str | Path) -> None:
        """Локальный журнал: одна строка — одно действие (append-формат)."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as fh:
            for entry in self.entries:
                fh.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")

"""Push action log на master (AG-9): POST /v1/audit, stdlib urllib.

Сеть — только здесь и только по явной конфигурации (--master-url); сам
agent-прогон остаётся локальным (как edge sync, ADR-0004 §4.2).
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any


class AuditPushError(RuntimeError):
    """Master недоступен или отклонил push action log."""


def push_action_log(
    master_url: str,
    api_key: str,
    entries: list[dict[str, Any]],
    *,
    timeout: float = 30,
) -> dict[str, Any]:
    """Пушит записи action log; возвращает ответ master (recorded/duplicates)."""
    if not entries:
        return {"recorded": 0, "duplicates": 0}
    payload = {
        "entries": [
            {
                "client_event_id": entry["client_event_id"],
                "tool": entry["tool"],
                "status": entry["status"],
                "at": entry["at"],
                "duration_sec": entry.get("duration_sec"),
            }
            for entry in entries
        ]
    }
    request = urllib.request.Request(
        f"{master_url.rstrip('/')}/v1/audit",
        data=json.dumps(payload).encode(),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            result = json.load(response)
    except urllib.error.HTTPError as exc:
        raise AuditPushError(f"POST /v1/audit: HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AuditPushError(f"POST /v1/audit: {exc}") from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise AuditPushError("POST /v1/audit: invalid JSON response") from exc
    if not isinstance(result, dict):
        raise AuditPushError("POST /v1/audit: response must be a JSON object")
    return result

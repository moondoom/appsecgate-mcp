"""Регрессионные тесты project_id injection (cross-project isolation, HIGH fix).

``run_query`` вставляет ``project_id`` как SQL literal в автофильтр, поэтому
на границе storage принимается только канонический формат (16 lowercase hex,
sha256-hexdigest[:16]). Malformed payload отклоняется до ``_finalize``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsecgate_mcp import server
from appsecgate_mcp.models.finding import Category, Finding, Severity
from appsecgate_mcp.storage.db import Database
from appsecgate_mcp.storage.query import ReadOnlyQueryError, init_views, run_query
from appsecgate_mcp.storage.stores import (
    FindingContextStore,
    FindingIdentityStore,
    ProjectsStore,
    ShownFindingsStore,
    SqlAuditLogStore,
)

_PID_1 = "1a2b3c4d5e6f7081"
_PID_2 = "2b3c4d5e6f708192"


def _make_finding(fp: str, *, category=Category.SAST, line_start=3, line_end=4) -> Finding:
    return Finding(
        fingerprint=fp,
        rule_id="test.rule",
        severity=Severity.HIGH,
        file_path="app.py",
        line_start=line_start,
        line_end=line_end,
        message="weak md5",
        scanner="semgrep",
        category=category,
        snippet="hashlib.md5(...)",
    )


def _setup_db(tmp_path: Path) -> tuple[Database, Path]:
    db = Database(tmp_path / "shown.db")
    db.connect()
    ShownFindingsStore(db, _PID_1).init_schema()
    FindingIdentityStore(db).init_schema()
    FindingContextStore(db).init_schema()
    ProjectsStore(db).init_schema()
    SqlAuditLogStore(db).init_schema()
    init_views(db)
    return db, db.path


@pytest.mark.parametrize(
    "bad_pid",
    [
        f"a' OR project_id='{_PID_2}",  # OR-ослабление автофильтра
        "a' UNION SELECT * FROM v_projects --",  # UNION/comment injection
        "a'; SELECT * FROM v_findings --",  # statement break-out
        "1A2B3C4D5E6F7081",  # uppercase hex — не канон
        "abc",  # слишком короткий
        "a1b2c3d4e5f607180",  # 17 символов
        "",  # пустой
    ],
)
async def test_run_query_rejects_malformed_project_id(tmp_path, bad_pid):
    """Malformed project_id отклоняется на границе storage до _finalize."""
    db, path = _setup_db(tmp_path)
    with pytest.raises(ReadOnlyQueryError, match="malformed project_id"):
        run_query(path, "SELECT * FROM v_findings", None, bad_pid)
    db.close()


async def test_run_query_or_injection_does_not_leak(tmp_path):
    """Payload ``a' OR project_id='victim'`` не ослабляет cross-project фильтр."""
    db, path = _setup_db(tmp_path)
    await ShownFindingsStore(db, _PID_1).record_shown(_make_finding("fp-1"))
    await ShownFindingsStore(db, _PID_2).record_shown(_make_finding("fp-2"))

    with pytest.raises(ReadOnlyQueryError, match="malformed project_id"):
        run_query(path, "SELECT * FROM v_findings", None, f"{_PID_1}' OR project_id='{_PID_2}")
    # Канонический project_id по-прежнему работает и видит только свой проект.
    result = run_query(path, "SELECT fingerprint FROM v_findings", None, _PID_1)
    assert [row["fingerprint"] for row in result["rows"]] == ["fp-1"]
    db.close()


async def test_export_snapshot_rejects_malformed_project_id(tmp_path, monkeypatch):
    """export_snapshot чисто отклоняет malformed project_id (без записи файла)."""
    db, _ = _setup_db(tmp_path)

    class Stub:
        pass

    s = Stub()
    s.project_id = _PID_1
    s.databases = {"shown": db}

    async def ensure(project_path=None):
        return s

    monkeypatch.setattr(server, "_ensure_session", ensure)
    target = tmp_path / "out.ndjson"
    for bad_pid in (f"a' OR project_id='{_PID_2}", "a' UNION SELECT 1 --"):
        out = await server.export_snapshot(str(target), project_id=bad_pid)
        assert out["status"] == "error"
        assert "malformed project_id" in out["reason"]
    assert not target.exists()
    db.close()


async def test_export_snapshot_valid_cross_project_no_leak(tmp_path, monkeypatch):
    """Валидный project_id: экспорт возвращает только данные запрошенного проекта."""
    db, _ = _setup_db(tmp_path)
    await ShownFindingsStore(db, _PID_1).record_shown(_make_finding("fp-1"))
    await ShownFindingsStore(db, _PID_2).record_shown(_make_finding("fp-2"))

    class Stub:
        pass

    s = Stub()
    s.project_id = _PID_1
    s.databases = {"shown": db}

    async def ensure(project_path=None):
        return s

    monkeypatch.setattr(server, "_ensure_session", ensure)
    # Default state project_id.
    out = await server.export_snapshot(str(tmp_path / "own.ndjson"))
    assert out["status"] == "ok" and out["rows"] == 1
    # Явный валидный project_id другого проекта — только его строки.
    other = tmp_path / "other.ndjson"
    out = await server.export_snapshot(str(other), project_id=_PID_2)
    assert out["status"] == "ok" and out["rows"] == 1
    assert json.loads(other.read_text(encoding="utf-8").strip())["fingerprint"] == "fp-2"
    db.close()

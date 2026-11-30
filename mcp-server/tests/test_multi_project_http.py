"""MP-3/MP-4: реальные MCP-вызовы по streamable-http (uvicorn + mcp client).

Прогоняет два проекта через настоящий HTTP-транспорт: register/list/update/
detach, маршрутизацию scan_file по project_id, fail-closed ошибки селектора
и bearer-auth на non-loopback конфигурации. Сканеры подменены fake-координатором
(бинарников semgrep/gitleaks/trivy в dev-окружении нет); транспорт, JSON-RPC,
маршрутизация и реестр — настоящие.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from test_multi_project_routing import FakeSession

from appsecgate_mcp import server
from appsecgate_mcp.multiproject.http_auth import configure_http_auth
from appsecgate_mcp.multiproject.registry import ProjectRegistry


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@asynccontextmanager
async def _running_server(app) -> AsyncIterator[str]:
    port = _free_port()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    uv_server = uvicorn.Server(config)
    thread = threading.Thread(target=uv_server.run, daemon=True)
    thread.start()
    for _ in range(100):
        if uv_server.started:
            break
        await asyncio.sleep(0.05)
    assert uv_server.started
    try:
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        uv_server.should_exit = True
        thread.join(timeout=10)


def _make_broker(tmp_path, allowed_root):
    registry = ProjectRegistry(str(tmp_path / "registry.json"), (str(allowed_root),))
    from appsecgate_mcp.multiproject.broker import ProjectBroker

    return ProjectBroker(registry, session_factory=FakeSession)


def _project(root, name):
    path = root / name
    path.mkdir(exist_ok=True)
    (path / "a.py").write_text("x = 1\n", encoding="utf-8")
    return path


def _fresh_app():
    # FastMCP кэширует StreamableHTTPSessionManager: его task group одноразовый,
    # поэтому каждый тестовый сервер пересоздаёт manager (prod-сервер один).
    server.mcp._session_manager = None
    return server.mcp.streamable_http_app()


@pytest.fixture()
def management_tools():
    from appsecgate_mcp.server.tools.multiproject_mgmt import (
        register_management_tools,
        unregister_management_tools,
    )

    register_management_tools(server.mcp)
    yield
    unregister_management_tools(server.mcp)


async def _call(session: ClientSession, tool: str, args: dict) -> dict:
    result = await session.call_tool(tool, args)
    assert not result.isError, f"{tool} failed: {result.content}"
    text = result.content[0].text
    return json.loads(text)


async def _call_error(session: ClientSession, tool: str, args: dict) -> str:
    result = await session.call_tool(tool, args)
    assert result.isError, f"{tool} unexpectedly succeeded"
    return result.content[0].text


async def test_two_projects_over_real_streamable_http(tmp_path, monkeypatch, management_tools):
    allowed_root = tmp_path / "approved"
    allowed_root.mkdir()
    _project(allowed_root, "a")
    _project(allowed_root, "b")
    broker = _make_broker(tmp_path, allowed_root)
    monkeypatch.setattr(server, "_broker", broker, raising=False)

    app = _fresh_app()
    async with _running_server(app) as url:
        async with streamablehttp_client(url) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()

                tools = await session.list_tools()
                names = {t.name for t in tools.tools}
                assert {
                    "list_projects",
                    "register_project",
                    "update_project",
                    "detach_project",
                    "scan_file",
                } <= names
                scan_file_schema = next(t for t in tools.tools if t.name == "scan_file")
                assert "project_id" in scan_file_schema.inputSchema["properties"]

                reg_a = await _call(
                    session, "register_project", {"path": str(allowed_root / "a"), "alias": "alpha"}
                )
                reg_b = await _call(
                    session, "register_project", {"path": str(allowed_root / "b"), "alias": "beta"}
                )
                id_a = reg_a["project"]["project_id"]
                id_b = reg_b["project"]["project_id"]
                assert id_a != id_b

                listed = await _call(session, "list_projects", {})
                assert listed["count"] == 2
                assert [p["project_id"] for p in listed["projects"]] == sorted([id_a, id_b])

                # Регистрация вне allowed_root отклоняется сервером.
                rejected = await _call(
                    session, "register_project", {"path": str(tmp_path), "alias": "evil"}
                )
                assert rejected["status"] == "error"

                # Маршрутизация сканов по project_id.
                scan_a = await _call(session, "scan_file", {"path": "a.py", "project_id": id_a})
                assert "error" not in scan_a
                scan_b = await _call(session, "scan_file", {"path": "a.py", "project_id": id_b})
                assert "error" not in scan_b
                assert broker._sessions[id_a].coordinator.calls == [(["a.py"], "file")]
                assert broker._sessions[id_b].coordinator.calls == [(["a.py"], "file")]

                # Fail-closed: без project_id, alias вместо ID, неизвестный ID.
                assert "required" in await _call_error(session, "scan_file", {"path": "a.py"})
                assert "canonical" in await _call_error(
                    session, "scan_file", {"path": "a.py", "project_id": "alpha"}
                )
                assert "unknown" in await _call_error(
                    session, "scan_file", {"path": "a.py", "project_id": "0123456789abcdef"}
                )

                # Path move через HTTP: identity и история сохраняются.
                (allowed_root / "a").rename(allowed_root / "a-moved")
                moved = await _call(
                    session,
                    "update_project",
                    {
                        "project_id": id_a,
                        "expected_revision": 1,
                        "path": str(allowed_root / "a-moved"),
                    },
                )
                assert moved["status"] == "updated"
                assert moved["project"]["project_id"] == id_a
                rescan = await _call(session, "scan_file", {"path": "a.py", "project_id": id_a})
                assert "error" not in rescan

                # Detach прекращает маршрутизацию, не удаляя данные.
                detached = await _call(
                    session, "detach_project", {"project_id": id_b, "expected_revision": 1}
                )
                assert detached["status"] == "detached"
                assert "not routable" in await _call_error(
                    session, "scan_file", {"path": "a.py", "project_id": id_b}
                )
                assert broker.registry.get(id_b).path == str((allowed_root / "b").resolve())


async def test_bounded_parallel_scans_over_http(tmp_path, monkeypatch, management_tools):
    allowed_root = tmp_path / "approved"
    allowed_root.mkdir()
    _project(allowed_root, "a")
    _project(allowed_root, "b")
    broker = _make_broker(tmp_path, allowed_root)
    monkeypatch.setattr(server, "_broker", broker, raising=False)
    id_a = broker.registry.register(str(allowed_root / "a"), "alpha").project_id
    id_b = broker.registry.register(str(allowed_root / "b"), "beta").project_id
    session_a = await broker.resolve_session(id_a)
    session_a.coordinator.delay = 0.2

    app = _fresh_app()
    async with _running_server(app) as url:
        async with streamablehttp_client(url) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                slow = asyncio.create_task(
                    _call(session, "scan_file", {"path": "a.py", "project_id": id_a})
                )
                await asyncio.sleep(0.05)
                # Дубль по тому же проекту отклоняется детерминированно.
                dup = await _call_error(session, "scan_file", {"path": "a.py", "project_id": id_a})
                assert "already in progress" in dup
                # Другой проект идёт параллельно.
                other = await _call(session, "scan_file", {"path": "a.py", "project_id": id_b})
                assert "error" not in other
                assert "error" not in await slow


async def test_bearer_auth_enforced_over_http(tmp_path, monkeypatch, management_tools):
    monkeypatch.setenv("APPSECGATE_MCP_AUTH_TOKEN", "test-bearer-token")
    broker = _make_broker(tmp_path, tmp_path)
    monkeypatch.setattr(server, "_broker", broker, raising=False)
    monkeypatch.setattr(server.mcp.settings, "auth", None)
    monkeypatch.setattr(server.mcp, "_token_verifier", None, raising=False)
    configure_http_auth(server.mcp, "0.0.0.0", 8765)
    try:
        app = _fresh_app()
        async with _running_server(app) as url:
            # Без токена — отказ на транспорте.
            with pytest.raises(BaseExceptionGroup):
                async with streamablehttp_client(url) as (read, write, _):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
            # С неверным токеном — тоже отказ.
            with pytest.raises(BaseExceptionGroup):
                async with streamablehttp_client(
                    url, headers={"Authorization": "Bearer wrong"}
                ) as (read, write, _):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
            # С валидным токеном — полный доступ.
            async with streamablehttp_client(
                url, headers={"Authorization": "Bearer test-bearer-token"}
            ) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    listed = await _call(session, "list_projects", {})
                    assert listed["status"] == "ok"
    finally:
        server.mcp.settings.auth = None
        server.mcp._token_verifier = None

"""MP-3 CLI: --multi-project флаги, preconfig, HTTP auth fail-closed (ADR-0027 §3.1)."""

from __future__ import annotations

import logging

import pytest

from appsecgate_mcp import server
from appsecgate_mcp.multiproject.http_auth import (
    AUTH_TOKEN_ENV,
    StaticTokenVerifier,
    configure_http_auth,
    is_loopback_host,
)
from appsecgate_mcp.multiproject.service import build_multi_project_runtime


@pytest.fixture()
def allowed_root(tmp_path):
    root = tmp_path / "approved"
    root.mkdir()
    (root / "a").mkdir()
    (root / "b").mkdir()
    return root


# ----------------------------------------------------------------------
# Парсер
# ----------------------------------------------------------------------
def test_parser_multi_project_flags(allowed_root):
    args = server._build_parser().parse_args(
        [
            "--multi-project",
            "--project-registry",
            "/tmp/reg.json",
            "--allowed-root",
            str(allowed_root),
            "--project",
            f"alpha={allowed_root / 'a'}",
            "--project",
            f"beta={allowed_root / 'b'}",
            "--transport",
            "streamable-http",
        ]
    )
    assert args.multi_project is True
    assert args.project_registry == "/tmp/reg.json"
    assert args.allowed_root == [str(allowed_root)]
    assert args.project == [f"alpha={allowed_root / 'a'}", f"beta={allowed_root / 'b'}"]
    assert args.transport == "streamable-http"


def test_parser_single_project_value_unchanged(tmp_path):
    args = server._build_parser().parse_args(["--project", str(tmp_path)])
    assert args.multi_project is False
    assert args.project == str(tmp_path)
    assert args.allowed_root is None


def test_parser_multi_project_defaults_off():
    args = server._build_parser().parse_args([])
    assert args.multi_project is False
    assert args.host == "127.0.0.1"


# ----------------------------------------------------------------------
# Runtime builder
# ----------------------------------------------------------------------
def test_runtime_requires_registry_and_roots(tmp_path):
    with pytest.raises(SystemExit, match="project-registry"):
        build_multi_project_runtime(
            registry_path=None, allowed_roots=[str(tmp_path)], project_entries=[]
        )
    with pytest.raises(SystemExit, match="allowed-root"):
        build_multi_project_runtime(
            registry_path=str(tmp_path / "r.json"), allowed_roots=[], project_entries=[]
        )


def test_runtime_preconfigures_and_is_idempotent(tmp_path, allowed_root):
    kwargs = {
        "registry_path": str(tmp_path / "reg.json"),
        "allowed_roots": [str(allowed_root)],
        "project_entries": [f"alpha={allowed_root / 'a'}", f"beta={allowed_root / 'b'}"],
    }
    broker = build_multi_project_runtime(**kwargs)
    projects = broker.registry.list_projects()
    assert {p.alias for p in projects} == {"alpha", "beta"}
    # Повторный запуск с теми же --project не падает и не плодит дубли.
    broker2 = build_multi_project_runtime(**kwargs)
    assert len(broker2.registry.list_projects()) == 2


def test_runtime_rejects_alias_conflict_and_bad_entry(tmp_path, allowed_root):
    registry_path = str(tmp_path / "reg.json")
    build_multi_project_runtime(
        registry_path=registry_path,
        allowed_roots=[str(allowed_root)],
        project_entries=[f"alpha={allowed_root / 'a'}"],
    )
    with pytest.raises(SystemExit, match="conflicts"):
        build_multi_project_runtime(
            registry_path=registry_path,
            allowed_roots=[str(allowed_root)],
            project_entries=[f"alpha={allowed_root / 'b'}"],
        )
    with pytest.raises(SystemExit, match="alias=path"):
        build_multi_project_runtime(
            registry_path=registry_path,
            allowed_roots=[str(allowed_root)],
            project_entries=["no-equals-sign"],
        )


def test_runtime_rejects_outside_root_path(tmp_path, allowed_root):
    outside = tmp_path / "outside"
    outside.mkdir()
    with pytest.raises(SystemExit, match="startup failed"):
        build_multi_project_runtime(
            registry_path=str(tmp_path / "reg.json"),
            allowed_roots=[str(allowed_root)],
            project_entries=[f"out={outside}"],
        )


# ----------------------------------------------------------------------
# serve_main wiring
# ----------------------------------------------------------------------
def test_serve_main_multi_project_sets_broker(tmp_path, allowed_root, monkeypatch):
    captured: dict[str, str] = {}
    monkeypatch.setattr(server.mcp, "run", lambda *, transport: captured.setdefault("t", transport))
    monkeypatch.setattr(server, "_configure_http", lambda *a, **k: None)
    monkeypatch.setattr(server, "_broker", None, raising=False)

    from appsecgate_mcp.server.cli import serve_main

    serve_main(
        [
            "--multi-project",
            "--project-registry",
            str(tmp_path / "reg.json"),
            "--allowed-root",
            str(allowed_root),
            "--project",
            f"alpha={allowed_root / 'a'}",
            "--transport",
            "streamable-http",
        ]
    )
    assert captured["t"] == "streamable-http"
    assert server._broker is not None
    assert [p.alias for p in server._broker.registry.list_projects()] == ["alpha"]
    from appsecgate_mcp.server.tools.multiproject_mgmt import unregister_management_tools

    unregister_management_tools(server.mcp)
    server._broker = None


def test_serve_main_repeated_project_without_multi_fails(tmp_path, monkeypatch):
    from appsecgate_mcp.server.cli import serve_main

    monkeypatch.setattr(server.mcp, "run", lambda *, transport: None)
    with pytest.raises(SystemExit, match="multi-project"):
        serve_main(["--project", str(tmp_path), "--project", str(tmp_path)])


def test_serve_main_multi_project_accepts_repeated_project(tmp_path, allowed_root, monkeypatch):
    """Regression: repeated --project must reach the multi-project branch."""
    captured: dict[str, str] = {}
    monkeypatch.setattr(server.mcp, "run", lambda *, transport: captured.setdefault("t", transport))
    monkeypatch.setattr(server, "_configure_http", lambda *a, **k: None)
    monkeypatch.setattr(server, "_broker", None, raising=False)

    from appsecgate_mcp.server.cli import serve_main

    serve_main(
        [
            "--multi-project",
            "--project-registry",
            str(tmp_path / "reg.json"),
            "--allowed-root",
            str(allowed_root),
            "--project",
            f"alpha={allowed_root / 'a'}",
            "--project",
            f"beta={allowed_root / 'b'}",
            "--transport",
            "streamable-http",
        ]
    )
    assert captured["t"] == "streamable-http"
    assert server._broker is not None
    assert {p.alias for p in server._broker.registry.list_projects()} == {"alpha", "beta"}
    from appsecgate_mcp.server.tools.multiproject_mgmt import unregister_management_tools

    unregister_management_tools(server.mcp)
    server._broker = None


# ----------------------------------------------------------------------
# DNS rebinding protection: operator-managed allowed hosts (ADR-0027)
# ----------------------------------------------------------------------
@pytest.fixture()
def restore_transport_security():
    original = server.mcp.settings.transport_security
    yield
    server.mcp.settings.transport_security = original


def test_parser_allowed_host_flag_and_env(monkeypatch):
    args = server._build_parser().parse_args(
        ["--allowed-host", "appsecgate-mcp:8765", "--allowed-host", "proxy.internal:8765"]
    )
    assert args.allowed_host == ["appsecgate-mcp:8765", "proxy.internal:8765"]

    monkeypatch.setenv("APPSECGATE_ALLOWED_HOSTS", "appsecgate-mcp:8765, proxy.internal:8765 ,")
    args = server._build_parser().parse_args([])
    assert args.allowed_host == ["appsecgate-mcp:8765", "proxy.internal:8765"]


def test_configure_allowed_hosts_keeps_loopback_defaults(restore_transport_security):
    from appsecgate_mcp.server.cli import _configure_allowed_hosts

    _configure_allowed_hosts(["appsecgate-mcp:8765"])
    ts = server.mcp.settings.transport_security
    assert ts is not None
    assert ts.enable_dns_rebinding_protection is True
    for loopback in ("127.0.0.1:*", "localhost:*", "[::1]:*"):
        assert loopback in ts.allowed_hosts
    assert "appsecgate-mcp:8765" in ts.allowed_hosts
    assert "http://appsecgate-mcp:8765" in ts.allowed_origins
    assert "https://appsecgate-mcp:8765" in ts.allowed_origins


def test_serve_main_wires_allowed_hosts(tmp_path, monkeypatch, restore_transport_security):
    monkeypatch.setattr(server.mcp, "run", lambda *, transport: None)
    monkeypatch.setattr(server, "_configure_http", lambda *a, **k: None)

    from appsecgate_mcp.server.cli import serve_main

    serve_main(
        [
            "--project",
            str(tmp_path),
            "--transport",
            "streamable-http",
            "--allowed-host",
            "appsecgate-mcp:8765",
        ]
    )
    ts = server.mcp.settings.transport_security
    assert ts is not None
    assert "appsecgate-mcp:8765" in ts.allowed_hosts


class _FakeRequest:
    def __init__(self, host: str | None, origin: str | None = None) -> None:
        headers: dict[str, str] = {}
        if host is not None:
            headers["host"] = host
        if origin is not None:
            headers["origin"] = origin
        self.headers = headers


async def test_middleware_accepts_explicit_host_and_rejects_unknown(restore_transport_security):
    """Non-loopback Host passes only when explicitly allowed; others get 421."""
    from mcp.server.transport_security import (
        TransportSecurityMiddleware,
        TransportSecuritySettings,
    )

    from appsecgate_mcp.server.cli import _configure_allowed_hosts

    # Default (loopback-only) protection rejects Docker network hostnames.
    default = TransportSecurityMiddleware(
        TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*"],
            allowed_origins=[],
        )
    )
    rejected = await default.validate_request(_FakeRequest("appsecgate-mcp:8765"))
    assert rejected is not None
    assert rejected.status_code == 421

    # Explicitly allowed hostname is accepted; anything else still fails.
    _configure_allowed_hosts(["appsecgate-mcp:8765"])
    middleware = TransportSecurityMiddleware(server.mcp.settings.transport_security)
    assert await middleware.validate_request(_FakeRequest("appsecgate-mcp:8765")) is None
    rejected = await middleware.validate_request(_FakeRequest("evil.example:8765"))
    assert rejected is not None
    assert rejected.status_code == 421
    # Loopback defaults keep working alongside the operator allow-list.
    assert await middleware.validate_request(_FakeRequest("127.0.0.1:8765")) is None


# ----------------------------------------------------------------------
# HTTP auth guard
# ----------------------------------------------------------------------
def test_loopback_detection():
    assert is_loopback_host("127.0.0.1")
    assert is_loopback_host("localhost")
    assert is_loopback_host("::1")
    assert not is_loopback_host("0.0.0.0")
    assert not is_loopback_host("192.168.1.10")


def test_non_loopback_without_token_fails_closed(monkeypatch):
    monkeypatch.delenv(AUTH_TOKEN_ENV, raising=False)
    with pytest.raises(SystemExit, match=AUTH_TOKEN_ENV):
        configure_http_auth(server.mcp, "0.0.0.0", 8765)


def test_non_loopback_with_token_enables_bearer(monkeypatch):
    token = "test-token-0123456789abcdef"
    monkeypatch.setenv(AUTH_TOKEN_ENV, token)
    monkeypatch.setattr(server.mcp.settings, "auth", None)
    monkeypatch.setattr(server.mcp, "_token_verifier", None, raising=False)
    mode = configure_http_auth(server.mcp, "0.0.0.0", 8765)
    assert mode == "bearer"
    assert server.mcp.settings.auth is not None
    assert server.mcp._token_verifier is not None
    server.mcp.settings.auth = None
    server.mcp._token_verifier = None


def test_loopback_needs_no_token(monkeypatch):
    monkeypatch.delenv(AUTH_TOKEN_ENV, raising=False)
    assert configure_http_auth(server.mcp, "127.0.0.1", 8765) == "loopback"


async def test_static_token_verifier_constant_time():
    verifier = StaticTokenVerifier("expected-token")
    assert await verifier.verify_token("wrong") is None
    assert await verifier.verify_token("") is None
    ok = await verifier.verify_token("expected-token")
    assert ok is not None
    assert ok.client_id == "multi-project-agent"
    with pytest.raises(ValueError):
        StaticTokenVerifier("")


def test_token_not_logged(monkeypatch, caplog):
    token = "super-secret-token-value"
    monkeypatch.setenv(AUTH_TOKEN_ENV, token)
    with caplog.at_level(logging.DEBUG):
        configure_http_auth(server.mcp, "0.0.0.0", 8765)
        server.mcp.settings.auth = None
        server.mcp._token_verifier = None
    assert token not in caplog.text

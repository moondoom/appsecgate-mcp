"""CLI: точка входа ``appsecgate-mcp`` / ``python -m appsecgate_mcp``."""

from __future__ import annotations

import argparse
import logging
import os
import sys
import warnings
from pathlib import Path

from appsecgate_mcp.logging_setup import configure_logging
from appsecgate_mcp.server.app import mcp

logger = logging.getLogger(__name__)


class _ProjectAction(argparse.Action):
    """--project: одно значение (single mode) или повторяемый alias=path (multi)."""

    def __call__(self, parser, namespace, values, option_string=None):
        current = getattr(namespace, self.dest, None)
        if current is None:
            setattr(namespace, self.dest, values)
        elif isinstance(current, list):
            current.append(values)
        else:
            setattr(namespace, self.dest, [current, values])


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _env_roots() -> list[str] | None:
    raw = os.environ.get("APPSECGATE_ALLOWED_ROOTS", "").strip()
    return [part for part in raw.split(os.pathsep) if part] or None


def _env_allowed_hosts() -> list[str] | None:
    """APPSECGATE_ALLOWED_HOSTS: comma-separated Host values (hosts carry ports)."""
    raw = os.environ.get("APPSECGATE_ALLOWED_HOSTS", "").strip()
    return [part.strip() for part in raw.split(",") if part.strip()] or None


_LOCALHOST_ALLOWED_HOSTS = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
_LOCALHOST_ALLOWED_ORIGINS = ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]


def _configure_allowed_hosts(allowed_hosts: list[str]) -> None:
    """Extends the DNS rebinding protection allow-list with operator-managed hosts.

    Protection stays enabled; the secure loopback defaults are always kept and
    the given ``host:port`` (or ``host:*``) values are appended on top. Used for
    streamable HTTP inside Docker networks or behind a reverse proxy where the
    external Host header is not a loopback name.
    """
    from mcp.server.transport_security import TransportSecuritySettings

    origins: list[str] = []
    for host in allowed_hosts:
        origins.append(f"http://{host}")
        origins.append(f"https://{host}")
    mcp.settings.transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[*_LOCALHOST_ALLOWED_HOSTS, *allowed_hosts],
        allowed_origins=[*_LOCALHOST_ALLOWED_ORIGINS, *origins],
    )
    logger.info("transport security: extra allowed hosts=%s", allowed_hosts)


def _configure_http(host: str, port: int) -> None:
    """Задаёт host/port для HTTP-транспортов (best-effort по версиям MCP)."""
    try:
        mcp.settings.host = host
        mcp.settings.port = port
    except Exception:
        os.environ.setdefault("FASTMCP_HOST", host)
        os.environ.setdefault("FASTMCP_PORT", str(port))


def _build_parser() -> argparse.ArgumentParser:
    """Собирает CLI-парсер (вынесено отдельно для тестируемости)."""
    parser = argparse.ArgumentParser(prog="appsecgate-mcp", description="AppSecGate MCP server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default=os.environ.get("APPSECGATE_TRANSPORT", "stdio"),
        help=(
            "stdio — основной (по умолчанию); streamable-http — HTTP-демон; "
            "sse — устаревший HTTP-транспорт (deprecated, используйте streamable-http)."
        ),
    )
    parser.add_argument("--host", default=os.environ.get("APPSECGATE_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("APPSECGATE_PORT", "8765")))
    parser.add_argument(
        "--project",
        action=_ProjectAction,
        default=os.environ.get("APPSECGATE_PROJECT_PATH") or os.environ.get("APPSECGATE_WORKSPACE"),
        help=(
            "Корень проекта (single mode). В --multi-project режиме — повторяемая "
            "преднастроенная регистрация alias=path внутри allowed_root."
        ),
    )
    parser.add_argument(
        "--multi-project",
        action="store_true",
        default=_env_flag("APPSECGATE_MULTI_PROJECT"),
        help="Multi-project режим (ADR-0027): реестр + маршрутизация по project_id.",
    )
    parser.add_argument(
        "--project-registry",
        default=os.environ.get("APPSECGATE_PROJECT_REGISTRY"),
        help="Путь к durable реестру проектов (обязателен с --multi-project).",
    )
    parser.add_argument(
        "--allowed-root",
        action="append",
        default=_env_roots(),
        help=(
            "Одобренная родительская директория регистраций (повторяемый; "
            "обязателен с --multi-project)."
        ),
    )
    parser.add_argument(
        "--allowed-host",
        action="append",
        default=_env_allowed_hosts(),
        help=(
            "Extra Host header value allowed by DNS rebinding protection on HTTP "
            "transports (repeatable; env APPSECGATE_ALLOWED_HOSTS, comma-separated). "
            "Accepts 'host:port' or 'host:*'. Loopback defaults are always kept; "
            "protection is never disabled."
        ),
    )
    parser.add_argument(
        "--project-id",
        default=os.environ.get("APPSECGATE_PROJECT_ID"),
        help=(
            "Явный project_id (T9). Перекрывает git/путь. Стабилен между сессиями "
            "независимо от пути монтирования."
        ),
    )
    parser.add_argument(
        "--project-alias",
        default=os.environ.get("APPSECGATE_PROJECT_ALIAS"),
        help=(
            "Явное имя проекта (T9): project_id = sha256('alias:' + имя)[:16]. "
            "Без него имя берётся из git-репозитория или имени каталога."
        ),
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("APPSECGATE_LOG_LEVEL", "INFO"),
        help="Уровень логирования (DEBUG/INFO/WARNING/ERROR). По умолчанию INFO.",
    )
    parser.add_argument(
        "--log-file",
        default=os.environ.get("APPSECGATE_LOG_FILE"),
        help="Файл лога с ротацией (2 МБ x 3). Без него логи пишутся только в stderr.",
    )
    return parser


def serve_main(argv: list[str] | None = None) -> None:
    """Запускает MCP-сервер с прежними аргументами командной строки."""
    args = _build_parser().parse_args(argv)
    configure_logging(args.log_level, args.log_file)
    logger.info("start appsecgate-mcp transport=%s", getattr(args, "transport", "stdio"))

    # Отложенный доступ к пакету: тесты патчат server._session / server._configure_http.
    import appsecgate_mcp.server as server_mod

    transport = args.transport
    if args.multi_project:
        # Multi-project handles repeated --project entries itself; the
        # single-mode session fields below must not be touched with a list.
        _serve_multi_project(args, server_mod)
        return
    if isinstance(args.project, list):
        raise SystemExit("--project may be repeated only in --multi-project mode")
    if args.project:
        server_mod._session.project_path = str(Path(args.project).resolve())
    if args.project_id:
        server_mod._session.project_id_override = args.project_id
    if args.project_alias:
        server_mod._session.project_alias_override = args.project_alias
    if transport == "sse":
        warnings.warn(
            "Транспорт 'sse' устарел и заменён на 'streamable-http' "
            "(MCP spec 2025-03-26). Используйте --transport streamable-http.",
            DeprecationWarning,
            stacklevel=2,
        )
    if transport != "stdio":
        server_mod._configure_http(args.host, args.port)
        if args.allowed_host:
            _configure_allowed_hosts(args.allowed_host)

    mcp.run(transport=transport)


def _serve_multi_project(args: argparse.Namespace, server_mod: object) -> None:
    """Multi-project запуск (ADR-0027): реестр + брокер + HTTP auth guard."""
    from appsecgate_mcp.multiproject.http_auth import configure_http_auth
    from appsecgate_mcp.multiproject.service import build_multi_project_runtime
    from appsecgate_mcp.server.tools.multiproject_mgmt import register_management_tools

    register_management_tools(mcp)
    raw = args.project
    entries = [raw] if isinstance(raw, str) else list(raw or [])
    broker = build_multi_project_runtime(
        registry_path=args.project_registry,
        allowed_roots=args.allowed_root,
        project_entries=entries,
    )
    server_mod._broker = broker
    logger.info(
        "multi-project mode: registry=%s roots=%s preconfigured=%d",
        args.project_registry,
        args.allowed_root,
        len(entries),
    )
    if args.transport != "stdio":
        server_mod._configure_http(args.host, args.port)
        if args.allowed_host:
            _configure_allowed_hosts(args.allowed_host)
        mode = configure_http_auth(mcp, args.host, args.port)
        logger.info("multi-project http auth mode=%s host=%s", mode, args.host)
    mcp.run(transport=args.transport)


def main() -> None:
    """Совместимый legacy-entrypoint с прежней диспетчеризацией подкоманд."""
    if len(sys.argv) > 1 and sys.argv[1] in {
        "hook",
        "ci",
        "sync",
        "serve",
        "agent",
        "rules",
        "import",
    }:
        from appsecgate_mcp.cli import main as dispatch_main

        dispatch_main()
    else:
        serve_main()


if __name__ == "__main__":
    main()

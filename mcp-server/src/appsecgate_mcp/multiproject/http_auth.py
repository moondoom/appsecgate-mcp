"""Bearer-аутентификация HTTP-транспорта multi-project режима (ADR-0027 §3.1).

Loopback (127.0.0.1/::1/localhost) — без аутентификации (локальный демон).
Non-loopback слушатель fail-closed: без ``APPSECGATE_MCP_AUTH_TOKEN``
сервер не стартует. Токен приходит из окружения/secret store оператора,
никогда не логируется и не попадает в конфиги/реестр. Сравнение токенов —
constant-time.

Реализация на существующих зависимостях: ``mcp.server.auth`` (TokenVerifier
protocol) + FastMCP bearer middleware; TLS терминируется reverse proxy
или отсутствует (см. ADR: non-loopback требует TLS через trusted proxy).
"""

from __future__ import annotations

import hmac
import os

from mcp.server.auth.provider import AccessToken
from pydantic import AnyUrl

AUTH_TOKEN_ENV = "APPSECGATE_MCP_AUTH_TOKEN"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def is_loopback_host(host: str) -> bool:
    """True, если слушатель локальный. ``0.0.0.0``/``::`` — НЕ loopback."""
    return host.strip().lower() in _LOOPBACK_HOSTS


class StaticTokenVerifier:
    """TokenVerifier с одним статическим bearer-токеном из окружения."""

    def __init__(self, expected_token: str) -> None:
        if not expected_token:
            raise ValueError("auth token is empty")
        self._expected = expected_token

    async def verify_token(self, token: str) -> AccessToken | None:
        if not token or not hmac.compare_digest(token, self._expected):
            return None
        return AccessToken(
            token=token,
            client_id="multi-project-agent",
            scopes=[],
            expires_at=None,
        )


def configure_http_auth(mcp: object, host: str, port: int) -> str:
    """Включает bearer-auth для non-loopback; loopback — no-op.

    Возвращает режим (``"loopback"`` | ``"bearer"``) для лога. Бросает
    ``SystemExit`` (fail-closed) для non-loopback без токена.
    """
    if is_loopback_host(host):
        return "loopback"
    token = os.environ.get(AUTH_TOKEN_ENV, "").strip()
    if not token:
        raise SystemExit(
            "refusing to start multi-project HTTP on non-loopback host "
            f"{host!r} without authentication: set {AUTH_TOKEN_ENV} "
            "(loopback 127.0.0.1 requires no token)"
        )
    from mcp.server.auth.settings import AuthSettings

    settings = mcp.settings
    resource = AnyUrl(f"http://{host}:{port}/")
    settings.auth = AuthSettings(issuer_url=resource, resource_server_url=resource)
    # FastMCP читает verifier при построении app внутри run() (после CLI).
    mcp._token_verifier = StaticTokenVerifier(token)
    return "bearer"

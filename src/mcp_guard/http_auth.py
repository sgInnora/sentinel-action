"""Token authentication for the MCP HTTP transport.

The stdio transport inherits the permission of the process that spawned it; the HTTP
transport does not — anyone who can reach the port can enumerate targets, read analysis
results and point the analyzer at files inside the allowlist. REA ships this gap openly
("no TLS/auth for --http"); Sentinel must not.

Policy (fail closed):
  * ``SENTINEL_MCP_HTTP_TOKEN`` set  -> every request needs ``Authorization: Bearer <token>``.
  * token unset + loopback bind       -> allowed, with a loud warning (local dev only).
  * token unset + non-loopback bind   -> refuse to start.

Health probes (``/health``) stay open so an orchestrator can check liveness without a
secret; they never expose analysis data.

Independent of the token, every request must carry a loopback ``Host`` and, when present, a
loopback ``Origin``: binding 127.0.0.1 does not stop a browser from reaching it through a
hostname the attacker controls (DNS rebinding). Extra hosts/origins go in
``SENTINEL_MCP_ALLOWED_ORIGINS``.
"""

from __future__ import annotations

import hmac
import os
from typing import Any, Callable


ENV_HTTP_TOKEN = "SENTINEL_MCP_HTTP_TOKEN"
ENV_ALLOWED_ORIGINS = "SENTINEL_MCP_ALLOWED_ORIGINS"
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
OPEN_PATHS = {"/health", "/healthz"}


class HttpTransportConfigError(RuntimeError):
    """Raised when the requested HTTP bind would expose unauthenticated tools."""


def is_loopback(host: str) -> bool:
    return host.strip().strip("[]").lower() in LOOPBACK_HOSTS


def resolve_policy(host: str, env: dict[str, str] | None = None) -> str | None:
    """Return the required token, or ``None`` when the loopback dev exception applies."""
    env = os.environ if env is None else env
    token = (env.get(ENV_HTTP_TOKEN) or "").strip()
    if token:
        return token
    if is_loopback(host):
        return None
    raise HttpTransportConfigError(
        f"refusing to expose MCP over HTTP on non-loopback host {host!r} without "
        f"{ENV_HTTP_TOKEN}; set it to a random secret or bind 127.0.0.1"
    )


def _split_host(host_header: str) -> str:
    """`127.0.0.1:8766` -> `127.0.0.1`; `[::1]:8766` -> `::1`."""
    value = (host_header or "").strip()
    if value.startswith("["):
        end = value.find("]")
        return value[1:end] if end > 0 else value
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


def allowed_origins(env: dict[str, str] | None = None) -> set[str]:
    env = os.environ if env is None else env
    raw = env.get(ENV_ALLOWED_ORIGINS) or ""
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def allowed_hosts(env: dict[str, str] | None = None) -> set[str]:
    """Hostnames implied by the allowlist: `https://app.example:8443` also allows `app.example`."""
    hosts: set[str] = set()
    for entry in allowed_origins(env):
        if "://" in entry:
            hosts.add(_split_host(entry.split("://", 1)[1]).lower())
        else:
            hosts.add(_split_host(entry).lower())
    return hosts


def origin_allowed(origin: str, extra: set[str] | None = None) -> bool:
    """A browser only sends Origin for cross-site requests; loopback origins plus an allowlist."""
    if not origin:
        return True
    value = origin.strip().lower().rstrip("/")
    if value in (extra or set()):
        return True
    if value == "null":
        return False
    if "://" not in value:
        return False
    scheme, _, rest = value.partition("://")
    if scheme not in {"http", "https"}:
        return False
    return _split_host(rest).lower() in LOOPBACK_HOSTS


def request_allowed(scope: dict[str, Any], env: dict[str, str] | None = None) -> tuple[bool, str]:
    """Reject non-loopback Host (DNS rebinding) and foreign Origin, even on a loopback bind.

    Binding 127.0.0.1 is not a boundary against a browser: a page can point a hostname it controls
    at 127.0.0.1, and the request arrives with `Host: attacker.example`. Checking Host and Origin
    closes that path without needing a token.
    """
    extra = allowed_origins(env)
    headers = {
        name.decode("latin-1").lower(): value.decode("latin-1")
        for name, value in (scope.get("headers") or [])
    }
    host = headers.get("host", "")
    if not host:
        return False, "missing Host header"
    host_name = _split_host(host).lower()
    if host_name not in LOOPBACK_HOSTS and host_name not in allowed_hosts(env):
        return False, f"Host {host!r} is not loopback; set {ENV_ALLOWED_ORIGINS} to allow it"
    origin = headers.get("origin", "")
    if not origin_allowed(origin, extra):
        return False, f"Origin {origin!r} is not loopback; set {ENV_ALLOWED_ORIGINS} to allow it"
    return True, ""


class OriginHostGuardMiddleware:
    """ASGI middleware: refuse cross-origin and rebinding requests (403, never silent)."""

    def __init__(self, app: Callable, env: dict[str, str] | None = None) -> None:
        self.app = app
        self._env = env

    async def __call__(self, scope: dict[str, Any], receive: Callable, send: Callable) -> None:
        if scope.get("type") != "http" or scope.get("path") in OPEN_PATHS:
            await self.app(scope, receive, send)
            return
        ok, reason = request_allowed(scope, self._env)
        if ok:
            await self.app(scope, receive, send)
            return
        body = (
            (
                '{"error":"forbidden_request_origin","code":"FORBIDDEN_REQUEST_ORIGIN",'
                f'"detail":{reason!r}}}'
            )
            .replace("'", '"')
            .encode()
        )
        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


class BearerAuthMiddleware:
    """ASGI middleware: constant-time bearer check, 401 otherwise."""

    def __init__(self, app: Callable, token: str) -> None:
        self.app = app
        self._token = token

    async def __call__(self, scope: dict[str, Any], receive: Callable, send: Callable) -> None:
        if scope.get("type") != "http" or scope.get("path") in OPEN_PATHS:
            await self.app(scope, receive, send)
            return
        supplied = ""
        for raw_name, raw_value in scope.get("headers") or []:
            if raw_name.decode("latin-1").lower() == "authorization":
                supplied = raw_value.decode("latin-1").strip()
                break
        expected = f"Bearer {self._token}"
        if supplied and hmac.compare_digest(supplied, expected):
            await self.app(scope, receive, send)
            return
        body = b'{"error":"unauthorized","code":"UNAUTHORIZED"}'
        await send(
            {
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"www-authenticate", b'Bearer realm="sentinel-mcp"'),
                    (b"content-length", str(len(body)).encode()),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})


def build_http_app(mcp: Any, host: str, env: dict[str, str] | None = None) -> Callable:
    """Return the MCP ASGI app, wrapped in bearer auth when a token is required."""
    token = resolve_policy(host, env)
    app = getattr(mcp, "app", None)
    if app is None:
        app = mcp.http_app()
    # The Origin/Host guard applies even without a token, because "bound to loopback" is not a
    # boundary against a browser reaching 127.0.0.1 through a hostname it controls.
    app = OriginHostGuardMiddleware(app, env)
    if token is None:
        return app
    wrapped = BearerAuthMiddleware(app, token)
    # keep lifespan support where the underlying app exposes it
    if hasattr(app, "router"):
        wrapped.router = app.router  # type: ignore[attr-defined]
    return wrapped

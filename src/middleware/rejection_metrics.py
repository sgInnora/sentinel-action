"""Count 401/403 responses per route template.

Doing this in one middleware instead of at every dependency means it also covers rejections raised
by dependencies we do not own (OAuth2 scheme, permission decorators, rate limiter) — the ones a
per-dependency counter quietly misses. The response object still decides the status; this only
observes it.
"""

from __future__ import annotations

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from src.core.security_metrics import record_http_rejection


_REJECT_STATUSES = frozenset({401, 403})


def _route_template(scope: Scope) -> str:
    """Return the matched route template, never the raw path."""
    route = scope.get("route")
    template = getattr(route, "path", None)
    if isinstance(template, str) and template:
        return template
    # No route matched yet (404/mount) — group them so a scanner cannot mint label values.
    return "unmatched"


class RejectionMetricsMiddleware:
    """ASGI middleware counting 401/403 responses with bounded labels."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def _send(message: Message) -> None:
            if message.get("type") == "http.response.start":
                status = int(message.get("status", 0) or 0)
                if status in _REJECT_STATUSES:
                    record_http_rejection(_route_template(scope), status)
            await send(message)

        await self.app(scope, receive, _send)

import structlog
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response
from starlette.types import ASGIApp

from src.core.context import (
    REQUEST_ID_HEADER,
    bind_request_id,
    request_id_from_headers,
    reset_request_id,
)


try:  # tracing is optional (pip install 'innora-sentinel[observability]')
    from opentelemetry import trace as _trace
except ImportError:  # pragma: no cover - exercised by the no-tracing gate
    _trace = None


from typing import Any

from src.observability.span_attributes import redacted_attributes


logger = structlog.get_logger(__name__)


class CorrelationIdMiddleware(BaseHTTPMiddleware):
    """
    Middleware to inject a correlation ID into requests and logs.
    If 'X-Request-ID' header is present, it uses that, otherwise generates a new UUIDv4.
    Binds the correlation ID to structlog's context and OpenTelemetry's current span.
    """

    def __init__(self, app: ASGIApp) -> None:
        super().__init__(app)

    async def dispatch(self, request: Request, call_next: Any) -> Any:
        correlation_id = request_id_from_headers(dict(request.headers))
        if not request.headers.get(REQUEST_ID_HEADER):
            request.headers.__dict__["_list"].append(
                (b"x-request-id", correlation_id.encode("latin-1"))
            )

        # The ContextVar is what reaches worker threads and detached tasks; the structlog binding
        # alone stops at the middleware's own coroutine context.
        token = bind_request_id(correlation_id)
        try:
            return await self._dispatch(request, call_next, correlation_id)
        finally:
            reset_request_id(token)

    async def _dispatch(self, request: Request, call_next: Any, correlation_id: str) -> Response:
        with structlog.contextvars.bound_contextvars(request_id=correlation_id):
            if _trace is not None:
                span = _trace.get_current_span()
                if span.is_recording():
                    # 走白名单，不直接把 request 里的东西塞进 span：trace 会出境到 collector/APM，
                    # 而 apk_path 之类的值本身就是敏感信息。
                    for key, value in redacted_attributes(
                        {
                            "request_id": correlation_id,
                            "route": request.url.path,
                            "method": request.method,
                        }
                    ).items():
                        span.set_attribute(key, value)

            logger.info(
                "request_received",
                method=request.method,
                path=request.url.path,
                request_id=correlation_id,
            )

            response = await call_next(request)

            response.headers["X-Request-ID"] = correlation_id
            logger.info(
                "request_completed", status_code=response.status_code, request_id=correlation_id
            )
            return response

"""
Request Correlation ID Middleware with OpenTelemetry Bridge.

Accepts incoming X-Request-ID from client, generates UUID if not provided,
binds to structlog context, and bridges OTel trace_id for log-trace correlation.
"""

import time
import uuid

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware


try:
    import structlog

    _has_structlog = True
except ImportError:
    _has_structlog = False

try:
    from opentelemetry import trace

    _has_otel = True
except ImportError:
    _has_otel = False

import logging
from typing import Any

from src.core.context import (
    REQUEST_ID_HEADER,
    bind_request_id,
    request_id_from_headers,
    reset_request_id,
)


logger = logging.getLogger(__name__)


class CorrelationOtelMiddleware(BaseHTTPMiddleware):
    """Middleware that manages request correlation IDs and OTel trace bridging.

    Features:
    - Accepts X-Request-ID from client headers (or generates UUID v4)
    - Sets request_id on request.state for downstream access
    - Binds request_id + trace_id to structlog contextvars
    - Returns X-Request-ID and X-Process-Time in response headers
    """

    async def dispatch(self, request: Request, call_next: Any) -> Any:
        # 1. Extract or generate Request ID
        request_id = request_id_from_headers(dict(request.headers))
        request.state.request_id = request_id
        # Same reason as the MCP middleware: the ContextVar is the copy that survives into worker
        # threads, so it must be set even when structlog or OTel are unavailable.
        token = bind_request_id(request_id)

        # 2. Get OTel trace_id if available (requires OTel middleware registered first)
        trace_id = None
        if _has_otel:
            span = trace.get_current_span()
            span_context = span.get_span_context()
            if span_context and span_context.is_valid:
                trace_id = format(span_context.trace_id, "032x")

        # 3. Bind structlog context
        if _has_structlog:
            structlog.contextvars.clear_contextvars()
            ctx = {
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
            }
            if trace_id:
                ctx["trace_id"] = trace_id
            structlog.contextvars.bind_contextvars(**ctx)

        # 4. Log and process request
        if _has_structlog:
            slog = structlog.get_logger(__name__)
            slog.info("request_received")
        else:
            logger.info(
                "request_received request_id=%s method=%s path=%s",
                request_id,
                request.method,
                request.url.path,
            )

        start_time = time.time()

        try:
            response = await call_next(request)
            process_time = time.time() - start_time

            # 5. Set response headers
            response.headers["X-Request-ID"] = request_id
            response.headers["X-Process-Time"] = str(round(process_time, 6))
            if trace_id:
                response.headers["X-Trace-ID"] = trace_id

            if _has_structlog:
                slog.info(
                    "request_completed",
                    status=response.status_code,
                    duration_s=round(process_time, 4),
                )
            else:
                logger.info(
                    "request_completed request_id=%s status=%s duration=%.4fs",
                    request_id,
                    response.status_code,
                    process_time,
                )

            return response

        except Exception as e:
            process_time = time.time() - start_time
            if _has_structlog:
                slog.error(
                    "request_failed", error=str(e), duration_s=round(process_time, 4), exc_info=True
                )
            else:
                logger.error(
                    "request_failed request_id=%s error=%s duration=%.4fs",
                    request_id,
                    str(e),
                    process_time,
                    exc_info=True,
                )
            raise
        finally:
            reset_request_id(token)

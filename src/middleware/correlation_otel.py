"""
Pure ASGI middleware for injecting Correlation ID and linking OTel Trace ID.
"""

import uuid
from typing import Awaitable, Callable

import structlog
from fastapi import Request, Response
from opentelemetry import trace


# Get the configured structlog logger
logger = structlog.get_logger(__name__)

# Define the type for the ASGI application call
ASGIApp = Callable[[Request], Awaitable[Response]]


class CorrelationOtelMiddleware:
    """
    ASGI Middleware to add a unique request ID to every incoming HTTP request,
    and to bridge the OpenTelemetry trace ID with the structured logger.

    - If 'X-Request-ID' header is present and valid, it's used.
    - Otherwise, a new UUIDv4 is generated.
    - Binds 'request_id', 'span_id', and 'trace_id' to the structlog context.
    - Adds 'X-Request-ID' to the response headers.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, request: Request) -> Response:
        """
        Apply the middleware logic.
        """
        # 1. Extract or Generate Request ID
        request_id = self._get_or_generate_request_id(request.headers)

        # 2. Get OTel Span and Trace ID
        span = trace.get_current_span()
        span_context = span.get_span_context()
        trace_id = trace.format_trace_id(span_context.trace_id) if span_context.is_valid else None
        span_id = trace.format_span_id(span_context.span_id) if span_context.is_valid else None

        # 3. Bind to structlog context for the duration of the request
        structlog.contextvars.clear_contextvars()
        structlog.contextvars.bind_contextvars(
            request_id=str(request_id),
            trace_id=trace_id,
            span_id=span_id,
        )
        logger.info("Request started")

        # 4. Process the request
        response = await self.app(request)

        # 5. Add request ID to response headers
        response.headers["X-Request-ID"] = str(request_id)

        logger.info("Request finished")
        structlog.contextvars.clear_contextvars()

        return response

    @staticmethod
    def _get_or_generate_request_id(headers: dict) -> uuid.UUID:
        """
        Retrieves a valid UUID from headers or generates a new one.
        """
        header_value = headers.get("X-Request-ID")
        if header_value:
            try:
                return uuid.UUID(header_value, version=4)
            except (ValueError, TypeError):
                logger.warning(
                    "Invalid X-Request-ID format. Generating new ID.",
                    received_id=header_value,
                )
        return uuid.uuid4()

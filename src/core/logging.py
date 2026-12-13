"""
Structured Logging Configuration
=================================
Configures structlog for JSON-formatted, structured log output.
Falls back to stdlib logging if structlog is unavailable.

Usage:
    from src.core.logging import get_logger
    logger = get_logger(__name__)
    logger.info("analysis_started", file="sample.apk", format="apk")
"""

import contextlib
import logging
import os
import sys
from typing import Any


_configured = False


def add_trace_context(logger: Any, method_name: Any, event_dict: Any) -> Any:
    """Inject the active OpenTelemetry trace/span ids into every log record.

    This lived only in `src/mcp_server.py`, so any code path that reached
    `src.core.logging.configure_logging()` (e.g. `get_logger()`) silently reconfigured structlog
    WITHOUT trace correlation — logs lost trace_id/span_id depending on import order.
    """
    try:
        from opentelemetry import trace
    except ImportError:  # pragma: no cover - opentelemetry is optional for CLI-only use
        return event_dict
    span_context = trace.get_current_span().get_span_context()
    if span_context.is_valid:
        event_dict["trace_id"] = format(span_context.trace_id, "032x")
        event_dict["span_id"] = format(span_context.span_id, "016x")
    return event_dict


def add_correlation_id(logger: Any, method_name: Any, event_dict: Any) -> Any:
    """Attach the request id from the plain `ContextVar`, so it survives without tracing.

    structlog's own contextvars binding covers code that runs inside the middleware's own context.
    Work handed to a thread or to a task created elsewhere does not inherit it, but does inherit a
    `ContextVar` — which is why correlation lives there rather than only in the bound dict.
    """
    try:
        from src.core.context import current_request_id
    except ImportError:  # pragma: no cover - context module ships with src
        return event_dict
    if "request_id" not in event_dict:
        request_id = current_request_id()
        if request_id:
            event_dict["request_id"] = request_id
    return event_dict


def structured_handler() -> logging.Handler | None:
    """Return the handler `configure_logging()` installed, or None if it was replaced."""
    for handler in logging.getLogger().handlers:
        if getattr(handler, "_sentinel_structured", False):
            return handler
    return None


class LiveStreamHandler(logging.StreamHandler):
    """A stream handler that writes to whatever ``sys.stdout`` is *now*.

    `logging.StreamHandler(sys.stdout)` pins the object it saw at setup time. In a test run that is
    usually a capture buffer, and when the capture ends the buffer is closed — every later log line then
    raises ``ValueError: I/O operation on closed file`` inside ``logging.emit``, which pytest reports as a
    logging error and, in a long suite, wedges the process in interpreter exit. Resolving the stream on
    each write keeps the handler pointed at the stream that exists.

    A closed stream is skipped rather than raised: losing a log line at shutdown is acceptable,
    corrupting the run is not.
    """

    def __init__(self) -> None:
        self._override = None
        # Written when a line is dropped because the stream vanished; a visible counter beats a silent
        # `except: pass` (and the silent-handler ratchet counts exactly those).
        self.dropped_during_teardown = 0
        super().__init__(stream=sys.stdout)

    @property
    def stream(self):  # type -> Any: ignore[override]
        override = self._override
        if override is not None and not getattr(override, "closed", False):
            return override
        current = sys.stdout
        if current is None or getattr(current, "closed", False):
            return _devnull()
        return current

    @stream.setter
    def stream(self, value: Any) -> None:
        # `setStream(sys.stdout)` means "stop redirecting", not "pin this object": pinning is exactly
        # the bug this class exists to prevent.
        self._override = None if value is sys.stdout else value

    @contextlib.contextmanager
    def redirecting(self, stream: Any) -> None:
        """Send this handler's output to `stream` for the duration of the block.

        Restores the previous override on exit — an override left behind is invisible state that
        silences every later log line in the process (a test that forgets to undo `setStream` made a
        sibling test assert against an empty capture).
        """
        previous = self._override
        self._override = stream
        try:
            yield self
        finally:
            self._override = previous

    def emit(self, record: logging.LogRecord) -> None:
        try:
            super().emit(record)
        except (ValueError, OSError):
            # The stream disappeared mid-write (interpreter shutdown, capture teardown). Dropping the
            # line is the only safe option; raising here aborts whatever was being logged. The count is
            # kept so "logs stopped" is observable rather than silent.
            self.dropped_during_teardown += 1


def _devnull() -> Any:
    return open(os.devnull, "w")  # noqa: SIM115 - process-lifetime sink, closed by the interpreter


def make_stream_handler() -> logging.Handler:
    """Build the process log sink. Exposed so tests can assert the behaviour, not the class name."""
    return LiveStreamHandler()


def configure_logging(force: bool = False) -> None:
    """Configure structured logging for the application.

    `force` reconfigures even when logging was already set up. Tests need it: another test can run
    `structlog.configure(...)` directly, and the cached flag would then make this function return
    without restoring the processor chain (which silently drops `request_id` from every line).
    """
    global _configured
    if _configured and not force:
        # `_configured` alone is not proof the sink exists: another test (or a library) can clear or
        # replace the root handlers after setup, and then every log line silently goes nowhere while
        # this function keeps returning early. Re-install when our handler is gone.
        if structured_handler() is not None:
            return

    log_format = os.getenv("LOG_FORMAT", "json" if not _is_dev() else "console")
    log_level = os.getenv("LOG_LEVEL", "INFO").upper()

    try:
        import structlog

        # Redaction runs early so every later processor (and every sink, including OTLP) only ever
        # sees masked credential fields and masked token-shaped substrings.
        from src.core.log_redaction import redact_processor as _redact_processor

        shared_processors = [
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.add_log_level,
            structlog.stdlib.add_logger_name,
            add_trace_context,
            add_correlation_id,
            _redact_processor,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.UnicodeDecoder(),
        ]

        if log_format == "json":
            renderer = structlog.processors.JSONRenderer()
        else:
            renderer = structlog.dev.ConsoleRenderer()

        structlog.configure(
            processors=[
                *shared_processors,
                structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
            ],
            logger_factory=structlog.stdlib.LoggerFactory(),
            wrapper_class=structlog.stdlib.BoundLogger,
            cache_logger_on_first_use=True,
        )

        # `foreign_pre_chain` is what makes plain `logging.getLogger(...)` records act like
        # structlog ones. Without it every stdlib log line skipped redaction and trace context —
        # i.e. `logger.info("api key=%s", key)` in ordinary module code printed the key. The chain
        # stops before `wrap_for_formatter` because foreign records are already a dict at this point.
        formatter = structlog.stdlib.ProcessorFormatter(
            foreign_pre_chain=list(shared_processors),
            processors=[
                structlog.stdlib.ProcessorFormatter.remove_processors_meta,
                renderer,
            ],
        )

        handler = make_stream_handler()
        handler.setFormatter(formatter)
        # Tag it so callers (tests, diagnostics, /health/ready) can find *our* sink instead of
        # guessing `handlers[0]`, which breaks the moment any dependency adds a handler.
        handler._sentinel_structured = True  # type: ignore[attr-defined]

        root_logger = logging.getLogger()
        root_logger.handlers.clear()
        root_logger.addHandler(handler)
        root_logger.setLevel(getattr(logging, log_level, logging.INFO))

        # Suppress noisy loggers
        for name in ("uvicorn.access", "httpx", "httpcore"):
            logging.getLogger(name).setLevel(logging.WARNING)

        _configured = True
    except ImportError:
        # Fallback to basic logging
        logging.basicConfig(
            level=getattr(logging, log_level, logging.INFO),
            format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
            stream=sys.stdout,
        )
        _configured = True


def get_logger(name: str = None) -> Any:
    """Get a structured logger instance.

    Args:
        name: Logger name (usually __name__)

    Returns:
        A structlog BoundLogger or stdlib Logger
    """
    configure_logging()
    try:
        import structlog

        return structlog.get_logger(name)
    except ImportError:
        return logging.getLogger(name)


def _is_dev() -> bool:
    """Check if running in development mode."""
    env = os.getenv("SENTINEL_ENV", "default")
    debug = os.getenv("DEBUG", "false").lower()
    return env in ("development", "default") or debug == "true"

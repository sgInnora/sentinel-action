"""
OpenTelemetry tracing setup for Innora-Sentinel.

Configures TracerProvider with OTLP exporter (Jaeger-compatible).
Gracefully degrades when OTel packages are not installed.
"""

import logging
import os
from typing import Any


logger = logging.getLogger(__name__)


def setup_tracing(app: Any, service_name: str = "innora-sentinel") -> bool:
    """Initialize OpenTelemetry tracing and instrument the FastAPI app.

    Args:
        app: FastAPI application instance.
        service_name: Service name for trace attribution.

    Returns:
        True if tracing was successfully initialized, False otherwise.
    """
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
    except ImportError:
        logger.info(
            "OpenTelemetry packages not installed — tracing disabled. "
            "Install with: pip install innora-sentinel[observability]"
        )
        return False

    # 没有配置端点就不该启动导出器：原来默认指向 http://localhost:4317，本机没有 collector 时
    # 每个进程都会不停重试 "Failed to export traces … Connection refused"，测试日志被刷满、
    # 真正的错误被淹掉。要么显式配置端点，要么显式关闭（OTEL_SDK_DISABLED）。
    if os.getenv("OTEL_SDK_DISABLED", "").strip().lower() in {"1", "true", "yes", "on"}:
        logger.info("OpenTelemetry tracing disabled by OTEL_SDK_DISABLED")
        return False

    endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if not endpoint:
        logger.info(
            "OpenTelemetry tracing not configured (OTEL_EXPORTER_OTLP_ENDPOINT is unset) — "
            "set it to a collector endpoint to export traces"
        )
        return False

    try:
        resource = Resource.create({"service.name": service_name})
        provider = TracerProvider(resource=resource)

        exporter = OTLPSpanExporter(endpoint=endpoint, insecure=True)
        provider.add_span_processor(BatchSpanProcessor(exporter))

        trace.set_tracer_provider(provider)

        # Instrument FastAPI — must be called before routes are added ideally,
        # but FastAPIInstrumentor handles post-init instrumentation too.
        FastAPIInstrumentor.instrument_app(app)

        logger.info(
            "OpenTelemetry tracing enabled (endpoint=%s, service=%s)", endpoint, service_name
        )
        return True

    except Exception as e:
        logger.warning("Failed to initialize OpenTelemetry tracing: %s", e)
        return False

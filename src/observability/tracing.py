"""
OpenTelemetry and Jaeger tracing configuration for the FastAPI application.
"""

import logging
import os

from fastapi import FastAPI
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor


logger = logging.getLogger(__name__)


def setup_tracing(app: FastAPI, service_name: str = "innora-sentinel") -> None:
    """
    Configures OpenTelemetry tracing for the application.

    - Sets up a TracerProvider with a resource identifier.
    - Uses OTLPSpanExporter to send traces to an OTLP endpoint (e.g., Jaeger, OTel Collector).
    - The endpoint is configured via the OTEL_EXPORTER_OTLP_ENDPOINT environment variable.
    - Instruments the FastAPI application to automatically trace requests.
    """
    # 端点先判：没配置就不该创建 provider/exporter，否则后台会一直重试一个不存在的 collector。
    otlp_endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if not otlp_endpoint:
        logger.info("OTEL endpoint not configured; tracing disabled")
        return
    if os.getenv("OTEL_SDK_DISABLED", "").strip().lower() in {"1", "true", "yes", "on"}:
        logger.info("OTEL tracing disabled by OTEL_SDK_DISABLED")
        return

    # 1. Define a resource for your application. This adds service.name attribute to all spans.
    resource = Resource(attributes={"service.name": service_name})

    # 2. Set up a TracerProvider
    tracer_provider = TracerProvider(resource=resource)

    # 3. Configure the OTLP exporter
    # Endpoint is typically configured via the OTEL_EXPORTER_OTLP_ENDPOINT env var.
    # Defaulting to a standard local port if not set.
    span_exporter = OTLPSpanExporter(endpoint=otlp_endpoint, insecure=True)

    # 4. Use a BatchSpanProcessor to send spans in batches
    processor = BatchSpanProcessor(span_exporter)
    tracer_provider.add_span_processor(processor)

    # 5. Set the global TracerProvider
    trace.set_tracer_provider(tracer_provider)

    # 6. Instrument the FastAPI app
    # This must be done *before* adding custom middleware that relies on the trace context.
    FastAPIInstrumentor.instrument_app(app, tracer_provider=tracer_provider)

"""
OTel Metrics SDK wrapper for Innora-Sentinel.

Provides MeterProvider + OTLPMetricExporter + PeriodicExportingMetricReader.
Graceful degradation: if OTel SDK unavailable, all calls become no-ops.
Coexists with existing prometheus_client metrics in metrics_endpoints.py.
"""

from __future__ import annotations

import logging
import os
from typing import TYPE_CHECKING, Any, Optional


logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Availability guard — import once, fall back to no-op shims if missing
# ---------------------------------------------------------------------------
_OTEL_AVAILABLE = False

try:
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import InMemoryMetricReader, PeriodicExportingMetricReader
    from opentelemetry.sdk.resources import Resource

    try:
        from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter

        _OTLP_EXPORTER_AVAILABLE = True
    except ImportError:  # pragma: no cover
        _OTLP_EXPORTER_AVAILABLE = False
        logger.warning(
            "OTLPMetricExporter not available; metrics will use InMemoryMetricReader only"
        )

    _OTEL_AVAILABLE = True
except ImportError:  # pragma: no cover
    _OTEL_AVAILABLE = False
    logger.warning("opentelemetry-sdk not available; metrics module will run in no-op mode")

# ---------------------------------------------------------------------------
# Module-level singleton state
# ---------------------------------------------------------------------------
_meter_provider: Optional[MeterProvider] = None  # type: ignore[type-arg]


# ---------------------------------------------------------------------------
# No-op shims for degraded mode
# ---------------------------------------------------------------------------
class _NoOpCounter:
    """No-op counter used when OTel SDK is unavailable."""

    def add(self, amount: float, attributes: Optional[dict] = None) -> None:  # noqa: ARG002
        pass


class _NoOpHistogram:
    """No-op histogram used when OTel SDK is unavailable."""

    def record(self, amount: float, attributes: Optional[dict] = None) -> None:  # noqa: ARG002
        pass


class _NoOpMeter:
    """No-op meter used when OTel SDK is unavailable."""

    def create_counter(self, name: str, **kwargs: Any):  # noqa -> Any: ARG002
        return _NoOpCounter()

    def create_histogram(self, name: str, **kwargs: Any):  # noqa -> Any: ARG002
        return _NoOpHistogram()

    def create_up_down_counter(self, name: str, **kwargs: Any):  # noqa -> Any: ARG002
        return _NoOpCounter()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def setup_metrics(
    service_name: str = "innora-sentinel",
    *,
    use_in_memory: bool = False,
) -> Optional[MeterProvider]:  # type: ignore[type-arg]
    """
    Configure OTel MeterProvider with OTLP export.

    Parameters
    ----------
    service_name:
        Value for the ``service.name`` OTel resource attribute.
    use_in_memory:
        When True, skip OTLP and use InMemoryMetricReader instead.
        Useful for tests that want to inspect emitted metrics.

    Returns
    -------
    MeterProvider or None
        Returns the configured provider on success; None if OTel SDK is
        unavailable (graceful degradation).

    Notes
    -----
    * OTLP endpoint is read from ``OTEL_EXPORTER_OTLP_ENDPOINT`` (defaults
      to ``http://localhost:4317``), mirroring the tracing setup in
      ``src/observability/tracing.py``.
    * Calling this function when OTel is unavailable is safe — it logs a
      warning and returns None; callers must handle None gracefully.
    * Coexists with prometheus_client metrics in ``metrics_endpoints.py``;
      the two systems are independent and do not interfere.
    """
    global _meter_provider  # noqa: PLW0603

    if not _OTEL_AVAILABLE:
        logger.warning("OTel SDK not available; setup_metrics() is a no-op")
        return None

    resource = Resource(attributes={"service.name": service_name})

    if use_in_memory:
        reader = InMemoryMetricReader()
    elif _OTLP_EXPORTER_AVAILABLE:
        otlp_endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://localhost:4317")
        exporter = OTLPMetricExporter(endpoint=otlp_endpoint, insecure=True)
        reader = PeriodicExportingMetricReader(exporter)
    else:
        # OTLP exporter not installed — fall back to in-memory so the
        # provider is still functional (metrics are buffered internally).
        logger.warning("OTLPMetricExporter unavailable; falling back to InMemoryMetricReader")
        reader = InMemoryMetricReader()

    _meter_provider = MeterProvider(resource=resource, metric_readers=[reader])
    return _meter_provider


def get_meter(name: str = "innora-sentinel", version: str = "1.0.0") -> Any:
    """
    Return an OTel Meter scoped to *name*.

    If the SDK is unavailable or ``setup_metrics()`` has not been called,
    returns a no-op meter so callers never need to guard against None.
    """
    if not _OTEL_AVAILABLE or _meter_provider is None:
        return _NoOpMeter()

    return _meter_provider.get_meter(name, version)


def create_counter(
    name: str,
    *,
    description: str = "",
    unit: str = "1",
    meter_name: str = "innora-sentinel",
):
    """
    Create (or retrieve) a named OTel Counter.

    Returns a _NoOpCounter when OTel is unavailable, so callers can always
    call ``.add()`` without checking availability.
    """
    meter = get_meter(meter_name)
    return meter.create_counter(name, description=description, unit=unit)


def create_histogram(
    name: str,
    *,
    description: str = "",
    unit: str = "s",
    meter_name: str = "innora-sentinel",
):
    """
    Create (or retrieve) a named OTel Histogram.

    Returns a _NoOpHistogram when OTel is unavailable.
    """
    meter = get_meter(meter_name)
    return meter.create_histogram(name, description=description, unit=unit)


def shutdown_metrics() -> None:
    """
    Flush pending metric data and shut down the MeterProvider.

    Safe to call even if OTel is unavailable or setup_metrics() was never
    called.
    """
    global _meter_provider  # noqa: PLW0603
    if _meter_provider is not None:
        try:
            _meter_provider.shutdown()
        except Exception:
            logger.exception("Error shutting down MeterProvider")
        finally:
            _meter_provider = None

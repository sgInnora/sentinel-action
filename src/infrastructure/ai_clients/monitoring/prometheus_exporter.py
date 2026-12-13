#!/usr/bin/env python3
"""
AI Service Prometheus Metrics Exporter
-------------------------------------

This module provides Prometheus metrics export for AI service SLA monitoring.
It exposes metrics that can be scraped by Prometheus for monitoring dashboards
and alerting.
"""

import logging
import os
import threading
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple


# Prometheus client import is optional
try:
    import prometheus_client
    from prometheus_client import Counter, Enum, Gauge, Histogram, Info, Summary
    from prometheus_client.core import (
        REGISTRY,
        CollectorRegistry,
        CounterMetricFamily,
        GaugeMetricFamily,
        HistogramMetricFamily,
    )

    PROMETHEUS_AVAILABLE = True
except ImportError:
    PROMETHEUS_AVAILABLE = False
    logging.warning("Prometheus client not installed. Prometheus metrics will not be available.")

from .metrics_collector import MetricsCollector
from .sla_monitor import SLAMetricType, SLAMonitor, SLAViolation, SLAViolationSeverity


class PrometheusMetricsExporter:
    """
    Exports AI service metrics to Prometheus

    This class collects metrics from the SLA monitor and metrics collector,
    and exports them in Prometheus format for monitoring and alerting.
    """

    def __init__(
        self,
        sla_monitor: Optional[SLAMonitor] = None,
        metrics_collector: Optional[MetricsCollector] = None,
        prefix: str = "ai_service",
        registry: Optional[Any] = None,
        export_path: Optional[str] = None,
    ):
        """
        Initialize Prometheus metrics exporter

        Args:
            sla_monitor: SLA monitor instance to collect metrics from
            metrics_collector: Metrics collector instance
            prefix: Prefix for all metric names
            registry: Prometheus registry to use (default: global registry)
            export_path: Path for file-based metrics export (optional)
        """
        if not PROMETHEUS_AVAILABLE:
            self.available = False
            return

        self.available = True
        self.sla_monitor = sla_monitor or SLAMonitor()
        self.metrics_collector = metrics_collector or MetricsCollector(self.sla_monitor)
        self.prefix = prefix
        self.registry = registry or REGISTRY
        self.export_path = export_path

        # Initialize metrics
        self._initialize_metrics()

        # Register with registry if custom collector is used
        if hasattr(self, "collect"):
            self.registry.register(self)

        # Set up file-based export if requested
        if export_path:
            self._setup_file_export()

    def _initialize_metrics(self) -> None:
        """Initialize all Prometheus metrics"""
        if not PROMETHEUS_AVAILABLE:
            return

        # Request counters
        self.request_counter = Counter(
            f"{self.prefix}_requests_total",
            "Total number of AI service requests",
            ["provider", "model", "operation", "status"],
        )

        # Error counters
        self.error_counter = Counter(
            f"{self.prefix}_errors_total",
            "Total number of AI service errors",
            ["provider", "model", "error_category"],
        )

        # Latency histogram
        self.latency_histogram = Histogram(
            f"{self.prefix}_request_latency_seconds",
            "AI service request latency in seconds",
            ["provider", "model", "operation"],
            buckets=[0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 20.0, 30.0, 60.0],
        )

        # Token usage counter
        self.token_counter = Counter(
            f"{self.prefix}_tokens_total", "Total token usage", ["provider", "model", "token_type"]
        )

        # Cost counter
        self.cost_counter = Counter(
            f"{self.prefix}_cost_total", "Total estimated cost in USD", ["provider", "model"]
        )

        # Quota gauges
        self.quota_limit_gauge = Gauge(
            f"{self.prefix}_quota_limit", "API quota limit", ["provider"]
        )

        self.quota_remaining_gauge = Gauge(
            f"{self.prefix}_quota_remaining", "API quota remaining", ["provider"]
        )

        self.quota_usage_percent_gauge = Gauge(
            f"{self.prefix}_quota_usage_percent", "API quota usage percentage", ["provider"]
        )

        # SLA violation counter
        self.sla_violation_counter = Counter(
            f"{self.prefix}_sla_violations_total",
            "Total number of SLA violations",
            ["provider", "model", "metric_type", "severity"],
        )

        # Current SLA status (0 = violation, 1 = compliant)
        self.sla_status_gauge = Gauge(
            f"{self.prefix}_sla_status",
            "Current SLA status (0 = violation, 1 = compliant)",
            ["provider", "model"],
        )

        # Active requests gauge
        self.active_requests_gauge = Gauge(
            f"{self.prefix}_active_requests", "Number of active requests", ["provider"]
        )

        # Success rate gauge
        self.success_rate_gauge = Gauge(
            f"{self.prefix}_success_rate_percent", "Success rate percentage", ["provider", "model"]
        )

        # Throughput gauge (requests per minute)
        self.throughput_gauge = Gauge(
            f"{self.prefix}_throughput_rpm",
            "Throughput in requests per minute",
            ["provider", "model"],
        )

        # Provider info
        self.provider_info = Info(
            f"{self.prefix}_provider_info", "Information about AI providers", ["provider"]
        )

    def _setup_file_export(self) -> None:
        """Set up file-based metrics export"""
        if not PROMETHEUS_AVAILABLE:
            return

        # Create directory if it doesn't exist
        os.makedirs(os.path.dirname(self.export_path), exist_ok=True)

        # Set up a separate registry for file export
        self.file_registry = CollectorRegistry()

        # Register metrics with file registry
        # This requires recreating all metrics for the file registry

        # Start export thread
        self.export_thread = threading.Thread(target=self._export_metrics_periodically, daemon=True)
        self.export_thread.start()

    def _export_metrics_periodically(self) -> None:
        """Export metrics to file periodically"""
        if not PROMETHEUS_AVAILABLE or not self.export_path:
            return

        while True:
            try:
                # Update metrics
                self.update_metrics()

                # Write to file
                prometheus_client.write_to_textfile(self.export_path, self.file_registry)
            except Exception as e:
                logging.exception(f"Error exporting metrics to file: {e}")

            # Sleep for 30 seconds
            time.sleep(30)

    def update_metrics(self) -> None:
        """Update all Prometheus metrics from SLA monitor and metrics collector"""
        if not PROMETHEUS_AVAILABLE:
            return

        try:
            # Get metrics from SLA monitor
            provider_metrics = {}
            model_metrics = {}

            # Get provider metrics
            for provider, metrics in self.sla_monitor.metrics.items():
                provider_metrics[provider] = metrics.to_dict()

                # Update provider gauges
                if metrics.request_count > 0:
                    success_rate = metrics.get_success_rate() or 0
                    self.success_rate_gauge.labels(provider=provider, model="all").set(success_rate)

                    throughput = metrics.get_throughput() or 0
                    self.throughput_gauge.labels(provider=provider, model="all").set(throughput)

                # Update quota gauges
                if metrics.quota_limit is not None:
                    self.quota_limit_gauge.labels(provider=provider).set(metrics.quota_limit)

                if metrics.quota_remaining is not None:
                    self.quota_remaining_gauge.labels(provider=provider).set(
                        metrics.quota_remaining
                    )

                if metrics.get_quota_usage_percent() is not None:
                    self.quota_usage_percent_gauge.labels(provider=provider).set(
                        metrics.get_quota_usage_percent()
                    )

                # Update SLA status gauge
                sla_status = 1 if self.sla_monitor.get_sla_status(provider) else 0
                self.sla_status_gauge.labels(provider=provider, model="all").set(sla_status)

                # Update provider info
                self.provider_info.labels(provider=provider).info(
                    {
                        "request_count": str(metrics.request_count),
                        "success_rate": str(round(metrics.get_success_rate() or 0, 2)),
                        "avg_latency": str(round(metrics.get_avg_latency() or 0, 3)),
                        "last_request": (
                            datetime.fromtimestamp(metrics.last_request_time or 0).isoformat()
                            if metrics.last_request_time
                            else "never"
                        ),
                        "throughput": str(round(metrics.get_throughput() or 0, 2)),
                    }
                )

                # Update active requests gauge
                active_count = len(
                    [
                        req
                        for req in self.metrics_collector.active_requests.values()
                        if req["provider"] == provider
                    ]
                )
                self.active_requests_gauge.labels(provider=provider).set(active_count)

            # Get model metrics
            for provider, models in self.sla_monitor.model_metrics.items():
                model_metrics[provider] = {}

                for model, metrics in models.items():
                    model_metrics[provider][model] = metrics.to_dict()

                    # Update model gauges
                    if metrics.request_count > 0:
                        success_rate = metrics.get_success_rate() or 0
                        self.success_rate_gauge.labels(provider=provider, model=model).set(
                            success_rate
                        )

                        throughput = metrics.get_throughput() or 0
                        self.throughput_gauge.labels(provider=provider, model=model).set(throughput)

                    # Update SLA status gauge
                    sla_status = 1 if self.sla_monitor.get_sla_status(provider, model) else 0
                    self.sla_status_gauge.labels(provider=provider, model=model).set(sla_status)

            # Get token usage from metrics collector
            token_usage = self.metrics_collector.get_token_usage()

            for provider, models in token_usage.items():
                for model, tokens in models.items():
                    self.token_counter.labels(
                        provider=provider, model=model, token_type="input"
                    ).inc(tokens.get("input", 0))

                    self.token_counter.labels(
                        provider=provider, model=model, token_type="output"
                    ).inc(tokens.get("output", 0))

            # Clear token counters after recording
            self.metrics_collector.clear_token_counters()

        except Exception as e:
            logging.exception(f"Error updating Prometheus metrics: {e}")

    def record_request(
        self,
        provider: str,
        success: bool,
        latency: float,
        model: Optional[str] = None,
        operation: str = "generate",
        error_category: Optional[str] = None,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost: float = 0.0,
    ) -> None:
        """
        Record a request in Prometheus metrics

        Args:
            provider: Provider name
            success: Whether the request succeeded
            latency: Request latency in seconds
            model: Model name if available
            operation: Operation name
            error_category: Error category if request failed
            input_tokens: Number of input tokens
            output_tokens: Number of output tokens
            cost: Estimated cost in USD
        """
        if not PROMETHEUS_AVAILABLE:
            return

        try:
            # Record in request counter
            status = "success" if success else "error"
            self.request_counter.labels(
                provider=provider, model=model or "unknown", operation=operation, status=status
            ).inc()

            # Record latency
            self.latency_histogram.labels(
                provider=provider, model=model or "unknown", operation=operation
            ).observe(latency)

            # Record tokens
            if input_tokens > 0:
                self.token_counter.labels(
                    provider=provider, model=model or "unknown", token_type="input"
                ).inc(input_tokens)

            if output_tokens > 0:
                self.token_counter.labels(
                    provider=provider, model=model or "unknown", token_type="output"
                ).inc(output_tokens)

            # Record cost
            if cost > 0:
                self.cost_counter.labels(provider=provider, model=model or "unknown").inc(cost)

            # Record error
            if not success and error_category:
                self.error_counter.labels(
                    provider=provider, model=model or "unknown", error_category=error_category
                ).inc()

        except Exception as e:
            logging.exception(f"Error recording request in Prometheus metrics: {e}")

    def record_violation(self, violation: SLAViolation) -> None:
        """
        Record an SLA violation in Prometheus metrics

        Args:
            violation: SLA violation to record
        """
        if not PROMETHEUS_AVAILABLE:
            return

        try:
            # Record in violation counter
            self.sla_violation_counter.labels(
                provider=violation.provider,
                model=violation.model or "all",
                metric_type=violation.metric_type.value,
                severity=violation.severity.value,
            ).inc()

            # Update SLA status gauge
            self.sla_status_gauge.labels(
                provider=violation.provider, model=violation.model or "all"
            ).set(0)  # 0 = violation

        except Exception as e:
            logging.exception(f"Error recording SLA violation in Prometheus metrics: {e}")

    def start_http_server(self, port: int = 9090, addr: str = "") -> None:
        """
        Start Prometheus HTTP server for metrics

        Args:
            port: Port to listen on
            addr: Address to bind to (empty string = all interfaces)
        """
        if not PROMETHEUS_AVAILABLE:
            logging.error("Prometheus client not installed. Cannot start HTTP server.")
            return

        try:
            prometheus_client.start_http_server(port, addr)
            logging.info(f"Prometheus metrics server started on port {port}")
        except Exception as e:
            logging.exception(f"Error starting Prometheus HTTP server: {e}")

    def generate_metrics_text(self) -> str:
        """
        Generate Prometheus metrics in text format

        Returns:
            Metrics text in Prometheus format
        """
        if not PROMETHEUS_AVAILABLE:
            return "# Prometheus client not installed"

        try:
            # Update metrics
            self.update_metrics()

            # Generate metrics
            if hasattr(prometheus_client, "generate_latest"):
                return prometheus_client.generate_latest(self.registry).decode("utf-8")
            return "# Prometheus generate_latest not available"

        except Exception as e:
            logging.exception(f"Error generating metrics text: {e}")
            return f"# Error generating metrics: {e}"

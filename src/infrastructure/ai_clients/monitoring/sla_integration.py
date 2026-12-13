#!/usr/bin/env python3
"""
AI Service SLA Integration
------------------------

This module provides easy integration of SLA monitoring with AI services.
It includes decorators, middleware, and helpers to add SLA monitoring to
existing services.
"""

import functools
import inspect
import logging
import os
import threading
import time
import traceback
from collections.abc import Callable
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

from src.infrastructure.ai_clients.core.base import AIService, AIServiceError

from .metrics_collector import MetricsCollector, track_metrics
from .prometheus_exporter import PrometheusMetricsExporter
from .sla_monitor import SLAMonitor


# Configure logging
logger = logging.getLogger(__name__)


class SLAMonitoringMiddleware:
    """
    Middleware for integrating SLA monitoring into existing services

    This class provides a middleware that can be inserted into existing
    service pipelines to collect metrics and monitor SLA compliance.
    """

    def __init__(
        self,
        sla_monitor: Optional[SLAMonitor] = None,
        metrics_collector: Optional[MetricsCollector] = None,
        prometheus_exporter: Optional[PrometheusMetricsExporter] = None,
        prometheus_port: int = 9091,
    ):
        """
        Initialize SLA monitoring middleware

        Args:
            sla_monitor: SLA monitor instance to use. If None, a new one is created.
            metrics_collector: Metrics collector instance to use. If None, a new one is created.
            prometheus_exporter: Prometheus exporter instance to use. If None, a new one is created.
            prometheus_port: Port for Prometheus HTTP server if exporter needs to be created
        """
        # Create or use provided SLA monitor
        self.sla_monitor = sla_monitor or SLAMonitor()

        # Create or use provided metrics collector
        self.metrics_collector = metrics_collector or MetricsCollector(self.sla_monitor)

        # Create or use provided Prometheus exporter
        self.prometheus_exporter = prometheus_exporter
        if prometheus_exporter is None:
            try:
                self.prometheus_exporter = PrometheusMetricsExporter(
                    sla_monitor=self.sla_monitor,
                    metrics_collector=self.metrics_collector,
                    prefix="ai_service",
                )

                # Start Prometheus HTTP server
                if hasattr(self.prometheus_exporter, "start_http_server"):
                    self.prometheus_exporter.start_http_server(prometheus_port)
            except ImportError:
                logger.warning("Prometheus client not installed. Prometheus metrics disabled.")
                self.prometheus_exporter = None

        # Register SLA violation callback with SLA monitor
        if self.prometheus_exporter and hasattr(self.prometheus_exporter, "record_violation"):
            self.sla_monitor.register_notification_callback(
                self.prometheus_exporter.record_violation
            )

    def __call__(self, func: Any) -> Any:
        """
        Middleware decorator for instrumenting functions and methods

        Args:
            func: Function or method to instrument

        Returns:
            Decorated function
        """

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            # Try to determine provider and model
            provider = None
            model = None
            operation = func.__name__

            # Check if method call
            if args and hasattr(args[0], "__class__"):
                instance = args[0]

                # Try to get provider from various attributes
                for attr in ["provider", "provider_name", "_provider", "_provider_name"]:
                    if hasattr(instance, attr):
                        provider = getattr(instance, attr)
                        break

                # Try to get model from various attributes
                for attr in ["model", "model_name", "_model", "_model_name", "default_model"]:
                    if hasattr(instance, attr):
                        model = getattr(instance, attr)
                        break

                # Try to infer provider from class name
                if not provider:
                    class_name = instance.__class__.__name__.lower()
                    if "openai" in class_name:
                        provider = "openai"
                    elif "anthropic" in class_name or "claude" in class_name:
                        provider = "anthropic"
                    elif "ollama" in class_name:
                        provider = "ollama"

            # Check kwargs for model override
            if "model" in kwargs:
                model = kwargs["model"]

            # If provider still not determined, try to get it from function name
            if not provider:
                func_name = func.__name__.lower()
                if "openai" in func_name:
                    provider = "openai"
                elif "anthropic" in func_name or "claude" in func_name:
                    provider = "anthropic"
                elif "ollama" in func_name:
                    provider = "ollama"

            # Default provider if still not determined
            if not provider:
                provider = "unknown"

            # Start timing and register with metrics collector
            start_time = time.time()
            request_id = self.metrics_collector.track_request(
                provider=provider, operation=operation, model=model
            )

            try:
                # Call the original function
                result = func(*args, **kwargs)

                # Calculate latency
                latency = time.time() - start_time

                # Extract token counts if possible
                input_tokens = 0
                output_tokens = 0

                # Different providers return token info differently
                if hasattr(result, "usage"):
                    # OpenAI-like result with usage info
                    usage = result.usage
                    if hasattr(usage, "prompt_tokens"):
                        input_tokens = usage.prompt_tokens
                    if hasattr(usage, "completion_tokens"):
                        output_tokens = usage.completion_tokens
                elif isinstance(result, dict) and "usage" in result:
                    # Dict result with usage field
                    usage = result["usage"]
                    input_tokens = usage.get("prompt_tokens", 0)
                    output_tokens = usage.get("completion_tokens", 0)

                # Record successful completion
                self.metrics_collector.end_request(
                    request_id=request_id,
                    success=True,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                )

                # Record in Prometheus if available
                if self.prometheus_exporter and hasattr(self.prometheus_exporter, "record_request"):
                    cost = self.metrics_collector.get_cost_estimate(
                        provider=provider,
                        model=model or "default",
                        input_tokens=input_tokens,
                        output_tokens=output_tokens,
                    )

                    self.prometheus_exporter.record_request(
                        provider=provider,
                        success=True,
                        latency=latency,
                        model=model,
                        operation=operation,
                        input_tokens=input_tokens,
                        output_tokens=output_tokens,
                        cost=cost,
                    )

                return result

            except Exception as e:
                # Calculate latency
                latency = time.time() - start_time

                # Determine error category
                error_category = "unknown"

                if isinstance(e, AIServiceError) and hasattr(e, "category"):
                    error_category = e.category.value
                else:
                    # Try to infer category from exception
                    error_str = str(e).lower()
                    if any(
                        term in error_str
                        for term in ["api key", "authentication", "auth", "unauthorized"]
                    ):
                        error_category = "authentication"
                    elif any(
                        term in error_str for term in ["rate limit", "quota", "too many requests"]
                    ):
                        error_category = "rate_limit"
                    elif any(term in error_str for term in ["timeout", "connection", "network"]):
                        error_category = "network"
                    elif any(
                        term in error_str for term in ["context length", "tokens", "too long"]
                    ):
                        error_category = "context"
                    elif any(
                        term in error_str for term in ["content filter", "policy", "moderation"]
                    ):
                        error_category = "content_filter"

                # Record failed completion
                self.metrics_collector.end_request(
                    request_id=request_id, success=False, error_category=error_category
                )

                # Record in Prometheus if available
                if self.prometheus_exporter and hasattr(self.prometheus_exporter, "record_request"):
                    self.prometheus_exporter.record_request(
                        provider=provider,
                        success=False,
                        latency=latency,
                        model=model,
                        operation=operation,
                        error_category=error_category,
                    )

                # Re-raise the exception
                raise

        return wrapper

    def instrument_service(self, service: AIService) -> AIService:
        """
        Instrument all methods of an AI service with SLA monitoring

        Args:
            service: AI service instance to instrument

        Returns:
            Instrumented service
        """
        # Get all methods from the service class
        for name, method in inspect.getmembers(service, inspect.ismethod):
            # Skip special methods and already instrumented methods
            if name.startswith("__") or hasattr(method, "_sla_instrumented"):
                continue

            # Wrap method with SLA monitoring
            wrapped_method = self(method)

            # Mark as instrumented to avoid double wrapping
            wrapped_method._sla_instrumented = True

            # Replace original method with wrapped version
            setattr(service, name, wrapped_method)

        return service


class SLAMonitorService:
    """
    Service for exposing SLA monitoring information via API

    This class provides API endpoints for accessing SLA monitoring
    information, including metrics, violations, and reports.
    """

    def __init__(
        self,
        sla_monitor: Optional[SLAMonitor] = None,
        metrics_collector: Optional[MetricsCollector] = None,
    ):
        """
        Initialize SLA monitoring service

        Args:
            sla_monitor: SLA monitor instance to use. If None, a new one is created.
            metrics_collector: Metrics collector instance to use. If None, a new one is created.
        """
        self.sla_monitor = sla_monitor or SLAMonitor()
        self.metrics_collector = metrics_collector or MetricsCollector(self.sla_monitor)

    def get_metrics(
        self, provider: Optional[str] = None, model: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Get current metrics for a provider or model

        Args:
            provider: Provider name (optional)
            model: Model name (optional)

        Returns:
            Dictionary with metrics information
        """
        metrics = self.sla_monitor.get_metrics(provider, model)
        if metrics:
            return metrics.to_dict()
        return {"error": "Provider or model not found"}

    def get_metrics_summary(self) -> Dict[str, Any]:
        """
        Get summary of metrics across all providers and models

        Returns:
            Dictionary with metrics summary
        """
        return self.sla_monitor.get_metrics_summary()

    def get_violations(
        self,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        severity: Optional[str] = None,
        metric_type: Optional[str] = None,
        from_time: Optional[float] = None,
        to_time: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        """
        Get SLA violations with filtering

        Args:
            provider: Filter by provider name
            model: Filter by model name
            severity: Filter by severity ("warning", "critical")
            metric_type: Filter by metric type ("latency", "availability", etc.)
            from_time: Filter by start time (epoch seconds)
            to_time: Filter by end time (epoch seconds)

        Returns:
            List of violations as dictionaries
        """
        from .sla_monitor import SLAMetricType, SLAViolationSeverity

        # Convert string parameters to enums if provided
        severity_enum = None
        if severity:
            try:
                severity_enum = SLAViolationSeverity(severity)
            except ValueError:
                pass

        metric_enum = None
        if metric_type:
            try:
                metric_enum = SLAMetricType(metric_type)
            except ValueError:
                pass

        # Get violations
        violations = self.sla_monitor.get_violations(
            provider=provider,
            model=model,
            severity=severity_enum,
            metric_type=metric_enum,
            from_time=from_time,
            to_time=to_time,
        )

        # Convert to dictionaries
        return [v.to_dict() for v in violations]

    def get_sla_report(
        self, from_time: Optional[float] = None, to_time: Optional[float] = None
    ) -> Dict[str, Any]:
        """
        Get SLA compliance report

        Args:
            from_time: Start time for report (epoch seconds)
            to_time: End time for report (epoch seconds)

        Returns:
            Dictionary with SLA report information
        """
        return self.sla_monitor.get_sla_report(from_time, to_time)

    def get_active_requests(self) -> List[Dict[str, Any]]:
        """
        Get list of active requests

        Returns:
            List of active request info dictionaries
        """
        return self.metrics_collector.get_active_requests()

    def get_token_usage(self) -> Dict[str, Any]:
        """
        Get token usage statistics

        Returns:
            Dictionary of token usage by provider and model
        """
        return self.metrics_collector.get_token_usage()

    def get_sla_status(
        self, provider: Optional[str] = None, model: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Get current SLA status

        Args:
            provider: Provider name (optional)
            model: Model name (optional)

        Returns:
            Dictionary with SLA status information
        """
        if provider:
            if model:
                status = self.sla_monitor.get_sla_status(provider, model)
                return {
                    "provider": provider,
                    "model": model,
                    "compliant": status,
                    "status": "compliant" if status else "violation",
                }
            status = self.sla_monitor.get_sla_status(provider)
            return {
                "provider": provider,
                "compliant": status,
                "status": "compliant" if status else "violation",
            }
        # Global status
        status = self.sla_monitor.get_sla_status()
        providers = {}

        for p in self.sla_monitor.metrics.keys():
            p_status = self.sla_monitor.get_sla_status(p)
            providers[p] = {
                "compliant": p_status,
                "status": "compliant" if p_status else "violation",
            }

            # Add model status if available
            if p in self.sla_monitor.model_metrics:
                providers[p]["models"] = {}
                for m in self.sla_monitor.model_metrics[p].keys():
                    m_status = self.sla_monitor.get_sla_status(p, m)
                    providers[p]["models"][m] = {
                        "compliant": m_status,
                        "status": "compliant" if m_status else "violation",
                    }

        return {
            "global": {"compliant": status, "status": "compliant" if status else "violation"},
            "providers": providers,
        }


# Create singleton instances
sla_monitor = SLAMonitor()
metrics_collector = MetricsCollector(sla_monitor)
prometheus_exporter = None

try:
    prometheus_exporter = PrometheusMetricsExporter(
        sla_monitor=sla_monitor, metrics_collector=metrics_collector
    )
except ImportError:
    logger.warning("Prometheus client not installed. Prometheus metrics disabled.")

# Create middleware for easy use as decorator
sla_middleware = SLAMonitoringMiddleware(
    sla_monitor=sla_monitor,
    metrics_collector=metrics_collector,
    prometheus_exporter=prometheus_exporter,
)

# Create API service
sla_service = SLAMonitorService(sla_monitor=sla_monitor, metrics_collector=metrics_collector)

# Decorator for easy instrumentation
sla = sla_middleware

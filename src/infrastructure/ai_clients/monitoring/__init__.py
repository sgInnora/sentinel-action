#!/usr/bin/env python3
"""
AI Service Monitoring Package
---------------------------

This package provides monitoring for AI services, tracking performance,
availability, and reliability metrics to ensure service quality.

Main components:
- Metrics collection: latency, error rates, token usage tracking
- Circuit breaker: Preventing cascading failures
- SLA monitoring: tracking service level objectives
- Performance reporting: real-time dashboards and alerts
"""

import logging
import os
from typing import Any, Dict, Optional

from .circuit_breaker import (
    CircuitBreaker,
    CircuitOpenError,
    CircuitState,
    get_all_circuit_breakers,
    get_all_circuit_stats,
    get_circuit_breaker,
    reset_all_circuit_breakers,
)

# Import new components
from .metrics import get_metrics_collector
from .metrics_collector import MetricsCollector
from .prometheus_exporter import PrometheusMetricsExporter

# Import existing components
from .sla_monitor import ServiceMetrics, SLAMonitor, SLAViolation


# Configure logging
logger = logging.getLogger(__name__)

# Default configuration
DEFAULT_METRICS_SAVE_PATH = os.path.join(os.getcwd(), ".cache", "ai_metrics.json")
DEFAULT_MAX_HISTORY = 1000


def init_monitoring(
    metrics_save_path: Optional[str] = DEFAULT_METRICS_SAVE_PATH,
    max_history: int = DEFAULT_MAX_HISTORY,
) -> Dict[str, Any]:
    """Initialize AI service monitoring system

    Args:
        metrics_save_path: Path to save metrics data, uses default if not specified
        max_history: Maximum number of historical records for each metric

    Returns:
        Dictionary containing initialized components
    """
    # Ensure cache directory exists
    if metrics_save_path:
        os.makedirs(os.path.dirname(os.path.abspath(metrics_save_path)), exist_ok=True)

    # Initialize metrics collector
    metrics = get_metrics_collector(max_history=max_history, save_path=metrics_save_path)

    logger.info(
        f"AI service monitoring system initialized, metrics data will be saved to {metrics_save_path or 'memory'}"
    )

    return {"metrics": metrics}


def record_ai_service_call(
    provider: str,
    operation: str,
    latency_ms: float,
    input_tokens: int = 0,
    output_tokens: int = 0,
    error: Optional[Exception] = None,
) -> None:
    """Record a single AI service call

    Args:
        provider: Service provider name (e.g., "openai", "claude", "ollama")
        operation: Operation type (e.g., "completion", "embedding")
        latency_ms: Latency in milliseconds
        input_tokens: Number of input tokens
        output_tokens: Number of output tokens
        error: Exception object if the call failed
    """
    metrics = get_metrics_collector()

    # Record latency
    metrics.record_latency(provider, operation, latency_ms)

    # Record token usage
    if input_tokens > 0 or output_tokens > 0:
        metrics.record_tokens(provider, input_tokens, output_tokens)

    # Record error
    if error:
        metrics.record_error(
            provider, operation, error_type=type(error).__name__, message=str(error)
        )


def get_ai_service_health_report() -> Dict[str, Any]:
    """Get AI service health status report

    Returns:
        Detailed report of service health status
    """
    metrics = get_metrics_collector()

    # Get metrics statistics
    latency_stats = metrics.get_latency_stats()
    error_rates = metrics.get_error_rate()
    token_usage = metrics.get_token_usage()
    request_counts = metrics.get_request_counts()

    # Get circuit breaker status
    circuit_stats = get_all_circuit_stats()

    # Calculate overall health status
    providers = set()
    for key in latency_stats:
        provider = key.split(":", 1)[0]
        providers.add(provider)

    provider_health = {}
    for provider in providers:
        # Calculate average error rate for this provider
        provider_error_rates = [
            rate for key, rate in error_rates.items() if key.startswith(f"{provider}:")
        ]
        avg_error_rate = (
            sum(provider_error_rates) / len(provider_error_rates) if provider_error_rates else 0
        )

        # Calculate average latency for this provider
        provider_latencies = [
            stats["avg"] for key, stats in latency_stats.items() if key.startswith(f"{provider}:")
        ]
        avg_latency = sum(provider_latencies) / len(provider_latencies) if provider_latencies else 0

        # Determine health status
        if avg_error_rate >= 0.5:  # Error rate >= 50%
            status = "critical"
        elif avg_error_rate >= 0.2:  # Error rate >= 20%
            status = "unhealthy"
        elif avg_error_rate >= 0.05:  # Error rate >= 5%
            status = "degraded"
        else:
            status = "healthy"

        provider_health[provider] = {
            "status": status,
            "error_rate": avg_error_rate,
            "avg_latency_ms": avg_latency,
            "request_count": sum(request_counts.get(provider, {}).values()),
            "token_usage": token_usage.get(provider, {"total": 0})["total"],
        }

    return {
        "providers": provider_health,
        "circuits": circuit_stats,
        "detailed_metrics": {
            "latency": latency_stats,
            "error_rates": error_rates,
            "token_usage": token_usage,
            "request_counts": request_counts,
        },
    }


# Update exports
__all__ = [
    # Existing components
    "SLAMonitor",
    "SLAViolation",
    "ServiceMetrics",
    "MetricsCollector",
    "PrometheusMetricsExporter",
    # New components
    "init_monitoring",
    "record_ai_service_call",
    "get_ai_service_health_report",
    "CircuitBreaker",
    "CircuitState",
    "CircuitOpenError",
    "get_circuit_breaker",
    "reset_all_circuit_breakers",
    "get_metrics_collector",
]

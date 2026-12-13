#!/usr/bin/env python3
"""
Enhanced AI Service Metrics Collector
------------------------------------

Comprehensive metrics collection system for AI model API usage,
providing detailed performance tracking, SLA monitoring, and
integration with the unified API interface.

This enhanced version supports:
- Multiple metric types (counters, gauges, histograms, summaries, rates)
- Cross-component integration (unified API, circuit breaker, cache)
- Advanced reporting and visualization capabilities
- Persistent storage and aggregation of metrics
- Real-time monitoring and alerting

Author: Claude
Date: 2025-04-18
"""

import asyncio
import hashlib
import inspect
import json
import logging
import os
import statistics
import threading
import time
import traceback
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from functools import wraps
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

# Internal imports
from src.infrastructure.ai_clients.core.base import AIServiceError, ErrorCategory
from src.infrastructure.ai_clients.monitoring.sla_monitor import SLAMonitor
from src.infrastructure.ai_clients.resilience.circuit_breaker import CircuitState


# Configure logging
logger = logging.getLogger(__name__)


class MetricType(Enum):
    """Types of metrics that can be collected"""

    COUNTER = "counter"  # Cumulative value that only increases
    GAUGE = "gauge"  # Value that can increase or decrease
    HISTOGRAM = "histogram"  # Distribution of values
    SUMMARY = "summary"  # Distribution with quantiles
    RATE = "rate"  # Rate of events per time unit


class MetricUnit(Enum):
    """Units for metrics"""

    COUNT = "count"  # Raw count
    MILLISECONDS = "ms"  # Time in milliseconds
    SECONDS = "s"  # Time in seconds
    BYTES = "bytes"  # Size in bytes
    PERCENTAGE = "percent"  # Percentage (0-100)
    TOKENS = "tokens"  # Token count
    REQUESTS = "requests"  # Request count
    ERRORS = "errors"  # Error count
    COST = "cost"  # Cost in USD


@dataclass
class MetricValue:
    """Container for a metric value with metadata"""

    value: float
    timestamp: float = field(default_factory=time.time)
    labels: Dict[str, str] = field(default_factory=dict)


@dataclass
class Metric:
    """Definition of a metric with its metadata"""

    name: str
    type: MetricType
    description: str
    unit: MetricUnit = MetricUnit.COUNT
    labels: Dict[str, str] = field(default_factory=dict)

    # Storage for metric values
    values: List[MetricValue] = field(default_factory=list)

    # Summary/histogram specific fields
    buckets: Optional[List[float]] = None
    quantiles: Optional[List[float]] = None

    # Rate specific fields
    window_size: int = 60  # Window size in seconds

    def __post_init__(self) -> None:
        # Initialize default buckets/quantiles if needed
        if self.type == MetricType.HISTOGRAM and not self.buckets:
            self.buckets = [1, 5, 10, 50, 100, 500, 1000, 5000, 10000]

        if self.type == MetricType.SUMMARY and not self.quantiles:
            self.quantiles = [0.5, 0.9, 0.95, 0.99]

    def add_value(self, value: float, labels: Optional[Dict[str, str]] = None) -> None:
        """Add a value to the metric"""
        combined_labels = self.labels.copy()
        if labels:
            combined_labels.update(labels)

        self.values.append(MetricValue(value=value, timestamp=time.time(), labels=combined_labels))

    def get_recent_values(self, window_seconds: int) -> List[MetricValue]:
        """Get values within the recent time window"""
        cutoff = time.time() - window_seconds
        return [v for v in self.values if v.timestamp >= cutoff]


class MetricsRegistry:
    """Registry for managing metrics"""

    def __init__(self) -> None:
        """Initialize the metrics registry"""
        self.metrics: Dict[str, Metric] = {}
        self.lock = threading.RLock()

    def register(self, metric: Metric) -> Metric:
        """Register a new metric"""
        with self.lock:
            if metric.name in self.metrics:
                logger.warning(f"Metric {metric.name} already exists, overwriting")
            self.metrics[metric.name] = metric
            return metric

    def get(self, name: str) -> Optional[Metric]:
        """Get a metric by name"""
        with self.lock:
            return self.metrics.get(name)

    def get_all(self) -> Dict[str, Metric]:
        """Get all registered metrics"""
        with self.lock:
            return self.metrics.copy()

    def clear(self) -> None:
        """Clear all metrics"""
        with self.lock:
            self.metrics.clear()


class MetricsCollectorV2:
    """
    Enhanced metrics collector for AI services

    Provides comprehensive metrics collection, storage, and reporting for
    AI model API usage, with integration into the unified API interface,
    circuit breaker, and SLA monitoring systems.
    """

    # Singleton instance
    _instance = None
    _lock = threading.RLock()

    def __new__(cls, *args: Any, **kwargs: Any) -> Any:
        """Ensure singleton instance"""
        with cls._lock:
            if cls._instance is None:
                cls._instance = super().__new__(cls)
                cls._instance._initialized = False
            return cls._instance

    def __init__(
        self,
        sla_monitor: Optional[SLAMonitor] = None,
        storage_path: Optional[str] = None,
        max_history: int = 10000,
        enable_prometheus: bool = False,
    ):
        """
        Initialize metrics collector

        Args:
            sla_monitor: SLA monitor instance to report metrics to
            storage_path: Path for storing metrics data
            max_history: Maximum number of values to store per metric
            enable_prometheus: Whether to enable Prometheus exporter
        """
        with self._lock:
            if self._initialized:
                return

            # Core components
            self.sla_monitor = sla_monitor or SLAMonitor()
            self.storage_path = storage_path
            self.max_history = max_history
            self.enable_prometheus = enable_prometheus

            # Metrics registry
            self.registry = MetricsRegistry()

            # Request tracking
            self.active_requests: Dict[str, Dict[str, Any]] = {}

            # Provider/model tracking
            self.providers: Set[str] = set()
            self.models: Dict[str, Set[str]] = defaultdict(set)

            # Last save timestamp
            self.last_save_time = 0

            # Auto-save interval (5 minutes)
            self.auto_save_interval = 300

            # Register standard providers
            self.register_provider("openai")
            self.register_provider("anthropic")
            self.register_provider("ollama")

            # Register common metrics
            self._register_common_metrics()

            # Load saved metrics if available
            if storage_path:
                self._load_metrics()

            # Initialize Prometheus exporter if enabled
            if enable_prometheus:
                self._init_prometheus_exporter()

            # Set flag to avoid re-initialization
            self._initialized = True

            logger.info("Enhanced metrics collector initialized")

    def _register_common_metrics(self) -> None:
        """Register common metrics for tracking"""

        # Request metrics
        self.registry.register(
            Metric(
                name="ai_request_count",
                type=MetricType.COUNTER,
                description="Total number of AI model API requests",
                unit=MetricUnit.REQUESTS,
            )
        )

        self.registry.register(
            Metric(
                name="ai_request_success_count",
                type=MetricType.COUNTER,
                description="Number of successful AI model API requests",
                unit=MetricUnit.REQUESTS,
            )
        )

        self.registry.register(
            Metric(
                name="ai_request_error_count",
                type=MetricType.COUNTER,
                description="Number of failed AI model API requests",
                unit=MetricUnit.ERRORS,
            )
        )

        # Latency metrics
        self.registry.register(
            Metric(
                name="ai_request_latency",
                type=MetricType.HISTOGRAM,
                description="AI model API request latency",
                unit=MetricUnit.MILLISECONDS,
                buckets=[10, 50, 100, 200, 500, 1000, 2000, 5000, 10000],
            )
        )

        # Token usage metrics
        self.registry.register(
            Metric(
                name="ai_input_tokens",
                type=MetricType.COUNTER,
                description="Number of input tokens sent to AI models",
                unit=MetricUnit.TOKENS,
            )
        )

        self.registry.register(
            Metric(
                name="ai_output_tokens",
                type=MetricType.COUNTER,
                description="Number of output tokens received from AI models",
                unit=MetricUnit.TOKENS,
            )
        )

        # Cost metrics
        self.registry.register(
            Metric(
                name="ai_request_cost",
                type=MetricType.COUNTER,
                description="Estimated cost of AI model API usage in USD",
                unit=MetricUnit.COST,
            )
        )

        # Cache metrics
        self.registry.register(
            Metric(
                name="ai_cache_hit_count",
                type=MetricType.COUNTER,
                description="Number of cache hits",
                unit=MetricUnit.COUNT,
            )
        )

        self.registry.register(
            Metric(
                name="ai_cache_miss_count",
                type=MetricType.COUNTER,
                description="Number of cache misses",
                unit=MetricUnit.COUNT,
            )
        )

        # Circuit breaker metrics
        self.registry.register(
            Metric(
                name="ai_circuit_breaker_open_count",
                type=MetricType.COUNTER,
                description="Number of times circuit breakers opened",
                unit=MetricUnit.COUNT,
            )
        )

        self.registry.register(
            Metric(
                name="ai_circuit_breaker_state",
                type=MetricType.GAUGE,
                description="Current circuit breaker state (0=CLOSED, 1=HALF_OPEN, 2=OPEN)",
                unit=MetricUnit.COUNT,
            )
        )

        # Quota metrics
        self.registry.register(
            Metric(
                name="ai_quota_remaining",
                type=MetricType.GAUGE,
                description="Remaining API quota",
                unit=MetricUnit.COUNT,
            )
        )

        self.registry.register(
            Metric(
                name="ai_quota_usage_percent",
                type=MetricType.GAUGE,
                description="API quota usage percentage",
                unit=MetricUnit.PERCENTAGE,
            )
        )

        # Rate metrics
        self.registry.register(
            Metric(
                name="ai_requests_per_minute",
                type=MetricType.RATE,
                description="AI model API requests per minute",
                unit=MetricUnit.REQUESTS,
            )
        )

        # Throttling metrics
        self.registry.register(
            Metric(
                name="ai_request_throttled_count",
                type=MetricType.COUNTER,
                description="Number of throttled requests",
                unit=MetricUnit.COUNT,
            )
        )

    def _init_prometheus_exporter(self) -> None:
        """Initialize Prometheus exporter"""
        try:
            from src.infrastructure.ai_clients.monitoring.prometheus_exporter import (
                PrometheusExporter,
            )

            self.prometheus_exporter = PrometheusExporter(self.registry)
            logger.info("Prometheus exporter initialized")
        except ImportError:
            logger.warning("Prometheus exporter requested but not available")
            self.enable_prometheus = False

    def register_provider(self, provider_name: str) -> None:
        """
        Register a provider for metrics collection

        Args:
            provider_name: Provider name
        """
        with self._lock:
            self.providers.add(provider_name)
            logger.debug(f"Registered provider: {provider_name}")

    def register_model(self, provider_name: str, model_name: str) -> None:
        """
        Register a model for metrics collection

        Args:
            provider_name: Provider name
            model_name: Model name
        """
        with self._lock:
            if provider_name not in self.providers:
                self.register_provider(provider_name)

            self.models[provider_name].add(model_name)
            logger.debug(f"Registered model: {provider_name}/{model_name}")

    def register_custom_metric(
        self,
        name: str,
        type: MetricType,
        description: str,
        unit: MetricUnit = MetricUnit.COUNT,
        **kwargs: Any,
    ) -> Metric:
        """
        Register a custom metric

        Args:
            name: Metric name
            type: Metric type
            description: Metric description
            unit: Metric unit
            **kwargs: Additional metric parameters

        Returns:
            Registered metric
        """
        metric = Metric(name=name, type=type, description=description, unit=unit, **kwargs)
        return self.registry.register(metric)

    def track_request(
        self,
        provider: str,
        operation: str,
        model: Optional[str] = None,
        request_id: Optional[str] = None,
        extra_labels: Optional[Dict[str, str]] = None,
    ) -> str:
        """
        Start tracking a request

        Args:
            provider: Provider name
            operation: Operation name
            model: Optional model name
            request_id: Optional request ID
            extra_labels: Additional labels to attach

        Returns:
            Request ID for tracking
        """
        with self._lock:
            # Register provider and model if needed
            self.register_provider(provider)
            if model:
                self.register_model(provider, model)

            # Generate request ID if not provided
            if not request_id:
                request_id = f"{time.time()}-{id(threading.current_thread())}"

            # Prepare labels
            labels = {"provider": provider, "operation": operation}

            if model:
                labels["model"] = model

            if extra_labels:
                labels.update(extra_labels)

            # Create request tracking info
            self.active_requests[request_id] = {
                "provider": provider,
                "operation": operation,
                "model": model,
                "start_time": time.time(),
                "input_tokens": 0,
                "output_tokens": 0,
                "thread_id": threading.get_ident(),
                "status": "active",
                "labels": labels,
                "extra_data": {},
            }

            # Update request rate metric
            self._increment_metric("ai_requests_per_minute", 1, labels=labels)

            logger.debug(f"Started tracking request {request_id} ({provider}/{operation})")
            return request_id

    def end_request(
        self,
        request_id: str,
        success: bool,
        input_tokens: int = 0,
        output_tokens: int = 0,
        error_category: Optional[str] = None,
        quota_limit: Optional[int] = None,
        quota_remaining: Optional[int] = None,
        cost: float = 0.0,
        cache_hit: bool = False,
        extra_data: Optional[Dict[str, Any]] = None,
    ) -> None:
        """
        End tracking a request and record metrics

        Args:
            request_id: Request ID from track_request
            success: Whether the request succeeded
            input_tokens: Number of input tokens
            output_tokens: Number of output tokens
            error_category: Error category if request failed
            quota_limit: API quota limit if available
            quota_remaining: Remaining API quota if available
            cost: Estimated cost of the request
            cache_hit: Whether this was a cache hit
            extra_data: Additional data to record
        """
        with self._lock:
            # Check if request exists
            if request_id not in self.active_requests:
                logger.warning(f"Request {request_id} not found in active requests")
                return

            # Get request info
            request_info = self.active_requests[request_id]

            # Calculate latency
            end_time = time.time()
            latency = (end_time - request_info["start_time"]) * 1000  # ms

            # Get provider and model
            provider = request_info["provider"]
            model = request_info["model"]
            operation = request_info["operation"]
            labels = request_info["labels"].copy()

            # Update token counts
            input_tokens = input_tokens or request_info.get("input_tokens", 0)
            output_tokens = output_tokens or request_info.get("output_tokens", 0)

            # Add result label
            labels["result"] = "success" if success else "error"
            if error_category:
                labels["error_category"] = error_category

            # Record metrics in SLA monitor
            if success:
                self._increment_metric("ai_request_success_count", 1, labels=labels)
            else:
                self._increment_metric("ai_request_error_count", 1, labels=labels)

            # Record total count regardless of success
            self._increment_metric("ai_request_count", 1, labels=labels)

            # Record latency
            self._observe_metric("ai_request_latency", latency, labels=labels)

            # Record token usage
            if input_tokens > 0:
                self._increment_metric("ai_input_tokens", input_tokens, labels=labels)

            if output_tokens > 0:
                self._increment_metric("ai_output_tokens", output_tokens, labels=labels)

            # Record cost
            if cost > 0:
                self._increment_metric("ai_request_cost", cost, labels=labels)

            # Record cache metrics
            if cache_hit:
                self._increment_metric("ai_cache_hit_count", 1, labels=labels)
            else:
                self._increment_metric("ai_cache_miss_count", 1, labels=labels)

            # Record quota metrics if available
            if quota_limit is not None and quota_remaining is not None:
                self._set_metric("ai_quota_remaining", quota_remaining, labels=labels)
                usage_percent = ((quota_limit - quota_remaining) / quota_limit) * 100
                self._set_metric("ai_quota_usage_percent", usage_percent, labels=labels)

            # Update request info
            request_info["status"] = "success" if success else "error"
            request_info["end_time"] = end_time
            request_info["latency"] = latency
            request_info["input_tokens"] = input_tokens
            request_info["output_tokens"] = output_tokens
            request_info["cost"] = cost
            request_info["cache_hit"] = cache_hit

            if not success:
                request_info["error_category"] = error_category

            # Add extra data if provided
            if extra_data:
                request_info["extra_data"].update(extra_data)

            # Track in SLA monitor
            self.sla_monitor.record_request(
                provider=provider,
                success=success,
                latency=latency / 1000,  # Convert back to seconds for SLA monitor
                model=model,
                error_category=error_category,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cost=cost,
                quota_limit=quota_limit,
                quota_remaining=quota_remaining,
            )

            # Remove from active requests
            completed_request = self.active_requests.pop(request_id)

            # Auto-save if needed
            current_time = time.time()
            if self.storage_path and current_time - self.last_save_time >= self.auto_save_interval:
                self._save_metrics()
                self.last_save_time = current_time

            logger.debug(
                f"Completed request {request_id} ({provider}/{operation}): "
                f"success={success}, latency={latency:.1f}ms, "
                f"tokens={input_tokens}/{output_tokens}"
            )

    def update_token_count(
        self, request_id: str, input_tokens: int = 0, output_tokens: int = 0
    ) -> None:
        """
        Update token count for an active request

        Args:
            request_id: Request ID from track_request
            input_tokens: Number of input tokens to add
            output_tokens: Number of output tokens to add
        """
        with self._lock:
            # Check if request exists
            if request_id not in self.active_requests:
                logger.warning(f"Request {request_id} not found in active requests")
                return

            # Update token counts
            self.active_requests[request_id]["input_tokens"] += input_tokens
            self.active_requests[request_id]["output_tokens"] += output_tokens

    def record_circuit_breaker_state(
        self, provider: str, model: Optional[str], state: CircuitState, failure_count: int
    ) -> None:
        """
        Record circuit breaker state change

        Args:
            provider: Provider name
            model: Model name
            state: Circuit breaker state
            failure_count: Current failure count
        """
        with self._lock:
            # Prepare labels
            labels = {"provider": provider}

            if model:
                labels["model"] = model

            # Map state to numeric value for gauge
            state_value = {
                CircuitState.CLOSED: 0,
                CircuitState.HALF_OPEN: 1,
                CircuitState.OPEN: 2,
            }.get(state, 0)

            # Record state
            self._set_metric("ai_circuit_breaker_state", state_value, labels=labels)

            # If state changed to OPEN, increment open count
            if state == CircuitState.OPEN:
                self._increment_metric("ai_circuit_breaker_open_count", 1, labels=labels)

            logger.info(
                f"Circuit breaker state change: {provider}"
                f"{f'/{model}' if model else ''} -> {state.value} "
                f"(failures: {failure_count})"
            )

    def record_cache_event(
        self, provider: str, model: Optional[str], cache_hit: bool, key: Optional[str] = None
    ) -> None:
        """
        Record cache hit/miss event

        Args:
            provider: Provider name
            model: Model name
            cache_hit: Whether this was a cache hit
            key: Optional cache key
        """
        with self._lock:
            # Prepare labels
            labels = {"provider": provider}

            if model:
                labels["model"] = model

            if key:
                labels["cache_key"] = key

            # Record event
            if cache_hit:
                self._increment_metric("ai_cache_hit_count", 1, labels=labels)
            else:
                self._increment_metric("ai_cache_miss_count", 1, labels=labels)

    def record_throttling_event(self, provider: str, model: Optional[str], reason: str) -> None:
        """
        Record request throttling event

        Args:
            provider: Provider name
            model: Model name
            reason: Reason for throttling
        """
        with self._lock:
            # Prepare labels
            labels = {"provider": provider, "reason": reason}

            if model:
                labels["model"] = model

            # Record event
            self._increment_metric("ai_request_throttled_count", 1, labels=labels)

            logger.info(
                f"Request throttled: {provider}{f'/{model}' if model else ''} (reason: {reason})"
            )

    def add_request_data(self, request_id: str, key: str, value: Any) -> None:
        """
        Add custom data to a request

        Args:
            request_id: Request ID from track_request
            key: Data key
            value: Data value
        """
        with self._lock:
            # Check if request exists
            if request_id not in self.active_requests:
                logger.warning(f"Request {request_id} not found in active requests")
                return

            # Add data
            self.active_requests[request_id]["extra_data"][key] = value

    def _increment_metric(
        self, name: str, value: float, labels: Optional[Dict[str, str]] = None
    ) -> None:
        """
        Increment a counter metric

        Args:
            name: Metric name
            value: Value to add
            labels: Optional labels
        """
        metric = self.registry.get(name)
        if not metric:
            logger.warning(f"Metric {name} not found, skipping increment")
            return

        if metric.type != MetricType.COUNTER and metric.type != MetricType.RATE:
            logger.warning(f"Cannot increment metric {name} of type {metric.type.value}")
            return

        metric.add_value(value, labels)

    def _set_metric(self, name: str, value: float, labels: Optional[Dict[str, str]] = None) -> None:
        """
        Set a gauge metric

        Args:
            name: Metric name
            value: Value to set
            labels: Optional labels
        """
        metric = self.registry.get(name)
        if not metric:
            logger.warning(f"Metric {name} not found, skipping set")
            return

        if metric.type != MetricType.GAUGE:
            logger.warning(f"Cannot set metric {name} of type {metric.type.value}")
            return

        metric.add_value(value, labels)

    def _observe_metric(
        self, name: str, value: float, labels: Optional[Dict[str, str]] = None
    ) -> None:
        """
        Observe a histogram/summary metric

        Args:
            name: Metric name
            value: Value to observe
            labels: Optional labels
        """
        metric = self.registry.get(name)
        if not metric:
            logger.warning(f"Metric {name} not found, skipping observation")
            return

        if metric.type != MetricType.HISTOGRAM and metric.type != MetricType.SUMMARY:
            logger.warning(f"Cannot observe metric {name} of type {metric.type.value}")
            return

        metric.add_value(value, labels)

    def get_metric_value(
        self, name: str, labels: Optional[Dict[str, str]] = None, window_seconds: int = 3600
    ) -> Optional[float]:
        """
        Get the current value of a metric

        Args:
            name: Metric name
            labels: Optional labels to filter by
            window_seconds: Time window in seconds

        Returns:
            Current metric value or None if not found
        """
        with self._lock:
            metric = self.registry.get(name)
            if not metric:
                logger.warning(f"Metric {name} not found")
                return None

            # Get recent values
            values = metric.get_recent_values(window_seconds)
            if not values:
                return None

            # Filter by labels if provided
            if labels:
                values = [v for v in values if all(v.labels.get(k) == labels[k] for k in labels)]
                if not values:
                    return None

            # Compute value based on metric type
            if metric.type == MetricType.COUNTER:
                return sum(v.value for v in values)

            if metric.type == MetricType.GAUGE:
                # Use most recent value
                return sorted(values, key=lambda v: v.timestamp)[-1].value

            if metric.type == MetricType.HISTOGRAM or metric.type == MetricType.SUMMARY:
                # Return mean value
                return statistics.mean(v.value for v in values)

            if metric.type == MetricType.RATE:
                # Calculate rate per window_seconds
                if len(values) <= 1:
                    return 0

                # Sort by timestamp
                sorted_values = sorted(values, key=lambda v: v.timestamp)
                first, last = sorted_values[0], sorted_values[-1]

                # Calculate time range
                time_range = last.timestamp - first.timestamp
                if time_range <= 0:
                    return sum(v.value for v in values)

                # Calculate rate and normalize to events per window_seconds
                count = sum(v.value for v in values)
                return (count / time_range) * window_seconds

    def get_metric_histogram(
        self,
        name: str,
        labels: Optional[Dict[str, str]] = None,
        window_seconds: int = 3600,
        buckets: Optional[List[float]] = None,
    ) -> Dict[str, int]:
        """
        Get histogram data for a metric

        Args:
            name: Metric name
            labels: Optional labels to filter by
            window_seconds: Time window in seconds
            buckets: Optional custom buckets

        Returns:
            Histogram data as dictionary of bucket -> count
        """
        with self._lock:
            metric = self.registry.get(name)
            if not metric:
                logger.warning(f"Metric {name} not found")
                return {}

            # Get recent values
            values = metric.get_recent_values(window_seconds)
            if not values:
                return {}

            # Filter by labels if provided
            if labels:
                values = [v for v in values if all(v.labels.get(k) == labels[k] for k in labels)]
                if not values:
                    return {}

            # Extract raw values
            raw_values = [v.value for v in values]

            # Use metric buckets, custom buckets, or auto-generate
            if buckets:
                hist_buckets = buckets
            elif metric.buckets:
                hist_buckets = metric.buckets
            else:
                # Auto-generate reasonable buckets
                min_val, max_val = min(raw_values), max(raw_values)
                range_val = max_val - min_val

                if range_val <= 0:
                    hist_buckets = [min_val, max_val]
                else:
                    # Generate logarithmic buckets
                    hist_buckets = [min_val + (range_val * (10**i) / 100) for i in range(-1, 3)]

            # Count values in each bucket
            histogram = {}
            for bucket in sorted(hist_buckets):
                histogram[str(bucket)] = sum(1 for v in raw_values if v <= bucket)

            return histogram

    def get_metric_summary(
        self,
        name: str,
        labels: Optional[Dict[str, str]] = None,
        window_seconds: int = 3600,
        quantiles: Optional[List[float]] = None,
    ) -> Dict[str, float]:
        """
        Get summary statistics for a metric

        Args:
            name: Metric name
            labels: Optional labels to filter by
            window_seconds: Time window in seconds
            quantiles: Optional custom quantiles

        Returns:
            Summary statistics
        """
        with self._lock:
            metric = self.registry.get(name)
            if not metric:
                logger.warning(f"Metric {name} not found")
                return {}

            # Get recent values
            values = metric.get_recent_values(window_seconds)
            if not values:
                return {}

            # Filter by labels if provided
            if labels:
                values = [v for v in values if all(v.labels.get(k) == labels[k] for k in labels)]
                if not values:
                    return {}

            # Extract raw values
            raw_values = [v.value for v in values]

            # Use metric quantiles or custom quantiles
            if quantiles:
                summary_quantiles = quantiles
            elif metric.quantiles:
                summary_quantiles = metric.quantiles
            else:
                summary_quantiles = [0.5, 0.9, 0.95, 0.99]

            # Calculate summary statistics
            summary = {
                "count": len(raw_values),
                "sum": sum(raw_values),
                "min": min(raw_values),
                "max": max(raw_values),
                "mean": statistics.mean(raw_values),
            }

            # Add quantiles
            if len(raw_values) >= 2:
                for q in summary_quantiles:
                    try:
                        summary[f"p{int(q * 100)}"] = statistics.quantiles(
                            raw_values, n=int(1 / q)
                        )[-1]
                    except (ValueError, IndexError, ZeroDivisionError):
                        summary[f"p{int(q * 100)}"] = sorted(raw_values)[int(len(raw_values) * q)]

            return summary

    def get_active_requests(self) -> List[Dict[str, Any]]:
        """
        Get list of active requests

        Returns:
            List of active request info dictionaries
        """
        with self._lock:
            return [
                {
                    "request_id": request_id,
                    "provider": info["provider"],
                    "operation": info["operation"],
                    "model": info["model"],
                    "start_time": info["start_time"],
                    "duration": time.time() - info["start_time"],
                    "thread_id": info["thread_id"],
                }
                for request_id, info in self.active_requests.items()
            ]

    def get_provider_stats(
        self, provider: Optional[str] = None, window_seconds: int = 3600
    ) -> Dict[str, Any]:
        """
        Get statistics for a provider or all providers

        Args:
            provider: Provider name or None for all
            window_seconds: Time window in seconds

        Returns:
            Provider statistics
        """
        with self._lock:
            providers = [provider] if provider else list(self.providers)
            result = {}

            for p in providers:
                # Get metrics for this provider
                labels = {"provider": p}

                stats = {
                    "provider": p,
                    "request_count": self.get_metric_value(
                        "ai_request_count", labels, window_seconds
                    )
                    or 0,
                    "success_count": self.get_metric_value(
                        "ai_request_success_count", labels, window_seconds
                    )
                    or 0,
                    "error_count": self.get_metric_value(
                        "ai_request_error_count", labels, window_seconds
                    )
                    or 0,
                    "input_tokens": self.get_metric_value("ai_input_tokens", labels, window_seconds)
                    or 0,
                    "output_tokens": self.get_metric_value(
                        "ai_output_tokens", labels, window_seconds
                    )
                    or 0,
                    "cost": self.get_metric_value("ai_request_cost", labels, window_seconds) or 0,
                    "cache_hit_count": self.get_metric_value(
                        "ai_cache_hit_count", labels, window_seconds
                    )
                    or 0,
                    "cache_miss_count": self.get_metric_value(
                        "ai_cache_miss_count", labels, window_seconds
                    )
                    or 0,
                    "throttled_count": self.get_metric_value(
                        "ai_request_throttled_count", labels, window_seconds
                    )
                    or 0,
                    "requests_per_minute": self.get_metric_value(
                        "ai_requests_per_minute", labels, 60
                    )
                    or 0,
                }

                # Calculate derived metrics
                if stats["request_count"] > 0:
                    stats["success_rate"] = stats["success_count"] / stats["request_count"] * 100
                    stats["error_rate"] = stats["error_count"] / stats["request_count"] * 100
                else:
                    stats["success_rate"] = 0
                    stats["error_rate"] = 0

                if stats["cache_hit_count"] + stats["cache_miss_count"] > 0:
                    stats["cache_hit_rate"] = (
                        stats["cache_hit_count"]
                        / (stats["cache_hit_count"] + stats["cache_miss_count"])
                        * 100
                    )
                else:
                    stats["cache_hit_rate"] = 0

                # Get latency stats
                latency_summary = self.get_metric_summary(
                    "ai_request_latency", labels, window_seconds
                )
                if latency_summary:
                    stats.update(
                        {
                            "latency_avg": latency_summary.get("mean", 0),
                            "latency_p50": latency_summary.get("p50", 0),
                            "latency_p95": latency_summary.get("p95", 0),
                            "latency_p99": latency_summary.get("p99", 0),
                            "latency_min": latency_summary.get("min", 0),
                            "latency_max": latency_summary.get("max", 0),
                        }
                    )

                # Add model-specific stats
                stats["models"] = {}
                for model in self.models.get(p, set()):
                    model_labels = {"provider": p, "model": model}

                    model_stats = {
                        "request_count": self.get_metric_value(
                            "ai_request_count", model_labels, window_seconds
                        )
                        or 0,
                        "success_count": self.get_metric_value(
                            "ai_request_success_count", model_labels, window_seconds
                        )
                        or 0,
                        "error_count": self.get_metric_value(
                            "ai_request_error_count", model_labels, window_seconds
                        )
                        or 0,
                        "input_tokens": self.get_metric_value(
                            "ai_input_tokens", model_labels, window_seconds
                        )
                        or 0,
                        "output_tokens": self.get_metric_value(
                            "ai_output_tokens", model_labels, window_seconds
                        )
                        or 0,
                        "cost": self.get_metric_value(
                            "ai_request_cost", model_labels, window_seconds
                        )
                        or 0,
                    }

                    if model_stats["request_count"] > 0:
                        model_stats["success_rate"] = (
                            model_stats["success_count"] / model_stats["request_count"] * 100
                        )
                        model_stats["error_rate"] = (
                            model_stats["error_count"] / model_stats["request_count"] * 100
                        )
                    else:
                        model_stats["success_rate"] = 0
                        model_stats["error_rate"] = 0

                    # Get model latency stats
                    model_latency_summary = self.get_metric_summary(
                        "ai_request_latency", model_labels, window_seconds
                    )
                    if model_latency_summary:
                        model_stats.update(
                            {
                                "latency_avg": model_latency_summary.get("mean", 0),
                                "latency_p50": model_latency_summary.get("p50", 0),
                                "latency_p95": model_latency_summary.get("p95", 0),
                                "latency_p99": model_latency_summary.get("p99", 0),
                            }
                        )

                    stats["models"][model] = model_stats

                result[p] = stats

            # If only one provider was requested, return its stats directly
            if provider:
                return result.get(provider, {})

            return result

    def get_global_stats(self, window_seconds: int = 3600) -> Dict[str, Any]:
        """
        Get global statistics across all providers

        Args:
            window_seconds: Time window in seconds

        Returns:
            Global statistics
        """
        with self._lock:
            # Get metrics without labels (global aggregates)
            stats = {
                "request_count": self.get_metric_value("ai_request_count", None, window_seconds)
                or 0,
                "success_count": self.get_metric_value(
                    "ai_request_success_count", None, window_seconds
                )
                or 0,
                "error_count": self.get_metric_value("ai_request_error_count", None, window_seconds)
                or 0,
                "input_tokens": self.get_metric_value("ai_input_tokens", None, window_seconds) or 0,
                "output_tokens": self.get_metric_value("ai_output_tokens", None, window_seconds)
                or 0,
                "cost": self.get_metric_value("ai_request_cost", None, window_seconds) or 0,
                "cache_hit_count": self.get_metric_value("ai_cache_hit_count", None, window_seconds)
                or 0,
                "cache_miss_count": self.get_metric_value(
                    "ai_cache_miss_count", None, window_seconds
                )
                or 0,
                "throttled_count": self.get_metric_value(
                    "ai_request_throttled_count", None, window_seconds
                )
                or 0,
                "circuit_breaker_open_count": self.get_metric_value(
                    "ai_circuit_breaker_open_count", None, window_seconds
                )
                or 0,
                "requests_per_minute": self.get_metric_value("ai_requests_per_minute", None, 60)
                or 0,
            }

            # Calculate derived metrics
            if stats["request_count"] > 0:
                stats["success_rate"] = stats["success_count"] / stats["request_count"] * 100
                stats["error_rate"] = stats["error_count"] / stats["request_count"] * 100
            else:
                stats["success_rate"] = 0
                stats["error_rate"] = 0

            if stats["cache_hit_count"] + stats["cache_miss_count"] > 0:
                stats["cache_hit_rate"] = (
                    stats["cache_hit_count"]
                    / (stats["cache_hit_count"] + stats["cache_miss_count"])
                    * 100
                )
            else:
                stats["cache_hit_rate"] = 0

            # Get latency stats
            latency_summary = self.get_metric_summary("ai_request_latency", None, window_seconds)
            if latency_summary:
                stats.update(
                    {
                        "latency_avg": latency_summary.get("mean", 0),
                        "latency_p50": latency_summary.get("p50", 0),
                        "latency_p95": latency_summary.get("p95", 0),
                        "latency_p99": latency_summary.get("p99", 0),
                        "latency_min": latency_summary.get("min", 0),
                        "latency_max": latency_summary.get("max", 0),
                    }
                )

            # Add total tokens and number of models
            stats["total_tokens"] = stats["input_tokens"] + stats["output_tokens"]
            stats["provider_count"] = len(self.providers)
            stats["model_count"] = sum(len(models) for models in self.models.values())

            # Add active request count
            stats["active_requests"] = len(self.active_requests)

            # Add timestamp
            stats["timestamp"] = time.time()

            return stats

    def reset_metrics(self) -> None:
        """Reset all metrics"""
        with self._lock:
            # Clear registry
            self.registry.clear()

            # Re-register common metrics
            self._register_common_metrics()

            # Clear active requests
            self.active_requests.clear()

            logger.info("All metrics have been reset")

    def _save_metrics(self) -> None:
        """Save metrics to storage"""
        if not self.storage_path:
            return

        with self._lock:
            try:
                # Create storage directory if it doesn't exist
                os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)

                # Prepare data for serialization
                data = {
                    "metrics": {},
                    "providers": list(self.providers),
                    "models": {p: list(models) for p, models in self.models.items()},
                    "timestamp": time.time(),
                }

                # Serialize metrics
                for name, metric in self.registry.get_all().items():
                    # Convert metric values to serializable format
                    values = []
                    for value in metric.values:
                        values.append(
                            {
                                "value": value.value,
                                "timestamp": value.timestamp,
                                "labels": value.labels,
                            }
                        )

                    # Add metric data
                    data["metrics"][name] = {
                        "name": metric.name,
                        "type": metric.type.value,
                        "description": metric.description,
                        "unit": metric.unit.value,
                        "labels": metric.labels,
                        "buckets": metric.buckets,
                        "quantiles": metric.quantiles,
                        "window_size": metric.window_size,
                        "values": values,
                    }

                # Write to temporary file first
                temp_path = f"{self.storage_path}.tmp"
                with open(temp_path, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2)

                # Rename to final path
                os.replace(temp_path, self.storage_path)

                logger.info(f"Metrics saved to {self.storage_path}")

            except Exception as e:
                logger.error(f"Failed to save metrics: {e}")
                logger.debug(traceback.format_exc())

    def _load_metrics(self) -> None:
        """Load metrics from storage"""
        if not self.storage_path or not os.path.exists(self.storage_path):
            return

        with self._lock:
            try:
                with open(self.storage_path, encoding="utf-8") as f:
                    data = json.load(f)

                # Load providers and models
                self.providers = set(data.get("providers", []))
                self.models = {p: set(models) for p, models in data.get("models", {}).items()}

                # Load metrics
                for name, metric_data in data.get("metrics", {}).items():
                    # Create metric
                    metric = Metric(
                        name=metric_data["name"],
                        type=MetricType(metric_data["type"]),
                        description=metric_data["description"],
                        unit=MetricUnit(metric_data["unit"]),
                        labels=metric_data.get("labels", {}),
                        buckets=metric_data.get("buckets"),
                        quantiles=metric_data.get("quantiles"),
                        window_size=metric_data.get("window_size", 60),
                    )

                    # Add values
                    for value_data in metric_data.get("values", []):
                        metric.add_value(
                            value=value_data["value"], labels=value_data.get("labels", {})
                        )
                        # Update timestamp to match saved value
                        metric.values[-1].timestamp = value_data["timestamp"]

                    # Register metric
                    self.registry.register(metric)

                logger.info(f"Metrics loaded from {self.storage_path}")

            except Exception as e:
                logger.error(f"Failed to load metrics: {e}")
                logger.debug(traceback.format_exc())

    def generate_report(
        self, format: str = "json", window_seconds: int = 3600, include_models: bool = True
    ) -> str:
        """
        Generate a report of current metrics

        Args:
            format: Output format ("json", "markdown", or "text")
            window_seconds: Time window in seconds
            include_models: Whether to include model-specific stats

        Returns:
            Formatted report
        """
        with self._lock:
            # Get stats
            global_stats = self.get_global_stats(window_seconds)
            provider_stats = self.get_provider_stats(None, window_seconds)

            if format == "json":
                # JSON format
                report = {
                    "global": global_stats,
                    "providers": provider_stats,
                    "timestamp": time.time(),
                    "window_seconds": window_seconds,
                }

                if not include_models:
                    # Remove model-specific stats to reduce size
                    for provider in report["providers"].values():
                        provider.pop("models", None)

                return json.dumps(report, indent=2)

            if format == "markdown":
                # Markdown format
                lines = []
                lines.append("# AI Model API Metrics Report")
                lines.append(
                    f"**Generated:** {datetime.fromtimestamp(time.time()).strftime('%Y-%m-%d %H:%M:%S')}"
                )
                lines.append(f"**Time Window:** {window_seconds // 3600} hours")
                lines.append("")

                # Global stats
                lines.append("## Global Statistics")
                lines.append("")
                lines.append("| Metric | Value |")
                lines.append("|--------|-------|")
                lines.append(f"| Total Requests | {global_stats['request_count']:.0f} |")
                lines.append(f"| Success Rate | {global_stats['success_rate']:.1f}% |")
                lines.append(f"| Average Latency | {global_stats.get('latency_avg', 0):.1f} ms |")
                lines.append(f"| P95 Latency | {global_stats.get('latency_p95', 0):.1f} ms |")
                lines.append(f"| Total Tokens | {global_stats['total_tokens']:.0f} |")
                lines.append(f"| Estimated Cost | ${global_stats['cost']:.4f} |")
                lines.append(f"| Cache Hit Rate | {global_stats['cache_hit_rate']:.1f}% |")
                lines.append(f"| Requests/min | {global_stats['requests_per_minute']:.2f} |")
                lines.append("")

                # Provider stats
                lines.append("## Provider Statistics")
                lines.append("")

                for provider, stats in provider_stats.items():
                    lines.append(f"### {provider}")
                    lines.append("")
                    lines.append("| Metric | Value |")
                    lines.append("|--------|-------|")
                    lines.append(f"| Requests | {stats['request_count']:.0f} |")
                    lines.append(f"| Success Rate | {stats['success_rate']:.1f}% |")
                    lines.append(f"| Average Latency | {stats.get('latency_avg', 0):.1f} ms |")
                    lines.append(f"| P95 Latency | {stats.get('latency_p95', 0):.1f} ms |")
                    lines.append(f"| Input Tokens | {stats['input_tokens']:.0f} |")
                    lines.append(f"| Output Tokens | {stats['output_tokens']:.0f} |")
                    lines.append(f"| Estimated Cost | ${stats['cost']:.4f} |")
                    lines.append("")

                    # Model stats
                    if include_models and stats.get("models"):
                        lines.append("#### Models")
                        lines.append("")
                        lines.append(
                            "| Model | Requests | Success Rate | Avg Latency (ms) | Tokens | Cost |"
                        )
                        lines.append(
                            "|-------|----------|--------------|------------------|--------|------|"
                        )

                        for model, model_stats in stats["models"].items():
                            if model_stats["request_count"] > 0:
                                lines.append(
                                    f"| {model} | {model_stats['request_count']:.0f} | "
                                    f"{model_stats['success_rate']:.1f}% | "
                                    f"{model_stats.get('latency_avg', 0):.1f} | "
                                    f"{model_stats['input_tokens'] + model_stats['output_tokens']:.0f} | "
                                    f"${model_stats['cost']:.4f} |"
                                )

                        lines.append("")

                return "\n".join(lines)

            # Plain text format
            lines = []
            lines.append("AI Model API Metrics Report")
            lines.append("===========================")
            lines.append(
                f"Generated: {datetime.fromtimestamp(time.time()).strftime('%Y-%m-%d %H:%M:%S')}"
            )
            lines.append(f"Time Window: {window_seconds // 3600} hours")
            lines.append("")

            # Global stats
            lines.append("Global Statistics:")
            lines.append(f"- Total Requests: {global_stats['request_count']:.0f}")
            lines.append(f"- Success Rate: {global_stats['success_rate']:.1f}%")
            lines.append(f"- Average Latency: {global_stats.get('latency_avg', 0):.1f} ms")
            lines.append(f"- P95 Latency: {global_stats.get('latency_p95', 0):.1f} ms")
            lines.append(f"- Total Tokens: {global_stats['total_tokens']:.0f}")
            lines.append(f"- Estimated Cost: ${global_stats['cost']:.4f}")
            lines.append(f"- Cache Hit Rate: {global_stats['cache_hit_rate']:.1f}%")
            lines.append(f"- Requests/min: {global_stats['requests_per_minute']:.2f}")
            lines.append("")

            # Provider stats
            lines.append("Provider Statistics:")

            for provider, stats in provider_stats.items():
                lines.append("")
                lines.append(f"{provider}:")
                lines.append(f"- Requests: {stats['request_count']:.0f}")
                lines.append(f"- Success Rate: {stats['success_rate']:.1f}%")
                lines.append(f"- Average Latency: {stats.get('latency_avg', 0):.1f} ms")
                lines.append(f"- P95 Latency: {stats.get('latency_p95', 0):.1f} ms")
                lines.append(f"- Tokens: {stats['input_tokens'] + stats['output_tokens']:.0f}")
                lines.append(f"- Estimated Cost: ${stats['cost']:.4f}")

                # Model stats
                if include_models and stats.get("models"):
                    lines.append("  Models:")
                    for model, model_stats in stats["models"].items():
                        if model_stats["request_count"] > 0:
                            lines.append(
                                f"  - {model}: {model_stats['request_count']:.0f} requests, "
                                f"{model_stats['success_rate']:.1f}% success, "
                                f"{model_stats.get('latency_avg', 0):.1f} ms avg latency, "
                                f"${model_stats['cost']:.4f} cost"
                            )

            return "\n".join(lines)

    def reset(self) -> None:
        """Reset the metrics collector"""
        with self._lock:
            # Clear metrics
            self.reset_metrics()

            # Clear providers and models
            self.providers.clear()
            self.models.clear()

            # Re-register standard providers
            self.register_provider("openai")
            self.register_provider("anthropic")
            self.register_provider("ollama")

            logger.info("Metrics collector has been reset")


class MetricsCollectionMiddleware:
    """
    Middleware for automatically collecting metrics

    This can be integrated with the unified API interface to
    automatically track all model API calls.
    """

    def __init__(self, metrics_collector: Optional[MetricsCollectorV2] = None) -> None:
        """
        Initialize middleware

        Args:
            metrics_collector: Metrics collector to use
        """
        self.metrics_collector = metrics_collector or MetricsCollectorV2()

    def __call__(self, func: Any) -> Any:
        """
        Decorator for tracking metrics of functions and methods

        Returns:
            Decorated function
        """

        @wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            # Try to determine provider and model from arguments
            provider = self._extract_provider(func, args, kwargs)
            model = self._extract_model(func, args, kwargs)
            operation = func.__name__

            # Start tracking request
            request_id = self.metrics_collector.track_request(
                provider=provider, operation=operation, model=model
            )

            try:
                # Call the function
                start_time = time.time()
                result = func(*args, **kwargs)

                # Extract metrics from result
                input_tokens, output_tokens = self._extract_token_counts(result)
                cost = self._estimate_cost(provider, model, input_tokens, output_tokens)

                # Record success
                self.metrics_collector.end_request(
                    request_id=request_id,
                    success=True,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cost=cost,
                )

                return result

            except Exception as e:
                # Determine error category
                error_category = self._categorize_error(e)

                # Record failure
                self.metrics_collector.end_request(
                    request_id=request_id, success=False, error_category=error_category
                )

                # Re-raise the exception
                raise

        @wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            # Try to determine provider and model from arguments
            provider = self._extract_provider(func, args, kwargs)
            model = self._extract_model(func, args, kwargs)
            operation = func.__name__

            # Start tracking request
            request_id = self.metrics_collector.track_request(
                provider=provider, operation=operation, model=model
            )

            try:
                # Call the function
                start_time = time.time()
                result = await func(*args, **kwargs)

                # Extract metrics from result
                input_tokens, output_tokens = self._extract_token_counts(result)
                cost = self._estimate_cost(provider, model, input_tokens, output_tokens)

                # Record success
                self.metrics_collector.end_request(
                    request_id=request_id,
                    success=True,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cost=cost,
                )

                return result

            except Exception as e:
                # Determine error category
                error_category = self._categorize_error(e)

                # Record failure
                self.metrics_collector.end_request(
                    request_id=request_id, success=False, error_category=error_category
                )

                # Re-raise the exception
                raise

        # Check if this is an async function
        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        return sync_wrapper

    def _extract_provider(self, func: Any, args: Any, kwargs: Any) -> str:
        """Extract provider from function and arguments"""
        # Check if explicitly provided in kwargs
        if "provider" in kwargs:
            return kwargs["provider"]

        # Check if this is a method call
        if args and hasattr(args[0], "__class__"):
            instance = args[0]

            # Check for provider attributes
            for attr in ["provider", "provider_name", "_provider", "_provider_name"]:
                if hasattr(instance, attr):
                    provider = getattr(instance, attr)
                    if isinstance(provider, str):
                        return provider

            # Infer from class name
            class_name = instance.__class__.__name__.lower()
            if "openai" in class_name:
                return "openai"
            if "anthropic" in class_name or "claude" in class_name:
                return "anthropic"
            if "ollama" in class_name:
                return "ollama"

        # Infer from function name
        func_name = func.__name__.lower()
        if "openai" in func_name:
            return "openai"
        if "anthropic" in func_name or "claude" in func_name:
            return "anthropic"
        if "ollama" in func_name:
            return "ollama"

        # Default fallback
        return "unknown"

    def _extract_model(self, func: Any, args: Any, kwargs: Any) -> Optional[str]:
        """Extract model from function and arguments"""
        # Check if explicitly provided in kwargs
        if "model" in kwargs:
            return kwargs["model"]

        # Check for model in positional arguments
        # Some APIs have model as the first argument
        if len(args) > 1 and isinstance(args[1], str) and "gpt" in args[1].lower():
            return args[1]

        # Check if this is a method call
        if args and hasattr(args[0], "__class__"):
            instance = args[0]

            # Check for model attributes
            for attr in ["model", "model_name", "_model", "_model_name", "default_model"]:
                if hasattr(instance, attr):
                    model = getattr(instance, attr)
                    if isinstance(model, str):
                        return model

        return None

    def _extract_token_counts(self, result: Any) -> Tuple[int, int]:
        """Extract token counts from API result"""
        input_tokens, output_tokens = 0, 0

        if hasattr(result, "usage"):
            # OpenAI-like response
            usage = result.usage
            if hasattr(usage, "prompt_tokens"):
                input_tokens = usage.prompt_tokens
            if hasattr(usage, "completion_tokens"):
                output_tokens = usage.completion_tokens

        elif isinstance(result, dict):
            # Dictionary response
            if "usage" in result:
                usage = result["usage"]
                input_tokens = usage.get("prompt_tokens", 0)
                output_tokens = usage.get("completion_tokens", 0)

            elif "input_tokens" in result and "output_tokens" in result:
                input_tokens = result.get("input_tokens", 0)
                output_tokens = result.get("output_tokens", 0)

        return input_tokens, output_tokens

    def _estimate_cost(
        self, provider: str, model: Optional[str], input_tokens: int, output_tokens: int
    ) -> float:
        """Estimate cost based on token usage"""
        # This is a simplified cost estimator
        # For production, you should use more accurate cost models
        if provider == "openai":
            if model and "gpt-4" in model:
                # GPT-4 pricing
                if "32k" in model:
                    return input_tokens * 0.00006 + output_tokens * 0.00012
                return input_tokens * 0.00003 + output_tokens * 0.00006
            # GPT-3.5 pricing
            return input_tokens * 0.0000015 + output_tokens * 0.000002

        if provider == "anthropic":
            if model and "claude-3" in model:
                if "opus" in model:
                    return input_tokens * 0.00001536 + output_tokens * 0.00004608
                if "sonnet" in model:
                    return input_tokens * 0.00000307 + output_tokens * 0.00000921
                if "haiku" in model:
                    return input_tokens * 0.00000025 + output_tokens * 0.00000125
                return input_tokens * 0.00001 + output_tokens * 0.00003
            # Claude 2 pricing
            return input_tokens * 0.00001102 + output_tokens * 0.00003268

        if provider == "ollama":
            # Local models are essentially free
            return 0.0

        # Default fallback
        return input_tokens * 0.00001 + output_tokens * 0.00003

    def _categorize_error(self, exception: Exception) -> str:
        """Categorize error type"""
        if isinstance(exception, AIServiceError) and hasattr(exception, "category"):
            return exception.category.value

        # Try to infer category from exception
        error_str = str(exception).lower()

        if any(term in error_str for term in ["api key", "authentication", "auth", "unauthorized"]):
            return "authentication"
        if any(term in error_str for term in ["rate limit", "quota", "too many requests"]):
            return "rate_limit"
        if any(term in error_str for term in ["timeout", "connection", "network"]):
            return "network"
        if any(term in error_str for term in ["context length", "tokens", "too long"]):
            return "context"
        if any(term in error_str for term in ["content filter", "policy", "moderation"]):
            return "content_filter"

        return "unknown"


# Create singleton instance
metrics_collector_v2 = MetricsCollectorV2()


# Decorator for metrics tracking
def track_metrics_v2(
    provider: Optional[str] = None, operation: Optional[str] = None, model: Optional[str] = None
):
    """
    Decorator for tracking metrics of functions and methods

    Args:
        provider: Provider name (inferred if None)
        operation: Operation name (defaults to function name)
        model: Model name (inferred if None)

    Returns:
        Decorated function
    """
    middleware = MetricsCollectionMiddleware(metrics_collector_v2)

    def decorator(func: Any) -> Any:
        wrapped = middleware(func)

        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            # Override provider/operation/model if specified
            if provider or operation or model:
                # Get effective provider
                effective_provider = provider
                if not effective_provider:
                    effective_provider = middleware._extract_provider(func, args, kwargs)

                # Get effective operation
                effective_operation = operation or func.__name__

                # Get effective model
                effective_model = model
                if not effective_model:
                    effective_model = middleware._extract_model(func, args, kwargs)

                # Start tracking request
                request_id = metrics_collector_v2.track_request(
                    provider=effective_provider,
                    operation=effective_operation,
                    model=effective_model,
                )

                try:
                    # Call the function
                    result = func(*args, **kwargs)

                    # Extract metrics from result
                    input_tokens, output_tokens = middleware._extract_token_counts(result)
                    cost = middleware._estimate_cost(
                        effective_provider, effective_model, input_tokens, output_tokens
                    )

                    # Record success
                    metrics_collector_v2.end_request(
                        request_id=request_id,
                        success=True,
                        input_tokens=input_tokens,
                        output_tokens=output_tokens,
                        cost=cost,
                    )

                    return result

                except Exception as e:
                    # Determine error category
                    error_category = middleware._categorize_error(e)

                    # Record failure
                    metrics_collector_v2.end_request(
                        request_id=request_id, success=False, error_category=error_category
                    )

                    # Re-raise the exception
                    raise
            else:
                # Use the middleware wrapped function directly
                return wrapped(*args, **kwargs)

        @wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            # Override provider/operation/model if specified
            if provider or operation or model:
                # Get effective provider
                effective_provider = provider
                if not effective_provider:
                    effective_provider = middleware._extract_provider(func, args, kwargs)

                # Get effective operation
                effective_operation = operation or func.__name__

                # Get effective model
                effective_model = model
                if not effective_model:
                    effective_model = middleware._extract_model(func, args, kwargs)

                # Start tracking request
                request_id = metrics_collector_v2.track_request(
                    provider=effective_provider,
                    operation=effective_operation,
                    model=effective_model,
                )

                try:
                    # Call the function
                    result = await func(*args, **kwargs)

                    # Extract metrics from result
                    input_tokens, output_tokens = middleware._extract_token_counts(result)
                    cost = middleware._estimate_cost(
                        effective_provider, effective_model, input_tokens, output_tokens
                    )

                    # Record success
                    metrics_collector_v2.end_request(
                        request_id=request_id,
                        success=True,
                        input_tokens=input_tokens,
                        output_tokens=output_tokens,
                        cost=cost,
                    )

                    return result

                except Exception as e:
                    # Determine error category
                    error_category = middleware._categorize_error(e)

                    # Record failure
                    metrics_collector_v2.end_request(
                        request_id=request_id, success=False, error_category=error_category
                    )

                    # Re-raise the exception
                    raise
            else:
                # Use the middleware wrapped function directly
                return await wrapped(*args, **kwargs)

        # Return appropriate wrapper based on function type
        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        return wrapper

    return decorator


# Function to get the metrics collector singleton
def get_metrics_collector_v2() -> MetricsCollectorV2:
    """
    Get the global metrics collector instance

    Returns:
        Global metrics collector instance
    """
    return metrics_collector_v2


# Usage example
if __name__ == "__main__":
    # Configure logging
    logging.basicConfig(level=logging.INFO)

    # Create metrics collector with storage
    collector = MetricsCollectorV2(storage_path="data/ai_metrics.json")

    # Example: Track a request manually
    request_id = collector.track_request(provider="openai", operation="generate", model="gpt-4")

    # Simulate some work
    time.sleep(0.5)

    # End the request
    collector.end_request(
        request_id=request_id, success=True, input_tokens=500, output_tokens=200, cost=0.03
    )

    # Example: Use decorator
    @track_metrics_v2(provider="anthropic", model="claude-3-sonnet")
    def call_model(prompt: Any) -> Any:
        # Simulate API call
        time.sleep(0.2)
        # Return dummy result with usage info
        return {
            "result": f"Response to: {prompt}",
            "usage": {"prompt_tokens": len(prompt.split()), "completion_tokens": 20},
        }

    # Call the decorated function
    result = call_model("This is a test prompt for metrics collection")

    # Print global stats
    stats = collector.get_global_stats()
    print("\nGlobal Statistics:")
    print(f"Total Requests: {stats['request_count']}")
    print(f"Success Rate: {stats['success_rate']}%")
    print(f"Total Tokens: {stats['total_tokens']}")
    print(f"Estimated Cost: ${stats['cost']}")

    # Generate a report
    report = collector.generate_report(format="markdown", window_seconds=3600)
    print("\nMetrics Report:")
    print(report)

    # Save metrics
    collector._save_metrics()

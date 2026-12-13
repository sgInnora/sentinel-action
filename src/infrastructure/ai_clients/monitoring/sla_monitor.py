#!/usr/bin/env python3
"""
AI Service SLA Monitor
---------------------

This module implements SLA monitoring for AI services, tracking performance,
reliability, and availability metrics against defined service level objectives.
"""

import enum
import json
import logging
import os
import statistics
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


# Configure logging
logger = logging.getLogger(__name__)


class SLAMetricType(enum.Enum):
    """Types of SLA metrics being tracked"""

    LATENCY = "latency"  # Response time in seconds
    AVAILABILITY = "availability"  # Service uptime percentage
    SUCCESS_RATE = "success_rate"  # Successful requests percentage
    ERROR_RATE = "error_rate"  # Failed requests percentage
    THROUGHPUT = "throughput"  # Requests per minute
    TOKEN_USAGE = "token_usage"  # Token consumption
    QUOTA_USAGE = "quota_usage"  # API quota consumption percentage
    MODEL_ACCURACY = "accuracy"  # Model accuracy score
    COST_EFFICIENCY = "cost"  # Cost per request


class SLAViolationSeverity(enum.Enum):
    """Severity levels for SLA violations"""

    INFO = "info"  # Minor violation, informational only
    WARNING = "warning"  # Concerning violation that needs attention
    CRITICAL = "critical"  # Severe violation requiring immediate action


@dataclass
class ServiceMetrics:
    """Container for service metrics data"""

    provider: str
    model: Optional[str] = None
    request_count: int = 0
    success_count: int = 0
    error_count: int = 0
    total_latency: float = 0.0
    min_latency: Optional[float] = None
    max_latency: Optional[float] = None
    latency_samples: List[float] = field(default_factory=list)
    error_categories: Dict[str, int] = field(default_factory=dict)
    input_tokens: int = 0
    output_tokens: int = 0
    start_time: float = field(default_factory=time.time)
    last_request_time: Optional[float] = None
    last_error_time: Optional[float] = None
    quota_limit: Optional[int] = None
    quota_remaining: Optional[int] = None
    estimated_cost: float = 0.0

    def add_request(
        self,
        success: bool,
        latency: float,
        error_category: Optional[str] = None,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost: float = 0.0,
    ) -> None:
        """
        Add a request to the metrics

        Args:
            success: Whether the request was successful
            latency: Request latency in seconds
            error_category: Error category if the request failed
            input_tokens: Number of input tokens
            output_tokens: Number of output tokens
            cost: Estimated cost of the request
        """
        self.request_count += 1
        self.last_request_time = time.time()

        if success:
            self.success_count += 1
        else:
            self.error_count += 1
            self.last_error_time = self.last_request_time
            if error_category:
                self.error_categories[error_category] = (
                    self.error_categories.get(error_category, 0) + 1
                )

        self.total_latency += latency
        self.latency_samples.append(latency)

        # Only keep the last 1000 latency samples to manage memory
        if len(self.latency_samples) > 1000:
            self.latency_samples.pop(0)

        if self.min_latency is None or latency < self.min_latency:
            self.min_latency = latency

        if self.max_latency is None or latency > self.max_latency:
            self.max_latency = latency

        self.input_tokens += input_tokens
        self.output_tokens += output_tokens
        self.estimated_cost += cost

    def get_avg_latency(self) -> Optional[float]:
        """Get average latency"""
        if self.request_count == 0:
            return None
        return self.total_latency / self.request_count

    def get_success_rate(self) -> Optional[float]:
        """Get success rate as percentage"""
        if self.request_count == 0:
            return None
        return (self.success_count / self.request_count) * 100

    def get_error_rate(self) -> Optional[float]:
        """Get error rate as percentage"""
        if self.request_count == 0:
            return None
        return (self.error_count / self.request_count) * 100

    def get_throughput(self) -> float:
        """Get requests per minute"""
        elapsed_time = time.time() - self.start_time
        if elapsed_time <= 0:
            return 0.0
        return (self.request_count / elapsed_time) * 60

    def get_median_latency(self) -> Optional[float]:
        """Get median latency"""
        if not self.latency_samples:
            return None
        return statistics.median(self.latency_samples)

    def get_p95_latency(self) -> Optional[float]:
        """Get 95th percentile latency"""
        if not self.latency_samples:
            return None
        # statistics.quantiles requires >= 2 data points on CPython <= 3.13
        # (raises StatisticsError otherwise); 3.14 relaxed it. Guard so a single
        # recorded request does not crash to_dict()/summaries on Python 3.11/3.12.
        if len(self.latency_samples) < 2:
            return self.latency_samples[0]
        return statistics.quantiles(self.latency_samples, n=20)[-1]  # 95th percentile

    def get_quota_usage_percent(self) -> Optional[float]:
        """Get quota usage percentage"""
        if self.quota_limit is None or self.quota_remaining is None:
            return None
        used = self.quota_limit - self.quota_remaining
        return (used / self.quota_limit) * 100 if self.quota_limit > 0 else 0.0

    def get_cost_per_request(self) -> Optional[float]:
        """Get average cost per request"""
        if self.request_count == 0:
            return None
        return self.estimated_cost / self.request_count

    def get_cost_per_1k_tokens(self) -> Optional[float]:
        """Get cost per 1000 tokens"""
        total_tokens = self.input_tokens + self.output_tokens
        if total_tokens == 0:
            return None
        return (self.estimated_cost / total_tokens) * 1000

    def to_dict(self) -> Dict[str, Any]:
        """Convert metrics to dictionary"""
        return {
            "provider": self.provider,
            "model": self.model,
            "request_count": self.request_count,
            "success_count": self.success_count,
            "error_count": self.error_count,
            "success_rate": self.get_success_rate(),
            "error_rate": self.get_error_rate(),
            "avg_latency": self.get_avg_latency(),
            "median_latency": self.get_median_latency(),
            "p95_latency": self.get_p95_latency(),
            "min_latency": self.min_latency,
            "max_latency": self.max_latency,
            "throughput": self.get_throughput(),
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.input_tokens + self.output_tokens,
            "start_time": self.start_time,
            "uptime_seconds": time.time() - self.start_time,
            "last_request_time": self.last_request_time,
            "last_error_time": self.last_error_time,
            "error_categories": self.error_categories,
            "quota_limit": self.quota_limit,
            "quota_remaining": self.quota_remaining,
            "quota_usage_percent": self.get_quota_usage_percent(),
            "estimated_cost": self.estimated_cost,
            "cost_per_request": self.get_cost_per_request(),
            "cost_per_1k_tokens": self.get_cost_per_1k_tokens(),
        }


@dataclass
class SLAThreshold:
    """Threshold definition for an SLA metric"""

    metric_type: SLAMetricType
    warning_threshold: Optional[float] = None
    critical_threshold: Optional[float] = None
    operator: str = "gt"  # "gt" (greater than) or "lt" (less than)
    time_window_seconds: Optional[int] = None
    min_sample_count: int = 1

    def check_violation(self, value: float, sample_count: int) -> Optional[SLAViolationSeverity]:
        """
        Check if the given value violates thresholds

        Args:
            value: Metric value to check
            sample_count: Number of samples in the metric

        Returns:
            Violation severity if threshold is violated, None otherwise
        """
        if sample_count < self.min_sample_count:
            return None

        if self.operator == "gt":
            if self.critical_threshold is not None and value > self.critical_threshold:
                return SLAViolationSeverity.CRITICAL
            if self.warning_threshold is not None and value > self.warning_threshold:
                return SLAViolationSeverity.WARNING
        elif self.operator == "lt":
            if self.critical_threshold is not None and value < self.critical_threshold:
                return SLAViolationSeverity.CRITICAL
            if self.warning_threshold is not None and value < self.warning_threshold:
                return SLAViolationSeverity.WARNING

        return None


@dataclass
class SLAViolation:
    """Record of an SLA violation"""

    provider: str
    model: Optional[str]
    metric_type: SLAMetricType
    severity: SLAViolationSeverity
    threshold_value: float
    actual_value: float
    timestamp: float = field(default_factory=time.time)
    violation_id: str = field(
        default_factory=lambda: f"{time.time()}-{id(threading.current_thread())}"
    )
    context: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert violation to dictionary"""
        return {
            "violation_id": self.violation_id,
            "provider": self.provider,
            "model": self.model,
            "metric_type": self.metric_type.value,
            "severity": self.severity.value,
            "threshold_value": self.threshold_value,
            "actual_value": self.actual_value,
            "timestamp": self.timestamp,
            "datetime": datetime.fromtimestamp(self.timestamp).isoformat(),
            "context": self.context,
        }


class SLAMonitor:
    """
    SLA monitoring system for AI services

    This class tracks metrics for AI services and checks for SLA violations
    against configured thresholds. It provides both real-time monitoring
    and historical reporting.
    """

    def __init__(self, config_path: Optional[str] = None) -> None:
        """
        Initialize SLA monitor

        Args:
            config_path: Path to SLA configuration file (JSON)
                         If None, uses default configuration
        """
        self.metrics: Dict[str, ServiceMetrics] = {}  # provider -> metrics
        self.model_metrics: Dict[
            str, Dict[str, ServiceMetrics]
        ] = {}  # provider -> model -> metrics

        # SLA thresholds from config
        self.thresholds: Dict[str, List[SLAThreshold]] = {}  # provider -> thresholds
        self.model_thresholds: Dict[
            str, Dict[str, List[SLAThreshold]]
        ] = {}  # provider -> model -> thresholds

        # All-time violations
        self.violations: List[SLAViolation] = []

        # Recent SLA status (True = all SLAs met, False = violations present)
        self.sla_status: Dict[str, bool] = {}  # provider -> status
        self.model_sla_status: Dict[str, Dict[str, bool]] = {}  # provider -> model -> status

        # History of metrics for time series (limited to last 24h)
        self.metrics_history: Dict[str, List[Dict[str, Any]]] = {}  # provider -> time series
        self.model_metrics_history: Dict[
            str, Dict[str, List[Dict[str, Any]]]
        ] = {}  # provider -> model -> time series

        # Last time metrics were updated
        self.last_update_time: float = time.time()

        # Time period for storing metrics history
        self.history_retention_seconds: int = 24 * 60 * 60  # 24 hours

        # Notification callbacks for violations
        self.notification_callbacks: List[Callable[[SLAViolation], None]] = []

        # Lock for thread safety
        self.lock = threading.RLock()

        # Last time metrics were saved to disk
        self.last_save_time: float = 0

        # Directory for storing metrics and violations.
        # SENTINEL_SLA_DATA_DIR lets tests (and multi-tenant deployments) keep snapshots out of
        # the source tree: load_metrics() rehydrates the newest file, so snapshots written by a
        # previous run leak providers into the next process and made test order matter.
        self.data_dir: str = os.environ.get(
            "SENTINEL_SLA_DATA_DIR",
            os.path.join(
                os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))),
                "data",
                "ai_sla",
            ),
        )

        # Ensure data directory exists
        os.makedirs(self.data_dir, exist_ok=True)

        # Load configuration
        self.config: Dict[str, Any] = {}
        self.load_config(config_path)

        # Initialize metrics from configuration
        self._initialize_metrics()

        # Load saved metrics and violations
        self.load_metrics()

    def load_config(self, config_path: Optional[str] = None) -> None:
        """
        Load SLA configuration from file

        Args:
            config_path: Path to configuration file (JSON)
                        If None, loads from default path
        """
        # Default path if not specified
        if config_path is None:
            # __file__ is at src/infrastructure/ai_clients/monitoring/sla_monitor.py → 5 levels up
            _root = os.path.dirname(
                os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
            )
            config_path = os.path.join(_root, "config", "ai_integration.json")

        try:
            with open(config_path, encoding="utf-8") as f:
                config = json.load(f)

            # Get SLA configuration section
            sla_config = config.get("sla_monitoring", {})

            # If no SLA section exists yet, initialize with reasonable defaults
            if not sla_config:
                logger.warning("No SLA configuration found, using defaults")
                sla_config = self._create_default_sla_config()

            self.config = sla_config

            # Load threshold configurations
            self._load_thresholds()

            logger.info(f"Loaded SLA configuration from {config_path}")
        except Exception as e:
            logger.error(f"Failed to load SLA configuration: {e}")
            # Use default configuration
            self.config = self._create_default_sla_config()
            self._load_thresholds()

    def _create_default_sla_config(self) -> Dict[str, Any]:
        """Create default SLA configuration"""
        return {
            "enabled": True,
            "metrics_collection_interval": 60,
            "history_retention_hours": 24,
            "persist_metrics": True,
            "persist_interval_minutes": 10,
            "thresholds": {
                "global": {
                    "latency": {
                        "warning_threshold": 2.0,
                        "critical_threshold": 5.0,
                        "operator": "gt",
                        "time_window_seconds": 300,
                        "min_sample_count": 5,
                    },
                    "availability": {
                        "warning_threshold": 97.0,
                        "critical_threshold": 90.0,
                        "operator": "lt",
                        "time_window_seconds": 600,
                        "min_sample_count": 10,
                    },
                    "success_rate": {
                        "warning_threshold": 95.0,
                        "critical_threshold": 85.0,
                        "operator": "lt",
                        "time_window_seconds": 600,
                        "min_sample_count": 10,
                    },
                    "error_rate": {
                        "warning_threshold": 5.0,
                        "critical_threshold": 15.0,
                        "operator": "gt",
                        "time_window_seconds": 600,
                        "min_sample_count": 10,
                    },
                    "quota_usage": {
                        "warning_threshold": 80.0,
                        "critical_threshold": 95.0,
                        "operator": "gt",
                        "time_window_seconds": 3600,
                    },
                },
                "openai": {
                    "latency": {"warning_threshold": 1.5, "critical_threshold": 4.0},
                    "models": {
                        "gpt-4": {"latency": {"warning_threshold": 3.0, "critical_threshold": 6.0}},
                        "gpt-3.5-turbo": {
                            "latency": {"warning_threshold": 1.0, "critical_threshold": 3.0}
                        },
                    },
                },
                "anthropic": {
                    "latency": {"warning_threshold": 2.0, "critical_threshold": 5.0},
                    "models": {
                        "claude-3-opus-20240229": {
                            "latency": {"warning_threshold": 4.0, "critical_threshold": 8.0}
                        },
                        "claude-3-sonnet-20240229": {
                            "latency": {"warning_threshold": 2.5, "critical_threshold": 5.0}
                        },
                        "claude-3-haiku-20240307": {
                            "latency": {"warning_threshold": 1.5, "critical_threshold": 3.0}
                        },
                    },
                },
                "ollama": {"latency": {"warning_threshold": 3.0, "critical_threshold": 8.0}},
            },
            "notifications": {
                "providers": {
                    "console": {"enabled": True, "level": "warning"},
                    "prometheus": {"enabled": True, "level": "warning"},
                    "slack": {
                        "enabled": False,
                        "webhook_url": "",
                        "level": "critical",
                        "channel": "#ai-alerts",
                    },
                    "email": {
                        "enabled": False,
                        "smtp_server": "",
                        "smtp_port": 587,
                        "sender": "",
                        "recipients": [],
                        "level": "critical",
                    },
                },
                "throttling": {
                    "min_interval_seconds": 300,
                    "group_by_provider": True,
                    "group_by_severity": True,
                },
            },
        }

    def _load_thresholds(self) -> None:
        """Load threshold configurations from config"""
        thresholds_config = self.config.get("thresholds", {})
        global_thresholds = thresholds_config.get("global", {})

        # Process each provider's thresholds
        for provider_name, provider_config in thresholds_config.items():
            if provider_name == "global":
                continue

            # Get provider-level thresholds
            provider_thresholds = []

            for metric_name, metric_config in provider_config.items():
                if metric_name == "models":
                    continue

                # Merge with global thresholds
                merged_metric_config = global_thresholds.get(metric_name, {}).copy()
                merged_metric_config.update(metric_config)

                # Create threshold
                try:
                    metric_type = SLAMetricType(metric_name)
                    threshold = SLAThreshold(
                        metric_type=metric_type,
                        warning_threshold=merged_metric_config.get("warning_threshold"),
                        critical_threshold=merged_metric_config.get("critical_threshold"),
                        operator=merged_metric_config.get("operator", "gt"),
                        time_window_seconds=merged_metric_config.get("time_window_seconds"),
                        min_sample_count=merged_metric_config.get("min_sample_count", 1),
                    )
                    provider_thresholds.append(threshold)
                except (ValueError, KeyError) as e:
                    logger.warning(f"Invalid metric type '{metric_name}': {e}")

            # Store provider thresholds
            self.thresholds[provider_name] = provider_thresholds

            # Process model-specific thresholds
            models_config = provider_config.get("models", {})
            self.model_thresholds[provider_name] = {}

            for model_name, model_config in models_config.items():
                model_thresholds = []

                for metric_name, metric_config in model_config.items():
                    # Merge with provider and global thresholds
                    merged_metric_config = global_thresholds.get(metric_name, {}).copy()
                    merged_metric_config.update(provider_config.get(metric_name, {}))
                    merged_metric_config.update(metric_config)

                    # Create threshold
                    try:
                        metric_type = SLAMetricType(metric_name)
                        threshold = SLAThreshold(
                            metric_type=metric_type,
                            warning_threshold=merged_metric_config.get("warning_threshold"),
                            critical_threshold=merged_metric_config.get("critical_threshold"),
                            operator=merged_metric_config.get("operator", "gt"),
                            time_window_seconds=merged_metric_config.get("time_window_seconds"),
                            min_sample_count=merged_metric_config.get("min_sample_count", 1),
                        )
                        model_thresholds.append(threshold)
                    except (ValueError, KeyError) as e:
                        logger.warning(
                            f"Invalid metric type '{metric_name}' for model {model_name}: {e}"
                        )

                # Store model thresholds
                self.model_thresholds[provider_name][model_name] = model_thresholds

    def _initialize_metrics(self) -> None:
        """Initialize metrics for known providers and models"""
        with self.lock:
            # Get providers from configuration
            providers = set(self.config.get("thresholds", {}).keys())
            providers.discard("global")

            # Initialize metrics for each provider
            for provider in providers:
                if provider not in self.metrics:
                    self.metrics[provider] = ServiceMetrics(provider=provider)
                    self.metrics_history[provider] = []

                # Initialize model metrics
                models_config = (
                    self.config.get("thresholds", {}).get(provider, {}).get("models", {})
                )
                if provider not in self.model_metrics:
                    self.model_metrics[provider] = {}

                if provider not in self.model_metrics_history:
                    self.model_metrics_history[provider] = {}

                for model in models_config.keys():
                    if model not in self.model_metrics.get(provider, {}):
                        self.model_metrics[provider][model] = ServiceMetrics(
                            provider=provider, model=model
                        )
                        self.model_metrics_history[provider][model] = []

    def register_notification_callback(self, callback: Callable[[SLAViolation], None]) -> None:
        """
        Register a callback for SLA violation notifications

        Args:
            callback: Function to call with SLAViolation when threshold is violated
        """
        with self.lock:
            self.notification_callbacks.append(callback)

    def record_request(
        self,
        provider: str,
        success: bool,
        latency: float,
        model: Optional[str] = None,
        error_category: Optional[str] = None,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost: float = 0.0,
        quota_limit: Optional[int] = None,
        quota_remaining: Optional[int] = None,
    ) -> None:
        """
        Record a request and update metrics

        Args:
            provider: Provider name (e.g., "openai", "anthropic")
            success: Whether the request succeeded
            latency: Request latency in seconds
            model: Model name if available
            error_category: Error category if request failed
            input_tokens: Number of input tokens used
            output_tokens: Number of output tokens generated
            cost: Estimated cost of the request
            quota_limit: API quota limit if available
            quota_remaining: Remaining API quota if available
        """
        with self.lock:
            # Ensure provider metrics exist
            if provider not in self.metrics:
                self.metrics[provider] = ServiceMetrics(provider=provider)
                self.metrics_history[provider] = []
                self.sla_status[provider] = True

                # Ensure provider exists in model metrics
                if provider not in self.model_metrics:
                    self.model_metrics[provider] = {}

                if provider not in self.model_metrics_history:
                    self.model_metrics_history[provider] = {}

            # Update provider metrics
            provider_metrics = self.metrics[provider]
            provider_metrics.add_request(
                success=success,
                latency=latency,
                error_category=error_category,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cost=cost,
            )

            # Update quota information if available
            if quota_limit is not None:
                provider_metrics.quota_limit = quota_limit

            if quota_remaining is not None:
                provider_metrics.quota_remaining = quota_remaining

            # Update model metrics if model is provided
            if model:
                if provider not in self.model_metrics:
                    self.model_metrics[provider] = {}

                if model not in self.model_metrics[provider]:
                    self.model_metrics[provider][model] = ServiceMetrics(
                        provider=provider, model=model
                    )

                if provider not in self.model_metrics_history:
                    self.model_metrics_history[provider] = {}

                if model not in self.model_metrics_history[provider]:
                    self.model_metrics_history[provider][model] = []

                # Update model metrics
                model_metrics = self.model_metrics[provider][model]
                model_metrics.add_request(
                    success=success,
                    latency=latency,
                    error_category=error_category,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cost=cost,
                )

                # Update quota information if available
                if quota_limit is not None:
                    model_metrics.quota_limit = quota_limit

                if quota_remaining is not None:
                    model_metrics.quota_remaining = quota_remaining

            # Check thresholds and record violations
            self._check_thresholds(provider, model)

            # Update metrics history
            current_time = time.time()
            collection_interval = self.config.get("metrics_collection_interval", 60)

            # Only add to history if enough time has passed since last update
            if current_time - self.last_update_time >= collection_interval:
                self._update_metrics_history()
                self.last_update_time = current_time

            # Save metrics periodically
            persist_interval = self.config.get("persist_interval_minutes", 10) * 60
            if current_time - self.last_save_time >= persist_interval:
                self.save_metrics()
                self.last_save_time = current_time

    def _update_metrics_history(self) -> None:
        """Update metrics history for time series"""
        current_time = time.time()

        # Update provider metrics history
        for provider, metrics in self.metrics.items():
            metrics_snapshot = metrics.to_dict()
            metrics_snapshot["timestamp"] = current_time
            # metrics and metrics_history can drift apart: a provider registered through
            # record_request() gets both, but providers loaded/patched in later only get
            # `metrics`. Indexing directly raised KeyError('wr_prov') mid-call, which the
            # track_metrics decorator turned into a failure of the *wrapped* function.
            self.metrics_history.setdefault(provider, []).append(metrics_snapshot)

            # Prune old metrics
            cutoff_time = current_time - self.history_retention_seconds
            self.metrics_history[provider] = [
                m for m in self.metrics_history[provider] if m["timestamp"] >= cutoff_time
            ]

        # Update model metrics history
        for provider, models in self.model_metrics.items():
            for model, metrics in models.items():
                metrics_snapshot = metrics.to_dict()
                metrics_snapshot["timestamp"] = current_time

                if provider not in self.model_metrics_history:
                    self.model_metrics_history[provider] = {}

                if model not in self.model_metrics_history[provider]:
                    self.model_metrics_history[provider][model] = []

                self.model_metrics_history[provider][model].append(metrics_snapshot)

                # Prune old metrics
                cutoff_time = current_time - self.history_retention_seconds
                self.model_metrics_history[provider][model] = [
                    m
                    for m in self.model_metrics_history[provider][model]
                    if m["timestamp"] >= cutoff_time
                ]

    def _check_thresholds(self, provider: str, model: Optional[str] = None) -> None:
        """
        Check thresholds for violations

        Args:
            provider: Provider name
            model: Model name if available
        """
        # Get provider metrics
        provider_metrics = self.metrics[provider]

        # Check provider-level thresholds
        if provider in self.thresholds:
            for threshold in self.thresholds[provider]:
                self._check_threshold(threshold, provider_metrics, None)

        # Check model-level thresholds if model is provided
        if model and provider in self.model_thresholds and model in self.model_thresholds[provider]:
            model_metrics = self.model_metrics[provider][model]

            for threshold in self.model_thresholds[provider][model]:
                self._check_threshold(threshold, model_metrics, model)

    def _check_threshold(
        self, threshold: SLAThreshold, metrics: ServiceMetrics, model: Optional[str]
    ) -> None:
        """
        Check a specific threshold against metrics

        Args:
            threshold: Threshold to check
            metrics: Metrics to check against
            model: Model name if checking model-specific metrics
        """
        # Get metric value based on type
        metric_value = None
        sample_count = 0

        if threshold.metric_type == SLAMetricType.LATENCY:
            if threshold.time_window_seconds:
                # Use recent samples within time window
                current_time = time.time()
                cutoff_time = current_time - threshold.time_window_seconds
                recent_samples = [
                    latency
                    for i, latency in enumerate(metrics.latency_samples)
                    if metrics.last_request_time
                    and metrics.last_request_time
                    - ((len(metrics.latency_samples) - i) / metrics.get_throughput() * 60)
                    >= cutoff_time
                ]
                sample_count = len(recent_samples)
                if sample_count > 0:
                    metric_value = sum(recent_samples) / sample_count
            else:
                # Use average latency
                metric_value = metrics.get_avg_latency()
                sample_count = metrics.request_count

        elif threshold.metric_type == SLAMetricType.AVAILABILITY:
            # For availability, we need uptime data
            # Here we're using success rate as a proxy
            metric_value = metrics.get_success_rate()
            sample_count = metrics.request_count

        elif threshold.metric_type == SLAMetricType.SUCCESS_RATE:
            metric_value = metrics.get_success_rate()
            sample_count = metrics.request_count

        elif threshold.metric_type == SLAMetricType.ERROR_RATE:
            metric_value = metrics.get_error_rate()
            sample_count = metrics.request_count

        elif threshold.metric_type == SLAMetricType.THROUGHPUT:
            metric_value = metrics.get_throughput()
            sample_count = metrics.request_count

        elif threshold.metric_type == SLAMetricType.TOKEN_USAGE:
            metric_value = metrics.input_tokens + metrics.output_tokens
            sample_count = metrics.request_count

        elif threshold.metric_type == SLAMetricType.QUOTA_USAGE:
            metric_value = metrics.get_quota_usage_percent()
            # Quota usage is reported directly, not based on sample count
            sample_count = threshold.min_sample_count

        elif threshold.metric_type == SLAMetricType.COST_EFFICIENCY:
            metric_value = metrics.get_cost_per_request()
            sample_count = metrics.request_count

        # Skip if metric value is not available or no samples
        if metric_value is None:
            return

        # Check for violations
        severity = threshold.check_violation(metric_value, sample_count)

        if severity:
            # Create violation record
            threshold_value = (
                threshold.warning_threshold
                if severity == SLAViolationSeverity.WARNING
                else threshold.critical_threshold
            )

            violation = SLAViolation(
                provider=metrics.provider,
                model=model,
                metric_type=threshold.metric_type,
                severity=severity,
                threshold_value=threshold_value,
                actual_value=metric_value,
                context={
                    "operator": threshold.operator,
                    "time_window_seconds": threshold.time_window_seconds,
                    "sample_count": sample_count,
                    "metrics_summary": {
                        "request_count": metrics.request_count,
                        "success_rate": metrics.get_success_rate(),
                        "avg_latency": metrics.get_avg_latency(),
                        "error_categories": metrics.error_categories,
                    },
                },
            )

            # Add to violations list
            self.violations.append(violation)

            # Update SLA status
            self.sla_status[metrics.provider] = False
            if model:
                if metrics.provider not in self.model_sla_status:
                    self.model_sla_status[metrics.provider] = {}
                self.model_sla_status[metrics.provider][model] = False

            # Send notifications
            self._send_violation_notifications(violation)

    def _send_violation_notifications(self, violation: SLAViolation) -> None:
        """
        Send notifications for an SLA violation

        Args:
            violation: SLA violation to notify about
        """
        # Log the violation
        logger.warning(
            f"SLA {violation.severity.value} violation: {violation.provider} "
            f"{f'({violation.model})' if violation.model else ''} "
            f"{violation.metric_type.value} = {violation.actual_value:.2f}, "
            f"threshold = {violation.threshold_value:.2f}"
        )

        # Call notification callbacks
        for callback in self.notification_callbacks:
            try:
                callback(violation)
            except Exception as e:
                logger.error(f"Error in notification callback: {e}")

    def get_violations(
        self,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        severity: Optional[SLAViolationSeverity] = None,
        metric_type: Optional[SLAMetricType] = None,
        from_time: Optional[float] = None,
        to_time: Optional[float] = None,
    ) -> List[SLAViolation]:
        """
        Get SLA violations with optional filtering

        Args:
            provider: Filter by provider
            model: Filter by model
            severity: Filter by severity
            metric_type: Filter by metric type
            from_time: Filter by start time (epoch seconds)
            to_time: Filter by end time (epoch seconds)

        Returns:
            List of matching SLA violations
        """
        with self.lock:
            # Start with all violations
            filtered_violations = self.violations.copy()

            # Apply filters
            if provider:
                filtered_violations = [v for v in filtered_violations if v.provider == provider]

            if model:
                filtered_violations = [v for v in filtered_violations if v.model == model]

            if severity:
                filtered_violations = [v for v in filtered_violations if v.severity == severity]

            if metric_type:
                filtered_violations = [
                    v for v in filtered_violations if v.metric_type == metric_type
                ]

            if from_time:
                filtered_violations = [v for v in filtered_violations if v.timestamp >= from_time]

            if to_time:
                filtered_violations = [v for v in filtered_violations if v.timestamp <= to_time]

            return filtered_violations

    def get_metrics(
        self, provider: Optional[str] = None, model: Optional[str] = None
    ) -> Optional[ServiceMetrics]:
        """
        Get current metrics for a provider or model

        Args:
            provider: Provider name
            model: Model name (optional)

        Returns:
            ServiceMetrics object or None if not found
        """
        with self.lock:
            if not provider:
                return None

            if provider not in self.metrics:
                return None

            if model:
                if provider not in self.model_metrics:
                    return None

                if model not in self.model_metrics[provider]:
                    return None

                return self.model_metrics[provider][model]

            return self.metrics[provider]

    def get_metrics_summary(self) -> Dict[str, Any]:
        """
        Get a summary of all metrics

        Returns:
            Dictionary with metrics summary
        """
        with self.lock:
            summary = {
                "providers": {},
                "models": {},
                "global": {
                    "total_requests": 0,
                    "success_rate": 0,
                    "avg_latency": 0,
                    "total_tokens": 0,
                    "total_cost": 0,
                },
                "violations": {
                    "total": len(self.violations),
                    "by_severity": {"info": 0, "warning": 0, "critical": 0},
                    "by_provider": {},
                    "by_metric": {},
                },
                "timestamp": time.time(),
            }

            # Provider metrics
            total_requests = 0
            weighted_success_rate = 0
            weighted_latency = 0
            total_tokens = 0
            total_cost = 0

            for provider, metrics in self.metrics.items():
                provider_dict = metrics.to_dict()
                summary["providers"][provider] = provider_dict

                # Update global metrics
                total_requests += metrics.request_count
                if metrics.request_count > 0:
                    weighted_success_rate += (
                        metrics.get_success_rate() or 0
                    ) * metrics.request_count
                    weighted_latency += (metrics.get_avg_latency() or 0) * metrics.request_count
                total_tokens += metrics.input_tokens + metrics.output_tokens
                total_cost += metrics.estimated_cost

                # Model metrics for this provider
                if provider in self.model_metrics:
                    for model, model_metrics in self.model_metrics[provider].items():
                        model_dict = model_metrics.to_dict()
                        if provider not in summary["models"]:
                            summary["models"][provider] = {}
                        summary["models"][provider][model] = model_dict

            # Calculate global weighted averages
            if total_requests > 0:
                summary["global"]["success_rate"] = weighted_success_rate / total_requests
                summary["global"]["avg_latency"] = weighted_latency / total_requests

            summary["global"]["total_requests"] = total_requests
            summary["global"]["total_tokens"] = total_tokens
            summary["global"]["total_cost"] = total_cost

            # Violation statistics
            for violation in self.violations:
                # Count by severity
                severity = violation.severity.value
                summary["violations"]["by_severity"][severity] = (
                    summary["violations"]["by_severity"].get(severity, 0) + 1
                )

                # Count by provider
                provider = violation.provider
                if provider not in summary["violations"]["by_provider"]:
                    summary["violations"]["by_provider"][provider] = 0
                summary["violations"]["by_provider"][provider] += 1

                # Count by metric
                metric = violation.metric_type.value
                if metric not in summary["violations"]["by_metric"]:
                    summary["violations"]["by_metric"][metric] = 0
                summary["violations"]["by_metric"][metric] += 1

            return summary

    def save_metrics(self) -> None:
        """Save metrics and violations to disk"""
        if not self.config.get("persist_metrics", True):
            return

        with self.lock:
            try:
                # Create timestamp-based filename
                timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
                metrics_file = os.path.join(self.data_dir, f"sla_metrics_{timestamp}.json")
                violations_file = os.path.join(self.data_dir, f"sla_violations_{timestamp}.json")

                # Save metrics
                metrics_data = {
                    "timestamp": time.time(),
                    "providers": {
                        provider: metrics.to_dict() for provider, metrics in self.metrics.items()
                    },
                    "models": {
                        provider: {model: metrics.to_dict() for model, metrics in models.items()}
                        for provider, models in self.model_metrics.items()
                    },
                }

                with open(metrics_file, "w", encoding="utf-8") as f:
                    json.dump(metrics_data, f, indent=2)

                # Save violations
                violations_data = {
                    "timestamp": time.time(),
                    "violations": [v.to_dict() for v in self.violations],
                }

                with open(violations_file, "w", encoding="utf-8") as f:
                    json.dump(violations_data, f, indent=2)

                # Clean up old files
                self._cleanup_old_files()

                logger.info(
                    f"Saved SLA metrics to {metrics_file} and violations to {violations_file}"
                )
            except Exception as e:
                logger.error(f"Failed to save SLA metrics: {e}")

    def load_metrics(self) -> None:
        """Load most recent metrics and violations from disk"""
        with self.lock:
            try:
                # Find most recent metrics file
                metrics_files = [
                    f for f in os.listdir(self.data_dir) if f.startswith("sla_metrics_")
                ]

                if not metrics_files:
                    logger.info("No saved SLA metrics found")
                    return

                # Sort by timestamp (newest first)
                metrics_files.sort(reverse=True)
                latest_metrics_file = os.path.join(self.data_dir, metrics_files[0])

                # Load metrics
                with open(latest_metrics_file, encoding="utf-8") as f:
                    metrics_data = json.load(f)

                # Load provider metrics
                for provider, provider_data in metrics_data.get("providers", {}).items():
                    # Create metrics object
                    metrics = ServiceMetrics(provider=provider)

                    # Update fields
                    metrics.request_count = provider_data.get("request_count", 0)
                    metrics.success_count = provider_data.get("success_count", 0)
                    metrics.error_count = provider_data.get("error_count", 0)
                    metrics.total_latency = provider_data.get("total_latency", 0.0)
                    metrics.min_latency = provider_data.get("min_latency")
                    metrics.max_latency = provider_data.get("max_latency")
                    metrics.input_tokens = provider_data.get("input_tokens", 0)
                    metrics.output_tokens = provider_data.get("output_tokens", 0)
                    metrics.start_time = provider_data.get("start_time", time.time())
                    metrics.last_request_time = provider_data.get("last_request_time")
                    metrics.last_error_time = provider_data.get("last_error_time")
                    metrics.quota_limit = provider_data.get("quota_limit")
                    metrics.quota_remaining = provider_data.get("quota_remaining")
                    metrics.estimated_cost = provider_data.get("estimated_cost", 0.0)
                    metrics.error_categories = provider_data.get("error_categories", {})

                    # Store metrics
                    self.metrics[provider] = metrics

                # Load model metrics
                for provider, provider_models in metrics_data.get("models", {}).items():
                    if provider not in self.model_metrics:
                        self.model_metrics[provider] = {}

                    for model, model_data in provider_models.items():
                        # Create metrics object
                        metrics = ServiceMetrics(provider=provider, model=model)

                        # Update fields
                        metrics.request_count = model_data.get("request_count", 0)
                        metrics.success_count = model_data.get("success_count", 0)
                        metrics.error_count = model_data.get("error_count", 0)
                        metrics.total_latency = model_data.get("total_latency", 0.0)
                        metrics.min_latency = model_data.get("min_latency")
                        metrics.max_latency = model_data.get("max_latency")
                        metrics.input_tokens = model_data.get("input_tokens", 0)
                        metrics.output_tokens = model_data.get("output_tokens", 0)
                        metrics.start_time = model_data.get("start_time", time.time())
                        metrics.last_request_time = model_data.get("last_request_time")
                        metrics.last_error_time = model_data.get("last_error_time")
                        metrics.quota_limit = model_data.get("quota_limit")
                        metrics.quota_remaining = model_data.get("quota_remaining")
                        metrics.estimated_cost = model_data.get("estimated_cost", 0.0)
                        metrics.error_categories = model_data.get("error_categories", {})

                        # Store metrics
                        self.model_metrics[provider][model] = metrics

                # Find most recent violations file
                violations_files = [
                    f for f in os.listdir(self.data_dir) if f.startswith("sla_violations_")
                ]

                if violations_files:
                    # Sort by timestamp (newest first)
                    violations_files.sort(reverse=True)
                    latest_violations_file = os.path.join(self.data_dir, violations_files[0])

                    # Load violations
                    with open(latest_violations_file, encoding="utf-8") as f:
                        violations_data = json.load(f)

                    # Load violation records
                    for violation_data in violations_data.get("violations", []):
                        try:
                            metric_type = SLAMetricType(
                                violation_data.get("metric_type", "latency")
                            )
                            severity = SLAViolationSeverity(
                                violation_data.get("severity", "warning")
                            )

                            violation = SLAViolation(
                                provider=violation_data.get("provider", "unknown"),
                                model=violation_data.get("model"),
                                metric_type=metric_type,
                                severity=severity,
                                threshold_value=violation_data.get("threshold_value", 0.0),
                                actual_value=violation_data.get("actual_value", 0.0),
                                timestamp=violation_data.get("timestamp", time.time()),
                                violation_id=violation_data.get(
                                    "violation_id",
                                    f"{time.time()}-{id(threading.current_thread())}",
                                ),
                                context=violation_data.get("context", {}),
                            )

                            self.violations.append(violation)
                        except Exception as e:
                            logger.warning(f"Failed to load violation: {e}")

                logger.info(
                    f"Loaded SLA metrics from {latest_metrics_file} "
                    f"({len(self.metrics)} providers, {sum(len(models) for models in self.model_metrics.values())} models)"
                )
                if violations_files:
                    logger.info(
                        f"Loaded {len(self.violations)} SLA violations from {latest_violations_file}"
                    )
            except Exception as e:
                logger.error(f"Failed to load SLA metrics: {e}")

    def _cleanup_old_files(self) -> None:
        """Clean up old metrics and violations files.

        Two limits, because either alone is unbounded in practice: a 7-day window still grows
        without bound when every process run writes a snapshot (48 files in one day of test
        runs), and a count limit alone would keep files forever on an idle host.
        """
        try:
            retention_days = 7  # Default to 7 days
            max_snapshots = int(self.config.get("max_snapshots", 20))
            cutoff_time = datetime.now() - timedelta(days=retention_days)

            metrics_files: list[tuple[datetime, str]] = []
            violations_files: list[tuple[datetime, str]] = []
            for filename in os.listdir(self.data_dir):
                if not (
                    filename.startswith("sla_metrics_") or filename.startswith("sla_violations_")
                ):
                    continue
                try:
                    timestamp_str = filename.split("_")[2].split(".")[0]
                    file_time = datetime.strptime(timestamp_str, "%Y%m%d-%H%M%S")
                except Exception as e:  # noqa: BLE001 - one bad name must not stop cleanup
                    logger.warning(f"Failed to parse timestamp from filename {filename}: {e}")
                    continue

                if file_time < cutoff_time:
                    try:
                        os.remove(os.path.join(self.data_dir, filename))
                        logger.debug(f"Deleted old SLA file: {filename}")
                    except OSError as e:
                        logger.warning(f"Failed to delete {filename}: {e}")
                    continue

                bucket = metrics_files if filename.startswith("sla_metrics_") else violations_files
                bucket.append((file_time, filename))

            for bucket in (metrics_files, violations_files):
                bucket.sort(reverse=True)
                for _file_time, filename in bucket[max_snapshots:]:
                    try:
                        os.remove(os.path.join(self.data_dir, filename))
                        logger.debug(f"Deleted surplus SLA snapshot: {filename}")
                    except OSError as e:
                        logger.warning(f"Failed to delete {filename}: {e}")
        except Exception as e:
            logger.error(f"Error cleaning up old SLA files: {e}")

    def reset_provider_status(self, provider: str) -> None:
        """
        Reset SLA status for a provider

        Args:
            provider: Provider name
        """
        with self.lock:
            self.sla_status[provider] = True

            if provider in self.model_sla_status:
                for model in self.model_sla_status[provider]:
                    self.model_sla_status[provider][model] = True

    def get_sla_status(self, provider: Optional[str] = None, model: Optional[str] = None) -> bool:
        """
        Get current SLA status (True = all SLAs met, False = violations present)

        Args:
            provider: Provider name (optional)
            model: Model name (optional)

        Returns:
            SLA status (True = all SLAs met, False = violations present)
        """
        with self.lock:
            if provider:
                if (
                    model
                    and provider in self.model_sla_status
                    and model in self.model_sla_status[provider]
                ):
                    return self.model_sla_status[provider][model]
                if provider in self.sla_status:
                    return self.sla_status[provider]
                return True  # No violations recorded yet
            # Return global status (True if all providers meet SLAs)
            return all(self.sla_status.values()) if self.sla_status else True

    def get_sla_report(
        self, from_time: Optional[float] = None, to_time: Optional[float] = None
    ) -> Dict[str, Any]:
        """
        Generate an SLA compliance report

        Args:
            from_time: Start time for report (epoch seconds)
            to_time: End time for report (epoch seconds)

        Returns:
            Dictionary with SLA report data
        """
        with self.lock:
            # Default time range to last 24 hours if not specified
            if not to_time:
                to_time = time.time()

            if not from_time:
                from_time = to_time - (24 * 60 * 60)  # 24 hours

            # Get violations in time range
            time_range_violations = self.get_violations(from_time=from_time, to_time=to_time)

            # Calculate compliance rate for each provider and model
            provider_compliance = {}
            model_compliance = {}

            for provider, metrics in self.metrics.items():
                # Filter metrics history for time range
                provider_history = [
                    m
                    for m in self.metrics_history.get(provider, [])
                    if from_time <= m.get("timestamp", 0) <= to_time
                ]

                # Get provider violations
                provider_violations = [v for v in time_range_violations if v.provider == provider]

                # Calculate uptime (approximated by success rate)
                uptime_samples = [
                    m.get("success_rate", 0) for m in provider_history if "success_rate" in m
                ]
                avg_uptime = sum(uptime_samples) / len(uptime_samples) if uptime_samples else None

                # Calculate compliance metrics
                provider_compliance[provider] = {
                    "uptime_percent": avg_uptime,
                    "violations_count": len(provider_violations),
                    "critical_violations": len(
                        [
                            v
                            for v in provider_violations
                            if v.severity == SLAViolationSeverity.CRITICAL
                        ]
                    ),
                    "warning_violations": len(
                        [
                            v
                            for v in provider_violations
                            if v.severity == SLAViolationSeverity.WARNING
                        ]
                    ),
                    "compliant": len(provider_violations) == 0,
                    "avg_latency": (
                        statistics.mean(
                            [
                                m.get("avg_latency", 0)
                                for m in provider_history
                                if "avg_latency" in m
                            ]
                        )
                        if provider_history
                        else None
                    ),
                    "total_requests": metrics.request_count,
                    "violations_by_metric": {},
                }

                # Count violations by metric type
                for violation in provider_violations:
                    metric_type = violation.metric_type.value
                    if metric_type not in provider_compliance[provider]["violations_by_metric"]:
                        provider_compliance[provider]["violations_by_metric"][metric_type] = 0
                    provider_compliance[provider]["violations_by_metric"][metric_type] += 1

                # Model-level compliance
                if provider in self.model_metrics:
                    model_compliance[provider] = {}

                    for model, model_metrics in self.model_metrics[provider].items():
                        # Filter model metrics history for time range
                        if (
                            provider in self.model_metrics_history
                            and model in self.model_metrics_history[provider]
                        ):
                            model_history = [
                                m
                                for m in self.model_metrics_history[provider][model]
                                if from_time <= m.get("timestamp", 0) <= to_time
                            ]
                        else:
                            model_history = []

                        # Get model violations
                        model_violations = [v for v in provider_violations if v.model == model]

                        # Calculate uptime for model
                        model_uptime_samples = [
                            m.get("success_rate", 0) for m in model_history if "success_rate" in m
                        ]
                        model_avg_uptime = (
                            sum(model_uptime_samples) / len(model_uptime_samples)
                            if model_uptime_samples
                            else None
                        )

                        # Calculate compliance metrics
                        model_compliance[provider][model] = {
                            "uptime_percent": model_avg_uptime,
                            "violations_count": len(model_violations),
                            "critical_violations": len(
                                [
                                    v
                                    for v in model_violations
                                    if v.severity == SLAViolationSeverity.CRITICAL
                                ]
                            ),
                            "warning_violations": len(
                                [
                                    v
                                    for v in model_violations
                                    if v.severity == SLAViolationSeverity.WARNING
                                ]
                            ),
                            "compliant": len(model_violations) == 0,
                            "avg_latency": (
                                statistics.mean(
                                    [
                                        m.get("avg_latency", 0)
                                        for m in model_history
                                        if "avg_latency" in m
                                    ]
                                )
                                if model_history
                                else None
                            ),
                            "total_requests": model_metrics.request_count,
                            "violations_by_metric": {},
                        }

                        # Count violations by metric type
                        for violation in model_violations:
                            metric_type = violation.metric_type.value
                            if (
                                metric_type
                                not in model_compliance[provider][model]["violations_by_metric"]
                            ):
                                model_compliance[provider][model]["violations_by_metric"][
                                    metric_type
                                ] = 0
                            model_compliance[provider][model]["violations_by_metric"][
                                metric_type
                            ] += 1

            # Calculate overall compliance
            overall_compliant = len(time_range_violations) == 0
            provider_count = len(self.metrics)
            compliant_providers = sum(
                1 for provider_data in provider_compliance.values() if provider_data["compliant"]
            )

            # Build report
            report = {
                "report_period": {
                    "from_time": from_time,
                    "to_time": to_time,
                    "duration_hours": (to_time - from_time) / 3600,
                },
                "overall_compliance": {
                    "compliant": overall_compliant,
                    "provider_compliance_percent": (
                        (compliant_providers / provider_count * 100) if provider_count > 0 else 100
                    ),
                    "total_violations": len(time_range_violations),
                    "critical_violations": len(
                        [
                            v
                            for v in time_range_violations
                            if v.severity == SLAViolationSeverity.CRITICAL
                        ]
                    ),
                    "warning_violations": len(
                        [
                            v
                            for v in time_range_violations
                            if v.severity == SLAViolationSeverity.WARNING
                        ]
                    ),
                },
                "providers": provider_compliance,
                "models": model_compliance,
                "violation_summary": {
                    "by_provider": {},
                    "by_metric": {},
                    "by_severity": {
                        "critical": len(
                            [
                                v
                                for v in time_range_violations
                                if v.severity == SLAViolationSeverity.CRITICAL
                            ]
                        ),
                        "warning": len(
                            [
                                v
                                for v in time_range_violations
                                if v.severity == SLAViolationSeverity.WARNING
                            ]
                        ),
                        "info": len(
                            [
                                v
                                for v in time_range_violations
                                if v.severity == SLAViolationSeverity.INFO
                            ]
                        ),
                    },
                },
                "timestamp": time.time(),
            }

            # Count violations by provider and metric
            for violation in time_range_violations:
                provider = violation.provider
                if provider not in report["violation_summary"]["by_provider"]:
                    report["violation_summary"]["by_provider"][provider] = 0
                report["violation_summary"]["by_provider"][provider] += 1

                metric_type = violation.metric_type.value
                if metric_type not in report["violation_summary"]["by_metric"]:
                    report["violation_summary"]["by_metric"][metric_type] = 0
                report["violation_summary"]["by_metric"][metric_type] += 1

            return report

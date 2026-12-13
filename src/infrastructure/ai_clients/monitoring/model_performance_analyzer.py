#!/usr/bin/env python3
"""
AI Model Performance Analyzer
----------------------------

This module provides comprehensive analysis of AI model performance metrics,
including accuracy, efficiency, token usage, and cost effectiveness across
different models and tasks.
"""

import json
import logging
import os
import statistics
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

import numpy as np

from .metrics_collector import MetricsCollector
from .sla_monitor import SLAMetricType, SLAMonitor, SLAViolationSeverity


# Configure logging
logger = logging.getLogger(__name__)


@dataclass
class ModelEvaluation:
    """Container for a single model evaluation result"""

    provider: str
    model: str
    task_type: str
    accuracy_score: float
    latency: float
    token_usage: Dict[str, int]
    cost: float
    timestamp: float = field(default_factory=time.time)
    eval_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization"""
        return {
            "eval_id": self.eval_id,
            "provider": self.provider,
            "model": self.model,
            "task_type": self.task_type,
            "accuracy_score": self.accuracy_score,
            "latency": self.latency,
            "token_usage": self.token_usage,
            "cost": self.cost,
            "timestamp": self.timestamp,
            "datetime": datetime.fromtimestamp(self.timestamp).isoformat(),
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ModelEvaluation":
        """Create from dictionary"""
        return cls(
            provider=data["provider"],
            model=data["model"],
            task_type=data["task_type"],
            accuracy_score=data["accuracy_score"],
            latency=data["latency"],
            token_usage=data["token_usage"],
            cost=data["cost"],
            timestamp=data.get("timestamp", time.time()),
            eval_id=data.get("eval_id", str(uuid.uuid4())),
            metadata=data.get("metadata", {}),
        )


@dataclass
class ModelPerformanceMetrics:
    """Aggregated performance metrics for a model"""

    provider: str
    model: str
    eval_count: int = 0
    avg_accuracy: float = 0.0
    avg_latency: float = 0.0
    min_latency: Optional[float] = None
    max_latency: Optional[float] = None
    latency_samples: List[float] = field(default_factory=list)
    median_latency: Optional[float] = None
    p95_latency: Optional[float] = None
    avg_tokens_per_request: float = 0.0
    total_tokens: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    total_cost: float = 0.0
    avg_cost_per_request: float = 0.0
    avg_cost_per_1k_tokens: float = 0.0
    task_performance: Dict[str, Dict[str, float]] = field(default_factory=dict)
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)

    def add_evaluation(self, eval_result: ModelEvaluation) -> None:
        """Add an evaluation result and update metrics"""
        self.eval_count += 1

        # Update accuracy metrics (weighted average)
        self.avg_accuracy = (
            self.avg_accuracy * (self.eval_count - 1) + eval_result.accuracy_score
        ) / self.eval_count

        # Update latency metrics
        self.latency_samples.append(eval_result.latency)
        self.avg_latency = (
            self.avg_latency * (self.eval_count - 1) + eval_result.latency
        ) / self.eval_count

        if self.min_latency is None or eval_result.latency < self.min_latency:
            self.min_latency = eval_result.latency

        if self.max_latency is None or eval_result.latency > self.max_latency:
            self.max_latency = eval_result.latency

        # Only keep the last 1000 latency samples to manage memory
        if len(self.latency_samples) > 1000:
            self.latency_samples.pop(0)

        # Update token usage metrics
        input_tokens = eval_result.token_usage.get("input", 0)
        output_tokens = eval_result.token_usage.get("output", 0)
        tokens = input_tokens + output_tokens

        self.total_tokens += tokens
        self.input_tokens += input_tokens
        self.output_tokens += output_tokens
        self.avg_tokens_per_request = self.total_tokens / self.eval_count

        # Update cost metrics
        self.total_cost += eval_result.cost
        self.avg_cost_per_request = self.total_cost / self.eval_count

        if self.total_tokens > 0:
            self.avg_cost_per_1k_tokens = (self.total_cost / self.total_tokens) * 1000

        # Update task-specific performance
        task_type = eval_result.task_type
        if task_type not in self.task_performance:
            self.task_performance[task_type] = {
                "count": 0,
                "avg_accuracy": 0.0,
                "avg_latency": 0.0,
                "avg_cost": 0.0,
            }

        task_metrics = self.task_performance[task_type]
        task_count = task_metrics["count"]

        # Update task metrics (weighted average)
        task_metrics["avg_accuracy"] = (
            task_metrics["avg_accuracy"] * task_count + eval_result.accuracy_score
        ) / (task_count + 1)
        task_metrics["avg_latency"] = (
            task_metrics["avg_latency"] * task_count + eval_result.latency
        ) / (task_count + 1)
        task_metrics["avg_cost"] = (task_metrics["avg_cost"] * task_count + eval_result.cost) / (
            task_count + 1
        )
        task_metrics["count"] = task_count + 1

        # Update timestamp
        self.last_seen = time.time()

    def update_percentiles(self) -> None:
        """Update percentile-based metrics"""
        if self.latency_samples:
            self.median_latency = statistics.median(self.latency_samples)
            if len(self.latency_samples) >= 20:  # Need at least 20 samples for 95th percentile
                self.p95_latency = statistics.quantiles(self.latency_samples, n=20)[-1]
            else:
                # Approximate p95 with max for small sample sizes
                self.p95_latency = self.max_latency

    def to_dict(self) -> Dict[str, Any]:
        """Convert metrics to dictionary for serialization"""
        # Update percentiles before generating dictionary
        self.update_percentiles()

        return {
            "provider": self.provider,
            "model": self.model,
            "eval_count": self.eval_count,
            "avg_accuracy": self.avg_accuracy,
            "avg_latency": self.avg_latency,
            "min_latency": self.min_latency,
            "max_latency": self.max_latency,
            "median_latency": self.median_latency,
            "p95_latency": self.p95_latency,
            "avg_tokens_per_request": self.avg_tokens_per_request,
            "total_tokens": self.total_tokens,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_cost": self.total_cost,
            "avg_cost_per_request": self.avg_cost_per_request,
            "avg_cost_per_1k_tokens": self.avg_cost_per_1k_tokens,
            "task_performance": self.task_performance,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "uptime_days": (self.last_seen - self.first_seen) / (24 * 3600),
        }


class ModelPerformanceAnalyzer:
    """
    AI Model Performance Analyzer

    Collects and analyzes detailed performance metrics for AI models,
    enabling comparative analysis, trend detection, and optimization
    recommendations.
    """

    def __init__(
        self,
        sla_monitor: Optional[SLAMonitor] = None,
        metrics_collector: Optional[MetricsCollector] = None,
        data_dir: Optional[str] = None,
        config: Optional[Dict[str, Any]] = None,
    ):
        """
        Initialize the model performance analyzer

        Args:
            sla_monitor: SLA monitor instance to integrate with
            metrics_collector: Metrics collector instance to integrate with
            data_dir: Directory for storing performance data
            config: Configuration options
        """
        # Set up integrations
        self.sla_monitor = sla_monitor or SLAMonitor()
        self.metrics_collector = metrics_collector or MetricsCollector(self.sla_monitor)

        # Set up data directory
        self.data_dir = data_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))),
            "data",
            "model_performance",
        )
        os.makedirs(self.data_dir, exist_ok=True)

        # Load configuration
        self.config = config or {}

        # Initialize data structures
        self.model_metrics: Dict[str, Dict[str, ModelPerformanceMetrics]] = {}
        self.evaluations: Dict[str, ModelEvaluation] = {}
        self.task_types: Set[str] = set()

        # For tracking comparison metrics
        self.model_comparisons: Dict[str, List[Dict[str, Any]]] = {}

        # Lock for thread safety
        self.lock = threading.RLock()

        # Performance snapshots for trend analysis
        self.performance_snapshots: List[Dict[str, Any]] = []
        self.last_snapshot_time: float = 0

        # Set up auto-save mechanism
        self.auto_save_interval = self.config.get("auto_save_interval_minutes", 15) * 60
        self.last_save_time = 0

        # Load existing data
        self._load_model_metrics()
        self._load_evaluations()
        self._load_snapshots()

        logger.info("Model performance analyzer initialized")

    def _load_model_metrics(self) -> None:
        """Load saved model metrics from disk"""
        metrics_file = os.path.join(self.data_dir, "model_metrics.json")

        if os.path.exists(metrics_file):
            try:
                with open(metrics_file, encoding="utf-8") as f:
                    data = json.load(f)

                for provider, provider_data in data.items():
                    if provider not in self.model_metrics:
                        self.model_metrics[provider] = {}

                    for model, model_data in provider_data.items():
                        metrics = ModelPerformanceMetrics(
                            provider=provider,
                            model=model,
                            eval_count=model_data.get("eval_count", 0),
                            avg_accuracy=model_data.get("avg_accuracy", 0.0),
                            avg_latency=model_data.get("avg_latency", 0.0),
                            min_latency=model_data.get("min_latency"),
                            max_latency=model_data.get("max_latency"),
                            latency_samples=model_data.get("latency_samples", []),
                            median_latency=model_data.get("median_latency"),
                            p95_latency=model_data.get("p95_latency"),
                            avg_tokens_per_request=model_data.get("avg_tokens_per_request", 0.0),
                            total_tokens=model_data.get("total_tokens", 0),
                            input_tokens=model_data.get("input_tokens", 0),
                            output_tokens=model_data.get("output_tokens", 0),
                            total_cost=model_data.get("total_cost", 0.0),
                            avg_cost_per_request=model_data.get("avg_cost_per_request", 0.0),
                            avg_cost_per_1k_tokens=model_data.get("avg_cost_per_1k_tokens", 0.0),
                            task_performance=model_data.get("task_performance", {}),
                            first_seen=model_data.get("first_seen", time.time()),
                            last_seen=model_data.get("last_seen", time.time()),
                        )

                        self.model_metrics[provider][model] = metrics

                        # Extract task types
                        for task_type in metrics.task_performance.keys():
                            self.task_types.add(task_type)

                logger.info(
                    f"Loaded performance metrics for {sum(len(models) for models in self.model_metrics.values())} models"
                )

            except Exception as e:
                logger.error(f"Error loading model metrics: {e}")

    def _load_evaluations(self) -> None:
        """Load saved evaluations from disk"""
        evals_dir = os.path.join(self.data_dir, "evaluations")
        if not os.path.exists(evals_dir):
            os.makedirs(evals_dir, exist_ok=True)
            return

        try:
            # Get all evaluation files (limit to most recent 1000 for memory management)
            eval_files = sorted(
                [f for f in os.listdir(evals_dir) if f.endswith(".json")], reverse=True
            )[:1000]

            for filename in eval_files:
                try:
                    with open(os.path.join(evals_dir, filename), encoding="utf-8") as f:
                        data = json.load(f)

                    eval_result = ModelEvaluation.from_dict(data)
                    self.evaluations[eval_result.eval_id] = eval_result

                    # Add task type to set
                    self.task_types.add(eval_result.task_type)

                except Exception as e:
                    logger.warning(f"Error loading evaluation {filename}: {e}")

            logger.info(f"Loaded {len(self.evaluations)} model evaluations")

        except Exception as e:
            logger.error(f"Error loading evaluations: {e}")

    def _load_snapshots(self) -> None:
        """Load performance snapshots for trend analysis"""
        snapshots_dir = os.path.join(self.data_dir, "snapshots")
        if not os.path.exists(snapshots_dir):
            os.makedirs(snapshots_dir, exist_ok=True)
            return

        try:
            # Get all snapshot files (sorted by timestamp)
            snapshot_files = sorted([f for f in os.listdir(snapshots_dir) if f.endswith(".json")])

            # Limit to most recent 30 snapshots
            max_snapshots = 30
            if len(snapshot_files) > max_snapshots:
                snapshot_files = snapshot_files[-max_snapshots:]

            for filename in snapshot_files:
                try:
                    with open(os.path.join(snapshots_dir, filename), encoding="utf-8") as f:
                        snapshot = json.load(f)

                    self.performance_snapshots.append(snapshot)

                    # Update last snapshot time
                    snapshot_time = snapshot.get("timestamp", 0)
                    if snapshot_time > self.last_snapshot_time:
                        self.last_snapshot_time = snapshot_time

                except Exception as e:
                    logger.warning(f"Error loading snapshot {filename}: {e}")

            logger.info(f"Loaded {len(self.performance_snapshots)} performance snapshots")

        except Exception as e:
            logger.error(f"Error loading snapshots: {e}")

    def save_data(self) -> bool:
        """Save all data to disk"""
        try:
            # Save model metrics
            self._save_model_metrics()

            # Save all evaluations that haven't been saved yet
            self._save_evaluations()

            self.last_save_time = time.time()
            return True

        except Exception as e:
            logger.error(f"Error saving data: {e}")
            return False

    def _save_model_metrics(self) -> None:
        """Save model metrics to disk"""
        metrics_file = os.path.join(self.data_dir, "model_metrics.json")

        with self.lock:
            # Prepare metrics data
            metrics_data = {}

            for provider, models in self.model_metrics.items():
                metrics_data[provider] = {}
                for model, metrics in models.items():
                    metrics_data[provider][model] = metrics.to_dict()

            # Save to file
            with open(metrics_file, "w", encoding="utf-8") as f:
                json.dump(metrics_data, f, indent=2, ensure_ascii=False)

            logger.debug("Saved model metrics to disk")

    def _save_evaluations(self) -> None:
        """Save evaluations to disk"""
        evals_dir = os.path.join(self.data_dir, "evaluations")
        os.makedirs(evals_dir, exist_ok=True)

        with self.lock:
            # Find evaluations that need to be saved
            for eval_id, evaluation in self.evaluations.items():
                # Check if the evaluation file already exists
                eval_file = os.path.join(evals_dir, f"{eval_id}.json")
                if not os.path.exists(eval_file):
                    # Save evaluation to file
                    with open(eval_file, "w", encoding="utf-8") as f:
                        json.dump(evaluation.to_dict(), f, indent=2, ensure_ascii=False)

    def create_snapshot(self) -> bool:
        """
        Create a performance snapshot for trend analysis

        Returns:
            bool: True if snapshot was created successfully
        """
        with self.lock:
            try:
                current_time = time.time()
                snapshots_dir = os.path.join(self.data_dir, "snapshots")
                os.makedirs(snapshots_dir, exist_ok=True)

                # Prepare snapshot data
                snapshot = {
                    "timestamp": current_time,
                    "datetime": datetime.fromtimestamp(current_time).isoformat(),
                    "providers": {},
                    "task_types": list(self.task_types),
                    "model_count": sum(len(models) for models in self.model_metrics.values()),
                    "total_evaluations": len(self.evaluations),
                }

                # Add model metrics data
                for provider, models in self.model_metrics.items():
                    snapshot["providers"][provider] = {}
                    for model, metrics in models.items():
                        snapshot["providers"][provider][model] = metrics.to_dict()

                # Add task type summary
                snapshot["task_summary"] = self._generate_task_summary()

                # Save snapshot to file
                filename = f"snapshot_{int(current_time)}.json"
                filepath = os.path.join(snapshots_dir, filename)

                with open(filepath, "w", encoding="utf-8") as f:
                    json.dump(snapshot, f, indent=2, ensure_ascii=False)

                # Add to in-memory snapshots
                self.performance_snapshots.append(snapshot)

                # Update last snapshot time
                self.last_snapshot_time = current_time

                # Limit number of in-memory snapshots
                max_snapshots = 30
                if len(self.performance_snapshots) > max_snapshots:
                    # Remove oldest snapshots
                    excess = len(self.performance_snapshots) - max_snapshots
                    for i in range(excess):
                        oldest = self.performance_snapshots.pop(0)

                        # Delete corresponding file if it exists
                        oldest_time = oldest.get("timestamp", 0)
                        oldest_file = os.path.join(
                            snapshots_dir, f"snapshot_{int(oldest_time)}.json"
                        )
                        if os.path.exists(oldest_file):
                            os.remove(oldest_file)

                logger.info(f"Created performance snapshot: {filename}")
                return True

            except Exception as e:
                logger.error(f"Error creating performance snapshot: {e}")
                return False

    def _generate_task_summary(self) -> Dict[str, Any]:
        """Generate a summary of performance by task type"""
        task_summary = {}

        # Aggregate metrics by task type
        for task_type in self.task_types:
            task_evals = [e for e in self.evaluations.values() if e.task_type == task_type]

            if not task_evals:
                continue

            # Calculate aggregate metrics
            avg_accuracy = sum(e.accuracy_score for e in task_evals) / len(task_evals)
            avg_latency = sum(e.latency for e in task_evals) / len(task_evals)
            total_cost = sum(e.cost for e in task_evals)

            # Find best models for this task
            model_performance = {}
            for eval_result in task_evals:
                model_key = f"{eval_result.provider}:{eval_result.model}"

                if model_key not in model_performance:
                    model_performance[model_key] = {
                        "provider": eval_result.provider,
                        "model": eval_result.model,
                        "evals": 0,
                        "accuracy_sum": 0,
                        "latency_sum": 0,
                        "cost_sum": 0,
                    }

                perf = model_performance[model_key]
                perf["evals"] += 1
                perf["accuracy_sum"] += eval_result.accuracy_score
                perf["latency_sum"] += eval_result.latency
                perf["cost_sum"] += eval_result.cost

            # Calculate averages
            for model_key, perf in model_performance.items():
                count = perf["evals"]
                perf["avg_accuracy"] = perf["accuracy_sum"] / count
                perf["avg_latency"] = perf["latency_sum"] / count
                perf["avg_cost"] = perf["cost_sum"] / count

                # Clean up temporary fields
                del perf["accuracy_sum"]
                del perf["latency_sum"]
                del perf["cost_sum"]

            # Sort models by accuracy
            sorted_models = sorted(
                model_performance.values(), key=lambda x: x["avg_accuracy"], reverse=True
            )

            # Add to summary
            task_summary[task_type] = {
                "eval_count": len(task_evals),
                "avg_accuracy": avg_accuracy,
                "avg_latency": avg_latency,
                "total_cost": total_cost,
                "best_models": sorted_models[:3],  # Top 3 models
            }

        return task_summary

    def record_evaluation(
        self,
        provider: str,
        model: str,
        task_type: str,
        accuracy_score: float,
        latency: float,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost: float = 0.0,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Record a model evaluation result

        Args:
            provider: AI provider name (e.g., "openai", "anthropic")
            model: Model name
            task_type: Type of task being evaluated
            accuracy_score: Accuracy score (0-1) for the evaluation
            latency: Response time in seconds
            input_tokens: Number of input tokens
            output_tokens: Number of output tokens
            cost: Estimated cost of the request
            metadata: Additional metadata about the evaluation

        Returns:
            str: Evaluation ID
        """
        with self.lock:
            # Create token usage dictionary
            token_usage = {
                "input": input_tokens,
                "output": output_tokens,
                "total": input_tokens + output_tokens,
            }

            # Create evaluation record
            eval_result = ModelEvaluation(
                provider=provider,
                model=model,
                task_type=task_type,
                accuracy_score=accuracy_score,
                latency=latency,
                token_usage=token_usage,
                cost=cost,
                metadata=metadata or {},
            )

            # Add to evaluations
            self.evaluations[eval_result.eval_id] = eval_result

            # Add task type to set
            self.task_types.add(task_type)

            # Update or create model metrics
            if provider not in self.model_metrics:
                self.model_metrics[provider] = {}

            if model not in self.model_metrics[provider]:
                self.model_metrics[provider][model] = ModelPerformanceMetrics(
                    provider=provider, model=model
                )

            # Add evaluation to model metrics
            self.model_metrics[provider][model].add_evaluation(eval_result)

            # Update Smart Model Selector if available
            self._update_model_selector(eval_result)

            # Check if we need to save data
            current_time = time.time()
            if current_time - self.last_save_time >= self.auto_save_interval:
                self.save_data()

            # Check if we need to create a snapshot
            snapshot_interval = self.config.get("snapshot_interval_hours", 24) * 3600
            if current_time - self.last_snapshot_time >= snapshot_interval:
                self.create_snapshot()

            return eval_result.eval_id

    def _update_model_selector(self, eval_result: ModelEvaluation) -> None:
        """
        Update the Smart Model Selector with performance data

        Args:
            eval_result: Evaluation result
        """
        try:
            # Try to import the model selector
            from src.infrastructure.ai_clients.core.model_selector import SmartModelSelector

            # Get model name in format expected by selector
            model_name = eval_result.provider
            if model_name in ["openai", "anthropic", "ollama"]:
                # Try to get model selector singleton if it exists
                import sys

                for name, obj in list(sys.modules.items()):
                    # Look for module variables that might be model selector instances
                    if hasattr(obj, "__dict__"):
                        for attr_name, attr_value in obj.__dict__.items():
                            if isinstance(attr_value, SmartModelSelector):
                                # Found a model selector instance, update it
                                selector = attr_value
                                selector.update_performance(
                                    model=model_name,
                                    accuracy=eval_result.accuracy_score,
                                    response_time=eval_result.latency,
                                )
                                logger.debug(
                                    f"Updated model selector with performance data: "
                                    f"{model_name}, acc={eval_result.accuracy_score:.2f}, "
                                    f"time={eval_result.latency:.2f}s"
                                )
        except (ImportError, Exception) as e:
            # No model selector available or error updating, that's ok
            pass

    def get_model_metrics(
        self, provider: Optional[str] = None, model: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Get performance metrics for models

        Args:
            provider: Provider name to filter by (optional)
            model: Model name to filter by (optional)

        Returns:
            Dictionary with model metrics
        """
        with self.lock:
            # Return metrics for specific model
            if provider and model:
                if provider in self.model_metrics and model in self.model_metrics[provider]:
                    return self.model_metrics[provider][model].to_dict()
                return {"error": f"Model '{model}' from provider '{provider}' not found"}

            # Return metrics for all models from a provider
            if provider:
                if provider in self.model_metrics:
                    return {
                        model: metrics.to_dict()
                        for model, metrics in self.model_metrics[provider].items()
                    }
                return {"error": f"Provider '{provider}' not found"}

            # Return metrics for all models
            result = {}
            for provider, models in self.model_metrics.items():
                result[provider] = {model: metrics.to_dict() for model, metrics in models.items()}

            return result

    def get_model_comparison(
        self,
        task_type: Optional[str] = None,
        providers: Optional[List[str]] = None,
        models: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Get comparative analysis of models

        Args:
            task_type: Filter by task type (optional)
            providers: List of providers to include (optional)
            models: List of specific models to compare (optional)

        Returns:
            Dictionary with comparative analysis
        """
        with self.lock:
            # Prepare filters
            provider_filter = set(providers) if providers else None
            model_filter = set(models) if models else None

            # Filter evaluations
            filtered_evals = self.evaluations.values()

            if task_type:
                filtered_evals = [e for e in filtered_evals if e.task_type == task_type]

            if provider_filter:
                filtered_evals = [e for e in filtered_evals if e.provider in provider_filter]

            if model_filter:
                filtered_evals = [
                    e for e in filtered_evals if f"{e.provider}:{e.model}" in model_filter
                ]

            # Group evaluations by model
            model_evals = {}
            for eval_result in filtered_evals:
                model_key = f"{eval_result.provider}:{eval_result.model}"

                if model_key not in model_evals:
                    model_evals[model_key] = []

                model_evals[model_key].append(eval_result)

            # Calculate comparative metrics
            comparison = {
                "task_type": task_type or "all",
                "timestamp": time.time(),
                "models": {},
                "comparative_metrics": {},
            }

            # Process each model
            for model_key, evals in model_evals.items():
                if not evals:
                    continue

                provider, model = model_key.split(":", 1)

                # Calculate aggregate metrics
                avg_accuracy = sum(e.accuracy_score for e in evals) / len(evals)
                avg_latency = sum(e.latency for e in evals) / len(evals)
                avg_tokens = sum(sum(e.token_usage.values()) for e in evals) / len(evals)
                avg_cost = sum(e.cost for e in evals) / len(evals)

                # Calculate efficiency metrics (accuracy per second, accuracy per dollar)
                accuracy_per_second = avg_accuracy / avg_latency if avg_latency > 0 else 0
                accuracy_per_dollar = avg_accuracy / avg_cost if avg_cost > 0 else 0

                # Add to comparison
                comparison["models"][model_key] = {
                    "provider": provider,
                    "model": model,
                    "eval_count": len(evals),
                    "avg_accuracy": avg_accuracy,
                    "avg_latency": avg_latency,
                    "avg_tokens": avg_tokens,
                    "avg_cost": avg_cost,
                    "accuracy_per_second": accuracy_per_second,
                    "accuracy_per_dollar": accuracy_per_dollar,
                }

            # Calculate relative performance (normalize each metric across models)
            if comparison["models"]:
                for metric in [
                    "avg_accuracy",
                    "avg_latency",
                    "avg_cost",
                    "accuracy_per_second",
                    "accuracy_per_dollar",
                ]:
                    # Get values across all models
                    values = [m[metric] for m in comparison["models"].values()]

                    if not values:
                        continue

                    # Calculate min, max, average
                    min_val = min(values)
                    max_val = max(values)
                    avg_val = sum(values) / len(values)

                    # For latency and cost, lower is better, so invert normalization
                    invert = metric in ["avg_latency", "avg_cost"]

                    # Calculate normalized scores
                    normalized = {}
                    best_model = None
                    best_score = 0 if not invert else float("inf")

                    for model_key, model_data in comparison["models"].items():
                        val = model_data[metric]

                        if max_val == min_val:
                            # All models have same value
                            norm_val = 1.0
                        elif invert:
                            # Lower is better (latency, cost)
                            if val == 0:
                                norm_val = 1.0  # Avoid division by zero
                            else:
                                norm_val = min_val / val

                            if val < best_score:
                                best_score = val
                                best_model = model_key
                        else:
                            # Higher is better (accuracy, efficiency)
                            norm_val = val / max_val

                            if val > best_score:
                                best_score = val
                                best_model = model_key

                        normalized[model_key] = norm_val

                    # Add to comparative metrics
                    comparison["comparative_metrics"][metric] = {
                        "normalized": normalized,
                        "min": min_val,
                        "max": max_val,
                        "avg": avg_val,
                        "best_model": best_model,
                        "best_value": best_score,
                    }

            # Add overall recommendations
            comparison["recommendations"] = self._generate_recommendations(comparison)

            return comparison

    def _generate_recommendations(self, comparison: Dict[str, Any]) -> Dict[str, Any]:
        """
        Generate model recommendations based on comparison results

        Args:
            comparison: Model comparison data

        Returns:
            Dictionary with recommendations
        """
        recommendations = {
            "best_overall": None,
            "highest_accuracy": None,
            "fastest_response": None,
            "most_cost_effective": None,
            "best_efficiency": None,
        }

        if not comparison["models"]:
            return recommendations

        # Find best model for each category
        models = comparison["models"]

        # Highest accuracy
        highest_accuracy_model = max(models.items(), key=lambda x: x[1]["avg_accuracy"])
        recommendations["highest_accuracy"] = {
            "model_key": highest_accuracy_model[0],
            "provider": highest_accuracy_model[1]["provider"],
            "model": highest_accuracy_model[1]["model"],
            "value": highest_accuracy_model[1]["avg_accuracy"],
        }

        # Fastest response
        fastest_model = min(models.items(), key=lambda x: x[1]["avg_latency"])
        recommendations["fastest_response"] = {
            "model_key": fastest_model[0],
            "provider": fastest_model[1]["provider"],
            "model": fastest_model[1]["model"],
            "value": fastest_model[1]["avg_latency"],
        }

        # Most cost-effective
        cost_effective_models = [(k, v) for k, v in models.items() if v["avg_cost"] > 0]
        if cost_effective_models:
            cost_effective_model = min(cost_effective_models, key=lambda x: x[1]["avg_cost"])
            recommendations["most_cost_effective"] = {
                "model_key": cost_effective_model[0],
                "provider": cost_effective_model[1]["provider"],
                "model": cost_effective_model[1]["model"],
                "value": cost_effective_model[1]["avg_cost"],
            }

        # Best efficiency (accuracy per second)
        efficient_model = max(models.items(), key=lambda x: x[1]["accuracy_per_second"])
        recommendations["best_efficiency"] = {
            "model_key": efficient_model[0],
            "provider": efficient_model[1]["provider"],
            "model": efficient_model[1]["model"],
            "value": efficient_model[1]["accuracy_per_second"],
        }

        # Best overall (weighted combination of metrics)
        # Weight normalization scores by importance
        weights = {
            "avg_accuracy": 0.5,  # 50% weight on accuracy
            "avg_latency": 0.2,  # 20% weight on latency
            "avg_cost": 0.1,  # 10% weight on cost
            "accuracy_per_second": 0.2,  # 20% weight on efficiency
        }

        # Calculate weighted scores
        weighted_scores = {}
        for model_key in models.keys():
            score = 0
            for metric, weight in weights.items():
                if metric in comparison["comparative_metrics"]:
                    normalized_score = comparison["comparative_metrics"][metric]["normalized"].get(
                        model_key, 0
                    )
                    score += normalized_score * weight

            weighted_scores[model_key] = score

        # Find model with highest weighted score
        if weighted_scores:
            best_model_key = max(weighted_scores.items(), key=lambda x: x[1])[0]
            best_model = models[best_model_key]

            recommendations["best_overall"] = {
                "model_key": best_model_key,
                "provider": best_model["provider"],
                "model": best_model["model"],
                "score": weighted_scores[best_model_key],
                "metrics": {
                    "accuracy": best_model["avg_accuracy"],
                    "latency": best_model["avg_latency"],
                    "cost": best_model["avg_cost"],
                    "efficiency": best_model["accuracy_per_second"],
                },
            }

        return recommendations

    def get_performance_trends(
        self,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        task_type: Optional[str] = None,
        days: int = 7,
    ) -> Dict[str, Any]:
        """
        Get performance trends over time

        Args:
            provider: Provider to filter by (optional)
            model: Model to filter by (optional)
            task_type: Task type to filter by (optional)
            days: Number of days to include in trend analysis

        Returns:
            Dictionary with trend analysis
        """
        with self.lock:
            if not self.performance_snapshots:
                return {
                    "error": "No performance snapshots available for trend analysis",
                    "snapshots_count": 0,
                }

            # Filter snapshots by time
            cutoff_time = time.time() - (days * 24 * 3600)
            relevant_snapshots = [
                s for s in self.performance_snapshots if s.get("timestamp", 0) >= cutoff_time
            ]

            if not relevant_snapshots:
                return {
                    "error": f"No snapshots available for the last {days} days",
                    "snapshots_count": len(self.performance_snapshots),
                    "oldest_snapshot": (
                        datetime.fromtimestamp(
                            self.performance_snapshots[0].get("timestamp", 0)
                        ).isoformat()
                        if self.performance_snapshots
                        else None
                    ),
                }

            # Sort snapshots by timestamp
            relevant_snapshots.sort(key=lambda s: s.get("timestamp", 0))

            # Prepare trend data structure
            trends = {
                "timestamps": [s.get("timestamp", 0) for s in relevant_snapshots],
                "datetimes": [s.get("datetime", "") for s in relevant_snapshots],
                "providers": {},
                "task_types": set(),
            }

            # Process each snapshot
            for i, snapshot in enumerate(relevant_snapshots):
                snapshot_providers = snapshot.get("providers", {})

                # Extract all task types
                for task_summary in snapshot.get("task_summary", {}).values():
                    trends["task_types"].add(task_summary)

                # Filter by provider if specified
                if provider:
                    if provider not in snapshot_providers:
                        continue
                    providers_to_process = {provider: snapshot_providers[provider]}
                else:
                    providers_to_process = snapshot_providers

                # Process each provider
                for prov_name, prov_data in providers_to_process.items():
                    if prov_name not in trends["providers"]:
                        trends["providers"][prov_name] = {"models": {}}

                    # Filter by model if specified
                    if model:
                        if model not in prov_data:
                            continue
                        models_to_process = {model: prov_data[model]}
                    else:
                        models_to_process = prov_data

                    # Process each model
                    for model_name, model_data in models_to_process.items():
                        if model_name not in trends["providers"][prov_name]["models"]:
                            trends["providers"][prov_name]["models"][model_name] = {
                                "accuracy": [],
                                "latency": [],
                                "tokens": [],
                                "cost": [],
                                "tasks": {},
                            }

                        model_trends = trends["providers"][prov_name]["models"][model_name]

                        # Add base metrics
                        model_trends["accuracy"].append(model_data.get("avg_accuracy", 0))
                        model_trends["latency"].append(model_data.get("avg_latency", 0))
                        model_trends["tokens"].append(model_data.get("avg_tokens_per_request", 0))
                        model_trends["cost"].append(model_data.get("avg_cost_per_request", 0))

                        # Add task-specific metrics if available
                        task_performances = model_data.get("task_performance", {})

                        for task_name, task_metrics in task_performances.items():
                            if task_type and task_name != task_type:
                                continue

                            if task_name not in model_trends["tasks"]:
                                model_trends["tasks"][task_name] = {
                                    "accuracy": [None] * i,  # Pad with None for missing snapshots
                                    "latency": [None] * i,
                                    "cost": [None] * i,
                                }

                            model_trends["tasks"][task_name]["accuracy"].append(
                                task_metrics.get("avg_accuracy", 0)
                            )
                            model_trends["tasks"][task_name]["latency"].append(
                                task_metrics.get("avg_latency", 0)
                            )
                            model_trends["tasks"][task_name]["cost"].append(
                                task_metrics.get("avg_cost", 0)
                            )

            # Calculate trend indicators (overall change, volatility)
            for prov_name, prov_data in trends["providers"].items():
                for model_name, model_trends in prov_data["models"].items():
                    # Calculate overall metrics
                    for metric_name, values in list(model_trends.items()):
                        if metric_name == "tasks":
                            continue

                        if len(values) >= 2:
                            first_val = values[0]
                            last_val = values[-1]

                            if isinstance(first_val, (int, float)) and isinstance(
                                last_val, (int, float)
                            ):
                                # Calculate absolute and percentage change
                                abs_change = last_val - first_val
                                pct_change = (abs_change / first_val * 100) if first_val else 0

                                # Calculate volatility (standard deviation)
                                volatility = statistics.stdev(values) if len(values) > 1 else 0

                                # Add trend metrics
                                model_trends[f"{metric_name}_trend"] = {
                                    "start_value": first_val,
                                    "end_value": last_val,
                                    "abs_change": abs_change,
                                    "pct_change": pct_change,
                                    "volatility": volatility,
                                    "is_improving": (
                                        abs_change > 0
                                        if metric_name == "accuracy"
                                        else abs_change < 0
                                    ),
                                }

                    # Calculate task-specific trend metrics
                    for task_name, task_metrics in model_trends["tasks"].items():
                        for metric_name, values in list(task_metrics.items()):
                            # Filter out None values
                            valid_values = [v for v in values if v is not None]

                            if len(valid_values) >= 2:
                                first_val = valid_values[0]
                                last_val = valid_values[-1]

                                # Calculate absolute and percentage change
                                abs_change = last_val - first_val
                                pct_change = (abs_change / first_val * 100) if first_val else 0

                                # Calculate volatility (standard deviation)
                                volatility = (
                                    statistics.stdev(valid_values) if len(valid_values) > 1 else 0
                                )

                                # Add trend metrics
                                task_metrics[f"{metric_name}_trend"] = {
                                    "start_value": first_val,
                                    "end_value": last_val,
                                    "abs_change": abs_change,
                                    "pct_change": pct_change,
                                    "volatility": volatility,
                                    "is_improving": (
                                        abs_change > 0
                                        if metric_name == "accuracy"
                                        else abs_change < 0
                                    ),
                                }

            # Convert task_types set to list for JSON serialization
            trends["task_types"] = list(trends["task_types"])

            return trends

    def get_performance_report(self) -> Dict[str, Any]:
        """
        Generate a comprehensive performance report

        Returns:
            Dictionary with performance report
        """
        with self.lock:
            # Prepare report structure
            report = {
                "timestamp": time.time(),
                "datetime": datetime.now().isoformat(),
                "total_models": sum(len(models) for models in self.model_metrics.values()),
                "total_evaluations": len(self.evaluations),
                "providers": {},
                "task_type_summary": {},
                "recommendations": {"by_task": {}, "overall": {}},
                "trend_summary": {},
                "cost_analysis": {},
            }

            # Skip empty report
            if not self.model_metrics:
                report["status"] = "No model metrics available"
                return report

            # Process each provider and model
            total_cost = 0
            total_tokens = 0

            for provider, models in self.model_metrics.items():
                report["providers"][provider] = {
                    "model_count": len(models),
                    "models": {},
                    "provider_total_cost": 0,
                    "provider_total_tokens": 0,
                }

                for model, metrics in models.items():
                    # Get basic metrics
                    metrics_dict = metrics.to_dict()

                    # Add to provider statistics
                    report["providers"][provider]["provider_total_cost"] += metrics_dict[
                        "total_cost"
                    ]
                    report["providers"][provider]["provider_total_tokens"] += metrics_dict[
                        "total_tokens"
                    ]

                    # Add to global statistics
                    total_cost += metrics_dict["total_cost"]
                    total_tokens += metrics_dict["total_tokens"]

                    # Add summary metrics to report
                    report["providers"][provider]["models"][model] = {
                        "eval_count": metrics_dict["eval_count"],
                        "avg_accuracy": metrics_dict["avg_accuracy"],
                        "avg_latency": metrics_dict["avg_latency"],
                        "p95_latency": metrics_dict["p95_latency"],
                        "total_tokens": metrics_dict["total_tokens"],
                        "total_cost": metrics_dict["total_cost"],
                        "avg_cost_per_request": metrics_dict["avg_cost_per_request"],
                        "avg_cost_per_1k_tokens": metrics_dict["avg_cost_per_1k_tokens"],
                        "task_performance": metrics_dict["task_performance"],
                    }

            # Add overall cost metrics
            report["cost_analysis"] = {
                "total_cost": total_cost,
                "total_tokens": total_tokens,
                "avg_cost_per_1k_tokens": (
                    (total_cost / total_tokens * 1000) if total_tokens > 0 else 0
                ),
                "by_provider": {
                    provider: {
                        "total_cost": provider_data["provider_total_cost"],
                        "total_tokens": provider_data["provider_total_tokens"],
                        "cost_percentage": (
                            (provider_data["provider_total_cost"] / total_cost * 100)
                            if total_cost > 0
                            else 0
                        ),
                    }
                    for provider, provider_data in report["providers"].items()
                },
            }

            # Generate task type summary
            for task_type in self.task_types:
                # Get comparison for this task type
                task_comparison = self.get_model_comparison(task_type=task_type)

                if not task_comparison["models"]:
                    continue

                # Add to task summary
                report["task_type_summary"][task_type] = {
                    "model_count": len(task_comparison["models"]),
                    "metrics": {},
                }

                # Extract key metrics
                for metric in ["avg_accuracy", "avg_latency", "avg_cost"]:
                    if metric in task_comparison["comparative_metrics"]:
                        metric_data = task_comparison["comparative_metrics"][metric]
                        report["task_type_summary"][task_type]["metrics"][metric] = {
                            "avg": metric_data["avg"],
                            "min": metric_data["min"],
                            "max": metric_data["max"],
                            "best_model": metric_data["best_model"],
                            "best_value": metric_data["best_value"],
                        }

                # Add recommendations
                report["recommendations"]["by_task"][task_type] = task_comparison["recommendations"]

            # Generate overall recommendations
            overall_comparison = self.get_model_comparison()
            if overall_comparison["models"]:
                report["recommendations"]["overall"] = overall_comparison["recommendations"]

            # Add trend summary if snapshots are available
            if self.performance_snapshots:
                # Get trends for the last 30 days
                trends = self.get_performance_trends(days=30)

                # Extract key trend information
                report["trend_summary"] = {
                    "snapshot_count": len(trends.get("timestamps", [])),
                    "time_span_days": (
                        (trends.get("timestamps", [])[-1] - trends.get("timestamps", [])[0])
                        / (24 * 3600)
                        if len(trends.get("timestamps", [])) > 1
                        else 0
                    ),
                    "providers": {},
                }

                # Extract provider and model trends
                for provider, provider_data in trends.get("providers", {}).items():
                    report["trend_summary"]["providers"][provider] = {"models": {}}

                    for model, model_data in provider_data.get("models", {}).items():
                        # Extract overall trends
                        model_trends = {}

                        for metric in ["accuracy", "latency", "cost"]:
                            trend_key = f"{metric}_trend"
                            if trend_key in model_data:
                                model_trends[metric] = {
                                    "change_pct": model_data[trend_key]["pct_change"],
                                    "is_improving": model_data[trend_key]["is_improving"],
                                }

                        report["trend_summary"]["providers"][provider]["models"][model] = (
                            model_trends
                        )

            return report


# Create performance analyzer singleton
model_performance_analyzer = ModelPerformanceAnalyzer()


# Helper functions for easy evaluation recording
def record_model_performance(
    provider: str,
    model: str,
    task_type: str,
    accuracy_score: float,
    latency: float,
    input_tokens: int = 0,
    output_tokens: int = 0,
    cost: float = 0.0,
    metadata: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Record model performance metrics

    Args:
        provider: AI provider name
        model: Model name
        task_type: Type of task being evaluated
        accuracy_score: Accuracy score (0-1)
        latency: Response time in seconds
        input_tokens: Number of input tokens
        output_tokens: Number of output tokens
        cost: Estimated cost
        metadata: Additional metadata

    Returns:
        Evaluation ID
    """
    return model_performance_analyzer.record_evaluation(
        provider=provider,
        model=model,
        task_type=task_type,
        accuracy_score=accuracy_score,
        latency=latency,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        cost=cost,
        metadata=metadata,
    )


# Decorator for automatic performance recording
def track_model_performance(task_type: str, accuracy_func: Optional[callable] = None) -> Any:
    """
    Decorator to automatically track model performance

    Args:
        task_type: Type of task being performed
        accuracy_func: Function to calculate accuracy from result and expected output
                      Signature: func(result, expected) -> float

    Returns:
        Decorated function
    """
    import functools

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            # Extract provider and model from args or kwargs
            provider = None
            model = None

            # Try to get from instance (self) if this is a method
            if args and hasattr(args[0], "__class__"):
                instance = args[0]

                # Try to get provider from instance attributes
                for attr in ["provider", "provider_name", "_provider"]:
                    if hasattr(instance, attr):
                        provider = getattr(instance, attr)
                        break

                # Try to get model from instance attributes
                for attr in ["model", "model_name", "_model", "default_model"]:
                    if hasattr(instance, attr):
                        model = getattr(instance, attr)
                        break

            # Check kwargs
            if "provider" in kwargs:
                provider = kwargs["provider"]

            if "model" in kwargs:
                model = kwargs["model"]

            # Check expected output
            expected_output = kwargs.get("expected_output")

            # Time the function execution
            start_time = time.time()

            try:
                # Call the original function
                result = await func(*args, **kwargs)

                # Calculate execution time
                latency = time.time() - start_time

                # Skip recording if provider or model not available
                if not provider or not model:
                    return result

                # Calculate accuracy if accuracy function and expected output provided
                accuracy_score = None
                if accuracy_func and expected_output:
                    try:
                        accuracy_score = accuracy_func(result, expected_output)
                    except Exception as e:
                        logger.warning(f"Error calculating accuracy: {e}")

                # If no accuracy score available, check if result has expected values
                if accuracy_score is None and expected_output and hasattr(result, "get"):
                    # Try direct comparison
                    if isinstance(expected_output, dict) and isinstance(result, dict):
                        # Count matching keys
                        matching_keys = sum(
                            1
                            for k in expected_output
                            if k in result and result[k] == expected_output[k]
                        )
                        accuracy_score = (
                            matching_keys / len(expected_output) if expected_output else 0
                        )

                # Default accuracy score if not available
                if accuracy_score is None:
                    accuracy_score = 1.0  # Assume success if not specified

                # Extract token usage if available
                input_tokens = 0
                output_tokens = 0
                cost = 0.0

                # Try to extract token info from result
                if hasattr(result, "usage"):
                    usage = result.usage
                    if hasattr(usage, "prompt_tokens"):
                        input_tokens = usage.prompt_tokens
                    if hasattr(usage, "completion_tokens"):
                        output_tokens = usage.completion_tokens

                # Try to extract token info from result dict
                elif isinstance(result, dict) and "usage" in result:
                    usage = result["usage"]
                    input_tokens = usage.get("prompt_tokens", 0)
                    output_tokens = usage.get("completion_tokens", 0)

                # Try to extract cost if available
                if isinstance(result, dict) and "cost" in result:
                    cost = result["cost"]

                # Record performance
                model_performance_analyzer.record_evaluation(
                    provider=provider,
                    model=model,
                    task_type=task_type,
                    accuracy_score=accuracy_score,
                    latency=latency,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cost=cost,
                    metadata={"function": func.__name__, "success": True},
                )

                return result

            except Exception as e:
                # Record failure
                latency = time.time() - start_time

                if provider and model:
                    model_performance_analyzer.record_evaluation(
                        provider=provider,
                        model=model,
                        task_type=task_type,
                        accuracy_score=0.0,  # Failed request
                        latency=latency,
                        metadata={"function": func.__name__, "success": False, "error": str(e)},
                    )

                # Re-raise the exception
                raise

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            # Extract provider and model from args or kwargs
            provider = None
            model = None

            # Try to get from instance (self) if this is a method
            if args and hasattr(args[0], "__class__"):
                instance = args[0]

                # Try to get provider from instance attributes
                for attr in ["provider", "provider_name", "_provider"]:
                    if hasattr(instance, attr):
                        provider = getattr(instance, attr)
                        break

                # Try to get model from instance attributes
                for attr in ["model", "model_name", "_model", "default_model"]:
                    if hasattr(instance, attr):
                        model = getattr(instance, attr)
                        break

            # Check kwargs
            if "provider" in kwargs:
                provider = kwargs["provider"]

            if "model" in kwargs:
                model = kwargs["model"]

            # Check expected output
            expected_output = kwargs.get("expected_output")

            # Time the function execution
            start_time = time.time()

            try:
                # Call the original function
                result = func(*args, **kwargs)

                # Calculate execution time
                latency = time.time() - start_time

                # Skip recording if provider or model not available
                if not provider or not model:
                    return result

                # Calculate accuracy if accuracy function and expected output provided
                accuracy_score = None
                if accuracy_func and expected_output:
                    try:
                        accuracy_score = accuracy_func(result, expected_output)
                    except Exception as e:
                        logger.warning(f"Error calculating accuracy: {e}")

                # If no accuracy score available, check if result has expected values
                if accuracy_score is None and expected_output and hasattr(result, "get"):
                    # Try direct comparison
                    if isinstance(expected_output, dict) and isinstance(result, dict):
                        # Count matching keys
                        matching_keys = sum(
                            1
                            for k in expected_output
                            if k in result and result[k] == expected_output[k]
                        )
                        accuracy_score = (
                            matching_keys / len(expected_output) if expected_output else 0
                        )

                # Default accuracy score if not available
                if accuracy_score is None:
                    accuracy_score = 1.0  # Assume success if not specified

                # Extract token usage if available
                input_tokens = 0
                output_tokens = 0
                cost = 0.0

                # Try to extract token info from result
                if hasattr(result, "usage"):
                    usage = result.usage
                    if hasattr(usage, "prompt_tokens"):
                        input_tokens = usage.prompt_tokens
                    if hasattr(usage, "completion_tokens"):
                        output_tokens = usage.completion_tokens

                # Try to extract token info from result dict
                elif isinstance(result, dict) and "usage" in result:
                    usage = result["usage"]
                    input_tokens = usage.get("prompt_tokens", 0)
                    output_tokens = usage.get("completion_tokens", 0)

                # Try to extract cost if available
                if isinstance(result, dict) and "cost" in result:
                    cost = result["cost"]

                # Record performance
                model_performance_analyzer.record_evaluation(
                    provider=provider,
                    model=model,
                    task_type=task_type,
                    accuracy_score=accuracy_score,
                    latency=latency,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                    cost=cost,
                    metadata={"function": func.__name__, "success": True},
                )

                return result

            except Exception as e:
                # Record failure
                latency = time.time() - start_time

                if provider and model:
                    model_performance_analyzer.record_evaluation(
                        provider=provider,
                        model=model,
                        task_type=task_type,
                        accuracy_score=0.0,  # Failed request
                        latency=latency,
                        metadata={"function": func.__name__, "success": False, "error": str(e)},
                    )

                # Re-raise the exception
                raise

        # Choose wrapper based on whether the function is async or not
        if asyncio.iscoroutinefunction(func):
            return async_wrapper
        return sync_wrapper

    return decorator

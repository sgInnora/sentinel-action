#!/usr/bin/env python3
"""
AI Service Metrics Collector
---------------------------

This module provides metrics collection for AI services, intercepting requests
and collecting performance data to feed into the SLA monitoring system.
"""

import functools
import inspect
import json
import logging
import threading
import time
import traceback
import uuid
from collections.abc import Callable
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

from src.infrastructure.ai_clients.core.base import AIServiceError, ErrorCategory

from .sla_monitor import SLAMonitor


# Configure logging
logger = logging.getLogger(__name__)


class MetricsCollector:
    """
    Metrics collector for AI services

    Collects performance metrics from AI service calls and feeds them into
    the SLA monitoring system. Can be used as a decorator or context manager.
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

    def __init__(self, sla_monitor: Optional[SLAMonitor] = None) -> None:
        """
        Initialize metrics collector

        Args:
            sla_monitor: SLA monitor instance to report metrics to.
                        If None, a new instance will be created.
        """
        with self._lock:
            if self._initialized:
                return

            # SLA monitor
            self.sla_monitor = sla_monitor or SLAMonitor()

            # Active requests
            self.active_requests: Dict[str, Dict[str, Any]] = {}

            # Token counters
            self.token_counters: Dict[str, Dict[str, int]] = {}

            # Cost estimators
            self.cost_estimators: Dict[str, Dict[str, Callable]] = {}

            # Registered providers
            self.providers: Set[str] = set()

            # Register standard providers
            self.register_provider("openai")
            self.register_provider("anthropic")
            self.register_provider("ollama")

            # Cost per token estimates (input and output)
            self._configure_default_cost_estimators()

            self._initialized = True

    def register_provider(self, provider_name: str) -> None:
        """
        Register a provider for metrics collection

        Args:
            provider_name: Provider name
        """
        with self._lock:
            self.providers.add(provider_name)

            # Initialize token counters if needed
            if provider_name not in self.token_counters:
                self.token_counters[provider_name] = {}

            # Initialize cost estimators if needed
            if provider_name not in self.cost_estimators:
                self.cost_estimators[provider_name] = {}

    def _configure_default_cost_estimators(self) -> None:
        """Configure default cost estimators for known models"""
        # OpenAI cost estimators
        openai_costs = {
            # GPT-4 Turbo
            "gpt-4-turbo": lambda input_tokens, output_tokens: (
                input_tokens * 0.00001 + output_tokens * 0.00003
            ),
            "gpt-4-0125-preview": lambda input_tokens, output_tokens: (
                input_tokens * 0.00001 + output_tokens * 0.00003
            ),
            # GPT-4
            "gpt-4": lambda input_tokens, output_tokens: (
                input_tokens * 0.00003 + output_tokens * 0.00006
            ),
            "gpt-4-32k": lambda input_tokens, output_tokens: (
                input_tokens * 0.00006 + output_tokens * 0.00012
            ),
            # GPT-3.5 Turbo
            "gpt-3.5-turbo": lambda input_tokens, output_tokens: (
                input_tokens * 0.0000015 + output_tokens * 0.000002
            ),
            "gpt-3.5-turbo-16k": lambda input_tokens, output_tokens: (
                input_tokens * 0.000003 + output_tokens * 0.000004
            ),
            # Default (fallback for unknown models)
            "default": lambda input_tokens, output_tokens: (
                input_tokens * 0.00001 + output_tokens * 0.00002
            ),
        }

        # Claude cost estimators
        anthropic_costs = {
            # Claude 3 Opus
            "claude-3-opus-20240229": lambda input_tokens, output_tokens: (
                input_tokens * 0.00001536 + output_tokens * 0.00004608
            ),
            # Claude 3 Sonnet
            "claude-3-sonnet-20240229": lambda input_tokens, output_tokens: (
                input_tokens * 0.00000307 + output_tokens * 0.00000921
            ),
            # Claude 3 Haiku
            "claude-3-haiku-20240307": lambda input_tokens, output_tokens: (
                input_tokens * 0.00000025 + output_tokens * 0.00000125
            ),
            # Claude 2.1
            "claude-2.1": lambda input_tokens, output_tokens: (
                input_tokens * 0.00001102 + output_tokens * 0.00003268
            ),
            # Claude 2.0
            "claude-2.0": lambda input_tokens, output_tokens: (
                input_tokens * 0.00001102 + output_tokens * 0.00003268
            ),
            # Default (fallback for unknown models)
            "default": lambda input_tokens, output_tokens: (
                input_tokens * 0.00001 + output_tokens * 0.00003
            ),
        }

        # Ollama (local models are essentially free)
        ollama_costs = {"default": lambda input_tokens, output_tokens: 0}

        # Register cost estimators
        for model, estimator in openai_costs.items():
            self.register_cost_estimator("openai", model, estimator)

        for model, estimator in anthropic_costs.items():
            self.register_cost_estimator("anthropic", model, estimator)

        for model, estimator in ollama_costs.items():
            self.register_cost_estimator("ollama", model, estimator)

    def register_cost_estimator(
        self, provider: str, model: str, estimator: Callable[[int, int], float]
    ) -> None:
        """
        Register a cost estimator function for a specific model

        Args:
            provider: Provider name
            model: Model name
            estimator: Function that takes input_tokens and output_tokens and returns estimated cost
        """
        with self._lock:
            if provider not in self.cost_estimators:
                self.cost_estimators[provider] = {}

            self.cost_estimators[provider][model] = estimator

    def get_cost_estimate(
        self, provider: str, model: str, input_tokens: int, output_tokens: int
    ) -> float:
        """
        Get cost estimate for a request

        Args:
            provider: Provider name
            model: Model name
            input_tokens: Number of input tokens
            output_tokens: Number of output tokens

        Returns:
            Estimated cost in USD
        """
        with self._lock:
            if provider not in self.cost_estimators:
                return 0.0

            if model in self.cost_estimators[provider]:
                estimator = self.cost_estimators[provider][model]
            elif "default" in self.cost_estimators[provider]:
                estimator = self.cost_estimators[provider]["default"]
            else:
                return 0.0

            return estimator(input_tokens, output_tokens)

    def track_request(
        self,
        provider: str,
        operation: str,
        model: Optional[str] = None,
        request_id: Optional[str] = None,
    ) -> str:
        """
        Start tracking a request

        Args:
            provider: Provider name
            operation: Operation name (e.g., "generate", "analyze_code")
            model: Model name if available
            request_id: Optional request ID. If None, a new ID will be generated.

        Returns:
            Request ID for tracking
        """
        with self._lock:
            # Generate request ID if not provided
            if not request_id:
                # uuid 后缀保证唯一: 原 f"{time.time()}-{thread_id}" 在同线程快速连续调用时
                # time.time()(微秒级) 可能碰撞 → active_requests dict key 覆盖 → 请求追踪丢失
                # (计数偏小)。time/thread 前缀保留供调试。
                request_id = (
                    f"{time.time()}-{id(threading.current_thread())}-{uuid.uuid4().hex[:12]}"
                )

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
            }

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
            latency = end_time - request_info["start_time"]

            # Get provider and model
            provider = request_info["provider"]
            model = request_info["model"]

            # Update token counts
            input_tokens = input_tokens or request_info.get("input_tokens", 0)
            output_tokens = output_tokens or request_info.get("output_tokens", 0)

            # Calculate cost estimate
            cost = self.get_cost_estimate(provider, model or "default", input_tokens, output_tokens)

            # Record metrics in SLA monitor
            self.sla_monitor.record_request(
                provider=provider,
                success=success,
                latency=latency,
                model=model,
                error_category=error_category,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                cost=cost,
                quota_limit=quota_limit,
                quota_remaining=quota_remaining,
            )

            # Update request status
            request_info["status"] = "success" if success else "error"
            request_info["end_time"] = end_time
            request_info["latency"] = latency
            request_info["input_tokens"] = input_tokens
            request_info["output_tokens"] = output_tokens
            request_info["cost"] = cost

            if not success:
                request_info["error_category"] = error_category

            # Remove from active requests
            del self.active_requests[request_id]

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

    def track_tokens(
        self, provider: str, model: str, input_tokens: int = 0, output_tokens: int = 0
    ) -> None:
        """
        Track token usage for a provider/model

        Args:
            provider: Provider name
            model: Model name
            input_tokens: Number of input tokens to add
            output_tokens: Number of output tokens to add
        """
        with self._lock:
            # Initialize provider if needed
            if provider not in self.token_counters:
                self.token_counters[provider] = {}

            # Initialize model if needed
            if model not in self.token_counters[provider]:
                self.token_counters[provider][model] = {"input": 0, "output": 0, "total": 0}

            # Update token counts
            self.token_counters[provider][model]["input"] += input_tokens
            self.token_counters[provider][model]["output"] += output_tokens
            self.token_counters[provider][model]["total"] += input_tokens + output_tokens

    def __call__(self, func: Any) -> Any:
        """
        Decorator for tracking metrics of AI service methods

        Args:
            func: Method to wrap

        Returns:
            Wrapped method with metrics tracking
        """

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            # Try to determine provider from instance
            provider = None
            model = None
            operation = func.__name__

            # Get 'self' from method call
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

            # Start tracking
            request_id = self.track_request(provider, operation, model)

            try:
                # Call the original function
                result = func(*args, **kwargs)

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
                self.end_request(
                    request_id=request_id,
                    success=True,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                )

                return result

            except Exception as e:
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
                self.end_request(
                    request_id=request_id, success=False, error_category=error_category
                )

                # Re-raise the exception
                raise

        return wrapper

    def __enter__(self) -> Any:
        """
        Enter context manager for tracking a block of code

        Returns:
            Context manager object
        """
        # Create request tracking info
        self.context_request_id = self.track_request(
            provider="context_manager", operation="block", model=None
        )

        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        """
        Exit context manager and record metrics

        Args:
            exc_type: Exception type if an exception was raised
            exc_val: Exception value if an exception was raised
            exc_tb: Exception traceback if an exception was raised

        Returns:
            False to propagate exceptions
        """
        # Determine if block succeeded
        success = exc_type is None

        # Determine error category if failed
        error_category = None
        if exc_type is not None:
            error_category = "unknown"

            if issubclass(exc_type, AIServiceError) and hasattr(exc_val, "category"):
                error_category = exc_val.category.value
            else:
                # Try to infer category from exception
                error_str = str(exc_val).lower() if exc_val else ""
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
                elif any(term in error_str for term in ["context length", "tokens", "too long"]):
                    error_category = "context"
                elif any(term in error_str for term in ["content filter", "policy", "moderation"]):
                    error_category = "content_filter"

        # Record completion
        self.end_request(
            request_id=self.context_request_id, success=success, error_category=error_category
        )

        # Do not suppress exceptions
        return False

    def wrap_service(self, service: Any, provider: Optional[str] = None) -> Any:
        """
        Wrap an AI service instance to track all method calls

        Args:
            service: Service instance to wrap
            provider: Provider name (inferred from class name if None)

        Returns:
            Wrapped service
        """
        # Try to infer provider from class name if not provided
        if not provider:
            class_name = service.__class__.__name__.lower()
            if "openai" in class_name:
                provider = "openai"
            elif "anthropic" in class_name or "claude" in class_name:
                provider = "anthropic"
            elif "ollama" in class_name:
                provider = "ollama"
            else:
                provider = "unknown"

        # Get all methods from the service class
        for name, method in inspect.getmembers(service, inspect.ismethod):
            # Skip special methods
            if name.startswith("__"):
                continue

            # Wrap method with metrics tracking
            wrapped_method = self(method)

            # Replace original method with wrapped version
            setattr(service, name, wrapped_method)

        return service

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

    def get_token_usage(self) -> Dict[str, Dict[str, Dict[str, int]]]:
        """
        Get token usage statistics

        Returns:
            Dictionary of token usage by provider and model
        """
        with self._lock:
            return self.token_counters

    def clear_token_counters(self) -> None:
        """Clear token usage counters"""
        with self._lock:
            for provider in self.token_counters:
                for model in self.token_counters[provider]:
                    self.token_counters[provider][model] = {"input": 0, "output": 0, "total": 0}

    def reset_metrics(self) -> None:
        """Reset all metrics"""
        with self._lock:
            # Clear active requests
            self.active_requests.clear()

            # Clear token counters
            self.clear_token_counters()


# Create singleton instance
metrics_collector = MetricsCollector()


# Decorator for metrics tracking
def track_metrics(provider: Optional[str] = None, operation: Optional[str] = None) -> Any:
    """
    Decorator for tracking metrics of functions and methods

    Args:
        provider: Provider name (inferred if None)
        operation: Operation name (defaults to function name)

    Returns:
        Decorated function
    """

    def decorator(func: Any) -> Any:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            # Determine provider
            effective_provider = provider

            # If provider not specified, try to determine from instance or function name
            if not effective_provider:
                # Check if method call
                if args and hasattr(args[0], "__class__"):
                    instance = args[0]

                    # Try to get provider from various attributes
                    for attr in ["provider", "provider_name", "_provider", "_provider_name"]:
                        if hasattr(instance, attr):
                            effective_provider = getattr(instance, attr)
                            break

                    # Try to infer provider from class name
                    if not effective_provider:
                        class_name = instance.__class__.__name__.lower()
                        if "openai" in class_name:
                            effective_provider = "openai"
                        elif "anthropic" in class_name or "claude" in class_name:
                            effective_provider = "anthropic"
                        elif "ollama" in class_name:
                            effective_provider = "ollama"

            # If still not determined, try to get it from function name
            if not effective_provider:
                func_name = func.__name__.lower()
                if "openai" in func_name:
                    effective_provider = "openai"
                elif "anthropic" in func_name or "claude" in func_name:
                    effective_provider = "anthropic"
                elif "ollama" in func_name:
                    effective_provider = "ollama"

            # Default provider if still not determined
            if not effective_provider:
                effective_provider = "unknown"

            # Determine operation
            effective_operation = operation or func.__name__

            # Get model from kwargs
            model = kwargs.get("model")

            # Start tracking
            request_id = metrics_collector.track_request(
                provider=effective_provider, operation=effective_operation, model=model
            )

            try:
                # Call the function
                result = func(*args, **kwargs)

                # Extract token counts if possible
                input_tokens = 0
                output_tokens = 0

                # Extract token counts from result if possible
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
                metrics_collector.end_request(
                    request_id=request_id,
                    success=True,
                    input_tokens=input_tokens,
                    output_tokens=output_tokens,
                )

                return result

            except Exception as e:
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
                metrics_collector.end_request(
                    request_id=request_id, success=False, error_category=error_category
                )

                # Re-raise the exception
                raise

        return wrapper

    return decorator

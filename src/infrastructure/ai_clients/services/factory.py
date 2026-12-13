#!/usr/bin/env python3
"""
AI Service Factory
-----------------

Creates and configures AI service implementations based on provider,
with fallback mechanisms and configuration handling.
"""

import json
import logging
import math
import os
import random
import time
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Tuple, Type, Union

import requests
from dotenv import load_dotenv

from src.infrastructure.ai_clients.core.base import (
    AIService,
    AIServiceError,
    AuthenticationError,
    ContentFilterError,
    ContextLengthError,
    ErrorCategory,
    ModelNotSupportedError,
    NetworkError,
    ProviderNotAvailableError,
    RateLimitError,
    ServiceError,
)


# Load environment variables
load_dotenv()

# Configure logging
logger = logging.getLogger(__name__)

# Default provider order for fallback
DEFAULT_PROVIDER_ORDER = ["openai", "anthropic", "ollama"]

# Capability tiers for task complexity matching
CAPABILITY_TIERS = {
    "basic": ["gpt-3.5-turbo", "claude-3-haiku-20240307", "llama3"],
    "standard": ["gpt-4", "claude-3-sonnet-20240229", "mistral"],
    "advanced": ["gpt-4-turbo", "claude-3-opus-20240229", "llama3:70b"],
}

# Cache for provider availability and health
PROVIDER_HEALTH_CACHE = {
    "openai": {
        "available": None,
        "last_check": 0,
        "models": [],
        "failures": [],
        "circuit_open": False,
    },
    "anthropic": {
        "available": None,
        "last_check": 0,
        "models": [],
        "failures": [],
        "circuit_open": False,
    },
    "ollama": {
        "available": None,
        "last_check": 0,
        "models": [],
        "failures": [],
        "circuit_open": False,
    },
}

# Cache TTL in seconds
CACHE_TTL = 300  # 5 minutes

# Load configuration - resolve to project_root/config/ai_integration.json
# __file__ is at src/infrastructure/ai_clients/services/factory.py → 5 levels up to project root
_PROJECT_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
)
CONFIG_PATH = os.path.join(_PROJECT_ROOT, "config", "ai_integration.json")
try:
    with open(CONFIG_PATH, encoding="utf-8") as f:
        CONFIG = json.load(f)
    ERROR_CONFIG = CONFIG.get("error_handling", {})
except Exception as e:
    logger.warning(f"Failed to load error handling configuration: {e}. Using defaults.")
    ERROR_CONFIG = {}

# Default error handling config
DEFAULT_ERROR_CONFIG = {
    "retry_strategy": {
        "max_retries": {
            "default": 3,
            "rate_limit": 5,
            "network": 5,
            "service": 3,
            "authentication": 1,
        },
        "backoff_strategy": "exponential",
        "initial_backoff_seconds": 1.0,
        "max_backoff_seconds": 60.0,
        "backoff_factor": 2.0,
        "jitter": 0.1,
    },
    "fallback_chains": {"default": DEFAULT_PROVIDER_ORDER},
    "circuit_breaker": {"enabled": True, "failure_threshold": 5, "reset_timeout_seconds": 300},
}


def create_ai_service(provider_name: Optional[str] = None, **kwargs: Any) -> AIService:
    """
    Create an AI service instance with enhanced provider selection and fallback

    Args:
        provider_name: Name of the provider (openai, anthropic, ollama)
                      If None, uses DEFAULT_AI_ENGINE environment variable or auto-selection
        **kwargs: Additional configuration parameters including:
                  - task_complexity: "basic", "standard", "advanced" for model selection
                  - capability_requirements: list of specific capabilities needed
                  - failover_strategy: "ordered" (default) or "best_available"
                  - operation_type: Type of operation ("default", "analysis", etc.) for fallback chains
                  - max_retries: Override default retry count
                  - retry_only_retriable: Only retry errors that are explicitly retriable
                  - retry_non_idempotent: Whether to retry non-idempotent operations

    Returns:
        AIService instance

    Raises:
        ProviderNotAvailableError: If no providers are available
    """
    # Task complexity and requirements
    task_complexity = kwargs.pop("task_complexity", "standard")
    capability_requirements = kwargs.pop("capability_requirements", [])
    failover_strategy = kwargs.pop("failover_strategy", "ordered")
    operation_type = kwargs.pop("operation_type", "default")
    max_retries = kwargs.pop("max_retries", None)
    retry_only_retriable = kwargs.pop("retry_only_retriable", True)
    retry_non_idempotent = kwargs.pop("retry_non_idempotent", False)

    # Auto-select provider if not specified
    if provider_name is None or provider_name == "auto":
        provider_name = os.getenv("DEFAULT_AI_ENGINE", "auto").lower()

        # If still auto, select based on task requirements
        if provider_name == "auto":
            provider_name, model = _select_best_provider(task_complexity, capability_requirements)
            if model:
                kwargs["model"] = model
    else:
        provider_name = provider_name.lower()

    logger.info(
        f"Creating AI service with provider: {provider_name}, task complexity: {task_complexity}"
    )

    # Check circuit breaker
    if _is_circuit_open(provider_name):
        logger.warning(f"Circuit breaker open for {provider_name}, trying fallback")
        return _try_fallback_providers(
            provider_name,
            task_complexity,
            capability_requirements,
            operation_type,
            failover_strategy,
            **kwargs,
        )

    # Try to create the requested provider
    try:
        service = _create_provider_service_with_retry(
            provider_name,
            max_retries=max_retries,
            retry_only_retriable=retry_only_retriable,
            retry_non_idempotent=retry_non_idempotent,
            task_complexity=task_complexity,
            **kwargs,
        )
        # Update provider health cache
        _update_provider_health(provider_name, True)
        return service
    except Exception as e:
        # Categorize the error
        if isinstance(e, AIServiceError):
            error = e
        else:
            error = _categorize_error(e, provider_name)

        logger.error(f"Failed to create {provider_name} service: {error!s}")
        _update_provider_health(provider_name, False, error=str(error))
        _record_failure(provider_name, error)

        # Try fallback providers
        return _try_fallback_providers(
            provider_name,
            task_complexity,
            capability_requirements,
            operation_type,
            failover_strategy,
            **kwargs,
        )


def _create_provider_service_with_retry(
    provider_name: str,
    max_retries: Optional[int] = None,
    retry_only_retriable: bool = True,
    retry_non_idempotent: bool = False,
    **kwargs: Any,
) -> AIService:
    """
    Create a service for a specific provider with retry logic

    Args:
        provider_name: Provider name
        max_retries: Maximum number of retries, overrides default
        retry_only_retriable: Only retry errors marked as retriable
        retry_non_idempotent: Whether to retry operations that may not be idempotent
        **kwargs: Additional configuration

    Returns:
        AIService instance

    Raises:
        AIServiceError: If provider creation fails after retries
    """
    # Get retry configuration
    retry_config = ERROR_CONFIG.get("retry_strategy", DEFAULT_ERROR_CONFIG["retry_strategy"])

    # Determine max retries for this provider and error type
    if max_retries is None:
        default_max_retries = retry_config.get("max_retries", {}).get("default", 3)
        max_retries = default_max_retries

    # Other retry parameters
    backoff_strategy = retry_config.get("backoff_strategy", "exponential")
    initial_backoff = retry_config.get("initial_backoff_seconds", 1.0)
    max_backoff = retry_config.get("max_backoff_seconds", 60.0)
    backoff_factor = retry_config.get("backoff_factor", 2.0)
    jitter = retry_config.get("jitter", 0.1)

    # Attempt to create service with retries
    attempt = 0
    last_error = None

    while attempt <= max_retries:
        try:
            # Try to create the provider service
            return _create_provider_service(provider_name, **kwargs)

        except Exception as e:
            # Categorize error if needed
            if isinstance(e, AIServiceError):
                error = e
            else:
                error = _categorize_error(e, provider_name)

            last_error = error
            attempt += 1

            # Check if we should retry
            if attempt > max_retries:
                logger.warning(f"Max retries ({max_retries}) exceeded for {provider_name}")
                break

            if retry_only_retriable and hasattr(error, "is_retriable") and not error.is_retriable:
                logger.warning(f"Error not retriable for {provider_name}: {error!s}")
                break

            # Calculate backoff time
            if backoff_strategy == "exponential":
                backoff_time = min(initial_backoff * (backoff_factor ** (attempt - 1)), max_backoff)
            else:  # linear
                backoff_time = min(initial_backoff * attempt, max_backoff)

            # Add jitter
            if jitter > 0:
                backoff_time = backoff_time * (1 + random.uniform(-jitter, jitter))

            # If we have a rate limit error with retry_after, use that instead
            if hasattr(error, "retry_after") and error.retry_after is not None:
                backoff_time = error.retry_after

            logger.info(
                f"Retrying {provider_name} creation in {backoff_time:.2f}s (attempt {attempt}/{max_retries})"
            )
            time.sleep(backoff_time)

    # If we get here, all retries failed
    if last_error is not None:
        raise last_error
    else:
        # This should not happen, but just in case
        raise ProviderNotAvailableError(
            f"Failed to create {provider_name} service after {max_retries} retries"
        )


def _create_provider_service(provider_name: str, **kwargs: Any) -> AIService:
    """
    Create a service for a specific provider

    Args:
        provider_name: Provider name
        **kwargs: Additional configuration

    Returns:
        AIService instance

    Raises:
        ProviderNotAvailableError: If provider is not available
    """
    if provider_name == "openai":
        from src.infrastructure.ai_clients.services.openai_service import OpenAIService

        return OpenAIService(**kwargs)
    if provider_name == "anthropic":
        from src.infrastructure.ai_clients.services.anthropic_service import AnthropicService

        return AnthropicService(**kwargs)
    if provider_name == "ollama":
        from src.infrastructure.ai_clients.services.ollama_service import OllamaService

        return OllamaService(**kwargs)
    # ai0day: local ai-cli-server gateway with OpenAI-compatible /v1 transport.
    if provider_name in ("ai0day", "ai0day-ultrathink"):
        from src.infrastructure.ai_clients.services.openai_service import OpenAIService

        kwargs.setdefault("base_url", os.getenv("AI0DAY_BASE_URL", "http://127.0.0.1:8767/v1"))
        kwargs.setdefault(
            "api_key", os.getenv("AI0DAY_API_KEY") or os.getenv("OPENAI_API_KEY") or "not-needed"
        )
        kwargs.setdefault("model", provider_name)
        return OpenAIService(**kwargs)
    # ollama-cloud / zai: OpenAI 兼容端点(ollama.com), 复用 OpenAIService + base_url/key 覆盖。
    # 复活原多模型 panel 的真实传输(原作者 LAN 网关 192.168.80.2:8765 在本机不存在)。
    if provider_name in ("ollama-cloud", "ollama_cloud", "zai"):
        from src.infrastructure.ai_clients.services.openai_service import OpenAIService

        kwargs.setdefault("base_url", os.getenv("OLLAMA_CLOUD_BASE_URL", "https://ollama.com/v1"))
        kwargs.setdefault("api_key", os.getenv("OLLAMA_CLOUD_API_KEY"))
        return OpenAIService(**kwargs)
    raise ProviderNotAvailableError(f"Unknown provider: {provider_name}")


def _select_best_provider(
    task_complexity: str, capability_requirements: List[str] = None
) -> Tuple[str, Optional[str]]:
    """
    Select the best provider based on task complexity and capability requirements

    Args:
        task_complexity: Task complexity level ("basic", "standard", "advanced")
        capability_requirements: List of specific capabilities needed

    Returns:
        Tuple of (provider_name, model_name)
    """
    if capability_requirements is None:
        capability_requirements = []

    # Refresh provider health information if needed
    for provider in DEFAULT_PROVIDER_ORDER:
        _check_provider_health(provider)

    # Filter available providers (excluding those with open circuit breakers)
    available_providers = [
        p
        for p in DEFAULT_PROVIDER_ORDER
        if PROVIDER_HEALTH_CACHE.get(p, {}).get("available", False)
        and not PROVIDER_HEALTH_CACHE.get(p, {}).get("circuit_open", False)
    ]

    if not available_providers:
        # If no providers available, try openai as default
        logger.warning("No available providers with closed circuit breakers. Defaulting to OpenAI.")
        return "openai", None

    # Provider capability scores
    provider_scores = {}

    for provider in available_providers:
        # Base score
        score = 1.0

        # Provider-specific adjustments
        if provider == "openai":
            if "code" in capability_requirements or "security" in capability_requirements:
                score += 0.5
            if task_complexity == "advanced":
                score += 0.3
            available_models = PROVIDER_HEALTH_CACHE.get(provider, {}).get("models", [])
            if any(m.startswith("gpt-4") for m in available_models):
                score += 0.5

        elif provider == "anthropic":
            if "reasoning" in capability_requirements or "analysis" in capability_requirements:
                score += 0.5
            if task_complexity == "advanced":
                score += 0.4
            available_models = PROVIDER_HEALTH_CACHE.get(provider, {}).get("models", [])
            if any("opus" in m for m in available_models):
                score += 0.5

        elif provider == "ollama":
            # Local models are preferred for offline work
            if "offline" in capability_requirements:
                score += 2.0
            # But generally less capable for advanced tasks
            if task_complexity == "advanced":
                score -= 0.5

        provider_scores[provider] = score

    # Select best provider
    if not provider_scores:
        # No providers with scores, return default
        return "openai", None

    best_provider = max(provider_scores.items(), key=lambda x: x[1])[0]

    # Select appropriate model based on task complexity
    model = None
    if task_complexity in CAPABILITY_TIERS:
        available_models = PROVIDER_HEALTH_CACHE.get(best_provider, {}).get("models", [])
        for candidate_model in CAPABILITY_TIERS[task_complexity]:
            # Find the first matching model
            if any(candidate_model in m for m in available_models):
                model = next(m for m in available_models if candidate_model in m)
                break

    return best_provider, model


def _try_fallback_providers(
    excluded_provider: str,
    task_complexity: str,
    capability_requirements: List[str],
    operation_type: str,
    failover_strategy: str,
    **kwargs: Any,
) -> AIService:
    """
    Try to create a service using fallback providers with enhanced selection

    Args:
        excluded_provider: Provider to exclude (already failed)
        task_complexity: Task complexity level
        capability_requirements: List of specific capabilities needed
        operation_type: Type of operation for fallback chain selection
        failover_strategy: "ordered" or "best_available"
        **kwargs: Additional configuration

    Returns:
        AIService instance

    Raises:
        ProviderNotAvailableError: If all providers fail
    """
    # Use operation-specific fallback chain if available
    fallback_chains = ERROR_CONFIG.get("fallback_chains", DEFAULT_ERROR_CONFIG["fallback_chains"])
    fallback_chain = fallback_chains.get(
        operation_type, fallback_chains.get("default", DEFAULT_PROVIDER_ORDER)
    )

    # Determine fallback providers
    if failover_strategy == "best_available":
        # Select best provider excluding the failed one
        temp_reqs = capability_requirements.copy() if capability_requirements else []
        temp_reqs.append("fallback")  # Add fallback as a requirement

        best_provider, model = _select_best_provider(task_complexity, temp_reqs)
        if best_provider != excluded_provider and not _is_circuit_open(best_provider):
            fallback_providers = [best_provider]
            if model:
                kwargs["model"] = model
        else:
            # If the best provider is excluded or has an open circuit, use the configured fallback chain
            fallback_providers = [
                p for p in fallback_chain if p != excluded_provider and not _is_circuit_open(p)
            ]
    else:
        # Use the configured fallback chain
        fallback_providers = [
            p for p in fallback_chain if p != excluded_provider and not _is_circuit_open(p)
        ]

    logger.info(
        f"Trying fallback providers with strategy '{failover_strategy}' for {operation_type}: {', '.join(fallback_providers)}"
    )

    # Try each fallback provider
    errors = {}
    for provider in fallback_providers:
        try:
            # Use retry mechanism for fallbacks too
            return _create_provider_service_with_retry(
                provider, task_complexity=task_complexity, **kwargs
            )
        except Exception as e:
            # Categorize error if needed
            if isinstance(e, AIServiceError):
                error = e
            else:
                error = _categorize_error(e, provider)

            errors[provider] = error
            logger.warning(f"Fallback to {provider} failed: {error!s}")
            _update_provider_health(provider, False, error=str(error))
            _record_failure(provider, error)

    # If all fallbacks fail, raise exception with details
    error_details = ", ".join([f"{p}: {e!s}" for p, e in errors.items()])
    raise ProviderNotAvailableError(
        f"All AI providers failed. Main provider ({excluded_provider}) and fallbacks failed: {error_details}"
    )


def _categorize_error(exception: Exception, provider_name: str) -> AIServiceError:
    """
    Categorize an exception into the appropriate AIServiceError type

    Args:
        exception: The exception to categorize
        provider_name: The provider that raised the exception

    Returns:
        Categorized AIServiceError
    """
    error_str = str(exception).lower()
    error_type = type(exception).__name__

    # Check for authentication/API key errors
    if any(
        term in error_str
        for term in ["api key", "apikey", "authentication", "auth", "unauthorized", "401"]
    ):
        return AuthenticationError(
            f"Authentication error with {provider_name}: {exception!s}", root_cause=exception
        )

    # Check for rate limit errors
    if any(term in error_str for term in ["rate limit", "ratelimit", "too many requests", "429"]):
        # Try to extract retry-after if available
        retry_after = None
        if hasattr(exception, "headers") and exception.headers.get("retry-after"):
            try:
                retry_after = float(exception.headers.get("retry-after"))
            except (ValueError, TypeError):
                pass
        return RateLimitError(
            f"Rate limit exceeded for {provider_name}: {exception!s}",
            retry_after=retry_after,
            root_cause=exception,
        )

    # Check for network errors
    if (
        any(
            term in error_str
            for term in ["connection", "timeout", "connect", "network", "socket", "dns"]
        )
        or any(cls in error_type for cls in ["Timeout", "Connection", "Network"])
        or isinstance(exception, (requests.ConnectionError, requests.Timeout))
    ):
        return NetworkError(
            f"Network error with {provider_name}: {exception!s}", root_cause=exception
        )

    # Check for context length errors
    if any(
        term in error_str
        for term in ["context length", "too long", "maximum context", "token limit"]
    ):
        return ContextLengthError(
            f"Context length exceeded for {provider_name}: {exception!s}", root_cause=exception
        )

    # Check for content filter errors
    if any(
        term in error_str for term in ["content filter", "content policy", "moderation", "flagged"]
    ):
        return ContentFilterError(
            f"Content filter triggered for {provider_name}: {exception!s}", root_cause=exception
        )

    # Check for service errors
    if (
        any(
            term in error_str
            for term in ["service", "server", "unavailable", "maintenance", "5xx", "500", "503"]
        )
        or "5" == error_str.strip()[-3]
        and error_str.strip()[-2:].isdigit()
    ):  # Matches status codes like 500, 502, 503
        return ServiceError(
            f"Service error with {provider_name}: {exception!s}", root_cause=exception
        )

    # Default to general AIServiceError
    return AIServiceError(
        f"Error with {provider_name}: {exception!s}",
        category=ErrorCategory.UNKNOWN,
        root_cause=exception,
    )


def _check_provider_health(provider_name: str) -> bool:
    """
    Check if a provider is available and healthy, with caching

    Args:
        provider_name: Provider name to check

    Returns:
        True if available, False otherwise
    """
    provider_cache = PROVIDER_HEALTH_CACHE.get(
        provider_name,
        {"available": None, "last_check": 0, "models": [], "failures": [], "circuit_open": False},
    )

    # Use cached value if recent
    current_time = time.time()
    if (
        provider_cache["available"] is not None
        and current_time - provider_cache["last_check"] < CACHE_TTL
    ):
        return provider_cache["available"]

    # Reset circuit breaker if it's been open long enough
    circuit_breaker_config = ERROR_CONFIG.get(
        "circuit_breaker", DEFAULT_ERROR_CONFIG["circuit_breaker"]
    )
    reset_timeout = circuit_breaker_config.get("reset_timeout_seconds", 300)

    if (
        provider_cache.get("circuit_open", False)
        and provider_cache.get("circuit_open_time", 0) + reset_timeout < current_time
    ):
        logger.info(f"Resetting circuit breaker for {provider_name}")
        provider_cache["circuit_open"] = False

    # Actually check provider
    available = False
    models = []

    try:
        if provider_name == "openai":
            # Check if OpenAI API key exists
            api_key = os.getenv("OPENAI_API_KEY")
            if not api_key:
                raise AuthenticationError("OpenAI API key not found")

            # Try importing the client
            import openai

            client = openai.OpenAI(api_key=api_key)

            # Get available models
            response = client.models.list()
            models = [model.id for model in response.data]
            available = True

        elif provider_name == "anthropic":
            # Check if Anthropic API key exists
            api_key = os.getenv("ANTHROPIC_API_KEY")
            if not api_key:
                raise AuthenticationError("Anthropic API key not found")

            # Try importing the client
            from anthropic import Anthropic

            client = Anthropic(api_key=api_key)

            # We don't have a models.list method, so use hardcoded list
            models = [
                "claude-3-opus-20240229",
                "claude-3-sonnet-20240229",
                "claude-3-haiku-20240307",
                "claude-2.1",
                "claude-2.0",
            ]
            available = True

        elif provider_name == "ollama":
            # Check if Ollama is available
            ollama_base = os.getenv("OLLAMA_API_BASE", "http://localhost:11434")

            import requests

            response = requests.get(f"{ollama_base}/api/tags", timeout=2)
            if response.status_code == 200:
                data = response.json()
                models = [model["name"] for model in data.get("models", [])]
                available = True
            else:
                raise ServiceError(f"Ollama API returned status {response.status_code}")

    except Exception as e:
        if not isinstance(e, AIServiceError):
            e = _categorize_error(e, provider_name)
        logger.warning(f"Provider health check for {provider_name} failed: {e!s}")
        available = False
        _record_failure(provider_name, e)

    # Update cache
    PROVIDER_HEALTH_CACHE[provider_name] = {
        "available": available,
        "last_check": current_time,
        "models": models,
        "error": None if available else str(e) if "e" in locals() else "Unknown error",
        "failures": provider_cache.get("failures", []),
        "circuit_open": provider_cache.get("circuit_open", False),
        "circuit_open_time": provider_cache.get("circuit_open_time", 0),
    }

    return available


def _update_provider_health(provider_name: str, available: bool, error: str = None) -> None:
    """
    Update provider health cache after an operation

    Args:
        provider_name: Provider name
        available: Whether the provider is available
        error: Error message if not available
    """
    if provider_name not in PROVIDER_HEALTH_CACHE:
        PROVIDER_HEALTH_CACHE[provider_name] = {
            "available": None,
            "last_check": 0,
            "models": [],
            "failures": [],
            "circuit_open": False,
            "circuit_open_time": 0,
        }

    PROVIDER_HEALTH_CACHE[provider_name]["available"] = available
    PROVIDER_HEALTH_CACHE[provider_name]["last_check"] = time.time()
    if not available and error:
        PROVIDER_HEALTH_CACHE[provider_name]["error"] = error


def _record_failure(provider_name: str, error: AIServiceError) -> None:
    """
    Record a provider failure and check if circuit breaker should open

    Args:
        provider_name: Provider name
        error: Error that occurred
    """
    current_time = time.time()

    # Initialize or get provider health cache
    if provider_name not in PROVIDER_HEALTH_CACHE:
        PROVIDER_HEALTH_CACHE[provider_name] = {
            "available": None,
            "last_check": 0,
            "models": [],
            "failures": [],
            "circuit_open": False,
            "circuit_open_time": 0,
        }

    # Add failure with timestamp
    failure = {
        "time": current_time,
        "error": str(error),
        "category": (
            error.category.value
            if isinstance(error, AIServiceError) and hasattr(error, "category")
            else "unknown"
        ),
    }

    # Add to the beginning of the list (most recent first)
    failures = PROVIDER_HEALTH_CACHE[provider_name].get("failures", [])
    failures.insert(0, failure)

    # Keep only recent failures (last 10 minutes)
    monitor_window = ERROR_CONFIG.get("circuit_breaker", {}).get("monitor_window_seconds", 600)
    failures = [f for f in failures if current_time - f["time"] < monitor_window]

    # Update failures list
    PROVIDER_HEALTH_CACHE[provider_name]["failures"] = failures

    # Check if circuit breaker should open
    circuit_breaker_config = ERROR_CONFIG.get(
        "circuit_breaker", DEFAULT_ERROR_CONFIG["circuit_breaker"]
    )
    if circuit_breaker_config.get("enabled", True):
        failure_threshold = circuit_breaker_config.get("failure_threshold", 5)

        # Count failures in the monitoring window
        if len(failures) >= failure_threshold:
            logger.warning(
                f"Opening circuit breaker for {provider_name} after {len(failures)} failures"
            )
            PROVIDER_HEALTH_CACHE[provider_name]["circuit_open"] = True
            PROVIDER_HEALTH_CACHE[provider_name]["circuit_open_time"] = current_time


def _is_circuit_open(provider_name: str) -> bool:
    """
    Check if circuit breaker is open for a provider

    Args:
        provider_name: Provider name

    Returns:
        True if circuit is open, False otherwise
    """
    if provider_name not in PROVIDER_HEALTH_CACHE:
        return False

    provider_cache = PROVIDER_HEALTH_CACHE[provider_name]
    if not provider_cache.get("circuit_open", False):
        return False

    # Check if it's time to reset circuit breaker
    current_time = time.time()
    circuit_breaker_config = ERROR_CONFIG.get(
        "circuit_breaker", DEFAULT_ERROR_CONFIG["circuit_breaker"]
    )
    reset_timeout = circuit_breaker_config.get("reset_timeout_seconds", 300)

    if provider_cache.get("circuit_open_time", 0) + reset_timeout < current_time:
        # Reset circuit breaker
        logger.info(f"Resetting circuit breaker for {provider_name}")
        # Initialize provider_cache if needed
        if provider_name not in PROVIDER_HEALTH_CACHE:
            PROVIDER_HEALTH_CACHE[provider_name] = {
                "available": None,
                "last_check": 0,
                "models": [],
                "failures": [],
                "circuit_open": False,
                "circuit_open_time": 0,
            }
        PROVIDER_HEALTH_CACHE[provider_name]["circuit_open"] = False
        return False

    return True


def get_provider_status() -> Dict[str, Any]:
    """
    Get status information about all providers

    Returns:
        Dictionary with provider status information
    """
    status = {}

    for provider in DEFAULT_PROVIDER_ORDER:
        _check_provider_health(provider)
        provider_info = PROVIDER_HEALTH_CACHE.get(provider, {})

        # Count failures by category
        failures_by_category = {}
        for failure in provider_info.get("failures", []):
            category = failure.get("category", "unknown")
            failures_by_category[category] = failures_by_category.get(category, 0) + 1

        status[provider] = {
            "available": provider_info.get("available", False),
            "last_check": provider_info.get("last_check", 0),
            "model_count": len(provider_info.get("models", [])),
            "models": provider_info.get("models", []),
            "error": provider_info.get("error"),
            "circuit_open": provider_info.get("circuit_open", False),
            "recent_failures": len(provider_info.get("failures", [])),
            "failures_by_category": failures_by_category,
        }

    return status


def get_error_handling_metrics() -> Dict[str, Any]:
    """
    Get metrics about error handling performance

    Returns:
        Dictionary with error handling metrics
    """
    metrics = {
        "providers": {},
        "total_failures": 0,
        "failures_by_category": {},
        "circuits_open": [],
        "timestamp": time.time(),
    }

    # Collect provider-specific metrics
    for provider in DEFAULT_PROVIDER_ORDER:
        provider_info = PROVIDER_HEALTH_CACHE.get(provider, {})
        failures = provider_info.get("failures", [])

        # Count failures by category
        provider_failures_by_category = {}
        for failure in failures:
            category = failure.get("category", "unknown")
            provider_failures_by_category[category] = (
                provider_failures_by_category.get(category, 0) + 1
            )
            metrics["failures_by_category"][category] = (
                metrics["failures_by_category"].get(category, 0) + 1
            )

        metrics["providers"][provider] = {
            "failures": len(failures),
            "failures_by_category": provider_failures_by_category,
            "circuit_open": provider_info.get("circuit_open", False),
            "last_failure": failures[0]["time"] if failures else None,
        }

        metrics["total_failures"] += len(failures)
        if provider_info.get("circuit_open", False):
            metrics["circuits_open"].append(provider)

    return metrics


def _check_provider_health(provider_name: str) -> bool:
    """
    Check if a provider is available and healthy, with caching

    Args:
        provider_name: Provider name to check

    Returns:
        True if available, False otherwise
    """
    provider_cache = PROVIDER_HEALTH_CACHE.get(
        provider_name, {"available": None, "last_check": 0, "models": []}
    )

    # Use cached value if recent
    current_time = time.time()
    if (
        provider_cache["available"] is not None
        and current_time - provider_cache["last_check"] < CACHE_TTL
    ):
        return provider_cache["available"]

    # Actually check provider
    available = False
    models = []

    try:
        if provider_name == "openai":
            # Check if OpenAI API key exists
            api_key = os.getenv("OPENAI_API_KEY")
            if not api_key:
                raise ProviderNotAvailableError("OpenAI API key not found")

            # Try importing the client
            import openai

            client = openai.OpenAI(api_key=api_key)

            # Get available models
            response = client.models.list()
            models = [model.id for model in response.data]
            available = True

        elif provider_name == "anthropic":
            # Check if Anthropic API key exists
            api_key = os.getenv("ANTHROPIC_API_KEY")
            if not api_key:
                raise ProviderNotAvailableError("Anthropic API key not found")

            # Try importing the client
            from anthropic import Anthropic

            client = Anthropic(api_key=api_key)

            # We don't have a models.list method, so use hardcoded list
            models = [
                "claude-3-opus-20240229",
                "claude-3-sonnet-20240229",
                "claude-3-haiku-20240307",
                "claude-2.1",
                "claude-2.0",
            ]
            available = True

        elif provider_name == "ollama":
            # Check if Ollama is available
            ollama_base = os.getenv("OLLAMA_API_BASE", "http://localhost:11434")

            import requests

            response = requests.get(f"{ollama_base}/api/tags", timeout=2)
            if response.status_code == 200:
                data = response.json()
                models = [model["name"] for model in data.get("models", [])]
                available = True
            else:
                raise ProviderNotAvailableError(
                    f"Ollama API returned status {response.status_code}"
                )

    except Exception as e:
        logger.warning(f"Provider health check for {provider_name} failed: {e!s}")
        available = False

    # Update cache
    PROVIDER_HEALTH_CACHE[provider_name] = {
        "available": available,
        "last_check": current_time,
        "models": models,
        "error": None if available else str(e) if "e" in locals() else "Unknown error",
    }

    return available


def _update_provider_health(provider_name: str, available: bool, error: str = None) -> None:
    """
    Update provider health cache after an operation

    Args:
        provider_name: Provider name
        available: Whether the provider is available
        error: Error message if not available
    """
    if provider_name not in PROVIDER_HEALTH_CACHE:
        PROVIDER_HEALTH_CACHE[provider_name] = {"available": None, "last_check": 0, "models": []}

    PROVIDER_HEALTH_CACHE[provider_name]["available"] = available
    PROVIDER_HEALTH_CACHE[provider_name]["last_check"] = time.time()
    if not available and error:
        PROVIDER_HEALTH_CACHE[provider_name]["error"] = error


def get_provider_status() -> Dict[str, Any]:
    """
    Get status information about all providers

    Returns:
        Dictionary with provider status information
    """
    status = {}

    for provider in DEFAULT_PROVIDER_ORDER:
        _check_provider_health(provider)
        provider_info = PROVIDER_HEALTH_CACHE.get(provider, {})

        status[provider] = {
            "available": provider_info.get("available", False),
            "last_check": provider_info.get("last_check", 0),
            "model_count": len(provider_info.get("models", [])),
            "models": provider_info.get("models", []),
            "error": provider_info.get("error"),
        }

    return status

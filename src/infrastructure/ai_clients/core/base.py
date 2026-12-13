#!/usr/bin/env python3
"""
AI Module Core Components
------------------------

This module defines the core interfaces and base classes for the AI enhancement module.
These interfaces ensure consistent behavior across different AI service implementations.
"""

import enum
import logging
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Type, Union


# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class ErrorCategory(enum.Enum):
    """Categories of AI service errors for specialized handling"""

    AUTHENTICATION = "authentication"  # API key issues, auth failures
    RATE_LIMIT = "rate_limit"  # Rate limits, quota exceeded
    NETWORK = "network"  # Connection issues, timeouts
    SERVICE = "service"  # Service unavailable, internal errors
    MODEL = "model"  # Model specific errors
    INPUT = "input"  # Input validation errors
    OUTPUT = "output"  # Output parsing or validation errors
    CONTEXT = "context"  # Context length or other constraints
    CONTENT_FILTER = "content_filter"  # Content policy violations
    UNKNOWN = "unknown"  # Uncategorized errors


class AIServiceError(Exception):
    """Base exception for AI service errors"""

    def __init__(
        self,
        message: str,
        category: ErrorCategory = ErrorCategory.UNKNOWN,
        retry_after: Optional[float] = None,
        root_cause: Optional[Exception] = None,
    ):
        """
        Initialize AI service error

        Args:
            message: Error message
            category: Error category for specialized handling
            retry_after: Suggested time to wait before retry (in seconds)
            root_cause: Original exception that caused this error
        """
        super().__init__(message)
        self.category = category
        self.retry_after = retry_after
        self.root_cause = root_cause
        self.timestamp = time.time()

    @property
    def is_retriable(self) -> bool:
        """Whether this error type can be retried"""
        return self.category in [
            ErrorCategory.RATE_LIMIT,
            ErrorCategory.NETWORK,
            ErrorCategory.SERVICE,
        ]


class AuthenticationError(AIServiceError):
    """Raised when authentication fails (invalid API key, etc.)"""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__(message, category=ErrorCategory.AUTHENTICATION, **kwargs)

    @property
    def is_retriable(self) -> bool:
        """Authentication errors are not retriable without intervention"""
        return False


class RateLimitError(AIServiceError):
    """Raised when rate limits are exceeded"""

    def __init__(self, message: str, retry_after: Optional[float] = None, **kwargs: Any) -> None:
        super().__init__(
            message, category=ErrorCategory.RATE_LIMIT, retry_after=retry_after, **kwargs
        )

    @property
    def is_retriable(self) -> bool:
        """Rate limit errors are retriable after waiting"""
        return True


class NetworkError(AIServiceError):
    """Raised when network issues occur"""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__(message, category=ErrorCategory.NETWORK, **kwargs)

    @property
    def is_retriable(self) -> bool:
        """Network errors are typically retriable"""
        return True


class ServiceError(AIServiceError):
    """Raised when the AI service has an internal error"""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__(message, category=ErrorCategory.SERVICE, **kwargs)


class ProviderNotAvailableError(AIServiceError):
    """Raised when a provider is not available"""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__(message, category=ErrorCategory.SERVICE, **kwargs)


class ModelNotSupportedError(AIServiceError):
    """Raised when a model is not supported"""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__(message, category=ErrorCategory.MODEL, **kwargs)


class InputError(AIServiceError):
    """Raised when there's an issue with the input"""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__(message, category=ErrorCategory.INPUT, **kwargs)

    @property
    def is_retriable(self) -> bool:
        """Input errors are not retriable without fixing the input"""
        return False


class ContextLengthError(AIServiceError):
    """Raised when context length limits are exceeded"""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__(message, category=ErrorCategory.CONTEXT, **kwargs)

    @property
    def is_retriable(self) -> bool:
        """Context length errors require input modification"""
        return False


class ContentFilterError(AIServiceError):
    """Raised when content violates provider policies"""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__(message, category=ErrorCategory.CONTENT_FILTER, **kwargs)

    @property
    def is_retriable(self) -> bool:
        """Content filter errors are not retriable without modifying content"""
        return False


class OutputParsingError(AIServiceError):
    """Raised when output parsing fails"""

    def __init__(self, message: str, raw_output: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(message, category=ErrorCategory.OUTPUT, **kwargs)
        self.raw_output = raw_output


class PromptError(AIServiceError):
    """Raised when there's an error with prompt processing"""

    def __init__(self, message: str, **kwargs: Any) -> None:
        super().__init__(message, category=ErrorCategory.INPUT, **kwargs)


class AIProvider(ABC):
    """Base class for AI providers (OpenAI, Claude, etc.)"""

    @abstractmethod
    def generate_text(
        self,
        prompt: str,
        model: Optional[str] = None,
        system_prompt: Optional[str] = None,
        **kwargs: Any,
    ) -> str:
        """
        Generate text using the AI provider

        Args:
            prompt: The user prompt
            model: The model to use (if not specified, use default)
            system_prompt: Optional system prompt
            **kwargs: Additional provider-specific parameters

        Returns:
            Generated text response

        Raises:
            AIServiceError: On generation failure
        """
        pass

    @abstractmethod
    def get_available_models(self) -> List[str]:
        """
        Get list of available models for this provider

        Returns:
            List of model identifiers
        """
        pass

    @abstractmethod
    def get_default_model(self) -> str:
        """
        Get the default model for this provider

        Returns:
            Default model identifier
        """
        pass


class AIService(ABC):
    """Abstract interface for AI services"""

    @abstractmethod
    def generate_response(self, prompt: str, **kwargs: Any) -> Union[str, Any]:
        """
        Generate a text response to a prompt

        Args:
            prompt: The prompt to respond to
            **kwargs: Additional parameters including:
                - stream: Boolean, whether to stream the response
                - temperature: Float, randomness of output
                - max_tokens: Int, maximum tokens to generate
                - model: String, specific model to use
                - system_prompt: String, system prompt for context

        Returns:
            Generated text response or stream generator if stream=True
        """
        pass

    @abstractmethod
    def analyze_code(self, code: str, **kwargs: Any) -> Dict[str, Any]:
        """
        Analyze code for security issues

        Args:
            code: The code to analyze
            **kwargs: Additional parameters including:
                - language: Programming language of the code
                - file_path: Original file path
                - temperature: Float, randomness of output
                - response_format: Dict, format to shape response

        Returns:
            Analysis results as a dictionary
        """
        pass

    @abstractmethod
    def analyze_binary(self, binary_info: Dict[str, Any], **kwargs: Any) -> Dict[str, Any]:
        """
        Analyze binary data for security issues

        Args:
            binary_info: Information about the binary
            **kwargs: Additional parameters including:
                - scan_depth: Depth of analysis
                - specific_checks: List of specific checks to perform
                - temperature: Float, randomness of output

        Returns:
            Analysis results as a dictionary
        """
        pass

    @abstractmethod
    def generate_verification_code(self, issue_info: Dict[str, Any], **kwargs: Any) -> str:
        """
        Generate verification code for a security issue

        Args:
            issue_info: Information about the security issue
            **kwargs: Additional parameters including:
                - language: Target language for verification code
                - complexity: Desired complexity level
                - includes_tests: Whether to include tests

        Returns:
            Generated verification code
        """
        pass

    @abstractmethod
    def generate_security_report(self, analysis_results: Dict[str, Any], **kwargs: Any) -> str:
        """
        Generate a security report from analysis results

        Args:
            analysis_results: Results of security analysis
            **kwargs: Additional parameters including:
                - format: Report format (markdown, html, etc.)
                - detail_level: Level of detail
                - include_mitigations: Whether to include mitigations

        Returns:
            Generated security report in specified format
        """
        pass

    @abstractmethod
    def get_model_name(self) -> str:
        """
        Get the name of the currently used model

        Returns:
            Model name
        """
        pass

    def batch_process(self, requests: List[Dict[str, Any]], **kwargs: Any) -> List[Any]:
        """
        Process multiple requests in batch

        Default implementation processes serially, but providers can override for efficiency

        Args:
            requests: List of request dictionaries with:
                - type: Request type (e.g., "generate", "analyze_code", etc.)
                - params: Parameters for the specific request type
            **kwargs: Additional batch-level parameters

        Returns:
            List of results matching the requests
        """
        results = []
        for request in requests:
            request_type = request.get("type", "generate")
            params = request.get("params", {})

            try:
                if request_type == "generate":
                    result = self.generate_response(**params)
                elif request_type == "analyze_code":
                    result = self.analyze_code(**params)
                elif request_type == "analyze_binary":
                    result = self.analyze_binary(**params)
                elif request_type == "generate_verification_code":
                    result = self.generate_verification_code(**params)
                elif request_type == "generate_security_report":
                    result = self.generate_security_report(**params)
                else:
                    result = {"error": f"Unknown request type: {request_type}"}

                results.append(result)
            except Exception as e:
                results.append({"error": str(e)})

        return results


class PromptTemplate:
    """Base class for prompt templates"""

    def __init__(self, template: str) -> None:
        """
        Initialize with a prompt template

        Args:
            template: The template string with placeholders
        """
        self.template = template

    def format(self, **kwargs: Any) -> str:
        """
        Format the template with provided values

        Args:
            **kwargs: Values for template placeholders

        Returns:
            Formatted prompt
        """
        try:
            return self.template.format(**kwargs)
        except KeyError as e:
            raise PromptError(f"Missing required placeholder in prompt template: {e}")
        except Exception as e:
            raise PromptError(f"Error formatting prompt template: {e}")


class AIServiceFactory:
    """Factory for creating AI service instances"""

    @classmethod
    def create_service(cls, provider_name: Optional[str] = None, **kwargs: Any) -> AIService:
        """
        Create an AI service instance

        Args:
            provider_name: Name of the provider (openai, anthropic, ollama, etc.)
            **kwargs: Additional configuration parameters

        Returns:
            AIService instance

        Raises:
            ProviderNotAvailableError: If the provider is not available
        """
        from src.infrastructure.ai_clients.services.factory import create_ai_service

        return create_ai_service(provider_name, **kwargs)

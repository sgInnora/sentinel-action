"""
Unified Exception Hierarchy for Innora-Sentinel
================================================
All new exceptions should inherit from SentinelError.
Existing module-specific exceptions will be migrated gradually.
"""

from typing import Any, Dict, Optional


class SentinelError(Exception):
    """Base exception for all Sentinel errors.

    Attributes:
        status_code: HTTP status code for API responses.
        error_code: Machine-readable error identifier.
        detail: Human-readable error message.
        context: Additional error context.
    """

    status_code: int = 500
    error_code: str = "SENTINEL_ERROR"

    def __init__(self, detail: str = "", context: Optional[Dict[str, Any]] = None) -> None:
        self.detail = detail or self.__class__.__doc__ or "Internal error"
        self.context = context or {}
        super().__init__(self.detail)

    def to_dict(self) -> Dict[str, Any]:
        result = {
            "error": self.error_code,
            "detail": self.detail,
            "status_code": self.status_code,
        }
        if self.context:
            result["context"] = self.context
        return result


# --- Analysis Errors ---


class AnalysisError(SentinelError):
    """Error during analysis operations."""

    status_code = 422
    error_code = "ANALYSIS_ERROR"


class AnalysisTimeoutError(AnalysisError):
    """Analysis operation timed out."""

    status_code = 504
    error_code = "ANALYSIS_TIMEOUT"


class UnsupportedFormatError(AnalysisError):
    """Unsupported file format for analysis."""

    status_code = 415
    error_code = "UNSUPPORTED_FORMAT"


# --- Validation Errors ---


class ValidationError(SentinelError):
    """Input validation error."""

    status_code = 400
    error_code = "VALIDATION_ERROR"


class ConfigurationError(SentinelError):
    """Configuration error."""

    status_code = 500
    error_code = "CONFIGURATION_ERROR"


# --- Resource Errors ---


class ResourceNotFoundError(SentinelError):
    """Requested resource was not found."""

    status_code = 404
    error_code = "RESOURCE_NOT_FOUND"


# --- Auth Errors ---


class AuthenticationError(SentinelError):
    """Authentication failed."""

    status_code = 401
    error_code = "AUTHENTICATION_ERROR"


class AuthorizationError(SentinelError):
    """Insufficient permissions."""

    status_code = 403
    error_code = "AUTHORIZATION_ERROR"


# --- Infrastructure Errors ---


class InfrastructureError(SentinelError):
    """Infrastructure-level error (database, cache, etc.)."""

    status_code = 503
    error_code = "INFRASTRUCTURE_ERROR"


class DatabaseError(InfrastructureError):
    """Database operation failed."""

    error_code = "DATABASE_ERROR"


class CacheError(InfrastructureError):
    """Cache operation failed."""

    error_code = "CACHE_ERROR"


# --- AI Service Errors ---


class AIServiceError(SentinelError):
    """AI service error."""

    status_code = 502
    error_code = "AI_SERVICE_ERROR"


class ModelNotAvailableError(AIServiceError):
    """Requested AI model is not available."""

    error_code = "MODEL_NOT_AVAILABLE"

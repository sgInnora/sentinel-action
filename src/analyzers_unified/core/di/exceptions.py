"""
Dependency Injection Exception Classes
======================================

Defines custom exceptions for the DI container system.
"""

from typing import Any, List, Optional


class ServiceResolutionException(Exception):
    """
    Exception raised when a service cannot be resolved.

    This occurs when:
    - A requested service type is not registered
    - A service has circular dependencies
    - A service requires constructor arguments that cannot be resolved
    - The service factory raises an exception
    """

    def __init__(self, service_type: Any, message: str = None) -> None:
        """
        Initialize the exception.

        Args:
            service_type: The type of service that could not be resolved
            message: Optional detailed error message
        """
        self.service_type = service_type
        if message is None:
            service_name = getattr(service_type, "__name__", str(service_type))
            message = f"Cannot resolve service of type {service_name}"
        super().__init__(message)


class ServiceRegistrationException(Exception):
    """
    Exception raised when a service cannot be registered.

    This occurs when:
    - Trying to register a service with invalid parameters
    - Attempting to register a duplicate service without replacement
    - Invalid lifetime specification
    """

    def __init__(self, service_type: Any, message: str = None) -> None:
        """
        Initialize the exception.

        Args:
            service_type: The type of service that could not be registered
            message: Optional detailed error message
        """
        self.service_type = service_type
        if message is None:
            service_name = getattr(service_type, "__name__", str(service_type))
            message = f"Cannot register service of type {service_name}"
        super().__init__(message)


class CircularDependencyException(ServiceResolutionException):
    """Exception raised when a circular dependency is detected."""

    def __init__(self, service_type: Any, dependency_chain: Any) -> None:
        """
        Initialize the exception.

        Args:
            service_type: The service type with circular dependency
            dependency_chain: List of types in the circular chain
        """
        chain_str = " -> ".join(getattr(t, "__name__", str(t)) for t in dependency_chain)
        message = f"Circular dependency detected: {chain_str}"
        super().__init__(service_type, message)


class InvalidLifetimeException(ServiceRegistrationException):
    """Exception raised when an invalid lifetime is specified."""

    def __init__(self, lifetime: Any) -> None:
        """
        Initialize the exception.

        Args:
            lifetime: The invalid lifetime value
        """
        message = f"Invalid lifetime: {lifetime}. Must be 'singleton', 'transient', or 'scoped'"
        super().__init__(None, message)

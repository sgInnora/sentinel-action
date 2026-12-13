"""
Dependency Injection (DI) Container Module
==========================================

This module provides a lightweight dependency injection framework for the
Innora-Sentinel analysis framework. It includes container, service descriptors,
and service providers for managing dependencies.

Features:
- Service registration with multiple lifetimes (singleton, transient, scoped)
- Automatic dependency resolution
- Service provider abstraction
- Exception handling for resolution errors
"""

from .container import Container, Lifetime, ServiceDescriptor, ServiceProvider
from .exceptions import ServiceRegistrationException, ServiceResolutionException


__all__ = [
    "Container",
    "ServiceProvider",
    "ServiceDescriptor",
    "Lifetime",
    "ServiceResolutionException",
    "ServiceRegistrationException",
]

"""
Lightweight Dependency Injection Container
==========================================

Provides a simple but powerful DI container with support for:
- Multiple service lifetimes (singleton, transient, scoped)
- Automatic dependency resolution
- Factory-based service creation
- Service provider abstraction
"""

import inspect
import logging
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Type, TypeVar

from .exceptions import (
    CircularDependencyException,
    InvalidLifetimeException,
    ServiceRegistrationException,
    ServiceResolutionException,
)


logger = logging.getLogger(__name__)

T = TypeVar("T")


class Lifetime(Enum):
    """Service lifetime enumeration."""

    SINGLETON = "singleton"  # Single instance for entire application lifetime
    TRANSIENT = "transient"  # New instance each time
    SCOPED = "scoped"  # Single instance per scope


@dataclass
class ServiceDescriptor:
    """
    Describes a service that can be registered in the container.

    Attributes:
        service_type: The interface/abstract type or concrete type
        implementation_type: The concrete implementation type (can be None for factories)
        factory: Optional factory function to create instances
        instance: Optional pre-created singleton instance
        lifetime: Service lifetime (singleton, transient, or scoped)
    """

    service_type: Type
    implementation_type: Optional[Type] = None
    factory: Optional[Callable] = None
    instance: Optional[Any] = None
    lifetime: Lifetime = Lifetime.TRANSIENT

    def __post_init__(self) -> None:
        """Validate the descriptor."""
        if self.lifetime not in Lifetime:
            raise InvalidLifetimeException(self.lifetime)

        # If neither factory nor implementation is provided, use service_type as implementation
        if self.factory is None and self.implementation_type is None:
            self.implementation_type = self.service_type

        # For singleton with instance, validate it's the right type
        if self.instance is not None:
            if self.implementation_type and not isinstance(self.instance, self.implementation_type):
                raise ServiceRegistrationException(
                    self.service_type,
                    f"Instance is not of type {self.implementation_type.__name__}",
                )

    @property
    def is_singleton_with_instance(self) -> bool:
        """Check if this is a pre-created singleton."""
        return self.lifetime == Lifetime.SINGLETON and self.instance is not None


class ServiceProvider(ABC):
    """
    Abstract base class for service providers.

    Service providers are responsible for resolving and providing service instances.
    """

    @abstractmethod
    def get_service(self, service_type: Type[T]) -> T:
        """
        Get a service instance.

        Args:
            service_type: The type of service to retrieve

        Returns:
            An instance of the requested service

        Raises:
            ServiceResolutionException: If service cannot be resolved
        """
        pass

    @abstractmethod
    def get_services(self, service_type: Type[T]) -> List[T]:
        """
        Get all service instances of a specific type.

        Args:
            service_type: The type of services to retrieve

        Returns:
            A list of service instances
        """
        pass


class ContainerScope:
    """
    Represents a scope for scoped service lifetime.

    Services with scoped lifetime get a single instance per scope.
    """

    def __init__(self, parent_container: "Container") -> None:
        """
        Initialize a scope.

        Args:
            parent_container: The parent container
        """
        self.parent_container = parent_container
        self.scoped_instances: Dict[Type, Any] = {}

    def get_or_create(self, service_type: Type[T], factory: Callable[[], T]) -> T:
        """
        Get or create a scoped instance.

        Args:
            service_type: The service type
            factory: Factory function to create instance if not cached

        Returns:
            The scoped instance
        """
        if service_type not in self.scoped_instances:
            self.scoped_instances[service_type] = factory()
        return self.scoped_instances[service_type]


class Container(ServiceProvider):
    """
    Lightweight Dependency Injection Container.

    Manages service registration and resolution with support for multiple lifetimes.
    """

    def __init__(self) -> None:
        """Initialize the container."""
        self._descriptors: Dict[Type, List[ServiceDescriptor]] = {}
        self._singletons: Dict[Type, Any] = {}
        self._current_scope: Optional[ContainerScope] = None
        self.logger = logging.getLogger("di.container")

    def register(
        self,
        service_type: Type[T],
        implementation: Optional[Type[T]] = None,
        factory: Optional[Callable[..., T]] = None,
        instance: Optional[T] = None,
        lifetime: Lifetime = Lifetime.TRANSIENT,
    ) -> "Container":
        """
        Register a service in the container.

        Args:
            service_type: The service interface or type
            implementation: The concrete implementation type
            factory: Optional factory function to create instances
            instance: Optional pre-created singleton instance
            lifetime: Service lifetime (singleton, transient, scoped)

        Returns:
            Self for method chaining

        Raises:
            InvalidLifetimeException: If lifetime is invalid
            ServiceRegistrationException: If registration parameters are invalid
        """
        if lifetime not in Lifetime:
            raise InvalidLifetimeException(lifetime)

        descriptor = ServiceDescriptor(
            service_type=service_type,
            implementation_type=implementation,
            factory=factory,
            instance=instance,
            lifetime=lifetime,
        )

        if service_type not in self._descriptors:
            self._descriptors[service_type] = []

        self._descriptors[service_type].append(descriptor)

        # If it's a singleton with instance, cache it
        if descriptor.is_singleton_with_instance:
            self._singletons[service_type] = instance

        self.logger.debug(
            f"Registered service {service_type.__name__} "
            f"(lifetime={lifetime.value}, implementation={implementation})"
        )

        return self

    def register_singleton(
        self,
        service_type: Type[T],
        implementation: Optional[Type[T]] = None,
        instance: Optional[T] = None,
        factory: Optional[Callable[..., T]] = None,
    ) -> "Container":
        """
        Register a singleton service.

        Args:
            service_type: The service interface or type
            implementation: The concrete implementation type
            instance: Optional pre-created instance
            factory: Optional factory function

        Returns:
            Self for method chaining
        """
        return self.register(
            service_type,
            implementation=implementation,
            factory=factory,
            instance=instance,
            lifetime=Lifetime.SINGLETON,
        )

    def register_transient(
        self,
        service_type: Type[T],
        implementation: Optional[Type[T]] = None,
        factory: Optional[Callable[..., T]] = None,
    ) -> "Container":
        """
        Register a transient service (new instance each time).

        Args:
            service_type: The service interface or type
            implementation: The concrete implementation type
            factory: Optional factory function

        Returns:
            Self for method chaining
        """
        return self.register(
            service_type,
            implementation=implementation,
            factory=factory,
            lifetime=Lifetime.TRANSIENT,
        )

    def register_scoped(
        self,
        service_type: Type[T],
        implementation: Optional[Type[T]] = None,
        factory: Optional[Callable[..., T]] = None,
    ) -> "Container":
        """
        Register a scoped service (single instance per scope).

        Args:
            service_type: The service interface or type
            implementation: The concrete implementation type
            factory: Optional factory function

        Returns:
            Self for method chaining
        """
        return self.register(
            service_type,
            implementation=implementation,
            factory=factory,
            lifetime=Lifetime.SCOPED,
        )

    def create_scope(self) -> ContainerScope:
        """
        Create a new service scope for scoped services.

        Returns:
            A new container scope
        """
        return ContainerScope(self)

    def get_service(self, service_type: Type[T]) -> T:
        """
        Get a service instance.

        Args:
            service_type: The type of service to retrieve

        Returns:
            An instance of the requested service

        Raises:
            ServiceResolutionException: If service cannot be resolved
        """
        if service_type not in self._descriptors:
            raise ServiceResolutionException(
                service_type, f"Service {service_type.__name__} is not registered"
            )

        # Get the last registered descriptor (allows overrides)
        descriptors = self._descriptors[service_type]
        if not descriptors:
            raise ServiceResolutionException(service_type)

        descriptor = descriptors[-1]

        # Return singleton instance if already created
        if descriptor.lifetime == Lifetime.SINGLETON:
            if service_type in self._singletons:
                return self._singletons[service_type]

        # Create or resolve instance
        try:
            instance = self._resolve_service(descriptor)

            # Cache singleton
            if descriptor.lifetime == Lifetime.SINGLETON:
                self._singletons[service_type] = instance

            return instance

        except ServiceResolutionException:
            raise
        except Exception as e:
            raise ServiceResolutionException(service_type, f"Error resolving service: {e!s}")

    def get_services(self, service_type: Type[T]) -> List[T]:
        """
        Get all service instances of a specific type.

        Args:
            service_type: The type of services to retrieve

        Returns:
            A list of service instances
        """
        if service_type not in self._descriptors:
            return []

        services = []
        for descriptor in self._descriptors[service_type]:
            try:
                instance = self._resolve_service(descriptor)
                services.append(instance)
            except ServiceResolutionException as e:
                self.logger.warning(f"Failed to resolve service: {e!s}")

        return services

    def _resolve_service(self, descriptor: ServiceDescriptor) -> Any:
        """
        Resolve a service based on its descriptor.

        Args:
            descriptor: The service descriptor

        Returns:
            A service instance

        Raises:
            ServiceResolutionException: If resolution fails
        """
        # Return pre-created instance if available
        if descriptor.instance is not None:
            return descriptor.instance

        # Use factory if provided
        if descriptor.factory is not None:
            return self._call_factory(descriptor.factory)

        # Resolve from implementation type
        implementation_type = descriptor.implementation_type
        if implementation_type is None:
            raise ServiceResolutionException(
                descriptor.service_type, "No factory or implementation provided"
            )

        # Handle scoped lifetime
        if descriptor.lifetime == Lifetime.SCOPED and self._current_scope:
            return self._current_scope.get_or_create(
                descriptor.service_type, lambda: self._create_instance(implementation_type)
            )

        # Create new instance
        return self._create_instance(implementation_type)

    def _create_instance(self, implementation_type: Type[T]) -> T:
        """
        Create an instance of a type, resolving its dependencies.

        Args:
            implementation_type: The type to instantiate

        Returns:
            An instance of the type

        Raises:
            ServiceResolutionException: If dependencies cannot be resolved
        """
        try:
            # Get constructor
            constructor = implementation_type.__init__

            # Get constructor parameters
            sig = inspect.signature(constructor)
            params = {}

            for param_name, param in sig.parameters.items():
                if param_name == "self":
                    continue

                # Skip *args and **kwargs
                if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
                    continue

                param_type = param.annotation

                if param_type == inspect.Parameter.empty:
                    # No type annotation, use parameter name to try to resolve
                    if param.default == inspect.Parameter.empty:
                        raise ServiceResolutionException(
                            implementation_type, f"Parameter {param_name} has no type annotation"
                        )
                    params[param_name] = param.default
                else:
                    # Try to resolve the dependency
                    try:
                        params[param_name] = self.get_service(param_type)
                    except ServiceResolutionException:
                        # If optional, use default
                        if param.default != inspect.Parameter.empty:
                            params[param_name] = param.default
                        else:
                            raise

            return implementation_type(**params)

        except ServiceResolutionException:
            raise
        except Exception as e:
            raise ServiceResolutionException(
                implementation_type, f"Failed to create instance: {e!s}"
            )

    def _call_factory(self, factory: Callable) -> Any:
        """
        Call a factory function, resolving its parameters.

        Args:
            factory: The factory function

        Returns:
            The factory result

        Raises:
            ServiceResolutionException: If dependencies cannot be resolved
        """
        try:
            sig = inspect.signature(factory)
            params = {}

            for param_name, param in sig.parameters.items():
                # Skip *args and **kwargs
                if param.kind in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
                    continue

                param_type = param.annotation

                if param_type == inspect.Parameter.empty:
                    if param.default == inspect.Parameter.empty:
                        raise ServiceResolutionException(
                            None, f"Factory parameter {param_name} has no type annotation"
                        )
                    params[param_name] = param.default
                else:
                    try:
                        params[param_name] = self.get_service(param_type)
                    except ServiceResolutionException:
                        if param.default != inspect.Parameter.empty:
                            params[param_name] = param.default
                        else:
                            raise

            return factory(**params)

        except ServiceResolutionException:
            raise
        except Exception as e:
            raise ServiceResolutionException(None, f"Factory invocation failed: {e!s}")

    def is_registered(self, service_type: Type) -> bool:
        """
        Check if a service type is registered.

        Args:
            service_type: The service type to check

        Returns:
            True if registered, False otherwise
        """
        return service_type in self._descriptors and len(self._descriptors[service_type]) > 0

    def unregister(self, service_type: Type) -> None:
        """
        Unregister all services of a specific type.

        Args:
            service_type: The service type to unregister
        """
        if service_type in self._descriptors:
            del self._descriptors[service_type]
        if service_type in self._singletons:
            del self._singletons[service_type]
        self.logger.debug(f"Unregistered service {service_type.__name__}")

    def clear(self) -> None:
        """Clear all registered services and singletons."""
        self._descriptors.clear()
        self._singletons.clear()
        self.logger.debug("Container cleared")

    def get_registered_services(self) -> Dict[str, int]:
        """
        Get information about registered services.

        Returns:
            Dictionary mapping service type names to count of registrations
        """
        return {
            service_type.__name__: len(descriptors)
            for service_type, descriptors in self._descriptors.items()
        }

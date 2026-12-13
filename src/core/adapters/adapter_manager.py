#!/usr/bin/env python3
"""
Adapter Manager
------------

This module provides a manager for adapters, which handles adapter registration,
discovery, and selection based on capabilities and other criteria.
"""

import importlib
import inspect
import logging
import os
import pkgutil
import threading
from collections.abc import Callable
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union

from src.core.adapters.base_adapter import (
    AdapterCapability,
    AdapterConfig,
    AdapterException,
    BaseAdapter,
)


# Configure logging
logger = logging.getLogger(__name__)


class AdapterManager:
    """
    Manager for adapters

    The adapter manager handles:
    - Adapter registration
    - Adapter discovery
    - Adapter selection based on capabilities
    - Adapter configuration
    - Adapter lifecycle management
    """

    def __init__(self, config_path: Optional[str] = None) -> None:
        """
        Initialize adapter manager

        Args:
            config_path: Path to adapter configuration file
        """
        # Adapter registry
        self._adapters: Dict[str, BaseAdapter] = {}
        self._adapter_classes: Dict[str, Type[BaseAdapter]] = {}

        # Lock for thread safety
        self._lock = threading.RLock()

        # Load configuration if provided
        self._config = {}
        if config_path and os.path.exists(config_path):
            self._load_config(config_path)

        # Discover adapters
        self._discover_adapters()

    def _load_config(self, config_path: str) -> None:
        """
        Load adapter configuration from file

        Args:
            config_path: Path to configuration file
        """
        try:
            import json

            with open(config_path, encoding="utf-8") as f:
                self._config = json.load(f)
            logger.info(f"Loaded adapter configuration from {config_path}")
        except Exception as e:
            logger.error(f"Failed to load adapter configuration: {e}")

    def _discover_adapters(self) -> None:
        """
        Discover adapter classes in the system

        This method scans for adapter classes in adapter modules
        and registers them with the manager.
        """
        # Import adapter packages
        adapter_packages = [
            "src.ports.binary_format",
            "src.ports.dynamic_analysis",
            "src.ports.decompiler",
        ]

        # Scan each package for adapter classes
        for package_name in adapter_packages:
            try:
                package = importlib.import_module(package_name)

                # Get all modules in the package
                for _, module_name, is_pkg in pkgutil.iter_modules(
                    package.__path__, package.__name__ + "."
                ):
                    if is_pkg:
                        continue

                    try:
                        # Import the module
                        module = importlib.import_module(module_name)

                        # Find adapter classes in the module
                        for name, obj in inspect.getmembers(module, inspect.isclass):
                            if (
                                issubclass(obj, BaseAdapter)
                                and obj.__module__ == module_name
                                and obj is not BaseAdapter
                                and "Base" not in name
                            ):
                                # Register adapter class
                                adapter_id = module_name.split(".")[-1].replace("_adapter", "")
                                self._adapter_classes[adapter_id] = obj
                                logger.debug(f"Discovered adapter class: {name} from {module_name}")

                    except Exception as e:
                        logger.debug(f"Failed to import module {module_name}: {e}")

            except Exception as e:
                logger.debug(f"Failed to import package {package_name}: {e}")

        logger.debug(f"Discovered {len(self._adapter_classes)} adapter classes")

    def register_adapter(self, adapter: BaseAdapter) -> None:
        """
        Register an adapter instance

        Args:
            adapter: Adapter instance to register
        """
        with self._lock:
            adapter_id = adapter.id
            self._adapters[adapter_id] = adapter
            logger.info(f"Registered adapter: {adapter.name} (ID: {adapter_id})")

    def register_adapter_class(self, adapter_id: str, adapter_class: Type[BaseAdapter]) -> None:
        """
        Register an adapter class

        Args:
            adapter_id: ID for the adapter class
            adapter_class: Adapter class to register
        """
        with self._lock:
            self._adapter_classes[adapter_id] = adapter_class
            logger.info(f"Registered adapter class: {adapter_class.__name__} (ID: {adapter_id})")

    def unregister_adapter(self, adapter_id: str) -> None:
        """
        Unregister an adapter instance

        Args:
            adapter_id: ID of adapter to unregister
        """
        with self._lock:
            if adapter_id in self._adapters:
                adapter = self._adapters.pop(adapter_id)
                adapter.cleanup()
                logger.info(f"Unregistered adapter: {adapter.name} (ID: {adapter_id})")

    def get_adapter(self, adapter_id: str) -> Optional[BaseAdapter]:
        """
        Get adapter by ID

        Args:
            adapter_id: ID of adapter to get

        Returns:
            Adapter instance or None if not found
        """
        return self._adapters.get(adapter_id)

    def get_adapters_by_capability(self, capability: AdapterCapability) -> List[BaseAdapter]:
        """
        Get adapters with a specific capability

        Args:
            capability: Capability to filter by

        Returns:
            List of adapters with the capability
        """
        return [
            adapter for adapter in self._adapters.values() if adapter.has_capability(capability)
        ]

    def create_adapter(
        self, adapter_type: str, config: Optional[Dict[str, Any]] = None
    ) -> Optional[BaseAdapter]:
        """
        Create and register an adapter instance

        Args:
            adapter_type: Type of adapter to create
            config: Adapter configuration

        Returns:
            Adapter instance or None if creation failed
        """
        with self._lock:
            # Check if adapter class is registered
            if adapter_type not in self._adapter_classes:
                logger.error(f"Adapter type not found: {adapter_type}")
                return None

            # Get adapter class
            adapter_class = self._adapter_classes[adapter_type]

            try:
                # Create adapter instance
                adapter = adapter_class(config)

                # Register adapter
                self.register_adapter(adapter)

                return adapter

            except Exception as e:
                logger.error(f"Failed to create adapter {adapter_type}: {e}")
                return None

    def get_available_adapter_types(self) -> List[str]:
        """
        Get available adapter types

        Returns:
            List of available adapter types
        """
        return list(self._adapter_classes.keys())

    def get_available_adapters(self) -> List[BaseAdapter]:
        """
        Get all available adapters

        Returns:
            List of all registered adapters
        """
        return list(self._adapters.values())

    def select_adapter(
        self,
        capability: AdapterCapability,
        binary_type: Optional[str] = None,
        preference: Optional[str] = None,
    ) -> Optional[BaseAdapter]:
        """
        Select an adapter based on capability and preferences

        Args:
            capability: Required capability
            binary_type: Binary type to analyze
            preference: Preferred adapter type

        Returns:
            Selected adapter or None if no suitable adapter found
        """
        # Get adapters with the capability
        candidates = self.get_adapters_by_capability(capability)

        if not candidates:
            logger.warning(f"No adapters found with capability {capability.name}")
            return None

        # Filter by binary type if specified
        if binary_type is not None:
            binary_type_candidates = []
            for adapter in candidates:
                if hasattr(adapter, "supports_type") and callable(adapter.supports_type):
                    if adapter.supports_type(binary_type):
                        binary_type_candidates.append(adapter)

            candidates = binary_type_candidates or candidates

        # Check preference if specified
        if preference is not None:
            for adapter in candidates:
                if adapter.name.lower() == preference.lower():
                    return adapter

        # Return first candidate
        return candidates[0] if candidates else None

    def cleanup(self) -> None:
        """
        Clean up all adapters

        This method cleans up all registered adapters and
        unregisters them.
        """
        with self._lock:
            # Create a copy of adapter IDs
            adapter_ids = list(self._adapters.keys())

            # Unregister all adapters
            for adapter_id in adapter_ids:
                self.unregister_adapter(adapter_id)

            logger.info("Cleaned up all adapters")


# Create singleton instance
adapter_manager = AdapterManager()

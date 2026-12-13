#!/usr/bin/env python3
"""
Adapter Factory Module
---------------------

This module provides factory functions for creating adapters.
It simplifies the creation and configuration of adapters
by providing a unified interface.
"""

import logging
import os
from typing import Any, Dict, Optional, Type, Union

from src.core.adapters.base_adapter import AdapterConfig, BaseAdapter


try:
    from src.adapters import AVAILABLE_ADAPTERS
    from src.adapters.dynamic_analysis.autogdb_adapter import AutoGDBAdapter
    from src.adapters.ghidra_adapter import GhidraAdapter, GhidraAdapterConfig
except ImportError:
    import warnings

    warnings.warn("src.adapters 已迁移到 src.ports，部分功能不可用", stacklevel=2)
    AVAILABLE_ADAPTERS = {}
    GhidraAdapter = None
    GhidraAdapterConfig = None
    AutoGDBAdapter = None

# Configure logging
logger = logging.getLogger(__name__)


def create_adapter(adapter_type: str, config: Optional[Dict[str, Any]] = None) -> BaseAdapter:
    """
    Create an adapter of the specified type with the given configuration.

    Args:
        adapter_type: Type of adapter to create
        config: Configuration for the adapter

    Returns:
        Configured adapter instance

    Raises:
        ValueError: If adapter_type is not recognized
    """
    # Default config if None
    config = config or {}

    # Check if adapter type is available
    if adapter_type not in AVAILABLE_ADAPTERS:
        raise ValueError(
            f"Unknown adapter type: {adapter_type}. Available types: {list(AVAILABLE_ADAPTERS.keys())}"
        )

    # Get adapter class
    adapter_class = AVAILABLE_ADAPTERS[adapter_type]

    # Create adapter
    logger.info(f"Creating adapter of type {adapter_type}")
    adapter = adapter_class(config)

    return adapter


def create_ghidra_adapter(
    ghidra_path: Optional[str] = None,
    script_dir: Optional[str] = None,
    temp_dir: Optional[str] = None,
    max_analysis_time: int = 3600,
    **kwargs: Any,
) -> GhidraAdapter:
    """
    Create a Ghidra adapter with the given configuration.

    Args:
        ghidra_path: Path to Ghidra installation
        script_dir: Directory for Ghidra scripts
        temp_dir: Directory for temporary files
        max_analysis_time: Maximum time for analysis in seconds
        **kwargs: Additional configuration options

    Returns:
        Configured GhidraAdapter instance
    """
    # Create config
    config = GhidraAdapterConfig(
        name=kwargs.get("name", "ghidra"),
        version=kwargs.get("version", "1.0.0"),
        description=kwargs.get("description", "Ghidra Static Analysis Adapter"),
        ghidra_path=ghidra_path,
        script_dir=script_dir,
        temp_dir=temp_dir or os.path.join(os.getcwd(), "temp", "ghidra"),
        max_analysis_time=max_analysis_time,
        cleanup_projects=kwargs.get("cleanup_projects", True),
        use_decompiler=kwargs.get("use_decompiler", True),
    )

    # Create adapter
    logger.info(f"Creating Ghidra adapter with config: {config}")
    adapter = GhidraAdapter(config)

    return adapter


def create_autogdb_adapter(
    gdb_path: Optional[str] = None, plugins_dir: Optional[str] = None, **kwargs: Any
) -> AutoGDBAdapter:
    """
    Create an AutoGDB adapter with the given configuration.

    Args:
        gdb_path: Path to GDB executable
        plugins_dir: Directory for AutoGDB plugins
        **kwargs: Additional configuration options

    Returns:
        Configured AutoGDBAdapter instance
    """
    # Create config
    config = {
        "gdb_path": gdb_path,
        "plugins_dir": plugins_dir,
        "name": kwargs.get("name", "autogdb"),
        "description": kwargs.get("description", "AutoGDB Dynamic Analysis Adapter"),
        **kwargs,
    }

    # Create adapter
    logger.info(f"Creating AutoGDB adapter with config: {config}")
    adapter = AutoGDBAdapter(config)

    return adapter

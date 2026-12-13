"""
Infrastructure Adapters Package
-------------------------------

This package contains infrastructure adapters for external services.
Adapters implement the Ports interfaces for external systems.
"""

import logging as _logging


_logger = _logging.getLogger(__name__)

AVAILABLE_ADAPTERS = {}

# Ghidra Adapter
try:
    from src.infrastructure.adapters.ghidra.ghidra_adapter import GhidraAdapter, GhidraAdapterConfig

    AVAILABLE_ADAPTERS["ghidra"] = GhidraAdapter
except Exception:
    _logger.debug("GhidraAdapter not available")

# AutoGDB Adapter
try:
    from src.ports.dynamic_analysis.autogdb_adapter import AutoGDBAdapter

    AVAILABLE_ADAPTERS["autogdb"] = AutoGDBAdapter
except Exception:
    _logger.debug("AutoGDBAdapter not available")

# Binary Format Adapters
try:
    from src.ports.binary_format.apk_adapter import APKAdapter

    AVAILABLE_ADAPTERS["apk"] = APKAdapter
except Exception:
    _logger.debug("APKAdapter not available")

try:
    from src.ports.binary_format.elf_adapter import ELFAdapter

    AVAILABLE_ADAPTERS["elf"] = ELFAdapter
except Exception:
    _logger.debug("ELFAdapter not available")

try:
    from src.ports.binary_format.pe_adapter import PEAdapter

    AVAILABLE_ADAPTERS["pe"] = PEAdapter
except Exception:
    _logger.debug("PEAdapter not available")

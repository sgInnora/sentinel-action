"""
Adapters Package
--------------

This package contains adapters for various analysis tools.
Adapters provide a unified interface for the analysis engine
to interact with different analysis tools.
"""

# Import adapters for direct access
# Hexagonal重构后adapters从src.adapters迁移到src.ports子目录
import logging as _logging


_logger = _logging.getLogger(__name__)

AVAILABLE_ADAPTERS = {}

try:
    from src.ports.decompiler.ghidra_adapter import GhidraAdapter as GhidraDecompilerAdapter

    AVAILABLE_ADAPTERS["ghidra_decompiler"] = GhidraDecompilerAdapter
except Exception:
    _logger.debug("GhidraDecompilerAdapter not available")

try:
    from src.ports.ghidra_adapter import GhidraAdapter, GhidraAdapterConfig

    AVAILABLE_ADAPTERS["ghidra"] = GhidraAdapter
except Exception:
    try:
        from src.ports.decompiler.ghidra_adapter import GhidraAdapter, GhidraAdapterConfig

        AVAILABLE_ADAPTERS["ghidra"] = GhidraAdapter
    except Exception:
        _logger.debug("GhidraAdapter not available")

try:
    from src.ports.dynamic_analysis.autogdb_adapter import AutoGDBAdapter

    AVAILABLE_ADAPTERS["autogdb"] = AutoGDBAdapter
except Exception:
    _logger.debug("AutoGDBAdapter not available")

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

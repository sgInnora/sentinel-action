"""
Binary Format Adapters Package
----------------------------

This package contains adapters for binary format analysis.
These adapters analyze binary files to extract static information.
"""

import logging as _logging


_logger = _logging.getLogger(__name__)

# 导出适配器（容错加载）
try:
    from .elf_adapter import ELFAdapter
except Exception:
    _logger.debug("ELFAdapter not available")
    ELFAdapter = None

try:
    from .pe_adapter import PEAdapter
except Exception:
    _logger.debug("PEAdapter not available")
    PEAdapter = None

try:
    from .apk_adapter import APKAdapter
except Exception:
    _logger.debug("APKAdapter not available")
    APKAdapter = None

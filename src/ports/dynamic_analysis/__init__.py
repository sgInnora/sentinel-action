"""
Dynamic Analysis Adapters Package
--------------------------------

This package contains adapters for dynamic analysis of binaries.
These adapters analyze binary files by executing them in a controlled
environment and monitoring their behavior.
"""

import logging as _logging


_logger = _logging.getLogger(__name__)

# Export adapters（容错加载）
try:
    from .autogdb_adapter import AutoGDBAdapter
except Exception:
    _logger.debug("AutoGDBAdapter not available (missing core dependencies)")
    AutoGDBAdapter = None

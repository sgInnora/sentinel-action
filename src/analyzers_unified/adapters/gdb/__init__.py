"""GDB adapter module for UnirePlatform.

This module provides GDB integration for the unified reverse engineering platform,
enabling dynamic analysis and debugging capabilities.
"""

from typing import Any

from .adapter import GdbAdapter, GdbError
from .utils import check_gdb_installed
from .wrapper import GdbCommandError, GdbWrapper, GdbWrapperError


__all__ = [
    "GdbAdapter",
    "GdbError",
    "check_gdb_installed",
    "GdbWrapper",
    "GdbWrapperError",
    "GdbCommandError",
]


# Add class method to check availability
def is_available() -> Any:
    """Check if GDB is available."""
    return check_gdb_installed()


# Add the availability check method to the adapter class
GdbAdapter.is_available = staticmethod(is_available)

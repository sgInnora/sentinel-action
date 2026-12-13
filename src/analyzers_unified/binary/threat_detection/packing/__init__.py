"""
Packing detection and automated unpacking module for the Rever-APK project.

This module provides detection for various packing techniques and
automated unpacking capabilities for known packers.
"""

from .unpacker import PackerType, Unpacker, UnpackingResult


__all__ = ["Unpacker", "PackerType", "UnpackingResult"]

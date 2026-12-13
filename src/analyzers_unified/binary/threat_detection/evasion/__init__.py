"""
Evasion technique detection module for the Rever-APK project.

This module provides detection for sandbox evasion and dynamic analysis evasion techniques
commonly used by malware and suspicious executables.
"""

from .evasion_detector import EvasionDetector, EvasionEvidence, EvasionType


__all__ = ["EvasionDetector", "EvasionType", "EvasionEvidence"]

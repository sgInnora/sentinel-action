"""
Unified Deobfuscation Engine
=============================
Consolidated from 3 separate modules:
- binary/threat_detection/obfuscation/ (pattern-based detection)
- infrastructure/ai_clients/llm_code/deobfuscator.py (AI-driven restoration)
- formats/ios/core/obfuscation_analyzer.py (iOS-specific, absorbed)
- plugins/deobfuscation/de4py_plugin.py (plugin stub, absorbed)

Includes:
- ObfuscationDetector: Pattern-based obfuscation detection
- CommercialPackerDetector: Lightweight regex-based APK packer detection
"""

from .detector import ObfuscationDetector, ObfuscationEvidence, ObfuscationType
from .engine import (
    CffRestorationResult,
    CFGBlock,
    StateAssignment,
    StateComparison,
    UnifiedDeobfuscationEngine,
)
from .packer_detector import CommercialPackerDetector, PackerDetectionResult, PackerType


__all__ = [
    "ObfuscationDetector",
    "ObfuscationType",
    "ObfuscationEvidence",
    "UnifiedDeobfuscationEngine",
    "CFGBlock",
    "CffRestorationResult",
    "StateAssignment",
    "StateComparison",
    "CommercialPackerDetector",
    "PackerType",
    "PackerDetectionResult",
]

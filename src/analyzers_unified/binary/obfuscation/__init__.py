"""
Binary obfuscation module
"""

from .advanced_obfuscator import (
    AdvancedObfuscator,
    AntiDebugger,
    AntiDebugTechnique,
    ControlFlowFlattener,
    DeadCodeInserter,
    ObfuscationConfig,
    ObfuscationType,
    OpaquePredicateGenerator,
    StringEncryptor,
    VirtualizationProtector,
    generate_anti_debug_code,
    obfuscate_binary,
)


__all__ = [
    "ObfuscationType",
    "AntiDebugTechnique",
    "ObfuscationConfig",
    "ControlFlowFlattener",
    "OpaquePredicateGenerator",
    "DeadCodeInserter",
    "StringEncryptor",
    "AntiDebugger",
    "VirtualizationProtector",
    "AdvancedObfuscator",
    "obfuscate_binary",
    "generate_anti_debug_code",
]

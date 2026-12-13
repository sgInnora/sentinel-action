"""
iOS分析器核心组件

提供iOS分析的核心功能组件，包括MASVS合规检查、反调试检测、
代码混淆分析、Swift分析等高级安全分析功能。

作者: Innora-Sentinel Team
日期: 2025-06-07
版本: 1.1.0 (2026-01-31更新: 添加Swift分析支持)
"""

from .anti_debug_analyzer import AntiDebugAnalyzer
from .crypto_analyzer import CryptoAnalyzer
from .masvs_analyzer import MASVSAnalyzer


# ObfuscationAnalyzer 已迁移到 analyzers_unified/deobfuscation/
try:
    from src.analyzers_unified.deobfuscation import ObfuscationDetector as ObfuscationAnalyzer
except ImportError:
    ObfuscationAnalyzer = None

# Swift分析组件 (v1.1.0新增)
from .swift_analyzer import (
    SWIFT_SECTIONS,
    SwiftAnalysisResult,
    SwiftAnalyzer,
    SwiftProtocolConformance,
    SwiftProtocolDescriptor,
    SwiftTypeDescriptor,
    SwiftTypeKind,
)
from .swift_demangler import (
    DemangleResult,
    SwiftDemangledSymbol,
    SwiftDemangler,
    SwiftSymbolKind,
    demangle,
    demangle_batch,
    get_demangler,
    is_swift_symbol,
)


__all__ = [
    # 原有组件
    "MASVSAnalyzer",
    "AntiDebugAnalyzer",
    "ObfuscationAnalyzer",
    "CryptoAnalyzer",
    # Swift分析组件
    "SwiftAnalyzer",
    "SwiftAnalysisResult",
    "SwiftTypeDescriptor",
    "SwiftProtocolDescriptor",
    "SwiftProtocolConformance",
    "SwiftTypeKind",
    "SWIFT_SECTIONS",
    # Swift符号还原组件
    "SwiftDemangler",
    "SwiftDemangledSymbol",
    "SwiftSymbolKind",
    "DemangleResult",
    "demangle",
    "demangle_batch",
    "is_swift_symbol",
    "get_demangler",
]

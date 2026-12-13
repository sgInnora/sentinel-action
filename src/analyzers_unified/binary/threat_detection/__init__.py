#!/usr/bin/env python3

"""
高级威胁检测模块

此模块提供对二进制文件的高级威胁检测能力，包括规则引擎、YARA规则集成、
内存分析、行为分析、和机器学习检测等功能。模块与动态分析和API跟踪系统
集成，提供全面的威胁检测能力。

作者: Claude
日期: 2025-04-12
"""

import logging


# 设置日志
logger = logging.getLogger("binary_analysis.threat_detection")

# 尝试导入可选依赖
try:
    import yara

    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False

try:
    import numpy as np
    import sklearn

    ML_AVAILABLE = True
except ImportError:
    ML_AVAILABLE = False

# 导出公共接口
# 导出分析器接口
from .analyzer_interface import BinaryFormat, ThreatAnalysisResult, ThreatAnalyzer, ThreatIndicator
from .rule_engine import Rule, RuleEngine, RuleMatch, RuleType

# 导出格式特定规则模块
from .rules import (
    ELFRule,
    MachORule,
    PERule,
    get_all_rules,
    get_elf_rules,
    get_macho_rules,
    get_pe_rules,
    get_rule_count,
)
from .threat_detector import (
    Threat,
    ThreatDetectionResult,
    ThreatDetector,
    ThreatSeverity,
    ThreatType,
)

# 导出扩展的威胁类型和MITRE映射
from .threat_types import THREAT_TYPE_TO_MITRE, get_mitre_mapping


# 导出反分析检测模块
try:
    from .anti_analysis.anti_debug_detector import (
        AntiAnalysisEvidence,
        AntiDebugDetector,
        AntiDebugType,
        AntiVMType,
    )

    ANTI_DEBUG_AVAILABLE = True
except ImportError:
    ANTI_DEBUG_AVAILABLE = False

# 导出沙箱逃逸检测模块
try:
    from .evasion.evasion_detector import EvasionDetector, EvasionEvidence, EvasionType

    EVASION_AVAILABLE = True
except ImportError:
    EVASION_AVAILABLE = False

# 导出代码混淆检测模块 (已迁移到 analyzers_unified/deobfuscation/)
try:
    from src.analyzers_unified.deobfuscation.detector import (
        ObfuscationDetector,
        ObfuscationEvidence,
        ObfuscationType,
    )

    OBFUSCATION_AVAILABLE = True
except ImportError:
    OBFUSCATION_AVAILABLE = False

if YARA_AVAILABLE:
    from .yara_rules_manager import YaraMatch, YaraRulesManager

from .behavior_analyzer import BehaviorAnalyzer, BehaviorContext, BehaviorPattern, BehaviorTrigger
from .memory_analyzer import MemoryAnalyzer, MemoryPattern, MemoryRegion, MemoryScanResult


if ML_AVAILABLE:
    try:
        from .ml_detector import FeatureExtractor, MLDetector, MLModel, PredictionResult
    except ImportError:
        ML_AVAILABLE = False

# 模块信息
__all__ = [
    "ThreatDetector",
    "ThreatDetectionResult",
    "Threat",
    "ThreatType",
    "ThreatSeverity",
    "THREAT_TYPE_TO_MITRE",
    "get_mitre_mapping",
    # 分析器接口
    "ThreatAnalyzer",
    "ThreatIndicator",
    "ThreatAnalysisResult",
    "BinaryFormat",
    # 规则引擎
    "Rule",
    "RuleType",
    "RuleEngine",
    "RuleMatch",
    # 内存/行为分析
    "MemoryAnalyzer",
    "MemoryPattern",
    "MemoryRegion",
    "MemoryScanResult",
    "BehaviorAnalyzer",
    "BehaviorPattern",
    "BehaviorTrigger",
    "BehaviorContext",
    # 格式特定规则
    "get_all_rules",
    "get_rule_count",
    "PERule",
    "ELFRule",
    "MachORule",
    "get_pe_rules",
    "get_elf_rules",
    "get_macho_rules",
]

if ANTI_DEBUG_AVAILABLE:
    __all__.extend(["AntiDebugDetector", "AntiDebugType", "AntiVMType", "AntiAnalysisEvidence"])

if EVASION_AVAILABLE:
    __all__.extend(["EvasionDetector", "EvasionType", "EvasionEvidence"])

if OBFUSCATION_AVAILABLE:
    __all__.extend(["ObfuscationDetector", "ObfuscationType", "ObfuscationEvidence"])

if YARA_AVAILABLE:
    __all__.extend(["YaraRulesManager", "YaraMatch"])

if ML_AVAILABLE:
    __all__.extend(["MLDetector", "MLModel", "FeatureExtractor", "PredictionResult"])

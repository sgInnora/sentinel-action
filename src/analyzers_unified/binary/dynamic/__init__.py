#!/usr/bin/env python3

"""
动态二进制分析模块

此模块提供二进制文件的动态分析功能，包括执行跟踪、内存分析、API监控等。
它利用模拟执行、符号执行等技术，提供比静态分析更丰富的运行时行为分析。

作者: Claude
日期: 2025-04-12
"""

from .dynamic_analyzer_base import (
    ApiCall,
    ControlFlow,
    DynamicAnalysisContext,
    DynamicAnalysisResult,
    DynamicAnalyzer,
    ExecutionMode,
    ExecutionState,
    ExecutionTrace,
    Instruction,
    MemoryAccess,
    RegisterAccess,
    dynamic_analyzer_registry,
)

# 导入具体的分析器实现
from .unicorn_analyzer import UnicornAnalyzer, UnicornContext


# 尝试导入符号执行分析器
try:
    from .symbolic_analyzer import ExplorationStrategy, SymbolicAnalyzer, SymbolicContext

    SYMBOLIC_AVAILABLE = True
except ImportError:
    SYMBOLIC_AVAILABLE = False

# 尝试导入库加载和API追踪模块
try:
    from .api_tracer import ApiCategory, ApiTracer, ApiTracerContext, ApiTraceSession, RiskLevel
    from .library_loader import APIHookType, DynamicLinker, Library, LibraryManager

    API_TRACER_AVAILABLE = True
except ImportError:
    API_TRACER_AVAILABLE = False

__all__ = [
    "ExecutionState",
    "ExecutionMode",
    "MemoryAccess",
    "RegisterAccess",
    "ApiCall",
    "Instruction",
    "ControlFlow",
    "ExecutionTrace",
    "DynamicAnalysisContext",
    "DynamicAnalysisResult",
    "DynamicAnalyzer",
    "dynamic_analyzer_registry",
    "UnicornContext",
    "UnicornAnalyzer",
]

# 添加符号执行相关的导出
if SYMBOLIC_AVAILABLE:
    __all__.extend(
        ["SymbolicContext", "SymbolicAnalyzer", "ExplorationStrategy", "SYMBOLIC_AVAILABLE"]
    )
else:
    __all__.append("SYMBOLIC_AVAILABLE")

# 添加API追踪相关的导出
if API_TRACER_AVAILABLE:
    __all__.extend(
        [
            "LibraryManager",
            "DynamicLinker",
            "APIHookType",
            "Library",
            "ApiTracer",
            "ApiTracerContext",
            "ApiTraceSession",
            "ApiCategory",
            "RiskLevel",
            "API_TRACER_AVAILABLE",
        ]
    )
else:
    __all__.append("API_TRACER_AVAILABLE")

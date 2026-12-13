"""
Ghidra原生集成模块
==================

提供Ghidra二进制分析工具的原生Python集成，无需外部GUI依赖。

主要组件:
- GhidraNativeManager: Ghidra进程管理器
- GhidraScriptGenerator: 动态脚本生成器
- GhidraResultParser: 结果解析器
- NativeGhidraAnalyzer: 统一分析器接口

使用示例:
```python
from src.analyzers_unified.core.ghidra_native import NativeGhidraAnalyzer

analyzer = NativeGhidraAnalyzer()
await analyzer.initialize()

result = await analyzer.analyze(
    "/path/to/binary",
    {
        "analysis_type": "comprehensive",
        "include_functions": True,
        "include_strings": True,
        "include_vulnerabilities": True,
    },
)
```
"""

from .ghidra_manager import GhidraNativeManager
from .native_ghidra_analyzer import NativeGhidraAnalyzer
from .result_parser import GhidraResultParser
from .script_generator import GhidraScriptGenerator


__all__ = [
    "GhidraNativeManager",
    "GhidraScriptGenerator",
    "GhidraResultParser",
    "NativeGhidraAnalyzer",
]

__version__ = "0.3.8-beta"
__author__ = "Innora-Sentinel Team"

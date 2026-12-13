"""
GDB增强模块
===========

提供GDB调试工具的增强功能，包括AI辅助调试、智能断点管理和高级内存分析。

主要组件:
- EnhancedGDBManager: 增强GDB管理器
- IntelligentBreakpointManager: 智能断点管理器
- AdvancedMemoryAnalyzer: 高级内存分析器
- AIDebuggingAssistant: AI调试助手
- DebuggingStrategies: 调试策略引擎

使用示例:
```python
from src.analyzers_unified.core.gdb_enhanced import EnhancedGDBManager

manager = EnhancedGDBManager()
await manager.initialize()

# 智能断点设置
await manager.set_smart_breakpoints("/path/to/binary", ["buffer_overflow"])

# AI增强崩溃分析
crash_analysis = await manager.analyze_crash_with_ai(crash_context)

# 高级内存分析
memory_patterns = await manager.analyze_heap_patterns(process_id)
```
"""

from .ai_assistant import AIDebuggingAssistant
from .breakpoint_manager import IntelligentBreakpointManager
from .debugging_strategies import DebuggingStrategies
from .gdb_manager import EnhancedGDBManager
from .memory_analyzer import AdvancedMemoryAnalyzer


__all__ = [
    "EnhancedGDBManager",
    "IntelligentBreakpointManager",
    "AdvancedMemoryAnalyzer",
    "AIDebuggingAssistant",
    "DebuggingStrategies",
]

__version__ = "0.3.8-beta"
__author__ = "Innora-Sentinel Team"

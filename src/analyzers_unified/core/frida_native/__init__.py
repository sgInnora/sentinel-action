"""
Frida原生集成模块
================

提供Frida动态分析功能的完整原生Python集成，替换subprocess调用方式。

主要组件:
- FridaNativeManager: Frida会话管理和设备连接
- RealtimeDataCollector: 实时数据收集和处理
- BehaviorPatternAnalyzer: 行为模式分析和风险评估
- HookScriptGenerator: Hook脚本动态生成
- RealtimeMonitor: 实时监控和事件处理

功能特性:
- 实时动态监控和数据收集
- AI增强的行为分析
- 多设备并发支持
- 自动化Hook脚本生成
- 高级安全分析和检测
"""

from .behavior_analyzer import BehaviorPatternAnalyzer
from .data_collector import RealtimeDataCollector
from .frida_manager import FridaNativeManager
from .hook_generator import HookScriptGenerator
from .realtime_monitor import RealtimeMonitor


__all__ = [
    "FridaNativeManager",
    "RealtimeDataCollector",
    "BehaviorPatternAnalyzer",
    "HookScriptGenerator",
    "RealtimeMonitor",
]

__version__ = "0.3.8-beta"
__author__ = "Innora-Sentinel Team"

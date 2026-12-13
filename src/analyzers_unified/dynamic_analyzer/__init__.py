"""
MobSF-style Dynamic Analyzer Components
======================================
Organized by platform with real-time monitoring capabilities.
"""

# 避免导入循环和缺失模块错误
# 在使用时直接导入所需的模块

__all__ = [
    # Android Dynamic components
    "FridaManager",
    "BehaviorAnalyzer",
    "APIMonitor",
    # Common components
    "BaseDynamicAnalyzer",
    "HookManager",
    # Hook Knowledge Base
    "HookKnowledgeBase",
    "HookTemplate",
    "HookSelection",
]

"""
Innora-Sentinel - 增强型二进制安全分析框架
"""

import os
from typing import Any


# 设置项目根目录
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Phase 18: 全部改为延迟导入, 避免import src时加载chromadb/VectorStore等重型模块
_LAZY_IMPORTS = {
    "system": ("src.core.system", "system"),
    "BaseAdapter": ("src.core.adapters.base_adapter", "BaseAdapter"),
    "BinaryFormatAdapter": ("src.core.adapters.specialized_adapters", "BinaryFormatAdapter"),
    "DynamicAnalysisAdapter": ("src.core.adapters.specialized_adapters", "DynamicAnalysisAdapter"),
    "DecompilerAdapter": ("src.core.adapters.specialized_adapters", "DecompilerAdapter"),
    "ResourceManager": ("src.utils.resource_manager", "ResourceManager"),
    "create_ai_service": ("src.infrastructure.ai_clients.services.factory", "create_ai_service"),
    "VectorStore": ("src.knowledge.vector_db.vector_store", "VectorStore"),
}


def __getattr__(name: str) -> Any:
    if name in _LAZY_IMPORTS:
        module_path, attr_name = _LAZY_IMPORTS[name]
        import importlib

        try:
            mod = importlib.import_module(module_path)
            return getattr(mod, attr_name)
        except ImportError:
            return None
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

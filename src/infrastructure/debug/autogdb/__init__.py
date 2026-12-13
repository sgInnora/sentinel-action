"""
AutoGDB 模块

提供AI驱动的GDB调试和分析功能，集成于Innora-Sentinel项目中。
该模块实现了高级进程管理、资源锁定、异步分析等功能。

更新 (2025-04-06):
- 新增高级进程管理支持
- 增强异常处理系统
- 集成AsyncResourceManager
- 优化资源管理和清理机制
- 实现AutoGDB专用异步资源锁
"""

# 导入异步资源管理功能
from .async_resource_manager import (
    AutoGDBAsyncResourceLock,
    AutoGDBResourceType,
    autogdb_resource_lock,
)
from .exceptions import (
    AIAnalysisException,
    AndroidException,
    AutoGDBBaseException,
    ConnectionException,
    DataProcessingException,
    EnvironmentException,
    ProcessException,
    ResourceException,
    TimeoutException,
)
from .logging import Logger
from .models import AutoGDB

# 导入进程管理功能
from .process_manager import (
    AutoGDBProcessManager,
    AutoGDBProcessType,
    GDBProcessConfig,
    autogdb_process_manager,
)


# 导入核心AsyncResourceManager中的类型，以便用户使用
try:
    from src.core.binary_analysis.async_resource_manager import AcquisitionPriority, LockMode
except ImportError:
    pass  # src.core.binary_analysis removed — silent fallback
    LockMode = None
    AcquisitionPriority = None

__version__ = "0.3.8-beta"

__all__ = [
    # 异常类
    "AutoGDBBaseException",
    "EnvironmentException",
    "ConnectionException",
    "ProcessException",
    "DataProcessingException",
    "AndroidException",
    "AIAnalysisException",
    "TimeoutException",
    "ResourceException",
    # 进程管理
    "autogdb_process_manager",
    "AutoGDBProcessManager",
    "GDBProcessConfig",
    "AutoGDBProcessType",
    # 异步资源管理
    "autogdb_resource_lock",
    "AutoGDBAsyncResourceLock",
    "AutoGDBResourceType",
    "LockMode",
    "AcquisitionPriority",
]

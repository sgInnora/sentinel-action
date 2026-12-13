#!/usr/bin/env python3
"""
Qwen-Agent多智能体系统
--------------------

基于Qwen-Agent框架的专业安全分析多智能体系统，提供APK分析、二进制分析等专业能力。

主要组件:
- 配置管理: config.py
- 智能体管理: manager.py
- 专业智能体: agents/
- 协作调度: coordinator.py
- 集成接口: integration.py

作者: Claude
日期: 2025-05-29
"""

from typing import Any

from .agents.apk_analyzer_agent import APKAnalysisResult, APKAnalyzerAgent, apk_analyzer_agent
from .agents.binary_analyzer_agent import (
    BinaryAnalysisResult,
    BinaryAnalyzerAgent,
    binary_analyzer_agent,
)
from .config import (
    QwenAgentConfig,
    QwenAgentType,
    QwenModelConfig,
    QwenMultiAgentConfig,
    qwen_config_manager,
)
from .coordinator import (
    CoordinationResult,
    CoordinationStrategy,
    MultiAgentTask,
    QwenAgentCoordinator,
    TaskPriority,
    qwen_agent_coordinator,
)
from .integration import (
    AnalysisIntegrationMode,
    IntegrationConfig,
    QwenAgentIntegration,
    batch_enhance_analysis,
    enhance_apk_analysis,
    enhance_binary_analysis,
    qwen_integration,
)
from .manager import AnalysisTask, QwenMultiAgentManager, TaskResult, qwen_multi_agent_manager


__version__ = "0.3.8-beta"

__all__ = [
    # 配置类
    "QwenAgentConfig",
    "QwenMultiAgentConfig",
    "QwenAgentType",
    "QwenModelConfig",
    "qwen_config_manager",
    # 管理类
    "QwenMultiAgentManager",
    "AnalysisTask",
    "TaskResult",
    "qwen_multi_agent_manager",
    # 协调类
    "QwenAgentCoordinator",
    "MultiAgentTask",
    "CoordinationResult",
    "CoordinationStrategy",
    "TaskPriority",
    "qwen_agent_coordinator",
    # 集成类
    "QwenAgentIntegration",
    "AnalysisIntegrationMode",
    "IntegrationConfig",
    "qwen_integration",
    "enhance_apk_analysis",
    "enhance_binary_analysis",
    "batch_enhance_analysis",
    # 专业智能体
    "APKAnalyzerAgent",
    "APKAnalysisResult",
    "apk_analyzer_agent",
    "BinaryAnalyzerAgent",
    "BinaryAnalysisResult",
    "binary_analyzer_agent",
]


def get_system_info() -> Any:
    """获取系统信息"""
    return {
        "version": __version__,
        "description": "Qwen-Agent多智能体安全分析系统",
        "components": {
            "配置管理": "qwen_config_manager",
            "智能体管理": "qwen_multi_agent_manager",
            "协作调度": "qwen_agent_coordinator",
            "集成接口": "qwen_integration",
            "APK分析": "apk_analyzer_agent",
            "二进制分析": "binary_analyzer_agent",
        },
        "capabilities": [
            "APK安全分析",
            "二进制文件分析",
            "多智能体协作",
            "AI增强分析",
            "任务智能调度",
            "结果质量控制",
        ],
    }


def initialize_system(api_key: str = None, config_file: str = None) -> bool:
    """
    初始化Qwen-Agent系统

    Args:
        api_key: API密钥
        config_file: 配置文件路径
    """
    import logging
    import os

    logger = logging.getLogger(__name__)

    try:
        # 设置API密钥
        if api_key:
            os.environ["DASHSCOPE_API_KEY"] = api_key

        # 加载配置
        if config_file:
            qwen_config_manager.load_from_file(config_file)

        # 验证配置
        errors = qwen_config_manager.validate_config()
        if errors:
            logger.warning(f"配置验证警告: {errors}")

        logger.info("Qwen-Agent系统初始化完成")
        return True

    except Exception as e:
        logger.error(f"Qwen-Agent系统初始化失败: {e}")
        return False

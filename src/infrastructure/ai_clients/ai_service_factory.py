#!/usr/bin/env python3
"""
AI服务工厂模块

此模块提供了创建各种AI服务实例的工厂方法，支持多种AI引擎后端。
"""

import importlib
import json
import logging
import os
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Type, Union


logger = logging.getLogger(__name__)


class AIServiceFactory:
    """AI服务工厂，负责创建和管理AI服务实例"""

    # 已注册的服务类型
    _service_types = {}

    @classmethod
    def register_service(cls, service_type: str, service_class: Type) -> None:
        """注册AI服务类型

        Args:
            service_type: 服务类型名称
            service_class: 服务类
        """
        cls._service_types[service_type] = service_class
        logger.debug(f"注册AI服务类型: {service_type}")

    @classmethod
    def create_service(cls, service_type: str, **kwargs: Any) -> Any:
        """创建AI服务实例

        Args:
            service_type: 服务类型，如 'openai', 'azure', 'anthropic'
            **kwargs: 服务配置参数

        Returns:
            AI服务实例

        Raises:
            ValueError: 如果服务类型未注册
        """
        if service_type not in cls._service_types:
            raise ValueError(f"未注册的AI服务类型: {service_type}")

        service_class = cls._service_types[service_type]
        return service_class(**kwargs)

    @classmethod
    def list_available_services(cls) -> List[str]:
        """获取可用的AI服务类型

        Returns:
            可用的服务类型列表
        """
        return list(cls._service_types.keys())

    @classmethod
    def from_config(cls, config: Dict[str, Any]) -> Any:
        """从配置创建AI服务实例

        Args:
            config: 包含服务类型和配置参数的字典

        Returns:
            AI服务实例

        Raises:
            ValueError: 如果配置中没有指定服务类型
        """
        service_type = config.get("type")
        if not service_type:
            raise ValueError("配置中未指定AI服务类型")

        # 提取其他配置参数
        service_config = {k: v for k, v in config.items() if k != "type"}

        return cls.create_service(service_type, **service_config)

    @classmethod
    def create_default_service(cls, env_prefix: str = "AI_") -> Any:
        """从环境变量创建默认AI服务实例

        Args:
            env_prefix: 环境变量前缀

        Returns:
            AI服务实例或None（如果无法创建）
        """
        try:
            # 尝试从环境变量获取服务类型
            service_type = os.environ.get(f"{env_prefix}SERVICE_TYPE")
            if not service_type:
                # 尝试检测常见API密钥以推断服务类型
                if os.environ.get("OPENAI_API_KEY"):
                    service_type = "openai"
                elif os.environ.get("ANTHROPIC_API_KEY"):
                    service_type = "anthropic"
                elif os.environ.get("AZURE_OPENAI_API_KEY"):
                    service_type = "azure"
                else:
                    logger.warning("无法从环境变量推断AI服务类型")
                    return None

            # 收集配置参数
            config = {}

            # 添加公共参数
            config["api_key"] = os.environ.get(f"{env_prefix}API_KEY")
            if not config["api_key"]:
                # 尝试获取特定服务的API密钥
                specific_key = os.environ.get(f"{service_type.upper()}_API_KEY")
                if specific_key:
                    config["api_key"] = specific_key
                else:
                    logger.warning(f"未找到{service_type}的API密钥")
                    return None

            # 添加其他可能的配置参数
            for env_var, env_value in os.environ.items():
                if (
                    env_var.startswith(f"{env_prefix}")
                    and env_var != f"{env_prefix}API_KEY"
                    and env_var != f"{env_prefix}SERVICE_TYPE"
                ):
                    # 转换参数名称（例如AI_MODEL变为model）
                    param_name = env_var[len(env_prefix) :].lower()
                    config[param_name] = env_value

            # 创建并返回服务实例
            return cls.create_service(service_type, **config)
        except Exception as e:
            logger.error(f"创建默认AI服务时出错: {e}")
            return None

    @classmethod
    def auto_discover_services(cls) -> None:
        """自动发现和注册AI服务类

        此方法搜索ai_service目录下的所有模块，查找并注册AI服务类
        """
        try:
            # 当前模块路径
            current_dir = os.path.dirname(os.path.abspath(__file__))

            # 遍历当前目录中的所有Python文件
            for filename in os.listdir(current_dir):
                if (
                    filename.endswith(".py")
                    and filename != "__init__.py"
                    and filename != os.path.basename(__file__)
                ):
                    module_name = filename[:-3]  # 去掉.py后缀

                    try:
                        # 导入模块
                        # Fix: Changed src.ai_service to src.ai to match current project structure
                        module = importlib.import_module(f"src.ai.{module_name}")

                        # 查找模块中的AI服务类
                        for name in dir(module):
                            obj = getattr(module, name)

                            # 检查是否是类且是否有必要的方法
                            if (
                                isinstance(obj, type)
                                and hasattr(obj, "generate_response")
                                and name.endswith("Service")
                            ):
                                # 从类名中提取服务类型（例如OpenAIService -> openai）
                                service_type = name[:-7].lower()  # 去掉Service后缀

                                # 注册服务
                                cls.register_service(service_type, obj)
                                logger.debug(f"自动发现AI服务: {service_type} ({name})")
                    except Exception as e:
                        logger.warning(f"加载模块{module_name}时出错: {e}")
        except Exception as e:
            logger.error(f"自动发现AI服务时出错: {e}")


# 自动发现并注册服务
AIServiceFactory.auto_discover_services()

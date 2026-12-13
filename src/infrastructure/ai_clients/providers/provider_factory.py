"""
AI提供商工厂模块
------------

提供AI提供商的工厂函数，用于创建和管理不同的提供商实例。
"""

import logging
import os
from typing import Any, Dict, Optional, Type

from .base_provider import AIProvider
from .openai_provider import OpenAIProvider


# 尝试导入其他提供商（如果可用）
try:
    from .anthropic_provider import AnthropicProvider

    ANTHROPIC_AVAILABLE = True
except ImportError:
    ANTHROPIC_AVAILABLE = False

try:
    from .azure_provider import AzureOpenAIProvider

    AZURE_AVAILABLE = True
except ImportError:
    AZURE_AVAILABLE = False

try:
    from .local_provider import LocalProvider

    LOCAL_AVAILABLE = True
except ImportError:
    LOCAL_AVAILABLE = False

# 配置日志
logger = logging.getLogger(__name__)

# 提供商类型映射
PROVIDER_TYPES = {
    "openai": OpenAIProvider,
}

# 添加可选提供商
if ANTHROPIC_AVAILABLE:
    PROVIDER_TYPES["anthropic"] = AnthropicProvider

if AZURE_AVAILABLE:
    PROVIDER_TYPES["azure"] = AzureOpenAIProvider

if LOCAL_AVAILABLE:
    PROVIDER_TYPES["local"] = LocalProvider

# 提供商实例缓存
_provider_instances: Dict[str, AIProvider] = {}


def get_provider(
    provider_type: str = "openai",
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    **kwargs: Any,
) -> AIProvider:
    """
    获取AI提供商实例

    Args:
        provider_type: 提供商类型 ('openai', 'anthropic', 'azure', 'local')
        api_key: API密钥
        base_url: 自定义API基础URL
        **kwargs: 额外参数

    Returns:
        AI提供商实例

    Raises:
        ValueError: 如果提供商类型不支持
    """
    provider_type = provider_type.lower()

    # 检查提供商类型是否支持
    if provider_type not in PROVIDER_TYPES:
        supported_types = ", ".join(PROVIDER_TYPES.keys())
        raise ValueError(f"不支持的提供商类型: {provider_type}，支持的类型: {supported_types}")

    # 检查缓存中是否有实例
    cache_key = f"{provider_type}:{api_key}:{base_url}"
    if cache_key in _provider_instances:
        return _provider_instances[cache_key]

    # 创建新实例
    provider_class = PROVIDER_TYPES[provider_type]

    try:
        provider = provider_class(api_key=api_key, base_url=base_url, **kwargs)
        _provider_instances[cache_key] = provider
        return provider
    except Exception as e:
        logger.error(f"创建提供商实例失败: {e}")
        raise RuntimeError(f"创建提供商实例失败: {e}")


def register_provider(name: str, provider_class: Type[AIProvider]) -> None:
    """
    注册新的提供商类型

    Args:
        name: 提供商名称
        provider_class: 提供商类
    """
    global PROVIDER_TYPES
    PROVIDER_TYPES[name.lower()] = provider_class
    logger.info(f"已注册提供商类型: {name}")


def clear_provider_cache() -> None:
    """清除提供商实例缓存"""
    global _provider_instances
    _provider_instances.clear()
    logger.info("已清除提供商实例缓存")

"""
AI提供者管理模块
--------------

管理不同的AI提供者和模型选择逻辑。
"""

import logging
import os
from typing import Any, Dict, List, Optional

from .base import AIMessage, AIMessageRole, AIRequestConfig, AIResponse, BaseProvider


# 配置日志
logger = logging.getLogger(__name__)

# 全局提供者实例
_providers: Dict[str, BaseProvider] = {}


def register_provider(name: str, provider: BaseProvider) -> None:
    """
    注册AI提供者

    Args:
        name: 提供者名称
        provider: 提供者实例
    """
    global _providers
    _providers[name] = provider
    logger.info(f"注册AI提供者: {name}")


def get_provider(name: str) -> BaseProvider:
    """
    获取AI提供者

    Args:
        name: 提供者名称

    Returns:
        提供者实例

    Raises:
        ValueError: 如果提供者不存在
    """
    global _providers

    # 按需初始化提供者
    if name not in _providers:
        _init_provider(name)

    if name not in _providers:
        raise ValueError(f"未知的AI提供者: {name}")

    return _providers[name]


def list_providers() -> List[str]:
    """
    获取所有已注册的提供者列表

    Returns:
        提供者名称列表
    """
    return list(_providers.keys())


def _init_provider(name: str) -> None:
    """
    按需初始化提供者

    Args:
        name: 提供者名称
    """
    if name == "openai":
        try:
            from .openai import OpenAIProvider

            api_key = os.getenv("OPENAI_API_KEY")
            base_url = os.getenv("OPENAI_BASE_URL")

            provider = OpenAIProvider(api_key=api_key, base_url=base_url)
            register_provider("openai", provider)

        except ImportError as e:
            logger.warning(f"无法初始化OpenAI提供者: {e}")

    elif name == "ollama":
        try:
            from .ollama import OllamaProvider

            base_url = os.getenv("OLLAMA_URL")

            provider = OllamaProvider(base_url=base_url)
            register_provider("ollama", provider)

        except ImportError as e:
            logger.warning(f"无法初始化Ollama提供者: {e}")

    elif name == "anthropic":
        try:
            from .anthropic import AnthropicProvider

            api_key = os.getenv("ANTHROPIC_API_KEY")

            provider = AnthropicProvider(api_key=api_key)
            register_provider("anthropic", provider)

        except ImportError as e:
            logger.warning(f"无法初始化Anthropic提供者: {e}")

    else:
        logger.warning(f"未知的AI提供者: {name}")


# 导出模块
__all__ = [
    "BaseProvider",
    "AIRequestConfig",
    "AIResponse",
    "AIMessage",
    "AIMessageRole",
    "register_provider",
    "get_provider",
    "list_providers",
]

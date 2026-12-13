"""
AI提供者基础接口
--------------

定义与AI服务交互的通用接口。
"""

import enum
from abc import ABC, abstractmethod
from collections.abc import AsyncGenerator
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union


class AIMessageRole(enum.Enum):
    """AI消息角色"""

    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"


@dataclass
class AIMessage:
    """AI消息"""

    role: AIMessageRole
    content: str


@dataclass
class AIRequestConfig:
    """AI请求配置"""

    temperature: float = 0.7
    """温度参数，控制采样随机性"""

    max_tokens: int = 4096
    """最大生成标记数"""

    top_p: float = 1.0
    """核采样阈值"""

    top_k: int = 40
    """top-k采样范围"""

    presence_penalty: float = 0.0
    """存在惩罚因子"""

    frequency_penalty: float = 0.0
    """频率惩罚因子"""

    stop: List[str] = field(default_factory=list)
    """停止序列"""

    timeout: float = 120.0
    """请求超时时间（秒）"""


@dataclass
class AIResponse:
    """AI响应"""

    content: str
    """响应内容"""

    model: str
    """使用的模型名称"""

    provider: str
    """提供者名称"""

    usage: Dict[str, Any] = field(default_factory=dict)
    """使用量统计"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """元数据"""


class BaseProvider(ABC):
    """AI提供者基础接口"""

    @abstractmethod
    def format_prompt(self, system_prompt: str, user_prompt: str) -> List[AIMessage]:
        """
        格式化提示词

        Args:
            system_prompt: 系统提示词
            user_prompt: 用户提示词

        Returns:
            格式化的消息列表
        """
        pass

    @abstractmethod
    def chat(
        self, messages: List[AIMessage], model: str, config: Optional[AIRequestConfig] = None
    ) -> AIResponse:
        """
        聊天生成

        Args:
            messages: 聊天消息列表
            model: 要使用的模型名称
            config: 请求配置

        Returns:
            AI响应结果
        """
        pass

    @abstractmethod
    async def chat_stream(
        self, messages: List[AIMessage], model: str, config: Optional[AIRequestConfig] = None
    ) -> AsyncGenerator[AIResponse]:
        """
        流式聊天生成

        Args:
            messages: 聊天消息列表
            model: 要使用的模型名称
            config: 请求配置

        Yields:
            AI响应结果流
        """
        pass

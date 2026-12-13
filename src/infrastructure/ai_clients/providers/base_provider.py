"""
基础AI提供商接口
-----------

定义AI提供商的基础接口和通用实现。
"""

import json
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Union


# 配置日志
logger = logging.getLogger(__name__)


class AIModelType(Enum):
    """AI模型类型"""

    CHAT = "chat"
    """对话式模型"""

    COMPLETION = "completion"
    """补全模型"""

    EMBEDDING = "embedding"
    """嵌入模型"""

    VISION = "vision"
    """视觉模型"""

    MULTIMODAL = "multimodal"
    """多模态模型"""


@dataclass
class AIRequestConfig:
    """AI请求配置"""

    temperature: float = 0.1
    """温度参数，控制输出的随机性"""

    max_tokens: Optional[int] = None
    """最大生成token数"""

    top_p: Optional[float] = None
    """核采样参数"""

    top_k: Optional[int] = None
    """Top-k采样参数"""

    stop_sequences: Optional[List[str]] = None
    """停止序列"""

    timeout: float = 60.0
    """请求超时时间(秒)"""

    stream: bool = False
    """是否流式输出"""

    extra_params: Dict[str, Any] = field(default_factory=dict)
    """额外参数，供特定模型使用"""

    retry_count: int = 2
    """重试次数"""

    retry_delay: float = 1.0
    """重试延迟(秒)"""


@dataclass
class AIResponse:
    """AI响应结果"""

    content: str
    """生成的内容"""

    model: str
    """使用的模型"""

    finish_reason: Optional[str] = None
    """结束原因"""

    usage: Dict[str, int] = field(default_factory=dict)
    """用量统计"""

    request_id: Optional[str] = None
    """请求ID"""

    created_at: float = field(default_factory=time.time)
    """创建时间戳"""

    latency: float = 0.0
    """请求延迟时间(秒)"""

    metadata: Dict[str, Any] = field(default_factory=dict)
    """额外元数据"""

    raw_response: Optional[Any] = None
    """原始响应对象"""


class AIProvider(ABC):
    """AI服务提供商基础接口"""

    def __init__(self, api_key: Optional[str] = None, base_url: Optional[str] = None) -> None:
        """
        初始化AI提供商

        Args:
            api_key: API密钥
            base_url: 自定义API基础URL
        """
        self.api_key = api_key
        self.base_url = base_url

        # 检测环境变量
        if not self.api_key:
            self._load_api_key_from_env()

    @abstractmethod
    def _load_api_key_from_env(self) -> None:
        """从环境变量加载API密钥"""
        pass

    @abstractmethod
    def chat(
        self, messages: List[Dict[str, str]], model: str, config: Optional[AIRequestConfig] = None
    ) -> AIResponse:
        """
        发送聊天请求

        Args:
            messages: 消息列表
            model: 模型名称
            config: 请求配置

        Returns:
            AI响应
        """
        pass

    @abstractmethod
    def completion(
        self, prompt: str, model: str, config: Optional[AIRequestConfig] = None
    ) -> AIResponse:
        """
        发送补全请求

        Args:
            prompt: 提示词
            model: 模型名称
            config: 请求配置

        Returns:
            AI响应
        """
        pass

    @abstractmethod
    def embedding(
        self, texts: Union[str, List[str]], model: str, config: Optional[AIRequestConfig] = None
    ) -> Union[List[float], List[List[float]]]:
        """
        获取文本嵌入向量

        Args:
            texts: 文本或文本列表
            model: 模型名称
            config: 请求配置

        Returns:
            嵌入向量或向量列表
        """
        pass

    @abstractmethod
    def list_models(self) -> List[Dict[str, Any]]:
        """
        获取可用模型列表

        Returns:
            模型信息列表
        """
        pass

    def get_token_limit(self, model: str) -> int:
        """
        获取模型的token限制

        Args:
            model: 模型名称

        Returns:
            最大token数
        """
        # 默认实现需要在子类中覆盖
        return 4096

    def format_prompt(self, system: str, user: str) -> List[Dict[str, str]]:
        """
        格式化提示词为消息格式

        Args:
            system: 系统提示
            user: 用户提示

        Returns:
            消息列表
        """
        return [{"role": "system", "content": system}, {"role": "user", "content": user}]

    def _handle_retries(
        self, func: Any, *args: Any, retry_count: int = 2, retry_delay: float = 1.0, **kwargs: Any
    ) -> Any:
        """
        处理重试逻辑

        Args:
            func: 要调用的函数
            *args: 位置参数
            retry_count: 重试次数
            retry_delay: 重试延迟(秒)
            **kwargs: 关键字参数

        Returns:
            函数结果

        Raises:
            Exception: 如果所有重试都失败
        """
        last_exception = None

        for attempt in range(retry_count + 1):
            try:
                return func(*args, **kwargs)
            except Exception as e:
                last_exception = e

                if attempt < retry_count:
                    logger.warning(
                        f"请求失败，将在 {retry_delay} 秒后重试（{attempt + 1}/{retry_count}）: {e}"
                    )
                    time.sleep(retry_delay)
                    # 指数退避
                    retry_delay *= 2

        # 如果所有重试都失败，抛出最后的异常
        raise last_exception

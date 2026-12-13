"""
OpenAI API 提供者实现
---------------------

提供与OpenAI API交互的功能，支持聊天、嵌入和图像生成。
"""

import asyncio
import enum
import json
import logging
import os
from collections.abc import AsyncGenerator
from typing import Any, Dict, List, Optional, Tuple, Union

import aiohttp
from openai import AsyncOpenAI, OpenAI
from tenacity import retry, stop_after_attempt, wait_exponential

from ..base_provider import AIMessage, AIMessageRole, AIRequestConfig, AIResponse, BaseProvider


# 配置日志
logger = logging.getLogger(__name__)


class OpenAIModelType(enum.Enum):
    """OpenAI模型类型"""

    GPT35_TURBO = "gpt-3.5-turbo"
    GPT4 = "gpt-4"
    GPT4_TURBO = "gpt-4-turbo"
    GPT4_VISION = "gpt-4-vision-preview"
    GPT4_32K = "gpt-4-32k"
    TEXT_EMBEDDING_3_SMALL = "text-embedding-3-small"
    TEXT_EMBEDDING_3_LARGE = "text-embedding-3-large"
    DALL_E_3 = "dall-e-3"
    CUSTOM = "custom"


class OpenAIProvider(BaseProvider):
    """OpenAI API提供者实现"""

    def __init__(
        self, api_key: Optional[str] = None, base_url: Optional[str] = None, timeout: int = 120
    ):
        """
        初始化OpenAI提供者

        Args:
            api_key: OpenAI API密钥
            base_url: OpenAI API的基础URL（可选，用于自托管兼容API）
            timeout: 请求超时时间（秒）
        """
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        if not self.api_key:
            logger.warning("未提供OpenAI API密钥，请确保环境变量OPENAI_API_KEY已设置")

        self.base_url = base_url
        self.timeout = timeout
        self.name = "openai"

        # 创建客户端实例
        self.client = OpenAI(api_key=self.api_key, base_url=self.base_url, timeout=timeout)

        self.async_client = AsyncOpenAI(
            api_key=self.api_key, base_url=self.base_url, timeout=timeout
        )

    def format_prompt(self, system_prompt: str, user_prompt: str) -> List[AIMessage]:
        """
        格式化提示词

        Args:
            system_prompt: 系统提示词
            user_prompt: 用户提示词

        Returns:
            格式化的消息列表
        """
        return [
            AIMessage(role=AIMessageRole.SYSTEM, content=system_prompt),
            AIMessage(role=AIMessageRole.USER, content=user_prompt),
        ]

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    def chat(
        self,
        messages: List[AIMessage],
        model: str = "gpt-4-turbo",
        config: Optional[AIRequestConfig] = None,
    ) -> AIResponse:
        """
        使用OpenAI进行聊天生成

        Args:
            messages: 聊天消息列表
            model: 要使用的模型名称
            config: 请求配置

        Returns:
            AI响应结果
        """
        config = config or AIRequestConfig()

        try:
            # 转换消息格式
            api_messages = self._convert_messages(messages)

            logger.debug(f"OpenAI API请求: 模型={model}, 消息数量={len(messages)}")

            # 调用API
            response = self.client.chat.completions.create(
                model=model,
                messages=api_messages,
                temperature=config.temperature,
                max_tokens=config.max_tokens,
                top_p=config.top_p,
                presence_penalty=config.presence_penalty,
                frequency_penalty=config.frequency_penalty,
                stream=False,
            )

            # 检查响应
            if not response.choices:
                raise ValueError("API返回了空响应")

            # 获取回复内容
            content = response.choices[0].message.content or ""

            # 构建响应结果
            return AIResponse(
                content=content,
                model=model,
                provider=self.name,
                usage={
                    "prompt_tokens": response.usage.prompt_tokens,
                    "completion_tokens": response.usage.completion_tokens,
                    "total_tokens": response.usage.total_tokens,
                },
                metadata={
                    "model": model,
                    "provider": self.name,
                    "finish_reason": response.choices[0].finish_reason,
                },
            )
        except Exception as e:
            logger.error(f"OpenAI API调用失败: {e}", exc_info=True)

            # 返回错误响应
            return AIResponse(
                content="",
                model=model,
                provider=self.name,
                usage={},
                metadata={"error": str(e), "model": model, "provider": self.name},
            )

    async def chat_stream(
        self,
        messages: List[AIMessage],
        model: str = "gpt-4-turbo",
        config: Optional[AIRequestConfig] = None,
    ) -> AsyncGenerator[AIResponse]:
        """
        使用OpenAI进行流式聊天生成

        Args:
            messages: 聊天消息列表
            model: 要使用的模型名称
            config: 请求配置

        Yields:
            AI响应结果流
        """
        config = config or AIRequestConfig()

        try:
            # 转换消息格式
            api_messages = self._convert_messages(messages)

            logger.debug(f"OpenAI API流式请求: 模型={model}, 消息数量={len(messages)}")

            # 调用API
            stream = await self.async_client.chat.completions.create(
                model=model,
                messages=api_messages,
                temperature=config.temperature,
                max_tokens=config.max_tokens,
                top_p=config.top_p,
                presence_penalty=config.presence_penalty,
                frequency_penalty=config.frequency_penalty,
                stream=True,
            )

            # 处理流式响应
            usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

            async for chunk in stream:
                if not chunk.choices:
                    continue

                delta = chunk.choices[0].delta

                if delta.content:
                    yield AIResponse(
                        content=delta.content,
                        model=model,
                        provider=self.name,
                        usage={},
                        metadata={"model": model, "provider": self.name},
                    )

                # 更新使用量统计
                if hasattr(chunk, "usage") and chunk.usage:
                    usage = {
                        "prompt_tokens": chunk.usage.prompt_tokens,
                        "completion_tokens": chunk.usage.completion_tokens,
                        "total_tokens": chunk.usage.total_tokens,
                    }

                # 检查是否完成
                if chunk.choices[0].finish_reason:
                    yield AIResponse(
                        content="",
                        model=model,
                        provider=self.name,
                        usage=usage,
                        metadata={
                            "model": model,
                            "provider": self.name,
                            "finish_reason": chunk.choices[0].finish_reason,
                        },
                    )

        except Exception as e:
            logger.error(f"OpenAI API流式调用失败: {e}", exc_info=True)

            # 返回错误响应
            yield AIResponse(
                content="",
                model=model,
                provider=self.name,
                usage={},
                metadata={"error": str(e), "model": model, "provider": self.name},
            )

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    def get_embeddings(
        self, texts: List[str], model: str = "text-embedding-3-small"
    ) -> List[List[float]]:
        """
        获取文本的嵌入向量

        Args:
            texts: 文本列表
            model: 要使用的模型名称

        Returns:
            嵌入向量列表
        """
        if not texts:
            return []

        try:
            # 调用API
            response = self.client.embeddings.create(model=model, input=texts)

            # 提取嵌入向量
            embeddings = [item.embedding for item in response.data]
            return embeddings
        except Exception as e:
            logger.error(f"OpenAI嵌入API调用失败: {e}", exc_info=True)
            raise

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    def generate_image(
        self, prompt: str, size: str = "1024x1024", quality: str = "standard", n: int = 1
    ) -> List[str]:
        """
        生成图像

        Args:
            prompt: 提示词
            size: 图像尺寸
            quality: 图像质量
            n: 图像数量

        Returns:
            图像URL列表
        """
        try:
            # 调用API
            response = self.client.images.generate(
                model="dall-e-3", prompt=prompt, size=size, quality=quality, n=n
            )

            # 提取图像URL
            image_urls = [item.url for item in response.data]
            return image_urls
        except Exception as e:
            logger.error(f"OpenAI图像生成API调用失败: {e}", exc_info=True)
            return []

    def list_models(self) -> List[Dict[str, Any]]:
        """
        获取可用模型列表

        Returns:
            模型信息列表
        """
        try:
            # 调用API
            response = self.client.models.list()

            # 提取模型信息
            models = [
                {"id": model.id, "owned_by": model.owned_by, "created": model.created}
                for model in response.data
            ]

            return models
        except Exception as e:
            logger.error(f"OpenAI模型列表API调用失败: {e}", exc_info=True)
            return []

    def _convert_messages(self, messages: List[AIMessage]) -> List[Dict[str, str]]:
        """
        转换消息格式为OpenAI API格式

        Args:
            messages: 消息列表

        Returns:
            OpenAI格式的消息列表
        """
        # 转换角色名
        role_map = {
            AIMessageRole.SYSTEM: "system",
            AIMessageRole.USER: "user",
            AIMessageRole.ASSISTANT: "assistant",
        }

        # 转换消息
        return [
            {"role": role_map.get(msg.role, "user"), "content": msg.content} for msg in messages
        ]

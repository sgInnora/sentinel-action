"""
OpenAI API提供商
-------------

实现OpenAI API接口的提供商。
"""

import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple, Union

from .base_provider import AIModelType, AIProvider, AIRequestConfig, AIResponse


# 配置日志
logger = logging.getLogger(__name__)

try:
    import openai
    from openai import OpenAI

    OPENAI_AVAILABLE = True
except ImportError:
    logger.warning("OpenAI包未安装，请使用pip安装: pip install openai>=1.0.0")
    OPENAI_AVAILABLE = False


class OpenAIProvider(AIProvider):
    """OpenAI API提供商"""

    def __init__(self, api_key: Optional[str] = None, base_url: Optional[str] = None) -> None:
        """
        初始化OpenAI提供商

        Args:
            api_key: OpenAI API密钥
            base_url: 自定义API基础URL
        """
        super().__init__(api_key, base_url)

        if not OPENAI_AVAILABLE:
            logger.error("无法初始化OpenAI提供商，OpenAI包未安装")
            return

        # 初始化客户端
        self.client_args = {"api_key": self.api_key}

        if self.base_url:
            self.client_args["base_url"] = self.base_url

        try:
            self.client = OpenAI(**self.client_args)
            logger.info("已初始化OpenAI客户端")
        except Exception as e:
            logger.error(f"初始化OpenAI客户端失败: {e}")
            self.client = None

        # 模型信息缓存
        self._models_cache = None
        self._token_limits = {
            "gpt-3.5-turbo": 4096,
            "gpt-3.5-turbo-16k": 16384,
            "gpt-4": 8192,
            "gpt-4-32k": 32768,
            "gpt-4-turbo": 128000,
            "gpt-4o": 128000,
            "gpt-4o-mini": 128000,
            "text-embedding-ada-002": 8191,
            "text-embedding-3-small": 8191,
            "text-embedding-3-large": 8191,
        }

    def _load_api_key_from_env(self) -> None:
        """从环境变量加载API密钥"""
        self.api_key = os.environ.get("OPENAI_API_KEY")
        if self.client and self.api_key:
            self.client.api_key = self.api_key

    def chat(
        self,
        messages: List[Dict[str, str]],
        model: str = "gpt-4",
        config: Optional[AIRequestConfig] = None,
    ) -> AIResponse:
        """
        发送聊天请求

        Args:
            messages: 消息列表，格式为[{"role": "system|user|assistant", "content": "消息内容"}]
            model: 模型名称
            config: 请求配置

        Returns:
            AI响应
        """
        if not OPENAI_AVAILABLE or not self.client:
            raise RuntimeError("OpenAI客户端未初始化")

        config = config or AIRequestConfig()

        # 构建请求参数
        request_params = {"model": model, "messages": messages, "temperature": config.temperature}

        # 添加可选参数
        if config.max_tokens:
            request_params["max_tokens"] = config.max_tokens

        if config.top_p:
            request_params["top_p"] = config.top_p

        if config.stop_sequences:
            request_params["stop"] = config.stop_sequences

        if config.stream:
            request_params["stream"] = True

        # 添加额外参数
        for key, value in config.extra_params.items():
            request_params[key] = value

        # 发送请求并处理重试
        start_time = time.time()

        try:
            response = self._handle_retries(
                self.client.chat.completions.create,
                **request_params,
                retry_count=config.retry_count,
                retry_delay=config.retry_delay,
                timeout=config.timeout,
            )

            # 处理流式响应
            if config.stream:
                return self._handle_streaming_response(response, model, start_time)

            # 处理普通响应
            latency = time.time() - start_time

            # 构建响应对象
            result = AIResponse(
                content=response.choices[0].message.content,
                model=response.model,
                finish_reason=response.choices[0].finish_reason,
                usage={
                    "prompt_tokens": response.usage.prompt_tokens,
                    "completion_tokens": response.usage.completion_tokens,
                    "total_tokens": response.usage.total_tokens,
                },
                request_id=response.id,
                latency=latency,
                raw_response=response,
            )

            return result

        except Exception as e:
            latency = time.time() - start_time
            logger.error(f"OpenAI请求失败: {e}")

            # 构建错误响应
            return AIResponse(
                content=f"OpenAI API 错误: {e!s}",
                model=model,
                finish_reason="error",
                usage={},
                latency=latency,
                metadata={"error": str(e)},
            )

    def _handle_streaming_response(
        self, response: Any, model: str, start_time: float
    ) -> AIResponse:
        """
        处理流式响应

        Args:
            response: 流式响应对象
            model: 模型名称
            start_time: 开始时间戳

        Returns:
            合并的响应
        """
        # 收集流式响应
        collected_content = []
        finish_reason = None

        try:
            for chunk in response:
                if not chunk.choices:
                    continue

                delta = chunk.choices[0].delta

                if hasattr(delta, "content") and delta.content:
                    collected_content.append(delta.content)

                if chunk.choices[0].finish_reason:
                    finish_reason = chunk.choices[0].finish_reason

        except Exception as e:
            logger.error(f"处理流式响应时出错: {e}")
            return AIResponse(
                content="".join(collected_content) + f"\n[处理流式响应时出错: {e}]",
                model=model,
                finish_reason="error",
                usage={},
                latency=time.time() - start_time,
                metadata={"error": str(e), "streaming": True},
            )

        # 构建完整响应
        latency = time.time() - start_time
        content = "".join(collected_content)

        return AIResponse(
            content=content,
            model=model,
            finish_reason=finish_reason,
            usage={},  # 流式响应没有token统计
            latency=latency,
            metadata={"streaming": True},
        )

    def completion(
        self,
        prompt: str,
        model: str = "gpt-3.5-turbo-instruct",
        config: Optional[AIRequestConfig] = None,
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
        if not OPENAI_AVAILABLE or not self.client:
            raise RuntimeError("OpenAI客户端未初始化")

        config = config or AIRequestConfig()

        # 构建请求参数
        request_params = {"model": model, "prompt": prompt, "temperature": config.temperature}

        # 添加可选参数
        if config.max_tokens:
            request_params["max_tokens"] = config.max_tokens

        if config.top_p:
            request_params["top_p"] = config.top_p

        if config.top_k:
            request_params["top_k"] = config.top_k

        if config.stop_sequences:
            request_params["stop"] = config.stop_sequences

        if config.stream:
            request_params["stream"] = True

        # 添加额外参数
        for key, value in config.extra_params.items():
            request_params[key] = value

        # 发送请求
        start_time = time.time()

        try:
            response = self._handle_retries(
                self.client.completions.create,
                **request_params,
                retry_count=config.retry_count,
                retry_delay=config.retry_delay,
                timeout=config.timeout,
            )

            # 处理流式响应
            if config.stream:
                return self._handle_streaming_completion(response, model, start_time)

            # 处理普通响应
            latency = time.time() - start_time

            # 构建响应对象
            result = AIResponse(
                content=response.choices[0].text,
                model=response.model,
                finish_reason=response.choices[0].finish_reason,
                usage={
                    "prompt_tokens": response.usage.prompt_tokens,
                    "completion_tokens": response.usage.completion_tokens,
                    "total_tokens": response.usage.total_tokens,
                },
                request_id=response.id,
                latency=latency,
                raw_response=response,
            )

            return result

        except Exception as e:
            latency = time.time() - start_time
            logger.error(f"OpenAI请求失败: {e}")

            # 构建错误响应
            return AIResponse(
                content=f"OpenAI API 错误: {e!s}",
                model=model,
                finish_reason="error",
                usage={},
                latency=latency,
                metadata={"error": str(e)},
            )

    def _handle_streaming_completion(
        self, response: Any, model: str, start_time: float
    ) -> AIResponse:
        """
        处理补全流式响应

        Args:
            response: 流式响应对象
            model: 模型名称
            start_time: 开始时间戳

        Returns:
            合并的响应
        """
        # 收集流式响应
        collected_content = []
        finish_reason = None

        try:
            for chunk in response:
                if not chunk.choices:
                    continue

                if hasattr(chunk.choices[0], "text") and chunk.choices[0].text:
                    collected_content.append(chunk.choices[0].text)

                if chunk.choices[0].finish_reason:
                    finish_reason = chunk.choices[0].finish_reason

        except Exception as e:
            logger.error(f"处理流式响应时出错: {e}")
            return AIResponse(
                content="".join(collected_content) + f"\n[处理流式响应时出错: {e}]",
                model=model,
                finish_reason="error",
                usage={},
                latency=time.time() - start_time,
                metadata={"error": str(e), "streaming": True},
            )

        # 构建完整响应
        latency = time.time() - start_time
        content = "".join(collected_content)

        return AIResponse(
            content=content,
            model=model,
            finish_reason=finish_reason,
            usage={},  # 流式响应没有token统计
            latency=latency,
            metadata={"streaming": True},
        )

    def embedding(
        self,
        texts: Union[str, List[str]],
        model: str = "text-embedding-3-small",
        config: Optional[AIRequestConfig] = None,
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
        if not OPENAI_AVAILABLE or not self.client:
            raise RuntimeError("OpenAI客户端未初始化")

        config = config or AIRequestConfig()

        # 转换输入为列表
        is_single = isinstance(texts, str)
        text_list = [texts] if is_single else texts

        # 构建请求参数
        request_params = {"model": model, "input": text_list}

        # 添加额外参数
        for key, value in config.extra_params.items():
            request_params[key] = value

        # 发送请求
        try:
            response = self._handle_retries(
                self.client.embeddings.create,
                **request_params,
                retry_count=config.retry_count,
                retry_delay=config.retry_delay,
                timeout=config.timeout,
            )

            # 提取嵌入向量
            embeddings = [item.embedding for item in response.data]

            # 如果是单个文本，则返回单个向量
            return embeddings[0] if is_single else embeddings

        except Exception as e:
            logger.error(f"获取嵌入向量失败: {e}")
            raise RuntimeError(f"获取嵌入向量失败: {e}")

    def list_models(self) -> List[Dict[str, Any]]:
        """
        获取可用模型列表

        Returns:
            模型信息列表
        """
        if not OPENAI_AVAILABLE or not self.client:
            raise RuntimeError("OpenAI客户端未初始化")

        # 使用缓存
        if self._models_cache is not None:
            return self._models_cache

        try:
            response = self.client.models.list()
            models = [model.model_dump() for model in response.data]

            # 缓存结果
            self._models_cache = models

            return models

        except Exception as e:
            logger.error(f"获取模型列表失败: {e}")
            # 返回常见模型
            default_models = [
                {"id": "gpt-4", "owned_by": "openai"},
                {"id": "gpt-4o", "owned_by": "openai"},
                {"id": "gpt-4-turbo", "owned_by": "openai"},
                {"id": "gpt-3.5-turbo", "owned_by": "openai"},
                {"id": "text-embedding-3-small", "owned_by": "openai"},
                {"id": "text-embedding-3-large", "owned_by": "openai"},
            ]
            return default_models

    def get_token_limit(self, model: str) -> int:
        """
        获取模型的token限制

        Args:
            model: 模型名称

        Returns:
            最大token数
        """
        return self._token_limits.get(model, 4096)

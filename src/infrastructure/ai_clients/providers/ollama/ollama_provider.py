"""
Ollama API 提供者实现
------------------------

提供与Ollama REST API交互的功能，支持实时生成和流式响应。
"""

import asyncio
import enum
import json
import logging
import os
from collections.abc import AsyncGenerator
from typing import Any, Dict, List, Optional, Tuple, Union

import aiohttp
import requests
from tenacity import retry, stop_after_attempt, wait_exponential

from ..base_provider import AIMessage, AIMessageRole, AIRequestConfig, AIResponse, BaseProvider


# 配置日志
logger = logging.getLogger(__name__)


class OllamaModelType(enum.Enum):
    """Ollama模型类型"""

    LLAMA3 = "llama3"
    GEMMA = "gemma"
    QWEN = "qwen2"
    BINARY_SENTINEL = "binary-sentinel"  # 我们的自定义模型
    CUSTOM = "custom"


class OllamaProvider(BaseProvider):
    """Ollama API提供者实现"""

    def __init__(self, base_url: Optional[str] = None, timeout: int = 120) -> None:
        """
        初始化Ollama提供者

        Args:
            base_url: Ollama API的基础URL
            timeout: 请求超时时间（秒）
        """
        self.base_url = base_url or os.getenv("OLLAMA_URL", "http://localhost:11434")
        # SSRF防护: 验证base_url不指向云元数据或内部服务
        self._validate_endpoint(self.base_url)
        self.timeout = timeout
        self.name = "ollama"

    @staticmethod
    def _validate_endpoint(url: str) -> None:
        """验证endpoint URL不指向危险的内部地址"""
        import ipaddress
        from urllib.parse import urlparse

        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        # 阻止云元数据端点
        _BLOCKED_HOSTS = frozenset(
            {
                "169.254.169.254",  # AWS/GCP/Azure/Oracle metadata
                "metadata.google.internal",
                "metadata.internal",
                "100.100.100.200",  # Alibaba Cloud metadata
                "fd00:ec2::254",  # AWS IPv6 metadata
            }
        )
        if hostname in _BLOCKED_HOSTS:
            raise ValueError(f"SSRF blocked: {hostname} is a cloud metadata endpoint")
        # 阻止link-local和loopback以外的私有范围不需要阻止(Ollama常运行在localhost/内网)
        try:
            ip = ipaddress.ip_address(hostname)
            if ip.is_link_local and str(ip) != "127.0.0.1":
                raise ValueError(f"SSRF blocked: {hostname} is a link-local address")
        except ValueError:
            pass  # hostname不是IP地址，继续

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
        model: str = "binary-sentinel",
        config: Optional[AIRequestConfig] = None,
    ) -> AIResponse:
        """
        使用Ollama进行聊天生成

        Args:
            messages: 聊天消息列表
            model: 要使用的模型名称
            config: 请求配置

        Returns:
            AI响应结果
        """
        config = config or AIRequestConfig()

        try:
            # 准备API请求参数
            params = self._prepare_request_params(messages, model, config)

            # 构建API URL
            url = f"{self.base_url}/api/chat"

            logger.debug(f"Ollama API请求: {url}, 模型: {model}")

            # 发送请求
            response = requests.post(url, json=params, timeout=self.timeout)

            # 检查响应状态
            response.raise_for_status()
            result = response.json()

            # 构建响应结果
            content = result.get("message", {}).get("content", "")

            return AIResponse(
                content=content,
                model=model,
                provider=self.name,
                usage={
                    "prompt_tokens": result.get("prompt_eval_count", 0),
                    "completion_tokens": result.get("eval_count", 0),
                    "total_tokens": result.get("prompt_eval_count", 0)
                    + result.get("eval_count", 0),
                },
                metadata={"model": model, "provider": self.name, "done": result.get("done", True)},
            )
        except Exception as e:
            logger.error(f"Ollama API调用失败: {e}", exc_info=True)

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
        model: str = "binary-sentinel",
        config: Optional[AIRequestConfig] = None,
    ) -> AsyncGenerator[AIResponse]:
        """
        使用Ollama进行流式聊天生成

        Args:
            messages: 聊天消息列表
            model: 要使用的模型名称
            config: 请求配置

        Yields:
            AI响应结果流
        """
        config = config or AIRequestConfig()

        # 准备API请求参数
        params = self._prepare_request_params(messages, model, config)
        params["stream"] = True

        # 构建API URL
        url = f"{self.base_url}/api/chat"

        logger.debug(f"Ollama API流式请求: {url}, 模型: {model}")

        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(url, json=params, timeout=self.timeout) as response:
                    response.raise_for_status()

                    # 处理流式响应
                    async for line in response.content:
                        if not line:
                            continue

                        try:
                            chunk = json.loads(line)
                            content = chunk.get("message", {}).get("content", "")

                            if content:
                                yield AIResponse(
                                    content=content,
                                    model=model,
                                    provider=self.name,
                                    usage={},
                                    metadata={
                                        "model": model,
                                        "provider": self.name,
                                        "done": chunk.get("done", False),
                                    },
                                )

                            # 如果完成，添加使用统计
                            if chunk.get("done", False):
                                yield AIResponse(
                                    content="",
                                    model=model,
                                    provider=self.name,
                                    usage={
                                        "prompt_tokens": chunk.get("prompt_eval_count", 0),
                                        "completion_tokens": chunk.get("eval_count", 0),
                                        "total_tokens": chunk.get("prompt_eval_count", 0)
                                        + chunk.get("eval_count", 0),
                                    },
                                    metadata={"model": model, "provider": self.name, "done": True},
                                )

                        except json.JSONDecodeError:
                            logger.warning(f"无法解析Ollama响应: {line}")

        except Exception as e:
            logger.error(f"Ollama API流式调用失败: {e}", exc_info=True)

            # 返回错误响应
            yield AIResponse(
                content="",
                model=model,
                provider=self.name,
                usage={},
                metadata={"error": str(e), "model": model, "provider": self.name},
            )

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    def generate(
        self, prompt: str, model: str = "binary-sentinel", config: Optional[AIRequestConfig] = None
    ) -> AIResponse:
        """
        使用Ollama生成文本

        Args:
            prompt: 提示词
            model: 要使用的模型名称
            config: 请求配置

        Returns:
            AI响应结果
        """
        config = config or AIRequestConfig()

        try:
            # 准备API请求参数
            params = {
                "model": model,
                "prompt": prompt,
                "options": {
                    "temperature": config.temperature,
                    "top_p": config.top_p,
                    "top_k": config.top_k,
                    "num_predict": config.max_tokens,
                },
            }

            # 构建API URL
            url = f"{self.base_url}/api/generate"

            logger.debug(f"Ollama API生成请求: {url}, 模型: {model}")

            # 发送请求
            response = requests.post(url, json=params, timeout=self.timeout)

            # 检查响应状态
            response.raise_for_status()
            result = response.json()

            # 构建响应结果
            return AIResponse(
                content=result.get("response", ""),
                model=model,
                provider=self.name,
                usage={
                    "prompt_tokens": result.get("prompt_eval_count", 0),
                    "completion_tokens": result.get("eval_count", 0),
                    "total_tokens": result.get("prompt_eval_count", 0)
                    + result.get("eval_count", 0),
                },
                metadata={"model": model, "provider": self.name, "done": result.get("done", True)},
            )
        except Exception as e:
            logger.error(f"Ollama API生成调用失败: {e}", exc_info=True)

            # 返回错误响应
            return AIResponse(
                content="",
                model=model,
                provider=self.name,
                usage={},
                metadata={"error": str(e), "model": model, "provider": self.name},
            )

    async def generate_stream(
        self, prompt: str, model: str = "binary-sentinel", config: Optional[AIRequestConfig] = None
    ) -> AsyncGenerator[AIResponse]:
        """
        使用Ollama进行流式文本生成

        Args:
            prompt: 提示词
            model: 要使用的模型名称
            config: 请求配置

        Yields:
            AI响应结果流
        """
        config = config or AIRequestConfig()

        # 准备API请求参数
        params = {
            "model": model,
            "prompt": prompt,
            "options": {
                "temperature": config.temperature,
                "top_p": config.top_p,
                "top_k": config.top_k,
                "num_predict": config.max_tokens,
            },
            "stream": True,
        }

        # 构建API URL
        url = f"{self.base_url}/api/generate"

        logger.debug(f"Ollama API流式生成请求: {url}, 模型: {model}")

        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(url, json=params, timeout=self.timeout) as response:
                    response.raise_for_status()

                    # 处理流式响应
                    async for line in response.content:
                        if not line:
                            continue

                        try:
                            chunk = json.loads(line)

                            # 发送内容片段
                            if "response" in chunk:
                                yield AIResponse(
                                    content=chunk["response"],
                                    model=model,
                                    provider=self.name,
                                    usage={},
                                    metadata={
                                        "model": model,
                                        "provider": self.name,
                                        "done": chunk.get("done", False),
                                    },
                                )

                            # 如果完成，添加使用统计
                            if chunk.get("done", False):
                                yield AIResponse(
                                    content="",
                                    model=model,
                                    provider=self.name,
                                    usage={
                                        "prompt_tokens": chunk.get("prompt_eval_count", 0),
                                        "completion_tokens": chunk.get("eval_count", 0),
                                        "total_tokens": chunk.get("prompt_eval_count", 0)
                                        + chunk.get("eval_count", 0),
                                    },
                                    metadata={"model": model, "provider": self.name, "done": True},
                                )

                        except json.JSONDecodeError:
                            logger.warning(f"无法解析Ollama响应: {line}")

        except Exception as e:
            logger.error(f"Ollama API流式生成调用失败: {e}", exc_info=True)

            # 返回错误响应
            yield AIResponse(
                content="",
                model=model,
                provider=self.name,
                usage={},
                metadata={"error": str(e), "model": model, "provider": self.name},
            )

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    def get_embeddings(self, texts: List[str], model: str = "binary-sentinel") -> List[List[float]]:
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
            results = []

            # Ollama嵌入API一次只能处理一个文本
            for text in texts:
                # 准备API请求参数
                params = {"model": model, "prompt": text}

                # 构建API URL
                url = f"{self.base_url}/api/embeddings"

                logger.debug(f"Ollama API嵌入请求: {url}, 模型: {model}")

                # 发送请求
                response = requests.post(url, json=params, timeout=self.timeout)

                # 检查响应状态
                response.raise_for_status()
                result = response.json()

                # 添加嵌入向量
                if "embedding" in result:
                    results.append(result["embedding"])

            return results
        except Exception as e:
            logger.error(f"Ollama API嵌入调用失败: {e}", exc_info=True)
            raise

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    def list_models(self) -> List[str]:
        """
        获取可用模型列表

        Returns:
            模型名称列表
        """
        try:
            # 构建API URL
            url = f"{self.base_url}/api/tags"

            logger.debug(f"Ollama API模型列表请求: {url}")

            # 发送请求
            response = requests.get(url, timeout=self.timeout)

            # 检查响应状态
            response.raise_for_status()
            result = response.json()

            # 提取模型名称
            models = [model["name"] for model in result.get("models", [])]
            return models
        except Exception as e:
            logger.error(f"Ollama API模型列表调用失败: {e}", exc_info=True)
            return []

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=10))
    def get_model_info(self, model: str) -> Dict[str, Any]:
        """
        获取模型信息

        Args:
            model: 模型名称

        Returns:
            模型信息字典
        """
        try:
            # 构建API URL
            url = f"{self.base_url}/api/show"

            logger.debug(f"Ollama API模型信息请求: {url}, 模型: {model}")

            # 发送请求
            response = requests.post(url, json={"name": model}, timeout=self.timeout)

            # 检查响应状态
            response.raise_for_status()
            result = response.json()

            return result
        except Exception as e:
            logger.error(f"Ollama API模型信息调用失败: {e}", exc_info=True)
            return {}

    def _prepare_request_params(
        self, messages: List[AIMessage], model: str, config: AIRequestConfig
    ) -> Dict[str, Any]:
        """
        准备请求参数

        Args:
            messages: 消息列表
            model: 模型名称
            config: 请求配置

        Returns:
            请求参数字典
        """
        # 转换消息格式
        formatted_messages = []

        for msg in messages:
            # 转换角色名称（Ollama使用不同的角色名）
            role_map = {
                AIMessageRole.SYSTEM: "system",
                AIMessageRole.USER: "user",
                AIMessageRole.ASSISTANT: "assistant",
            }

            formatted_messages.append(
                {"role": role_map.get(msg.role, "user"), "content": msg.content}
            )

        # 准备参数
        params = {
            "model": model,
            "messages": formatted_messages,
            "options": {
                "temperature": config.temperature,
                "top_p": config.top_p,
                "top_k": config.top_k,
                "num_predict": config.max_tokens,
            },
        }

        return params

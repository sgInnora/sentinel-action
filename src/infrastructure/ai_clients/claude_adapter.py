"""
Claude API 适配器模块

提供与 Anthropic Claude API 的集成，支持聊天补全、流式响应、错误处理和结果缓存。
"""

import asyncio
import json
import logging
import re
import time
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Tuple, Union

import httpx

from .model_adapter import (
    AdapterError,
    AuthenticationError,
    InvalidRequestError,
    ModelAdapter,
    ModelNotFoundError,
    ModelResponse,
    ModelServerError,
    ModelType,
    RateLimitError,
    RequestError,
)


# 设置日志
logger = logging.getLogger("ai_integration.claude_adapter")


class ClaudeAdapter(ModelAdapter):
    """
    Anthropic Claude API 适配器

    提供与 Claude API 的标准化接口，支持：
    - 聊天补全
    - 流式响应
    - 自动处理各种错误情况
    - 响应缓存
    """

    def __init__(self, config: Dict[str, Any]) -> None:
        """
        初始化 Claude 适配器

        Args:
            config: 适配器配置，支持以下参数：
                - api_key: Anthropic API 密钥
                - api_base: API 基础URL（默认为Anthropic官方API）
                - default_model: 默认模型名称
                - timeout: 请求超时时间
                - ...其他模型适配器支持的通用配置
        """
        super().__init__(config)

        self.api_key = config.get("api_key")
        if not self.api_key:
            raise ValueError("API key is required for Claude adapter")

        self.api_base = config.get("api_base", "https://api.anthropic.com")
        self.timeout = config.get("timeout", 60.0)
        self.api_version = config.get("api_version", "2023-06-01")

        # 创建HTTP客户端
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(self.timeout), headers=self._get_headers()
        )

        # 模型类型映射 - Claude只支持聊天和文本补全
        self.model_type_mapping = {
            "claude-": ModelType.CHAT,
        }

    def _get_headers(self) -> Dict[str, str]:
        """
        获取API请求头

        Returns:
            包含认证信息的HTTP头
        """
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": self.api_version,
        }
        return headers

    def _detect_model_type(self, model: str) -> ModelType:
        """
        检测模型类型

        Args:
            model: 模型名称

        Returns:
            模型类型
        """
        # Claude只支持聊天模型
        return ModelType.CHAT

    def _get_endpoint(self, model_type: ModelType) -> str:
        """
        获取API端点

        Args:
            model_type: 模型类型

        Returns:
            API端点URL
        """
        base = self.api_base.rstrip("/")

        # Claude API v1 使用 /v1/complete，新版API使用 /v1/messages
        if self.api_version < "2023-06-01":
            return f"{base}/v1/complete"
        return f"{base}/v1/messages"

    def _convert_messages_format(self, messages: List[Dict[str, str]]) -> Dict[str, Any]:
        """
        转换消息格式为Claude API格式

        Args:
            messages: 标准消息列表格式

        Returns:
            Claude API支持的请求格式
        """
        if self.api_version < "2023-06-01":
            # 旧版API使用prompt字段
            system_message = None
            prompt = ""

            for message in messages:
                role = message.get("role", "")
                content = message.get("content", "")

                if role == "system":
                    system_message = content
                elif role == "user":
                    prompt += f"\n\nHuman: {content}"
                elif role == "assistant":
                    prompt += f"\n\nAssistant: {content}"

            # 确保最后一条消息是用户消息
            if not prompt.endswith("\n\nHuman:") and not prompt.endswith("\n\nAssistant:"):
                prompt += "\n\nAssistant:"

            # 如果有系统消息，添加到开头
            if system_message:
                prompt = f"{system_message}\n{prompt}"

            return {"prompt": prompt.lstrip()}
        # 新版API使用messages字段
        claude_messages = []
        system = None

        for message in messages:
            role = message.get("role", "")
            content = message.get("content", "")

            if role == "system":
                system = content
            elif role == "user":
                claude_messages.append({"role": "user", "content": content})
            elif role == "assistant":
                claude_messages.append({"role": "assistant", "content": content})

        result = {"messages": claude_messages}
        if system:
            result["system"] = system

        return result

    def _get_request_params(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        转换请求参数为Claude API格式

        Args:
            request: 标准请求参数

        Returns:
            符合Claude API的请求参数
        """
        model_type = ModelType(request["model_type"])

        if model_type != ModelType.CHAT:
            raise ValueError(f"Claude only supports chat models, got {model_type.value}")

        claude_params = {}

        # 设置模型
        claude_params["model"] = request.get("model", self.default_model)

        # 转换消息格式
        if "messages" in request:
            message_params = self._convert_messages_format(request["messages"])
            claude_params.update(message_params)

        # 复制通用参数，并进行名称映射
        param_mapping = {
            "max_tokens": "max_tokens_to_sample",
            "temperature": "temperature",
            "top_p": "top_p",
            "stop": "stop_sequences",
            "stream": "stream",
        }

        for our_param, claude_param in param_mapping.items():
            if our_param in request:
                claude_params[claude_param] = request[our_param]

        return claude_params

    def _handle_error_response(self, response: httpx.Response) -> None:
        """
        处理错误响应

        Args:
            response: HTTP响应

        Raises:
            AdapterError: 根据错误类型抛出特定异常
        """
        try:
            error_data = response.json()
        except json.JSONDecodeError:
            error_message = response.text or f"HTTP error {response.status_code}"
            raise ModelServerError(
                f"Invalid JSON response: {error_message}", status_code=response.status_code
            )

        error = error_data.get("error", {})
        if isinstance(error, str):
            error = {"message": error, "type": "unknown"}

        error_message = error.get("message", error_data.get("message", "Unknown error"))
        error_type = error.get("type", error_data.get("type", "unknown_error"))

        if response.status_code == 401:
            raise AuthenticationError(f"Authentication error: {error_message}")
        elif response.status_code == 403:
            raise AuthenticationError(f"Permission denied: {error_message}")
        elif response.status_code == 404:
            if "model" in error_message.lower():
                model = error.get("param") or "unknown model"
                raise ModelNotFoundError(f"Model not found: {error_message}", model=model)
            else:
                raise RequestError(f"Resource not found: {error_message}")
        elif response.status_code == 429:
            retry_after = None
            if "retry-after" in response.headers:
                try:
                    retry_after = int(response.headers["retry-after"])
                except (ValueError, TypeError):
                    pass
            raise RateLimitError(f"Rate limit exceeded: {error_message}", retry_after=retry_after)
        elif response.status_code >= 400 and response.status_code < 500:
            raise InvalidRequestError(f"Invalid request: {error_message}")
        else:
            raise ModelServerError(
                f"Server error ({response.status_code}): {error_message}",
                status_code=response.status_code,
            )

    async def _send_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        发送请求到Claude API

        Args:
            request: 请求参数

        Returns:
            API响应

        Raises:
            AdapterError: 请求错误
        """
        model_type = ModelType(request["model_type"])
        endpoint = self._get_endpoint(model_type)
        params = self._get_request_params(request)

        try:
            response = await self.client.post(endpoint, json=params)

            if response.status_code != 200:
                self._handle_error_response(response)

            return response.json()
        except httpx.HTTPError as e:
            logger.error(f"HTTP error for request {request.get('request_id')}: {e!s}")
            raise RequestError(f"HTTP request failed: {e!s}", original_error=e)
        except Exception as e:
            logger.error(
                f"Unexpected error for request {request.get('request_id')}: {e!s}", exc_info=True
            )
            raise AdapterError(f"Unexpected error: {e!s}", original_error=e)

    def _estimate_token_usage(self, request: Dict[str, Any], response_text: str) -> Dict[str, int]:
        """
        估算token使用量

        Args:
            request: 请求参数
            response_text: 响应文本

        Returns:
            token使用量估算
        """
        # 粗略估计：每4个字符约1个token
        prompt_tokens = 0
        completion_tokens = len(response_text) // 4

        if "messages" in request:
            for message in request["messages"]:
                prompt_tokens += len(message.get("content", "")) // 4

        elif "prompt" in request:
            prompt_tokens = len(request["prompt"]) // 4

        return {
            "prompt_tokens": max(1, prompt_tokens),
            "completion_tokens": max(1, completion_tokens),
            "total_tokens": max(1, prompt_tokens + completion_tokens),
        }

    async def _process_response(self, request: Dict[str, Any], response: Any) -> ModelResponse:
        """
        处理Claude响应

        Args:
            request: 原始请求
            response: API响应

        Returns:
            标准化的响应对象
        """
        model = response.get("model", request.get("model", ""))

        # 提取内容 - 适配不同版本的API
        content = ""
        if "completion" in response:
            # 旧版API
            content = response.get("completion", "")
        elif "content" in response:
            # 旧版API的另一种响应格式
            content = response.get("content", "")
        elif "message" in response:
            # 新版API
            message = response.get("message", {})
            content = message.get("content", "")
            if isinstance(content, list):
                # 处理多部分内容
                text_parts = []
                for part in content:
                    if part.get("type") == "text":
                        text_parts.append(part.get("text", ""))
                content = "".join(text_parts)

        # 获取或估算用量统计
        usage = response.get("usage", {})
        if not usage or "usage" not in response:
            usage = self._estimate_token_usage(request, content)

        return ModelResponse(
            content=content,
            model=model,
            usage=usage,
            response_ms=0,  # 将由调用者设置
            request_id=request.get("request_id", ""),
            raw_response=response,
            created_at=time.time(),
        )

    async def close(self) -> None:
        """关闭资源"""
        if self.client:
            await self.client.aclose()

    async def __aenter__(self) -> Any:
        """异步上下文管理器入口"""
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """异步上下文管理器退出"""
        await self.close()

    # 覆盖不适用的方法

    async def text_completion(
        self, prompt: str, model: Optional[str] = None, **kwargs: Any
    ) -> ModelResponse[str]:
        """
        文本补全 (通过聊天API实现)

        Args:
            prompt: 提示文本
            model: 模型名称（可选）
            **kwargs: 其他参数

        Returns:
            文本补全响应
        """
        # 转换为聊天格式
        messages = [{"role": "user", "content": prompt}]
        return await self.chat_completion(messages, model, **kwargs)

    async def generate_embeddings(
        self, texts: Union[str, List[str]], model: Optional[str] = None, **kwargs: Any
    ) -> ModelResponse[List[List[float]]]:
        """
        Claude不支持生成嵌入向量

        Raises:
            NotImplementedError: 不支持的操作
        """
        raise NotImplementedError("Claude API does not support embeddings")

    async def generate_image(
        self, prompt: str, model: Optional[str] = None, **kwargs: Any
    ) -> ModelResponse[List[str]]:
        """
        Claude不支持生成图像

        Raises:
            NotImplementedError: 不支持的操作
        """
        raise NotImplementedError("Claude API does not support image generation")

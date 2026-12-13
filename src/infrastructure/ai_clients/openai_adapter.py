"""
OpenAI API 适配器模块

提供与 OpenAI API 的集成，支持文本补全、聊天补全、嵌入向量生成和图像生成功能。
实现错误处理、结果缓存和批处理。
"""

import asyncio
import json
import logging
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
logger = logging.getLogger("ai_integration.openai_adapter")


class OpenAIAdapter(ModelAdapter):
    """
    OpenAI API 适配器

    提供与 OpenAI API 的标准化接口，支持：
    - 文本补全 (completion)
    - 聊天补全 (chat)
    - 嵌入向量生成 (embedding)
    - 图像生成 (image)
    - 流式响应
    - 自动处理各种错误情况
    - 响应缓存
    - 批量请求处理
    """

    def __init__(self, config: Dict[str, Any]) -> None:
        """
        初始化 OpenAI 适配器

        Args:
            config: 适配器配置，支持以下参数：
                - api_key: OpenAI API 密钥
                - org_id: 组织ID（可选）
                - api_base: API 基础URL（默认为OpenAI官方API）
                - default_model: 默认模型名称
                - timeout: 请求超时时间
                - ...其他模型适配器支持的通用配置
        """
        super().__init__(config)

        self.api_key = config.get("api_key")
        if not self.api_key:
            raise ValueError("API key is required for OpenAI adapter")

        self.org_id = config.get("org_id")
        self.api_base = config.get("api_base", "https://api.openai.com/v1")
        self.timeout = config.get("timeout", 60.0)

        # 创建HTTP客户端
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(self.timeout), headers=self._get_headers()
        )

        # 批处理函数映射
        self._batch_funcs = {
            ModelType.EMBEDDING: self._batch_process_embeddings,
        }

        # 模型类型映射
        self.model_type_mapping = {
            # 文本补全模型
            "davinci": ModelType.COMPLETION,
            "curie": ModelType.COMPLETION,
            "babbage": ModelType.COMPLETION,
            "ada": ModelType.COMPLETION,
            "text-davinci": ModelType.COMPLETION,
            # 聊天模型
            "gpt-3.5-turbo": ModelType.CHAT,
            "gpt-4": ModelType.CHAT,
            "gpt-4-turbo": ModelType.CHAT,
            "gpt-4o": ModelType.CHAT,
            # 嵌入模型
            "text-embedding": ModelType.EMBEDDING,
            "text-embedding-ada": ModelType.EMBEDDING,
            "text-embedding-3-small": ModelType.EMBEDDING,
            "text-embedding-3-large": ModelType.EMBEDDING,
            # 图像模型
            "dall-e": ModelType.IMAGE,
            "dall-e-2": ModelType.IMAGE,
            "dall-e-3": ModelType.IMAGE,
        }

    def _get_headers(self) -> Dict[str, str]:
        """
        获取API请求头

        Returns:
            包含认证信息的HTTP头
        """
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"}

        if self.org_id:
            headers["OpenAI-Organization"] = self.org_id

        return headers

    def _detect_model_type(self, model: str) -> ModelType:
        """
        检测模型类型

        Args:
            model: 模型名称

        Returns:
            模型类型
        """
        # 尝试精确匹配
        if model in self.model_type_mapping:
            return self.model_type_mapping[model]

        # 尝试前缀匹配
        for prefix, model_type in self.model_type_mapping.items():
            if model.startswith(prefix):
                return model_type

        # 默认为聊天模型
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
        if model_type == ModelType.COMPLETION:
            return f"{base}/completions"
        if model_type == ModelType.CHAT:
            return f"{base}/chat/completions"
        if model_type == ModelType.EMBEDDING:
            return f"{base}/embeddings"
        if model_type == ModelType.IMAGE:
            return f"{base}/images/generations"
        raise ValueError(f"Unsupported model type: {model_type.value}")

    def _get_request_params(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        转换请求参数为OpenAI格式

        Args:
            request: 标准请求参数

        Returns:
            符合OpenAI API的请求参数
        """
        model_type = ModelType(request["model_type"])
        openai_params = {}

        # 复制模型名称
        if "model" in request:
            openai_params["model"] = request["model"]

        # 根据不同类型设置特定参数
        if model_type == ModelType.COMPLETION:
            openai_params["prompt"] = request.get("prompt", "")

            # 复制通用参数
            for param in ["max_tokens", "temperature", "top_p", "n", "stream", "logprobs", "stop"]:
                if param in request:
                    openai_params[param] = request[param]

        elif model_type == ModelType.CHAT:
            openai_params["messages"] = request.get("messages", [])

            # 复制通用参数
            for param in [
                "max_tokens",
                "temperature",
                "top_p",
                "n",
                "stream",
                "stop",
                "presence_penalty",
                "frequency_penalty",
            ]:
                if param in request:
                    openai_params[param] = request[param]

        elif model_type == ModelType.EMBEDDING:
            openai_params["input"] = request.get("texts", [])

            # 复制嵌入特定参数
            for param in ["encoding_format", "dimensions", "user"]:
                if param in request:
                    openai_params[param] = request[param]

        elif model_type == ModelType.IMAGE:
            openai_params["prompt"] = request.get("prompt", "")

            # 复制图像特定参数
            for param in ["n", "size", "quality", "style", "response_format"]:
                if param in request:
                    openai_params[param] = request[param]

        # 添加用户标识符（用于速率限制和监控）
        if "user" in request and "user" not in openai_params:
            openai_params["user"] = request["user"]

        return openai_params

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

        error_message = error.get("message", "Unknown error")
        error_type = error.get("type", "unknown_error")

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
            if error_type == "invalid_request_error":
                param = error.get("param")
                raise InvalidRequestError(f"Invalid request: {error_message}", param=param)
            else:
                raise RequestError(f"Request error ({response.status_code}): {error_message}")
        else:
            raise ModelServerError(
                f"Server error ({response.status_code}): {error_message}",
                status_code=response.status_code,
            )

    async def _send_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        发送请求到OpenAI API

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

        # 处理批处理请求
        if (
            model_type == ModelType.EMBEDDING
            and isinstance(params.get("input"), list)
            and len(params["input"]) > 1
        ):
            if self.batch_processor and not request.get("force_no_batch", False):
                # 使用批处理器来处理多条嵌入
                batch_func = self._batch_funcs.get(model_type)
                if batch_func:
                    processor = await self._get_batch_processor(batch_func)
                    return await processor.submit(request)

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

    async def _batch_process_embeddings(
        self, batch_requests: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        批量处理嵌入请求

        Args:
            batch_requests: 请求批次

        Returns:
            响应列表
        """
        if not batch_requests:
            return []

        # 提取所有文本
        all_texts = []
        text_counts = []

        for request in batch_requests:
            texts = request.get("texts", [])
            if isinstance(texts, list):
                all_texts.extend(texts)
                text_counts.append(len(texts))
            else:
                all_texts.append(texts)
                text_counts.append(1)

        # 创建一个合并的请求
        combined_request = batch_requests[0].copy()
        combined_request["texts"] = all_texts
        combined_request["force_no_batch"] = True  # 防止递归批处理

        # 发送合并请求
        combined_response = await self._send_request(combined_request)

        # 拆分结果
        results = []
        embedding_data = combined_response.get("data", [])
        embedding_index = 0

        for count in text_counts:
            request_embeddings = embedding_data[embedding_index : embedding_index + count]
            embedding_index += count

            request_response = {
                "object": "list",
                "data": request_embeddings,
                "model": combined_response.get("model", ""),
                "usage": {
                    # 根据文本比例分配token使用量
                    "prompt_tokens": combined_response.get("usage", {}).get("prompt_tokens", 0)
                    * count
                    // sum(text_counts),
                    "total_tokens": combined_response.get("usage", {}).get("total_tokens", 0)
                    * count
                    // sum(text_counts),
                },
            }

            results.append(request_response)

        return results

    async def _process_response(self, request: Dict[str, Any], response: Any) -> ModelResponse:
        """
        处理OpenAI响应

        Args:
            request: 原始请求
            response: API响应

        Returns:
            标准化的响应对象
        """
        model_type = ModelType(request["model_type"])
        model = response.get("model", request.get("model", ""))

        # 创建用量统计
        usage = response.get("usage", {})
        if not usage and "usage" not in response:
            # 估算用量
            if model_type == ModelType.EMBEDDING:
                input_texts = request.get("texts", [])
                total_chars = sum(len(text) for text in input_texts if isinstance(text, str))
                # 粗略估计: 每4个字符约1个token
                estimated_tokens = total_chars // 4
                usage = {"prompt_tokens": estimated_tokens, "total_tokens": estimated_tokens}
            elif model_type == ModelType.IMAGE:
                usage = {"total_tokens": 0}  # 图像生成没有token计数

        # 提取内容
        content = None
        if model_type == ModelType.COMPLETION:
            choices = response.get("choices", [])
            if choices:
                content = choices[0].get("text", "")
        elif model_type == ModelType.CHAT:
            choices = response.get("choices", [])
            if choices and choices[0].get("message"):
                content = choices[0]["message"].get("content", "")
        elif model_type == ModelType.EMBEDDING:
            embeddings = []
            for item in response.get("data", []):
                embeddings.append(item.get("embedding", []))
            content = embeddings
        elif model_type == ModelType.IMAGE:
            image_urls = []
            for item in response.get("data", []):
                if "url" in item:
                    image_urls.append(item["url"])
                elif "b64_json" in item:
                    image_urls.append(f"data:image/png;base64,{item['b64_json']}")
            content = image_urls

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

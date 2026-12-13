"""
本地模型适配器模块

提供与本地部署模型的集成，支持通过 HTTP API 访问本地部署的 AI 模型，如 Ollama、Llama.cpp、vLLM 等。
实现错误处理、结果缓存和批处理。
"""

import asyncio
import json
import logging
import os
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
logger = logging.getLogger("ai_integration.local_model_adapter")


class LocalModelAdapter(ModelAdapter):
    """
    本地部署模型适配器

    提供与本地模型服务的标准化接口，支持：
    - 文本补全
    - 聊天补全
    - 嵌入向量生成
    - 自动适应不同本地模型服务器的API格式
    - 错误处理
    - 响应缓存
    """

    # 支持的服务类型
    class ServiceType:
        OLLAMA = "ollama"
        LLAMACPP = "llamacpp"
        VLLM = "vllm"
        HF_TEXT_GENERATION = "hf_text_generation"
        HF_EMBEDDINGS = "hf_embeddings"
        CUSTOM = "custom"

    def __init__(self, config: Dict[str, Any]) -> None:
        """
        初始化本地模型适配器

        Args:
            config: 适配器配置，支持以下参数：
                - service_type: 服务类型 (ollama, llamacpp, vllm, hf_text_generation, hf_embeddings, custom)
                - api_base: API 基础URL
                - default_model: 默认模型名称
                - timeout: 请求超时时间
                - username: 基本认证用户名（可选）
                - password: 基本认证密码（可选）
                - api_format_config: API格式定义（仅自定义服务类型）
                - ...其他模型适配器支持的通用配置
        """
        super().__init__(config)

        self.service_type = config.get("service_type", self.ServiceType.OLLAMA)
        self.api_base = config.get("api_base", "http://localhost:11434")  # 默认为Ollama端口

        if not self.api_base:
            raise ValueError("API base URL is required for local model adapter")

        self.timeout = config.get("timeout", 120.0)  # 本地模型可能需要更长的超时时间

        # 基本认证信息
        self.username = config.get("username")
        self.password = config.get("password")

        # 自定义API格式配置
        self.api_format_config = config.get("api_format_config", {})

        # 创建HTTP客户端
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(self.timeout), headers=self._get_headers()
        )

        # 初始化端点映射
        self._initialize_endpoints()

    def _initialize_endpoints(self) -> None:
        """初始化API端点映射"""
        self.endpoints = {}
        base = self.api_base.rstrip("/")

        if self.service_type == self.ServiceType.OLLAMA:
            self.endpoints = {
                ModelType.CHAT: f"{base}/api/chat",
                ModelType.COMPLETION: f"{base}/api/generate",
                ModelType.EMBEDDING: f"{base}/api/embeddings",
            }
        elif self.service_type == self.ServiceType.LLAMACPP:
            self.endpoints = {
                ModelType.CHAT: f"{base}/v1/chat/completions",
                ModelType.COMPLETION: f"{base}/v1/completions",
                ModelType.EMBEDDING: f"{base}/v1/embeddings",
            }
        elif self.service_type == self.ServiceType.VLLM:
            self.endpoints = {
                ModelType.CHAT: f"{base}/v1/chat/completions",
                ModelType.COMPLETION: f"{base}/v1/completions",
                ModelType.EMBEDDING: None,  # vLLM默认不支持嵌入
            }
        elif self.service_type == self.ServiceType.HF_TEXT_GENERATION:
            self.endpoints = {
                ModelType.CHAT: f"{base}/generate",
                ModelType.COMPLETION: f"{base}/generate",
                ModelType.EMBEDDING: None,
            }
        elif self.service_type == self.ServiceType.HF_EMBEDDINGS:
            self.endpoints = {
                ModelType.CHAT: None,
                ModelType.COMPLETION: None,
                ModelType.EMBEDDING: f"{base}/embed",
            }
        elif self.service_type == self.ServiceType.CUSTOM:
            # 使用自定义配置
            self.endpoints = {
                ModelType.CHAT: self.api_format_config.get("chat_endpoint"),
                ModelType.COMPLETION: self.api_format_config.get("completion_endpoint"),
                ModelType.EMBEDDING: self.api_format_config.get("embedding_endpoint"),
            }

    def _get_headers(self) -> Dict[str, str]:
        """
        获取API请求头

        Returns:
            包含认证信息的HTTP头
        """
        headers = {"Content-Type": "application/json"}

        # 添加自定义头
        custom_headers = self.config.get("custom_headers", {})
        headers.update(custom_headers)

        return headers

    def _get_auth(self) -> Optional[Tuple[str, str]]:
        """
        获取基本认证信息

        Returns:
            包含用户名和密码的元组，或None
        """
        if self.username and self.password:
            return (self.username, self.password)
        return None

    def _get_endpoint(self, model_type: ModelType) -> Optional[str]:
        """
        获取API端点

        Args:
            model_type: 模型类型

        Returns:
            API端点URL

        Raises:
            ValueError: 不支持的模型类型
        """
        endpoint = self.endpoints.get(model_type)
        if endpoint is None:
            raise ValueError(
                f"Model type {model_type.value} is not supported by {self.service_type} service"
            )
        return endpoint

    def _format_ollama_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        将请求格式化为Ollama API格式

        Args:
            request: 标准请求

        Returns:
            Ollama格式的请求
        """
        model_type = ModelType(request["model_type"])
        ollama_request = {"model": request.get("model", self.default_model)}

        if model_type == ModelType.CHAT:
            ollama_request["messages"] = request.get("messages", [])

            # 复制通用参数
            for param in ["temperature", "top_p", "stream", "options"]:
                if param in request:
                    ollama_request[param] = request[param]

        elif model_type == ModelType.COMPLETION:
            ollama_request["prompt"] = request.get("prompt", "")

            # 复制通用参数
            for param in ["temperature", "top_p", "stream", "options"]:
                if param in request:
                    ollama_request[param] = request[param]

        elif model_type == ModelType.EMBEDDING:
            ollama_request["prompt"] = (
                request.get("texts", [""])[0]
                if isinstance(request.get("texts"), list)
                else request.get("texts", "")
            )

        return ollama_request

    def _format_llamacpp_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        将请求格式化为llama.cpp API格式

        Args:
            request: 标准请求

        Returns:
            llama.cpp格式的请求
        """
        model_type = ModelType(request["model_type"])
        llamacpp_request = {"model": request.get("model", self.default_model)}

        if model_type == ModelType.CHAT:
            llamacpp_request["messages"] = request.get("messages", [])

            # 复制通用参数
            for param in ["temperature", "top_p", "max_tokens", "stream", "stop"]:
                if param in request:
                    llamacpp_request[param] = request[param]

        elif model_type == ModelType.COMPLETION:
            llamacpp_request["prompt"] = request.get("prompt", "")

            # 复制通用参数
            for param in ["temperature", "top_p", "max_tokens", "stream", "stop"]:
                if param in request:
                    llamacpp_request[param] = request[param]

        elif model_type == ModelType.EMBEDDING:
            llamacpp_request["input"] = request.get("texts", [])

        return llamacpp_request

    def _format_vllm_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        将请求格式化为vLLM API格式

        Args:
            request: 标准请求

        Returns:
            vLLM格式的请求
        """
        # vLLM兼容OpenAI API格式
        model_type = ModelType(request["model_type"])
        vllm_request = {"model": request.get("model", self.default_model)}

        if model_type == ModelType.CHAT:
            vllm_request["messages"] = request.get("messages", [])

            # 复制通用参数
            for param in ["temperature", "top_p", "max_tokens", "stream", "stop"]:
                if param in request:
                    vllm_request[param] = request[param]

        elif model_type == ModelType.COMPLETION:
            vllm_request["prompt"] = request.get("prompt", "")

            # 复制通用参数
            for param in ["temperature", "top_p", "max_tokens", "stream", "stop"]:
                if param in request:
                    vllm_request[param] = request[param]

        return vllm_request

    def _format_hf_text_generation_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        将请求格式化为Hugging Face Text Generation API格式

        Args:
            request: 标准请求

        Returns:
            HF Text Generation格式的请求
        """
        hf_request = {}

        model_type = ModelType(request["model_type"])

        if model_type == ModelType.CHAT:
            # 转换消息格式为提示文本
            messages = request.get("messages", [])
            prompt = ""

            for message in messages:
                role = message.get("role", "")
                content = message.get("content", "")

                if role == "system":
                    prompt += f"System: {content}\n"
                elif role == "user":
                    prompt += f"User: {content}\n"
                elif role == "assistant":
                    prompt += f"Assistant: {content}\n"

            prompt += "Assistant:"
            hf_request["inputs"] = prompt

        elif model_type == ModelType.COMPLETION:
            hf_request["inputs"] = request.get("prompt", "")

        # 转换参数名称
        param_mapping = {
            "temperature": "temperature",
            "max_tokens": "max_new_tokens",
            "top_p": "top_p",
            "stop": "stop_sequences",
        }

        for our_param, hf_param in param_mapping.items():
            if our_param in request:
                hf_request["parameters"] = hf_request.get("parameters", {})
                hf_request["parameters"][hf_param] = request[our_param]

        return hf_request

    def _format_hf_embeddings_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        将请求格式化为Hugging Face Embeddings API格式

        Args:
            request: 标准请求

        Returns:
            HF Embeddings格式的请求
        """
        texts = request.get("texts", [])
        if not isinstance(texts, list):
            texts = [texts]

        return {"inputs": texts}

    def _format_custom_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        将请求格式化为自定义API格式

        Args:
            request: 标准请求

        Returns:
            自定义格式的请求
        """
        model_type = ModelType(request["model_type"])
        custom_request = {}

        # 获取适当的映射定义
        if model_type == ModelType.CHAT:
            mapping = self.api_format_config.get("chat_mapping", {})
        elif model_type == ModelType.COMPLETION:
            mapping = self.api_format_config.get("completion_mapping", {})
        elif model_type == ModelType.EMBEDDING:
            mapping = self.api_format_config.get("embedding_mapping", {})
        else:
            mapping = {}

        # 应用字段映射
        for our_field, custom_field in mapping.items():
            if our_field in request:
                # 支持嵌套字段路径，如 "parameters.temperature"
                parts = custom_field.split(".")

                if len(parts) == 1:
                    custom_request[parts[0]] = request[our_field]
                else:
                    # 处理嵌套字段
                    current = custom_request
                    for part in parts[:-1]:
                        if part not in current:
                            current[part] = {}
                        current = current[part]
                    current[parts[-1]] = request[our_field]

        # 如果映射中没有明确的模型字段，添加默认模型
        if "model" not in mapping and "model" not in custom_request:
            custom_request["model"] = request.get("model", self.default_model)

        return custom_request

    def _get_request_params(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        转换请求参数为特定服务格式

        Args:
            request: 标准请求参数

        Returns:
            符合特定服务API的请求参数
        """
        if self.service_type == self.ServiceType.OLLAMA:
            return self._format_ollama_request(request)
        if self.service_type == self.ServiceType.LLAMACPP:
            return self._format_llamacpp_request(request)
        if self.service_type == self.ServiceType.VLLM:
            return self._format_vllm_request(request)
        if self.service_type == self.ServiceType.HF_TEXT_GENERATION:
            return self._format_hf_text_generation_request(request)
        if self.service_type == self.ServiceType.HF_EMBEDDINGS:
            return self._format_hf_embeddings_request(request)
        if self.service_type == self.ServiceType.CUSTOM:
            return self._format_custom_request(request)
        raise ValueError(f"Unknown service type: {self.service_type}")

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

        # 尝试提取错误信息（不同服务有不同的格式）
        error_message = None
        if "error" in error_data:
            error = error_data["error"]
            if isinstance(error, str):
                error_message = error
            elif isinstance(error, dict) and "message" in error:
                error_message = error["message"]

        if not error_message:
            error_message = error_data.get("message", str(error_data))

        if response.status_code == 401 or response.status_code == 403:
            raise AuthenticationError(f"Authentication error: {error_message}")
        elif response.status_code == 404:
            if "model" in error_message.lower():
                model = error_data.get("model", "unknown model")
                raise ModelNotFoundError(f"Model not found: {error_message}", model=model)
            else:
                raise RequestError(f"Resource not found: {error_message}")
        elif response.status_code == 429:
            raise RateLimitError(f"Rate limit exceeded: {error_message}")
        elif response.status_code >= 400 and response.status_code < 500:
            raise InvalidRequestError(f"Invalid request: {error_message}")
        else:
            raise ModelServerError(
                f"Server error ({response.status_code}): {error_message}",
                status_code=response.status_code,
            )

    async def _send_request(self, request: Dict[str, Any]) -> Dict[str, Any]:
        """
        发送请求到本地模型服务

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
        auth = self._get_auth()

        try:
            response = await self.client.post(endpoint, json=params, auth=auth)

            if response.status_code != 200:
                self._handle_error_response(response)

            return response.json()
        except httpx.HTTPError as e:
            logger.error(f"HTTP error for request {request.get('request_id')}: {e!s}")
            raise RequestError(f"HTTP request failed: {e!s}", original_error=e)
        except json.JSONDecodeError as e:
            logger.error(f"JSON decode error for request {request.get('request_id')}: {e!s}")
            raise RequestError(f"Invalid JSON response: {e!s}", original_error=e)
        except Exception as e:
            logger.error(
                f"Unexpected error for request {request.get('request_id')}: {e!s}", exc_info=True
            )
            raise AdapterError(f"Unexpected error: {e!s}", original_error=e)

    def _extract_ollama_content(self, response: Dict[str, Any], model_type: ModelType) -> Any:
        """
        从Ollama响应中提取内容

        Args:
            response: Ollama响应
            model_type: 模型类型

        Returns:
            提取的内容
        """
        if model_type == ModelType.CHAT:
            message = response.get("message", {})
            return message.get("content", "")
        if model_type == ModelType.COMPLETION:
            return response.get("response", "")
        if model_type == ModelType.EMBEDDING:
            return response.get("embedding", [])
        return None

    def _extract_llamacpp_content(self, response: Dict[str, Any], model_type: ModelType) -> Any:
        """
        从llama.cpp响应中提取内容

        Args:
            response: llama.cpp响应
            model_type: 模型类型

        Returns:
            提取的内容
        """
        if model_type == ModelType.CHAT:
            choices = response.get("choices", [])
            if choices:
                message = choices[0].get("message", {})
                return message.get("content", "")
        elif model_type == ModelType.COMPLETION:
            choices = response.get("choices", [])
            if choices:
                return choices[0].get("text", "")
        elif model_type == ModelType.EMBEDDING:
            data = response.get("data", [])
            if data:
                embeddings = [item.get("embedding", []) for item in data]
                return embeddings
        return None

    def _extract_vllm_content(self, response: Dict[str, Any], model_type: ModelType) -> Any:
        """
        从vLLM响应中提取内容

        Args:
            response: vLLM响应
            model_type: 模型类型

        Returns:
            提取的内容
        """
        # vLLM使用与llama.cpp相同的响应格式
        return self._extract_llamacpp_content(response, model_type)

    def _extract_hf_text_generation_content(
        self, response: Dict[str, Any], model_type: ModelType
    ) -> Any:
        """
        从HF Text Generation响应中提取内容

        Args:
            response: HF响应
            model_type: 模型类型

        Returns:
            提取的内容
        """
        # HF Text Generation API可能返回列表或单个对象
        if isinstance(response, list):
            if response:
                return response[0].get("generated_text", "")
        else:
            return response.get("generated_text", "")
        return ""

    def _extract_hf_embeddings_content(self, response: Any, model_type: ModelType) -> Any:
        """
        从HF Embeddings响应中提取内容

        Args:
            response: HF响应
            model_type: 模型类型

        Returns:
            提取的内容
        """
        # HF Embeddings API直接返回嵌入矩阵
        if isinstance(response, list):
            return response
        return []

    def _extract_custom_content(self, response: Dict[str, Any], model_type: ModelType) -> Any:
        """
        从自定义响应中提取内容

        Args:
            response: 自定义响应
            model_type: 模型类型

        Returns:
            提取的内容
        """
        # 获取适当的响应路径配置
        if model_type == ModelType.CHAT:
            content_path = self.api_format_config.get("chat_content_path", "")
        elif model_type == ModelType.COMPLETION:
            content_path = self.api_format_config.get("completion_content_path", "")
        elif model_type == ModelType.EMBEDDING:
            content_path = self.api_format_config.get("embedding_content_path", "")
        else:
            content_path = ""

        if not content_path:
            return response  # 如果没有定义路径，返回完整响应

        # 处理嵌套路径，如 "choices[0].text"
        try:
            parts = content_path.split(".")
            current = response

            for part in parts:
                # 检查是否有数组索引，如 "choices[0]"
                if "[" in part and "]" in part:
                    array_name, idx_str = part.split("[", 1)
                    idx = int(idx_str.rstrip("]"))
                    current = current.get(array_name, [])[idx]
                else:
                    current = current.get(part, {})

            return current
        except (KeyError, IndexError, ValueError, TypeError):
            logger.warning(f"Failed to extract content using path: {content_path}")
            return None

    def _extract_content(self, response: Dict[str, Any], request: Dict[str, Any]) -> Any:
        """
        从响应中提取内容

        Args:
            response: API响应
            request: 原始请求

        Returns:
            提取的内容
        """
        model_type = ModelType(request["model_type"])

        if self.service_type == self.ServiceType.OLLAMA:
            return self._extract_ollama_content(response, model_type)
        if self.service_type == self.ServiceType.LLAMACPP:
            return self._extract_llamacpp_content(response, model_type)
        if self.service_type == self.ServiceType.VLLM:
            return self._extract_vllm_content(response, model_type)
        if self.service_type == self.ServiceType.HF_TEXT_GENERATION:
            return self._extract_hf_text_generation_content(response, model_type)
        if self.service_type == self.ServiceType.HF_EMBEDDINGS:
            return self._extract_hf_embeddings_content(response, model_type)
        if self.service_type == self.ServiceType.CUSTOM:
            return self._extract_custom_content(response, model_type)
        return None

    def _estimate_token_usage(
        self, request: Dict[str, Any], response_content: Any
    ) -> Dict[str, int]:
        """
        估算token用量

        Args:
            request: 请求参数
            response_content: 响应内容

        Returns:
            token用量统计
        """
        model_type = ModelType(request["model_type"])

        # 粗略估计：每4个字符约1个token
        prompt_tokens = 0
        completion_tokens = 0

        if model_type == ModelType.CHAT:
            # 估算提示tokens
            for message in request.get("messages", []):
                content = message.get("content", "")
                prompt_tokens += len(content) // 4

            # 估算完成tokens
            if isinstance(response_content, str):
                completion_tokens = len(response_content) // 4

        elif model_type == ModelType.COMPLETION:
            prompt = request.get("prompt", "")
            prompt_tokens = len(prompt) // 4

            if isinstance(response_content, str):
                completion_tokens = len(response_content) // 4

        elif model_type == ModelType.EMBEDDING:
            texts = request.get("texts", [])
            if isinstance(texts, list):
                for text in texts:
                    prompt_tokens += len(text) // 4
            else:
                prompt_tokens = len(texts) // 4

        # 确保至少为1
        prompt_tokens = max(1, prompt_tokens)
        completion_tokens = max(1, completion_tokens)

        return {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        }

    async def _process_response(self, request: Dict[str, Any], response: Any) -> ModelResponse:
        """
        处理本地模型服务响应

        Args:
            request: 原始请求
            response: API响应

        Returns:
            标准化的响应对象
        """
        # 提取内容
        content = self._extract_content(response, request)

        # 解析模型名称
        model = response.get("model", request.get("model", self.default_model))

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

    # 选择性覆盖方法，取决于服务支持的功能

    async def multimodal_completion(
        self, messages: List[Dict[str, Any]], model: Optional[str] = None, **kwargs: Any
    ) -> ModelResponse[str]:
        """
        多模态补全（本地模型可能不支持）

        Raises:
            NotImplementedError: 本地模型服务不支持多模态
        """
        if (
            self.service_type in [self.ServiceType.OLLAMA, self.ServiceType.LLAMACPP]
            and ModelType.MULTIMODAL in self.endpoints
        ):
            # 使用标准处理流程
            return await super().multimodal_completion(messages, model, **kwargs)
        raise NotImplementedError(
            f"Multimodal completion not supported by {self.service_type} service"
        )

    async def generate_image(
        self, prompt: str, model: Optional[str] = None, **kwargs: Any
    ) -> ModelResponse[List[str]]:
        """
        生成图像（本地模型可能不支持）

        Raises:
            NotImplementedError: 本地模型服务不支持图像生成
        """
        if (
            self.service_type in [self.ServiceType.OLLAMA, self.ServiceType.CUSTOM]
            and ModelType.IMAGE in self.endpoints
        ):
            # 使用标准处理流程
            return await super().generate_image(prompt, model, **kwargs)
        raise NotImplementedError(f"Image generation not supported by {self.service_type} service")

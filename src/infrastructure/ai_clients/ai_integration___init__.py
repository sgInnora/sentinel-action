"""
AI 模型服务集成模块

提供与各种 AI 模型服务的统一接口，支持 OpenAI、Claude 和本地模型部署。
实现了统一请求规范、错误处理机制、结果缓存与批处理。
"""

from .claude_adapter import ClaudeAdapter
from .local_model_adapter import LocalModelAdapter
from .model_adapter import (
    AdapterError,
    AuthenticationError,
    BatchProcessor,
    InvalidRequestError,
    ModelAdapter,
    ModelCache,
    ModelNotFoundError,
    ModelResponse,
    ModelServerError,
    ModelType,
    RateLimitError,
    RequestError,
)
from .openai_adapter import OpenAIAdapter


__version__ = "0.3.8-beta"
__all__ = [
    # 基础适配器
    "ModelAdapter",
    "ModelType",
    "ModelResponse",
    "ModelCache",
    "BatchProcessor",
    # 错误类型
    "AdapterError",
    "RequestError",
    "AuthenticationError",
    "RateLimitError",
    "ModelNotFoundError",
    "ModelServerError",
    "InvalidRequestError",
    # 适配器实现
    "OpenAIAdapter",
    "ClaudeAdapter",
    "LocalModelAdapter",
]

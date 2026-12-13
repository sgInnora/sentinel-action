#!/usr/bin/env python3
"""
AI模型调用器
-----------

提供统一的接口调用不同的AI模型，支持OpenAI、Claude和本地模型。
"""

import asyncio
import json
import logging
import os
from typing import Any, Dict, List, Optional, Union

import aiohttp


# 设置日志
logger = logging.getLogger("model_invoker")

# 支持的模型列表
SUPPORTED_MODELS = {
    "gpt-4": {"provider": "openai", "type": "chat", "max_tokens": 8192, "temperature": 0.0},
    "gpt-3.5-turbo": {"provider": "openai", "type": "chat", "max_tokens": 4096, "temperature": 0.0},
    "claude-3-opus": {
        "provider": "anthropic",
        "type": "chat",
        "max_tokens": 8192,
        "temperature": 0.0,
    },
    "claude-3-sonnet": {
        "provider": "anthropic",
        "type": "chat",
        "max_tokens": 4096,
        "temperature": 0.0,
    },
    "llama3-70b": {"provider": "ollama", "type": "chat", "max_tokens": 4096, "temperature": 0.0},
}


def select_model(preference: Optional[str] = None) -> str:
    """
    根据偏好选择可用的模型

    Args:
        preference: 偏好的模型名称

    Returns:
        可用的模型名称
    """
    # 检查环境变量
    openai_api_key = os.environ.get("OPENAI_API_KEY")
    anthropic_api_key = os.environ.get("ANTHROPIC_API_KEY")

    # 如果指定了偏好且API密钥可用，使用偏好模型
    if preference and preference in SUPPORTED_MODELS:
        model_info = SUPPORTED_MODELS[preference]
        if model_info["provider"] == "openai" and openai_api_key:
            return preference
        if model_info["provider"] == "anthropic" and anthropic_api_key:
            return preference
        if model_info["provider"] == "ollama":
            # 检查Ollama可用性
            try:
                import requests

                response = requests.get("http://localhost:11434/api/tags", timeout=5)
                if response.status_code == 200:
                    models = response.json().get("models", [])
                    model_name = preference.split(":", 1)[0] if ":" in preference else preference
                    if any(m["name"] == model_name for m in models):
                        return preference
            except Exception:
                pass

    # 如果没有偏好或偏好不可用，按优先级选择
    if openai_api_key:
        return "gpt-4" if "gpt-4" in SUPPORTED_MODELS else "gpt-3.5-turbo"
    if anthropic_api_key:
        return "claude-3-opus" if "claude-3-opus" in SUPPORTED_MODELS else "claude-3-sonnet"

    # 检查Ollama可用性
    try:
        import requests

        response = requests.get("http://localhost:11434/api/tags", timeout=5)
        if response.status_code == 200:
            models = response.json().get("models", [])
            if models:
                # 首选Llama3-70B
                if any(m["name"] == "llama3-70b" for m in models):
                    return "llama3-70b"
                # 否则使用第一个可用模型
                return models[0]["name"]
    except Exception:
        pass

    # 如果没有可用模型，返回None
    return None


class ModelInvoker:
    """AI模型调用器"""

    def __init__(self, model_name: str) -> None:
        """
        初始化模型调用器

        Args:
            model_name: 模型名称
        """
        self.model_name = model_name
        self.session = None

        # 初始化模型配置
        if model_name in SUPPORTED_MODELS:
            self.model_config = SUPPORTED_MODELS[model_name]
        else:
            # 默认配置
            self.model_config = {
                "provider": "openai",
                "type": "chat",
                "max_tokens": 4096,
                "temperature": 0.0,
            }

        logger.info(f"初始化模型调用器: {model_name}")

    async def initialize(self) -> None:
        """初始化会话"""
        if self.session is None:
            self.session = aiohttp.ClientSession()

    async def invoke(self, prompt: str, max_tokens: Optional[int] = None) -> str:
        """
        调用AI模型

        Args:
            prompt: 提示词
            max_tokens: 最大生成令牌数

        Returns:
            模型响应
        """
        await self.initialize()

        try:
            provider = self.model_config["provider"]

            if provider == "openai":
                return await self._invoke_openai(prompt, max_tokens)
            if provider == "anthropic":
                return await self._invoke_anthropic(prompt, max_tokens)
            if provider == "ollama":
                return await self._invoke_ollama(prompt, max_tokens)
            raise ValueError(f"不支持的AI提供商: {provider}")

        except Exception as e:
            logger.error(f"调用模型时出错: {e!s}")
            raise

    async def _invoke_openai(self, prompt: str, max_tokens: Optional[int] = None) -> str:
        """调用OpenAI API"""
        api_key = os.environ.get("OPENAI_API_KEY")
        if not api_key:
            raise ValueError("未设置OPENAI_API_KEY环境变量")

        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}

        data = {
            "model": self.model_name,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": self.model_config["temperature"],
            "max_tokens": max_tokens or self.model_config["max_tokens"],
        }

        async with self.session.post(
            "https://api.openai.com/v1/chat/completions", headers=headers, json=data
        ) as response:
            if response.status != 200:
                error_text = await response.text()
                raise Exception(f"OpenAI API错误: {response.status} - {error_text}")

            result = await response.json()
            return result["choices"][0]["message"]["content"]

    async def _invoke_anthropic(self, prompt: str, max_tokens: Optional[int] = None) -> str:
        """调用Anthropic API"""
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            raise ValueError("未设置ANTHROPIC_API_KEY环境变量")

        headers = {
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        }

        data = {
            "model": self.model_name,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": self.model_config["temperature"],
            "max_tokens": max_tokens or self.model_config["max_tokens"],
        }

        async with self.session.post(
            "https://api.anthropic.com/v1/messages", headers=headers, json=data
        ) as response:
            if response.status != 200:
                error_text = await response.text()
                raise Exception(f"Anthropic API错误: {response.status} - {error_text}")

            result = await response.json()
            return result["content"][0]["text"]

    async def _invoke_ollama(self, prompt: str, max_tokens: Optional[int] = None) -> str:
        """调用Ollama API"""
        data = {
            "model": self.model_name,
            "prompt": prompt,
            "temperature": self.model_config["temperature"],
            "num_predict": max_tokens or self.model_config["max_tokens"],
        }

        async with self.session.post("http://localhost:11434/api/generate", json=data) as response:
            if response.status != 200:
                error_text = await response.text()
                raise Exception(f"Ollama API错误: {response.status} - {error_text}")

            # Ollama返回流式响应，需要累积
            full_response = ""
            async for line in response.content:
                if not line:
                    continue

                try:
                    chunk = json.loads(line)
                    if "response" in chunk:
                        full_response += chunk["response"]
                except Exception:
                    pass

            return full_response

    async def close(self) -> None:
        """关闭会话"""
        if self.session:
            await self.session.close()
            self.session = None

"""
AI 模型服务适配器基本使用示例

本示例展示了如何使用各种模型适配器的基本功能：
1. OpenAI适配器使用
2. Claude适配器使用
3. 本地模型适配器使用
4. 错误处理示例
"""

import asyncio
import json
import os
from typing import Any, Dict, List, Optional

from ..claude_adapter import ClaudeAdapter
from ..local_model_adapter import LocalModelAdapter
from ..model_adapter import (
    AdapterError,
    AuthenticationError,
    ModelNotFoundError,
    ModelResponse,
    RateLimitError,
)
from ..openai_adapter import OpenAIAdapter


async def demo_openai() -> None:
    """OpenAI 适配器示例"""
    if not os.environ.get("OPENAI_API_KEY"):
        print("需要设置OPENAI_API_KEY环境变量")
        return

    print("\n===== OpenAI 适配器示例 =====")

    # 配置适配器
    config = {
        "api_key": os.environ.get("OPENAI_API_KEY"),
        "default_model": "gpt-3.5-turbo",
        "cache_enabled": True,
        "cache_capacity": 100,
        "max_retries": 3,
    }

    async with OpenAIAdapter(config) as openai:
        try:
            print("1. 聊天补全示例")
            messages = [
                {"role": "system", "content": "你是一个有用的助手。"},
                {"role": "user", "content": "Python中如何读取文件？"},
            ]

            chat_response = await openai.chat_completion(messages)
            print(f"模型: {chat_response.model}")
            print(f"响应时间: {chat_response.response_ms}ms")
            print(f"Token使用: {chat_response.usage}")
            print(f"内容: {chat_response.content[:300]}...\n")

            # 测试缓存
            print("2. 缓存测试 (相同请求)")
            start = asyncio.get_running_loop().time()
            cache_response = await openai.chat_completion(messages)
            duration = (asyncio.get_running_loop().time() - start) * 1000
            print(f"缓存响应时间: {duration:.2f}ms (vs 原始请求: {chat_response.response_ms}ms)")
            print(f"缓存大小: {openai.get_cache_size()}\n")

            print("3. 文本补全示例")
            completion_response = await openai.text_completion("Python中读取文件的方法是：")
            print(f"内容: {completion_response.content[:200]}...\n")

            print("4. 嵌入向量生成示例")
            texts = ["Python是一种编程语言", "机器学习使用算法来分析数据"]
            embedding_response = await openai.generate_embeddings(
                texts, model="text-embedding-3-small"
            )
            for i, embedding in enumerate(embedding_response.content):
                print(f"文本 {i + 1} 嵌入向量维度: {len(embedding)}")
            print(f"向量示例 (前5维): {embedding_response.content[0][:5]}\n")

            print("5. 图像生成示例")
            try:
                image_response = await openai.generate_image(
                    "一只蓝色的猫在月球上散步", model="dall-e-3", size="1024x1024"
                )
                print(f"生成了 {len(image_response.content)} 张图像")
                print(f"图像URL: {image_response.content[0][:100]}...\n")
            except Exception as e:
                print(f"图像生成失败: {e}\n")

        except AdapterError as e:
            print(f"OpenAI API 错误: {e}")


async def demo_claude() -> None:
    """Claude 适配器示例"""
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("需要设置ANTHROPIC_API_KEY环境变量")
        return

    print("\n===== Claude 适配器示例 =====")

    # 配置适配器
    config = {
        "api_key": os.environ.get("ANTHROPIC_API_KEY"),
        "default_model": "claude-3-opus-20240229",
        "cache_enabled": True,
    }

    async with ClaudeAdapter(config) as claude:
        try:
            print("1. 聊天补全示例")
            messages = [
                {"role": "system", "content": "你是一个有用的助手。"},
                {"role": "user", "content": "用Python写一个计算斐波那契数列的函数。"},
            ]

            chat_response = await claude.chat_completion(messages)
            print(f"模型: {chat_response.model}")
            print(f"响应时间: {chat_response.response_ms}ms")
            print(f"Token使用: {chat_response.usage}")
            print(f"内容: {chat_response.content[:300]}...\n")

            print("2. 文本补全示例")
            text_response = await claude.text_completion("解释什么是机器学习？")
            print(f"内容: {text_response.content[:200]}...\n")

            print("3. 不支持的功能测试")
            try:
                await claude.generate_embeddings(["测试文本"])
                print("嵌入向量生成成功 (意外)")
            except NotImplementedError as e:
                print(f"预期错误: {e}")

        except AdapterError as e:
            print(f"Claude API 错误: {e}")


async def demo_local_model() -> None:
    """本地模型适配器示例"""
    print("\n===== 本地模型适配器示例 =====")

    # 配置适配器 (Ollama)
    config = {
        "service_type": "ollama",
        "api_base": "http://localhost:11434",
        "default_model": "llama3",
        "timeout": 60.0,
    }

    # 创建适配器
    try:
        local_model = LocalModelAdapter(config)
    except Exception as e:
        print(f"无法初始化本地模型适配器: {e}")
        print("请确保Ollama正在运行，或修改API基础URL")
        return

    try:
        print("1. 聊天补全示例")
        messages = [
            {"role": "system", "content": "你是一个有用的助手。"},
            {"role": "user", "content": "简要介绍大语言模型的工作原理。"},
        ]

        chat_response = await local_model.chat_completion(messages)
        print(f"模型: {chat_response.model}")
        print(f"响应时间: {chat_response.response_ms}ms")
        print(f"Token使用: {chat_response.usage}")
        print(f"内容: {chat_response.content[:300]}...\n")

        print("2. 文本补全示例")
        text_response = await local_model.text_completion("机器学习的主要类型包括：")
        print(f"内容: {text_response.content[:200]}...\n")

        print("3. 嵌入向量生成尝试")
        try:
            embedding_response = await local_model.generate_embeddings(["测试文本"])
            print(f"嵌入向量维度: {len(embedding_response.content[0])}")
            print(f"向量示例 (前5维): {embedding_response.content[0][:5]}\n")
        except Exception as e:
            print(f"嵌入向量生成失败: {e}\n")

    except AdapterError as e:
        print(f"本地模型API错误: {e}")
    finally:
        await local_model.close()


async def demo_error_handling() -> None:
    """错误处理示例"""
    if not os.environ.get("OPENAI_API_KEY"):
        print("需要设置OPENAI_API_KEY环境变量以运行错误处理示例")
        return

    print("\n===== 错误处理示例 =====")

    # 使用错误的API密钥
    config = {"api_key": "invalid-api-key", "default_model": "gpt-3.5-turbo"}

    adapter = OpenAIAdapter(config)

    try:
        print("1. 认证错误示例")
        messages = [{"role": "user", "content": "Hello"}]

        try:
            await adapter.chat_completion(messages)
        except AuthenticationError as e:
            print(f"预期的认证错误: {e.message}")
            print(f"错误代码: {e.code}")

        # 使用不存在的模型
        print("\n2. 模型不存在错误示例")

        # 恢复有效的API密钥
        adapter.api_key = os.environ.get("OPENAI_API_KEY")

        try:
            await adapter.chat_completion(messages, model="nonexistent-model")
        except ModelNotFoundError as e:
            print(f"预期的模型错误: {e.message}")
            print(f"错误的模型: {e.model}")

        # 模拟速率限制
        print("\n3. 速率限制错误处理")
        config["max_retries"] = 2
        config["retry_base_delay"] = 0.1  # 快速重试以便示例

        # 这只是一个模拟，实际上不会触发速率限制
        print("注意: 这只是重试机制的演示，不会实际触发速率限制")

        async def mock_send_request(self, request: Any) -> Any:
            if not hasattr(self, "_retry_count"):
                self._retry_count = 0

            if self._retry_count < 1:
                self._retry_count += 1
                raise RateLimitError("模拟速率限制错误", retry_after=0.1)
            return {"choices": [{"message": {"content": "重试成功响应"}}]}

        # 保存原始方法
        original_send = adapter._send_request

        # 使用模拟方法
        adapter._send_request = mock_send_request.__get__(adapter, OpenAIAdapter)

        try:
            response = await adapter.chat_completion(messages)
            print(f"重试成功: {response.content}")
        except RateLimitError as e:
            print(f"所有重试失败: {e.message}")
        finally:
            # 恢复原始方法
            adapter._send_request = original_send

    except Exception as e:
        print(f"未预期的错误: {e}")
    finally:
        await adapter.close()


async def main() -> None:
    """主函数"""
    # 运行各个示例
    await demo_openai()
    await demo_claude()
    await demo_local_model()
    await demo_error_handling()


if __name__ == "__main__":
    # 设置环境变量（实际使用时通过环境设置）
    # os.environ["OPENAI_API_KEY"] = "your-openai-api-key"
    # os.environ["ANTHROPIC_API_KEY"] = "your-anthropic-api-key"

    asyncio.run(main())

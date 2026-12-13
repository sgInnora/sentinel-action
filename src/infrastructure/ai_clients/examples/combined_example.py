"""
AI 模型服务适配器组合使用示例

本示例展示如何使用多个不同模型服务进行组合操作，包括：
1. 使用不同模型进行相同查询
2. 交叉验证结果
3. 创建模型链（使用一个模型的输出作为另一个模型的输入）
4. 处理错误和重试逻辑
"""

import asyncio
import json
import os
import time
from typing import Any, Dict, List, Optional

from ..claude_adapter import ClaudeAdapter
from ..local_model_adapter import LocalModelAdapter
from ..model_adapter import ModelResponse
from ..openai_adapter import OpenAIAdapter


class ModelEnsemble:
    """
    模型集成类

    组合多个模型服务，实现高级功能如交叉验证、投票和链式调用。
    """

    def __init__(self) -> None:
        """初始化模型集合"""
        # 初始化适配器
        self.adapters = {}
        self.initialize_adapters()

    def initialize_adapters(self) -> None:
        """初始化各种模型适配器"""
        # OpenAI 适配器
        if os.environ.get("OPENAI_API_KEY"):
            openai_config = {
                "api_key": os.environ.get("OPENAI_API_KEY"),
                "default_model": "gpt-4-turbo",
                "cache_enabled": True,
                "cache_capacity": 100,
                "max_retries": 3,
            }
            self.adapters["openai"] = OpenAIAdapter(openai_config)

        # Claude 适配器
        if os.environ.get("ANTHROPIC_API_KEY"):
            claude_config = {
                "api_key": os.environ.get("ANTHROPIC_API_KEY"),
                "default_model": "claude-3-opus-20240229",
                "cache_enabled": True,
            }
            self.adapters["claude"] = ClaudeAdapter(claude_config)

        # 本地模型适配器 (Ollama)
        try:
            local_config = {
                "service_type": "ollama",
                "api_base": "http://localhost:11434",
                "default_model": "llama3",
                "cache_enabled": True,
                "timeout": 60.0,
            }
            self.adapters["local"] = LocalModelAdapter(local_config)
        except Exception as e:
            print(f"无法初始化本地模型适配器: {e}")

    async def close(self) -> None:
        """关闭所有适配器"""
        close_tasks = []
        for adapter in self.adapters.values():
            close_tasks.append(adapter.close())
        await asyncio.gather(*close_tasks)

    async def query_all_models(
        self, prompt: str, system_message: Optional[str] = None
    ) -> Dict[str, ModelResponse]:
        """
        向所有可用模型发送相同的查询

        Args:
            prompt: 用户提示
            system_message: 系统消息（可选）

        Returns:
            各模型的响应字典
        """
        # 准备消息
        messages = []
        if system_message:
            messages.append({"role": "system", "content": system_message})
        messages.append({"role": "user", "content": prompt})

        # 为每个适配器创建任务
        tasks = {}
        for name, adapter in self.adapters.items():
            tasks[name] = asyncio.create_task(adapter.chat_completion(messages))

        # 等待所有任务完成
        results = {}
        for name, task in tasks.items():
            try:
                results[name] = await task
            except Exception as e:
                print(f"模型 {name} 查询失败: {e}")
                results[name] = None

        return results

    async def cross_validate(
        self, prompt: str, system_message: Optional[str] = None, min_agreement: int = 2
    ) -> Dict[str, Any]:
        """
        使用多个模型进行交叉验证

        Args:
            prompt: 用户提示
            system_message: 系统消息（可选）
            min_agreement: 最小一致模型数（默认2）

        Returns:
            交叉验证结果
        """
        # 获取所有模型的响应
        responses = await self.query_all_models(prompt, system_message)

        # 提取响应内容
        contents = {}
        for name, response in responses.items():
            if response:
                contents[name] = response.content

        # 分析一致性
        all_contents = list(contents.values())
        consistent = len(all_contents) >= min_agreement

        # 对模型响应进行简单的相似度比较
        similar_responses = []
        if consistent:
            # 这只是一个简单的示例 - 实际应用中可能需要更复杂的相似度分析
            for i, content1 in enumerate(all_contents):
                for content2 in all_contents[i + 1 :]:
                    if self._simple_similarity(content1, content2) > 0.5:
                        similar_responses.append((content1, content2))

        # 返回结果
        return {
            "responses": contents,
            "consistent": consistent and similar_responses,
            "similar_responses": len(similar_responses),
            "total_models": len(contents),
        }

    def _simple_similarity(self, text1: str, text2: str) -> float:
        """
        计算文本相似度的简单实现

        Args:
            text1: 第一个文本
            text2: 第二个文本

        Returns:
            相似度分数 (0-1)
        """
        # 这只是一个简化的相似度计算 - 实际应用可能需要更好的算法
        words1 = set(text1.lower().split())
        words2 = set(text2.lower().split())

        if not words1 or not words2:
            return 0.0

        intersection = words1.intersection(words2)
        union = words1.union(words2)

        return len(intersection) / len(union)

    async def model_chain(
        self, initial_prompt: str, model_sequence: List[str], system_message: Optional[str] = None
    ) -> List[ModelResponse]:
        """
        创建模型链，一个模型的输出作为下一个模型的输入

        Args:
            initial_prompt: 初始提示
            model_sequence: 模型序列（适配器名称列表）
            system_message: 系统消息（可选）

        Returns:
            响应序列
        """
        current_prompt = initial_prompt
        results = []

        # 准备系统消息
        messages = []
        if system_message:
            messages.append({"role": "system", "content": system_message})

        # 依次使用每个模型
        for model_name in model_sequence:
            if model_name not in self.adapters:
                print(f"警告: 模型 {model_name} 不可用，跳过")
                continue

            # 更新消息
            messages = [m for m in messages if m.get("role") == "system"]
            messages.append({"role": "user", "content": current_prompt})

            # 使用当前模型
            response = await self.adapters[model_name].chat_completion(messages)
            results.append(response)

            # 使用当前响应作为下一个提示
            current_prompt = response.content

        return results

    async def batch_embedding(self, texts: List[str]) -> Dict[str, List[List[float]]]:
        """
        使用可用的嵌入模型生成文本嵌入

        Args:
            texts: 文本列表

        Returns:
            各模型生成的嵌入向量
        """
        results = {}

        # 使用OpenAI生成嵌入（如果可用）
        if "openai" in self.adapters:
            try:
                response = await self.adapters["openai"].generate_embeddings(
                    texts, model="text-embedding-3-small"
                )
                results["openai"] = response.content
            except Exception as e:
                print(f"OpenAI嵌入生成失败: {e}")

        # 尝试使用本地嵌入模型（如果可用）
        if "local" in self.adapters:
            try:
                local_results = []
                # 本地模型可能需要一个一个处理
                for text in texts:
                    response = await self.adapters["local"].generate_embeddings([text])
                    if response.content:
                        local_results.append(response.content[0])
                if local_results:
                    results["local"] = local_results
            except Exception as e:
                print(f"本地嵌入生成失败: {e}")

        return results


async def main() -> None:
    """主函数"""
    # 创建模型集成
    ensemble = ModelEnsemble()

    try:
        print("\n===== 多模型查询示例 =====")
        results = await ensemble.query_all_models(
            "解释量子计算的基本原理", "你是一位物理学教授，用简单的语言回答问题。"
        )

        for name, response in results.items():
            if response:
                print(f"\n--- {name.upper()} ({response.model}) ---")
                print(f"{response.content[:300]}...")
                print(f"Token使用: {response.usage}")
                print(f"响应时间: {response.response_ms}ms")

        print("\n===== 交叉验证示例 =====")
        validation = await ensemble.cross_validate(
            "2+2=?", "只回答问题中的数学计算结果，不要解释。"
        )

        print(f"一致性: {'是' if validation['consistent'] else '否'}")
        print(f"相似响应数: {validation['similar_responses']}")
        print(f"总模型数: {validation['total_models']}")

        for name, content in validation["responses"].items():
            print(f"{name}: {content}")

        print("\n===== 模型链示例 =====")
        chain_results = await ensemble.model_chain(
            "什么是机器学习？", ["openai", "claude", "local"], "总结前一个回答并补充额外信息。"
        )

        for i, response in enumerate(chain_results):
            print(f"\n链节点 {i + 1} ({response.model}):")
            print(f"{response.content[:200]}...")

        print("\n===== 批量嵌入示例 =====")
        texts = [
            "人工智能是计算机科学的一个分支",
            "机器学习是AI的核心技术之一",
            "深度学习使用神经网络进行模式识别",
        ]
        embeddings = await ensemble.batch_embedding(texts)

        for model, vectors in embeddings.items():
            print(f"\n{model}嵌入维度:")
            for i, vector in enumerate(vectors):
                dims = len(vector)
                print(f"  文本{i + 1}: {dims}维向量 [首5维: {vector[:5]}...]")

    except Exception as e:
        print(f"运行示例时出错: {e}")
    finally:
        # 关闭所有适配器
        await ensemble.close()


if __name__ == "__main__":
    # 设置环境变量
    # os.environ["OPENAI_API_KEY"] = "your-openai-api-key"
    # os.environ["ANTHROPIC_API_KEY"] = "your-anthropic-api-key"

    asyncio.run(main())

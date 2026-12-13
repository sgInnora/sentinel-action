"""
Qwen-Agent替代方案 for AutoGDB
@author: AI安全分析系统
"""

import asyncio
import logging
from typing import Any, Dict, List, Optional

import httpx


logger = logging.getLogger(__name__)


class QwenAutoGDB:
    """使用Qwen-Agent的AutoGDB替代实现"""

    def __init__(self, server: str, port: str) -> None:
        """
        使用Qwen-Agent替代LangChain的AutoGDB实现
        """
        self.server = server
        self.port = port
        self.server_body = f"{self.server}:{self.port}"

        # 初始化Qwen客户端
        try:
            from ai_service.enhanced_llm_client import enhanced_llm_client

            self.qwen_client = enhanced_llm_client
            self.qwen_available = True
            logger.info("Qwen客户端初始化成功")
        except ImportError:
            logger.warning("Qwen客户端不可用，使用基础实现")
            self.qwen_client = None
            self.qwen_available = False

    async def gdb_send(self, command: str = None) -> str:
        """
        发送命令到本地服务器并等待响应
        命令作为查询参数'instruction'发送到'/instruct/'端点
        """
        if not command:
            return "No command provided"

        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    f"http://{self.server_body}/instruct/",
                    params={"instruction": command},
                    timeout=30.0,
                )
                return response.text
        except Exception as e:
            logger.error(f"GDB命令发送失败: {e}")
            return f"Error: {e!s}"

    async def analyze_with_qwen(self, gdb_output: str, context: str = "") -> str:
        """
        使用Qwen-Agent分析GDB输出
        """
        if not self.qwen_available:
            return f"分析结果: {gdb_output}"

        try:
            analysis_prompt = f"""
作为一个GDB调试专家，请分析以下GDB输出：

上下文: {context}
GDB输出: {gdb_output}

请提供：
1. 输出的含义分析
2. 可能的安全问题
3. 下一步调试建议
4. 相关的内存布局信息
"""

            response = await self.qwen_client.generate_text(
                prompt=analysis_prompt,
                model_id="qwen-plus",
                system_prompt="你是一个专业的GDB调试和二进制分析专家",
                max_tokens=1000,
            )

            return response if response else gdb_output

        except Exception as e:
            logger.error(f"Qwen分析失败: {e}")
            return f"分析失败，原始输出: {gdb_output}"

    def get_gdb_tool(self) -> Dict[str, Any]:
        """
        返回GDB工具配置，替代LangChain Tool
        """
        return {
            "name": "gdb_command",
            "description": "Execute GDB commands and analyze output",
            "function": self.gdb_send,
            "analyzer": self.analyze_with_qwen,
            "server": self.server_body,
        }

    def tool(self) -> Dict[str, Any]:
        """兼容性方法：返回GDB工具配置"""
        return self.get_gdb_tool()

    async def intelligent_debug_session(
        self, target_binary: str, analysis_goals: List[str]
    ) -> Dict[str, Any]:
        """
        智能调试会话，使用Qwen-Agent指导调试流程
        """
        session_results = {
            "target": target_binary,
            "goals": analysis_goals,
            "commands_executed": [],
            "findings": [],
            "recommendations": [],
        }

        if not self.qwen_available:
            logger.warning("Qwen不可用，使用基础调试流程")
            return session_results

        try:
            # 使用Qwen生成调试策略
            strategy_prompt = f"""
为目标二进制文件 {target_binary} 制定GDB调试策略。

分析目标:
{chr(10).join(f"- {goal}" for goal in analysis_goals)}

请提供：
1. 推荐的GDB命令序列
2. 关键检查点
3. 预期的输出模式
4. 安全分析重点

格式化为JSON，包含commands数组和analysis_points数组。
"""

            strategy_response = await self.qwen_client.generate_text(
                prompt=strategy_prompt,
                model_id="qwen-plus",
                system_prompt="你是一个专业的二进制安全分析师",
                json_response=True,
                max_tokens=800,
            )

            if strategy_response:
                session_results["qwen_strategy"] = strategy_response
                logger.info("Qwen调试策略生成成功")

        except Exception as e:
            logger.error(f"Qwen策略生成失败: {e}")

        return session_results


class QwenStreamingHandler:
    """Qwen流式输出处理器，替代LangChain StreamingStdOutCallbackHandler"""

    def __init__(self, prefix_tokens: Optional[List[str]] = None) -> None:
        self.prefix_tokens = prefix_tokens or ["_input", '":']
        self.last_tokens = []
        self.output_buffer = []

    def on_token(self, token: str) -> None:
        """处理新token"""
        self.last_tokens.append(token)
        self.output_buffer.append(token)

        # 保持最近的token数量
        if len(self.last_tokens) > 10:
            self.last_tokens.pop(0)

    def get_output(self) -> str:
        """获取完整输出"""
        return "".join(self.output_buffer)

    def reset(self) -> None:
        """重置处理器"""
        self.last_tokens.clear()
        self.output_buffer.clear()

"""
GDB分析器
--------

专门用于分析GDB调试输出的组件，结合Claude进行高级分析，并将分析结果用于微调本地模型。
"""

import json
import logging
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple, Union

from .learning_manager import LearningManager


# 配置日志
logger = logging.getLogger(__name__)


class GdbAnalyzer:
    """GDB调试输出分析器"""

    def __init__(
        self,
        claude_api_key: Optional[str] = None,
        claude_model: str = "claude-3.5-sonnet-20240620",
        ollama_base_url: str = "http://localhost:11434",
        ollama_model: str = "qwen2.5-coder",
    ):
        """
        初始化GDB分析器

        Args:
            claude_api_key: Claude API密钥
            claude_model: Claude模型名称
            ollama_base_url: Ollama API的基础URL
            ollama_model: Ollama模型名称
        """
        # 初始化学习管理器
        self.learning_manager = LearningManager(
            claude_api_key=claude_api_key,
            claude_model=claude_model,
            ollama_base_url=ollama_base_url,
            ollama_model=ollama_model,
        )

        logger.info(f"GDB分析器初始化完成，使用模型: Claude={claude_model}, Ollama={ollama_model}")

    def analyze_output(
        self, gdb_output: str, context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析GDB调试输出

        Args:
            gdb_output: GDB调试输出
            context: 上下文信息

        Returns:
            分析结果
        """
        # 预处理GDB输出
        processed_output = self._preprocess_gdb_output(gdb_output)

        # 增强上下文
        enhanced_context = self._enhance_context(context, processed_output)

        # 使用Claude分析
        try:
            result = self.learning_manager.analyze_with_claude(processed_output, enhanced_context)
            return result
        except Exception as e:
            logger.error(f"分析GDB输出失败: {e}")
            return {"error": str(e), "success": False}

    def analyze_and_learn(
        self, gdb_output: str, context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        分析GDB调试输出并进行学习

        Args:
            gdb_output: GDB调试输出
            context: 上下文信息

        Returns:
            分析结果
        """
        # 预处理GDB输出
        processed_output = self._preprocess_gdb_output(gdb_output)

        # 增强上下文
        enhanced_context = self._enhance_context(context, processed_output)

        # 比较Claude和Ollama的分析结果
        comparison = self.learning_manager.compare_analyses(processed_output, enhanced_context)

        # 已经使用Claude分析并保存了训练样本
        # 如果Claude和Ollama的差距较大，进行一次微调
        claude_score = comparison.get("scores", {}).get("claude", 1.0)
        ollama_score = comparison.get("scores", {}).get("ollama", 0.0)

        # 计算分数差异
        score_diff = claude_score - ollama_score

        # 如果差异较大，进行自动微调
        if score_diff > 0.3:  # 可以调整阈值
            logger.info(f"检测到Claude和Ollama分析质量差异较大 ({score_diff:.2f})，进行自动微调")

            # 创建训练数据集并微调（使用最近的5个样本）
            dataset_path = self.learning_manager.create_training_dataset(5)
            if dataset_path:
                self.learning_manager.fine_tune_ollama(dataset_path)

        # 返回更好的分析结果（通常是Claude的结果）
        return comparison.get("claude", {"error": "无法获取分析结果", "success": False})

    def _preprocess_gdb_output(self, gdb_output: str) -> str:
        """
        预处理GDB调试输出

        Args:
            gdb_output: GDB调试输出

        Returns:
            处理后的输出
        """
        # 移除ANSI转义序列
        ansi_escape = re.compile(r"\x1b[^m]*m")
        output = ansi_escape.sub("", gdb_output)

        # 移除多余空行
        output = re.sub(r"\n{3,}", "\n\n", output)

        # 规范化GDB提示符
        output = re.sub(r"\(gdb\) \(gdb\) ", "(gdb) ", output)

        return output

    def _enhance_context(
        self, context: Optional[Dict[str, Any]], gdb_output: str
    ) -> Dict[str, Any]:
        """
        增强上下文信息

        Args:
            context: 原始上下文
            gdb_output: GDB输出

        Returns:
            增强的上下文
        """
        if context is None:
            context = {}

        # 提取可能的函数和地址信息
        enhanced = context.copy()

        # 提取函数名
        function_matches = re.findall(r"in ([a-zA-Z_][a-zA-Z0-9_]*) \(", gdb_output)
        if function_matches:
            enhanced["functions"] = list(set(function_matches))

        # 提取地址
        address_matches = re.findall(r"0x[0-9a-fA-F]+", gdb_output)
        if address_matches:
            enhanced["addresses"] = list(set(address_matches))

        # 提取可能的错误信息
        error_patterns = [
            r"(Segmentation fault|segfault)",
            r"(SIGSEGV|SIGABRT|SIGILL|SIGFPE)",
            r"(double free|invalid free)",
            r"(memory corruption|heap corruption)",
            r"(use after free)",
            r"(stack smashing detected)",
            r"(buffer overflow)",
            r"(Aborted|terminated)",
            r"(core dumped)",
        ]

        for pattern in error_patterns:
            if re.search(pattern, gdb_output, re.IGNORECASE):
                if "error_types" not in enhanced:
                    enhanced["error_types"] = []
                enhanced["error_types"].append(
                    re.search(pattern, gdb_output, re.IGNORECASE).group(0)
                )

        # 提取回溯信息
        if "backtrace" not in enhanced and "#0 " in gdb_output:
            backtrace_section = re.search(r"(#0[\s\S]*?)(?:\(gdb\)|$)", gdb_output)
            if backtrace_section:
                enhanced["backtrace_text"] = backtrace_section.group(1).strip()

        # 添加处理时间戳
        enhanced["process_time"] = time.strftime("%Y-%m-%d %H:%M:%S")

        return enhanced

    def fine_tune_from_history(self, sample_count: int = 20) -> bool:
        """
        从历史样本微调模型

        Args:
            sample_count: 使用的样本数量

        Returns:
            是否成功
        """
        # 创建训练数据集
        dataset_path = self.learning_manager.create_training_dataset(sample_count)

        if not dataset_path:
            logger.error("创建训练数据集失败")
            return False

        # 微调模型
        return self.learning_manager.fine_tune_ollama(dataset_path)

    def auto_improve_cycle(
        self, iterations: int = 3, samples_per_iteration: int = 5
    ) -> Dict[str, Any]:
        """
        执行自动改进周期

        Args:
            iterations: 迭代次数
            samples_per_iteration: 每次迭代的样本数

        Returns:
            改进结果
        """
        return self.learning_manager.auto_improve(iterations, samples_per_iteration)

"""
评估器管理器
----------

管理和协调多个评估器，提供统一的评估接口。
"""

import json
import logging
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Type, Union

from .base_evaluator import BaseEvaluator
from .binary_analysis_evaluator import BinaryAnalysisEvaluator
from .content_evaluator import ContentEvaluator
from .security_evaluator import SecurityEvaluator
from .visualization import EvaluationVisualizer


# 配置日志
logger = logging.getLogger(__name__)


class EvaluatorManager:
    """
    评估器管理器，用于管理和协调多个评估器
    """

    def __init__(
        self,
        results_dir: Optional[str] = None,
        enable_visualization: bool = True,
        save_results: bool = True,
        config: Optional[Dict[str, Any]] = None,
    ):
        """
        初始化评估器管理器

        Args:
            results_dir: 结果保存目录
            enable_visualization: 是否启用可视化
            save_results: 是否保存结果
            config: 评估器配置
        """
        self.results_dir = results_dir
        if results_dir:
            os.makedirs(results_dir, exist_ok=True)

        self.visualizer = None
        if enable_visualization:
            self.visualizer = EvaluationVisualizer(output_dir=results_dir)

        self.save_results = save_results
        self.config = config or {}

        # 注册的评估器
        self.evaluators: Dict[str, BaseEvaluator] = {}

        # 结果历史
        self.results_history: List[Dict[str, Any]] = []

        # 注册内置评估器
        self._register_default_evaluators()

    def _register_default_evaluators(self) -> None:
        """注册默认的评估器"""
        # 内容质量评估器
        content_config = self.config.get("content_evaluator", {})
        content_evaluator = ContentEvaluator(
            config=content_config,
            save_results=self.save_results,
            results_dir=self.results_dir and os.path.join(self.results_dir, "content"),
        )
        self.register_evaluator("content", content_evaluator)

        # 安全评估器
        security_config = self.config.get("security_evaluator", {})
        security_evaluator = SecurityEvaluator(
            config=security_config,
            save_results=self.save_results,
            results_dir=self.results_dir and os.path.join(self.results_dir, "security"),
        )
        self.register_evaluator("security", security_evaluator)

        # 二进制分析评估器
        binary_config = self.config.get("binary_analysis_evaluator", {})
        binary_evaluator = BinaryAnalysisEvaluator(
            config=binary_config,
            save_results=self.save_results,
            results_dir=self.results_dir and os.path.join(self.results_dir, "binary_analysis"),
        )
        self.register_evaluator("binary_analysis", binary_evaluator)

    def register_evaluator(self, name: str, evaluator: BaseEvaluator) -> bool:
        """
        注册评估器

        Args:
            name: 评估器名称
            evaluator: 评估器实例

        Returns:
            是否成功
        """
        if name in self.evaluators:
            logger.warning(f"评估器已存在: {name}")
            return False

        self.evaluators[name] = evaluator
        logger.info(f"已注册评估器: {name}")
        return True

    def get_evaluator(self, name: str) -> Optional[BaseEvaluator]:
        """
        获取评估器

        Args:
            name: 评估器名称

        Returns:
            评估器实例
        """
        return self.evaluators.get(name)

    def evaluate(
        self, ai_output: str, evaluator_name: str = "content", **kwargs: Any
    ) -> Dict[str, Any]:
        """
        使用指定评估器评估AI输出

        Args:
            ai_output: AI生成的输出文本
            evaluator_name: 评估器名称
            **kwargs: 评估参数

        Returns:
            评估结果
        """
        evaluator = self.get_evaluator(evaluator_name)
        if not evaluator:
            logger.error(f"找不到评估器: {evaluator_name}")
            return {"error": f"找不到评估器: {evaluator_name}"}

        # 执行评估
        try:
            start_time = time.time()
            result = evaluator.evaluate(ai_output, **kwargs)
            elapsed_time = time.time() - start_time

            # 添加评估元数据
            result["evaluator_name"] = evaluator_name
            result["evaluation_time"] = elapsed_time
            result["evaluation_timestamp"] = time.time()

            # 添加到历史记录
            self._add_to_history(result)

            # 生成可视化（如果启用）
            if self.visualizer:
                # 通过关键词确定评估类型
                if (
                    evaluator_name == "security"
                    or "vulnerability" in str(kwargs)
                    or "security" in str(kwargs)
                ):
                    title = "安全评估结果"
                else:
                    title = "内容质量评估"

                # 创建报告
                self.visualizer.generate_html_report(result, title)

            return result

        except Exception as e:
            logger.error(f"评估失败: {e}")
            return {"error": f"评估失败: {e!s}"}

    def evaluate_multi(
        self, ai_output: str, evaluator_names: List[str] = None, **kwargs: Any
    ) -> Dict[str, Dict[str, Any]]:
        """
        使用多个评估器评估AI输出

        Args:
            ai_output: AI生成的输出文本
            evaluator_names: 评估器名称列表
            **kwargs: 评估参数

        Returns:
            评估结果字典
        """
        if not evaluator_names:
            evaluator_names = list(self.evaluators.keys())

        results = {}

        for name in evaluator_names:
            result = self.evaluate(ai_output, name, **kwargs)
            results[name] = result

        # 创建汇总报告（如果启用可视化）
        if self.visualizer and len(results) > 1:
            all_results = list(results.values())
            self.visualizer.create_summary_report(all_results, "多维度评估汇总")

        return results

    def auto_evaluate(self, ai_output: str, task_type: str, **kwargs: Any) -> Dict[str, Any]:
        """
        根据任务类型自动选择评估器

        Args:
            ai_output: AI生成的输出文本
            task_type: 任务类型
            **kwargs: 评估参数

        Returns:
            评估结果
        """
        # 根据任务类型选择评估器
        evaluator_name = "content"  # 默认使用内容评估器

        # 安全相关任务类型
        security_tasks = [
            "security",
            "vulnerability",
            "exploit",
            "cve",
            "threat",
            "安全",
            "漏洞",
            "威胁",
            "攻击",
            "防御",
        ]

        # 二进制分析相关任务类型
        binary_tasks = [
            "binary",
            "binary_analysis",
            "disassembly",
            "decompilation",
            "assembly",
            "function",
            "reverse_engineering",
            "memory",
            "executable",
            "pe",
            "elf",
            "mach-o",
            "二进制",
            "反汇编",
            "反编译",
            "汇编",
            "函数分析",
            "逆向工程",
            "内存分析",
            "可执行文件",
        ]

        # 检查是否为安全任务
        if any(term in task_type.lower() for term in security_tasks):
            evaluator_name = "security"

        # 检查是否为二进制分析任务
        elif any(term in task_type.lower() for term in binary_tasks):
            evaluator_name = "binary_analysis"

        # 执行评估
        return self.evaluate(ai_output, evaluator_name, **kwargs)

    def batch_evaluate(
        self, outputs: List[str], evaluator_name: str = "content", **kwargs: Any
    ) -> List[Dict[str, Any]]:
        """
        批量评估多个AI输出

        Args:
            outputs: AI输出列表
            evaluator_name: 评估器名称
            **kwargs: 评估参数

        Returns:
            评估结果列表
        """
        evaluator = self.get_evaluator(evaluator_name)
        if not evaluator:
            logger.error(f"找不到评估器: {evaluator_name}")
            return [{"error": f"找不到评估器: {evaluator_name}"}]

        # 执行批量评估
        try:
            start_time = time.time()
            results, batch_stats = evaluator.evaluate_batch(outputs, **kwargs)

            # 添加元数据
            for result in results:
                result["evaluator_name"] = evaluator_name
                result["evaluation_timestamp"] = time.time()

                # 添加到历史记录
                self._add_to_history(result)

            # 计算批量统计
            elapsed_time = time.time() - start_time
            logger.info(f"批量评估完成，评估 {len(outputs)} 个输出，耗时 {elapsed_time:.2f}秒")
            logger.info(f"批量评估统计: {batch_stats}")

            return results

        except Exception as e:
            logger.error(f"批量评估失败: {e}")
            return [{"error": f"批量评估失败: {e!s}"}]

    def _add_to_history(self, result: Dict[str, Any]) -> None:
        """
        将结果添加到历史记录

        Args:
            result: 评估结果
        """
        self.results_history.append(result)

        # 限制历史大小
        max_history = 100
        if len(self.results_history) > max_history:
            self.results_history = self.results_history[-max_history:]

    def get_history(self, limit: int = 10) -> List[Dict[str, Any]]:
        """
        获取评估历史记录

        Args:
            limit: 返回记录数量限制

        Returns:
            历史记录列表
        """
        return self.results_history[-limit:]

    def get_stats(self) -> Dict[str, Any]:
        """
        获取评估统计信息

        Returns:
            统计信息字典
        """
        stats = {
            "evaluator_stats": {},
            "overall": {
                "total_evaluations": len(self.results_history),
                "passed_evaluations": 0,
                "failed_evaluations": 0,
            },
        }

        # 统计总体通过率
        for result in self.results_history:
            if result.get("passed", False):
                stats["overall"]["passed_evaluations"] += 1
            else:
                stats["overall"]["failed_evaluations"] += 1

        # 计算总体通过率
        total = stats["overall"]["total_evaluations"]
        if total > 0:
            stats["overall"]["pass_rate"] = stats["overall"]["passed_evaluations"] / total
        else:
            stats["overall"]["pass_rate"] = 0.0

        # 获取各评估器的统计信息
        for name, evaluator in self.evaluators.items():
            stats["evaluator_stats"][name] = evaluator.get_stats()

        return stats

    def save_config(self, filepath: Optional[str] = None) -> str:
        """
        保存评估器配置

        Args:
            filepath: 保存路径

        Returns:
            保存路径
        """
        if not self.save_results:
            logger.warning("保存结果功能已禁用")
            return ""

        if not filepath and self.results_dir:
            filepath = os.path.join(self.results_dir, "evaluator_config.json")

        if not filepath:
            logger.warning("未指定保存路径")
            return ""

        try:
            # 收集各评估器的配置
            config = {
                "global": {
                    "results_dir": self.results_dir,
                    "enable_visualization": self.visualizer is not None,
                    "save_results": self.save_results,
                },
                "evaluators": {},
            }

            for name, evaluator in self.evaluators.items():
                config["evaluators"][name] = evaluator.config

            # 保存配置
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(config, f, indent=2, ensure_ascii=False)

            logger.info(f"已保存评估器配置: {filepath}")
            return filepath

        except Exception as e:
            logger.error(f"保存评估器配置失败: {e}")
            return ""

    @classmethod
    def load_config(cls, filepath: str) -> "EvaluatorManager":
        """
        从配置文件加载评估器管理器

        Args:
            filepath: 配置文件路径

        Returns:
            评估器管理器实例
        """
        try:
            with open(filepath, encoding="utf-8") as f:
                config = json.load(f)

            # 提取全局配置
            global_config = config.get("global", {})
            results_dir = global_config.get("results_dir")
            enable_visualization = global_config.get("enable_visualization", True)
            save_results = global_config.get("save_results", True)

            # 提取评估器配置
            evaluator_configs = config.get("evaluators", {})

            # 创建管理器
            manager = cls(
                results_dir=results_dir,
                enable_visualization=enable_visualization,
                save_results=save_results,
                config=evaluator_configs,
            )

            logger.info(f"已从配置文件加载评估器管理器: {filepath}")
            return manager

        except Exception as e:
            logger.error(f"加载评估器配置失败: {e}")
            return cls()  # 返回默认实例

"""
AI结果评估器基类
-------------

为各种AI分析结果评估器提供基础功能和接口。
"""

import json
import logging
import os
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


class BaseEvaluator(ABC):
    """
    AI结果评估器基类，定义评估接口和基本功能
    """

    def __init__(
        self,
        name: str,
        config: Optional[Dict[str, Any]] = None,
        save_results: bool = True,
        results_dir: Optional[str] = None,
    ):
        """
        初始化评估器

        Args:
            name: 评估器名称
            config: 评估器配置
            save_results: 是否保存评估结果
            results_dir: 结果保存目录
        """
        self.name = name
        self.config = config or {}
        self.save_results = save_results
        self.results_dir = results_dir

        if save_results and results_dir:
            os.makedirs(results_dir, exist_ok=True)

        # 评估统计
        self.stats = {
            "total_evaluations": 0,
            "passed_evaluations": 0,
            "failed_evaluations": 0,
            "evaluation_history": [],
        }

    @abstractmethod
    def evaluate(self, ai_output: str, **kwargs: Any) -> Dict[str, Any]:
        """
        评估AI输出

        Args:
            ai_output: AI生成的输出文本
            **kwargs: 额外评估参数

        Returns:
            评估结果字典
        """
        pass

    def evaluate_batch(self, outputs: List[str], **kwargs: Any) -> List[Dict[str, Any]]:
        """
        批量评估多个AI输出

        Args:
            outputs: AI输出列表
            **kwargs: 额外评估参数

        Returns:
            评估结果列表
        """
        results = []

        for output in outputs:
            result = self.evaluate(output, **kwargs)
            results.append(result)

        # 计算批量统计
        batch_stats = self._calculate_batch_stats(results)

        return results, batch_stats

    def _calculate_batch_stats(self, results: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        计算批量评估的统计信息

        Args:
            results: 评估结果列表

        Returns:
            统计信息字典
        """
        # 提取关键指标
        scores = [r.get("score", 0) for r in results]
        passed = sum(1 for r in results if r.get("passed", False))
        failed = len(results) - passed

        # 计算统计信息
        stats = {
            "count": len(results),
            "passed": passed,
            "failed": failed,
            "pass_rate": passed / len(results) if results else 0,
            "avg_score": sum(scores) / len(scores) if scores else 0,
            "min_score": min(scores) if scores else 0,
            "max_score": max(scores) if scores else 0,
        }

        return stats

    def save_evaluation_result(
        self, result: Dict[str, Any], output_id: Optional[str] = None
    ) -> str:
        """
        保存评估结果到文件

        Args:
            result: 评估结果
            output_id: 输出标识符（可选）

        Returns:
            结果文件路径
        """
        if not self.save_results or not self.results_dir:
            return ""

        # 创建文件名
        timestamp = int(time.time())
        filename = f"{self.name}_eval_{output_id or timestamp}.json"
        filepath = os.path.join(self.results_dir, filename)

        # 保存结果
        try:
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(result, f, ensure_ascii=False, indent=2)

            logger.debug(f"已保存评估结果: {filepath}")
            return filepath

        except Exception as e:
            logger.error(f"保存评估结果失败: {e}")
            return ""

    def update_stats(self, result: Dict[str, Any]) -> None:
        """
        更新评估统计信息

        Args:
            result: 评估结果
        """
        # 更新计数
        self.stats["total_evaluations"] += 1

        if result.get("passed", False):
            self.stats["passed_evaluations"] += 1
        else:
            self.stats["failed_evaluations"] += 1

        # 添加到历史记录
        history_entry = {
            "timestamp": time.time(),
            "score": result.get("score", 0),
            "passed": result.get("passed", False),
        }

        self.stats["evaluation_history"].append(history_entry)

        # 限制历史大小
        if len(self.stats["evaluation_history"]) > 100:
            self.stats["evaluation_history"] = self.stats["evaluation_history"][-100:]

    def get_stats(self) -> Dict[str, Any]:
        """
        获取评估统计信息

        Returns:
            统计信息字典
        """
        stats = self.stats.copy()

        # 计算通过率
        total = stats["total_evaluations"]
        if total > 0:
            stats["pass_rate"] = stats["passed_evaluations"] / total
        else:
            stats["pass_rate"] = 0.0

        # 计算历史趋势
        if stats["evaluation_history"]:
            recent_history = stats["evaluation_history"][-10:]
            stats["recent_pass_rate"] = sum(1 for e in recent_history if e["passed"]) / len(
                recent_history
            )
            stats["recent_avg_score"] = sum(e["score"] for e in recent_history) / len(
                recent_history
            )

        return stats

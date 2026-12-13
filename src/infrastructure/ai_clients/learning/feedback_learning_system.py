#!/usr/bin/env python3
"""
反馈学习系统
============
一个comprehensive的反馈学习机制，用于持续改进AI分析质量。
支持多种反馈类型、学习算法和自动优化。
"""

import asyncio
import json
import logging
import os
import queue
import threading
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class FeedbackType(Enum):
    """反馈类型枚举"""

    POSITIVE = "positive"
    NEGATIVE = "negative"
    CORRECTION = "correction"
    SUGGESTION = "suggestion"
    RATING = "rating"
    COMPARISON = "comparison"


class LearningStrategy(Enum):
    """学习策略枚举"""

    REINFORCEMENT = "reinforcement"
    SUPERVISED = "supervised"
    ACTIVE = "active"
    COLLABORATIVE = "collaborative"
    TRANSFER = "transfer"
    CONTINUAL = "continual"


class ComponentType(Enum):
    """组件类型枚举"""

    ANALYZER = "analyzer"
    DETECTOR = "detector"
    CLASSIFIER = "classifier"
    EXTRACTOR = "extractor"
    GENERATOR = "generator"
    OPTIMIZER = "optimizer"


@dataclass
class Feedback:
    """反馈数据结构"""

    id: str
    type: FeedbackType
    component: str
    component_type: ComponentType
    input_data: Dict[str, Any]
    output_data: Dict[str, Any]
    feedback_data: Dict[str, Any]
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    timestamp: float = field(default_factory=time.time)
    metadata: Dict[str, Any] = field(default_factory=dict)
    processed: bool = False
    impact_score: float = 0.0
    confidence: float = 0.0


@dataclass
class LearningUpdate:
    """学习更新数据结构"""

    id: str
    feedback_ids: List[str]
    component: str
    update_type: str
    parameters: Dict[str, Any]
    metrics_before: Dict[str, float]
    metrics_after: Dict[str, float]
    improvement: float
    timestamp: float = field(default_factory=time.time)
    applied: bool = False
    reverted: bool = False


@dataclass
class PerformanceMetrics:
    """性能指标数据结构"""

    accuracy: float
    precision: float
    recall: float
    f1_score: float
    latency: float
    throughput: float
    error_rate: float
    user_satisfaction: float
    timestamp: float = field(default_factory=time.time)


class FeedbackCollector:
    """反馈收集器"""

    def __init__(self, storage_dir: str = "data/feedback") -> None:
        self.storage_dir = Path(storage_dir)
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.feedback_queue = queue.Queue()
        self.feedback_buffer: List[Feedback] = []
        self.buffer_size = 100
        self.flush_interval = 60  # seconds
        self._start_background_tasks()

    def _start_background_tasks(self) -> None:
        """启动后台任务（受管：有上限、可停止、退出时收尾）。

        裸线程版本每个实例留一个永不停止的 60 秒轮询线程，全量测试里累积到进程被杀。
        """
        from src.core.background import BackgroundWorker

        self.flush_thread = BackgroundWorker(
            f"feedback-flush-{id(self):x}", self._flush_loop, interval=self.flush_interval
        )

    def _flush_loop(self, stop: Optional[Any] = None) -> None:
        """定期刷新缓冲区"""
        stop = stop or threading.Event()
        while not stop.is_set():
            stop.wait(self.flush_interval)
            if stop.is_set():
                break
            self._flush_buffer()

    def _flush_buffer(self) -> None:
        """刷新反馈缓冲区到磁盘"""
        if not self.feedback_buffer:
            return

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        file_path = self.storage_dir / f"feedback_{timestamp}.json"

        with open(file_path, "w", encoding="utf-8") as f:
            json.dump([asdict(fb) for fb in self.feedback_buffer], f, indent=2)

        logger.info(f"Flushed {len(self.feedback_buffer)} feedback items to {file_path}")
        self.feedback_buffer.clear()

    def collect(self, feedback: Feedback) -> None:
        """收集反馈"""
        self.feedback_queue.put(feedback)
        self.feedback_buffer.append(feedback)

        if len(self.feedback_buffer) >= self.buffer_size:
            self._flush_buffer()

        logger.info(f"Collected {feedback.type.value} feedback for {feedback.component}")

    def get_recent_feedback(
        self, component: Optional[str] = None, hours: int = 24
    ) -> List[Feedback]:
        """获取最近的反馈"""
        cutoff_time = time.time() - (hours * 3600)
        feedback_list = []

        # 从缓冲区获取
        feedback_list.extend(self.feedback_buffer)

        # 从文件获取
        for file_path in sorted(self.storage_dir.glob("feedback_*.json"), reverse=True):
            with open(file_path, encoding="utf-8") as f:
                data = json.load(f)
                for item in data:
                    if item["timestamp"] < cutoff_time:
                        break
                    fb = Feedback(**item)
                    fb.type = FeedbackType(fb.type)
                    fb.component_type = ComponentType(fb.component_type)
                    feedback_list.append(fb)

        # 过滤组件
        if component:
            feedback_list = [fb for fb in feedback_list if fb.component == component]

        return sorted(feedback_list, key=lambda x: x.timestamp, reverse=True)


class PatternAnalyzer:
    """模式分析器"""

    def __init__(self) -> None:
        self.patterns: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        self.anomalies: List[Dict[str, Any]] = []

    def analyze_feedback_patterns(self, feedback_list: List[Feedback]) -> Dict[str, Any]:
        """分析反馈模式"""
        if not feedback_list:
            return {"patterns": [], "insights": []}

        # 按组件分组
        component_groups = defaultdict(list)
        for fb in feedback_list:
            component_groups[fb.component].append(fb)

        patterns = []
        insights = []

        for component, feedbacks in component_groups.items():
            # 分析反馈类型分布
            type_dist = Counter(fb.type.value for fb in feedbacks)

            # 分析时间模式
            timestamps = [fb.timestamp for fb in feedbacks]
            time_intervals = [timestamps[i] - timestamps[i + 1] for i in range(len(timestamps) - 1)]

            # 分析错误模式
            negative_feedbacks = [fb for fb in feedbacks if fb.type == FeedbackType.NEGATIVE]

            if negative_feedbacks:
                error_patterns = self._extract_error_patterns(negative_feedbacks)
                patterns.extend(error_patterns)

            # 生成洞察
            if type_dist.get("negative", 0) > len(feedbacks) * 0.3:
                insights.append(
                    {
                        "component": component,
                        "type": "high_error_rate",
                        "severity": "high",
                        "message": f"{component} has {type_dist['negative']} negative feedbacks out of {len(feedbacks)}",
                    }
                )

            # 检测异常反馈频率
            if time_intervals and np.std(time_intervals) > 3600:  # 1 hour
                insights.append(
                    {
                        "component": component,
                        "type": "irregular_feedback",
                        "severity": "medium",
                        "message": f"{component} has irregular feedback patterns",
                    }
                )

        return {
            "patterns": patterns,
            "insights": insights,
            "summary": {
                "total_feedback": len(feedback_list),
                "components_analyzed": len(component_groups),
                "patterns_found": len(patterns),
                "insights_generated": len(insights),
            },
        }

    def _extract_error_patterns(self, negative_feedbacks: List[Feedback]) -> List[Dict[str, Any]]:
        """提取错误模式"""
        error_patterns = []

        # 按错误类型分组
        error_groups = defaultdict(list)
        for fb in negative_feedbacks:
            error_type = fb.feedback_data.get("error_type", "unknown")
            error_groups[error_type].append(fb)

        for error_type, feedbacks in error_groups.items():
            if len(feedbacks) >= 3:  # 至少3个相同错误才算模式
                error_patterns.append(
                    {
                        "type": "recurring_error",
                        "error_type": error_type,
                        "frequency": len(feedbacks),
                        "component": feedbacks[0].component,
                        "sample_inputs": [fb.input_data for fb in feedbacks[:3]],
                        "recommendation": self._generate_error_recommendation(
                            error_type, feedbacks
                        ),
                    }
                )

        return error_patterns

    def _generate_error_recommendation(self, error_type: str, feedbacks: List[Feedback]) -> str:
        """生成错误修复建议"""
        recommendations = {
            "timeout": "Consider increasing timeout limits or optimizing processing speed",
            "parsing_error": "Review input validation and parsing logic",
            "memory_error": "Optimize memory usage or increase resource allocation",
            "accuracy_low": "Retrain model with more diverse data or adjust parameters",
            "unknown": "Investigate error logs and add specific error handling",
        }
        return recommendations.get(error_type, recommendations["unknown"])


class LearningEngine:
    """学习引擎"""

    def __init__(self, model_dir: str = "data/learning_models") -> None:
        self.model_dir = Path(model_dir)
        self.model_dir.mkdir(parents=True, exist_ok=True)
        self.models: Dict[str, Any] = {}
        self.learning_history: List[LearningUpdate] = []
        self.performance_baseline: Dict[str, PerformanceMetrics] = {}

    def apply_feedback(
        self,
        component: str,
        feedback_list: List[Feedback],
        strategy: LearningStrategy = LearningStrategy.REINFORCEMENT,
    ) -> LearningUpdate:
        """应用反馈进行学习"""
        logger.info(
            f"Applying {len(feedback_list)} feedbacks to {component} using {strategy.value}"
        )

        # 获取当前性能基线
        current_metrics = self._get_current_metrics(component)

        # 根据策略选择学习方法
        if strategy == LearningStrategy.REINFORCEMENT:
            update_params = self._reinforcement_learning(component, feedback_list)
        elif strategy == LearningStrategy.SUPERVISED:
            update_params = self._supervised_learning(component, feedback_list)
        elif strategy == LearningStrategy.ACTIVE:
            update_params = self._active_learning(component, feedback_list)
        else:
            update_params = self._default_learning(component, feedback_list)

        # 应用更新
        self._apply_update(component, update_params)

        # 测量改进
        new_metrics = self._get_current_metrics(component)
        improvement = self._calculate_improvement(current_metrics, new_metrics)

        # 创建学习更新记录
        update = LearningUpdate(
            id=f"update_{int(time.time())}",
            feedback_ids=[fb.id for fb in feedback_list],
            component=component,
            update_type=strategy.value,
            parameters=update_params,
            metrics_before=asdict(current_metrics),
            metrics_after=asdict(new_metrics),
            improvement=improvement,
            applied=True,
        )

        self.learning_history.append(update)
        self._save_learning_history()

        return update

    def _reinforcement_learning(
        self, component: str, feedback_list: List[Feedback]
    ) -> Dict[str, Any]:
        """强化学习方法"""
        # 计算奖励信号
        rewards = []
        for fb in feedback_list:
            if fb.type == FeedbackType.POSITIVE:
                rewards.append(1.0)
            elif fb.type == FeedbackType.NEGATIVE:
                rewards.append(-1.0)
            elif fb.type == FeedbackType.RATING:
                rating = fb.feedback_data.get("rating", 3) / 5.0
                rewards.append(rating * 2 - 1)  # 转换到[-1, 1]
            else:
                rewards.append(0.0)

        avg_reward = np.mean(rewards) if rewards else 0.0

        # 基于奖励调整参数
        update_params = {
            "learning_rate": max(0.001, 0.01 * (1 + avg_reward)),
            "exploration_rate": max(0.1, 0.3 * (1 - avg_reward)),
            "confidence_threshold": min(0.9, 0.7 + 0.2 * avg_reward),
            "batch_size": int(32 * (1 + avg_reward * 0.5)),
        }

        return update_params

    def _supervised_learning(self, component: str, feedback_list: List[Feedback]) -> Dict[str, Any]:
        """监督学习方法"""
        # 提取训练样本
        training_samples = []
        for fb in feedback_list:
            if fb.type == FeedbackType.CORRECTION:
                training_samples.append(
                    {
                        "input": fb.input_data,
                        "expected_output": fb.feedback_data.get("correct_output"),
                        "actual_output": fb.output_data,
                        "weight": fb.confidence,
                    }
                )

        # 基于样本数量和质量调整参数
        update_params = {
            "training_samples": len(training_samples),
            "epochs": min(10, max(1, len(training_samples) // 100)),
            "learning_rate": 0.001,
            "regularization": 0.01,
            "validation_split": 0.2,
        }

        return update_params

    def _active_learning(self, component: str, feedback_list: List[Feedback]) -> Dict[str, Any]:
        """主动学习方法"""
        # 识别最有价值的学习样本
        valuable_samples = []
        for fb in feedback_list:
            if fb.confidence < 0.5:  # 低置信度样本更有价值
                valuable_samples.append(fb)

        # 基于不确定性调整参数
        uncertainty_level = len(valuable_samples) / len(feedback_list) if feedback_list else 0

        update_params = {
            "query_strategy": "uncertainty_sampling",
            "sample_selection_threshold": 0.3 + uncertainty_level * 0.2,
            "annotation_budget": len(valuable_samples),
            "model_update_frequency": max(1, 10 - int(uncertainty_level * 10)),
        }

        return update_params

    def _default_learning(self, component: str, feedback_list: List[Feedback]) -> Dict[str, Any]:
        """默认学习方法"""
        return {
            "feedback_count": len(feedback_list),
            "positive_ratio": (
                sum(1 for fb in feedback_list if fb.type == FeedbackType.POSITIVE)
                / len(feedback_list)
                if feedback_list
                else 0
            ),
            "update_weight": min(1.0, len(feedback_list) / 100),
            "timestamp": time.time(),
        }

    def _get_current_metrics(self, component: str) -> PerformanceMetrics:
        """获取当前性能指标"""
        # 如果有基线，返回基线
        if component in self.performance_baseline:
            return self.performance_baseline[component]

        # 否则返回默认指标
        return PerformanceMetrics(
            accuracy=0.85,
            precision=0.82,
            recall=0.88,
            f1_score=0.85,
            latency=100.0,
            throughput=1000.0,
            error_rate=0.05,
            user_satisfaction=0.75,
        )

    def _calculate_improvement(
        self, before: PerformanceMetrics, after: PerformanceMetrics
    ) -> float:
        """计算改进幅度"""
        # 计算关键指标的加权平均改进
        improvements = [
            (after.accuracy - before.accuracy) * 0.3,
            (after.f1_score - before.f1_score) * 0.3,
            (before.latency - after.latency) / before.latency * 0.2,  # 延迟降低是改进
            (after.user_satisfaction - before.user_satisfaction) * 0.2,
        ]
        return sum(improvements)

    def _apply_update(self, component: str, update_params: Dict[str, Any]) -> None:
        """应用更新到组件"""
        # 这里实际应该调用组件的更新接口
        logger.info(f"Applying update to {component}: {update_params}")

        # 模拟更新效果
        if component in self.performance_baseline:
            metrics = self.performance_baseline[component]
            # 基于update_params模拟性能改进
            if "learning_rate" in update_params:
                improvement_factor = update_params["learning_rate"] * 10
                metrics.accuracy = min(1.0, metrics.accuracy + improvement_factor * 0.01)
                metrics.f1_score = min(1.0, metrics.f1_score + improvement_factor * 0.01)

    def _save_learning_history(self) -> None:
        """保存学习历史"""
        history_file = self.model_dir / "learning_history.json"
        with open(history_file, "w", encoding="utf-8") as f:
            json.dump([asdict(update) for update in self.learning_history[-1000:]], f, indent=2)

    def get_learning_summary(self, component: Optional[str] = None) -> Dict[str, Any]:
        """获取学习摘要"""
        if component:
            history = [u for u in self.learning_history if u.component == component]
        else:
            history = self.learning_history

        if not history:
            return {"message": "No learning history available"}

        total_improvements = [u.improvement for u in history]
        successful_updates = [u for u in history if u.improvement > 0]

        return {
            "total_updates": len(history),
            "successful_updates": len(successful_updates),
            "average_improvement": np.mean(total_improvements),
            "best_improvement": max(total_improvements),
            "worst_improvement": min(total_improvements),
            "recent_updates": [
                {
                    "component": u.component,
                    "type": u.update_type,
                    "improvement": u.improvement,
                    "timestamp": u.timestamp,
                }
                for u in history[-5:]
            ],
        }


class AdaptiveOptimizer:
    """自适应优化器"""

    def __init__(self) -> None:
        self.optimization_rules: Dict[str, List[Dict[str, Any]]] = {
            "accuracy": [
                {"condition": "< 0.7", "action": "increase_training_data", "priority": "high"},
                {"condition": "< 0.8", "action": "tune_hyperparameters", "priority": "medium"},
                {"condition": "< 0.9", "action": "ensemble_models", "priority": "low"},
            ],
            "latency": [
                {"condition": "> 1000", "action": "optimize_algorithm", "priority": "high"},
                {"condition": "> 500", "action": "enable_caching", "priority": "medium"},
                {"condition": "> 200", "action": "parallel_processing", "priority": "low"},
            ],
            "error_rate": [
                {"condition": "> 0.1", "action": "add_error_handling", "priority": "high"},
                {"condition": "> 0.05", "action": "improve_validation", "priority": "medium"},
                {"condition": "> 0.02", "action": "add_retry_logic", "priority": "low"},
            ],
        }

    def recommend_optimizations(
        self, component: str, metrics: PerformanceMetrics, feedback_analysis: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """推荐优化策略"""
        recommendations = []

        # 基于指标推荐
        if metrics.accuracy < 0.9:
            recommendations.append(
                {
                    "type": "model_improvement",
                    "action": "retrain_with_augmented_data",
                    "reason": f"Accuracy {metrics.accuracy:.2f} is below target",
                    "priority": "high" if metrics.accuracy < 0.7 else "medium",
                    "expected_improvement": 0.05,
                }
            )

        if metrics.latency > 200:
            recommendations.append(
                {
                    "type": "performance_optimization",
                    "action": "implement_caching_layer",
                    "reason": f"Latency {metrics.latency:.0f}ms exceeds target",
                    "priority": "high" if metrics.latency > 500 else "medium",
                    "expected_improvement": 0.3,
                }
            )

        # 基于反馈分析推荐
        if feedback_analysis.get("insights"):
            for insight in feedback_analysis["insights"]:
                if insight["severity"] == "high":
                    recommendations.append(
                        {
                            "type": "issue_resolution",
                            "action": f"address_{insight['type']}",
                            "reason": insight["message"],
                            "priority": "high",
                            "expected_improvement": 0.1,
                        }
                    )

        # 基于模式推荐
        if feedback_analysis.get("patterns"):
            for pattern in feedback_analysis["patterns"]:
                if pattern["type"] == "recurring_error":
                    recommendations.append(
                        {
                            "type": "error_fix",
                            "action": "implement_specific_handler",
                            "reason": f"Recurring {pattern['error_type']} error",
                            "priority": "high",
                            "expected_improvement": 0.15,
                            "details": pattern["recommendation"],
                        }
                    )

        return sorted(recommendations, key=lambda x: x["priority"] == "high", reverse=True)


class FeedbackLearningSystem:
    """反馈学习系统主类"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化反馈学习系统"""
        self.config = config or {}
        base_dir = self.config.get("base_dir", "data/feedback_learning")

        # 初始化各个组件
        self.collector = FeedbackCollector(os.path.join(base_dir, "feedback"))
        self.analyzer = PatternAnalyzer()
        self.engine = LearningEngine(os.path.join(base_dir, "models"))
        self.optimizer = AdaptiveOptimizer()

        # 学习配置
        self.auto_learning_enabled = self.config.get("auto_learning", True)
        self.learning_interval = self.config.get("learning_interval", 3600)  # 1 hour
        self.min_feedback_for_learning = self.config.get("min_feedback", 10)

        # 启动自动学习
        if self.auto_learning_enabled:
            self._start_auto_learning()

        logger.info("反馈学习系统初始化完成")

    def _start_auto_learning(self) -> None:
        """启动自动学习（受管后台线程）"""
        from src.core.background import BackgroundWorker

        self.learning_thread = BackgroundWorker(
            f"feedback-learning-{id(self):x}",
            self._auto_learning_loop,
            interval=self.learning_interval,
        )
        logger.info("自动学习已启动")

    def _auto_learning_loop(self, stop: Optional[Any] = None) -> None:
        """自动学习循环"""
        stop = stop or threading.Event()
        while not stop.is_set():
            stop.wait(self.learning_interval)
            if stop.is_set():
                break
            try:
                self._perform_auto_learning()
            except Exception as e:
                logger.error(f"自动学习失败: {e}")

    def _perform_auto_learning(self) -> None:
        """执行自动学习"""
        # 获取最近的反馈
        recent_feedback = self.collector.get_recent_feedback(hours=24)

        if len(recent_feedback) < self.min_feedback_for_learning:
            logger.info(
                f"反馈数量不足 ({len(recent_feedback)} < {self.min_feedback_for_learning})，跳过学习"
            )
            return

        # 按组件分组
        component_feedback = defaultdict(list)
        for fb in recent_feedback:
            component_feedback[fb.component].append(fb)

        # 对每个组件执行学习
        for component, feedbacks in component_feedback.items():
            if len(feedbacks) >= self.min_feedback_for_learning:
                logger.info(f"对组件 {component} 执行自动学习，反馈数: {len(feedbacks)}")

                # 分析模式
                analysis = self.analyzer.analyze_feedback_patterns(feedbacks)

                # 选择学习策略
                strategy = self._select_learning_strategy(feedbacks, analysis)

                # 应用学习
                update = self.engine.apply_feedback(component, feedbacks, strategy)

                logger.info(f"组件 {component} 学习完成，改进: {update.improvement:.3f}")

    def _select_learning_strategy(
        self, feedbacks: List[Feedback], analysis: Dict[str, Any]
    ) -> LearningStrategy:
        """选择合适的学习策略"""
        # 统计反馈类型
        type_counts = Counter(fb.type for fb in feedbacks)

        # 如果有大量修正反馈，使用监督学习
        if type_counts[FeedbackType.CORRECTION] > len(feedbacks) * 0.3:
            return LearningStrategy.SUPERVISED

        # 如果有很多低置信度反馈，使用主动学习
        low_confidence = sum(1 for fb in feedbacks if fb.confidence < 0.5)
        if low_confidence > len(feedbacks) * 0.4:
            return LearningStrategy.ACTIVE

        # 默认使用强化学习
        return LearningStrategy.REINFORCEMENT

    def collect_feedback(
        self,
        component: str,
        component_type: ComponentType,
        input_data: Dict[str, Any],
        output_data: Dict[str, Any],
        feedback_type: FeedbackType,
        feedback_data: Dict[str, Any],
        user_id: Optional[str] = None,
        session_id: Optional[str] = None,
        confidence: float = 1.0,
    ) -> str:
        """收集反馈的便捷方法"""
        feedback = Feedback(
            id=f"fb_{int(time.time() * 1000)}",
            type=feedback_type,
            component=component,
            component_type=component_type,
            input_data=input_data,
            output_data=output_data,
            feedback_data=feedback_data,
            user_id=user_id,
            session_id=session_id,
            confidence=confidence,
        )

        self.collector.collect(feedback)
        return feedback.id

    def get_component_insights(self, component: str) -> Dict[str, Any]:
        """获取组件洞察"""
        # 获取最近反馈
        recent_feedback = self.collector.get_recent_feedback(
            component=component, hours=168
        )  # 1 week

        # 分析模式
        analysis = self.analyzer.analyze_feedback_patterns(recent_feedback)

        # 获取当前性能
        metrics = self.engine._get_current_metrics(component)

        # 获取优化建议
        recommendations = self.optimizer.recommend_optimizations(component, metrics, analysis)

        # 获取学习历史
        learning_summary = self.engine.get_learning_summary(component)

        return {
            "component": component,
            "feedback_count": len(recent_feedback),
            "current_metrics": asdict(metrics),
            "pattern_analysis": analysis,
            "recommendations": recommendations,
            "learning_history": learning_summary,
            "health_status": self._calculate_health_status(metrics, analysis),
        }

    def _calculate_health_status(
        self, metrics: PerformanceMetrics, analysis: Dict[str, Any]
    ) -> str:
        """计算健康状态"""
        score = 0

        # 基于性能指标评分
        score += metrics.accuracy * 30
        score += metrics.f1_score * 20
        score += (1 - metrics.error_rate) * 20
        score += metrics.user_satisfaction * 20
        score += min(1, 100 / metrics.latency) * 10

        # 基于问题减分
        high_severity_issues = sum(
            1 for i in analysis.get("insights", []) if i["severity"] == "high"
        )
        score -= high_severity_issues * 10

        if score >= 85:
            return "excellent"
        if score >= 70:
            return "good"
        if score >= 50:
            return "fair"
        return "poor"

    def generate_report(self) -> Dict[str, Any]:
        """生成系统报告"""
        # 获取所有组件
        all_feedback = self.collector.get_recent_feedback(hours=24 * 7)  # 1 week
        components = list(set(fb.component for fb in all_feedback))

        component_reports = []
        for component in components:
            insights = self.get_component_insights(component)
            component_reports.append(
                {
                    "component": component,
                    "health": insights["health_status"],
                    "feedback_count": insights["feedback_count"],
                    "top_issues": insights["pattern_analysis"].get("insights", [])[:3],
                    "improvement": insights["learning_history"].get("average_improvement", 0),
                }
            )

        return {
            "report_time": datetime.now().isoformat(),
            "total_feedback": len(all_feedback),
            "components_monitored": len(components),
            "component_reports": component_reports,
            "system_health": self._calculate_system_health(component_reports),
            "recommendations": self._generate_system_recommendations(component_reports),
        }

    def _calculate_system_health(self, component_reports: List[Dict[str, Any]]) -> str:
        """计算系统整体健康状态"""
        if not component_reports:
            return "unknown"

        health_scores = {"excellent": 4, "good": 3, "fair": 2, "poor": 1}

        avg_score = np.mean([health_scores.get(r["health"], 2) for r in component_reports])

        if avg_score >= 3.5:
            return "excellent"
        if avg_score >= 2.5:
            return "good"
        if avg_score >= 1.5:
            return "fair"
        return "poor"

    def _generate_system_recommendations(
        self, component_reports: List[Dict[str, Any]]
    ) -> List[str]:
        """生成系统级建议"""
        recommendations = []

        # 检查需要紧急关注的组件
        poor_components = [r for r in component_reports if r["health"] == "poor"]
        if poor_components:
            recommendations.append(
                f"紧急关注: {len(poor_components)} 个组件健康状态较差，需要立即改进"
            )

        # 检查改进趋势
        negative_improvements = [r for r in component_reports if r["improvement"] < 0]
        if negative_improvements:
            recommendations.append(
                f"性能退化: {len(negative_improvements)} 个组件性能下降，建议回滚或调整学习策略"
            )

        # 检查反馈量
        low_feedback = [r for r in component_reports if r["feedback_count"] < 10]
        if low_feedback:
            recommendations.append(
                f"数据不足: {len(low_feedback)} 个组件反馈数据较少，建议增加监控或用户交互"
            )

        if not recommendations:
            recommendations.append("系统运行良好，建议继续保持当前学习策略")

        return recommendations


# 集成示例
def create_ai_workflow_integration() -> Any:
    """创建与AI工作流的集成"""

    class AIWorkflowFeedbackAdapter:
        """AI工作流反馈适配器"""

        def __init__(self, feedback_system: FeedbackLearningSystem) -> None:
            self.feedback_system = feedback_system

        async def on_analysis_complete(
            self,
            analyzer_name: str,
            input_data: Dict[str, Any],
            result: Dict[str, Any],
            execution_time: float,
        ):
            """分析完成时的回调"""
            # 自动收集性能反馈
            self.feedback_system.collect_feedback(
                component=analyzer_name,
                component_type=ComponentType.ANALYZER,
                input_data=input_data,
                output_data=result,
                feedback_type=FeedbackType.RATING,
                feedback_data={
                    "execution_time": execution_time,
                    "auto_rating": 5 if execution_time < 1000 else 3,
                },
                confidence=0.8,
            )

        async def on_user_feedback(
            self, component: str, feedback_type: str, feedback_data: Dict[str, Any]
        ):
            """用户反馈时的回调"""
            fb_type = FeedbackType(feedback_type)
            self.feedback_system.collect_feedback(
                component=component,
                component_type=ComponentType.ANALYZER,
                input_data=feedback_data.get("input", {}),
                output_data=feedback_data.get("output", {}),
                feedback_type=fb_type,
                feedback_data=feedback_data,
                user_id=feedback_data.get("user_id"),
                confidence=1.0,
            )

    return AIWorkflowFeedbackAdapter


if __name__ == "__main__":
    # 示例使用
    system = FeedbackLearningSystem(
        {
            "base_dir": "data/feedback_learning",
            "auto_learning": True,
            "learning_interval": 60,  # 1分钟用于演示
        }
    )

    # 模拟收集反馈
    print("=== 反馈学习系统演示 ===\n")

    # 收集一些示例反馈
    for i in range(5):
        system.collect_feedback(
            component="malware_detector",
            component_type=ComponentType.DETECTOR,
            input_data={"file": f"sample_{i}.apk"},
            output_data={"malware": True, "confidence": 0.85},
            feedback_type=FeedbackType.POSITIVE if i < 3 else FeedbackType.NEGATIVE,
            feedback_data={"reason": "correct detection" if i < 3 else "false positive"},
            confidence=0.9,
        )

    # 获取组件洞察
    insights = system.get_component_insights("malware_detector")
    print(f"组件洞察: {json.dumps(insights, indent=2, default=str)}")

    # 生成系统报告
    report = system.generate_report()
    print(f"\n系统报告: {json.dumps(report, indent=2, default=str)}")

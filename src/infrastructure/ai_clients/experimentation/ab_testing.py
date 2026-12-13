#!/usr/bin/env python3
"""
A/B测试框架

支持:
1. 实验定义与管理
2. 流量分割 (多variant)
3. 多臂bandit (Thompson Sampling)
4. 显著性检测
5. 指标收集

作者: Planning Engine v4.0
日期: 2026-02-18
"""

import logging
import random
import time
import uuid
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

import redis


logger = logging.getLogger(__name__)


class ExperimentStatus(Enum):
    """实验状态"""

    DRAFT = "draft"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"


class MetricType(Enum):
    """指标类型"""

    CONTINUOUS = "continuous"  # 连续值 (延迟、成本)
    BINARY = "binary"  # 二元 (成功/失败)
    COUNT = "count"  # 计数


@dataclass
class ExperimentVariant:
    """实验variant"""

    name: str
    description: str
    traffic_percentage: float = 0.0  # 流量占比 (0-1)
    config: Dict[str, Any] = field(default_factory=dict)


@dataclass
class MetricDefinition:
    """指标定义"""

    name: str
    metric_type: MetricType
    higher_is_better: bool = True
    target_value: Optional[float] = None


@dataclass
class Experiment:
    """实验定义"""

    id: str
    name: str
    description: str
    status: ExperimentStatus = ExperimentStatus.DRAFT

    # 变量
    variants: List[ExperimentVariant] = field(default_factory=list)
    default_variant: str = "control"

    # 指标
    metrics: List[MetricDefinition] = field(default_factory=list)

    # 配置
    start_time: Optional[float] = None
    end_time: Optional[float] = None
    min_sample_size: int = 100

    # 元数据
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)


@dataclass
class VariantStats:
    """Variant统计"""

    name: str
    sample_count: int = 0

    # 指标聚合
    metric_sums: Dict[str, float] = field(default_factory=dict)
    metric_counts: Dict[str, int] = field(default_factory=dict)
    metric_values: Dict[str, List[float]] = field(default_factory=lambda: defaultdict(list))

    # 收益 (用于bandit)
    total_reward: float = 0.0


@dataclass
class ABTestResult:
    """A/B测试结果"""

    experiment_id: str
    variant_name: str
    assigned_at: float

    # 用户标识
    tenant_id: str
    user_id: Optional[str] = None

    # 指标记录
    metrics: Dict[str, float] = field(default_factory=dict)


class ABTestingFramework:
    """A/B测试框架

    支持:
    - 简单的流量分割
    - Thompson Sampling 多臂bandit
    - 实时指标收集
    - 统计显著性检测
    """

    def __init__(
        self, redis_url: str = "redis://localhost:6379", enable_bandit: bool = True
    ) -> None:
        """初始化A/B测试框架

        Args:
            redis_url: Redis连接URL
            enable_bandit: 是否启用bandit模式
        """
        self.redis_url = redis_url
        self.enable_bandit = enable_bandit
        self._redis: Optional[redis.Redis] = None

        # 实验存储
        self._experiments: Dict[str, Experiment] = {}

        # Variant统计
        self._variant_stats: Dict[str, Dict[str, VariantStats]] = defaultdict(
            lambda: defaultdict(VariantStats)
        )

        logger.info(f"ABTestingFramework initialized, bandit={enable_bandit}")

    @property
    def redis(self) -> redis.Redis:
        """获取Redis连接"""
        if self._redis is None:
            self._redis = redis.from_url(self.redis_url, decode_responses=True)
        return self._redis

    # ==================== 实验管理 ====================

    def create_experiment(
        self,
        name: str,
        description: str,
        variants: List[ExperimentVariant],
        metrics: List[MetricDefinition],
        default_variant: str = "control",
    ) -> Experiment:
        """创建实验

        Args:
            name: 实验名称
            description: 实验描述
            variants: variant列表
            metrics: 指标列表
            default_variant: 默认variant

        Returns:
            实验对象
        """
        experiment = Experiment(
            id=str(uuid.uuid4()),
            name=name,
            description=description,
            variants=variants,
            metrics=metrics,
            default_variant=default_variant,
        )

        self._experiments[experiment.id] = experiment

        # 持久化到Redis
        self._persist_experiment(experiment)

        logger.info(f"Created experiment: {experiment.id}")
        return experiment

    def start_experiment(self, experiment_id: str) -> bool:
        """启动实验

        Args:
            experiment_id: 实验ID

        Returns:
            是否成功
        """
        if experiment_id not in self._experiments:
            return False

        experiment = self._experiments[experiment_id]
        experiment.status = ExperimentStatus.RUNNING
        experiment.start_time = time.time()
        experiment.updated_at = time.time()

        self._persist_experiment(experiment)
        logger.info(f"Started experiment: {experiment_id}")
        return True

    def stop_experiment(self, experiment_id: str) -> bool:
        """停止实验

        Args:
            experiment_id: 实验ID

        Returns:
            是否成功
        """
        if experiment_id not in self._experiments:
            return False

        experiment = self._experiments[experiment_id]
        experiment.status = ExperimentStatus.COMPLETED
        experiment.end_time = time.time()
        experiment.updated_at = time.time()

        self._persist_experiment(experiment)
        logger.info(f"Stopped experiment: {experiment_id}")
        return True

    # ==================== Variant分配 ====================

    def assign_variant(
        self, experiment_id: str, tenant_id: str, user_id: Optional[str] = None
    ) -> str:
        """分配variant

        Args:
            experiment_id: 实验ID
            tenant_id: 租户ID
            user_id: 用户ID

        Returns:
            variant名称
        """
        if experiment_id not in self._experiments:
            return "control"

        experiment = self._experiments[experiment_id]

        if experiment.status != ExperimentStatus.RUNNING:
            return experiment.default_variant

        # 检查是否已有分配
        existing = self._get_assignment(experiment_id, tenant_id, user_id)
        if existing:
            return existing

        # 分配variant
        if self.enable_bandit:
            variant = self._assign_bandit(experiment_id)
        else:
            variant = self._assign_simple(experiment_id, tenant_id, user_id)

        # 保存分配
        self._save_assignment(experiment_id, tenant_id, user_id, variant)

        return variant

    def _assign_simple(self, experiment_id: str, tenant_id: str, user_id: Optional[str]) -> str:
        """简单流量分割

        使用一致性哈希确保同一用户总是分配到相同variant
        """
        experiment = self._experiments[experiment_id]

        # 使用tenant_id + user_id作为种子
        seed = f"{tenant_id}:{user_id or 'anonymous'}"
        bucket = hash(seed) % 100

        # 累积分配
        cumulative = 0.0
        for variant in experiment.variants:
            cumulative += variant.traffic_percentage * 100
            if bucket < cumulative:
                return variant.name

        return experiment.default_variant

    def _assign_bandit(self, experiment_id: str) -> str:
        """Thompson Sampling bandit分配

        使用贝叶斯方法动态调整流量分配
        """
        experiment = self._experiments[experiment_id]
        stats = self._variant_stats[experiment_id]

        # 收集每个variant的成功/失败数据
        samples = []

        for variant in experiment.variants:
            variant_stats = stats[variant.name]

            # Beta分布参数 (假设二元指标)
            # 成功次数 + 1, 失败次数 + 1
            success = variant_stats.sample_count - variant_stats.total_reward
            failure = variant_stats.total_reward

            alpha = success + 1
            beta = failure + 1

            # 从Beta分布采样
            sample = random.betavariate(alpha, beta)
            samples.append((variant.name, sample))

        # 选择采样值最高的variant
        samples.sort(key=lambda x: x[1], reverse=True)
        return samples[0][0]

    # ==================== 指标收集 ====================

    def record_result(
        self,
        experiment_id: str,
        tenant_id: str,
        variant_name: str,
        user_id: Optional[str],
        metrics: Dict[str, float],
    ):
        """记录实验结果

        Args:
            experiment_id: 实验ID
            tenant_id: 租户ID
            variant_name: variant名称
            user_id: 用户ID
            metrics: 指标字典
        """
        if experiment_id not in self._experiments:
            return

        experiment = self._experiments[experiment_id]

        # 更新统计
        stats = self._variant_stats[experiment_id][variant_name]
        stats.sample_count += 1

        for metric_name, value in metrics.items():
            if metric_name not in stats.metric_sums:
                stats.metric_sums[metric_name] = 0.0
                stats.metric_counts[metric_name] = 0

            stats.metric_sums[metric_name] += value
            stats.metric_counts[metric_name] += 1
            stats.metric_values[metric_name].append(value)

            # 如果是收益指标 (higher_is_better)
            metric_def = next((m for m in experiment.metrics if m.name == metric_name), None)
            if metric_def and metric_def.higher_is_better:
                stats.total_reward += value

        # 持久化
        self._persist_stats(experiment_id, variant_name, stats)

    # ==================== 统计显著性 ====================

    def check_significance(self, experiment_id: str, metric_name: str) -> Dict[str, Any]:
        """检查统计显著性

        Args:
            experiment_id: 实验ID
            metric_name: 指标名称

        Returns:
            显著性报告
        """
        if experiment_id not in self._experiments:
            return {"error": "Experiment not found"}

        experiment = self._experiments[experiment_id]
        stats = self._variant_stats[experiment_id]

        # 获取control组的统计
        control_stats = stats.get(experiment.default_variant)
        if not control_stats or control_stats.sample_count < experiment.min_sample_size:
            return {"error": "Insufficient samples"}

        results = {
            "experiment_id": experiment_id,
            "metric_name": metric_name,
            "control": {
                "sample_count": control_stats.sample_count,
                "mean": control_stats.metric_sums.get(metric_name, 0)
                / max(control_stats.metric_counts.get(metric_name, 1), 1),
            },
            "variants": [],
        }

        # 比较每个variant
        for variant in experiment.variants:
            if variant.name == experiment.default_variant:
                continue

            variant_stats = stats.get(variant.name)
            if not variant_stats:
                continue

            control_mean = results["control"]["mean"]
            variant_mean = variant_stats.metric_sums.get(metric_name, 0) / max(
                variant_stats.metric_counts.get(metric_name, 1), 1
            )

            # 计算相对提升
            improvement = (
                (variant_mean - control_mean) / control_mean * 100 if control_mean > 0 else 0
            )

            results["variants"].append(
                {
                    "name": variant.name,
                    "sample_count": variant_stats.sample_count,
                    "mean": variant_mean,
                    "improvement_percent": improvement,
                    "significant": abs(improvement) > 5,  # 简化判断
                }
            )

        return results

    def get_best_variant(self, experiment_id: str) -> Optional[str]:
        """获取最佳variant

        Args:
            experiment_id: 实验ID

        Returns:
            最佳variant名称
        """
        experiment = self._experiments.get(experiment_id)
        if not experiment:
            return None

        # 查找有最高收益的variant
        stats = self._variant_stats[experiment_id]

        best_variant = experiment.default_variant
        best_reward = -float("inf")

        for variant in experiment.variants:
            variant_stats = stats.get(variant.name)
            if variant_stats and variant_stats.sample_count > 0:
                avg_reward = variant_stats.total_reward / variant_stats.sample_count
                if avg_reward > best_reward:
                    best_reward = avg_reward
                    best_variant = variant.name

        return best_variant

    # ==================== Redis持久化 ====================

    def _persist_experiment(self, experiment: Experiment) -> None:
        """持久化实验"""
        import json

        try:
            key = f"ab:experiment:{experiment.id}"
            data = {
                "id": experiment.id,
                "name": experiment.name,
                "description": experiment.description,
                "status": experiment.status.value,
                "variants": [
                    {
                        "name": v.name,
                        "description": v.description,
                        "traffic_percentage": v.traffic_percentage,
                        "config": v.config,
                    }
                    for v in experiment.variants
                ],
                "default_variant": experiment.default_variant,
                "created_at": experiment.created_at,
                "updated_at": experiment.updated_at,
            }
            self.redis.set(key, json.dumps(data))
        except Exception as e:
            logger.warning(f"Failed to persist experiment: {e}")

    def _persist_stats(self, experiment_id: str, variant_name: str, stats: VariantStats) -> None:
        """持久化统计"""
        try:
            key = f"ab:stats:{experiment_id}:{variant_name}"
            data = {
                "sample_count": stats.sample_count,
                "total_reward": stats.total_reward,
                "metric_sums": stats.metric_sums,
                "metric_counts": stats.metric_counts,
            }
            import json

            self.redis.set(key, json.dumps(data))
        except Exception as e:
            logger.warning(f"Failed to persist stats: {e}")

    def _get_assignment(
        self, experiment_id: str, tenant_id: str, user_id: Optional[str]
    ) -> Optional[str]:
        """获取已有分配"""
        try:
            key = f"ab:assignment:{experiment_id}:{tenant_id}:{user_id or 'anonymous'}"
            return self.redis.get(key)
        except Exception:
            return None

    def _save_assignment(
        self, experiment_id: str, tenant_id: str, user_id: Optional[str], variant: str
    ):
        """保存分配"""
        try:
            key = f"ab:assignment:{experiment_id}:{tenant_id}:{user_id or 'anonymous'}"
            # 30天过期
            self.redis.setex(key, 30 * 24 * 3600, variant)
        except Exception as e:
            logger.warning(f"Failed to save assignment: {e}")

    def close(self) -> None:
        """关闭连接"""
        if self._redis:
            self._redis.close()


# 全局实例
_global_ab_testing: Optional[ABTestingFramework] = None


def get_ab_testing(
    redis_url: str = "redis://localhost:6379", enable_bandit: bool = True
) -> ABTestingFramework:
    """获取全局A/B测试框架实例"""
    global _global_ab_testing

    if _global_ab_testing is None:
        _global_ab_testing = ABTestingFramework(redis_url=redis_url, enable_bandit=enable_bandit)

    return _global_ab_testing

"""动态工具淘汰机制（TOP30 方案 15，P2，c244）。

长期低成功率工具自动降权/淘汰，防工具库膨胀。

数据源: 飞轮经验数据（tool_success_rates）

淘汰规则（三条件同时满足）:
1. 低成功率: success_rate < MIN_SUCCESS_RATE（默认 0.3）
2. 足够样本量: total_calls >= MIN_SAMPLE_SIZE（默认 10）
3. 非近期使用: last_used 距今 > STALENESS_THRESHOLD_DAYS（默认 7 天）

淘汰动作:
- DEPRIORITIZE（降权）: 降低工具在候选池中的优先级（不移除）
- EVICT（淘汰）: 从工具池中移除
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from enum import StrEnum


logger = logging.getLogger(__name__)

# 淘汰参数
MIN_SUCCESS_RATE = 0.3  # 最低成功率阈值
MIN_SAMPLE_SIZE = 10  # 最小样本量（调用次数）
STALENESS_THRESHOLD_DAYS = 7  # 过期阈值（天）
SECONDS_PER_DAY = 86400


class EvictionAction(StrEnum):
    """淘汰动作。"""

    KEEP = "keep"  # 保留（正常）
    DEPRIORITIZE = "deprioritize"  # 降权（降低优先级，不移除）
    EVICT = "evict"  # 淘汰（移除）


@dataclass
class ToolPerformanceRecord:
    """工具性能记录。"""

    tool_name: str
    total_calls: int = 0
    successful_calls: int = 0
    failed_calls: int = 0
    last_used_ts: float = 0.0  # Unix timestamp

    @property
    def success_rate(self) -> float:
        """成功率（0-1）。"""
        if self.total_calls == 0:
            return 0.0
        return self.successful_calls / self.total_calls

    @property
    def days_since_last_use(self) -> float:
        """距上次使用的天数。"""
        if self.last_used_ts == 0:
            return float("inf")
        return (time.time() - self.last_used_ts) / SECONDS_PER_DAY

    def to_dict(self) -> dict:
        return {
            "tool_name": self.tool_name,
            "total_calls": self.total_calls,
            "successful_calls": self.successful_calls,
            "failed_calls": self.failed_calls,
            "success_rate": round(self.success_rate, 4),
            "days_since_last_use": (
                round(self.days_since_last_use, 1)
                if self.days_since_last_use != float("inf")
                else None
            ),
        }


class ToolEvictionEngine:
    """动态工具淘汰引擎。

    管理基于性能的工具淘汰:
    - update_performance: 更新工具性能记录
    - evaluate_eviction: 评估工具是否应被淘汰/降权
    - get_eviction_candidates: 获取淘汰候选列表
    """

    def __init__(
        self,
        min_success_rate: float = MIN_SUCCESS_RATE,
        min_sample_size: int = MIN_SAMPLE_SIZE,
        staleness_threshold_days: float = STALENESS_THRESHOLD_DAYS,
    ):
        self.min_success_rate = min_success_rate
        self.min_sample_size = min_sample_size
        self.staleness_threshold_days = staleness_threshold_days
        self._records: dict[str, ToolPerformanceRecord] = {}

    def update_performance(
        self,
        tool_name: str,
        success: bool,
        timestamp: float | None = None,
    ) -> ToolPerformanceRecord:
        """更新工具性能记录。"""
        if tool_name not in self._records:
            self._records[tool_name] = ToolPerformanceRecord(tool_name=tool_name)
        rec = self._records[tool_name]
        rec.total_calls += 1
        if success:
            rec.successful_calls += 1
        else:
            rec.failed_calls += 1
        rec.last_used_ts = timestamp if timestamp is not None else time.time()
        return rec

    def evaluate_eviction(
        self,
        tool_name: str,
    ) -> EvictionAction:
        """评估工具是否应被淘汰/降权。

        淘汰规则（三条件同时满足）:
        1. 低成功率: success_rate < min_success_rate
        2. 足够样本量: total_calls >= min_sample_size
        3. 非近期使用: days_since_last_use > staleness_threshold_days

        Returns:
            EvictionAction: KEEP / DEPRIORITIZE / EVICT
        """
        rec = self._records.get(tool_name)
        if rec is None:
            return EvictionAction.KEEP  # 无记录, 不评估

        # 条件 1: 低成功率
        low_success_rate = rec.success_rate < self.min_success_rate
        # 条件 2: 足够样本量
        sufficient_sample = rec.total_calls >= self.min_sample_size
        # 条件 3: 非近期使用
        stale = rec.days_since_last_use > self.staleness_threshold_days

        if low_success_rate and sufficient_sample and stale:
            return EvictionAction.EVICT
        elif low_success_rate and sufficient_sample:
            return EvictionAction.DEPRIORITIZE
        else:
            return EvictionAction.KEEP

    def get_eviction_candidates(self) -> list[dict]:
        """获取淘汰候选列表。

        Returns:
            list[dict]: 淘汰候选（含工具名/动作/性能记录）
        """
        candidates = []
        for tool_name, rec in self._records.items():
            action = self.evaluate_eviction(tool_name)
            if action != EvictionAction.KEEP:
                candidates.append(
                    {
                        "tool_name": tool_name,
                        "action": action.value,
                        "performance": rec.to_dict(),
                    }
                )
        # 按成功率升序排序（最差的排最前）
        candidates.sort(key=lambda c: c["performance"]["success_rate"])
        return candidates

    def apply_eviction(
        self,
        tool_pool: list[str],
    ) -> list[str]:
        """应用淘汰到工具池。

        Args:
            tool_pool: 当前工具池（工具名列表）

        Returns:
            list[str]: 淘汰后的工具池
        """
        evicted_pool = []
        for tool in tool_pool:
            action = self.evaluate_eviction(tool)
            if action == EvictionAction.EVICT:
                logger.info("工具 %s 被淘汰（低成功率+足够样本+过期）", tool)
                continue  # 跳过（移除）
            evicted_pool.append(tool)
        return evicted_pool

    def get_statistics(self) -> dict:
        """获取引擎统计信息。"""
        total_tools = len(self._records)
        eviction_candidates = self.get_eviction_candidates()
        return {
            "total_tools_tracked": total_tools,
            "eviction_candidates": len(eviction_candidates),
            "evict_count": sum(1 for c in eviction_candidates if c["action"] == "evict"),
            "deprioritize_count": sum(
                1 for c in eviction_candidates if c["action"] == "deprioritize"
            ),
        }


def verify_eviction_pipeline() -> dict:
    """工具淘汰管道正向触发自检。

    构造必然触发淘汰的工具性能记录集，过淘汰管道，验证:
    - 淘汰规则生效（低成功率+足够样本+过期 → EVICT）
    - 降权规则生效（低成功率+足够样本+近期使用 → DEPRIORITIZE）
    - 保留规则生效（高成功率 → KEEP）
    - 工具池淘汰应用生效

    Returns:
        自检结果 dict: passed / details
    """
    engine = ToolEvictionEngine()

    # 构造三类工具性能记录
    # 1. 应被淘汰: 低成功率 + 足够样本 + 过期
    for _ in range(20):
        engine.update_performance(
            "bad_stale_tool", success=False, timestamp=time.time() - 10 * SECONDS_PER_DAY
        )
    # 2. 应被降权: 低成功率 + 足够样本 + 近期使用
    for _ in range(20):
        engine.update_performance("bad_recent_tool", success=False, timestamp=time.time())
    # 3. 应被保留: 高成功率
    for _ in range(20):
        engine.update_performance("good_tool", success=True, timestamp=time.time())

    # 1. 淘汰规则验证
    evict_action = engine.evaluate_eviction("bad_stale_tool")
    evict_rule_works = evict_action == EvictionAction.EVICT

    # 2. 降权规则验证
    deprioritize_action = engine.evaluate_eviction("bad_recent_tool")
    deprioritize_rule_works = deprioritize_action == EvictionAction.DEPRIORITIZE

    # 3. 保留规则验证
    keep_action = engine.evaluate_eviction("good_tool")
    keep_rule_works = keep_action == EvictionAction.KEEP

    # 4. 工具池淘汰应用验证
    tool_pool = ["bad_stale_tool", "bad_recent_tool", "good_tool"]
    evicted_pool = engine.apply_eviction(tool_pool)
    pool_eviction_works = (
        "bad_stale_tool" not in evicted_pool  # 被淘汰
        and "bad_recent_tool" in evicted_pool  # 被降权但保留
        and "good_tool" in evicted_pool  # 正常保留
    )

    # 5. 统计信息验证
    stats = engine.get_statistics()
    stats_works = (
        stats["total_tools_tracked"] == 3
        and stats["evict_count"] == 1
        and stats["deprioritize_count"] == 1
    )

    passed = (
        evict_rule_works
        and deprioritize_rule_works
        and keep_rule_works
        and pool_eviction_works
        and stats_works
    )
    return {
        "passed": passed,
        "evict_rule_works": evict_rule_works,
        "deprioritize_rule_works": deprioritize_rule_works,
        "keep_rule_works": keep_rule_works,
        "pool_eviction_works": pool_eviction_works,
        "stats_works": stats_works,
        "statistics": stats,
    }

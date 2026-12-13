#!/usr/bin/env python3
"""
LLM路由计量系统 - 双轨计量

提供:
1. 实时计量 - Redis Stream
2. 对账计量 - 每日对账脚本
3. 成本追踪

作者: Planning Engine v4.0
日期: 2026-02-18
"""

import logging
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Dict, List, Optional

import redis


logger = logging.getLogger(__name__)


class MeteringEventType(Enum):
    """计量事件类型"""

    REQUEST_START = "request_start"
    REQUEST_END = "request_end"
    TOKEN_USAGE = "token_usage"
    COST_CALCULATED = "cost_calculated"


@dataclass
class MeteringRecord:
    """计量记录"""

    event_id: str
    event_type: MeteringEventType
    tenant_id: str
    model_name: str
    provider: str
    timestamp: float
    tokens_input: int = 0
    tokens_output: int = 0
    latency_ms: float = 0.0
    cost_usd: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CostConfig:
    """成本配置 (美元/1K tokens)"""

    # 免费模型
    ollama_cloud: float = 0.0
    glmm_5: float = 0.0
    gemini: float = 0.0

    # API模型
    openai_gpt4: float = 0.03
    openai_gpt35: float = 0.002
    anthropic_claude: float = 0.015
    anthropic_haiku: float = 0.00025

    # 本地模型
    mlx_local: float = 0.0

    def get_cost(self, provider: str, tokens: int) -> float:
        """计算成本

        Args:
            provider: 提供商
            tokens: token数量

        Returns:
            成本 (美元)
        """
        rate = getattr(self, provider, 0.0)
        return (tokens / 1000.0) * rate


class DualMeteringSystem:
    """双轨计量系统

    1. 实时轨 - Redis Stream
    2. 对账轨 - 每日对账
    """

    def __init__(
        self, redis_url: str = "redis://localhost:6379", cost_config: Optional[CostConfig] = None
    ):
        """初始化计量系统

        Args:
            redis_url: Redis连接URL
            cost_config: 成本配置
        """
        self.redis_url = redis_url
        self.cost_config = cost_config or CostConfig()
        self._redis: Optional[redis.Redis] = None

        # Stream配置
        self.stream_key = "sentinel:metering:stream"
        self.reconciliation_key = "sentinel:metering:reconciliation"

        # 线程安全
        self._lock = threading.Lock()

        # 实时统计
        self._realtime_stats: Dict[str, Dict[str, Any]] = {}

        logger.info("DualMeteringSystem initialized")

    @property
    def redis(self) -> redis.Redis:
        """获取Redis连接"""
        if self._redis is None:
            self._redis = redis.from_url(self.redis_url, decode_responses=True)
        return self._redis

    def record_request_start(
        self, tenant_id: str, model_name: str, provider: str, request_id: Optional[str] = None
    ) -> str:
        """记录请求开始

        Args:
            tenant_id: 租户ID
            model_name: 模型名称
            provider: 提供商
            request_id: 请求ID (可选)

        Returns:
            事件ID
        """
        event_id = request_id or str(uuid.uuid4())

        record = MeteringRecord(
            event_id=event_id,
            event_type=MeteringEventType.REQUEST_START,
            tenant_id=tenant_id,
            model_name=model_name,
            provider=provider,
            timestamp=time.time(),
        )

        # 写入Redis Stream
        self._write_stream(record)

        # 更新实时统计
        with self._lock:
            key = f"{tenant_id}:{provider}"
            if key not in self._realtime_stats:
                self._realtime_stats[key] = {
                    "request_count": 0,
                    "total_tokens": 0,
                    "total_cost": 0.0,
                }
            self._realtime_stats[key]["request_count"] += 1

        logger.debug(f"Request started: {event_id}")
        return event_id

    def record_request_end(
        self,
        event_id: str,
        tokens_input: int = 0,
        tokens_output: int = 0,
        latency_ms: float = 0.0,
        metadata: Optional[Dict[str, Any]] = None,
    ):
        """记录请求结束

        Args:
            event_id: 事件ID
            tokens_input: 输入token数
            tokens_output: 输出token数
            latency_ms: 延迟(毫秒)
            metadata: 额外元数据
        """
        # 计算成本
        tokens_total = tokens_input + tokens_output
        cost = self.cost_config.get_cost(
            event_id.split(":")[0] if ":" in event_id else "unknown", tokens_total
        )

        # 获取上下文信息 (从Redis获取开始记录)
        start_record = self._get_start_record(event_id)

        if start_record:
            record = MeteringRecord(
                event_id=event_id,
                event_type=MeteringEventType.REQUEST_END,
                tenant_id=start_record.get("tenant_id", "unknown"),
                model_name=start_record.get("model_name", "unknown"),
                provider=start_record.get("provider", "unknown"),
                timestamp=time.time(),
                tokens_input=tokens_input,
                tokens_output=tokens_output,
                latency_ms=latency_ms,
                cost_usd=cost,
                metadata=metadata or {},
            )
        else:
            # 如果没有开始记录，创建默认记录
            record = MeteringRecord(
                event_id=event_id,
                event_type=MeteringEventType.REQUEST_END,
                tenant_id="unknown",
                model_name="unknown",
                provider="unknown",
                timestamp=time.time(),
                tokens_input=tokens_input,
                tokens_output=tokens_output,
                latency_ms=latency_ms,
                cost_usd=cost,
                metadata=metadata or {},
            )

        # 写入Redis Stream
        self._write_stream(record)

        # 更新实时统计
        with self._lock:
            key = f"{record.tenant_id}:{record.provider}"
            if key in self._realtime_stats:
                stats = self._realtime_stats[key]
                stats["total_tokens"] += tokens_total
                stats["total_cost"] += cost

        logger.debug(f"Request ended: {event_id}, cost: ${cost:.6f}")

    def _write_stream(self, record: MeteringRecord) -> None:
        """写入Redis Stream"""
        try:
            data = {
                "event_id": record.event_id,
                "event_type": record.event_type.value,
                "tenant_id": record.tenant_id,
                "model_name": record.model_name,
                "provider": record.provider,
                "timestamp": str(record.timestamp),
                "tokens_input": str(record.tokens_input),
                "tokens_output": str(record.tokens_output),
                "latency_ms": str(record.latency_ms),
                "cost_usd": str(record.cost_usd),
            }

            self.redis.xadd(self.stream_key, data)

        except Exception as e:
            logger.error(f"Failed to write stream: {e}")

    def _get_start_record(self, event_id: str) -> Optional[Dict]:
        """获取请求开始记录"""
        try:
            # 从Redis获取最近的记录
            results = self.redis.xrange(self.stream_key, min="-", max="+", count=1000)

            for _, data in reversed(results):
                if data.get("event_id") == event_id and data.get("event_type") == "request_start":
                    return data

        except Exception as e:
            logger.warning(f"Failed to get start record: {e}")

        return None

    def get_realtime_stats(self, tenant_id: Optional[str] = None) -> Dict[str, Any]:
        """获取实时统计

        Args:
            tenant_id: 租户ID (可选)

        Returns:
            统计信息
        """
        with self._lock:
            if tenant_id:
                stats = {}
                for key, value in self._realtime_stats.items():
                    if key.startswith(tenant_id):
                        stats[key] = value
                return stats

            return dict(self._realtime_stats)

    def run_reconciliation(self, date: Optional[str] = None) -> Dict[str, Any]:
        """运行对账

        Args:
            date: 日期 (格式: YYYY-MM-DD)，默认昨天

        Returns:
            对账报告
        """
        if date is None:
            # 默认昨天
            yesterday = datetime.now(UTC).date()
            date = yesterday.strftime("%Y-%m-%d")

        logger.info(f"Running reconciliation for {date}")

        # 1. 从Redis Stream获取数据
        stream_data = self._get_stream_data(date)

        # 2. 按租户聚合
        tenant_summary = self._aggregate_by_tenant(stream_data)

        # 3. 按模型聚合
        model_summary = self._aggregate_by_model(stream_data)

        # 4. 生成报告
        report = {
            "date": date,
            "total_requests": len(stream_data),
            "tenant_summary": tenant_summary,
            "model_summary": model_summary,
            "reconciliation_status": "completed",
        }

        # 5. 存储对账结果
        self._store_reconciliation(report)

        logger.info(f"Reconciliation completed: {report['total_requests']} requests")
        return report

    def _get_stream_data(self, date: str) -> List[Dict]:
        """获取Stream数据"""
        try:
            results = self.redis.xrange(self.stream_key)
            return [data for _, data in results]
        except Exception as e:
            logger.error(f"Failed to get stream data: {e}")
            return []

    def _aggregate_by_tenant(self, data: List[Dict]) -> Dict[str, Any]:
        """按租户聚合"""
        summary = {}

        for record in data:
            tenant = record.get("tenant_id", "unknown")
            if tenant not in summary:
                summary[tenant] = {
                    "request_count": 0,
                    "tokens_input": 0,
                    "tokens_output": 0,
                    "total_cost": 0.0,
                }

            summary[tenant]["request_count"] += 1
            summary[tenant]["tokens_input"] += int(record.get("tokens_input", 0))
            summary[tenant]["tokens_output"] += int(record.get("tokens_output", 0))
            summary[tenant]["total_cost"] += float(record.get("cost_usd", 0))

        return summary

    def _aggregate_by_model(self, data: List[Dict]) -> Dict[str, Any]:
        """按模型聚合"""
        summary = {}

        for record in data:
            model = record.get("model_name", "unknown")
            provider = record.get("provider", "unknown")
            key = f"{provider}:{model}"

            if key not in summary:
                summary[key] = {"request_count": 0, "tokens": 0, "total_cost": 0.0}

            summary[key]["request_count"] += 1
            tokens = int(record.get("tokens_input", 0)) + int(record.get("tokens_output", 0))
            summary[key]["tokens"] += tokens
            summary[key]["total_cost"] += float(record.get("cost_usd", 0))

        return summary

    def _store_reconciliation(self, report: Dict) -> None:
        """存储对账结果"""
        try:
            key = f"{self.reconciliation_key}:{report['date']}"
            self.redis.set(key, str(report))
        except Exception as e:
            logger.error(f"Failed to store reconciliation: {e}")

    def close(self) -> None:
        """关闭连接"""
        if self._redis:
            self._redis.close()
            self._redis = None


# 全局计量系统实例
_global_metering: Optional[DualMeteringSystem] = None


def get_metering_system(redis_url: str = "redis://localhost:6379") -> DualMeteringSystem:
    """获取全局计量系统实例"""
    global _global_metering

    if _global_metering is None:
        _global_metering = DualMeteringSystem(redis_url)

    return _global_metering

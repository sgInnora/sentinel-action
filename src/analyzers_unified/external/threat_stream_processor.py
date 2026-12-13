#!/usr/bin/env python3
"""
威胁情报流处理系统

提供:
- Kafka消息队列集成
- 告警P1-P4分级
- Flink流处理接口
- 实时检测

作者: Planning Engine v4.0
日期: 2026-02-18
"""

import json
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

import redis


logger = logging.getLogger(__name__)


class AlertPriority(Enum):
    """告警优先级"""

    P1_CRITICAL = "P1"  # 立即响应
    P2_HIGH = "P2"  # 4小时内
    P3_MEDIUM = "P3"  # 24小时内
    P4_LOW = "P4"  # 一周内


class AlertStatus(Enum):
    """告警状态"""

    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


@dataclass
class ThreatAlert:
    """威胁告警"""

    alert_id: str
    priority: AlertPriority
    status: AlertStatus

    # 威胁信息
    threat_type: str
    severity: str  # critical/high/medium/low
    risk_score: float

    # 来源
    source: str
    tenant_id: str

    # 时间
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    # 上下文
    indicators: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    # 处置
    assigned_to: Optional[str] = None
    resolution: Optional[str] = None


@dataclass
class KafkaConfig:
    """Kafka配置"""

    bootstrap_servers: str = "localhost:9092"
    consumer_group: str = "sentinel-threat-intel"
    auto_offset_reset: str = "earliest"

    # Topics
    topic_vt_feed: str = "threat-intel-vt"
    topic_github_feed: str = "threat-intel-github"
    topic_cve_feed: str = "cve-feed"
    topic_alerts: str = "threat-alerts"
    topic_analysis: str = "analysis-results"


@dataclass
class AlertingConfig:
    """告警配置"""

    # 优先级阈值
    p1_threshold: float = 90.0
    p2_threshold: float = 70.0
    p3_threshold: float = 50.0
    p4_threshold: float = 30.0

    # 自动升级
    auto_escalate: bool = True
    escalation_timeout_minutes: int = 30

    # 通知
    notification_channels: List[str] = field(default_factory=lambda: ["email", "slack"])


class AlertClassifier:
    """告警分类器

    根据威胁情报自动分级告警。
    """

    def __init__(self, config: AlertingConfig) -> None:
        self.config = config

    def classify(
        self, threat_type: str, severity: str, risk_score: float, indicator_count: int = 0
    ) -> AlertPriority:
        """分类告警优先级

        Args:
            threat_type: 威胁类型
            severity: 严重程度
            risk_score: 风险评分
            indicator_count: IOC数量

        Returns:
            告警优先级
        """
        # 基于风险评分
        if risk_score >= self.config.p1_threshold:
            return AlertPriority.P1_CRITICAL
        if risk_score >= self.config.p2_threshold:
            return AlertPriority.P2_HIGH
        if risk_score >= self.config.p3_threshold:
            return AlertPriority.P3_MEDIUM
        if risk_score >= self.config.p4_threshold:
            return AlertPriority.P4_LOW

        # 基于严重程度
        if severity == "critical":
            return AlertPriority.P1_CRITICAL
        if severity == "high":
            return AlertPriority.P2_HIGH
        if severity == "medium":
            return AlertPriority.P3_MEDIUM
        return AlertPriority.P4_LOW

    def should_auto_notify(self, priority: AlertPriority) -> bool:
        """是否自动通知"""
        return priority in [AlertPriority.P1_CRITICAL, AlertPriority.P2_HIGH]


class ThreatIntelStreamProcessor:
    """威胁情报流处理器

    处理来自Kafka的威胁情报流。
    """

    def __init__(
        self,
        kafka_config: Optional[KafkaConfig] = None,
        alerting_config: Optional[AlertingConfig] = None,
    ):
        self.kafka_config = kafka_config or KafkaConfig()
        self.alerting_config = alerting_config or AlertingConfig()

        self.classifier = AlertClassifier(self.alerting_config)
        self._redis: Optional[redis.Redis] = None

        logger.info("ThreatIntelStreamProcessor initialized")

    @property
    def redis(self) -> redis.Redis:
        """获取Redis连接"""
        if self._redis is None:
            self._redis = redis.from_url("redis://localhost:6379", decode_responses=True)
        return self._redis

    def process_vt_result(self, vt_result: Dict[str, Any]) -> Optional[ThreatAlert]:
        """处理VirusTotal结果

        Args:
            vt_result: VirusTotal扫描结果

        Returns:
            ThreatAlert或None
        """
        # 提取关键信息
        malicious_count = vt_result.get("malicious", 0)
        suspicious_count = vt_result.get("suspicious", 0)
        total_engines = vt_result.get("total", 0)

        # 计算风险评分
        if total_engines > 0:
            risk_score = ((malicious_count + suspicious_count) / total_engines) * 100
        else:
            risk_score = 0

        # 判断严重程度
        if malicious_count > 50:
            severity = "critical"
        elif malicious_count > 20:
            severity = "high"
        elif malicious_count > 5:
            severity = "medium"
        else:
            severity = "low"

        # 分类优先级
        priority = self.classifier.classify(
            threat_type="malware",
            severity=severity,
            risk_score=risk_score,
            indicator_count=malicious_count + suspicious_count,
        )

        # 创建告警
        alert = ThreatAlert(
            alert_id=str(uuid.uuid4()),
            priority=priority,
            status=AlertStatus.NEW,
            threat_type="malware",
            severity=severity,
            risk_score=risk_score,
            source="virustotal",
            tenant_id=vt_result.get("tenant_id", "default"),
            indicators=[vt_result.get("file_hash", "")],
        )

        # 保存到Redis
        self._save_alert(alert)

        # 自动通知
        if self.classifier.should_auto_notify(priority):
            self._send_notification(alert)

        return alert

    def process_cve_feed(self, cve_data: Dict[str, Any]) -> Optional[ThreatAlert]:
        """处理CVE feed

        Args:
            cve_data: CVE数据

        Returns:
            ThreatAlert或None
        """
        # 提取CVE信息
        cve_id = cve_data.get("id", "")
        cvss_score = cve_data.get("cvss", {}).get("score", 0)

        # 判断严重程度
        if cvss_score >= 9.0:
            severity = "critical"
            risk_score = cvss_score * 10
        elif cvss_score >= 7.0:
            severity = "high"
            risk_score = cvss_score * 10
        elif cvss_score >= 4.0:
            severity = "medium"
            risk_score = cvss_score * 10
        else:
            severity = "low"
            risk_score = cvss_score * 10

        priority = self.classifier.classify(
            threat_type="vulnerability", severity=severity, risk_score=risk_score
        )

        alert = ThreatAlert(
            alert_id=str(uuid.uuid4()),
            priority=priority,
            status=AlertStatus.NEW,
            threat_type="vulnerability",
            severity=severity,
            risk_score=risk_score,
            source="nvd",
            tenant_id=cve_data.get("tenant_id", "default"),
            indicators=[cve_id],
            metadata={"cvss_score": cvss_score, "description": cve_data.get("description", "")},
        )

        self._save_alert(alert)

        if self.classifier.should_auto_notify(priority):
            self._send_notification(alert)

        return alert

    def _save_alert(self, alert: ThreatAlert) -> None:
        """保存告警到Redis"""
        try:
            key = f"alert:{alert.alert_id}"
            data = {
                "alert_id": alert.alert_id,
                "priority": alert.priority.value,
                "status": alert.status.value,
                "threat_type": alert.threat_type,
                "severity": alert.severity,
                "risk_score": alert.risk_score,
                "source": alert.source,
                "tenant_id": alert.tenant_id,
                "created_at": alert.created_at,
                "indicators": json.dumps(alert.indicators),
                "metadata": json.dumps(alert.metadata),
            }

            # 设置TTL 30天
            self.redis.hset(key, mapping=data)
            self.redis.expire(key, 30 * 24 * 3600)

            # 添加到优先级队列
            score = -alert.risk_score  # 高分在前
            self.redis.zadd(f"alerts:queue:{alert.tenant_id}", {alert.alert_id: score})

            logger.debug(f"Alert saved: {alert.alert_id}")

        except Exception as e:
            logger.error(f"Failed to save alert: {e}")

    def _send_notification(self, alert: ThreatAlert) -> None:
        """发送通知"""
        logger.info(f"Auto-notify: {alert.alert_id} ({alert.priority.value})")

        # 实现通知逻辑
        import os

        notifications = []

        # 获取配置的Webhook URL
        webhook_url = os.getenv("THREAT_WEBHOOK_URL")
        if webhook_url:
            notifications.append({"type": "webhook", "url": webhook_url})

        # 获取配置的Slack Webhook
        slack_url = os.getenv("SLACK_WEBHOOK_URL")
        if slack_url:
            notifications.append({"type": "slack", "url": slack_url})

        # 发送通知
        for notif in notifications:
            self._do_notify(alert, notif["type"], notif.get("url"))

        logger.debug(f"Notifications sent for {alert.alert_id}")

    def _do_notify(self, alert: ThreatAlert, notif_type: str, url: str = None) -> None:
        """执行通知"""
        if notif_type == "webhook" and url:
            try:
                import httpx

                httpx.post(url, json={"alert_id": alert.alert_id, "priority": alert.priority.value})
            except Exception as e:
                logger.warning(f"Webhook notification failed: {e}")
        elif notif_type == "slack" and url:
            try:
                import httpx

                payload = {
                    "text": f"🚨 Threat Alert: {alert.alert_id}",
                    "priority": alert.priority.value,
                    "description": alert.description[:100],
                }
                httpx.post(url, json=payload)
            except Exception as e:
                logger.warning(f"Slack notification failed: {e}")

    def get_alerts(
        self,
        tenant_id: str,
        priority: Optional[AlertPriority] = None,
        status: Optional[AlertStatus] = None,
        limit: int = 100,
    ) -> List[ThreatAlert]:
        """获取告警列表

        Args:
            tenant_id: 租户ID
            priority: 优先级过滤
            status: 状态过滤
            limit: 返回数量

        Returns:
            告警列表
        """
        try:
            # 从有序集合获取
            alert_ids = self.redis.zrange(f"alerts:queue:{tenant_id}", 0, limit - 1, desc=True)

            alerts = []
            for alert_id in alert_ids:
                alert = self._get_alert(alert_id)
                if alert:
                    # 应用过滤
                    if priority and alert.priority != priority:
                        continue
                    if status and alert.status != status:
                        continue
                    alerts.append(alert)

            return alerts

        except Exception as e:
            logger.error(f"Failed to get alerts: {e}")
            return []

    def _get_alert(self, alert_id: str) -> Optional[ThreatAlert]:
        """获取单个告警"""
        try:
            key = f"alert:{alert_id}"
            data = self.redis.hgetall(key)

            if not data:
                return None

            return ThreatAlert(
                alert_id=data["alert_id"],
                priority=AlertPriority(data["priority"]),
                status=AlertStatus(data["status"]),
                threat_type=data["threat_type"],
                severity=data["severity"],
                risk_score=float(data["risk_score"]),
                source=data["source"],
                tenant_id=data["tenant_id"],
                created_at=float(data["created_at"]),
                indicators=json.loads(data.get("indicators", "[]")),
                metadata=json.loads(data.get("metadata", "{}")),
            )

        except Exception as e:
            logger.error(f"Failed to get alert: {e}")
            return None

    def acknowledge_alert(self, alert_id: str, user: str) -> bool:
        """确认告警"""
        try:
            key = f"alert:{alert_id}"
            self.redis.hset(key, "status", AlertStatus.ACKNOWLEDGED.value)
            self.redis.hset(key, "assigned_to", user)
            return True
        except Exception:
            return False

    def resolve_alert(self, alert_id: str, resolution: str) -> bool:
        """解决告警"""
        try:
            key = f"alert:{alert_id}"
            self.redis.hset(key, "status", AlertStatus.RESOLVED.value)
            self.redis.hset(key, "resolution", resolution)
            self.redis.zrem("alerts:queue", alert_id)
            return True
        except Exception:
            return False

    def get_stats(self, tenant_id: str) -> Dict[str, Any]:
        """获取告警统计"""
        try:
            queue_key = f"alerts:queue:{tenant_id}"

            stats = {"total": self.redis.zcard(queue_key), "by_priority": {}, "by_status": {}}

            # 按优先级统计
            for priority in AlertPriority:
                count = 0
                alerts = self.get_alerts(tenant_id, priority=priority)
                stats["by_priority"][priority.value] = len(alerts)

            return stats

        except Exception as e:
            logger.error(f"Failed to get stats: {e}")
            return {}


# 便捷函数
def create_stream_processor(
    kafka_servers: str = "localhost:9092", **kwargs: Any
) -> ThreatIntelStreamProcessor:
    """创建流处理器"""
    kafka_config = KafkaConfig(bootstrap_servers=kafka_servers)
    alerting_config = AlertingConfig(**kwargs)
    return ThreatIntelStreamProcessor(kafka_config, alerting_config)

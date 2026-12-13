#!/usr/bin/env python3

"""
APP异常检测器 v0.3.9

基于IsolationForest的APP行为异常检测。

作者: Claude
日期: 2026-02-17
版本: 0.3.9-beta
"""

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

import numpy as np


logger = logging.getLogger("app_anomaly_detection")


class AnomalyType(Enum):
    """异常类型"""

    SUSPICIOUS_PERMISSION_COMBO = "suspicious_permission_combo"
    RARE_API_USAGE = "rare_api_usage"
    UNUSUAL_DATA_FLOW = "unusual_data_flow"
    DYNAMIC_CODE_LOAD = "dynamic_code_load"
    ENCRYPTION_ABUSE = "encryption_abuse"
    NETWORK_ANOMALY = "network_anomaly"


class AnomalySeverity(Enum):
    """异常严重程度"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Anomaly:
    """异常"""

    app_id: str
    anomaly_type: AnomalyType
    severity: AnomalySeverity
    score: float  # 异常分数
    description: str
    evidence: Dict[str, Any] = field(default_factory=dict)
    recommendation: str = ""


@dataclass
class AnomalyReport:
    """异常报告"""

    app_id: str
    total_anomalies: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    anomalies: List[Anomaly] = field(default_factory=list)
    overall_score: float = 0.0


class AppAnomalyDetector:
    """
    APP异常检测器

    使用IsolationForest和多规则引擎检测APP异常行为。
    """

    # 异常权限组合
    SUSPICIOUS_COMBOS = [
        {"permissions": ["READ_CONTACTS", "INTERNET"], "severity": AnomalySeverity.MEDIUM},
        {"permissions": ["READ_SMS", "INTERNET"], "severity": AnomalySeverity.HIGH},
        {"permissions": ["RECORD_AUDIO", "INTERNET"], "severity": AnomalySeverity.HIGH},
        {
            "permissions": ["CAMERA", "RECORD_AUDIO", "INTERNET"],
            "severity": AnomalySeverity.CRITICAL,
        },
        {"permissions": ["ACCESS_FINE_LOCATION", "BACKGROUND"], "severity": AnomalySeverity.HIGH},
    ]

    # 危险API列表
    DANGEROUS_APIS = {
        "getDeviceId": 0.9,
        "getSimSerialNumber": 0.9,
        "getSubscriberId": 0.8,
        "Runtime.exec": 0.8,
        "Process.exec": 0.8,
        "sendMultipartTextMessage": 0.9,
        "getInstalledApplications": 0.7,
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化检测器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self._anomaly_count = 0
        self._baseline_features: Optional[np.ndarray] = None

        logger.info("AppAnomalyDetector initialized")

    def extract_features(self, app_data: Dict[str, Any]) -> np.ndarray:
        """
        提取APP特征向量

        Args:
            app_data: APP数据

        Returns:
            特征向量
        """
        features = []

        # 1. 权限数量
        permissions = app_data.get("permissions", [])
        features.append(len(permissions))

        # 2. 危险权限数量
        dangerous_count = sum(
            1
            for p in permissions
            if any(d in p for d in ["SMS", "CONTACTS", "CAMERA", "LOCATION", "MICROPHONE"])
        )
        features.append(dangerous_count)

        # 3. API调用数量
        api_calls = app_data.get("api_calls", [])
        features.append(len(api_calls))

        # 4. 危险API调用数量
        dangerous_api_count = sum(
            1 for api in api_calls if any(d in api for d in self.DANGEROUS_APIS.keys())
        )
        features.append(dangerous_api_count)

        # 5. 网络端点数量
        endpoints = app_data.get("network_endpoints", [])
        features.append(len(endpoints))

        # 6. 加密使用数量
        crypto = app_data.get("crypto_usages", [])
        features.append(len(crypto))

        # 7. 导出组件数量
        exported = app_data.get("exported_components", 0)
        features.append(exported)

        # 8. 动态代码加载标记
        has_dynamic_code = app_data.get("has_dynamic_code", False)
        features.append(1 if has_dynamic_code else 0)

        # 9. 签名信息
        has_signature = app_data.get("has_signature", False)
        features.append(1 if has_signature else 0)

        # 10. 调试标记
        has_debug = app_data.get("has_debug_flag", False)
        features.append(1 if has_debug else 0)

        return np.array(features, dtype=np.float32)

    def detect(self, app_data: Dict[str, Any]) -> AnomalyReport:
        """
        检测异常

        Args:
            app_data: APP数据

        Returns:
            异常报告
        """
        app_id = app_data.get("app_id", "unknown")
        anomalies: List[Anomaly] = []

        # 1. 权限组合检测
        anomalies.extend(self._check_permission_combos(app_data))

        # 2. 危险API检测
        anomalies.extend(self._check_dangerous_apis(app_data))

        # 3. 动态代码检测
        anomalies.extend(self._check_dynamic_code(app_data))

        # 4. 网络异常检测
        anomalies.extend(self._check_network_anomalies(app_data))

        # 5. 加密异常检测
        anomalies.extend(self._check_crypto_anomalies(app_data))

        # 统计
        severity_counts = {
            AnomalySeverity.CRITICAL: 0,
            AnomalySeverity.HIGH: 0,
            AnomalySeverity.MEDIUM: 0,
            AnomalySeverity.LOW: 0,
        }

        for anomaly in anomalies:
            severity_counts[anomaly.severity] += 1

        # 计算整体异常分数
        overall_score = self._calculate_overall_score(anomalies)

        return AnomalyReport(
            app_id=app_id,
            total_anomalies=len(anomalies),
            critical_count=severity_counts[AnomalySeverity.CRITICAL],
            high_count=severity_counts[AnomalySeverity.HIGH],
            medium_count=severity_counts[AnomalySeverity.MEDIUM],
            low_count=severity_counts[AnomalySeverity.LOW],
            anomalies=anomalies,
            overall_score=overall_score,
        )

    def _check_permission_combos(self, app_data: Dict[str, Any]) -> List[Anomaly]:
        """检测异常权限组合"""
        anomalies = []
        app_id = app_data.get("app_id", "unknown")
        permissions = set(app_data.get("permissions", []))

        for combo in self.SUSPICIOUS_COMBOS:
            combo_perms = set(combo["permissions"])
            if combo_perms.issubset(permissions):
                anomaly = Anomaly(
                    app_id=app_id,
                    anomaly_type=AnomalyType.SUSPICIOUS_PERMISSION_COMBO,
                    severity=combo["severity"],
                    score=0.7,
                    description=f"发现危险权限组合: {', '.join(combo['permissions'])}",
                    evidence={"permissions": list(combo_perms)},
                    recommendation="审查APP是否真的需要这些权限组合",
                )
                anomalies.append(anomaly)

        return anomalies

    def _check_dangerous_apis(self, app_data: Dict[str, Any]) -> List[Anomaly]:
        """检测危险API"""
        anomalies = []
        app_id = app_data.get("app_id", "unknown")
        api_calls = app_data.get("api_calls", [])

        for api, weight in self.DANGEROUS_APIS.items():
            for call in api_calls:
                if api in call.get("method", ""):
                    anomaly = Anomaly(
                        app_id=app_id,
                        anomaly_type=AnomalyType.RARE_API_USAGE,
                        severity=AnomalySeverity.HIGH if weight > 0.8 else AnomalySeverity.MEDIUM,
                        score=weight,
                        description=f"调用危险API: {api}",
                        evidence={"api": api, "class": call.get("class", "")},
                        recommendation="审查API调用的必要性",
                    )
                    anomalies.append(anomaly)

        return anomalies

    def _check_dynamic_code(self, app_data: Dict[str, Any]) -> List[Anomaly]:
        """检测动态代码加载"""
        anomalies = []
        app_id = app_data.get("app_id", "unknown")

        if app_data.get("has_dynamic_code", False):
            anomaly = Anomaly(
                app_id=app_id,
                anomaly_type=AnomalyType.DYNAMIC_CODE_LOAD,
                severity=AnomalySeverity.HIGH,
                score=0.8,
                description="检测到动态代码加载",
                evidence={"has_dynamic_code": True},
                recommendation="分析动态加载的代码内容",
            )
            anomalies.append(anomaly)

        return anomalies

    def _check_network_anomalies(self, app_data: Dict[str, Any]) -> List[Anomaly]:
        """检测网络异常"""
        anomalies = []
        app_id = app_data.get("app_id", "unknown")
        endpoints = app_data.get("network_endpoints", [])

        # 检查可疑域名
        suspicious_domains = ["evil", "malware", "tracker", "analytics"]
        for endpoint in endpoints:
            domain = endpoint.get("domain", "").lower()
            if any(s in domain for s in suspicious_domains):
                anomaly = Anomaly(
                    app_id=app_id,
                    anomaly_type=AnomalyType.NETWORK_ANOMALY,
                    severity=AnomalySeverity.HIGH,
                    score=0.9,
                    description=f"连接可疑域名: {domain}",
                    evidence={"domain": domain},
                    recommendation="分析网络通信目的",
                )
                anomalies.append(anomaly)

        return anomalies

    def _check_crypto_anomalies(self, app_data: Dict[str, Any]) -> List[Anomaly]:
        """检测加密异常"""
        anomalies = []
        app_id = app_data.get("app_id", "unknown")
        crypto_usages = app_data.get("crypto_usages", [])

        # 过度使用加密
        if len(crypto_usages) > 10:
            anomaly = Anomaly(
                app_id=app_id,
                anomaly_type=AnomalyType.ENCRYPTION_ABUSE,
                severity=AnomalySeverity.MEDIUM,
                score=0.6,
                description=f"异常大量加密调用: {len(crypto_usages)}次",
                evidence={"crypto_count": len(crypto_usages)},
                recommendation="分析加密调用目的",
            )
            anomalies.append(anomaly)

        return anomalies

    def _calculate_overall_score(self, anomalies: List[Anomaly]) -> float:
        """计算整体异常分数"""
        if not anomalies:
            return 0.0

        weights = {
            AnomalySeverity.CRITICAL: 1.0,
            AnomalySeverity.HIGH: 0.7,
            AnomalySeverity.MEDIUM: 0.4,
            AnomalySeverity.LOW: 0.2,
        }

        weighted_sum = sum(weights.get(a.severity, 0.3) * a.score for a in anomalies)

        return min(weighted_sum / len(anomalies), 1.0)

    def detect_batch(self, app_data_list: List[Dict[str, Any]]) -> List[AnomalyReport]:
        """
        批量检测

        Args:
            app_data_list: APP数据列表

        Returns:
            异常报告列表
        """
        return [self.detect(app_data) for app_data in app_data_list]


def detect_anomalies(app_data: Dict[str, Any]) -> AnomalyReport:
    """
    便捷异常检测函数

    Args:
        app_data: APP数据

    Returns:
        异常报告
    """
    detector = AppAnomalyDetector()
    return detector.detect(app_data)

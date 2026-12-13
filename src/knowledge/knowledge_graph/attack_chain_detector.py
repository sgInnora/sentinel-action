#!/usr/bin/env python3

"""
攻击链检测器 v0.3.9

从APP行为图谱中检测常见攻击链模式。

作者: Claude
日期: 2026-02-17
版本: 0.3.9-beta
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set

from src.domain.types import Severity as SeverityLevel


if TYPE_CHECKING:
    from src.knowledge.knowledge_graph.app_graph_builder import AppGraph

logger = logging.getLogger("knowledge.attack_chain")


class AttackChainPattern(Enum):
    """攻击链模式"""

    DATA_EXFILTRATION = "data_exfiltration"
    # 权限申请 → 网络访问 → 敏感API调用 → 外发数据

    PRIVILEGE_ESCALATION = "privilege_escalation"
    # 权限滥用 → 提权API → 管理员操作

    CREDENTIAL_THEFT = "credential_theft"
    # 键盘记录 → 截屏 → overlay攻击 → 凭证窃取

    RANSOMWARE_BEHAVIOR = "ransomware_behavior"
    # 文件枚举 → 加密API调用 → 文件修改 → 勒索信息

    SPYWARE_CHAIN = "spyware_chain"
    # 隐藏图标 → 后台运行 → 联系人/短信窃取 → C2通信

    UNKNOWN = "unknown"


@dataclass
class AttackChainStep:
    """攻击链步骤"""

    step_number: int
    description: str
    entity_id: str
    entity_type: str
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AttackChain:
    """攻击链"""

    pattern: AttackChainPattern
    severity: SeverityLevel
    app_id: str
    confidence: float  # 0.0 - 1.0
    steps: List[AttackChainStep] = field(default_factory=list)
    indicators: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "pattern": self.pattern.value,
            "severity": self.severity.value,
            "app_id": self.app_id,
            "confidence": self.confidence,
            "steps": [
                {
                    "step_number": s.step_number,
                    "description": s.description,
                    "entity_id": s.entity_id,
                    "entity_type": s.entity_type,
                    "evidence": s.evidence,
                }
                for s in self.steps
            ],
            "indicators": self.indicators,
            "recommendations": self.recommendations,
            "metadata": self.metadata,
        }


@dataclass
class BehaviorIndicator:
    """行为指标"""

    name: str
    category: str
    weight: float  # 权重
    required: bool  # 是否必需


class AttackChainDetector:
    """
    攻击链检测器

    基于APP行为图谱检测常见攻击链模式。
    """

    # 攻击链模式定义
    PATTERN_DEFINITIONS = {
        AttackChainPattern.DATA_EXFILTRATION: {
            "name": "数据外发",
            "description": "APP收集敏感数据并通过网络外发",
            "severity": SeverityLevel.HIGH,
            "required_indicators": [
                "sensitive_permission",  # 敏感权限
                "network_access",  # 网络访问
                "sensitive_api",  # 敏感API调用
            ],
            "optional_indicators": [
                "data_encryption",  # 数据加密
                "dynamic_code",  # 动态代码加载
            ],
            "weight": 0.85,
        },
        AttackChainPattern.PRIVILEGE_ESCALATION: {
            "name": "权限提升",
            "description": "APP尝试获取超出其功能所需的权限",
            "severity": SeverityLevel.CRITICAL,
            "required_indicators": [
                "dangerous_permission",  # 危险权限
                "system_api",  # 系统API调用
            ],
            "optional_indicators": [
                "root_detection_bypass",  # _ROOT检测绕过
                "device_admin",  # 设备管理器申请
            ],
            "weight": 0.90,
        },
        AttackChainPattern.CREDENTIAL_THEFT: {
            "name": "凭证窃取",
            "description": "APP试图窃取用户凭证信息",
            "severity": SeverityLevel.CRITICAL,
            "required_indicators": [
                "overlay_permission",  # 悬浮窗权限
                "accessibility_api",  # 辅助功能API
            ],
            "optional_indicators": [
                "keylog_api",  # 键盘记录API
                "screenshot_api",  # 截屏API
            ],
            "weight": 0.95,
        },
        AttackChainPattern.RANSOMWARE_BEHAVIOR: {
            "name": "勒索行为",
            "description": "APP加密用户文件并索要赎金",
            "severity": SeverityLevel.CRITICAL,
            "required_indicators": [
                "file_enumeration",  # 文件枚举
                "crypto_api",  # 加密API调用
                "file_modification",  # 文件修改
            ],
            "optional_indicators": [
                "contact_access",  # 联系人访问
                "network_access",  # 网络通信
            ],
            "weight": 0.92,
        },
        AttackChainPattern.SPYWARE_CHAIN: {
            "name": "间谍软件",
            "description": "APP隐藏自身并在后台收集敏感信息",
            "severity": SeverityLevel.HIGH,
            "required_indicators": [
                "stealth_feature",  # 隐藏特征
                "background_service",  # 后台服务
                "sensitive_collection",  # 敏感信息收集
            ],
            "optional_indicators": [
                "c2_communication",  # C2通信
                "data_exfiltration",  # 数据外发
            ],
            "weight": 0.88,
        },
    }

    # 权限危险等级映射
    PERMISSION_RISK_MAP = {
        # 危险权限
        "android.permission.READ_SMS": "dangerous_permission",
        "android.permission.SEND_SMS": "dangerous_permission",
        "android.permission.RECEIVE_SMS": "dangerous_permission",
        "android.permission.READ_CONTACTS": "dangerous_permission",
        "android.permission.WRITE_CONTACTS": "dangerous_permission",
        "android.permission.READ_CALL_LOG": "dangerous_permission",
        "android.permission.WRITE_CALL_LOG": "dangerous_permission",
        "android.permission.CAMERA": "dangerous_permission",
        "android.permission.RECORD_AUDIO": "dangerous_permission",
        "android.permission.ACCESS_FINE_LOCATION": "dangerous_permission",
        "android.permission.ACCESS_COARSE_LOCATION": "dangerous_permission",
        "android.permission.READ_EXTERNAL_STORAGE": "dangerous_permission",
        "android.permission.WRITE_EXTERNAL_STORAGE": "dangerous_permission",
        # 敏感权限
        "android.permission.INTERNET": "sensitive_permission",
        "android.permission.ACCESS_NETWORK_STATE": "sensitive_permission",
        "android.permission.CHANGE_WIFI_STATE": "sensitive_permission",
        "android.permission.BLUETOOTH": "sensitive_permission",
        "android.permission.GET_ACCOUNTS": "sensitive_permission",
        # 系统权限
        "android.permission.REQUEST_INSTALL_PACKAGES": "system_api",
        "android.permission.REQUEST_DELETE_PACKAGES": "system_api",
        "android.permission.BIND_DEVICE_ADMIN": "device_admin",
        # 隐藏特征
        "android.permission.SYSTEM_ALERT_WINDOW": "overlay_permission",
    }

    def __init__(self) -> None:
        """初始化检测器"""
        self.detected_chains: List[AttackChain] = []
        logger.info("AttackChainDetector initialized")

    def detect(self, app_graph: AppGraph) -> List[AttackChain]:
        """
        检测攻击链

        Args:
            app_graph: APP行为图谱

        Returns:
            检测到的攻击链列表
        """
        self.detected_chains.clear()

        # 提取APP行为特征
        app_features = self._extract_features(app_graph)

        # 对每个攻击链模式进行匹配
        for pattern in AttackChainPattern:
            if pattern == AttackChainPattern.UNKNOWN:
                continue

            chain = self._match_pattern(pattern, app_graph, app_features)
            if chain:
                self.detected_chains.append(chain)

        # 按严重程度排序
        self.detected_chains.sort(
            key=lambda x: (self._severity_order(x.severity), -x.confidence), reverse=True
        )

        logger.info(f"Detected {len(self.detected_chains)} attack chains for {app_graph.app_id}")

        return self.detected_chains

    def _extract_features(self, app_graph: AppGraph) -> Dict[str, Any]:
        """提取APP行为特征"""
        features = {
            "permissions": set(),
            "api_calls": set(),
            "services": [],
            "activities": [],
            "network_endpoints": [],
            "crypto_usages": [],
            "has_exported_components": False,
            "has_intent_filters": False,
        }

        # 提取权限
        for entity in app_graph.entities:
            if entity.type == "permission":
                features["permissions"].add(entity.properties.get("name", ""))

            elif entity.type == "service":
                features["services"].append(entity)

            elif entity.type == "activity":
                features["activities"].append(entity)

            elif entity.type == "network_endpoint":
                features["network_endpoints"].append(entity)

            elif entity.type == "crypto_usage":
                features["crypto_usages"].append(entity)

            elif entity.type == "api_call":
                features["api_calls"].add(
                    f"{entity.properties.get('class_name', '')}."
                    f"{entity.properties.get('method_name', '')}"
                )

        # 检查导出的组件
        for entity in app_graph.entities:
            if entity.type in ("activity", "service", "receiver", "provider"):
                if entity.properties.get("exported", False):
                    features["has_exported_components"] = True
                if entity.properties.get("intent_filters"):
                    features["has_intent_filters"] = True

        return features

    def _match_pattern(
        self, pattern: AttackChainPattern, app_graph: AppGraph, features: Dict[str, Any]
    ) -> Optional[AttackChain]:
        """匹配攻击链模式"""
        definition = self.PATTERN_DEFINITIONS.get(pattern)
        if not definition:
            return None

        # 检查必需指标
        matched_indicators: Set[str] = set()
        missing_indicators: List[str] = []

        # 检查权限
        for perm in features["permissions"]:
            perm_indicator = self.PERMISSION_RISK_MAP.get(perm)
            if perm_indicator:
                matched_indicators.add(perm_indicator)

        # 检查网络访问
        if features["network_endpoints"]:
            matched_indicators.add("network_access")

        # 检查敏感API
        sensitive_apis = {
            "getDeviceId",
            "getSimSerialNumber",
            "getSubscriberId",
            "getLocation",
            "sendMultipartTextMessage",
            "getSystemService",
            "Runtime.exec",
        }
        for api in features["api_calls"]:
            if any(s in api for s in sensitive_apis):
                matched_indicators.add("sensitive_api")

        # 检查加密使用
        if features["crypto_usages"]:
            matched_indicators.add("crypto_api")
            matched_indicators.add("data_encryption")

        # 检查后台服务
        if features["services"]:
            matched_indicators.add("background_service")

        # 检查导出的组件
        if features["has_exported_components"]:
            matched_indicators.add("exported_component")

        # 检查必需指标是否满足
        required = set(definition["required_indicators"])
        if not required.issubset(matched_indicators):
            missing = required - matched_indicators
            logger.debug(f"Pattern {pattern.value} missing indicators: {missing}")
            return None

        # 计算置信度
        optional_matched = len(matched_indicators - required)
        optional_total = len(definition["optional_indicators"])
        confidence = definition["weight"] * (
            1.0 + 0.1 * (optional_matched / max(optional_total, 1))
        )
        confidence = min(confidence, 1.0)

        # 构建攻击链
        steps = self._build_steps(pattern, features)
        indicators = list(matched_indicators)
        recommendations = self._generate_recommendations(pattern)

        return AttackChain(
            pattern=pattern,
            severity=definition["severity"],
            app_id=app_graph.app_id,
            confidence=confidence,
            steps=steps,
            indicators=indicators,
            recommendations=recommendations,
            metadata={
                "pattern_name": definition["name"],
                "description": definition["description"],
                "optional_matched": optional_matched,
                "optional_total": optional_total,
            },
        )

    def _build_steps(
        self, pattern: AttackChainPattern, features: Dict[str, Any]
    ) -> List[AttackChainStep]:
        """构建攻击链步骤"""
        steps = []

        if pattern == AttackChainPattern.DATA_EXFILTRATION:
            # 步骤1: 权限申请
            sensitive_perms = [
                p
                for p in features["permissions"]
                if self.PERMISSION_RISK_MAP.get(p) == "sensitive_permission"
            ]
            if sensitive_perms:
                steps.append(
                    AttackChainStep(
                        step_number=1,
                        description="申请敏感权限",
                        entity_id="permissions",
                        entity_type="permission",
                        evidence={"permissions": sensitive_perms},
                    )
                )

            # 步骤2: 网络访问
            if features["network_endpoints"]:
                steps.append(
                    AttackChainStep(
                        step_number=2,
                        description="建立网络连接",
                        entity_id="network",
                        entity_type="network_endpoint",
                        evidence={"count": len(features["network_endpoints"])},
                    )
                )

            # 步骤3: 敏感API调用
            if features["api_calls"]:
                steps.append(
                    AttackChainStep(
                        step_number=3,
                        description="调用敏感系统API",
                        entity_id="api",
                        entity_type="api_call",
                        evidence={"apis": list(features["api_calls"])[:5]},
                    )
                )

        elif pattern == AttackChainPattern.PRIVILEGE_ESCALATION:
            # 危险权限
            dangerous_perms = [
                p
                for p in features["permissions"]
                if self.PERMISSION_RISK_MAP.get(p) == "dangerous_permission"
            ]
            if dangerous_perms:
                steps.append(
                    AttackChainStep(
                        step_number=1,
                        description="获取危险权限",
                        entity_id="permissions",
                        entity_type="permission",
                        evidence={"permissions": dangerous_perms},
                    )
                )

            # 系统API
            steps.append(
                AttackChainStep(
                    step_number=2,
                    description="调用系统特权API",
                    entity_id="system_api",
                    entity_type="api_call",
                    evidence={"count": len(features["api_calls"])},
                )
            )

        elif pattern == AttackChainPattern.RANSOMWARE_BEHAVIOR:
            # 加密API
            if features["crypto_usages"]:
                steps.append(
                    AttackChainStep(
                        step_number=1,
                        description="使用加密API",
                        entity_id="crypto",
                        entity_type="crypto_usage",
                        evidence={
                            "algorithms": [
                                c.properties.get("algorithm") for c in features["crypto_usages"]
                            ]
                        },
                    )
                )

            # 文件操作
            steps.append(
                AttackChainStep(
                    step_number=2,
                    description="执行文件操作",
                    entity_id="file_ops",
                    entity_type="file_operation",
                    evidence={},
                )
            )

        elif pattern == AttackChainPattern.SPYWARE_CHAIN:
            # 后台服务
            if features["services"]:
                steps.append(
                    AttackChainStep(
                        step_number=1,
                        description="部署后台服务",
                        entity_id="services",
                        entity_type="service",
                        evidence={"count": len(features["services"])},
                    )
                )

            # 敏感数据收集
            sensitive_perms = [
                p
                for p in features["permissions"]
                if self.PERMISSION_RISK_MAP.get(p) == "dangerous_permission"
            ]
            if sensitive_perms:
                steps.append(
                    AttackChainStep(
                        step_number=2,
                        description="收集敏感信息",
                        entity_id="collection",
                        entity_type="permission",
                        evidence={"permissions": sensitive_perms},
                    )
                )

            # C2通信
            if features["network_endpoints"]:
                steps.append(
                    AttackChainStep(
                        step_number=3,
                        description="建立C2通信",
                        entity_id="c2",
                        entity_type="network_endpoint",
                        evidence={"count": len(features["network_endpoints"])},
                    )
                )

        return steps

    def _generate_recommendations(self, pattern: AttackChainPattern) -> List[str]:
        """生成安全建议"""
        recommendations_map = {
            AttackChainPattern.DATA_EXFILTRATION: [
                "审查APP的网络数据流",
                "检查是否有非必要的敏感权限申请",
                "监控异常的数据外发行为",
                "使用网络代理分析外发数据内容",
            ],
            AttackChainPattern.PRIVILEGE_ESCALATION: [
                "评估APP是否真的需要这些权限",
                "检查权限申请时的用户告知",
                "审查APP的权限使用日志",
            ],
            AttackChainPattern.CREDENTIAL_THEFT: [
                "立即卸载此类APP",
                "检查已安装的辅助功能服务",
                "撤销悬浮窗权限",
                "检查设备管理器中的未知设备",
            ],
            AttackChainPattern.RANSOMWARE_BEHAVIOR: [
                "立即隔离该APP",
                "备份重要数据",
                "检查文件加密行为",
                "报告该APP到安全厂商",
            ],
            AttackChainPattern.SPYWARE_CHAIN: [
                "检查APP是否隐藏了图标",
                "审查后台运行的服务",
                "监控网络通信",
                "检查联系人/短信访问记录",
            ],
        }

        return recommendations_map.get(pattern, [])

    def _severity_order(self, severity: SeverityLevel) -> int:
        """严重程度排序"""
        order = {
            SeverityLevel.CRITICAL: 5,
            SeverityLevel.HIGH: 4,
            SeverityLevel.MEDIUM: 3,
            SeverityLevel.LOW: 2,
            SeverityLevel.INFO: 1,
        }
        return order.get(severity, 0)

    def visualize_as_mermaid(self, chain: AttackChain) -> str:
        """生成Mermaid攻击链图"""
        lines = ["graph TD"]

        # 节点样式
        lines.append("    classDef critical fill:#ff4444,stroke:#ff0000,color:white")
        lines.append("    classDef high fill:#ff8800,stroke:#ff4400,color:white")
        lines.append("    classDef medium fill:#ffaa00,stroke:#ff8800")
        lines.append("    classDef low fill:#44aa44,stroke:#228822")

        # 添加节点
        for step in chain.steps:
            node_id = f"step{step.step_number}"
            label = step.description[:30]
            lines.append(f'    {node_id}["{label}"]')

        # 添加边
        for i in range(len(chain.steps) - 1):
            lines.append(f"    step{i + 1} --> step{i + 2}")

        # 应用样式
        severity_class = chain.severity.value
        if chain.steps:
            lines.append(f"    class step1 {severity_class}")

        return "\n".join(lines)


def detect_attack_chains(app_graph: AppGraph) -> List[AttackChain]:
    """检测攻击链"""
    detector = AttackChainDetector()
    return detector.detect(app_graph)

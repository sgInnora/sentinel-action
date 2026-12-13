#!/usr/bin/env python3
"""
APK Fuzz 测试框架引擎
====================

分析APK组件导出、IPC攻击面和输入验证缺陷，生成模糊测试策略和目标列表。

功能:
- 导出组件识别（Activity/Receiver/Provider/Service）
- Intent fuzz目标识别
- IPC攻击面分析（Content Provider URIs, Deep Links）
- 输入验证弱点检测
- 模糊测试策略生成
- MITRE ATT&CK Mobile 映射
- 风险评估
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ─── 枚举定义 ─────────────────────────────────────────────────────


class FuzzTargetType(Enum):
    """模糊测试目标类型"""

    ACTIVITY = "activity"
    RECEIVER = "broadcast_receiver"
    PROVIDER = "content_provider"
    SERVICE = "service"
    DEEP_LINK = "deep_link"
    CONTENT_URI = "content_uri"
    FILE_PROVIDER = "file_provider"
    INTENT_FILTER = "intent_filter"
    NATIVE_FUNCTION = "native_function"
    WEBVIEW_BRIDGE = "webview_bridge"


class FuzzVectorType(Enum):
    """模糊测试向量类型"""

    MALFORMED_INTENT = "malformed_intent"
    SQL_INJECTION = "sql_injection"
    PATH_TRAVERSAL = "path_traversal"
    OVERFLOW = "overflow"
    FORMAT_STRING = "format_string"
    NULL_BYTE = "null_byte"
    UNICODE = "unicode"
    LARGE_PAYLOAD = "large_payload"


class FuzzPriority(Enum):
    """Fuzz优先级"""

    CRITICAL = 4
    HIGH = 3
    MEDIUM = 2
    LOW = 1


# ─── 数据类 ───────────────────────────────────────────────────────


@dataclass
class FuzzTarget:
    """单个Fuzz目标"""

    target_type: FuzzTargetType
    component_name: str
    attack_vectors: List[FuzzVectorType] = field(default_factory=list)
    priority: FuzzPriority = FuzzPriority.MEDIUM
    description: str = ""
    mitre_id: str = ""


@dataclass
class FuzzStrategy:
    """完整的Fuzz策略"""

    targets: List[FuzzTarget] = field(default_factory=list)
    total_attack_surface: int = 0
    high_value_targets: List[str] = field(default_factory=list)
    coverage_estimate: float = 0.0  # 0-100%
    risk_score: float = 0.0  # 0-10
    risk_summary: str = ""


# ─── 常量定义 ─────────────────────────────────────────────────────


# 导出组件检测模式
EXPORTED_COMPONENT_PATTERNS = {
    "android.intent.action.MAIN": ("launcher_activity", FuzzPriority.CRITICAL),
    "android.intent.action.VIEW": ("implicit_activity", FuzzPriority.HIGH),
    "android.intent.action.SEND": ("share_activity", FuzzPriority.HIGH),
    "android.intent.action.EDIT": ("editor_activity", FuzzPriority.MEDIUM),
    "android.intent.action.DELETE": ("delete_activity", FuzzPriority.HIGH),
    "android.intent.action.CALL": ("call_activity", FuzzPriority.CRITICAL),
    "android.intent.action.DIAL": ("dial_activity", FuzzPriority.HIGH),
}

# IPC漏洞模式
IPC_VULNERABILITY_PATTERNS = {
    "content_uri_pattern": [
        r"content://[\w\./]+",
        r"content://.*\*",
    ],
    "deep_link_pattern": [
        r"http[s]?://[\w\./]+",
        r"[\w\-]+://[\w\./]+",
    ],
}

# 输入验证缺失模式
INPUT_VALIDATION_GAPS = {
    "no_uri_validation": [
        r"getPathSegments\(\)",
        r"getData\(\)",
        r"getQueryParameter\(",
    ],
    "no_intent_validation": [
        r"getIntent\(\)",
        r"getExtras\(\)",
        r"getStringExtra\(",
    ],
    "no_data_validation": [
        r"getIntent\(\).getData\(\)",
        r"Bundle.*getBundle\(",
    ],
}

# 危险权限列表
DANGEROUS_PERMISSIONS = {
    "android.permission.READ_CONTACTS": FuzzPriority.CRITICAL,
    "android.permission.READ_CALENDAR": FuzzPriority.HIGH,
    "android.permission.CAMERA": FuzzPriority.CRITICAL,
    "android.permission.RECORD_AUDIO": FuzzPriority.CRITICAL,
    "android.permission.ACCESS_FINE_LOCATION": FuzzPriority.CRITICAL,
    "android.permission.READ_SMS": FuzzPriority.CRITICAL,
    "android.permission.READ_CALL_LOG": FuzzPriority.HIGH,
    "android.permission.WRITE_EXTERNAL_STORAGE": FuzzPriority.MEDIUM,
    "android.permission.READ_EXTERNAL_STORAGE": FuzzPriority.MEDIUM,
    "android.permission.SYSTEM_ALERT_WINDOW": FuzzPriority.HIGH,
}

# MITRE ATT&CK Mobile 映射
MITRE_MAPPING = {
    "T1412": "Exploitation for Privilege Escalation",
    "T1416": "Process Discovery",
    "T1429": "Service Abuse",
    "T1436": "Web Service Discovery",
    "T1516": "Input Injection",
    "T1399": "Misuse of Service",
    "T1406": "Obfuscated Files or Information",
}


# ─── Fuzz 引擎 ────────────────────────────────────────────────────


class FuzzEngine:
    """APK模糊测试框架引擎"""

    def __init__(self) -> None:
        self.strategy = FuzzStrategy()

    def analyze(
        self,
        manifest_info: Optional[Dict] = None,
        imports: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
        permissions: Optional[List[str]] = None,
        exported_components: Optional[List[Dict]] = None,
    ) -> FuzzStrategy:
        """
        分析APK生成Fuzz策略

        Args:
            manifest_info: AndroidManifest解析结果 (dict with activities, receivers, etc.)
            imports: Dex imports/classes
            strings: 字符串常量
            permissions: 权限列表
            exported_components: 导出组件列表

        Returns:
            FuzzStrategy对象
        """
        self.strategy = FuzzStrategy()

        if manifest_info:
            self._analyze_activities(manifest_info.get("activities", []))
            self._analyze_receivers(manifest_info.get("receivers", []))
            self._analyze_providers(manifest_info.get("providers", []))
            self._analyze_services(manifest_info.get("services", []))

        if strings:
            self._analyze_from_strings(strings)

        if permissions:
            self._analyze_permissions(permissions)

        if imports:
            self._analyze_native_functions(imports)

        self._calculate_coverage()
        self._calculate_risk_score()

        return self.strategy

    def _analyze_activities(self, activities: List[Dict]) -> None:
        """分析Activity"""
        for activity in activities:
            if activity.get("exported", False):
                intent_filters = activity.get("intent_filters", [])
                for intent_filter in intent_filters:
                    actions = intent_filter.get("actions", [])
                    for action in actions:
                        priority = EXPORTED_COMPONENT_PATTERNS.get(
                            action, ("unknown_activity", FuzzPriority.MEDIUM)
                        )[1]

                        target = FuzzTarget(
                            target_type=FuzzTargetType.ACTIVITY,
                            component_name=activity.get("name", "Unknown"),
                            attack_vectors=[
                                FuzzVectorType.MALFORMED_INTENT,
                                FuzzVectorType.LARGE_PAYLOAD,
                            ],
                            priority=priority,
                            description=f"Exported activity: {action}",
                            mitre_id="T1516",
                        )
                        self.strategy.targets.append(target)

    def _analyze_receivers(self, receivers: List[Dict]) -> None:
        """分析Broadcast Receiver"""
        for receiver in receivers:
            if receiver.get("exported", False):
                intent_filters = receiver.get("intent_filters", [])

                target = FuzzTarget(
                    target_type=FuzzTargetType.RECEIVER,
                    component_name=receiver.get("name", "Unknown"),
                    attack_vectors=[
                        FuzzVectorType.MALFORMED_INTENT,
                        FuzzVectorType.OVERFLOW,
                    ],
                    priority=FuzzPriority.HIGH,
                    description=f"Exported receiver with {len(intent_filters)} intent filters",
                    mitre_id="T1429",
                )
                self.strategy.targets.append(target)

    def _analyze_providers(self, providers: List[Dict]) -> None:
        """分析Content Provider"""
        for provider in providers:
            if provider.get("exported", False):
                authority = provider.get("authority", "")
                paths = provider.get("paths", [])

                # 内容提供者URI Fuzz
                target = FuzzTarget(
                    target_type=FuzzTargetType.PROVIDER,
                    component_name=provider.get("name", "Unknown"),
                    attack_vectors=[
                        FuzzVectorType.SQL_INJECTION,
                        FuzzVectorType.PATH_TRAVERSAL,
                        FuzzVectorType.OVERFLOW,
                    ],
                    priority=FuzzPriority.CRITICAL if authority else FuzzPriority.HIGH,
                    description=f"Content provider: {authority}",
                    mitre_id="T1399",
                )
                self.strategy.targets.append(target)

                # 路径Fuzz
                for path in paths:
                    path_target = FuzzTarget(
                        target_type=FuzzTargetType.CONTENT_URI,
                        component_name=f"{authority}{path}",
                        attack_vectors=[
                            FuzzVectorType.SQL_INJECTION,
                            FuzzVectorType.PATH_TRAVERSAL,
                        ],
                        priority=FuzzPriority.HIGH,
                        description=f"Content URI path: {path}",
                        mitre_id="T1399",
                    )
                    self.strategy.targets.append(path_target)

    def _analyze_services(self, services: List[Dict]) -> None:
        """分析Service"""
        for service in services:
            if service.get("exported", False):
                intent_filters = service.get("intent_filters", [])

                target = FuzzTarget(
                    target_type=FuzzTargetType.SERVICE,
                    component_name=service.get("name", "Unknown"),
                    attack_vectors=[
                        FuzzVectorType.MALFORMED_INTENT,
                        FuzzVectorType.LARGE_PAYLOAD,
                    ],
                    priority=FuzzPriority.HIGH,
                    description=f"Exported service with {len(intent_filters)} intent filters",
                    mitre_id="T1429",
                )
                self.strategy.targets.append(target)

    def _analyze_from_strings(self, strings: List[str]) -> None:
        """从字符串常量识别Deep Link"""
        for s in strings:
            # Deep Link 检测
            if re.search(r"https?://[\w\-\.]+", s):
                match = re.search(r"(https?://[\w\-\.\/]+)", s)
                if match:
                    deep_link = match.group(1)
                    target = FuzzTarget(
                        target_type=FuzzTargetType.DEEP_LINK,
                        component_name=deep_link,
                        attack_vectors=[
                            FuzzVectorType.MALFORMED_INTENT,
                            FuzzVectorType.PATH_TRAVERSAL,
                        ],
                        priority=FuzzPriority.HIGH,
                        description=f"Deep link: {deep_link}",
                        mitre_id="T1436",
                    )
                    self.strategy.targets.append(target)

            # WebView Bridge 检测
            if "addJavascriptInterface" in s or "javascript:" in s:
                target = FuzzTarget(
                    target_type=FuzzTargetType.WEBVIEW_BRIDGE,
                    component_name="WebView JS Interface",
                    attack_vectors=[
                        FuzzVectorType.MALFORMED_INTENT,
                        FuzzVectorType.FORMAT_STRING,
                    ],
                    priority=FuzzPriority.HIGH,
                    description="WebView JavaScript interface detected",
                    mitre_id="T1516",
                )
                self.strategy.targets.append(target)

    def _analyze_permissions(self, permissions: List[str]) -> None:
        """分析危险权限"""
        for perm in permissions:
            priority = DANGEROUS_PERMISSIONS.get(perm)
            if priority:
                self.strategy.total_attack_surface += priority.value
                if priority == FuzzPriority.CRITICAL:
                    self.strategy.high_value_targets.append(perm)

    def _analyze_native_functions(self, imports: List[str]) -> None:
        """分析Native函数"""
        dangerous_funcs = ["strcpy", "strcat", "sprintf", "gets", "dlopen", "system"]

        for imp in imports:
            for dangerous_func in dangerous_funcs:
                if dangerous_func in imp.lower():
                    target = FuzzTarget(
                        target_type=FuzzTargetType.NATIVE_FUNCTION,
                        component_name=imp,
                        attack_vectors=[
                            FuzzVectorType.OVERFLOW,
                            FuzzVectorType.FORMAT_STRING,
                        ],
                        priority=FuzzPriority.HIGH,
                        description=f"Dangerous function: {dangerous_func}",
                        mitre_id="T1412",
                    )
                    self.strategy.targets.append(target)

    def _calculate_coverage(self) -> None:
        """计算覆盖率估计"""
        if not self.strategy.targets:
            self.strategy.coverage_estimate = 0.0
            return

        # 简单计算：基于目标类型多样性
        target_types = set(t.target_type for t in self.strategy.targets)
        possible_types = len(FuzzTargetType)
        self.strategy.coverage_estimate = (len(target_types) / possible_types) * 100.0

    def _calculate_risk_score(self) -> None:
        """计算整体风险评分 (0-10)"""
        if not self.strategy.targets:
            self.strategy.risk_score = 0.0
            self.strategy.risk_summary = "No fuzzable targets found"
            return

        total_priority = sum(t.priority.value for t in self.strategy.targets)
        target_count = len(self.strategy.targets)

        # 风险评分计算: 基于目标优先级和数量
        base_score = min((total_priority / target_count) * 2.5, 10.0)

        # 危险权限增加风险
        if self.strategy.high_value_targets:
            base_score = min(base_score + len(self.strategy.high_value_targets), 10.0)

        self.strategy.risk_score = min(base_score, 10.0)

        # 生成风险摘要
        critical_count = sum(
            1 for t in self.strategy.targets if t.priority == FuzzPriority.CRITICAL
        )
        high_count = sum(1 for t in self.strategy.targets if t.priority == FuzzPriority.HIGH)

        if self.strategy.risk_score >= 8.0:
            self.strategy.risk_summary = (
                f"CRITICAL: {critical_count} critical + {high_count} high priority targets"
            )
        elif self.strategy.risk_score >= 6.0:
            self.strategy.risk_summary = (
                f"HIGH: {critical_count} critical + {high_count} high priority targets"
            )
        elif self.strategy.risk_score >= 4.0:
            self.strategy.risk_summary = f"MEDIUM: {target_count} fuzzable targets"
        else:
            self.strategy.risk_summary = f"LOW: {target_count} potential fuzz targets"

    def get_summary(self, result: Optional[FuzzStrategy] = None) -> Dict[str, Any]:
        """获取分析摘要"""
        strategy = result or self.strategy

        target_counts = {}
        for target in strategy.targets:
            ttype = target.target_type.value
            target_counts[ttype] = target_counts.get(ttype, 0) + 1

        vector_counts = {}
        for target in strategy.targets:
            for vector in target.attack_vectors:
                vtype = vector.value
                vector_counts[vtype] = vector_counts.get(vtype, 0) + 1

        return {
            "total_targets": len(strategy.targets),
            "target_types": target_counts,
            "attack_vectors": vector_counts,
            "high_value_targets": strategy.high_value_targets,
            "coverage_estimate": f"{strategy.coverage_estimate:.1f}%",
            "risk_score": f"{strategy.risk_score:.1f}/10.0",
            "risk_summary": strategy.risk_summary,
            "top_priority_targets": [
                {
                    "name": t.component_name,
                    "type": t.target_type.value,
                    "priority": t.priority.name,
                }
                for t in sorted(strategy.targets, key=lambda x: x.priority.value, reverse=True)[:5]
            ],
        }

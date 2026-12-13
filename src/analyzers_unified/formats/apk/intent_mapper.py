#!/usr/bin/env python3
"""
Intent/BroadcastReceiver 映射分析器 (A10)
==========================================

从AndroidManifest.xml和Smali代码中提取Intent和BroadcastReceiver映射。

分析能力:
- Intent Filter提取
- BroadcastReceiver映射
- 导出组件检测
- 隐式Intent泄露检测
- Intent优先级分析
- 权限保护检查
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ─── 枚举类型 ─────────────────────────────────────────────────────


class ComponentType(Enum):
    """组件类型"""

    ACTIVITY = "activity"
    BROADCAST_RECEIVER = "broadcast_receiver"
    SERVICE = "service"
    CONTENT_PROVIDER = "content_provider"


class SecurityIssueType(Enum):
    """安全问题类型"""

    EXPORTED_NO_PERMISSION = "exported_no_permission"
    HIGH_PRIORITY_RECEIVER = "high_priority_receiver"
    IMPLICIT_INTENT_LEAK = "implicit_intent_leak"
    INSECURE_SCHEME = "insecure_scheme"
    DATA_LEAK = "data_leak"


# ─── 数据类 ────────────────────────────────────────────────────────


@dataclass
class IntentFilter:
    """Intent Filter"""

    action: Optional[str] = None
    category: List[str] = field(default_factory=list)
    data_scheme: Optional[str] = None
    data_host: Optional[str] = None
    priority: int = 0
    mimeType: Optional[str] = None


@dataclass
class ReceiverMapping:
    """BroadcastReceiver映射"""

    name: str
    exported: bool
    permission: Optional[str] = None
    intent_filters: List[IntentFilter] = field(default_factory=list)
    is_dynamic: bool = False
    actions: List[str] = field(default_factory=list)


@dataclass
class ActivityMapping:
    """Activity映射"""

    name: str
    exported: bool
    permission: Optional[str] = None
    intent_filters: List[IntentFilter] = field(default_factory=list)


@dataclass
class ServiceMapping:
    """Service映射"""

    name: str
    exported: bool
    permission: Optional[str] = None
    intent_filters: List[IntentFilter] = field(default_factory=list)


@dataclass
class SecurityIssue:
    """安全问题"""

    issue_type: SecurityIssueType
    component: str
    severity: str
    description: str
    evidence: str


@dataclass
class IntentMapResult:
    """Intent映射分析结果"""

    receivers: List[ReceiverMapping] = field(default_factory=list)
    activities: List[ActivityMapping] = field(default_factory=list)
    services: List[ServiceMapping] = field(default_factory=list)
    implicit_intents: List[str] = field(default_factory=list)
    exported_components: List[str] = field(default_factory=list)
    security_issues: List[SecurityIssue] = field(default_factory=list)
    raw_manifest: str = ""
    raw_smali: str = ""

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        issue_types = {}
        for issue in self.security_issues:
            issue_type = issue.issue_type.value
            issue_types[issue_type] = issue_types.get(issue_type, 0) + 1

        return {
            "total_receivers": len(self.receivers),
            "total_activities": len(self.activities),
            "total_services": len(self.services),
            "exported_components": len(self.exported_components),
            "implicit_intents": len(self.implicit_intents),
            "security_issues": len(self.security_issues),
            "issue_types": issue_types,
        }


# ─── 分析器 ───────────────────────────────────────────────────────


class IntentMapper:
    """Intent/BroadcastReceiver映射分析器"""

    def __init__(self) -> None:
        self.result = IntentMapResult()

    def analyze(self, manifest_xml: str, smali_content: str = "") -> IntentMapResult:
        """分析AndroidManifest.xml和Smali代码

        Args:
            manifest_xml: AndroidManifest.xml 内容
            smali_content: Smali代码内容（可选）

        Returns:
            分析结果
        """
        self.result = IntentMapResult(raw_manifest=manifest_xml, raw_smali=smali_content)

        # 解析manifest
        self._parse_manifest(manifest_xml)

        # 解析smali代码中的动态Intent
        if smali_content:
            self._parse_smali_intents(smali_content)

        # 检查安全问题
        self._check_security_issues()

        return self.result

    def analyze_bytes(self, data: bytes) -> IntentMapResult:
        """分析bytes形式的内容"""
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            content = data.decode("latin-1")
        return self.analyze(content)

    def _parse_manifest(self, manifest_xml: str) -> None:
        """解析AndroidManifest.xml"""
        # 解析BroadcastReceiver
        receiver_pattern = r'<receiver\s+android:name="([^"]+)"([^>]*)>(.*?)</receiver>'
        for match in re.finditer(receiver_pattern, manifest_xml, re.DOTALL):
            receiver_name = match.group(1)
            attrs = match.group(2)
            content = match.group(3)

            receiver = ReceiverMapping(
                name=receiver_name,
                exported=self._check_exported(attrs),
                permission=self._extract_permission(attrs),
            )

            # 解析intent-filter
            intent_filters = self._extract_intent_filters(content)
            receiver.intent_filters = intent_filters

            # 提取actions
            for intent_filter in intent_filters:
                if intent_filter.action:
                    receiver.actions.append(intent_filter.action)

            self.result.receivers.append(receiver)

            # 记录导出组件
            if receiver.exported:
                self.result.exported_components.append(f"BroadcastReceiver: {receiver_name}")

        # 解析Activity
        activity_pattern = r'<activity\s+android:name="([^"]+)"([^>]*)>(.*?)</activity>'
        for match in re.finditer(activity_pattern, manifest_xml, re.DOTALL):
            activity_name = match.group(1)
            attrs = match.group(2)
            content = match.group(3)

            activity = ActivityMapping(
                name=activity_name,
                exported=self._check_exported(attrs),
                permission=self._extract_permission(attrs),
            )

            intent_filters = self._extract_intent_filters(content)
            activity.intent_filters = intent_filters

            self.result.activities.append(activity)

            if activity.exported:
                self.result.exported_components.append(f"Activity: {activity_name}")

        # 解析Service
        service_pattern = r'<service\s+android:name="([^"]+)"([^>]*)>(.*?)</service>'
        for match in re.finditer(service_pattern, manifest_xml, re.DOTALL):
            service_name = match.group(1)
            attrs = match.group(2)
            content = match.group(3)

            service = ServiceMapping(
                name=service_name,
                exported=self._check_exported(attrs),
                permission=self._extract_permission(attrs),
            )

            intent_filters = self._extract_intent_filters(content)
            service.intent_filters = intent_filters

            self.result.services.append(service)

            if service.exported:
                self.result.exported_components.append(f"Service: {service_name}")

    def _parse_smali_intents(self, smali_content: str) -> None:
        """解析Smali代码中的隐式Intent"""
        # 检测 new-instance + Intent + putExtra 模式
        patterns = [
            r"new-instance\s+.*?Landroid/content/Intent;",
            r"invoke-virtual.*?putExtra",
            r"invoke-virtual.*?startActivity",
            r"invoke-virtual.*?sendBroadcast",
        ]

        for pattern in patterns:
            if re.search(pattern, smali_content):
                intent_str = re.search(r'const-string.*?"([^"]*)"', smali_content)
                if intent_str:
                    self.result.implicit_intents.append(intent_str.group(1))

    def _extract_intent_filters(self, content: str) -> List[IntentFilter]:
        """从XML内容中提取Intent Filter"""
        filters = []

        # 提取intent-filter块 - 包括intent-filter标签内的priority属性
        filter_pattern = r"<intent-filter([^>]*)>(.*?)</intent-filter>"
        for match in re.finditer(filter_pattern, content, re.DOTALL):
            filter_attrs = match.group(1)
            filter_content = match.group(2)

            intent_filter = IntentFilter()

            # 从intent-filter标签提取priority
            priority_match = re.search(r'android:priority="(\d+)"', filter_attrs)
            if priority_match:
                intent_filter.priority = int(priority_match.group(1))

            # 提取action
            action_match = re.search(r'<action\s+android:name="([^"]+)"', filter_content)
            if action_match:
                intent_filter.action = action_match.group(1)

            # 提取category
            category_matches = re.findall(r'<category\s+android:name="([^"]+)"', filter_content)
            intent_filter.category = category_matches

            # 提取data
            data_match = re.search(r'<data[^>]*android:scheme="([^"]+)"', filter_content)
            if data_match:
                intent_filter.data_scheme = data_match.group(1)

            data_host_match = re.search(r'<data[^>]*android:host="([^"]+)"', filter_content)
            if data_host_match:
                intent_filter.data_host = data_host_match.group(1)

            # 提取mimeType
            mime_match = re.search(r'android:mimeType="([^"]+)"', filter_content)
            if mime_match:
                intent_filter.mimeType = mime_match.group(1)

            filters.append(intent_filter)

        return filters

    def _check_exported(self, attrs: str) -> bool:
        """检查组件是否导出"""
        if 'android:exported="true"' in attrs:
            return True
        if 'android:exported="false"' in attrs:
            return False
        # 如果有intent-filter默认exported=true（Android 12之前）
        return False

    def _extract_permission(self, attrs: str) -> Optional[str]:
        """提取权限"""
        match = re.search(r'android:permission="([^"]+)"', attrs)
        return match.group(1) if match else None

    def _check_security_issues(self) -> None:
        """检查安全问题"""
        # 检查导出组件无权限保护
        for receiver in self.result.receivers:
            if receiver.exported and not receiver.permission:
                issue = SecurityIssue(
                    issue_type=SecurityIssueType.EXPORTED_NO_PERMISSION,
                    component=receiver.name,
                    severity="high",
                    description=f"BroadcastReceiver '{receiver.name}' is exported without permission protection",
                    evidence="exported=true, permission=null",
                )
                self.result.security_issues.append(issue)

        for activity in self.result.activities:
            if activity.exported and not activity.permission:
                issue = SecurityIssue(
                    issue_type=SecurityIssueType.EXPORTED_NO_PERMISSION,
                    component=activity.name,
                    severity="medium",
                    description=f"Activity '{activity.name}' is exported without permission protection",
                    evidence="exported=true, permission=null",
                )
                self.result.security_issues.append(issue)

        for service in self.result.services:
            if service.exported and not service.permission:
                issue = SecurityIssue(
                    issue_type=SecurityIssueType.EXPORTED_NO_PERMISSION,
                    component=service.name,
                    severity="high",
                    description=f"Service '{service.name}' is exported without permission protection",
                    evidence="exported=true, permission=null",
                )
                self.result.security_issues.append(issue)

        # 检查高优先级的广播接收器
        for receiver in self.result.receivers:
            for intent_filter in receiver.intent_filters:
                if intent_filter.priority > 10:
                    issue = SecurityIssue(
                        issue_type=SecurityIssueType.HIGH_PRIORITY_RECEIVER,
                        component=receiver.name,
                        severity="medium",
                        description=f"BroadcastReceiver has high priority ({intent_filter.priority}), may intercept intents",
                        evidence=f"priority={intent_filter.priority}",
                    )
                    self.result.security_issues.append(issue)

        # 检查不安全的scheme
        insecure_schemes = ["http", "file"]
        for receiver in self.result.receivers:
            for intent_filter in receiver.intent_filters:
                if intent_filter.data_scheme in insecure_schemes:
                    issue = SecurityIssue(
                        issue_type=SecurityIssueType.INSECURE_SCHEME,
                        component=receiver.name,
                        severity="high",
                        description=f"Insecure scheme '{intent_filter.data_scheme}' used in Intent Filter",
                        evidence=f"scheme={intent_filter.data_scheme}",
                    )
                    self.result.security_issues.append(issue)

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        return self.result.get_summary()

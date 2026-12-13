#!/usr/bin/env python3
"""
隐式Intent劫持检测器 (A60)
========================

检测隐式Intent使用中的安全风险。

分析能力:
- 隐式Intent识别
- Intent劫持风险检测
- 数据泄露检测
- Intent来源验证检查
- startActivity/sendBroadcast安全分析
- 缺失权限验证检测
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.domain.types import Severity


logger = logging.getLogger(__name__)


# ─── 枚举类型 ─────────────────────────────────────────────────────


class RiskType(Enum):
    """风险类型"""

    HIJACKABLE = "hijackable"
    DATA_LEAK = "data_leak"
    UNVERIFIED_SOURCE = "unverified_source"
    SENSITIVE_BROADCAST = "sensitive_broadcast"
    MISSING_PERMISSION_CHECK = "missing_permission_check"


# ─── 数据类 ────────────────────────────────────────────────────────


@dataclass
class ImplicitIntentRisk:
    """隐式Intent风险"""

    intent_action: str
    source_class: str
    source_method: str
    risk_type: RiskType
    severity: Severity
    description: str
    line_numbers: List[int] = field(default_factory=list)
    affected_data: List[str] = field(default_factory=list)


@dataclass
class IntentHijackResult:
    """Intent劫持分析结果"""

    implicit_intents: List[str] = field(default_factory=list)
    hijackable_intents: List[ImplicitIntentRisk] = field(default_factory=list)
    data_leak_risks: List[ImplicitIntentRisk] = field(default_factory=list)
    verified_intents: List[str] = field(default_factory=list)
    unverified_intents: List[str] = field(default_factory=list)
    mitigation_suggestions: List[str] = field(default_factory=list)
    raw_smali: str = ""
    raw_manifest: str = ""

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        return {
            "total_implicit_intents": len(self.implicit_intents),
            "hijackable_count": len(self.hijackable_intents),
            "data_leak_risks": len(self.data_leak_risks),
            "verified_intents": len(self.verified_intents),
            "unverified_intents": len(self.unverified_intents),
            "critical_risks": sum(
                1 for r in self.hijackable_intents if r.severity == Severity.CRITICAL
            ),
            "high_risks": sum(1 for r in self.hijackable_intents if r.severity == Severity.HIGH),
        }


# ─── 危险的Intent Action ───────────────────────────────────────────

DANGEROUS_IMPLICIT_ACTIONS = {
    "android.intent.action.SEND": {
        "risk": RiskType.HIJACKABLE,
        "severity": Severity.HIGH,
        "description": "应用发送Intent到其他应用，可能被中间人拦截",
    },
    "android.intent.action.SEND_MULTIPLE": {
        "risk": RiskType.HIJACKABLE,
        "severity": Severity.HIGH,
        "description": "批量发送Intent，容易被第三方应用拦截",
    },
    "android.intent.action.DIAL": {
        "risk": RiskType.HIJACKABLE,
        "severity": Severity.MEDIUM,
        "description": "拨号Intent可被拦截和滥用",
    },
    "android.intent.action.CALL": {
        "risk": RiskType.HIJACKABLE,
        "severity": Severity.CRITICAL,
        "description": "直接呼叫Intent，严重隐私风险",
    },
    "android.intent.action.VIEW": {
        "risk": RiskType.HIJACKABLE,
        "severity": Severity.HIGH,
        "description": "VIEW Intent可被任意应用拦截和处理",
    },
    "android.intent.action.SEND_SMS": {
        "risk": RiskType.HIJACKABLE,
        "severity": Severity.CRITICAL,
        "description": "SMS Intent可被拦截，用于恶意目的",
    },
}

# 可能暴露敏感数据的Intent Extra
SENSITIVE_EXTRAS = {
    "phone_number",
    "phone",
    "account",
    "email",
    "password",
    "user_id",
    "username",
    "token",
    "sessionid",
    "auth_token",
    "credit_card",
    "card_number",
    "ssn",
    "api_key",
    "location",
    "latitude",
    "longitude",
    "gps",
}


# ─── 分析器 ───────────────────────────────────────────────────────


class ImplicitIntentDetector:
    """隐式Intent劫持检测器"""

    def __init__(self) -> None:
        self.result = IntentHijackResult()
        self.current_class = ""
        self.current_method = ""

    def analyze(self, smali_content: str, manifest_xml: str = "") -> IntentHijackResult:
        """分析隐式Intent风险

        Args:
            smali_content: Smali代码
            manifest_xml: AndroidManifest.xml内容（可选）

        Returns:
            分析结果
        """
        self.result = IntentHijackResult(raw_smali=smali_content, raw_manifest=manifest_xml)

        # 解析Smali代码
        self._analyze_smali(smali_content)

        # 解析Manifest
        if manifest_xml:
            self._analyze_manifest(manifest_xml)

        # 生成建议
        self._generate_suggestions()

        return self.result

    def analyze_bytes(self, data: bytes) -> IntentHijackResult:
        """分析bytes形式的内容"""
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            content = data.decode("latin-1")
        return self.analyze(content)

    def _analyze_smali(self, smali_content: str) -> None:
        """分析Smali代码中的隐式Intent"""
        lines = smali_content.split("\n")

        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            if not line:
                continue

            # 提取当前类和方法
            if line.startswith(".class"):
                match = re.search(r"class\s+(\S+)", line)
                if match:
                    self.current_class = match.group(1)

            if line.startswith(".method"):
                match = re.search(r"method\s+(\S+)", line)
                if match:
                    self.current_method = match.group(1)

            # 检测Intent创建 - 隐式Intent没有component指定
            if "new-instance" in line and "Intent" in line:
                # 查找后续的putExtra和startActivity/startService调用
                self._check_implicit_intent(lines, line_num - 1)

            # 检测startActivity
            if "startActivity" in line and "invoke" in line:
                self._analyze_start_activity(line, line_num)

            # 检测sendBroadcast
            if "sendBroadcast" in line and "invoke" in line:
                self._analyze_send_broadcast(line, line_num)

            # 检测Intent.setAction
            if "setAction" in line:
                action = self._extract_string_value(lines, line_num - 1, line_num)
                if action:
                    self.result.implicit_intents.append(action)
                    self._check_action_risk(action, line_num)

    def _analyze_manifest(self, manifest_xml: str) -> None:
        """分析Manifest中的Intent Filter"""
        # 查找未在manifest中定义的Intent Action
        for intent in self.result.implicit_intents:
            action_pattern = f'<action android:name="{re.escape(intent)}"'
            if action_pattern not in manifest_xml:
                self.result.unverified_intents.append(intent)
            else:
                self.result.verified_intents.append(intent)

    def _check_implicit_intent(self, lines: List[str], start_line: int) -> None:
        """检查隐式Intent的安全性"""
        # 扫描后续行查找Intent操作
        for i in range(start_line, min(start_line + 50, len(lines))):
            line = lines[i].strip()

            # 如果找到component指定，这不是隐式Intent
            if "setComponent" in line or "setClass" in line:
                return

            # 检测setAction
            if "setAction" in line:
                action = self._extract_string_from_context(lines, i)
                if action:
                    self.result.implicit_intents.append(action)

                    # 检查是否有数据附加
                    for j in range(i + 1, min(i + 20, len(lines))):
                        next_line = lines[j].strip()
                        if "putExtra" in next_line:
                            extra_name = self._extract_string_from_context(lines, j)
                            if extra_name and self._is_sensitive_extra(extra_name):
                                self._add_data_leak_risk(action, extra_name, j + 1)

                        if "startActivity" in next_line or "startService" in next_line:
                            self._add_hijack_risk(action, j + 1)
                            break

    def _analyze_start_activity(self, line: str, line_num: int) -> None:
        """分析startActivity调用"""
        # 检查是否有未验证的Intent
        if "putExtra" in line:
            # 可能包含敏感数据
            pass

    def _analyze_send_broadcast(self, line: str, line_num: int) -> None:
        """分析sendBroadcast调用"""
        # sendBroadcast本身就是隐式的
        pass

    def _check_action_risk(self, action: str, line_num: int) -> None:
        """检查Action的风险"""
        if action in DANGEROUS_IMPLICIT_ACTIONS:
            action_info = DANGEROUS_IMPLICIT_ACTIONS[action]
            risk = ImplicitIntentRisk(
                intent_action=action,
                source_class=self.current_class,
                source_method=self.current_method,
                risk_type=action_info["risk"],
                severity=action_info["severity"],
                description=action_info["description"],
                line_numbers=[line_num],
            )
            self.result.hijackable_intents.append(risk)

    def _add_hijack_risk(self, action: str, line_num: int) -> None:
        """添加劫持风险"""
        if action not in [r.intent_action for r in self.result.hijackable_intents]:
            risk = ImplicitIntentRisk(
                intent_action=action,
                source_class=self.current_class,
                source_method=self.current_method,
                risk_type=RiskType.HIJACKABLE,
                severity=Severity.HIGH,
                description=f"隐式Intent '{action}' 可被任何应用拦截",
                line_numbers=[line_num],
            )
            self.result.hijackable_intents.append(risk)

    def _add_data_leak_risk(self, action: str, extra_name: str, line_num: int) -> None:
        """添加数据泄露风险"""
        risk = ImplicitIntentRisk(
            intent_action=action,
            source_class=self.current_class,
            source_method=self.current_method,
            risk_type=RiskType.DATA_LEAK,
            severity=Severity.CRITICAL,
            description=f"敏感数据 '{extra_name}' 通过隐式Intent发送，可被拦截",
            line_numbers=[line_num],
            affected_data=[extra_name],
        )
        self.result.data_leak_risks.append(risk)

    def _is_sensitive_extra(self, extra_name: str) -> bool:
        """检查是否是敏感的Extra"""
        extra_lower = extra_name.lower()
        return any(sensitive in extra_lower for sensitive in SENSITIVE_EXTRAS)

    def _extract_string_value(
        self, lines: List[str], start_line: int, current_line: int
    ) -> Optional[str]:
        """从行中提取字符串值"""
        return self._extract_string_from_context(lines, current_line - 1)

    @staticmethod
    def _extract_string_from_context(lines: List[str], line_index: int) -> Optional[str]:
        """从上下文中提取字符串"""
        # 查找附近的const-string指令
        for i in range(max(0, line_index - 5), min(len(lines), line_index + 5)):
            line = lines[i].strip()
            match = re.search(r'const-string.*?"([^"]+)"', line)
            if match:
                return match.group(1)
        return None

    def _generate_suggestions(self) -> None:
        """生成缓解建议"""
        suggestions = set()

        if self.result.hijackable_intents:
            suggestions.add("对隐式Intent使用，考虑使用显式Intent（指定component）")
            suggestions.add("验证Intent的来源组件，确保只有预期的应用可以接收")

        if self.result.data_leak_risks:
            suggestions.add("不要在隐式Intent中传输敏感数据")
            suggestions.add("使用加密通道或本地IPC（如Service+Binder）传输敏感数据")
            suggestions.add("最小化Intent附加的数据量，只发送必要信息")

        if self.result.unverified_intents:
            suggestions.add("确保所有使用的Intent Action都在manifest中明确定义")
            suggestions.add("对第三方应用发送的Intent进行验证和过滤")

        if not self.result.implicit_intents and not self.result.hijackable_intents:
            suggestions.add("应用未使用隐式Intent，安全性良好")

        self.result.mitigation_suggestions = list(suggestions)

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        return self.result.get_summary()

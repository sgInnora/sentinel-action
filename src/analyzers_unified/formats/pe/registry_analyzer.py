#!/usr/bin/env python3
"""
PE 注册表操作分析器（P25）
Innora-Sentinel Windows 注册表操作行为分析

功能特性：
- 注册表操作检测
- 持久化机制识别
- 自启动入口检测
- 安全软件禁用检测
- COM 劫持检测
- MITRE ATT&CK 映射
- 风险评分计算

说明：
- 分析字符串中的注册表操作
- 检测恶意持久化机制
- 识别权限提升尝试
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.core.logging import get_logger
from src.domain.types import RiskLevel


logger = get_logger(__name__)


class OperationType(Enum):
    """操作类型"""

    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    CREATE = "create"
    UNKNOWN = "unknown"


@dataclass
class RegistryOperation:
    """注册表操作"""

    key_path: str
    operation_type: OperationType
    value_name: str = ""
    risk_level: RiskLevel = RiskLevel.LOW
    persistence_indicator: bool = False
    mitre_technique: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "key_path": self.key_path,
            "operation_type": self.operation_type.value,
            "value_name": self.value_name,
            "risk_level": self.risk_level.value,
            "persistence_indicator": self.persistence_indicator,
            "mitre_technique": self.mitre_technique,
        }


@dataclass
class RegistryResult:
    """注册表分析结果"""

    operations: List[RegistryOperation] = field(default_factory=list)
    persistence_keys: List[str] = field(default_factory=list)
    startup_entries: List[str] = field(default_factory=list)
    security_modifications: List[str] = field(default_factory=list)
    total_risk_score: float = 0.0
    risk_level: str = "low"
    warnings: List[str] = field(default_factory=list)
    mitre_techniques: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "operations": [o.to_dict() for o in self.operations],
            "persistence_keys": self.persistence_keys,
            "startup_entries": self.startup_entries,
            "security_modifications": self.security_modifications,
            "total_risk_score": self.total_risk_score,
            "risk_level": self.risk_level,
            "warnings": self.warnings,
            "mitre_techniques": self.mitre_techniques,
        }


# 持久化注册表键
PERSISTENCE_REGISTRY_KEYS = {
    r"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run": {
        "risk": RiskLevel.HIGH,
        "mitre": "T1547.001",
        "name": "Run",
    },
    r"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run": {
        "risk": RiskLevel.HIGH,
        "mitre": "T1547.001",
        "name": "Run",
    },
    r"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce": {
        "risk": RiskLevel.HIGH,
        "mitre": "T1547.001",
        "name": "RunOnce",
    },
    r"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce": {
        "risk": RiskLevel.HIGH,
        "mitre": "T1547.001",
        "name": "RunOnce",
    },
    r"HKLM\\System\\CurrentControlSet\\Services": {
        "risk": RiskLevel.CRITICAL,
        "mitre": "T1547.001",
        "name": "Services",
    },
    r"HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows": {
        "risk": RiskLevel.HIGH,
        "mitre": "T1547.001",
        "name": "Load",
    },
    r"HKLM\\Software\\Classes\\Directory\\shell\\runas\\command": {
        "risk": RiskLevel.HIGH,
        "mitre": "T1548.002",
        "name": "UAC Bypass",
    },
    r"HKLM\\Software\\Classes\\ms-settings\\shell\\open\\command": {
        "risk": RiskLevel.CRITICAL,
        "mitre": "T1548.002",
        "name": "UAC Bypass Fodhelper",
    },
}

# COM 劫持键
COM_HIJACK_KEYS = {
    r"HKLM\\Software\\Classes\\CLSID": {
        "risk": RiskLevel.HIGH,
        "mitre": "T1546.015",
    },
    r"HKCU\\Software\\Classes\\CLSID": {
        "risk": RiskLevel.HIGH,
        "mitre": "T1546.015",
    },
    r"HKLM\\Software\\Classes\\Interface": {
        "risk": RiskLevel.MEDIUM,
        "mitre": "T1546.015",
    },
}

# 安全软件禁用键
SECURITY_DISABLE_KEYS = {
    r"HKLM\\Software\\Microsoft\\Windows Defender": {
        "risk": RiskLevel.CRITICAL,
        "pattern": "DisableRealtimeMonitoring",
    },
    r"HKLM\\Software\\Policies\\Microsoft\\Windows Defender": {
        "risk": RiskLevel.CRITICAL,
        "pattern": "DisableRealtimeMonitoring",
    },
    r"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System": {
        "risk": RiskLevel.HIGH,
        "pattern": "ConsentPromptBehaviorAdmin",
    },
    r"HKLM\\Software\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options": {
        "risk": RiskLevel.CRITICAL,
        "pattern": "Debugger",
    },
}

# 防火墙规则键
FIREWALL_KEYS = {
    r"HKLM\\Software\\Policies\\Microsoft\\WindowsFirewall": {
        "risk": RiskLevel.HIGH,
        "mitre": "T1562.004",
    },
}

# 注册表操作的关键字
REG_OPERATION_KEYWORDS = {
    "RegOpenKeyA": OperationType.READ,
    "RegOpenKeyW": OperationType.READ,
    "RegOpenKeyEx": OperationType.READ,
    "RegCreateKey": OperationType.CREATE,
    "RegCreateKeyEx": OperationType.CREATE,
    "RegSetValue": OperationType.WRITE,
    "RegSetValueEx": OperationType.WRITE,
    "RegDeleteKey": OperationType.DELETE,
    "RegDeleteValue": OperationType.DELETE,
    "RegQueryValue": OperationType.READ,
    "RegQueryValueEx": OperationType.READ,
}


class RegistryAnalyzer:
    """PE 注册表操作分析器"""

    def __init__(self) -> None:
        """初始化分析器"""
        self.logger = logger

    def analyze(self, strings: List[str], imports: Optional[List[str]] = None) -> RegistryResult:
        """
        执行注册表操作分析

        Args:
            strings: 字符串列表
            imports: 导入函数列表（可选）

        Returns:
            RegistryResult: 分析结果
        """
        result = RegistryResult()

        # 检测注册表操作
        result.operations = self._detect_registry_operations(strings, imports)

        # 查找持久化键
        result.persistence_keys = self._find_persistence_keys(result.operations)

        # 查找自启动入口
        result.startup_entries = self._find_startup_entries(result.operations)

        # 查找安全软件禁用
        result.security_modifications = self._find_security_modifications(result.operations)

        # 生成警告和 MITRE 技术
        self._generate_warnings_and_mitre(result)

        # 计算风险评分
        result.total_risk_score = self._calculate_risk_score(result)

        # 设置风险等级
        if result.total_risk_score >= 70:
            result.risk_level = "critical"
        elif result.total_risk_score >= 50:
            result.risk_level = "high"
        elif result.total_risk_score >= 30:
            result.risk_level = "medium"
        elif result.total_risk_score > 0:
            result.risk_level = "low"
        else:
            result.risk_level = "info"

        return result

    def _detect_registry_operations(
        self, strings: List[str], imports: Optional[List[str]] = None
    ) -> List[RegistryOperation]:
        """
        检测注册表操作

        Args:
            strings: 字符串列表
            imports: 导入函数列表

        Returns:
            List[RegistryOperation]: 注册表操作列表
        """
        operations: List[RegistryOperation] = []
        seen_keys: Set[str] = set()

        # 组合所有文本
        combined_text = " ".join(strings)

        # 查找 Registry API 调用
        if imports:
            for imp in imports:
                for api, op_type in REG_OPERATION_KEYWORDS.items():
                    if api in imp:
                        # 对于每个检测到的 API，尝试找到相关的注册表键
                        for string in strings:
                            reg_keys = self._extract_registry_keys_from_string(string)
                            for key in reg_keys:
                                if key not in seen_keys:
                                    op = RegistryOperation(
                                        key_path=key,
                                        operation_type=op_type,
                                    )

                                    # 确定风险等级
                                    op.risk_level = self._determine_risk_level(key)
                                    op.persistence_indicator = self._is_persistence_key(key)
                                    op.mitre_technique = self._get_mitre_technique(key)

                                    operations.append(op)
                                    seen_keys.add(key)

        # 直接从字符串查找注册表键
        for string in strings:
            reg_keys = self._extract_registry_keys_from_string(string)
            for key in reg_keys:
                if key not in seen_keys:
                    op = RegistryOperation(
                        key_path=key,
                        operation_type=OperationType.UNKNOWN,
                    )

                    op.risk_level = self._determine_risk_level(key)
                    op.persistence_indicator = self._is_persistence_key(key)
                    op.mitre_technique = self._get_mitre_technique(key)

                    operations.append(op)
                    seen_keys.add(key)

        return operations

    def _extract_registry_keys_from_string(self, string: str) -> List[str]:
        """
        从字符串提取注册表键

        Args:
            string: 字符串

        Returns:
            List[str]: 注册表键列表
        """
        keys = []

        # 查找注册表键模式
        patterns = [
            r"HKEY_[A-Z_]+\\[^\s\"'<>]+",
            r"HKLM\\[^\s\"'<>]+",
            r"HKCU\\[^\s\"'<>]+",
            r"HKCR\\[^\s\"'<>]+",
            r"HKU\\[^\s\"'<>]+",
            r"HKCC\\[^\s\"'<>]+",
        ]

        for pattern in patterns:
            matches = re.findall(pattern, string)
            keys.extend(matches)

        return keys

    def _find_persistence_keys(self, operations: List[RegistryOperation]) -> List[str]:
        """
        查找持久化键

        Args:
            operations: 注册表操作列表

        Returns:
            List[str]: 持久化键列表
        """
        persistence = []

        for op in operations:
            if op.persistence_indicator and op.key_path not in persistence:
                persistence.append(op.key_path)

        return persistence

    def _find_startup_entries(self, operations: List[RegistryOperation]) -> List[str]:
        """
        查找自启动入口

        Args:
            operations: 注册表操作列表

        Returns:
            List[str]: 自启动入口列表
        """
        startup = []

        for op in operations:
            if "run" in op.key_path.lower() and op.key_path not in startup:
                startup.append(op.key_path)

        return startup

    def _find_security_modifications(self, operations: List[RegistryOperation]) -> List[str]:
        """
        查找安全软件禁用修改

        Args:
            operations: 注册表操作列表

        Returns:
            List[str]: 安全修改列表
        """
        security_mods = []

        for op in operations:
            key_lower = op.key_path.lower()

            # 检查是否为安全相关键
            for sec_key in SECURITY_DISABLE_KEYS:
                if sec_key.lower() in key_lower:
                    if op.key_path not in security_mods:
                        security_mods.append(op.key_path)
                    break

        return security_mods

    def _determine_risk_level(self, key: str) -> RiskLevel:
        """
        确定风险等级

        Args:
            key: 注册表键

        Returns:
            RiskLevel: 风险等级
        """
        key_lower = key.lower()

        # 检查 COM 劫持
        for com_key in COM_HIJACK_KEYS:
            if com_key.lower() in key_lower:
                return COM_HIJACK_KEYS[com_key]["risk"]

        # 检查安全软件禁用
        for sec_key in SECURITY_DISABLE_KEYS:
            if sec_key.lower() in key_lower:
                return SECURITY_DISABLE_KEYS[sec_key]["risk"]

        # 检查防火墙
        for fw_key in FIREWALL_KEYS:
            if fw_key.lower() in key_lower:
                return FIREWALL_KEYS[fw_key]["risk"]

        # 检查持久化
        for persist_key in PERSISTENCE_REGISTRY_KEYS:
            if persist_key.lower() in key_lower:
                return PERSISTENCE_REGISTRY_KEYS[persist_key]["risk"]

        return RiskLevel.LOW

    def _is_persistence_key(self, key: str) -> bool:
        """
        检查是否为持久化键

        Args:
            key: 注册表键

        Returns:
            bool: 是否为持久化键
        """
        key_lower = key.lower()

        for persist_key in PERSISTENCE_REGISTRY_KEYS:
            if persist_key.lower() in key_lower:
                return True

        return False

    def _get_mitre_technique(self, key: str) -> str:
        """
        获取 MITRE 技术

        Args:
            key: 注册表键

        Returns:
            str: MITRE 技术 ID
        """
        key_lower = key.lower()

        # 检查所有键映射
        all_keys = {
            **PERSISTENCE_REGISTRY_KEYS,
            **COM_HIJACK_KEYS,
            **FIREWALL_KEYS,
        }

        for reg_key, info in all_keys.items():
            if reg_key.lower() in key_lower:
                return info.get("mitre", "")

        return ""

    def _generate_warnings_and_mitre(self, result: RegistryResult) -> None:
        """
        生成警告和 MITRE 技术

        Args:
            result: 分析结果
        """
        if result.persistence_keys:
            result.warnings.append(
                f"Found {len(result.persistence_keys)} persistence registry key(s)"
            )
            result.mitre_techniques["T1547"] = "Boot or Logon Autostart Execution"

        if result.startup_entries:
            result.warnings.append(
                f"Found {len(result.startup_entries)} startup registry entry(ies)"
            )

        if result.security_modifications:
            result.warnings.append(
                f"Detected {len(result.security_modifications)} security software modification(s)"
            )
            result.mitre_techniques["T1562"] = "Impair Defenses"

        # 收集所有 MITRE 技术
        for op in result.operations:
            if op.mitre_technique:
                if op.mitre_technique not in result.mitre_techniques:
                    result.mitre_techniques[op.mitre_technique] = "Registry Modification"

    def _calculate_risk_score(self, result: RegistryResult) -> float:
        """
        计算总体风险评分

        Args:
            result: 分析结果

        Returns:
            float: 风险评分 (0-100)
        """
        score = 0.0

        # 操作总数
        if result.operations:
            score += min(len(result.operations) * 3, 20)

        # 持久化键加分
        critical_count = sum(1 for op in result.operations if op.risk_level == RiskLevel.CRITICAL)
        high_count = sum(1 for op in result.operations if op.risk_level == RiskLevel.HIGH)

        score += critical_count * 20
        score += high_count * 10

        # 持久化指示符加分
        persistence_ops = sum(1 for op in result.operations if op.persistence_indicator)
        score += persistence_ops * 15

        # 安全软件禁用加分
        score += len(result.security_modifications) * 20

        return min(score, 100.0)

    def get_summary(self, result: RegistryResult) -> Dict[str, Any]:
        """
        获取分析摘要

        Args:
            result: 分析结果

        Returns:
            Dict[str, Any]: 摘要字典
        """
        return {
            "total_operations": len(result.operations),
            "persistence_keys_count": len(result.persistence_keys),
            "startup_entries_count": len(result.startup_entries),
            "security_modifications_count": len(result.security_modifications),
            "risk_score": round(result.total_risk_score, 1),
            "risk_level": result.risk_level,
            "persistence_keys": result.persistence_keys[:5],
            "startup_entries": result.startup_entries[:5],
            "security_modifications": result.security_modifications[:5],
            "mitre_techniques": dict(result.mitre_techniques),
        }

#!/usr/bin/env python3
"""
恶意宏检测器（P20）
Innora-Sentinel Office 文档恶意宏分析

功能特性：
- VBA 宏检测（Word/Excel）
- XLM 宏检测（Excel 4.0）
- 自动执行宏检测（AutoOpen/Document_Open）
- 危险 API 调用检测
- 字符串混淆检测
- 沙箱逃逸指示符
- IOC 提取
- 风险评分计算

说明：
- 分析 OLE 文档结构
- 检测常见恶意宏模式
- 识别 C2 通信指示符
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.core.logging import get_logger
from src.domain.types import RiskLevel


logger = get_logger(__name__)


class MacroType(Enum):
    """宏类型"""

    VBA = "vba"
    XLM = "xlm"
    UNKNOWN = "unknown"


class ObfuscationLevel(Enum):
    """混淆等级"""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass
class MacroCode:
    """宏代码信息"""

    type: MacroType
    name: str
    code_snippet: str = ""
    is_auto_execute: bool = False
    obfuscation_level: ObfuscationLevel = ObfuscationLevel.NONE
    risk_indicators: List[str] = field(default_factory=list)
    suspicious_apis: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "type": self.type.value,
            "name": self.name,
            "code_snippet": self.code_snippet[:200],  # 限制长度
            "is_auto_execute": self.is_auto_execute,
            "obfuscation_level": self.obfuscation_level.value,
            "risk_indicators": self.risk_indicators,
            "suspicious_apis": self.suspicious_apis,
        }


@dataclass
class MacroDetectionResult:
    """宏检测结果"""

    macros: List[MacroCode] = field(default_factory=list)
    auto_execute_macros: List[str] = field(default_factory=list)
    suspicious_apis: List[str] = field(default_factory=list)
    obfuscated_macros: List[str] = field(default_factory=list)
    ioc_indicators: List[str] = field(default_factory=list)
    total_risk_score: float = 0.0
    risk_level: str = "low"
    warnings: List[str] = field(default_factory=list)
    mitre_techniques: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "macros": [m.to_dict() for m in self.macros],
            "auto_execute_macros": self.auto_execute_macros,
            "suspicious_apis": self.suspicious_apis,
            "obfuscated_macros": self.obfuscated_macros,
            "ioc_indicators": self.ioc_indicators,
            "total_risk_score": self.total_risk_score,
            "risk_level": self.risk_level,
            "warnings": self.warnings,
            "mitre_techniques": self.mitre_techniques,
        }


# 自动执行宏入口点
AUTO_EXECUTE_FUNCTIONS = {
    "AutoOpen",
    "Document_Open",
    "AutoExec",
    "Workbook_Open",
    "Workbook_Activate",
    "Document_BeforeClose",
    "Auto_Open",
}

# 危险的宏 API
DANGEROUS_MACRO_APIS = {
    "CreateObject": RiskLevel.CRITICAL,
    "Shell": RiskLevel.CRITICAL,
    "WScript.Shell": RiskLevel.CRITICAL,
    "PowerShell": RiskLevel.CRITICAL,
    "Cmd": RiskLevel.CRITICAL,
    "Execute": RiskLevel.HIGH,
    "Eval": RiskLevel.HIGH,
    "URLDownloadToFile": RiskLevel.CRITICAL,
    "URLDownloadToFileA": RiskLevel.CRITICAL,
    "InternetOpenA": RiskLevel.HIGH,
    "InternetOpenUrlA": RiskLevel.HIGH,
    "CreateProcessA": RiskLevel.CRITICAL,
    "CreateProcessW": RiskLevel.CRITICAL,
    "WriteFile": RiskLevel.MEDIUM,
    "DeleteFile": RiskLevel.MEDIUM,
    "GetObject": RiskLevel.HIGH,
    "GetObjectContext": RiskLevel.MEDIUM,
    "ActivateX": RiskLevel.HIGH,
    "Load": RiskLevel.MEDIUM,
    "Kill": RiskLevel.HIGH,
    "FileCopy": RiskLevel.MEDIUM,
    "FileSystemObject": RiskLevel.HIGH,
    "WMI": RiskLevel.HIGH,
    "GetWmiObject": RiskLevel.HIGH,
    "ExecQuery": RiskLevel.HIGH,
    "MSXML": RiskLevel.HIGH,
    "XMLHTTP": RiskLevel.HIGH,
    "Inet.URLDownloadFile": RiskLevel.CRITICAL,
    "MsXml.XmlHttp": RiskLevel.HIGH,
    "Msxml2.XMLHTTP": RiskLevel.HIGH,
}

# 字符串混淆模式
STRING_OBFUSCATION_PATTERNS = [
    r"Chr\(",
    r"ChrW\(",
    r"Chr32\(",
    r"Asc\(",
    r"Val\(",
    r"CLng\(",
    r"InStr\(",
    r"Mid\(",
    r"Replace\(",
    r"StrReverse\(",
]

# 沙箱逃逸模式
SANDBOX_EVASION_PATTERNS = [
    r"IsDebuggerPresent",
    r"GetAsyncKeyState",
    r"GetCursorPos",
    r"WMI.*Process",
    r"System\.Diagnostics\.Process",
    r"CreateToolhelp32Snapshot",
    r"Sleep\(",
    r"CheckRemoteDebuggerPresent",
]

# OLE 文件签名
OLE_SIGNATURES = {
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1": "OLE Document",
    b"PK\x03\x04": "ZIP/Office Open XML",
}

# VBA 项目签名
VBA_PROJECT_KEYWORDS = {
    b"VBA Project",
    b"Macros",
    b"_VBA_PROJECT",
    b"ThisDocument",
    b"ThisWorkbook",
}


class MacroDetector:
    """恶意宏检测器"""

    def __init__(self) -> None:
        """初始化检测器"""
        self.logger = logger

    def analyze(self, content: bytes, strings: Optional[List[str]] = None) -> MacroDetectionResult:
        """
        执行宏检测分析

        Args:
            content: 文档内容
            strings: 提取的字符串列表（可选）

        Returns:
            MacroDetectionResult: 检测结果
        """
        result = MacroDetectionResult()

        # 检查是否为 OLE 文档
        if not self._is_ole_document(content):
            return result

        # 如果没有提供字符串，从内容提取
        if strings is None:
            strings = self._extract_strings(content)

        # 检测宏项目
        has_vba = self._has_vba_project(content, strings)
        has_xlm = self._has_xlm_macros(content, strings)

        if not has_vba and not has_xlm:
            return result

        # 提取宏代码
        macros = self._extract_macros(content, strings)
        result.macros = macros

        # 检测自动执行宏
        result.auto_execute_macros = self._find_auto_execute_macros(macros)

        # 检测危险 API
        result.suspicious_apis = self._find_dangerous_apis(strings)

        # 检测混淆宏
        result.obfuscated_macros = self._find_obfuscated_macros(strings, macros)

        # 提取 IOC 指示符
        result.ioc_indicators = self._extract_ioc_indicators(strings)

        # 生成警告
        self._generate_warnings(result)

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

        # 添加 MITRE 技术
        if result.auto_execute_macros:
            result.mitre_techniques["T1204.002"] = "User Execution: Malicious File"

        if result.suspicious_apis:
            result.mitre_techniques["T1547"] = "Boot or Logon Autostart Execution"

        return result

    def _is_ole_document(self, content: bytes) -> bool:
        """
        检查是否为 OLE 文档

        Args:
            content: 文档内容

        Returns:
            bool: 是否为 OLE 文档
        """
        for signature in OLE_SIGNATURES:
            if content.startswith(signature):
                return True
        return False

    def _has_vba_project(self, content: bytes, strings: List[str]) -> bool:
        """
        检查是否包含 VBA 项目

        Args:
            content: 文档内容
            strings: 字符串列表

        Returns:
            bool: 是否有 VBA 项目
        """
        for keyword in VBA_PROJECT_KEYWORDS:
            if keyword in content:
                return True

        combined = " ".join(strings)
        if "VBA" in combined or "ThisDocument" in combined:
            return True

        return False

    def _has_xlm_macros(self, content: bytes, strings: List[str]) -> bool:
        """
        检查是否包含 XLM 宏

        Args:
            content: 文档内容
            strings: 字符串列表

        Returns:
            bool: 是否有 XLM 宏
        """
        combined = " ".join(strings).lower()

        xlm_keywords = ["xlm", "excel 4.0", "macro", "dde", "excelcall"]

        for keyword in xlm_keywords:
            if keyword in combined:
                return True

        return False

    def _extract_macros(self, content: bytes, strings: List[str]) -> List[MacroCode]:
        """
        提取宏代码

        Args:
            content: 文档内容
            strings: 字符串列表

        Returns:
            List[MacroCode]: 宏代码列表
        """
        macros: List[MacroCode] = []
        seen_names: Set[str] = set()

        for s in strings:
            # 查找函数定义
            func_match = re.search(r"\b(Sub|Function)\s+([a-zA-Z_]\w*)\s*\(", s)

            if func_match:
                func_name = func_match.group(2)

                if func_name not in seen_names:
                    is_auto = func_name in AUTO_EXECUTE_FUNCTIONS

                    macro = MacroCode(
                        type=MacroType.VBA,
                        name=func_name,
                        code_snippet=s[:200],
                        is_auto_execute=is_auto,
                    )

                    # 检测混淆
                    macro.obfuscation_level = self._detect_obfuscation(s)

                    # 查找风险指示符
                    macro.risk_indicators = self._find_risk_indicators(s)

                    # 查找危险 API
                    macro.suspicious_apis = self._find_apis_in_snippet(s)

                    macros.append(macro)
                    seen_names.add(func_name)

        return macros

    def _find_auto_execute_macros(self, macros: List[MacroCode]) -> List[str]:
        """
        查找自动执行宏

        Args:
            macros: 宏列表

        Returns:
            List[str]: 自动执行宏名称列表
        """
        return [m.name for m in macros if m.is_auto_execute]

    def _find_dangerous_apis(self, strings: List[str]) -> List[str]:
        """
        查找危险 API

        Args:
            strings: 字符串列表

        Returns:
            List[str]: 危险 API 列表
        """
        dangerous = []
        combined = " ".join(strings)

        for api in DANGEROUS_MACRO_APIS:
            if api in combined and api not in dangerous:
                dangerous.append(api)

        return dangerous

    def _find_obfuscated_macros(self, strings: List[str], macros: List[MacroCode]) -> List[str]:
        """
        查找混淆宏

        Args:
            strings: 字符串列表
            macros: 宏列表

        Returns:
            List[str]: 混淆宏名称列表
        """
        obfuscated = []

        for macro in macros:
            if macro.obfuscation_level in [ObfuscationLevel.HIGH, ObfuscationLevel.MEDIUM]:
                if macro.name not in obfuscated:
                    obfuscated.append(macro.name)

        return obfuscated

    def _extract_ioc_indicators(self, strings: List[str]) -> List[str]:
        """
        提取 IOC 指示符

        Args:
            strings: 字符串列表

        Returns:
            List[str]: IOC 列表
        """
        iocs = []

        for s in strings:
            # 提取 URL
            urls = re.findall(r'https?://[^\s"\'<>]+', s)
            iocs.extend(urls)

            # 提取 IP 地址
            ips = re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", s)
            iocs.extend(ips)

            # 提取电子邮件
            emails = re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", s)
            iocs.extend(emails)

        return list(set(iocs))

    def _detect_obfuscation(self, code_snippet: str) -> ObfuscationLevel:
        """
        检测混淆等级

        Args:
            code_snippet: 代码片段

        Returns:
            ObfuscationLevel: 混淆等级
        """
        obfuscation_count = 0

        for pattern in STRING_OBFUSCATION_PATTERNS:
            if re.search(pattern, code_snippet, re.IGNORECASE):
                obfuscation_count += 1

        if obfuscation_count >= 5:
            return ObfuscationLevel.HIGH
        if obfuscation_count >= 3:
            return ObfuscationLevel.MEDIUM
        if obfuscation_count > 0:
            return ObfuscationLevel.LOW
        return ObfuscationLevel.NONE

    def _find_risk_indicators(self, code_snippet: str) -> List[str]:
        """
        查找风险指示符

        Args:
            code_snippet: 代码片段

        Returns:
            List[str]: 风险指示符列表
        """
        indicators = []

        for pattern in SANDBOX_EVASION_PATTERNS:
            if re.search(pattern, code_snippet, re.IGNORECASE):
                indicators.append(pattern)

        return indicators

    def _find_apis_in_snippet(self, code_snippet: str) -> List[str]:
        """
        在代码片段中查找 API

        Args:
            code_snippet: 代码片段

        Returns:
            List[str]: 找到的 API 列表
        """
        apis = []

        for api in DANGEROUS_MACRO_APIS:
            if api.lower() in code_snippet.lower():
                apis.append(api)

        return list(set(apis))

    def _generate_warnings(self, result: MacroDetectionResult) -> None:
        """
        生成警告信息

        Args:
            result: 检测结果
        """
        if result.auto_execute_macros:
            result.warnings.append(
                f"Found {len(result.auto_execute_macros)} auto-executing macro(s): "
                f"{', '.join(result.auto_execute_macros)}"
            )

        if result.suspicious_apis:
            result.warnings.append(
                f"Detected dangerous API calls: {', '.join(result.suspicious_apis[:5])}"
            )

        if result.obfuscated_macros:
            result.warnings.append(f"Found {len(result.obfuscated_macros)} obfuscated macro(s)")

        if result.ioc_indicators:
            result.warnings.append(f"Extracted {len(result.ioc_indicators)} IOC indicator(s)")

    def _calculate_risk_score(self, result: MacroDetectionResult) -> float:
        """
        计算总体风险评分

        Args:
            result: 检测结果

        Returns:
            float: 风险评分 (0-100)
        """
        score = 0.0

        # 宏数量加分
        if result.macros:
            score += min(len(result.macros) * 5, 20)

        # 自动执行宏加分
        score += len(result.auto_execute_macros) * 20

        # 危险 API 加分
        for api in result.suspicious_apis:
            if api in DANGEROUS_MACRO_APIS:
                risk = DANGEROUS_MACRO_APIS[api]
                if risk == RiskLevel.CRITICAL:
                    score += 15
                elif risk == RiskLevel.HIGH:
                    score += 10
                else:
                    score += 5

        # 混淆宏加分
        score += len(result.obfuscated_macros) * 10

        # IOC 指示符加分
        score += len(result.ioc_indicators) * 5

        return min(score, 100.0)

    def _extract_strings(self, content: bytes, min_length: int = 6) -> List[str]:
        """
        从内容提取字符串

        Args:
            content: 文档内容
            min_length: 最小字符串长度

        Returns:
            List[str]: 提取的字符串列表
        """
        strings = []

        # ASCII 字符串
        current = []
        for byte in content:
            if 0x20 <= byte < 0x7F:
                current.append(chr(byte))
            else:
                if len(current) >= min_length:
                    strings.append("".join(current))
                current = []
        if len(current) >= min_length:
            strings.append("".join(current))

        # UTF-16LE 字符串
        i = 0
        current_chars = []
        while i + 1 < len(content):
            lo, hi = content[i], content[i + 1]
            if hi == 0 and 0x20 <= lo < 0x7F:
                current_chars.append(chr(lo))
            else:
                if len(current_chars) >= min_length:
                    strings.append("".join(current_chars))
                current_chars = []
            i += 2
        if len(current_chars) >= min_length:
            strings.append("".join(current_chars))

        return strings

    def get_summary(self, result: MacroDetectionResult) -> Dict[str, Any]:
        """
        获取分析摘要

        Args:
            result: 检测结果

        Returns:
            Dict[str, Any]: 摘要字典
        """
        return {
            "macros_count": len(result.macros),
            "auto_execute_count": len(result.auto_execute_macros),
            "suspicious_apis_count": len(result.suspicious_apis),
            "obfuscated_macros_count": len(result.obfuscated_macros),
            "ioc_indicators_count": len(result.ioc_indicators),
            "risk_score": round(result.total_risk_score, 1),
            "risk_level": result.risk_level,
            "auto_execute_macros": result.auto_execute_macros,
            "suspicious_apis": result.suspicious_apis[:5],  # 限制显示
            "ioc_indicators": result.ioc_indicators[:5],  # 限制显示
        }

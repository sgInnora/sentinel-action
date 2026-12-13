#!/usr/bin/env python3
"""
PE 延迟加载导入分析器（P12）
Innora-Sentinel PE 延迟加载分析

功能特性：
- 延迟加载导入表分析
- DLL 劫持风险检测
- 搜索顺序劫持检测
- 缺失验证检测
- 幻影 DLL 检测
- 风险评分计算

说明：
- 分析 .delayimp 区段
- 检测易受攻击的 DLL 搜索顺序
- 识别非系统目录 DLL
"""

import logging
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.core.logging import get_logger


logger = get_logger(__name__)


class HijackRiskLevel(Enum):
    """DLL 劫持风险等级"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class DelayLoadEntry:
    """延迟加载入口"""

    dll_name: str
    functions: List[str] = field(default_factory=list)
    is_system_dll: bool = False
    hijack_risk: HijackRiskLevel = HijackRiskLevel.LOW
    search_order_risk: bool = False
    missing_path_verification: bool = False
    phantom_dll_indicator: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "dll_name": self.dll_name,
            "functions": self.functions,
            "is_system_dll": self.is_system_dll,
            "hijack_risk": self.hijack_risk.value,
            "search_order_risk": self.search_order_risk,
            "missing_path_verification": self.missing_path_verification,
            "phantom_dll_indicator": self.phantom_dll_indicator,
        }


@dataclass
class DelayLoadResult:
    """延迟加载分析结果"""

    delay_imports: List[DelayLoadEntry] = field(default_factory=list)
    hijackable_dlls: List[str] = field(default_factory=list)
    missing_verification: List[str] = field(default_factory=list)
    phantom_dlls: List[str] = field(default_factory=list)
    total_risk_score: float = 0.0
    risk_level: str = "low"
    warnings: List[str] = field(default_factory=list)
    mitre_techniques: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "delay_imports": [d.to_dict() for d in self.delay_imports],
            "hijackable_dlls": self.hijackable_dlls,
            "missing_verification": self.missing_verification,
            "phantom_dlls": self.phantom_dlls,
            "total_risk_score": self.total_risk_score,
            "risk_level": self.risk_level,
            "warnings": self.warnings,
            "mitre_techniques": self.mitre_techniques,
        }


# 系统 DLL 列表
SYSTEM_DLLS = {
    "kernel32.dll",
    "ntdll.dll",
    "msvcrt.dll",
    "advapi32.dll",
    "user32.dll",
    "gdi32.dll",
    "shell32.dll",
    "ole32.dll",
    "oleaut32.dll",
    "ws2_32.dll",
    "winsock2.dll",
    "wininet.dll",
    "urlmon.dll",
    "secur32.dll",
    "crypt32.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "shlwapi.dll",
    "imagehlp.dll",
    "psapi.dll",
    "dbghelp.dll",
    "rpcrt4.dll",
    "iphlpapi.dll",
    "fwpuclnt.dll",
    "wlanapi.dll",
    "setupapi.dll",
    "cfgmgr32.dll",
    "devmgr.dll",
    "devobj.dll",
    "netapi32.dll",
    "wtsapi32.dll",
    "userenv.dll",
}

# DLL 搜索顺序劫持模式
SEARCH_ORDER_HIJACK_PATTERNS = [
    r"\.dll$",
    r"[a-zA-Z0-9_-]+\.dll",
    r"\.sys$",
]

# 幻影 DLL 指示符
PHANTOM_DLL_PATTERNS = [
    r"phantom.*\.dll",
    r"ghost.*\.dll",
    r"stub.*\.dll",
    r"decoy.*\.dll",
]

# 带有路径验证的导入
PROTECTED_IMPORTS = {
    "kernel32.dll",
    "ntdll.dll",
    "msvcrt.dll",
}


class DelayLoadAnalyzer:
    """PE 延迟加载导入分析器"""

    def __init__(self) -> None:
        """初始化分析器"""
        self.logger = logger

    def analyze(
        self, binary_content: bytes, strings: Optional[List[str]] = None
    ) -> DelayLoadResult:
        """
        执行延迟加载导入分析

        Args:
            binary_content: PE 文件内容
            strings: 提取的字符串列表（可选）

        Returns:
            DelayLoadResult: 分析结果
        """
        result = DelayLoadResult()

        # 如果没有提供字符串，从二进制内容提取
        if strings is None:
            strings = self._extract_strings(binary_content)

        # 检测延迟加载导入
        delay_imports = self._detect_delay_imports(binary_content, strings)
        result.delay_imports = delay_imports

        # 检测 DLL 劫持风险
        result.hijackable_dlls = self._find_hijackable_dlls(delay_imports)

        # 检测缺失路径验证
        result.missing_verification = self._find_missing_verification(delay_imports)

        # 检测幻影 DLL
        result.phantom_dlls = self._find_phantom_dlls(strings)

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
        if result.hijackable_dlls or result.missing_verification:
            result.mitre_techniques["T1574.001"] = "DLL Search Order Hijacking"
            result.mitre_techniques["T1574.002"] = "DLL Preloading"

        return result

    def _detect_delay_imports(
        self, binary_content: bytes, strings: List[str]
    ) -> List[DelayLoadEntry]:
        """
        检测延迟加载导入

        Args:
            binary_content: PE 二进制内容
            strings: 提取的字符串

        Returns:
            List[DelayLoadEntry]: 延迟加载入口列表
        """
        delay_imports: List[DelayLoadEntry] = []
        seen_dlls: Set[str] = set()

        # 检查是否有 .delayimp 区段
        has_delayimp = b".delayimp" in binary_content or b"delayimp" in binary_content

        # 寻找 DLL 导入模式
        dll_pattern = re.compile(r"([a-zA-Z0-9_-]+\.dll)", re.IGNORECASE)

        for s in strings:
            # 查找 DLL 名称
            for match in dll_pattern.finditer(s):
                dll_name = match.group(1).lower()

                # 避免重复
                if dll_name in seen_dlls:
                    continue
                seen_dlls.add(dll_name)

                # 如果找到 .delayimp 区段或有 delay 相关标志，认为可能是延迟加载
                if has_delayimp or "delay" in s.lower():
                    entry = DelayLoadEntry(
                        dll_name=dll_name,
                        is_system_dll=dll_name in SYSTEM_DLLS,
                    )

                    # 检查风险因素
                    entry.search_order_risk = not entry.is_system_dll
                    entry.missing_path_verification = (
                        "\\" not in match.group(0) and dll_name not in PROTECTED_IMPORTS
                    )

                    # 确定风险等级
                    if entry.search_order_risk and entry.missing_path_verification:
                        entry.hijack_risk = HijackRiskLevel.CRITICAL
                    elif entry.search_order_risk:
                        entry.hijack_risk = HijackRiskLevel.HIGH
                    elif entry.missing_path_verification:
                        entry.hijack_risk = HijackRiskLevel.MEDIUM
                    else:
                        entry.hijack_risk = HijackRiskLevel.LOW

                    delay_imports.append(entry)

        return delay_imports

    def _find_hijackable_dlls(self, delay_imports: List[DelayLoadEntry]) -> List[str]:
        """
        找出易受劫持的 DLL

        Args:
            delay_imports: 延迟加载入口列表

        Returns:
            List[str]: 易受劫持的 DLL 列表
        """
        hijackable = []

        for entry in delay_imports:
            # 非系统 DLL 且缺少路径验证
            if (
                entry.search_order_risk
                and entry.missing_path_verification
                and entry.dll_name not in hijackable
            ):
                hijackable.append(entry.dll_name)

        return hijackable

    def _find_missing_verification(self, delay_imports: List[DelayLoadEntry]) -> List[str]:
        """
        找出缺失路径验证的导入

        Args:
            delay_imports: 延迟加载入口列表

        Returns:
            List[str]: 缺失验证的 DLL 列表
        """
        missing = []

        for entry in delay_imports:
            if entry.missing_path_verification and entry.dll_name not in missing:
                missing.append(entry.dll_name)

        return missing

    def _find_phantom_dlls(self, strings: List[str]) -> List[str]:
        """
        检测幻影 DLL

        Args:
            strings: 字符串列表

        Returns:
            List[str]: 幻影 DLL 列表
        """
        phantom_dlls = []

        for s in strings:
            for pattern in PHANTOM_DLL_PATTERNS:
                if re.search(pattern, s, re.IGNORECASE):
                    dll_match = re.search(r"([a-zA-Z0-9_-]+\.dll)", s, re.IGNORECASE)
                    if dll_match and dll_match.group(1) not in phantom_dlls:
                        phantom_dlls.append(dll_match.group(1).lower())

        return phantom_dlls

    def _generate_warnings(self, result: DelayLoadResult) -> None:
        """
        生成警告信息

        Args:
            result: 分析结果
        """
        if result.hijackable_dlls:
            result.warnings.append(
                f"Found {len(result.hijackable_dlls)} hijackable DLLs: "
                f"{', '.join(result.hijackable_dlls)}"
            )

        if result.missing_verification:
            result.warnings.append(
                f"Found {len(result.missing_verification)} DLLs without path verification"
            )

        if result.phantom_dlls:
            result.warnings.append(f"Detected phantom DLLs: {', '.join(result.phantom_dlls)}")

    def _calculate_risk_score(self, result: DelayLoadResult) -> float:
        """
        计算总体风险评分

        Args:
            result: 分析结果

        Returns:
            float: 风险评分 (0-100)
        """
        score = 0.0

        # 延迟加载导入计数
        if result.delay_imports:
            score += min(len(result.delay_imports) * 5, 30)

        # 劫持风险加分
        critical_count = sum(
            1 for e in result.delay_imports if e.hijack_risk == HijackRiskLevel.CRITICAL
        )
        high_count = sum(1 for e in result.delay_imports if e.hijack_risk == HijackRiskLevel.HIGH)

        score += critical_count * 15
        score += high_count * 10

        # 缺失验证加分
        score += len(result.missing_verification) * 8

        # 幻影 DLL 加分
        score += len(result.phantom_dlls) * 10

        return min(score, 100.0)

    def _extract_strings(self, binary_content: bytes, min_length: int = 6) -> List[str]:
        """
        从二进制内容提取字符串

        Args:
            binary_content: 二进制内容
            min_length: 最小字符串长度

        Returns:
            List[str]: 提取的字符串列表
        """
        strings = []

        # ASCII 字符串
        current = []
        for byte in binary_content:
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
        while i + 1 < len(binary_content):
            lo, hi = binary_content[i], binary_content[i + 1]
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

    def get_summary(self, result: DelayLoadResult) -> Dict[str, Any]:
        """
        获取分析摘要

        Args:
            result: 分析结果

        Returns:
            Dict[str, Any]: 摘要字典
        """
        return {
            "total_delay_imports": len(result.delay_imports),
            "hijackable_dlls_count": len(result.hijackable_dlls),
            "missing_verification_count": len(result.missing_verification),
            "phantom_dlls_count": len(result.phantom_dlls),
            "risk_score": round(result.total_risk_score, 1),
            "risk_level": result.risk_level,
            "hijackable_dlls": result.hijackable_dlls,
            "missing_verification": result.missing_verification,
            "phantom_dlls": result.phantom_dlls,
            "warnings": result.warnings,
        }

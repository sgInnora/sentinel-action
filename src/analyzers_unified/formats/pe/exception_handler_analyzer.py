#!/usr/bin/env python3
"""
PE SEH/VEH 异常处理分析器（P13）
Innora-Sentinel Windows 异常处理机制安全分析

功能特性：
- SEH (Structured Exception Handling) 分析
- VEH (Vectored Exception Handling) 分析
- SafeSEH 保护检测
- SEH 覆写风险检测
- VEH 滥用风险检测
- 控制流防护 (CFG) 检测
- MITRE ATT&CK 技术映射

说明：
- 分析异常处理链
- 检测安全漏洞和利用风险
- 识别绕过防护机制的指标
"""

import logging
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set

from src.core.logging import get_logger
from src.domain.types import RiskLevel


logger = get_logger(__name__)


class ExceptionHandlerType(Enum):
    """异常处理器类型"""

    SEH = "seh"
    VEH = "veh"
    UNKNOWN = "unknown"


@dataclass
class ExceptionHandler:
    """异常处理器信息"""

    handler_type: ExceptionHandlerType
    address: str
    function_name: str
    is_safeseh: bool = False
    is_valid: bool = True
    risk_level: RiskLevel = RiskLevel.MEDIUM

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "handler_type": self.handler_type.value,
            "address": self.address,
            "function_name": self.function_name,
            "is_safeseh": self.is_safeseh,
            "is_valid": self.is_valid,
            "risk_level": self.risk_level.value,
        }


@dataclass
class ExceptionResult:
    """异常处理分析结果"""

    seh_handlers: List[ExceptionHandler] = field(default_factory=list)
    veh_handlers: List[ExceptionHandler] = field(default_factory=list)
    safeseh_enabled: bool = False
    seh_overwrite_risk: bool = False
    control_flow_guard: bool = False
    recommendations: List[str] = field(default_factory=list)
    total_risk_score: float = 0.0
    risk_level: str = "low"
    warnings: List[str] = field(default_factory=list)
    mitre_techniques: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "seh_handlers": [h.to_dict() for h in self.seh_handlers],
            "veh_handlers": [h.to_dict() for h in self.veh_handlers],
            "safeseh_enabled": self.safeseh_enabled,
            "seh_overwrite_risk": self.seh_overwrite_risk,
            "control_flow_guard": self.control_flow_guard,
            "recommendations": self.recommendations,
            "total_risk_score": self.total_risk_score,
            "risk_level": self.risk_level,
            "warnings": self.warnings,
            "mitre_techniques": self.mitre_techniques,
        }


# 异常处理相关 API
SEH_APIS = {
    "SetUnhandledExceptionFilter",
    "AddVectoredExceptionHandler",
    "RemoveVectoredExceptionHandler",
    "RaiseException",
    "SetErrorMode",
    "SetThreadErrorMode",
}

# VEH 相关 API
VEH_APIS = {
    "AddVectoredExceptionHandler",
    "RemoveVectoredExceptionHandler",
    "AddVectoredContinueHandler",
    "RemoveVectoredContinueHandler",
}

# 危险的异常处理模式
DANGEROUS_HANDLER_PATTERNS = [
    r"shellcode",
    r"exec",
    r"payload",
    r"inject",
    r"malware",
    r"virus",
    r"trojan",
    r"backdoor",
    r"rootkit",
]

# SafeSEH 保护指示符
SAFESEH_INDICATORS = {
    "SafeSEH",
    "SAFESEH",
    "safeseh",
    "/SAFESEH",
}

# 控制流防护指示符
CFG_INDICATORS = {
    "CFG",
    "Control Flow Guard",
    "GUARDFCN",
    "/guard:cf",
}

# SEH 相关符号
SEH_SYMBOLS = {
    "_except_handler",
    "__except_handler",
    "_seh_handler",
    "_handler",
    "ExceptionHandler",
    "exception_handler",
}


class ExceptionAnalyzer:
    """PE SEH/VEH 异常处理分析器"""

    def __init__(self) -> None:
        """初始化分析器"""
        self.logger = logger

    def analyze(
        self, binary_content: bytes, strings: Optional[List[str]] = None
    ) -> ExceptionResult:
        """
        执行异常处理分析

        Args:
            binary_content: PE 文件内容
            strings: 提取的字符串列表（可选）

        Returns:
            ExceptionResult: 分析结果
        """
        result = ExceptionResult()

        # 如果没有提供字符串，从二进制内容提取
        if strings is None:
            strings = self._extract_strings(binary_content)

        # 检测 SEH 处理器
        result.seh_handlers = self._detect_seh_handlers(binary_content, strings)

        # 检测 VEH 处理器
        result.veh_handlers = self._detect_veh_handlers(binary_content, strings)

        # 检查 SafeSEH 保护
        result.safeseh_enabled = self._check_safeseh_protection(binary_content, strings)

        # 检测 SEH 覆写风险
        result.seh_overwrite_risk = self._detect_seh_overwrite_risk(result.seh_handlers, strings)

        # 检查控制流防护
        result.control_flow_guard = self._check_cfg(binary_content, strings)

        # 生成建议
        result.recommendations = self._generate_recommendations(result)

        # 生成警告
        self._generate_warnings(result, strings)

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
        if result.seh_overwrite_risk:
            result.mitre_techniques["T1055.001"] = "Process Injection: DLL Injection"
            result.mitre_techniques["T1574"] = "Hijack Execution Flow"

        if result.veh_handlers:
            result.mitre_techniques["T1036"] = "Masquerading"

        return result

    def _detect_seh_handlers(
        self, binary_content: bytes, strings: List[str]
    ) -> List[ExceptionHandler]:
        """
        检测 SEH 处理器

        Args:
            binary_content: PE 二进制内容
            strings: 提取的字符串

        Returns:
            List[ExceptionHandler]: SEH 处理器列表
        """
        handlers: List[ExceptionHandler] = []
        seen_handlers: Set[str] = set()

        # 寻找 SEH 相关 API
        combined_text = " ".join(strings).lower()

        for api in SEH_APIS:
            if api.lower() in combined_text:
                # 生成处理器地址（模拟）
                handler = ExceptionHandler(
                    handler_type=ExceptionHandlerType.SEH,
                    address=f"0x{len(handlers):08x}",
                    function_name=api,
                    is_valid=True,
                )

                if api not in seen_handlers:
                    handlers.append(handler)
                    seen_handlers.add(api)

        # 寻找 SEH 符号
        for s in strings:
            for symbol in SEH_SYMBOLS:
                if symbol.lower() in s.lower() and symbol not in seen_handlers:
                    handler = ExceptionHandler(
                        handler_type=ExceptionHandlerType.SEH,
                        address=f"0x{len(handlers):08x}",
                        function_name=symbol,
                        is_valid=True,
                    )
                    handlers.append(handler)
                    seen_handlers.add(symbol)
                    break

        return handlers

    def _detect_veh_handlers(
        self, binary_content: bytes, strings: List[str]
    ) -> List[ExceptionHandler]:
        """
        检测 VEH 处理器

        Args:
            binary_content: PE 二进制内容
            strings: 提取的字符串

        Returns:
            List[ExceptionHandler]: VEH 处理器列表
        """
        handlers: List[ExceptionHandler] = []
        seen_handlers: Set[str] = set()

        combined_text = " ".join(strings).lower()

        for api in VEH_APIS:
            if api.lower() in combined_text:
                handler = ExceptionHandler(
                    handler_type=ExceptionHandlerType.VEH,
                    address=f"0x{len(handlers):08x}",
                    function_name=api,
                    risk_level=RiskLevel.HIGH,
                )

                if api not in seen_handlers:
                    handlers.append(handler)
                    seen_handlers.add(api)

        return handlers

    def _check_safeseh_protection(self, binary_content: bytes, strings: List[str]) -> bool:
        """
        检查 SafeSEH 保护

        Args:
            binary_content: PE 二进制内容
            strings: 提取的字符串

        Returns:
            bool: SafeSEH 是否启用
        """
        combined_text = " ".join(strings)

        for indicator in SAFESEH_INDICATORS:
            if indicator in combined_text or indicator.lower() in combined_text.lower():
                return True

        # 检查 PE 头中的 SafeSEH 标志
        # DllCharacteristics 中的 0x0400 表示 SafeSEH
        if b"SafeSEH" in binary_content:
            return True

        return False

    def _detect_seh_overwrite_risk(
        self, handlers: List[ExceptionHandler], strings: List[str]
    ) -> bool:
        """
        检测 SEH 覆写风险

        Args:
            handlers: 异常处理器列表
            strings: 字符串列表

        Returns:
            bool: 是否存在 SEH 覆写风险
        """
        combined_text = " ".join(strings).lower()

        # 危险操作指示符
        dangerous_ops = [
            "memcpy",
            "strcpy",
            "sprintf",
            "gets",
            "buffer",
            "overflow",
            "stack",
        ]

        for op in dangerous_ops:
            if op in combined_text and handlers:
                return True

        # 如果有很多 SEH 处理器但没有 SafeSEH 保护，认为有风险
        if len(handlers) > 3:
            return True

        return False

    def _check_cfg(self, binary_content: bytes, strings: List[str]) -> bool:
        """
        检查控制流防护 (CFG)

        Args:
            binary_content: PE 二进制内容
            strings: 提取的字符串

        Returns:
            bool: CFG 是否启用
        """
        combined_text = " ".join(strings)

        for indicator in CFG_INDICATORS:
            if indicator in combined_text or indicator.lower() in combined_text.lower():
                return True

        # 检查 PE 头中的 CFG 标志
        # Guard CF Enabled 在 PE 中表示为特定的特性标志
        if b"/guard:cf" in binary_content or b"GuardCF" in binary_content:
            return True

        return False

    def _generate_recommendations(self, result: ExceptionResult) -> List[str]:
        """
        生成安全建议

        Args:
            result: 分析结果

        Returns:
            List[str]: 建议列表
        """
        recommendations = []

        if not result.safeseh_enabled and result.seh_handlers:
            recommendations.append("Enable /SAFESEH flag to protect against SEH-based exploits")

        if result.seh_overwrite_risk:
            recommendations.append("Review buffer operations and implement bounds checking")

        if result.veh_handlers:
            recommendations.append(
                "Monitor Vectored Exception Handlers (VEH) for suspicious behavior"
            )

        if not result.control_flow_guard:
            recommendations.append(
                "Enable Control Flow Guard (/guard:cf) for additional protection"
            )

        if result.seh_handlers and not result.control_flow_guard:
            recommendations.append(
                "Combine SafeSEH and CFG for comprehensive exception handling protection"
            )

        return recommendations

    def _generate_warnings(self, result: ExceptionResult, strings: List[str]) -> None:
        """
        生成警告信息

        Args:
            result: 分析结果
            strings: 字符串列表
        """
        combined_text = " ".join(strings).lower()

        if result.seh_handlers:
            result.warnings.append(f"Found {len(result.seh_handlers)} SEH handler(s)")

        if result.veh_handlers:
            result.warnings.append(
                f"Found {len(result.veh_handlers)} VEH handler(s) - potential abuse vector"
            )

        if result.seh_overwrite_risk:
            result.warnings.append("Potential SEH overwrite vulnerability detected")

        if result.seh_handlers and not result.safeseh_enabled:
            result.warnings.append("SEH handlers detected but SafeSEH protection is not enabled")

        # 检测危险模式
        for pattern in DANGEROUS_HANDLER_PATTERNS:
            if re.search(pattern, combined_text, re.IGNORECASE):
                result.warnings.append(
                    f"Dangerous pattern detected in exception handlers: {pattern}"
                )

    def _calculate_risk_score(self, result: ExceptionResult) -> float:
        """
        计算总体风险评分

        Args:
            result: 分析结果

        Returns:
            float: 风险评分 (0-100)
        """
        score = 0.0

        # SEH 处理器加分
        if result.seh_handlers:
            score += min(len(result.seh_handlers) * 5, 20)

        # VEH 处理器加分（更危险）
        score += len(result.veh_handlers) * 15

        # SEH 覆写风险加分
        if result.seh_overwrite_risk:
            score += 30

        # SafeSEH 保护减分
        if result.safeseh_enabled:
            score -= 15

        # CFG 保护减分
        if result.control_flow_guard:
            score -= 10

        # 未受保护的 SEH 处理器加分
        if result.seh_handlers and not result.safeseh_enabled:
            score += 20

        return max(min(score, 100.0), 0.0)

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

    def get_summary(self, result: ExceptionResult) -> Dict[str, Any]:
        """
        获取分析摘要

        Args:
            result: 分析结果

        Returns:
            Dict[str, Any]: 摘要字典
        """
        return {
            "seh_handlers_count": len(result.seh_handlers),
            "veh_handlers_count": len(result.veh_handlers),
            "safeseh_enabled": result.safeseh_enabled,
            "seh_overwrite_risk": result.seh_overwrite_risk,
            "control_flow_guard": result.control_flow_guard,
            "risk_score": round(result.total_risk_score, 1),
            "risk_level": result.risk_level,
            "recommendations": result.recommendations,
            "warnings": result.warnings,
        }

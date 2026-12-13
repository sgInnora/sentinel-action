#!/usr/bin/env python3
"""
格式字符串漏洞检测器
====================

检测二进制中的格式字符串漏洞，包括未经验证的用户输入
直接用作格式字符串的情况、%n写入风险等。

支持检测：
- 直接用户输入作为格式参数
- %n格式说明符（内存写入）
- %x/%p格式说明符（信息泄露）
- 缺少格式字符串的函数调用
- printf族函数的安全使用
- syslog和err/warn系列函数

参考标准：
- CWE-134: Use of Externally-Controlled Format String
- CWE-666: Operation on Resource in Wrong Phase of Lifetime
- OWASP: Format String Attack
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from src.domain.types import Severity


logger = logging.getLogger(__name__)


# ─── Enums ────────────────────────────────────────────────────────────


class FormatStringType(Enum):
    """格式字符串类型"""

    PRINTF = "printf"
    FPRINTF = "fprintf"
    SPRINTF = "sprintf"
    SNPRINTF = "snprintf"
    SYSLOG = "syslog"
    ERR = "err"
    WARN = "warn"
    UNKNOWN = "unknown"


class RiskLevel(Enum):
    """风险级别"""

    EXPLOITABLE = "exploitable"
    LIKELY_VULNERABLE = "likely_vulnerable"
    SUSPICIOUS = "suspicious"
    LOW_RISK = "low_risk"


# ─── Data Classes ────────────────────────────────────────────────────


@dataclass
class FormatStringVuln:
    """格式字符串漏洞"""

    function_name: str
    location: int  # 二进制中的偏移
    format_arg_index: int  # 格式参数在调用中的位置
    user_controlled: bool  # 是否由用户控制
    severity: Severity
    cwe_id: str = "CWE-134"
    description: str = ""
    evidence: str = ""  # 证据（反汇编片段）


@dataclass
class FormatStringResult:
    """格式字符串分析结果"""

    vulnerabilities: List[FormatStringVuln] = field(default_factory=list)
    suspicious_calls: List[Dict[str, Any]] = field(default_factory=list)
    format_functions_used: Dict[str, int] = field(default_factory=dict)
    total_risk_score: float = 0.0
    risk_level: RiskLevel = RiskLevel.LOW_RISK


# ─── Detection Patterns ────────────────────────────────────────────────

# 危险的格式函数（接收用户可控的格式字符串）
DANGEROUS_FORMAT_FUNCTIONS = {
    "printf": {"args": 1, "format_arg": 0},  # printf(fmt, ...)
    "fprintf": {"args": 2, "format_arg": 1},  # fprintf(fp, fmt, ...)
    "sprintf": {"args": 2, "format_arg": 1},  # sprintf(buf, fmt, ...)
    "snprintf": {"args": 3, "format_arg": 2},  # snprintf(buf, sz, fmt, ...)
    "syslog": {"args": 2, "format_arg": 1},  # syslog(priority, fmt, ...)
    "vprintf": {"args": 2, "format_arg": 0},  # vprintf(fmt, va_list)
    "vfprintf": {"args": 3, "format_arg": 1},  # vfprintf(fp, fmt, va_list)
    "vsprintf": {"args": 3, "format_arg": 1},  # vsprintf(buf, fmt, va_list)
    "vsnprintf": {"args": 4, "format_arg": 2},  # vsnprintf(buf, sz, fmt, va_list)
}

# 函数调用模式
CALL_PATTERNS = [
    rb"call\s+[a-zA-Z_]\w*printf",
    rb"call.*fprintf",
    rb"call.*sprintf",
    rb"call.*syslog",
    rb"jmp\s+[a-zA-Z_]\w*printf",
]

# 危险的格式说明符
DANGEROUS_FORMAT_SPECIFIERS = {
    "%n": "memory_write",  # 内存写入（最危险）
    "%x": "stack_leak",  # 栈泄露
    "%p": "pointer_leak",  # 指针泄露
    "%s": "string_leak",  # 字符串泄露
    "%c": "byte_leak",  # 字节泄露
}

# 用户输入来源标记
USER_INPUT_MARKERS = {
    "stdin": rb"stdin|fgets|scanf|gets|read",
    "argv": rb"argv\[|argc",
    "env": rb"getenv|environ",
    "network": rb"recv|recvfrom|socket",
    "file": rb"fopen|open|read.*file",
}

# 格式字符串模式（查找直接使用用户输入作为fmt的情况）
FORMAT_STRING_PATTERNS = [
    rb"printf\s*\(\s*[a-zA-Z_]\w*\s*[,\)]",  # printf(variable)
    rb"fprintf\s*\([^,]+,\s*[a-zA-Z_]\w*\s*[,\)]",
    rb"sprintf\s*\([^,]+,\s*[a-zA-Z_]\w*\s*[,\)]",
]

# 安全的调用模式（使用字面量格式字符串）
SAFE_FORMAT_PATTERNS = [
    rb'"[^"]*"',  # 字符串字面量
    rb"'[^']*'",  # 字符字面量
]


# ─── Format String Detector ────────────────────────────────────────────


class FormatStringDetector:
    """格式字符串漏洞检测器"""

    def __init__(self) -> None:
        """初始化检测器"""
        self.call_patterns = [re.compile(p) for p in CALL_PATTERNS]
        self.format_patterns = [re.compile(p) for p in FORMAT_STRING_PATTERNS]

    def analyze(
        self,
        disasm_content: str,
        strings: Optional[List[str]] = None,
    ) -> FormatStringResult:
        """
        完整的格式字符串漏洞分析

        Args:
            disasm_content: 反汇编内容或二进制数据
            strings: 二进制中提取的字符串

        Returns:
            FormatStringResult: 分析结果
        """
        result = FormatStringResult()

        try:
            # 转换为可搜索的内容
            if isinstance(disasm_content, bytes):
                binary_content = disasm_content
                disasm_str = disasm_content.decode("latin1", errors="ignore")
            else:
                binary_content = disasm_content.encode("latin1", errors="ignore")
                disasm_str = disasm_content

            # 检测格式函数使用
            func_uses = self.detect_format_function_usage(disasm_str)
            result.format_functions_used = func_uses

            # 检测直接用户输入作为格式参数
            vulns = self.detect_user_format_strings(binary_content, disasm_str)
            result.vulnerabilities = vulns

            # 检测危险的格式说明符
            suspicious = self.detect_dangerous_format_specifiers(
                binary_content,
                disasm_str,
                strings or [],
            )
            result.suspicious_calls = suspicious

            # 计算总体风险评分
            result.total_risk_score = self.calculate_risk_score(vulns, suspicious)

            # 确定风险级别
            result.risk_level = self.determine_risk_level(
                result.total_risk_score,
                vulns,
            )

        except Exception as e:
            logger.error(f"格式字符串检测失败: {e}")

        return result

    def detect_format_function_usage(self, disasm_str: str) -> Dict[str, int]:
        """
        检测格式函数使用次数

        Args:
            disasm_str: 反汇编或二进制字符串

        Returns:
            函数使用统计
        """
        usage = {}

        for func_name in DANGEROUS_FORMAT_FUNCTIONS.keys():
            # 计算函数出现次数
            count = 0
            for pattern in self.call_patterns:
                matches = pattern.finditer(disasm_str.encode("latin1", errors="ignore"))
                count += len(list(matches))

            # 也直接查找函数名
            count += disasm_str.lower().count(func_name)

            if count > 0:
                usage[func_name] = count

        return usage

    def detect_user_format_strings(
        self,
        binary_content: bytes,
        disasm_str: str,
    ) -> List[FormatStringVuln]:
        """
        检测用户可控的格式字符串

        Args:
            binary_content: 二进制数据
            disasm_str: 反汇编字符串

        Returns:
            漏洞列表
        """
        vulnerabilities = []

        try:
            # 查找用户输入来源
            user_input_locations = self._find_user_input_sources(disasm_str)

            # 查找格式函数调用
            for func_name, info in DANGEROUS_FORMAT_FUNCTIONS.items():
                pattern = func_name + r"\s*\("
                matches = list(re.finditer(pattern, disasm_str, re.IGNORECASE))

                for i, match in enumerate(matches):
                    # 检查是否在用户输入附近
                    is_user_controlled = False
                    for user_loc in user_input_locations:
                        if abs(match.start() - user_loc) < 500:  # 在500字符范围内
                            is_user_controlled = True
                            break

                    if is_user_controlled:
                        vulnerabilities.append(
                            FormatStringVuln(
                                function_name=func_name,
                                location=match.start(),
                                format_arg_index=info["format_arg"],
                                user_controlled=True,
                                severity=Severity.CRITICAL,
                                description=f"{func_name}的格式参数由用户控制",
                                evidence=disasm_str[max(0, match.start() - 50) : match.end() + 50],
                            )
                        )

            # 限制漏洞数量
            vulnerabilities = vulnerabilities[:50]

        except Exception as e:
            logger.warning(f"用户格式字符串检测失败: {e}")

        return vulnerabilities

    def detect_dangerous_format_specifiers(
        self,
        binary_content: bytes,
        disasm_str: str,
        strings: List[str],
    ) -> List[Dict[str, Any]]:
        """
        检测危险的格式说明符

        Args:
            binary_content: 二进制数据
            disasm_str: 反汇编字符串
            strings: 提取的字符串

        Returns:
            可疑调用列表
        """
        suspicious = []

        try:
            # 检查%n说明符（最危险）
            if b"%n" in binary_content or "%n" in disasm_str:
                suspicious.append(
                    {
                        "type": "%n_specifier",
                        "severity": Severity.CRITICAL,
                        "description": "检测到%n格式说明符（可写入内存）",
                        "cwe_id": "CWE-134",
                    }
                )

            # 检查%x/%p说明符（信息泄露）
            leak_count = 0
            for specifier in ["%x", "%p", "%s"]:
                if specifier.encode() in binary_content or specifier in disasm_str:
                    leak_count += 1

            if leak_count > 0:
                suspicious.append(
                    {
                        "type": "info_leak_specifiers",
                        "severity": Severity.HIGH,
                        "description": f"检测到{leak_count}个信息泄露格式说明符",
                        "cwe_id": "CWE-200",
                    }
                )

            # 检查字符串中的格式字符串模式
            for string in strings:
                if "%" in string and (
                    "%x" in string or "%p" in string or "%n" in string or "%s" in string
                ):
                    suspicious.append(
                        {
                            "type": "suspicious_format_string",
                            "severity": Severity.MEDIUM,
                            "description": f"可疑的格式字符串: {string[:50]}",
                            "string": string,
                        }
                    )

            # 限制结果
            suspicious = suspicious[:20]

        except Exception as e:
            logger.warning(f"危险格式说明符检测失败: {e}")

        return suspicious

    def _find_user_input_sources(self, disasm_str: str) -> List[int]:
        """
        查找用户输入来源位置

        Args:
            disasm_str: 反汇编字符串

        Returns:
            位置列表
        """
        locations = []

        for source_type, pattern in USER_INPUT_MARKERS.items():
            matches = re.finditer(pattern.decode("latin1"), disasm_str, re.IGNORECASE)
            for match in matches:
                locations.append(match.start())

        return sorted(locations)

    def calculate_risk_score(
        self,
        vulnerabilities: List[FormatStringVuln],
        suspicious_calls: List[Dict[str, Any]],
    ) -> float:
        """
        计算风险评分 (0-100)

        Args:
            vulnerabilities: 漏洞列表
            suspicious_calls: 可疑调用列表

        Returns:
            风险评分
        """
        score = 0.0

        # 严重漏洞计分
        critical_count = len([v for v in vulnerabilities if v.severity == Severity.CRITICAL])
        high_count = len([v for v in vulnerabilities if v.severity == Severity.HIGH])

        score += critical_count * 30
        score += high_count * 15

        # 可疑调用计分
        for call in suspicious_calls:
            severity = call.get("severity")
            if severity == Severity.CRITICAL:
                score += 25
            elif severity == Severity.HIGH:
                score += 15
            elif severity == Severity.MEDIUM:
                score += 5

        # 规范化到0-100
        return min(100.0, score)

    def determine_risk_level(
        self,
        score: float,
        vulnerabilities: List[FormatStringVuln],
    ) -> RiskLevel:
        """
        确定风险级别

        Args:
            score: 风险评分
            vulnerabilities: 漏洞列表

        Returns:
            风险级别
        """
        # 检查是否有用户可控的格式字符串
        user_controlled = any(v.user_controlled for v in vulnerabilities)

        if user_controlled and score >= 70:
            return RiskLevel.EXPLOITABLE
        if score >= 50:
            return RiskLevel.LIKELY_VULNERABLE
        if score >= 25:
            return RiskLevel.SUSPICIOUS
        return RiskLevel.LOW_RISK

    def get_summary(self, result: FormatStringResult) -> Dict[str, Any]:
        """
        获取分析摘要

        Args:
            result: 分析结果

        Returns:
            摘要字典
        """
        exploitable_count = len([v for v in result.vulnerabilities if v.user_controlled])

        return {
            "total_vulnerabilities": len(result.vulnerabilities),
            "exploitable_vulnerabilities": exploitable_count,
            "suspicious_calls_count": len(result.suspicious_calls),
            "risk_score": round(result.total_risk_score, 2),
            "risk_level": result.risk_level.value,
            "functions_found": list(result.format_functions_used.keys()),
            "has_percent_n": any("%n" in str(v) for v in result.suspicious_calls),
            "has_user_input_format": any(v.user_controlled for v in result.vulnerabilities),
        }

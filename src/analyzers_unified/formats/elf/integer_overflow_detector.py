#!/usr/bin/env python3
"""
整数溢出检测器
==============

检测二进制中的整数溢出、下溢、截断和符号转换漏洞。

支持检测：
- 无检查的算术运算 (add/mul + malloc/memcpy)
- 有符号/无符号混用问题
- 整数截断 (64位→32位)
- size_t相关的漏洞
- 堆分配大小计算漏洞
- 缓冲区大小验证缺失

参考标准：
- CWE-190: Integer Overflow or Wraparound
- CWE-191: Integer Underflow (Wrap or Wraparound)
- CWE-197: Numeric Truncation Error
- CWE-195: Signed to Unsigned Conversion Error
- CWE-196: Unsigned to Signed Conversion Error
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from src.domain.types import Severity


logger = logging.getLogger(__name__)


# ─── Enums ────────────────────────────────────────────────────────────


class OverflowType(Enum):
    """溢出类型"""

    ADD_OVERFLOW = "add_overflow"
    MUL_OVERFLOW = "mul_overflow"
    SUB_UNDERFLOW = "sub_underflow"
    TRUNCATION = "truncation"
    SIGNEDNESS = "signedness"
    SIZE_CALCULATION = "size_calculation"


class OperandType(Enum):
    """操作数类型"""

    SIGNED = "signed"
    UNSIGNED = "unsigned"
    POINTER = "pointer"
    UNKNOWN = "unknown"


# ─── Data Classes ────────────────────────────────────────────────────


@dataclass
class IntegerOverflow:
    """整数溢出问题"""

    location: int  # 二进制偏移
    operation: str  # add, mul, sub等
    operand_types: str  # "signed+unsigned" 等
    severity: Severity
    cwe_id: str
    description: str


@dataclass
class IntOverflowResult:
    """整数溢出分析结果"""

    overflows: List[IntegerOverflow] = field(default_factory=list)
    truncation_risks: List[Dict[str, Any]] = field(default_factory=list)
    signedness_issues: List[Dict[str, Any]] = field(default_factory=list)
    unsafe_casts: List[Dict[str, Any]] = field(default_factory=list)
    total_risk_score: float = 0.0
    is_vulnerable: bool = False


# ─── Detection Patterns ────────────────────────────────────────────────

# 危险的算术运算模式
ARITHMETIC_PATTERNS = {
    "add": [
        rb"add\s+rax,\s*rbx",  # x86-64 add
        rb"add\s+r\d+,\s*r\d+",  # generic add
        rb"\+",  # C代码 +
    ],
    "mul": [
        rb"imul\s+rax,\s*rbx",  # signed multiply
        rb"mul\s+r\d+",  # multiply
        rb"\*",  # C代码 *
    ],
    "sub": [
        rb"sub\s+rax,\s*rbx",  # subtract
        rb"-",  # C代码 -
    ],
}

# 堆分配函数
HEAP_ALLOCATION_FUNCTIONS = {
    "malloc": rb"malloc",
    "calloc": rb"calloc",
    "realloc": rb"realloc",
    "new": rb"operator new",
}

# 内存操作函数
MEMORY_OPERATION_FUNCTIONS = {
    "memcpy": rb"memcpy",
    "strcpy": rb"strcpy",
    "strncpy": rb"strncpy",
    "sprintf": rb"sprintf",
    "snprintf": rb"snprintf",
    "memset": rb"memset",
}

# 类型转换模式
TYPE_CAST_PATTERNS = {
    "int_to_uint": [
        rb"\(unsigned\s+int\)",
        rb"uint32_t",
    ],
    "uint_to_int": [
        rb"\(int\)",
        rb"int32_t",
    ],
    "long_to_int": [
        rb"\(int\)",
        rb"uint64_t\s*to\s*uint32_t",
    ],
    "size_t_cast": [
        rb"size_t",
        rb"\(size_t\)",
    ],
}

# size_t相关的危险操作
SIZE_T_PATTERNS = [
    rb"size_t.*malloc",
    rb"size_t.*\+",
    rb"size_t.*\*",
    rb"memcpy\([^,]*,\s*[^,]*,\s*size_t",
]

# 符号混用模式
SIGNEDNESS_PATTERNS = [
    rb"signed.*unsigned",
    rb"int.*uint",
    rb"signed\s+int\s+[a-zA-Z_]\w*\s*[+\-\*].*unsigned",
]


# ─── Integer Overflow Detector ────────────────────────────────────────


class IntegerOverflowDetector:
    """整数溢出检测器"""

    def __init__(self) -> None:
        """初始化检测器"""
        self.arithmetic_patterns = {}
        for op, patterns in ARITHMETIC_PATTERNS.items():
            self.arithmetic_patterns[op] = [re.compile(p) for p in patterns]

    def analyze(
        self,
        disasm_content: str,
        strings: Optional[List[str]] = None,
    ) -> IntOverflowResult:
        """
        完整的整数溢出分析

        Args:
            disasm_content: 反汇编内容或二进制数据
            strings: 提取的字符串

        Returns:
            IntOverflowResult: 分析结果
        """
        result = IntOverflowResult()

        try:
            # 转换内容
            if isinstance(disasm_content, bytes):
                binary_content = disasm_content
                disasm_str = disasm_content.decode("latin1", errors="ignore")
            else:
                binary_content = disasm_content.encode("latin1", errors="ignore")
                disasm_str = disasm_content

            # 检测算术溢出
            overflows = self.detect_arithmetic_overflows(binary_content, disasm_str)
            result.overflows = overflows

            # 检测截断风险
            truncations = self.detect_truncation_risks(binary_content, disasm_str)
            result.truncation_risks = truncations

            # 检测符号混用
            signedness = self.detect_signedness_issues(binary_content, disasm_str)
            result.signedness_issues = signedness

            # 检测不安全的转换
            casts = self.detect_unsafe_casts(binary_content, disasm_str)
            result.unsafe_casts = casts

            # 计算总体风险评分
            result.total_risk_score = self.calculate_risk_score(
                overflows,
                truncations,
                signedness,
                casts,
            )

            # 判断是否易受攻击
            result.is_vulnerable = result.total_risk_score >= 50.0

        except Exception as e:
            logger.error(f"整数溢出检测失败: {e}")

        return result

    def detect_arithmetic_overflows(
        self,
        binary_content: bytes,
        disasm_str: str,
    ) -> List[IntegerOverflow]:
        """
        检测算术溢出

        Args:
            binary_content: 二进制数据
            disasm_str: 反汇编字符串

        Returns:
            溢出列表
        """
        overflows = []

        try:
            # 查找堆分配函数
            heap_alloc_locations = {}
            for alloc_func, pattern in HEAP_ALLOCATION_FUNCTIONS.items():
                matches = list(re.finditer(pattern, binary_content))
                if matches:
                    heap_alloc_locations[alloc_func] = [m.start() for m in matches]

            # 检查内存函数调用
            for mem_func, pattern in MEMORY_OPERATION_FUNCTIONS.items():
                matches = list(re.finditer(pattern, binary_content))
                for match in matches:
                    # 检查附近是否有算术运算
                    nearby_region = disasm_str[max(0, match.start() - 200) : match.start() + 200]

                    # 检查加法
                    if re.search(rb"\+|add", nearby_region.encode("latin1", errors="ignore")):
                        overflows.append(
                            IntegerOverflow(
                                location=match.start(),
                                operation="add",
                                operand_types="unknown",
                                severity=Severity.MEDIUM,
                                cwe_id="CWE-190",
                                description=f"{mem_func}调用前存在加法运算，可能导致溢出",
                            )
                        )

                    # 检查乘法
                    if re.search(rb"\*|imul|mul", nearby_region.encode("latin1", errors="ignore")):
                        overflows.append(
                            IntegerOverflow(
                                location=match.start(),
                                operation="mul",
                                operand_types="unknown",
                                severity=Severity.HIGH,
                                cwe_id="CWE-190",
                                description=f"{mem_func}调用前存在乘法运算，可能导致溢出",
                            )
                        )

            # 限制结果
            overflows = overflows[:30]

        except Exception as e:
            logger.warning(f"算术溢出检测失败: {e}")

        return overflows

    def detect_truncation_risks(
        self,
        binary_content: bytes,
        disasm_str: str,
    ) -> List[Dict[str, Any]]:
        """
        检测截断风险

        Args:
            binary_content: 二进制数据
            disasm_str: 反汇编字符串

        Returns:
            截断风险列表
        """
        risks = []

        try:
            # 检查64位到32位的转换
            truncation_patterns = [
                rb"mov\s+eax,.*rax",  # 64位→32位（eax是rax的低32位）
                rb"edi,.*rsi",  # 参数传递中的截断
                rb"int\s*\(\s*size_t",  # int(size_t)转换
            ]

            for pattern in truncation_patterns:
                matches = list(re.finditer(pattern, binary_content))
                for match in matches:
                    risks.append(
                        {
                            "type": "truncation",
                            "location": match.start(),
                            "pattern": pattern.decode("latin1", errors="ignore"),
                            "severity": Severity.MEDIUM,
                            "description": "检测到可能的整数截断",
                            "cwe_id": "CWE-197",
                        }
                    )

            # 检查直接的截断
            if b"(uint32_t)" in binary_content or b"(int)" in binary_content:
                risks.append(
                    {
                        "type": "explicit_truncation",
                        "severity": Severity.LOW,
                        "description": "检测到显式的类型转换（可能导致截断）",
                        "cwe_id": "CWE-197",
                    }
                )

            # 限制结果
            risks = risks[:20]

        except Exception as e:
            logger.warning(f"截断风险检测失败: {e}")

        return risks

    def detect_signedness_issues(
        self,
        binary_content: bytes,
        disasm_str: str,
    ) -> List[Dict[str, Any]]:
        """
        检测符号混用问题

        Args:
            binary_content: 二进制数据
            disasm_str: 反汇编字符串

        Returns:
            符号问题列表
        """
        issues = []

        try:
            # 检查signed/unsigned混用
            if b"signed" in binary_content and b"unsigned" in binary_content:
                issues.append(
                    {
                        "type": "mixed_signedness",
                        "severity": Severity.MEDIUM,
                        "description": "检测到有符号和无符号类型的混用",
                        "cwe_id": "CWE-195",
                    }
                )

            # 检查具体的符号转换问题
            patterns = [
                (rb"mov.*eax.*rax", "mov_truncate"),
                (rb"cmp.*int.*uint", "comparison"),
                (rb"jne\s+.*signed", "conditional"),
            ]

            for pattern, issue_type in patterns:
                if re.search(pattern, binary_content):
                    issues.append(
                        {
                            "type": issue_type,
                            "severity": Severity.MEDIUM,
                            "description": f"检测到可能的符号混用问题: {issue_type}",
                            "cwe_id": "CWE-195",
                        }
                    )

            # 限制结果
            issues = issues[:15]

        except Exception as e:
            logger.warning(f"符号问题检测失败: {e}")

        return issues

    def detect_unsafe_casts(
        self,
        binary_content: bytes,
        disasm_str: str,
    ) -> List[Dict[str, Any]]:
        """
        检测不安全的类型转换

        Args:
            binary_content: 二进制数据
            disasm_str: 反汇编字符串

        Returns:
            不安全转换列表
        """
        casts = []

        try:
            for cast_type, patterns in TYPE_CAST_PATTERNS.items():
                for pattern in patterns:
                    matches = list(re.finditer(pattern, binary_content))
                    if matches:
                        casts.append(
                            {
                                "type": cast_type,
                                "count": len(matches),
                                "severity": Severity.MEDIUM,
                                "description": f"检测到{cast_type}类型转换({len(matches)}处)",
                                "cwe_id": "CWE-195",
                            }
                        )

            # 检查size_t相关的不安全操作
            for pattern in SIZE_T_PATTERNS:
                if pattern in binary_content:
                    casts.append(
                        {
                            "type": "size_t_unsafe",
                            "severity": Severity.HIGH,
                            "description": "检测到size_t相关的不安全操作",
                            "cwe_id": "CWE-190",
                        }
                    )

            # 限制结果
            casts = casts[:20]

        except Exception as e:
            logger.warning(f"不安全转换检测失败: {e}")

        return casts

    def calculate_risk_score(
        self,
        overflows: List[IntegerOverflow],
        truncations: List[Dict[str, Any]],
        signedness: List[Dict[str, Any]],
        casts: List[Dict[str, Any]],
    ) -> float:
        """
        计算总体风险评分 (0-100)

        Args:
            overflows: 溢出列表
            truncations: 截断列表
            signedness: 符号问题列表
            casts: 转换列表

        Returns:
            风险评分
        """
        score = 0.0

        # 溢出计分
        critical_overflows = len([o for o in overflows if o.severity == Severity.CRITICAL])
        high_overflows = len([o for o in overflows if o.severity == Severity.HIGH])

        score += critical_overflows * 25
        score += high_overflows * 15

        # 截断计分
        score += len(truncations) * 5

        # 符号问题计分
        score += len(signedness) * 8

        # 转换计分
        score += len(casts) * 3

        return min(100.0, score)

    def get_summary(self, result: IntOverflowResult) -> Dict[str, Any]:
        """
        获取分析摘要

        Args:
            result: 分析结果

        Returns:
            摘要字典
        """
        critical_count = len([o for o in result.overflows if o.severity == Severity.CRITICAL])
        high_count = len([o for o in result.overflows if o.severity == Severity.HIGH])

        return {
            "total_overflows": len(result.overflows),
            "critical_overflows": critical_count,
            "high_overflows": high_count,
            "truncation_risks": len(result.truncation_risks),
            "signedness_issues": len(result.signedness_issues),
            "unsafe_casts": len(result.unsafe_casts),
            "risk_score": round(result.total_risk_score, 2),
            "is_vulnerable": result.is_vulnerable,
        }

#!/usr/bin/env python3
"""
Thread Local Storage (TLS) 分析器
=================================

分析 ELF 二进制中的线程本地存储（TLS）配置、安全性和反调试指标。

分析能力:
- ELF .tls/.tbss section 解析
- TLS 初始化模板检测
- __thread 变量统计和分析
- TLS 回调函数检测（反调试常用）
- 线程安全性评估
- TLS 模型检测 (Local Exec / Initial Exec / General Dynamic / Local Dynamic)
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── TLS 模型 ────────────────────────────────────────────────────────


class TLSModel(Enum):
    """Thread Local Storage 模型"""

    LOCAL_EXEC = "local_exec"  # LE: 最快，只用于主模块
    INITIAL_EXEC = "initial_exec"  # IE: 快，可用于加载时已知的模块
    GENERAL_DYNAMIC = "general_dynamic"  # GD: 最通用，支持动态加载
    LOCAL_DYNAMIC = "local_dynamic"  # LD: 中等速度，本模块内多个符号


class TLSSecurityIssue(Enum):
    """TLS 相关安全问题"""

    UNINITIALIZED_TLS = "uninitialized_tls"  # 未初始化的 TLS 变量
    RACE_CONDITION = "race_condition"  # TLS 竞态条件
    TLS_CALLBACK = "tls_callback"  # TLS 回调函数（反调试）
    WEAK_MODEL = "weak_model"  # 不安全的 TLS 模型
    OVERFLOW_RISK = "overflow_risk"  # 缓冲区溢出风险
    USE_AFTER_FREE = "use_after_free"  # Use-After-Free 风险


# ─── 数据模型 ────────────────────────────────────────────────────────


@dataclass
class TLSVariable:
    """TLS 变量信息"""

    name: str
    size: int
    offset: int
    is_initialized: bool = False
    data_type: str = "unknown"
    is_pointer: bool = False
    description: str = ""


@dataclass
class TLSCallback:
    """TLS 回调函数"""

    address: int
    name: str
    is_anti_debug: bool = False
    is_anti_dump: bool = False
    is_anti_analysis: bool = False
    description: str = ""


@dataclass
class TLSAnalysisResult:
    """TLS 分析结果"""

    has_tls: bool = False
    tls_model: TLSModel = TLSModel.GENERAL_DYNAMIC
    tls_size: int = 0
    tls_alignment: int = 0
    # 反欺骗: size/alignment 未从真实 ELF 解析而用默认估计值时为 True (诚实标注非测量值)
    tls_metadata_estimated: bool = False
    variables: List[TLSVariable] = field(default_factory=list)
    callbacks: List[TLSCallback] = field(default_factory=list)
    security_issues: List[Dict[str, Any]] = field(default_factory=list)
    thread_safety_score: float = 0.0
    is_anti_debug: bool = False
    initialization_coverage: float = 0.0


# ─── TLS 分析器 ────────────────────────────────────────────────────


class TLSAnalyzer:
    """Thread Local Storage (TLS) 分析器"""

    def __init__(self) -> None:
        """初始化分析器"""
        self._common_tls_functions = {
            "__tls_get_addr",
            "tls_get_addr",
            "__tls_init",
            "__tls_setup",
            "__tls_dtor_list",
            "__tls_module_id",
            "tls_setup_thread",
            "tls_callback",
            "DllMain",
        }

        self._anti_debug_functions = {
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "GetTickCount",
        }

        self._anti_dump_functions = {
            "VirtualProtect",
            "mprotect",
            "SetProcessValidCallTargets",
            "EnumSystemModules",
        }

    def analyze(self, binary_data: bytes) -> TLSAnalysisResult:
        """
        完整 TLS 分析

        Args:
            binary_data: ELF 二进制数据

        Returns:
            TLS 分析结果
        """
        result = TLSAnalysisResult()

        # 检测 TLS 存在性
        has_tls = self._detect_tls_presence(binary_data)
        result.has_tls = has_tls

        if not has_tls:
            return result

        # 解析 TLS section
        tls_data = self._parse_tls_section(binary_data)
        result.tls_size = tls_data.get("size", 0)
        result.tls_alignment = tls_data.get("alignment", 0)
        result.tls_metadata_estimated = tls_data.get("estimated", False)

        # 检测 TLS 模型
        result.tls_model = self._detect_tls_model(binary_data)

        # 提取 TLS 变量
        result.variables = self._extract_tls_variables(binary_data)
        result.initialization_coverage = self._calculate_initialization_coverage(result.variables)

        # 检测 TLS 回调函数
        result.callbacks = self._detect_tls_callbacks(binary_data)
        result.is_anti_debug = self._check_anti_debug_callbacks(result.callbacks)

        # 识别安全问题
        result.security_issues = self._identify_security_issues(result)

        # 计算线程安全评分
        result.thread_safety_score = self._calculate_thread_safety_score(result)

        return result

    def _detect_tls_presence(self, binary_data: bytes) -> bool:
        """
        检测二进制中是否存在 TLS

        Args:
            binary_data: ELF 二进制数据

        Returns:
            是否存在 TLS
        """
        binary_lower = binary_data.lower()

        # 检查 TLS 相关标记
        tls_indicators = [
            b".tls",
            b".tbss",
            b"__tls",
            b"tls_",
            b" tls",
            b"__thread",
            b".preinit_array",
            b".init_array",
        ]

        return any(indicator in binary_lower for indicator in tls_indicators)

    def _parse_tls_section(self, binary_data: bytes) -> Dict[str, Any]:
        """
        解析 TLS section

        Args:
            binary_data: ELF 二进制数据

        Returns:
            包含 TLS section 信息的字典
        """
        binary_str = binary_data.decode("utf-8", errors="ignore")

        # 查找 .tls section 大小
        tls_size = 0
        alignment = 0

        # 查找大小提示（简化实现）
        size_patterns = [
            r"tls.*size[:\s]*(\d+)",
            r"\.tls.*(\d+)",
        ]

        for pattern in size_patterns:
            matches = re.finditer(pattern, binary_str, re.IGNORECASE)
            for match in matches:
                try:
                    size = int(match.group(1))
                    tls_size = max(tls_size, size)
                except (ValueError, IndexError):
                    pass

        # 反欺骗: 未从真实数据解析到 size/alignment 时用默认估计值, 并诚实标注 estimated=True
        # (consumer 据此知道这些是默认估计而非测量值, 而非把默认值当作真实解析结果)。
        estimated = False
        if tls_size == 0:
            tls_size = 4096  # 默认页面大小 (估计值)
            estimated = True

        # 对齐: 当前未实现真实解析, 用常见默认 8 字节 (估计值)
        if alignment == 0:
            alignment = 8
            estimated = True

        return {
            "size": tls_size,
            "alignment": alignment,
            "estimated": estimated,
        }

    def _detect_tls_model(self, binary_data: bytes) -> TLSModel:
        """
        检测 TLS 模型

        Args:
            binary_data: ELF 二进制数据

        Returns:
            TLS 模型
        """
        binary_str = binary_data.decode("utf-8", errors="ignore")
        binary_lower = binary_str.lower()

        # 检查特定标记（注意匹配不同的格式）
        if (
            "local-exec" in binary_lower
            or "local_exec" in binary_lower
            or "le relocation" in binary_lower
        ):
            return TLSModel.LOCAL_EXEC

        if (
            "initial-exec" in binary_lower
            or "initial_exec" in binary_lower
            or "ie relocation" in binary_lower
        ):
            return TLSModel.INITIAL_EXEC

        if (
            "local-dynamic" in binary_lower
            or "local_dynamic" in binary_lower
            or "ld relocation" in binary_lower
        ):
            return TLSModel.LOCAL_DYNAMIC

        # 默认为通用模型
        return TLSModel.GENERAL_DYNAMIC

    def _extract_tls_variables(self, binary_data: bytes) -> List[TLSVariable]:
        """
        提取 TLS 变量信息

        Args:
            binary_data: ELF 二进制数据

        Returns:
            TLS 变量列表
        """
        variables = []
        binary_str = binary_data.decode("utf-8", errors="ignore")

        # 查找 __thread 声明（使用不同的模式匹配初始化）
        patterns = [
            r"__thread\s+(\w+)\s+(\w+)\s*=",  # 初始化的
            r"__thread\s+(\w+)\s+(\w+)",  # 未初始化的
            r"thread_local\s+(\w+)\s+(\w+)\s*=",
            r"thread_local\s+(\w+)\s+(\w+)",
        ]

        offset = 0
        seen = set()
        for pattern in patterns:
            matches = re.finditer(pattern, binary_str)
            for match in matches:
                try:
                    data_type = match.group(1)
                    var_name = match.group(2)

                    # 避免重复
                    var_key = (var_name, data_type)
                    if var_key in seen:
                        continue
                    seen.add(var_key)

                    # 估计大小
                    size = self._estimate_type_size(data_type)

                    # 检查初始化（模式是否包含 =）
                    is_initialized = "=" in match.group(0)

                    var = TLSVariable(
                        name=var_name,
                        size=size,
                        offset=offset,
                        is_initialized=is_initialized,
                        data_type=data_type,
                        is_pointer=data_type.endswith("*"),
                    )
                    variables.append(var)
                    offset += size

                except (IndexError, ValueError):
                    pass

        return variables

    def _detect_tls_callbacks(self, binary_data: bytes) -> List[TLSCallback]:
        """
        检测 TLS 回调函数

        Args:
            binary_data: ELF 二进制数据

        Returns:
            TLS 回调列表
        """
        callbacks = []
        binary_str = binary_data.decode("utf-8", errors="ignore")
        binary_lower = binary_str.lower()

        # 查找回调函数
        callback_patterns = [
            r"tls.*callback",
            r"DllMain",
            r"_.*dtor",
            r"__.*ctor",
        ]

        for pattern in callback_patterns:
            matches = re.finditer(pattern, binary_str, re.IGNORECASE)
            for match in matches:
                func_name = match.group(0)

                # 检查是否是反调试相关（检查函数名和整个二进制）
                is_anti_debug = any(
                    ad_func.lower() in func_name.lower() for ad_func in self._anti_debug_functions
                ) or any(ad_func.lower() in binary_lower for ad_func in self._anti_debug_functions)
                is_anti_dump = any(
                    ad_func.lower() in func_name.lower() for ad_func in self._anti_dump_functions
                ) or any(ad_func.lower() in binary_lower for ad_func in self._anti_dump_functions)

                callback = TLSCallback(
                    address=match.start(),
                    name=func_name,
                    is_anti_debug=is_anti_debug,
                    is_anti_dump=is_anti_dump,
                    is_anti_analysis=is_anti_debug or is_anti_dump,
                )
                callbacks.append(callback)

        return callbacks

    def _check_anti_debug_callbacks(self, callbacks: List[TLSCallback]) -> bool:
        """
        检查是否有反调试回调函数

        Args:
            callbacks: TLS 回调列表

        Returns:
            是否有反调试行为
        """
        return any(cb.is_anti_debug or cb.is_anti_analysis for cb in callbacks)

    def _identify_security_issues(self, result: TLSAnalysisResult) -> List[Dict[str, Any]]:
        """
        识别安全问题

        Args:
            result: TLS 分析结果

        Returns:
            安全问题列表
        """
        issues = []

        # 检测未初始化的 TLS 变量
        uninitialized = [v for v in result.variables if not v.is_initialized]
        if uninitialized:
            issues.append(
                {
                    "type": TLSSecurityIssue.UNINITIALIZED_TLS.value,
                    "severity": "MEDIUM",
                    "count": len(uninitialized),
                    "variables": [v.name for v in uninitialized],
                    "description": "Uninitialized TLS variables can lead to information disclosure",
                }
            )

        # 检测反调试回调
        if result.is_anti_debug:
            issues.append(
                {
                    "type": TLSSecurityIssue.TLS_CALLBACK.value,
                    "severity": "HIGH",
                    "description": "Anti-debug TLS callbacks detected",
                    "suspicious": True,
                }
            )

        # 检测潜在竞态条件
        if len(result.variables) > 5:
            issues.append(
                {
                    "type": TLSSecurityIssue.RACE_CONDITION.value,
                    "severity": "LOW",
                    "description": "Multiple TLS variables increase race condition risk",
                    "variable_count": len(result.variables),
                }
            )

        # 检测不安全的 TLS 模型
        if result.tls_model == TLSModel.LOCAL_EXEC:
            issues.append(
                {
                    "type": TLSSecurityIssue.WEAK_MODEL.value,
                    "severity": "LOW",
                    "description": "Local Exec TLS model only suitable for main module",
                    "model": result.tls_model.value,
                }
            )

        # 检测潜在溢出风险
        large_vars = [v for v in result.variables if v.size > 1024]
        if large_vars:
            issues.append(
                {
                    "type": TLSSecurityIssue.OVERFLOW_RISK.value,
                    "severity": "MEDIUM",
                    "count": len(large_vars),
                    "variables": [v.name for v in large_vars],
                    "description": "Large TLS buffers increase overflow risk",
                }
            )

        return issues

    def _calculate_thread_safety_score(self, result: TLSAnalysisResult) -> float:
        """
        计算线程安全评分 (0-100)

        Args:
            result: TLS 分析结果

        Returns:
            线程安全评分
        """
        score = 80.0  # 基础分

        # 未初始化变量减分
        uninitialized_count = len([v for v in result.variables if not v.is_initialized])
        score -= uninitialized_count * 5

        # 反调试减分
        if result.is_anti_debug:
            score -= 20

        # 变量数量（过多增加风险）
        if len(result.variables) > 10:
            score -= 15
        elif len(result.variables) > 5:
            score -= 10

        # TLS 模型加分
        if result.tls_model == TLSModel.GENERAL_DYNAMIC:
            score += 5
        elif result.tls_model == TLSModel.LOCAL_DYNAMIC:
            score += 3

        # 初始化覆盖率加分
        score += result.initialization_coverage / 100 * 10

        return max(0.0, min(100.0, score))

    def _calculate_initialization_coverage(self, variables: List[TLSVariable]) -> float:
        """
        计算初始化覆盖率

        Args:
            variables: TLS 变量列表

        Returns:
            初始化覆盖率百分比
        """
        if not variables:
            return 100.0

        initialized = len([v for v in variables if v.is_initialized])
        return (initialized / len(variables)) * 100

    def _estimate_type_size(self, data_type: str) -> int:
        """
        估计数据类型大小

        Args:
            data_type: 数据类型字符串

        Returns:
            估计大小（字节）
        """
        type_lower = data_type.lower()

        size_map = {
            "char": 1,
            "short": 2,
            "int": 4,
            "long": 8,
            "float": 4,
            "double": 8,
            "bool": 1,
        }

        # 检查确切类型
        for t_name, t_size in size_map.items():
            if t_name in type_lower:
                return t_size

        # 指针大小
        if "*" in data_type:
            return 8

        # 数组大小估计
        array_match = re.search(r"\[(\d+)\]", data_type)
        if array_match:
            count = int(array_match.group(1))
            return count * 4  # 假设整数数组

        # 默认大小
        return 4

    def get_summary(self, result: TLSAnalysisResult) -> Dict[str, Any]:
        """
        获取分析摘要

        Args:
            result: TLS 分析结果

        Returns:
            分析摘要字典
        """
        return {
            "has_tls": result.has_tls,
            "tls_model": result.tls_model.value,
            "tls_size": result.tls_size,
            "tls_alignment": result.tls_alignment,
            "variable_count": len(result.variables),
            "callback_count": len(result.callbacks),
            "is_anti_debug": result.is_anti_debug,
            "thread_safety_score": round(result.thread_safety_score, 2),
            "initialization_coverage": round(result.initialization_coverage, 2),
            "security_issues": result.security_issues,
            "variables": [
                {
                    "name": v.name,
                    "size": v.size,
                    "type": v.data_type,
                    "initialized": v.is_initialized,
                }
                for v in result.variables
            ],
        }

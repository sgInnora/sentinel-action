"""
LangGraph Agent Tools: ELF Deep Analysis — ELF二进制深度分析工具集
===========================================================================
Auto-discovered by tool_registry.py

4 tools:
- audit_signal_handlers: 信号处理程序安全审计
- audit_seccomp_sandbox: Seccomp沙箱策略分析
- detect_integer_overflow: 整数溢出漏洞检测
- identify_compiler_toolchain: 编译工具链识别
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field


try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        """Fallback tool decorator"""

        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            func.__args_schema__ = args_schema
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


from .tool_output import ArtifactRegistry, standardize_tool_output


logger = logging.getLogger(__name__)

# Import blocks with fallback handling
try:
    from src.analyzers_unified.formats.elf.signal_handler_auditor import SignalHandlerAuditor

    _HAS_SIGNAL_AUDITOR = True
except ImportError:
    _HAS_SIGNAL_AUDITOR = False
    logger.debug("SignalHandlerAuditor not available")

try:
    from src.analyzers_unified.formats.elf.seccomp_analyzer import SeccompAnalyzer

    _HAS_SECCOMP_ANALYZER = True
except ImportError:
    _HAS_SECCOMP_ANALYZER = False
    logger.debug("SeccompAnalyzer not available")

try:
    from src.analyzers_unified.formats.elf.integer_overflow_detector import IntegerOverflowDetector

    _HAS_INTEGER_OVERFLOW_DETECTOR = True
except ImportError:
    _HAS_INTEGER_OVERFLOW_DETECTOR = False
    logger.debug("IntegerOverflowDetector not available")

try:
    from src.analyzers_unified.formats.elf.compiler_identifier import CompilerIdentifier

    _HAS_COMPILER_IDENTIFIER = True
except ImportError:
    _HAS_COMPILER_IDENTIFIER = False
    logger.debug("CompilerIdentifier not available")


# ============================================================================
# Pydantic Input Schemas
# ============================================================================


class SignalHandlerAuditInput(BaseModel):
    """信号处理程序审计输入参数"""

    binary_path: str = Field(description="ELF二进制文件路径")
    check_unsafe_functions: bool = Field(default=True, description="是否检查非异步信号安全函数")
    analyze_race_conditions: bool = Field(default=True, description="是否分析竞态条件")


class SeccompAuditInput(BaseModel):
    """Seccomp沙箱审计输入参数"""

    binary_path: str = Field(description="ELF二进制文件路径")
    analyze_filter_bypass: bool = Field(default=True, description="是否分析过滤器绕过可能性")
    check_capability_drops: bool = Field(default=True, description="是否检查能力丧失")


class IntegerOverflowDetectInput(BaseModel):
    """整数溢出检测输入参数"""

    disasm_content: Optional[str] = Field(
        default=None, description="反汇编内容或二进制文件路径(可空，自动从binary_path反汇编)"
    )
    binary_path: Optional[str] = Field(
        default=None, description="二进制文件路径(用于反汇编和上下文)"
    )
    check_arithmetic: bool = Field(default=True, description="是否检查算术运算溢出")
    check_buffers: bool = Field(default=True, description="是否检查缓冲区大小计算")


class CompilerIdentifierInput(BaseModel):
    """编译工具链识别输入参数"""

    binary_path: str = Field(description="ELF二进制文件路径")
    analyze_hardening: bool = Field(default=True, description="是否分析编译时加固选项")
    detect_stripped: bool = Field(default=True, description="是否检查符号剥离")


# ============================================================================
# Tool Functions
# ============================================================================


@tool("audit_signal_handlers", args_schema=SignalHandlerAuditInput)
@standardize_tool_output
def audit_signal_handlers(
    binary_path: str,
    check_unsafe_functions: bool = True,
    analyze_race_conditions: bool = True,
) -> Dict[str, Any]:
    """
    审计ELF二进制中的信号处理程序安全 (iter52+)。

    信号处理程序安全威胁:
    - 非异步信号安全函数调用 (malloc, free, pthread_* 等)
    - 竞态条件: 信号处理器和主程序共享全局状态
    - 死锁风险: 在加锁区域收到信号
    - 信号处理器递归: 相同信号再次到达
    - 不完整的清理: 资源泄露

    检测方法:
    - 符号表分析: 提取所有信号处理器函数
    - 反汇编分析: 检查函数调用链是否包含不安全调用
    - 全局变量访问模式: 识别潜在的竞态条件
    - 信号安全函数白名单对比

    使用SignalHandlerAuditor执行深度分析。

    输入参数:
    - binary_path: ELF二进制文件路径
    - check_unsafe_functions: 是否检查非异步信号安全函数
    - analyze_race_conditions: 是否分析竞态条件

    输出: 不安全调用列表 + 竞态条件风险 + 修复建议
    """
    try:
        if not binary_path or not os.path.exists(binary_path):
            return {
                "success": False,
                "error": f"二进制文件不存在: {binary_path}",
                "status": "error",
            }

        if not _HAS_SIGNAL_AUDITOR:
            return {"success": False, "error": "SignalHandlerAuditor 不可用", "status": "error"}

        # 读取二进制文件
        with open(binary_path, "rb") as f:
            binary_data = f.read()

        auditor = SignalHandlerAuditor()

        # 执行审计
        audit_result = auditor.analyze(binary_data)

        # 提取结果
        unsafe_calls = []
        race_conditions = []
        signal_handlers = []

        if isinstance(audit_result, dict):
            unsafe_calls = audit_result.get("unsafe_calls", [])
            race_conditions = audit_result.get("race_conditions", [])
            signal_handlers = audit_result.get("signal_handlers", [])
            risk_level = audit_result.get("risk_level", "medium")
        else:
            unsafe_calls = getattr(audit_result, "unsafe_calls", [])
            race_conditions = getattr(audit_result, "race_conditions", [])
            signal_handlers = getattr(audit_result, "signal_handlers", [])
            risk_level = getattr(audit_result, "risk_level", "medium")

        # 注册到ArtifactRegistry供后续工具使用
        ArtifactRegistry.register(
            "audit_signal_handlers",
            {
                "unsafe_calls": unsafe_calls,
                "race_conditions": race_conditions,
                "signal_handlers": signal_handlers,
                "binary_path": binary_path,
            },
        )

        return {
            "success": True,
            "status": "completed",
            "binary_path": binary_path,
            "signal_handlers_found": len(signal_handlers),
            "unsafe_calls": unsafe_calls,
            "unsafe_call_count": len(unsafe_calls),
            "race_conditions": race_conditions,
            "race_condition_count": len(race_conditions),
            "risk_level": risk_level,
            "summary": f"发现{len(signal_handlers)}个信号处理器，{len(unsafe_calls)}个不安全调用，{len(race_conditions)}个竞态条件",
        }

    except Exception as e:
        logger.exception(f"信号处理程序审计失败: {binary_path}")
        return {"success": False, "error": str(e), "status": "error"}


@tool("audit_seccomp_sandbox", args_schema=SeccompAuditInput)
@standardize_tool_output
def audit_seccomp_sandbox(
    binary_path: str,
    analyze_filter_bypass: bool = True,
    check_capability_drops: bool = True,
) -> Dict[str, Any]:
    """
    分析ELF二进制的Seccomp沙箱配置 (iter52+)。

    Seccomp沙箱安全威胁:
    - 过度宽泛的过滤器: 允许危险的系统调用
    - 过滤器绕过: 使用64位系统调用号绕过32位过滤器
    - 能力丧失: 丧失关键能力导致应用功能受限
    - 时间窗口: 加载过滤器前的窗口期
    - 嵌套沙箱: 多层过滤器冲突

    检测方法:
    - Seccomp过滤器反编译 (BPF字节码分析)
    - 系统调用白名单验证 (与安全基准对比)
    - 绕过手法评估 (64位/32位混合)
    - 能力检查 (CAP_* 位)

    使用SeccompAnalyzer执行分析。

    输入参数:
    - binary_path: ELF二进制文件路径
    - analyze_filter_bypass: 是否分析过滤器绕过可能性
    - check_capability_drops: 是否检查能力丧失

    输出: 过滤器配置 + 漏洞评估 + 加固建议
    """
    try:
        if not binary_path or not os.path.exists(binary_path):
            return {
                "success": False,
                "error": f"二进制文件不存在: {binary_path}",
                "status": "error",
            }

        if not _HAS_SECCOMP_ANALYZER:
            return {"success": False, "error": "SeccompAnalyzer 不可用", "status": "error"}

        # 读取二进制文件
        with open(binary_path, "rb") as f:
            binary_data = f.read()

        analyzer = SeccompAnalyzer()

        # SeccompAnalyzer.analyze() only accepts binary_data (bytes)
        analysis_result = analyzer.analyze(binary_data)

        # 提取结果
        filters = []
        allowed_syscalls = []
        bypass_risks = []
        capability_issues = []

        if isinstance(analysis_result, dict):
            filters = analysis_result.get("filters", [])
            allowed_syscalls = analysis_result.get("allowed_syscalls", [])
            bypass_risks = analysis_result.get("bypass_risks", [])
            capability_issues = analysis_result.get("capability_issues", [])
            risk_level = analysis_result.get("risk_level", "medium")
        else:
            filters = getattr(analysis_result, "filters", [])
            allowed_syscalls = getattr(analysis_result, "allowed_syscalls", [])
            bypass_risks = getattr(analysis_result, "bypass_risks", [])
            capability_issues = getattr(analysis_result, "capability_issues", [])
            risk_level = getattr(analysis_result, "risk_level", "medium")

        # 注册到ArtifactRegistry供后续工具使用
        ArtifactRegistry.register(
            "audit_seccomp_sandbox",
            {
                "filters": filters,
                "allowed_syscalls": allowed_syscalls,
                "bypass_risks": bypass_risks,
                "binary_path": binary_path,
            },
        )

        return {
            "success": True,
            "status": "completed",
            "binary_path": binary_path,
            "filter_count": len(filters),
            "allowed_syscalls": allowed_syscalls,
            "syscall_count": len(allowed_syscalls),
            "bypass_risks": bypass_risks,
            "bypass_risk_count": len(bypass_risks),
            "capability_issues": capability_issues,
            "capability_issue_count": len(capability_issues),
            "risk_level": risk_level,
            "summary": f"发现{len(filters)}个过滤器，允许{len(allowed_syscalls)}个系统调用，{len(bypass_risks)}个绕过风险",
        }

    except Exception as e:
        logger.exception(f"Seccomp沙箱审计失败: {binary_path}")
        return {"success": False, "error": str(e), "status": "error"}


@tool("detect_integer_overflow", args_schema=IntegerOverflowDetectInput)
@standardize_tool_output
def detect_integer_overflow(
    disasm_content: Optional[str] = None,
    binary_path: Optional[str] = None,
    check_arithmetic: bool = True,
    check_buffers: bool = True,
) -> Dict[str, Any]:
    """
    检测ELF二进制中的整数溢出漏洞 (iter52+)。

    整数溢出漏洞类型:
    - 算术溢出: add/sub/mul/imul操作无边界检查
    - 截断: 大整数转换为小整数 (e.g., int64→int32)
    - 符号混淆: 有符号/无符号转换错误
    - 缓冲区大小计算: malloc(size * count) 溢出导致堆溢出

    检测方法:
    - 反汇编指令分析 (add/sub/mul/lea/mov后跟jno等溢出检查)
    - 数据流分析 (size* count→malloc追踪)
    - 符号执行 (求解整数约束)
    - 比较前缀匹配 (常见的溢出模式)

    使用IntegerOverflowDetector执行检测。

    输入参数:
    - disasm_content: 反汇编内容 (若为路径则先转换)
    - binary_path: 可选的二进制文件路径用于完整上下文
    - check_arithmetic: 是否检查算术运算溢出
    - check_buffers: 是否检查缓冲区大小计算溢出

    输出: 潜在溢出点列表 + 位置信息 + 利用可能性评分
    """
    try:
        # disasm_content为None时尝试从binary_path反汇编
        if not disasm_content and binary_path and os.path.exists(binary_path):
            disasm_content = binary_path  # 下面的exists分支会读取文件
        if not disasm_content:
            # ArtifactRegistry已在模块级导入(line 38)，不要在函数内重复导入(会导致UnboundLocalError)
            disasm_content = (
                ArtifactRegistry.find("disasm_output") or ArtifactRegistry.find("binary_path") or ""
            )
        if not disasm_content:
            return {"success": False, "error": "未提供反汇编内容或二进制文件路径"}
        # 处理输入: 若disasm_content是文件路径则读取
        if disasm_content and os.path.exists(disasm_content):
            # 假设是反汇编文本文件
            with open(disasm_content, encoding="utf-8", errors="replace") as f:
                disasm_text = f.read()
        else:
            disasm_text = disasm_content

        if not _HAS_INTEGER_OVERFLOW_DETECTOR:
            return {"success": False, "error": "IntegerOverflowDetector 不可用", "status": "error"}

        detector = IntegerOverflowDetector()

        # IntegerOverflowDetector.analyze(disasm_content, strings=None)
        detection_result = detector.analyze(disasm_text)

        # 提取结果
        overflow_points = []
        arithmetic_overflows = []
        buffer_overflows = []

        if isinstance(detection_result, dict):
            overflow_points = detection_result.get("overflow_points", [])
            arithmetic_overflows = detection_result.get("arithmetic_overflows", [])
            buffer_overflows = detection_result.get("buffer_overflows", [])
            exploitability = detection_result.get("exploitability", "unknown")
        else:
            overflow_points = getattr(detection_result, "overflow_points", [])
            arithmetic_overflows = getattr(detection_result, "arithmetic_overflows", [])
            buffer_overflows = getattr(detection_result, "buffer_overflows", [])
            exploitability = getattr(detection_result, "exploitability", "unknown")

        # 注册到ArtifactRegistry供后续工具使用
        ArtifactRegistry.register(
            "detect_integer_overflow",
            {
                "overflow_points": overflow_points,
                "arithmetic_overflows": arithmetic_overflows,
                "buffer_overflows": buffer_overflows,
                "binary_path": binary_path,
            },
        )

        return {
            "success": True,
            "status": "completed",
            "overflow_points": overflow_points,
            "total_overflows": len(overflow_points),
            "arithmetic_overflows": arithmetic_overflows,
            "arithmetic_count": len(arithmetic_overflows),
            "buffer_overflows": buffer_overflows,
            "buffer_count": len(buffer_overflows),
            "exploitability": exploitability,
            "summary": f"检测到{len(overflow_points)}个潜在溢出点，其中{len(arithmetic_overflows)}个算术溢出，{len(buffer_overflows)}个缓冲区溢出",
        }

    except Exception as e:
        logger.exception("整数溢出检测失败")
        return {"success": False, "error": str(e), "status": "error"}


@tool("identify_compiler_toolchain", args_schema=CompilerIdentifierInput)
@standardize_tool_output
def identify_compiler_toolchain(
    binary_path: str,
    analyze_hardening: bool = True,
    detect_stripped: bool = True,
) -> Dict[str, Any]:
    """
    识别ELF二进制的编译工具链和加固选项 (iter52+)。

    编译工具链信息:
    - 编译器类型: GCC、Clang、IAR、ARM Compiler等
    - 编译器版本: 从.comment或其他元数据提取
    - 编译优化级别: O0/O1/O2/O3/Os
    - 语言版本: C99/C11/C++11/C++17等

    安全加固选项检测:
    - ASLR: 位置无关执行代码 (PIE)
    - 栈保护: -fstack-protector/-fstack-protector-strong
    - RELRO: 部分RELRO/完整RELRO
    - NOW: GOT重定位时间 (-z now)
    - CFI: 控制流完整性检查

    符号信息:
    - 是否剥离符号 (stripped)
    - 调试信息: 包含DWARF/Stabs
    - 版本符号: 库版本需求

    使用CompilerIdentifier执行分析。

    输入参数:
    - binary_path: ELF二进制文件路径
    - analyze_hardening: 是否分析编译时加固选项
    - detect_stripped: 是否检查符号剥离

    输出: 编译工具链信息 + 加固评估 + 符号状态
    """
    try:
        if not binary_path or not os.path.exists(binary_path):
            return {
                "success": False,
                "error": f"二进制文件不存在: {binary_path}",
                "status": "error",
            }

        if not _HAS_COMPILER_IDENTIFIER:
            return {"success": False, "error": "CompilerIdentifier 不可用", "status": "error"}

        # 读取二进制文件
        with open(binary_path, "rb") as f:
            binary_data = f.read()

        identifier = CompilerIdentifier()

        # CompilerIdentifier.analyze(binary_content, strings=None)
        analysis_result = identifier.analyze(binary_data)

        # 提取结果
        compiler_info = {}
        hardening_flags = {}
        symbol_info = {}

        if isinstance(analysis_result, dict):
            compiler_info = analysis_result.get("compiler_info", {})
            hardening_flags = analysis_result.get("hardening_flags", {})
            symbol_info = analysis_result.get("symbol_info", {})
            hardening_score = analysis_result.get("hardening_score", 0)
        else:
            compiler_info = getattr(analysis_result, "compiler_info", {})
            hardening_flags = getattr(analysis_result, "hardening_flags", {})
            symbol_info = getattr(analysis_result, "symbol_info", {})
            hardening_score = getattr(analysis_result, "hardening_score", 0)

        # 注册到ArtifactRegistry供后续工具使用
        ArtifactRegistry.register(
            "identify_compiler_toolchain",
            {
                "compiler_info": compiler_info,
                "hardening_flags": hardening_flags,
                "symbol_info": symbol_info,
                "binary_path": binary_path,
                "hardening_score": hardening_score,
            },
        )

        return {
            "success": True,
            "status": "completed",
            "binary_path": binary_path,
            "compiler_info": compiler_info,
            "hardening_flags": hardening_flags,
            "hardening_score": hardening_score,
            "symbol_info": symbol_info,
            "is_stripped": symbol_info.get("is_stripped", False),
            "summary": f"编译器: {compiler_info.get('compiler', 'unknown')} v{compiler_info.get('version', 'unknown')}, 加固评分: {hardening_score}",
        }

    except Exception as e:
        logger.exception(f"编译工具链识别失败: {binary_path}")
        return {"success": False, "error": str(e), "status": "error"}

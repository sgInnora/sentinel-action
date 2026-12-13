#!/usr/bin/env python3
"""
Signal Handler 审计器
======================

ELF 二进制中的信号处理安全审计，包括异步安全检查、竞态条件检测
和信号处理器配置验证。

分析能力:
- 已注册信号处理器检测
- 异步信号安全函数检查 (async-signal-unsafe)
- 信号竞态条件检测
- 默认处理器使用检查 (SIGPIPE 等)
- 信号屏蔽问题检测
- 信号安全评分 (0-100)
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ─── 信号类型 ───────────────────────────────────────────────────────


class SignalType(Enum):
    """Linux 信号类型"""

    SIGINT = "SIGINT"  # 2
    SIGTERM = "SIGTERM"  # 15
    SIGKILL = "SIGKILL"  # 9
    SIGSTOP = "SIGSTOP"  # 19
    SIGCONT = "SIGCONT"  # 18
    SIGSEGV = "SIGSEGV"  # 11
    SIGBUS = "SIGBUS"  # 7
    SIGFPE = "SIGFPE"  # 8
    SIGILL = "SIGILL"  # 4
    SIGABRT = "SIGABRT"  # 6
    SIGCHLD = "SIGCHLD"  # 17
    SIGUSR1 = "SIGUSR1"  # 10
    SIGUSR2 = "SIGUSR2"  # 12
    SIGPIPE = "SIGPIPE"  # 13
    SIGALRM = "SIGALRM"  # 14
    SIGTRAP = "SIGTRAP"  # 5
    SIGHUP = "SIGHUP"  # 1
    SIGQUIT = "SIGQUIT"  # 3


class FindingType(Enum):
    """审计发现类型"""

    ASYNC_UNSAFE_CALL = "async_unsafe_call"
    SIGNAL_RACE_CONDITION = "signal_race_condition"
    DEFAULT_HANDLER_RISK = "default_handler_risk"
    UNMASKED_SIGNAL = "unmasked_signal"
    GLOBAL_STATE_MODIFICATION = "global_state_modification"
    SIGNAL_HANDLER_DEADLOCK = "signal_handler_deadlock"
    MISSING_SIGNAL_HANDLER = "missing_signal_handler"


class FindingSeverity(Enum):
    """发现严重级别"""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ─── Async-Signal-Unsafe 函数列表 ───────────────────────────────────


class AsyncUnsafeFunction(Enum):
    """在信号处理器中不安全的函数"""

    MALLOC = "malloc"
    FREE = "free"
    CALLOC = "calloc"
    REALLOC = "realloc"
    PRINTF = "printf"
    FPRINTF = "fprintf"
    SPRINTF = "sprintf"
    SYSLOG = "syslog"
    PTHREAD_MUTEX_LOCK = "pthread_mutex_lock"
    PTHREAD_RWLOCK_RDLOCK = "pthread_rwlock_rdlock"
    STRLEN = "strlen"
    STRCPY = "strcpy"
    STRCAT = "strcat"
    SLEEP = "sleep"
    USLEEP = "usleep"


# 完整 async-signal-unsafe 函数集
ASYNC_UNSAFE_FUNCTIONS = {
    "malloc",
    "free",
    "calloc",
    "realloc",
    "printf",
    "fprintf",
    "sprintf",
    "vprintf",
    "vfprintf",
    "vsprintf",
    "snprintf",
    "vsnprintf",
    "syslog",
    "openlog",
    "closelog",
    "pthread_mutex_lock",
    "pthread_mutex_unlock",
    "pthread_rwlock_rdlock",
    "pthread_rwlock_wrlock",
    "pthread_spin_lock",
    "pthread_cond_wait",
    "sleep",
    "usleep",
    "nanosleep",
    "strlen",
    "strcpy",
    "strcat",
    "strncat",
    "strchr",
    "strrchr",
    "strcmp",
    "strncmp",
    "strcasecmp",
    "strncasecmp",
    "strpbrk",
    "strspn",
    "strcspn",
    "strstr",
    "strtok",
    "strtok_r",
    "getenv",
    "setenv",
    "unsetenv",
    "putenv",
    "putchar",
    "puts",
    "gets",
    "fopen",
    "fclose",
    "fread",
    "fwrite",
    "fflush",
    "getchar",
    "getc",
    "getc_unlocked",
    "putc",
    "putc_unlocked",
    "access",
    "stat",
    "fstat",
    "lstat",
}

# 危险但有时在信号处理器中出现的函数
DANGEROUS_IN_HANDLERS = {
    "sprintf": "String formatting can cause buffer overflow",
    "printf": "I/O in signal handler can deadlock",
    "malloc": "Memory allocation can deadlock with malloc lock",
    "free": "Memory deallocation can deadlock",
    "pthread_mutex_lock": "Mutex locking can deadlock in signal context",
    "syslog": "Syslog can use malloc internally",
}


# ─── 数据模型 ───────────────────────────────────────────────────────


@dataclass
class SignalFinding:
    """单个审计发现"""

    finding_type: FindingType
    signal: SignalType
    handler: str = ""
    description: str = ""
    severity: FindingSeverity = FindingSeverity.MEDIUM
    location: str = ""  # 文件:行号
    evidence: str = ""  # 代码片段或特征


@dataclass
class SignalAuditResult:
    """Signal 审计结果"""

    handlers: List[Dict[str, Any]] = field(default_factory=list)
    findings: List[SignalFinding] = field(default_factory=list)
    security_score: float = 0.0
    is_safe: bool = True
    unhandled_critical_signals: List[str] = field(default_factory=list)
    async_unsafe_calls: List[str] = field(default_factory=list)
    race_conditions: List[str] = field(default_factory=list)


# ─── Signal Handler 审计器 ───────────────────────────────────────────


class SignalHandlerAuditor:
    """ELF 信号处理安全审计器"""

    def __init__(self, arch: str = "x86_64") -> None:
        """
        初始化审计器

        Args:
            arch: 架构 ('x86_64' 或 'aarch64')
        """
        self.arch = arch

    def analyze(self, binary_data: bytes) -> SignalAuditResult:
        """
        完整信号处理审计

        Args:
            binary_data: ELF 二进制数据

        Returns:
            审计结果
        """
        result = SignalAuditResult()

        # 检测已注册的信号处理器
        result.handlers = self.detect_signal_handlers(binary_data)

        # 检查异步信号安全
        handler_list = [h["name"] for h in result.handlers]
        unsafe_findings = self.check_async_safety(handler_list)
        result.findings.extend(unsafe_findings)
        result.async_unsafe_calls = self._extract_function_names(unsafe_findings)

        # 检测竞态条件
        race_findings = self.detect_signal_race_conditions(result.handlers)
        result.findings.extend(race_findings)
        result.race_conditions = self._extract_function_names(race_findings)

        # 检查默认处理器使用
        default_findings = self.check_default_handler_usage(binary_data)
        result.findings.extend(default_findings)

        # 检测信号屏蔽问题
        masking_findings = self.detect_signal_masking_issues(binary_data)
        result.findings.extend(masking_findings)

        # 找出未处理的关键信号
        handled_signals = {h["signal"] for h in result.handlers}
        critical_signals = {"SIGSEGV", "SIGABRT", "SIGILL", "SIGBUS", "SIGFPE"}
        result.unhandled_critical_signals = list(critical_signals - handled_signals)

        # 评估安全评分
        result.security_score = self.evaluate_signal_security(result.findings)

        # 确定是否安全
        critical_findings = [f for f in result.findings if f.severity == FindingSeverity.CRITICAL]
        result.is_safe = len(critical_findings) == 0 and len(result.unhandled_critical_signals) == 0

        return result

    def detect_signal_handlers(self, binary_data: bytes) -> List[Dict[str, Any]]:
        """
        检测已注册的信号处理器

        Args:
            binary_data: ELF 二进制数据

        Returns:
            信号处理器列表
        """
        handlers = []
        binary_str = binary_data.decode("utf-8", errors="ignore")

        # 检测常见的信号注册函数调用
        signal_functions = {
            "signal": re.compile(r"signal\s*\(\s*SIG(\w+)\s*,\s*(\w+)\s*\)", re.IGNORECASE),
            "sigaction": re.compile(r"sigaction\s*\(\s*SIG(\w+)\s*,\s*", re.IGNORECASE),
            "sighandler": re.compile(r"(\w+)\s*handler.*?SIG(\w+)", re.IGNORECASE | re.DOTALL),
        }

        detected_signals = set()

        for func_name, pattern in signal_functions.items():
            for match in pattern.finditer(binary_str):
                signal_name = "SIG" + match.group(1)
                if len(match.groups()) > 1:
                    handler_name = match.group(2)
                else:
                    handler_name = "unknown"

                if signal_name not in detected_signals:
                    handlers.append(
                        {
                            "signal": signal_name,
                            "handler": handler_name,
                            "name": handler_name or "signal_handler",
                            "function": func_name,
                        }
                    )
                    detected_signals.add(signal_name)

        # 检测字符串中的信号名
        for signal in SignalType:
            if signal.value in binary_str.upper():
                sig_name = signal.value
                if sig_name not in detected_signals:
                    handlers.append(
                        {
                            "signal": sig_name,
                            "handler": "unknown",
                            "name": f"{sig_name}_handler",
                            "function": "signal",
                        }
                    )
                    detected_signals.add(sig_name)

        return handlers

    def check_async_safety(self, handlers: List[str]) -> List[SignalFinding]:
        """
        异步信号安全检查

        Args:
            handlers: 处理器函数名列表

        Returns:
            发现列表
        """
        findings = []

        for handler in handlers:
            handler_lower = handler.lower()

            # 检查处理器名是否暗示某些操作
            for unsafe_func in ASYNC_UNSAFE_FUNCTIONS:
                if unsafe_func in handler_lower:
                    findings.append(
                        SignalFinding(
                            finding_type=FindingType.ASYNC_UNSAFE_CALL,
                            signal=SignalType.SIGUSR1,  # 默认
                            handler=handler,
                            description=f"Handler name suggests use of async-unsafe function: {unsafe_func}",
                            severity=FindingSeverity.HIGH,
                            evidence=f"Handler: {handler}",
                        )
                    )
                    break

        return findings

    def detect_signal_race_conditions(self, handlers: List[Dict[str, Any]]) -> List[SignalFinding]:
        """
        信号竞态条件检测

        Args:
            handlers: 处理器信息列表

        Returns:
            发现列表
        """
        findings = []

        # 检测多个处理器的竞态条件
        if len(handlers) > 1:
            # 多个处理器修改全局状态的风险
            findings.append(
                SignalFinding(
                    finding_type=FindingType.SIGNAL_RACE_CONDITION,
                    signal=SignalType.SIGUSR1,
                    description="Multiple signal handlers detected - potential race conditions with shared state",
                    severity=FindingSeverity.MEDIUM,
                    evidence=f"{len(handlers)} handlers registered",
                )
            )

        # 检测特定的危险模式
        for handler in handlers:
            handler_name = handler.get("name", "").lower()
            signal_name = handler.get("signal", "SIGUSR1")

            # 检查是否可能修改全局状态
            dangerous_patterns = ["counter", "flag", "state", "global"]
            if any(pattern in handler_name for pattern in dangerous_patterns):
                # 获取正确的 SignalType
                try:
                    signal_type = (
                        SignalType[signal_name]
                        if signal_name in SignalType.__members__
                        else SignalType.SIGUSR1
                    )
                except (KeyError, ValueError):
                    signal_type = SignalType.SIGUSR1

                findings.append(
                    SignalFinding(
                        finding_type=FindingType.GLOBAL_STATE_MODIFICATION,
                        signal=signal_type,
                        handler=handler.get("handler", "unknown"),
                        description="Handler name suggests global state modification without atomic operations",
                        severity=FindingSeverity.HIGH,
                        evidence=f"Handler: {handler_name}",
                    )
                )

        return findings

    def check_default_handler_usage(self, binary_data: bytes) -> List[SignalFinding]:
        """
        检查默认处理器使用情况

        Args:
            binary_data: ELF 二进制数据

        Returns:
            发现列表
        """
        findings = []
        binary_str = binary_data.decode("utf-8", errors="ignore")
        binary_lower = binary_str.lower()

        # 检查 SIGPIPE 是否被处理 (默认行为是终止进程)
        # 检查是否明确处理了 SIGPIPE (signal(SIGPIPE, ...) 或 sigaction(...SIGPIPE...))
        has_sigpipe_handler = (
            "signal(SIGPIPE" in binary_str
            or "signal(sigpipe" in binary_lower
            or "sigaction" in binary_lower
            and "sigpipe" in binary_lower
            or "SIG_IGN" in binary_str
            and "SIGPIPE" in binary_str
        )
        if not has_sigpipe_handler:
            findings.append(
                SignalFinding(
                    finding_type=FindingType.DEFAULT_HANDLER_RISK,
                    signal=SignalType.SIGPIPE,
                    description="SIGPIPE not explicitly handled - process may terminate unexpectedly on broken pipe",
                    severity=FindingSeverity.MEDIUM,
                    evidence="No SIGPIPE handler registration found",
                )
            )

        # 检查 SIGCHLD (僵尸进程风险)
        has_fork_or_exec = "fork" in binary_lower or "exec" in binary_lower
        has_sigchld_handler = (
            "signal(SIGCHLD" in binary_str
            or "signal(sigchld" in binary_lower
            or "sigaction" in binary_lower
            and "sigchld" in binary_lower
        )
        if has_fork_or_exec and not has_sigchld_handler:
            findings.append(
                SignalFinding(
                    finding_type=FindingType.DEFAULT_HANDLER_RISK,
                    signal=SignalType.SIGCHLD,
                    description="SIGCHLD not handled - potential zombie processes from child termination",
                    severity=FindingSeverity.MEDIUM,
                    evidence="fork/exec detected but no SIGCHLD handler",
                )
            )

        # 检查关键信号 (SIGSEGV, SIGABRT, SIGILL) - 仅当二进制很小时才报告
        # 大多数二进制不会显式处理这些信号
        critical_signals = ["SIGSEGV", "SIGABRT", "SIGILL"]
        if len(binary_data) < 10000:  # 仅检查很小的二进制
            for sig in critical_signals:
                if sig.lower() not in binary_lower:
                    findings.append(
                        SignalFinding(
                            finding_type=FindingType.MISSING_SIGNAL_HANDLER,
                            signal=SignalType[sig],
                            description=f"{sig} not explicitly handled - default behavior (core dump) will apply",
                            severity=FindingSeverity.LOW,
                            evidence=f"No {sig} handler found",
                        )
                    )

        return findings

    def detect_signal_masking_issues(self, binary_data: bytes) -> List[SignalFinding]:
        """
        检测信号屏蔽问题

        Args:
            binary_data: ELF 二进制数据

        Returns:
            发现列表
        """
        findings = []
        binary_str = binary_data.decode("utf-8", errors="ignore")

        # 检查是否有信号屏蔽调用
        masking_patterns = [
            "sigprocmask",
            "pthread_sigmask",
            "sigblockall",
            "sigblock",
            "sigsetmask",
        ]

        masking_found = any(pattern.lower() in binary_str.lower() for pattern in masking_patterns)

        if not masking_found:
            findings.append(
                SignalFinding(
                    finding_type=FindingType.UNMASKED_SIGNAL,
                    signal=SignalType.SIGUSR1,
                    description="No signal masking (sigprocmask/pthread_sigmask) found - all signals may interrupt execution",
                    severity=FindingSeverity.LOW,
                    evidence="No signal masking API calls detected",
                )
            )

        # 检查不完整的屏蔽
        # 仅当 sigprocmask 存在但明确没有 SIG_SETMASK 或其他标志时才报告
        has_sigprocmask = "sigprocmask" in binary_str.lower()
        has_sig_flags = any(
            flag in binary_str for flag in ["SIG_SETMASK", "SIG_BLOCK", "SIG_UNBLOCK"]
        )
        if has_sigprocmask and not has_sig_flags:
            findings.append(
                SignalFinding(
                    finding_type=FindingType.UNMASKED_SIGNAL,
                    signal=SignalType.SIGUSR1,
                    description="Partial signal masking detected - may not block all critical signals",
                    severity=FindingSeverity.LOW,
                    evidence="sigprocmask without proper flags",
                )
            )

        return findings

    def evaluate_signal_security(self, findings: List[SignalFinding]) -> float:
        """
        评估信号安全评分 (0-100)

        Args:
            findings: 审计发现列表

        Returns:
            安全评分
        """
        score = 100.0

        # 按严重级别减分
        severity_weights = {
            FindingSeverity.CRITICAL: 20,
            FindingSeverity.HIGH: 10,
            FindingSeverity.MEDIUM: 5,
            FindingSeverity.LOW: 1,
            FindingSeverity.INFO: 0,
        }

        for finding in findings:
            weight = severity_weights.get(finding.severity, 0)
            score -= weight

        # 最低 0 分
        return max(0.0, score)

    # ─── 内部方法 ──────────────────────────────────────────────

    @staticmethod
    def _extract_function_names(findings: List[SignalFinding]) -> List[str]:
        """从发现中提取函数名"""
        return list(set(f.handler for f in findings if f.handler))

    def get_summary(self, result: SignalAuditResult) -> Dict[str, Any]:
        """获取审计摘要"""
        return {
            "is_safe": result.is_safe,
            "security_score": round(result.security_score, 2),
            "handlers_count": len(result.handlers),
            "critical_findings": len(
                [f for f in result.findings if f.severity == FindingSeverity.CRITICAL]
            ),
            "high_findings": len(
                [f for f in result.findings if f.severity == FindingSeverity.HIGH]
            ),
            "medium_findings": len(
                [f for f in result.findings if f.severity == FindingSeverity.MEDIUM]
            ),
            "unhandled_critical_signals": result.unhandled_critical_signals,
            "async_unsafe_calls": result.async_unsafe_calls,
            "race_conditions": result.race_conditions,
            "handlers": [
                {
                    "signal": h["signal"],
                    "handler": h["handler"],
                }
                for h in result.handlers
            ],
            "findings": [
                {
                    "type": f.finding_type.value,
                    "signal": f.signal.value,
                    "severity": f.severity.value,
                    "description": f.description,
                }
                for f in result.findings
            ],
        }

#!/usr/bin/env python3
"""
Seccomp-BPF 沙箱分析器
=======================

分析 ELF 二进制中的 Linux seccomp-bpf 沙箱策略，包括过滤器规则、
系统调用限制和绕过向量检测。

分析能力:
- Seccomp 运行模式检测 (DISABLED, STRICT, FILTER, NOTIFY)
- BPF 过滤器规则解析和分析
- 系统调用覆盖率检查
- 沙箱强度评估 (0-100)
- 潜在绕过向量检测
- Seccomp action 映射 (ALLOW, KILL, TRAP, ERRNO, TRACE, LOG)
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── Seccomp 模式 ────────────────────────────────────────────────────


class SeccompMode(Enum):
    """Seccomp 运行模式"""

    DISABLED = "disabled"  # 未启用
    STRICT = "strict"  # SECCOMP_MODE_STRICT: 仅允许 read/write/exit/_exit
    FILTER = "filter"  # SECCOMP_MODE_FILTER: 用户自定义 BPF 过滤器
    NOTIFY = "notify"  # SECCOMP_MODE_FILTER + SECCOMP_RET_USER_NOTIF


class SeccompAction(Enum):
    """Seccomp BPF 返回值/动作"""

    ALLOW = "allow"  # SECCOMP_RET_ALLOW: 允许系统调用
    KILL = "kill"  # SECCOMP_RET_KILL_PROCESS: 杀死进程
    KILL_THREAD = "kill_thread"  # SECCOMP_RET_KILL_THREAD: 杀死线程
    TRAP = "trap"  # SECCOMP_RET_TRAP: 发送 SIGSYS
    ERRNO = "errno"  # SECCOMP_RET_ERRNO: 返回错误
    TRACE = "trace"  # SECCOMP_RET_TRACE: 发送 SIGTRAP (反调试)
    LOG = "log"  # SECCOMP_RET_LOG: 记录后允许
    USER_NOTIF = "user_notif"  # SECCOMP_RET_USER_NOTIF: 用户空间通知


# ─── Syscall 表 (x86_64 常用子集) ────────────────────────────────────

SYSCALL_TABLE_X86_64: Dict[int, str] = {
    0: "read",
    1: "write",
    2: "open",
    3: "close",
    4: "stat",
    5: "fstat",
    6: "lstat",
    7: "poll",
    8: "lseek",
    9: "mmap",
    10: "mprotect",
    11: "munmap",
    12: "brk",
    13: "rt_sigaction",
    14: "rt_sigprocmask",
    15: "rt_sigpending",
    16: "rt_sigtimedwait",
    17: "rt_sigaction",
    18: "rt_sigprocmask",
    19: "rt_pending",
    20: "rt_sigpending",
    21: "access",
    22: "pipe",
    23: "select",
    24: "sched_yield",
    25: "mremap",
    26: "msync",
    27: "mincore",
    28: "madvise",
    29: "shmget",
    30: "shmat",
    31: "shmctl",
    32: "dup",
    33: "dup2",
    34: "pause",
    35: "nanosleep",
    36: "getitimer",
    37: "alarm",
    38: "setitimer",
    39: "getpid",
    40: "sendfile",
    41: "socket",
    42: "connect",
    43: "accept",
    44: "sendto",
    45: "recvfrom",
    46: "sendmsg",
    47: "recvmsg",
    48: "shutdown",
    49: "bind",
    50: "listen",
    51: "getsockname",
    52: "getpeername",
    53: "socketpair",
    54: "setsockopt",
    55: "getsockopt",
    56: "clone",
    57: "fork",
    58: "vfork",
    59: "execve",
    60: "exit",
    61: "wait4",
    62: "kill",
    63: "uname",
    64: "fcntl",
    65: "flock",
    66: "fsync",
    67: "fdatasync",
    68: "truncate",
    69: "ftruncate",
    70: "getdents",
    71: "getcwd",
    72: "chdir",
    73: "fchdir",
    74: "rename",
    75: "mkdir",
    76: "rmdir",
    77: "creat",
    78: "link",
    79: "unlink",
    80: "symlink",
    81: "readlink",
    82: "chmod",
    83: "fchmod",
    84: "chown",
    85: "fchown",
    86: "lchown",
    87: "umask",
    88: "gettimeofday",
    89: "getrlimit",
    90: "getrusage",
    91: "sysinfo",
    92: "times",
    93: "ptrace",
    94: "getuid",
    95: "syslog",
    96: "getgid",
    97: "setuid",
    98: "setgid",
    99: "geteuid",
    100: "getegid",
    101: "setpgid",
    102: "getppid",
    103: "getpgrp",
    104: "setsid",
    105: "setreuid",
    106: "setregid",
    107: "getgroups",
    108: "setgroups",
    109: "setresuid",
    110: "getresuid",
    111: "setresgid",
    112: "getresgid",
    113: "getpgid",
    114: "setfsuid",
    115: "setfsgid",
    116: "getsid",
    117: "capget",
    118: "capset",
    119: "rt_pending",
    120: "rt_sigpending",
    121: "rt_sigtimedwait",
    122: "rt_sigqueueinfo",
    123: "rt_sigsuspend",
    124: "sigaltstack",
    125: "utime",
    126: "mknod",
    127: "uselib",
    128: "personality",
    129: "ustat",
    130: "statfs",
    131: "fstatfs",
    132: "sysfs",
    133: "getpriority",
    134: "setpriority",
    135: "sched_setparam",
    136: "sched_getparam",
    137: "sched_setscheduler",
    138: "sched_getscheduler",
    139: "sched_get_priority_max",
    140: "sched_get_priority_min",
}

SYSCALL_TABLE_AARCH64: Dict[int, str] = {
    0: "io_setup",
    1: "io_destroy",
    2: "io_submit",
    3: "io_cancel",
    4: "io_getevents",
    5: "setxattr",
    6: "lsetxattr",
    7: "fsetxattr",
    8: "getxattr",
    9: "lgetxattr",
    10: "fgetxattr",
    11: "listxattr",
    12: "llistxattr",
    13: "flistxattr",
    14: "removexattr",
    15: "lremovexattr",
    16: "fremovexattr",
    17: "getcwd",
    18: "lookup_dcookie",
    19: "eventfd2",
    20: "epoll_create1",
    21: "epoll_ctl",
    22: "epoll_pwait",
    23: "dup",
    24: "dup3",
    25: "fcntl",
    26: "inotify_init1",
    27: "inotify_add_watch",
    28: "inotify_rm_watch",
    29: "ioctl",
    30: "ioprio_set",
    31: "ioprio_get",
    32: "flock",
    33: "mknodat",
    34: "mkdirat",
    35: "unlinkat",
    36: "symlinkat",
    37: "linkat",
    38: "renameat",
    39: "umask",
    40: "mount",
    41: "umount2",
    42: "statfs",
    43: "fstatfs",
    44: "utime",
    45: "utimes",
    46: "access",
    47: "faccessat",
    48: "chdir",
    49: "fchdir",
    50: "chroot",
    51: "fchmod",
    52: "fchmodat",
    53: "fchownat",
    54: "fchown",
    55: "lchown",
    56: "chown",
    57: "openat",
    58: "close",
    59: "vhangup",
    60: "pipe2",
    61: "quotactl",
    62: "getdents64",
    63: "read",
    64: "write",
    65: "readv",
    66: "writev",
    67: "pread64",
    68: "pwrite64",
    69: "preadv",
    70: "pwritev",
    71: "sendfile",
    72: "pselect6",
    73: "ppoll",
    74: "signalfd4",
    75: "vmsplice",
    76: "splice",
    77: "tee",
    78: "readlinkat",
    79: "sync",
    80: "fsync",
    81: "fdatasync",
    82: "sync_file_range",
    83: "timerfd_create",
    84: "timerfd_settime",
    85: "timerfd_gettime",
    86: "utimensat",
    87: "acct",
    88: "capget",
    89: "capset",
    90: "personality",
    91: "exit",
    92: "exit_group",
    93: "waitid",
    94: "wait4",
    95: "kill",
    96: "killpg",
    97: "tkill",
    98: "tgkill",
    99: "sigaltstack",
    100: "rt_sigsuspend",
    101: "rt_sigaction",
    102: "rt_sgsuspend",
    103: "rt_sigpending",
    104: "rt_sigtimedwait",
    105: "rt_sigqueueinfo",
    106: "rt_sigprocmask",
    107: "getpending",
}


# ─── 数据模型 ────────────────────────────────────────────────────────


@dataclass
class BPFRule:
    """BPF 过滤器规则"""

    syscall_nr: int
    syscall_name: str
    action: SeccompAction
    conditions: List[Dict[str, Any]] = field(default_factory=list)
    description: str = ""


@dataclass
class SeccompAnalysisResult:
    """Seccomp 分析结果"""

    mode: SeccompMode = SeccompMode.DISABLED
    rules: List[BPFRule] = field(default_factory=list)
    allowed_syscalls: List[str] = field(default_factory=list)
    blocked_syscalls: List[str] = field(default_factory=list)
    bypass_vectors: List[Dict[str, Any]] = field(default_factory=list)
    sandbox_score: float = 0.0
    is_strict: bool = False
    has_notify: bool = False
    filter_coverage: float = 0.0


# ─── 危险和通常安全的 Syscalls ──────────────────────────────────────

DANGEROUS_SYSCALLS = {
    "execve",
    "execveat",
    "fork",
    "vfork",
    "clone",
    "ptrace",
    "mmap",
    "mprotect",
    "socket",
    "connect",
    "bind",
    "listen",
    "setuid",
    "setgid",
    "setreuid",
    "setregid",
    "unlink",
    "rename",
    "chmod",
    "chown",
    "open",
    "openat",
    "creat",
    "truncate",
}

SAFE_SYSCALLS = {
    "read",
    "write",
    "close",
    "exit",
    "exit_group",
    "brk",
    "mmap",
    "nanosleep",
    "getpid",
    "getuid",
    "getgid",
    "gettid",
}


# ─── Seccomp 分析器 ──────────────────────────────────────────────────


class SeccompAnalyzer:
    """Linux Seccomp-BPF 沙箱分析器"""

    def __init__(self, arch: str = "x86_64") -> None:
        """
        初始化分析器

        Args:
            arch: 架构 ('x86_64' 或 'aarch64')
        """
        self.arch = arch
        self._table = SYSCALL_TABLE_AARCH64 if arch == "aarch64" else SYSCALL_TABLE_X86_64

    def analyze(self, binary_data: bytes) -> SeccompAnalysisResult:
        """
        完整 Seccomp 分析

        Args:
            binary_data: ELF 二进制数据

        Returns:
            分析结果
        """
        result = SeccompAnalysisResult()

        # 检测 Seccomp 使用
        usage = self.detect_seccomp_usage(binary_data)
        result.mode = usage.get("mode", SeccompMode.DISABLED)
        result.is_strict = usage.get("is_strict", False)
        result.has_notify = usage.get("has_notify", False)

        # 检测 BPF 过滤器规则
        if result.mode == SeccompMode.FILTER:
            filter_section = self._find_filter_section(binary_data)
            if filter_section:
                rules = self.analyze_bpf_filter(filter_section)
                result.rules = rules
                result.allowed_syscalls = self.get_allowed_syscalls(rules)

        # 检查过滤器覆盖率
        coverage = self.check_filter_coverage(result.rules)
        result.filter_coverage = coverage.get("coverage_percent", 0.0)

        # 检测绕过向量
        result.bypass_vectors = self.detect_bypass_vectors(result.rules)

        # 评估沙箱强度
        result.sandbox_score = self.evaluate_sandbox_strength(
            {
                "mode": result.mode,
                "rules": result.rules,
                "bypass_vectors": result.bypass_vectors,
                "coverage": result.filter_coverage,
            }
        )

        return result

    def detect_seccomp_usage(self, binary_data: bytes) -> dict:
        """
        检测二进制中是否使用了 Seccomp

        Args:
            binary_data: ELF 二进制数据

        Returns:
            包含 mode, is_strict, has_notify 的字典
        """
        result = {
            "mode": SeccompMode.DISABLED,
            "is_strict": False,
            "has_notify": False,
        }

        # 检查字符串中的 seccomp 标志
        binary_lower = binary_data.lower()
        binary_str = binary_data.decode("utf-8", errors="ignore").lower()

        # 首先检查明确的 seccomp 标记
        if b"seccomp_mode_filter" in binary_lower or b"seccomp_filter" in binary_lower:
            result["mode"] = SeccompMode.FILTER

        if b"seccomp_mode_strict" in binary_lower or b"seccomp_strict" in binary_lower:
            result["is_strict"] = True
            result["mode"] = SeccompMode.STRICT

        if b"seccomp_ret_user_notif" in binary_lower or b"user_notif" in binary_lower:
            result["has_notify"] = True

        # 只有在明确包含 seccomp_mode 或 seccomp_filter/seccomp_strict 时才设置为 FILTER
        # 避免误报，不要仅因为包含 "seccomp" 就设置为 FILTER
        if result["mode"] == SeccompMode.DISABLED:
            if b"seccomp_mode" in binary_lower:
                result["mode"] = SeccompMode.FILTER

        return result

    def analyze_bpf_filter(self, filter_data: bytes) -> List[BPFRule]:
        """
        分析 BPF 过滤器数据

        Args:
            filter_data: BPF 过滤器原始字节

        Returns:
            BPF 规则列表
        """
        rules = []

        # 简化版本：从字符串和已知模式提取
        filter_str = filter_data.decode("utf-8", errors="ignore")

        # 尝试匹配常见的 BPF 规则模式
        patterns = [
            (r"allow\s+read", "read"),
            (r"allow\s+write", "write"),
            (r"allow\s+exit", "exit"),
            (r"allow\s+exit_group", "exit_group"),
            (r"block\s+(\w+)", None),
            (r"deny\s+(\w+)", None),
        ]

        for pattern, allowed_name in patterns:
            matches = re.finditer(pattern, filter_str, re.IGNORECASE)
            for match in matches:
                if allowed_name:
                    syscall_nr = self._get_syscall_number(allowed_name)
                    if syscall_nr >= 0:
                        rules.append(
                            BPFRule(
                                syscall_nr=syscall_nr,
                                syscall_name=allowed_name,
                                action=SeccompAction.ALLOW,
                                description=f"Allowed: {allowed_name}",
                            )
                        )

        # 如果没有找到规则，返回空列表
        return rules

    def check_filter_coverage(self, rules: List[BPFRule]) -> dict:
        """
        检查过滤器覆盖率

        Args:
            rules: BPF 规则列表

        Returns:
            包含覆盖率统计的字典
        """
        total_syscalls = len(self._table)
        covered_syscalls = len(set(r.syscall_nr for r in rules))
        coverage_percent = (covered_syscalls / total_syscalls * 100) if total_syscalls > 0 else 0

        allowed_count = len([r for r in rules if r.action == SeccompAction.ALLOW])
        blocked_count = len(
            [r for r in rules if r.action in (SeccompAction.KILL, SeccompAction.ERRNO)]
        )

        return {
            "total_syscalls": total_syscalls,
            "covered_syscalls": covered_syscalls,
            "coverage_percent": round(coverage_percent, 2),
            "allowed_count": allowed_count,
            "blocked_count": blocked_count,
        }

    def detect_bypass_vectors(self, rules: List[BPFRule]) -> List[Dict[str, Any]]:
        """
        检测潜在的绕过向量

        Args:
            rules: BPF 规则列表

        Returns:
            绕过向量列表
        """
        vectors = []
        allowed_names = {r.syscall_name for r in rules if r.action == SeccompAction.ALLOW}

        # 检测不完整的调用链
        dangerous_chains = [
            {
                "name": "execution_chain",
                "syscalls": ["fork", "execve"],
                "risk": "Process execution possible",
            },
            {
                "name": "network_chain",
                "syscalls": ["socket", "connect"],
                "risk": "Network communication possible",
            },
            {
                "name": "file_write_chain",
                "syscalls": ["open", "write"],
                "risk": "File write capability present",
            },
            {
                "name": "memory_rwx",
                "syscalls": ["mmap", "mprotect"],
                "risk": "RWX memory mapping possible",
            },
        ]

        for chain in dangerous_chains:
            if all(sc in allowed_names for sc in chain["syscalls"]):
                vectors.append(
                    {
                        "type": chain["name"],
                        "syscalls": chain["syscalls"],
                        "severity": "HIGH",
                        "description": chain["risk"],
                    }
                )

        # 检测默认 ALLOW (非常宽松)
        if len(rules) == 0 or len(allowed_names) > len(DANGEROUS_SYSCALLS):
            vectors.append(
                {
                    "type": "overly_permissive",
                    "severity": "CRITICAL",
                    "description": "Filter is overly permissive or allows all syscalls",
                }
            )

        return vectors

    def evaluate_sandbox_strength(self, analysis: dict) -> float:
        """
        评估沙箱强度 (0-100)

        Args:
            analysis: 包含分析信息的字典

        Returns:
            强度分数 (0-100)
        """
        score = 50.0  # 基础分

        mode = analysis.get("mode", SeccompMode.DISABLED)
        rules = analysis.get("rules", [])
        bypass_vectors = analysis.get("bypass_vectors", [])
        coverage = analysis.get("coverage", 0.0)

        # 模式评分
        if mode == SeccompMode.DISABLED:
            score -= 50
        elif mode == SeccompMode.STRICT:
            score += 30
        elif mode == SeccompMode.FILTER:
            score += 20
        elif mode == SeccompMode.NOTIFY:
            score += 25

        # 规则数量评分
        if len(rules) > 50:
            score += 15
        elif len(rules) > 20:
            score += 10
        elif len(rules) > 5:
            score += 5

        # 覆盖率评分
        score += coverage / 100 * 10

        # 绕过向量减分
        critical_bypasses = len([v for v in bypass_vectors if v.get("severity") == "CRITICAL"])
        high_bypasses = len([v for v in bypass_vectors if v.get("severity") == "HIGH"])

        score -= critical_bypasses * 20
        score -= high_bypasses * 10

        return max(0.0, min(100.0, score))

    def get_allowed_syscalls(self, rules: List[BPFRule]) -> List[str]:
        """
        获取允许的系统调用列表

        Args:
            rules: BPF 规则列表

        Returns:
            允许的 syscall 名称列表
        """
        return [r.syscall_name for r in rules if r.action == SeccompAction.ALLOW]

    # ─── 内部方法 ──────────────────────────────────────────────

    def _get_syscall_number(self, name: str) -> int:
        """获取 syscall 编号"""
        for nr, n in self._table.items():
            if n == name:
                return nr
        return -1

    def _find_filter_section(self, binary_data: bytes) -> Optional[bytes]:
        """从二进制中查找过滤器部分"""
        # 简化版本：查找包含 "filter" 字样的部分
        try:
            idx = binary_data.find(b"filter")
            if idx >= 0:
                return binary_data[max(0, idx - 100) : idx + 1000]
        except Exception as e:
            logger.debug(f"Failed to find filter section: {e}")

        return None

    def get_summary(self, result: SeccompAnalysisResult) -> Dict[str, Any]:
        """获取分析摘要"""
        return {
            "mode": result.mode.value,
            "is_strict": result.is_strict,
            "has_notify": result.has_notify,
            "sandbox_score": round(result.sandbox_score, 2),
            "total_rules": len(result.rules),
            "allowed_syscalls": result.allowed_syscalls,
            "filter_coverage": round(result.filter_coverage, 2),
            "bypass_vectors_count": len(result.bypass_vectors),
            "bypass_vectors": [
                {
                    "type": v.get("type"),
                    "severity": v.get("severity"),
                    "description": v.get("description"),
                }
                for v in result.bypass_vectors
            ],
        }

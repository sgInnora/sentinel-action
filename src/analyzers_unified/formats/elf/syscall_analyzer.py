#!/usr/bin/env python3
"""
系统调用链分析器
================

分析 ELF 二进制中的系统调用使用模式，检测危险调用链和参数。

分析能力:
- x86_64 / AArch64 syscall 号映射
- 危险 syscall 链检测 (mmap→mprotect→exec, fork→exec, socket→connect→send)
- syscall 参数验证 (来自符号表/字符串分析)
- MITRE ATT&CK 映射
- 权限提升链检测
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── Syscall 表 (x86_64 子集) ─────────────────────────────────────

SYSCALL_TABLE_X86_64: Dict[int, str] = {
    0: "read",
    1: "write",
    2: "open",
    3: "close",
    9: "mmap",
    10: "mprotect",
    11: "munmap",
    12: "brk",
    21: "access",
    22: "pipe",
    32: "dup",
    33: "dup2",
    35: "nanosleep",
    39: "getpid",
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
    56: "clone",
    57: "fork",
    58: "vfork",
    59: "execve",
    60: "exit",
    61: "wait4",
    62: "kill",
    78: "getdents",
    80: "chdir",
    82: "rename",
    83: "mkdir",
    84: "rmdir",
    85: "creat",
    86: "link",
    87: "unlink",
    88: "symlink",
    90: "chmod",
    92: "chown",
    101: "ptrace",
    102: "getuid",
    104: "getgid",
    105: "setuid",
    106: "setgid",
    113: "setreuid",
    114: "setregid",
    157: "prctl",
    186: "gettid",
    200: "tkill",
    217: "getdents64",
    257: "openat",
    281: "epoll_pwait",
    302: "prlimit64",
    318: "getrandom",
    322: "execveat",
    435: "clone3",
}

SYSCALL_TABLE_AARCH64: Dict[int, str] = {
    56: "openat",
    57: "close",
    63: "read",
    64: "write",
    93: "exit",
    94: "exit_group",
    117: "setresuid",
    119: "setresgid",
    172: "getpid",
    198: "socket",
    200: "bind",
    201: "listen",
    202: "accept",
    203: "connect",
    206: "sendto",
    207: "recvfrom",
    220: "clone",
    221: "execve",
    260: "wait4",
    222: "mmap",
    226: "mprotect",
    215: "munmap",
    261: "prlimit64",
    278: "getrandom",
    281: "execveat",
    435: "clone3",
}

# 反向映射: 名称 → 编号 (x86_64)
SYSCALL_NAME_TO_NR: Dict[str, int] = {v: k for k, v in SYSCALL_TABLE_X86_64.items()}


# ─── 数据模型 ─────────────────────────────────────────────────────


class SyscallRisk(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class SyscallUsage:
    """单个 syscall 使用记录"""

    name: str
    number: int = -1
    risk: SyscallRisk = SyscallRisk.LOW
    category: str = ""  # network, file, process, memory, privilege
    evidence: str = ""
    mitre_id: str = ""
    mitre_name: str = ""


@dataclass
class SyscallChain:
    """危险 syscall 链"""

    name: str
    syscalls: List[str]
    risk: SyscallRisk
    description: str
    mitre_id: str = ""
    mitre_name: str = ""


@dataclass
class SyscallAnalysis:
    """Syscall 分析结果"""

    detected_syscalls: List[SyscallUsage] = field(default_factory=list)
    detected_chains: List[SyscallChain] = field(default_factory=list)
    total_unique: int = 0
    risk_score: float = 0.0
    categories: Dict[str, int] = field(default_factory=dict)


# ─── Syscall 风险映射 ─────────────────────────────────────────────

SYSCALL_RISK_MAP: Dict[str, Tuple[SyscallRisk, str, str, str]] = {
    # (risk, category, mitre_id, mitre_name)
    "execve": (SyscallRisk.HIGH, "process", "T1059", "Command and Scripting Interpreter"),
    "execveat": (SyscallRisk.HIGH, "process", "T1059", "Command and Scripting Interpreter"),
    "fork": (SyscallRisk.MEDIUM, "process", "T1106", "Native API"),
    "vfork": (SyscallRisk.MEDIUM, "process", "T1106", "Native API"),
    "clone": (SyscallRisk.MEDIUM, "process", "T1106", "Native API"),
    "clone3": (SyscallRisk.MEDIUM, "process", "T1106", "Native API"),
    "ptrace": (SyscallRisk.HIGH, "debug", "T1622", "Debugger Evasion"),
    "mmap": (SyscallRisk.MEDIUM, "memory", "T1055", "Process Injection"),
    "mprotect": (SyscallRisk.HIGH, "memory", "T1055", "Process Injection"),
    "socket": (SyscallRisk.LOW, "network", "T1071", "Application Layer Protocol"),
    "connect": (SyscallRisk.MEDIUM, "network", "T1071", "Application Layer Protocol"),
    "bind": (SyscallRisk.MEDIUM, "network", "T1071", "Application Layer Protocol"),
    "listen": (SyscallRisk.HIGH, "network", "T1071", "Application Layer Protocol"),
    "accept": (SyscallRisk.HIGH, "network", "T1071", "Application Layer Protocol"),
    "sendto": (SyscallRisk.MEDIUM, "network", "T1048", "Exfiltration Over Alternative Protocol"),
    "recvfrom": (SyscallRisk.LOW, "network", "T1071", "Application Layer Protocol"),
    "setuid": (SyscallRisk.CRITICAL, "privilege", "T1548", "Abuse Elevation Control Mechanism"),
    "setgid": (SyscallRisk.CRITICAL, "privilege", "T1548", "Abuse Elevation Control Mechanism"),
    "setreuid": (SyscallRisk.CRITICAL, "privilege", "T1548", "Abuse Elevation Control Mechanism"),
    "setregid": (SyscallRisk.CRITICAL, "privilege", "T1548", "Abuse Elevation Control Mechanism"),
    "unlink": (SyscallRisk.LOW, "file", "T1070.004", "Indicator Removal: File Deletion"),
    "rename": (SyscallRisk.LOW, "file", "T1036", "Masquerading"),
    "chmod": (SyscallRisk.MEDIUM, "file", "T1222", "File and Directory Permissions Modification"),
    "chown": (SyscallRisk.MEDIUM, "file", "T1222", "File and Directory Permissions Modification"),
    "kill": (SyscallRisk.MEDIUM, "process", "T1489", "Service Stop"),
    "prctl": (SyscallRisk.LOW, "process", "T1622", "Debugger Evasion"),
    "dup2": (SyscallRisk.MEDIUM, "process", "T1059", "Command and Scripting Interpreter"),
    "dup": (SyscallRisk.LOW, "process", "T1106", "Native API"),
}


# ─── 危险 Syscall 链 ─────────────────────────────────────────────

DANGEROUS_CHAINS: List[Dict[str, Any]] = [
    {
        "name": "shellcode_injection",
        "syscalls": ["mmap", "mprotect"],
        "description": "mmap + mprotect RWX: 可能用于 shellcode 注入",
        "risk": SyscallRisk.CRITICAL,
        "mitre_id": "T1055",
        "mitre_name": "Process Injection",
    },
    {
        "name": "process_execution",
        "syscalls": ["fork", "execve"],
        "description": "fork + execve: 创建子进程执行程序",
        "risk": SyscallRisk.HIGH,
        "mitre_id": "T1059",
        "mitre_name": "Command and Scripting Interpreter",
    },
    {
        "name": "network_exfiltration",
        "syscalls": ["socket", "connect", "sendto"],
        "description": "socket + connect + sendto: 数据外泄链",
        "risk": SyscallRisk.HIGH,
        "mitre_id": "T1048",
        "mitre_name": "Exfiltration Over Alternative Protocol",
    },
    {
        "name": "reverse_shell",
        "syscalls": ["socket", "connect", "dup2", "execve"],
        "description": "socket + connect + dup2 + execve: 反弹 shell 模式",
        "risk": SyscallRisk.CRITICAL,
        "mitre_id": "T1059.004",
        "mitre_name": "Unix Shell",
    },
    {
        "name": "bind_shell",
        "syscalls": ["socket", "bind", "listen", "accept"],
        "description": "socket + bind + listen + accept: 后门监听",
        "risk": SyscallRisk.CRITICAL,
        "mitre_id": "T1571",
        "mitre_name": "Non-Standard Port",
    },
    {
        "name": "privilege_escalation",
        "syscalls": ["setuid", "execve"],
        "description": "setuid + execve: 提权后执行",
        "risk": SyscallRisk.CRITICAL,
        "mitre_id": "T1548",
        "mitre_name": "Abuse Elevation Control Mechanism",
    },
    {
        "name": "anti_debug_ptrace",
        "syscalls": ["ptrace", "prctl"],
        "description": "ptrace + prctl: 反调试技术",
        "risk": SyscallRisk.HIGH,
        "mitre_id": "T1622",
        "mitre_name": "Debugger Evasion",
    },
    {
        "name": "file_cleanup",
        "syscalls": ["unlink", "rename"],
        "description": "unlink + rename: 文件清理/痕迹消除",
        "risk": SyscallRisk.MEDIUM,
        "mitre_id": "T1070",
        "mitre_name": "Indicator Removal",
    },
]


# ─── 分析引擎 ─────────────────────────────────────────────────────


class SyscallChainAnalyzer:
    """系统调用链分析器"""

    def __init__(self, arch: str = "x86_64") -> None:
        """
        Args:
            arch: 'x86_64' 或 'aarch64'
        """
        self.arch = arch
        if arch == "aarch64":
            self._table = SYSCALL_TABLE_AARCH64
        else:
            self._table = SYSCALL_TABLE_X86_64

    def analyze_from_symbols(self, symbols: List[str]) -> SyscallAnalysis:
        """从符号表/字符串中分析 syscall 使用

        Args:
            symbols: 符号名列表 (函数名/字符串)

        Returns:
            分析结果
        """
        result = SyscallAnalysis()
        found_syscalls: Set[str] = set()

        for sym in symbols:
            sym_lower = sym.lower()
            # 检查是否是已知 syscall 名
            if sym_lower in SYSCALL_RISK_MAP:
                found_syscalls.add(sym_lower)
            # 检查 libc 包装函数
            elif sym_lower.startswith("__") and sym_lower.lstrip("_") in SYSCALL_RISK_MAP:
                found_syscalls.add(sym_lower.lstrip("_"))

        self._build_result(result, found_syscalls)
        return result

    def analyze_from_disassembly(self, disasm: str) -> SyscallAnalysis:
        """从反汇编文本中分析 syscall

        Args:
            disasm: 反汇编文本

        Returns:
            分析结果
        """
        result = SyscallAnalysis()
        found_syscalls: Set[str] = set()

        # 检测 x86_64: syscall 指令 + rax 设置
        if self.arch == "x86_64":
            # 模式: mov eax/rax, N 然后 syscall
            for match in re.finditer(
                r"mov\s+(?:eax|rax),\s*(0x)?([0-9a-fA-F]+).*?syscall",
                disasm,
                re.DOTALL,
            ):
                try:
                    is_hex = match.group(1) is not None  # captured "0x"
                    val = match.group(2)
                    nr = int(val, 16) if is_hex else int(val)
                    name = self._table.get(nr)
                    if name:
                        found_syscalls.add(name)
                except ValueError:
                    pass

        # 检测 ARM64: svc #0 + x8 设置
        elif self.arch == "aarch64":
            for match in re.finditer(
                r"mov\s+x8,\s*#?(0x)?([0-9a-fA-F]+).*?svc\s+#?0",
                disasm,
                re.DOTALL,
            ):
                try:
                    is_hex = match.group(1) is not None
                    val = match.group(2)
                    nr = int(val, 16) if is_hex else int(val)
                    name = self._table.get(nr)
                    if name:
                        found_syscalls.add(name)
                except ValueError:
                    pass

        # 同时匹配函数名引用
        for name in SYSCALL_RISK_MAP:
            pattern = rf"\b{re.escape(name)}\b"
            if re.search(pattern, disasm):
                found_syscalls.add(name)

        self._build_result(result, found_syscalls)
        return result

    def analyze_from_strings(self, strings: List[str]) -> SyscallAnalysis:
        """从二进制字符串中检测 syscall 相关信息

        Args:
            strings: 提取的字符串列表

        Returns:
            分析结果
        """
        result = SyscallAnalysis()
        found_syscalls: Set[str] = set()

        # 检查 /proc/self 路径 (反调试相关)
        proc_patterns = {
            "/proc/self/status": "ptrace",
            "/proc/self/maps": "ptrace",
            "/proc/self/exe": "ptrace",
        }

        for s in strings:
            for path, syscall_hint in proc_patterns.items():
                if path in s:
                    found_syscalls.add(syscall_hint)

            # shell 命令相关
            if any(cmd in s for cmd in ["/bin/sh", "/bin/bash", "/system/bin/sh"]):
                found_syscalls.add("execve")

        self._build_result(result, found_syscalls)
        return result

    def get_syscall_number(self, name: str) -> Optional[int]:
        """获取 syscall 编号

        Args:
            name: syscall 名称

        Returns:
            syscall 编号, 未找到返回 None
        """
        for nr, n in self._table.items():
            if n == name:
                return nr
        return None

    def get_syscall_name(self, number: int) -> Optional[str]:
        """获取 syscall 名称

        Args:
            number: syscall 编号

        Returns:
            syscall 名称, 未找到返回 None
        """
        return self._table.get(number)

    def get_summary(self, result: SyscallAnalysis) -> Dict[str, Any]:
        """获取分析摘要"""
        return {
            "total_unique_syscalls": result.total_unique,
            "detected_chains": len(result.detected_chains),
            "risk_score": round(result.risk_score, 2),
            "categories": result.categories,
            "chains": [
                {
                    "name": c.name,
                    "risk": c.risk.value,
                    "description": c.description,
                    "mitre_id": c.mitre_id,
                }
                for c in result.detected_chains
            ],
            "high_risk_syscalls": [
                u.name
                for u in result.detected_syscalls
                if u.risk in (SyscallRisk.HIGH, SyscallRisk.CRITICAL)
            ],
        }

    # ─── 内部方法 ──────────────────────────────────────────────

    def _build_result(self, result: SyscallAnalysis, found: Set[str]) -> None:
        """构建分析结果"""
        for name in sorted(found):
            info = SYSCALL_RISK_MAP.get(name)
            if info:
                risk, category, mitre_id, mitre_name = info
            else:
                risk, category, mitre_id, mitre_name = SyscallRisk.INFO, "other", "", ""

            result.detected_syscalls.append(
                SyscallUsage(
                    name=name,
                    number=self.get_syscall_number(name) or -1,
                    risk=risk,
                    category=category,
                    mitre_id=mitre_id,
                    mitre_name=mitre_name,
                )
            )

            cat = category
            result.categories[cat] = result.categories.get(cat, 0) + 1

        result.total_unique = len(found)

        # 检测危险链
        result.detected_chains = self._detect_chains(found)

        # 计算风险分数
        result.risk_score = self._calculate_risk(result)

    def _detect_chains(self, found: Set[str]) -> List[SyscallChain]:
        """检测危险 syscall 链"""
        chains = []
        for chain_def in DANGEROUS_CHAINS:
            required = chain_def["syscalls"]
            if all(s in found for s in required):
                chains.append(
                    SyscallChain(
                        name=chain_def["name"],
                        syscalls=required,
                        risk=chain_def["risk"],
                        description=chain_def["description"],
                        mitre_id=chain_def.get("mitre_id", ""),
                        mitre_name=chain_def.get("mitre_name", ""),
                    )
                )
        return chains

    @staticmethod
    def _calculate_risk(result: SyscallAnalysis) -> float:
        """计算风险分数 (0.0-10.0)"""
        score = 0.0

        risk_weights = {
            SyscallRisk.CRITICAL: 2.0,
            SyscallRisk.HIGH: 1.0,
            SyscallRisk.MEDIUM: 0.5,
            SyscallRisk.LOW: 0.1,
            SyscallRisk.INFO: 0.0,
        }

        for usage in result.detected_syscalls:
            score += risk_weights.get(usage.risk, 0)

        # 链额外加分
        chain_weights = {
            SyscallRisk.CRITICAL: 3.0,
            SyscallRisk.HIGH: 2.0,
            SyscallRisk.MEDIUM: 1.0,
        }
        for chain in result.detected_chains:
            score += chain_weights.get(chain.risk, 0)

        return min(10.0, score)

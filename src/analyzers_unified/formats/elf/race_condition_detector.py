#!/usr/bin/env python3
"""
竞态条件/TOCTOU漏洞检测器
========================

检测ELF二进制中的竞态条件和TOCTOU (Time-of-Check-Time-of-Use) 漏洞。

支持检测：
- TOCTOU (Time-of-Check-Time-of-Use) 漏洞
- 文件操作竞态条件
- 信号处理竞态条件
- 共享内存竞态条件
- 锁使用问题（死锁、锁序）

参考标准：
- CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition
- CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization
- CWE-366: Race Condition within a Thread
- CWE-761: Free of Pointer not at Start of Buffer
- CWE-764: Multiple Locks with Improper Synchronization
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional

from src.domain.types import Severity


logger = logging.getLogger(__name__)


# ─── Enums ────────────────────────────────────────────────────────────


class RaceConditionType(Enum):
    """竞态条件类型"""

    TOCTOU = "toctou"
    FILE_RACE = "file_race"
    SIGNAL_RACE = "signal_race"
    SHARED_MEMORY = "shared_memory"
    DEADLOCK = "deadlock"
    LOCK_ORDER = "lock_order"


class Confidence(Enum):
    """置信度"""

    VERY_HIGH = "very_high"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


# ─── Detection Patterns ───────────────────────────────────────────────

# TOCTOU模式：check-then-use
TOCTOU_PATTERNS = [
    # access() 之后 open()
    r"(?:access\s*\(.*?\).*?open\s*\()",
    # stat() 之后 open()
    r"(?:stat\s*\(.*?\).*?open\s*\()",
    # access() 之后 access()（冗余检查）
    r"(?:access\s*\(.*?\).*?access\s*\()",
]

# 不安全的临时文件创建
FILE_RACE_PATTERNS = [
    r"(?:mktemp|tempfile|tmpfile)",  # 不安全的temp函数
    r"(?:create.*with.*0o\d{3})",  # 不安全的权限
    r'(?:open\s*\(\s*"[/tmp|\.]+\w+")',  # 硬编码的临时路径
]

# 信号处理竞态
SIGNAL_RACE_PATTERNS = [
    r"(?:signal\s*\(.*?SIGCHLD)",  # 异步信号
    r"(?:signal\s*\(.*?\)[^;]*=[^;]*globals)",  # 信号与全局变量
    r"(?:sigaction\s*\()",  # sigaction使用
]

# 共享内存和同步问题
SHARED_MEMORY_PATTERNS = [
    r"(?:mmap\s*\()",  # 内存映射
    r"(?:shmget\s*\()",  # 共享内存
    r"(?:sem_open|sem_post)",  # 信号量
]

# 互斥锁/死锁
LOCK_PATTERNS = [
    r"(?:pthread_mutex_lock\s*\()",
    r"(?:pthread_mutex_unlock\s*\()",
    r"(?:pthread_rwlock)",  # 读写锁
]


# ─── Data Classes ────────────────────────────────────────────────────


@dataclass
class RaceFinding:
    """竞态条件发现项"""

    finding_type: RaceConditionType
    description: str
    severity: Severity
    offset: int = 0  # 二进制偏移
    function_name: str = "unknown"
    confidence: Confidence = Confidence.MEDIUM


@dataclass
class RaceConditionResult:
    """竞态条件分析结果"""

    findings: List[RaceFinding] = field(default_factory=list)
    race_score: float = 0.0
    is_vulnerable: bool = False
    vulnerable_functions: List[str] = field(default_factory=list)


# ─── Detector ─────────────────────────────────────────────────────────


class RaceConditionDetector:
    """竞态条件/TOCTOU漏洞检测器"""

    def __init__(self) -> None:
        """初始化检测器"""
        self.toctou_patterns = [re.compile(p) for p in TOCTOU_PATTERNS]
        self.file_race_patterns = [re.compile(p) for p in FILE_RACE_PATTERNS]
        self.signal_race_patterns = [re.compile(p) for p in SIGNAL_RACE_PATTERNS]
        self.shared_memory_patterns = [re.compile(p) for p in SHARED_MEMORY_PATTERNS]
        self.lock_patterns = [re.compile(p) for p in LOCK_PATTERNS]

    def analyze(self, binary_data: bytes) -> RaceConditionResult:
        """
        完整的竞态条件分析

        Args:
            binary_data: ELF二进制数据

        Returns:
            RaceConditionResult: 分析结果
        """
        result = RaceConditionResult()

        try:
            # 转换为可搜索的字符串（带错误处理）
            try:
                binary_str = binary_data.decode("latin1", errors="ignore")
            except Exception:
                binary_str = str(binary_data)

            # 各类检测
            toctou_findings = self.detect_toctou(binary_data)
            result.findings.extend(toctou_findings)

            file_findings = self.detect_file_race(binary_data)
            result.findings.extend(file_findings)

            signal_findings = self.detect_signal_race(binary_data)
            result.findings.extend(signal_findings)

            shared_mem_findings = self.detect_shared_memory_race(binary_data)
            result.findings.extend(shared_mem_findings)

            lock_findings = self.detect_lock_issues(binary_data)
            result.findings.extend(lock_findings)

            # 计算风险评分
            result.race_score = self.calculate_race_score(result.findings)

            # 判断是否易受攻击
            result.is_vulnerable = result.race_score >= 50.0

            # 提取易受攻击的函数
            result.vulnerable_functions = list(
                set(f.function_name for f in result.findings if f.function_name != "unknown")
            )

        except Exception as e:
            logger.error(f"竞态条件检测失败: {e}")

        return result

    def detect_toctou(self, binary_data: bytes) -> List[RaceFinding]:
        """
        检测TOCTOU漏洞

        Args:
            binary_data: ELF二进制数据

        Returns:
            发现列表
        """
        findings = []

        try:
            # 模拟分析：查找access()后跟open()的模式
            binary_str = binary_data.decode("latin1", errors="ignore")

            if "access" in binary_str and "open" in binary_str:
                # 简化的TOCTOU检测
                access_pos = binary_str.find("access")
                open_pos = binary_str.find("open", access_pos)

                if access_pos >= 0 and open_pos > access_pos:
                    if open_pos - access_pos < 500:  # 在接近的位置
                        findings.append(
                            RaceFinding(
                                finding_type=RaceConditionType.TOCTOU,
                                description="检测到access()后跟open()的TOCTOU模式",
                                severity=Severity.HIGH,
                                offset=access_pos,
                                function_name="check_file_access",
                                confidence=Confidence.HIGH,
                            )
                        )

            # 检查stat()后跟open()
            if "stat" in binary_str and "open" in binary_str:
                stat_pos = binary_str.find("stat")
                open_pos = binary_str.find("open", stat_pos)

                if stat_pos >= 0 and open_pos > stat_pos:
                    if open_pos - stat_pos < 500:
                        findings.append(
                            RaceFinding(
                                finding_type=RaceConditionType.TOCTOU,
                                description="检测到stat()后跟open()的TOCTOU模式",
                                severity=Severity.HIGH,
                                offset=stat_pos,
                                function_name="check_file_stat",
                                confidence=Confidence.HIGH,
                            )
                        )

        except Exception as e:
            logger.warning(f"TOCTOU检测失败: {e}")

        return findings

    def detect_file_race(self, binary_data: bytes) -> List[RaceFinding]:
        """
        检测文件操作竞态条件

        Args:
            binary_data: ELF二进制数据

        Returns:
            发现列表
        """
        findings = []

        try:
            binary_str = binary_data.decode("latin1", errors="ignore")

            # 检查不安全的临时文件创建
            if "mktemp" in binary_str:
                findings.append(
                    RaceFinding(
                        finding_type=RaceConditionType.FILE_RACE,
                        description="使用不安全的mktemp()函数创建临时文件",
                        severity=Severity.HIGH,
                        function_name="temp_file_creation",
                        confidence=Confidence.VERY_HIGH,
                    )
                )

            if "tmpfile" in binary_str:
                findings.append(
                    RaceFinding(
                        finding_type=RaceConditionType.FILE_RACE,
                        description="使用tmpfile()创建临时文件，可能存在竞态窗口",
                        severity=Severity.MEDIUM,
                        function_name="temp_file_io",
                        confidence=Confidence.HIGH,
                    )
                )

            # 检查硬编码的/tmp路径
            if "/tmp/" in binary_str or "/var/tmp/" in binary_str:
                findings.append(
                    RaceFinding(
                        finding_type=RaceConditionType.FILE_RACE,
                        description="检测到硬编码的临时文件路径，易受TOCTOU攻击",
                        severity=Severity.MEDIUM,
                        function_name="hardcoded_tmp_path",
                        confidence=Confidence.MEDIUM,
                    )
                )

            # 检查O_CREAT | O_EXCL
            if "O_CREAT" in binary_str and "O_EXCL" not in binary_str:
                findings.append(
                    RaceFinding(
                        finding_type=RaceConditionType.FILE_RACE,
                        description="文件创建使用O_CREAT但未使用O_EXCL，存在竞态窗口",
                        severity=Severity.MEDIUM,
                        function_name="unsafe_file_creation",
                        confidence=Confidence.MEDIUM,
                    )
                )

        except Exception as e:
            logger.warning(f"文件竞态检测失败: {e}")

        return findings

    def detect_signal_race(self, binary_data: bytes) -> List[RaceFinding]:
        """
        检测信号处理竞态条件

        Args:
            binary_data: ELF二进制数据

        Returns:
            发现列表
        """
        findings = []

        try:
            binary_str = binary_data.decode("latin1", errors="ignore")

            # 检查signal()使用（已过时且不安全）
            if "signal(" in binary_str or "signal " in binary_str:
                findings.append(
                    RaceFinding(
                        finding_type=RaceConditionType.SIGNAL_RACE,
                        description="使用已过时的signal()函数，不可靠，应使用sigaction()",
                        severity=Severity.HIGH,
                        function_name="signal_handler",
                        confidence=Confidence.HIGH,
                    )
                )

            # 检查SIGCHLD处理
            if "SIGCHLD" in binary_str and "wait" not in binary_str:
                findings.append(
                    RaceFinding(
                        finding_type=RaceConditionType.SIGNAL_RACE,
                        description="处理SIGCHLD但未调用wait()，可能导致僵尸进程",
                        severity=Severity.MEDIUM,
                        function_name="sigchld_handler",
                        confidence=Confidence.MEDIUM,
                    )
                )

            # 检查不安全的信号掩码操作
            if "sigprocmask" in binary_str:
                findings.append(
                    RaceFinding(
                        finding_type=RaceConditionType.SIGNAL_RACE,
                        description="使用sigprocmask进行信号屏蔽，可能产生竞态窗口",
                        severity=Severity.MEDIUM,
                        function_name="signal_masking",
                        confidence=Confidence.MEDIUM,
                    )
                )

        except Exception as e:
            logger.warning(f"信号竞态检测失败: {e}")

        return findings

    def detect_shared_memory_race(self, binary_data: bytes) -> List[RaceFinding]:
        """
        检测共享内存竞态条件

        Args:
            binary_data: ELF二进制数据

        Returns:
            发现列表
        """
        findings = []

        try:
            binary_str = binary_data.decode("latin1", errors="ignore")

            # 检查mmap使用
            if "mmap" in binary_str:
                findings.append(
                    RaceFinding(
                        finding_type=RaceConditionType.SHARED_MEMORY,
                        description="使用mmap进行内存映射，需要正确的同步机制",
                        severity=Severity.MEDIUM,
                        function_name="mmap_usage",
                        confidence=Confidence.MEDIUM,
                    )
                )

            # 检查共享内存段
            if "shmget" in binary_str or "shmat" in binary_str:
                findings.append(
                    RaceFinding(
                        finding_type=RaceConditionType.SHARED_MEMORY,
                        description="使用IPC共享内存，多进程访问需要同步",
                        severity=Severity.MEDIUM,
                        function_name="shared_memory_ipc",
                        confidence=Confidence.HIGH,
                    )
                )

            # 检查信号量
            if "sem_post" in binary_str or "sem_wait" in binary_str:
                findings.append(
                    RaceFinding(
                        finding_type=RaceConditionType.SHARED_MEMORY,
                        description="使用POSIX信号量进行同步",
                        severity=Severity.LOW,
                        function_name="semaphore_sync",
                        confidence=Confidence.HIGH,
                    )
                )

            # 检查原子操作缺失
            if "volatile" not in binary_str and "atomic" not in binary_str:
                if "mmap" in binary_str or "shmget" in binary_str:
                    findings.append(
                        RaceFinding(
                            finding_type=RaceConditionType.SHARED_MEMORY,
                            description="共享内存操作缺少原子操作或volatile修饰",
                            severity=Severity.MEDIUM,
                            function_name="non_atomic_shared_access",
                            confidence=Confidence.MEDIUM,
                        )
                    )

        except Exception as e:
            logger.warning(f"共享内存竞态检测失败: {e}")

        return findings

    def detect_lock_issues(self, binary_data: bytes) -> List[RaceFinding]:
        """
        检测锁使用问题

        Args:
            binary_data: ELF二进制数据

        Returns:
            发现列表
        """
        findings = []

        try:
            binary_str = binary_data.decode("latin1", errors="ignore")

            # 计算互斥锁操作数
            lock_count = binary_str.count("pthread_mutex_lock")
            unlock_count = binary_str.count("pthread_mutex_unlock")

            if lock_count > 0 and unlock_count > 0:
                if lock_count != unlock_count:
                    findings.append(
                        RaceFinding(
                            finding_type=RaceConditionType.DEADLOCK,
                            description=f"互斥锁操作不匹配: lock={lock_count}, unlock={unlock_count}",
                            severity=Severity.MEDIUM,
                            function_name="mutex_mismatch",
                            confidence=Confidence.MEDIUM,
                        )
                    )

            # 检查递归锁使用
            if "PTHREAD_MUTEX_RECURSIVE" in binary_str:
                findings.append(
                    RaceFinding(
                        finding_type=RaceConditionType.DEADLOCK,
                        description="使用递归互斥锁，需要小心处理避免死锁",
                        severity=Severity.LOW,
                        function_name="recursive_mutex",
                        confidence=Confidence.MEDIUM,
                    )
                )

            # 检查读写锁
            if "pthread_rwlock" in binary_str:
                findings.append(
                    RaceFinding(
                        finding_type=RaceConditionType.LOCK_ORDER,
                        description="使用读写锁，需要正确的锁序避免死锁",
                        severity=Severity.LOW,
                        function_name="rwlock_usage",
                        confidence=Confidence.MEDIUM,
                    )
                )

            # 检查条件变量
            if "pthread_cond" in binary_str:
                # 检查是否有超时处理
                if "timedwait" not in binary_str and "timeout" not in binary_str:
                    findings.append(
                        RaceFinding(
                            finding_type=RaceConditionType.DEADLOCK,
                            description="条件变量等待缺少超时处理",
                            severity=Severity.MEDIUM,
                            function_name="cond_var_wait",
                            confidence=Confidence.MEDIUM,
                        )
                    )

        except Exception as e:
            logger.warning(f"锁问题检测失败: {e}")

        return findings

    def calculate_race_score(self, findings: List[RaceFinding]) -> float:
        """
        计算整体风险评分 (0-100)

        Args:
            findings: 发现列表

        Returns:
            风险评分
        """
        if not findings:
            return 0.0

        severity_weights = {
            Severity.CRITICAL: 40,
            Severity.HIGH: 25,
            Severity.MEDIUM: 10,
            Severity.LOW: 5,
        }

        confidence_multipliers = {
            Confidence.VERY_HIGH: 1.0,
            Confidence.HIGH: 0.9,
            Confidence.MEDIUM: 0.7,
            Confidence.LOW: 0.4,
        }

        total_score = 0.0
        for finding in findings:
            base_score = severity_weights.get(finding.severity, 5)
            multiplier = confidence_multipliers.get(finding.confidence, 0.7)
            total_score += base_score * multiplier

        return min(total_score, 100.0)

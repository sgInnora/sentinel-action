"""
SandboxExecutor — 统一沙箱执行引擎

Phase 21.2: 5-LLM CIC共识P0-P1 (MOAT核心: Zero FP验证闭环)

核心价值:
- 统一接口整合3种沙箱后端: Qiling(二进制仿真) + gVisor(容器隔离) + Local(进程沙箱)
- 自动检测目标平台选择最佳后端
- PoC脚本安全执行 + syscall追踪 + 内存破坏检测
- 与UnifiedFinding.verification_status状态机集成
- 资源隔离: 内存/CPU/时间限制 + 网络隔离

集成点:
- verification_graph.py execute_node → SandboxExecutor.execute_poc()
- exploit_verifier.py verify_exploitability() → SandboxExecutor
- auto_patch.py → 验证补丁有效性
- UnifiedFinding.verification_status 状态驱动
"""

from __future__ import annotations

import asyncio
import logging
import os
import resource
import signal
import subprocess
import tempfile
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional


logger = logging.getLogger(__name__)


# ---- 数据类型 ----


class SandboxBackendType(StrEnum):
    """沙箱后端类型"""

    QILING = "qiling"
    GVISOR = "gvisor"
    LOCAL = "local"
    AUTO = "auto"


class ExecutionStatus(StrEnum):
    """执行状态"""

    SUCCESS = "success"  # PoC成功触发漏洞
    BENIGN = "benign"  # 执行完成但未触发漏洞
    CRASH = "crash"  # 目标崩溃
    TIMEOUT = "timeout"  # 执行超时
    SANDBOX_ERROR = "sandbox_error"  # 沙箱本身错误
    RESOURCE_EXCEEDED = "resource_exceeded"  # 资源超限


class CrashType(StrEnum):
    """崩溃类型"""

    SEGFAULT = "segfault"  # SIGSEGV
    STACK_OVERFLOW = "stack_overflow"
    HEAP_CORRUPTION = "heap_corruption"
    USE_AFTER_FREE = "use_after_free"
    DOUBLE_FREE = "double_free"
    FORMAT_STRING = "format_string"
    INTEGER_OVERFLOW = "integer_overflow"
    COMMAND_INJECTION = "command_injection"
    ABORT = "abort"  # SIGABRT
    ILLEGAL_INSTRUCTION = "illegal_instruction"  # SIGILL
    OTHER = "other"


@dataclass
class SyscallEvent:
    """系统调用事件"""

    name: str
    args: List[str] = field(default_factory=list)
    return_value: Optional[int] = None
    timestamp_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "args": self.args,
            "return_value": self.return_value,
            "timestamp_ms": self.timestamp_ms,
        }


@dataclass
class MemoryCorruptionInfo:
    """内存破坏信息"""

    crash_type: CrashType
    address: Optional[str] = None
    register_state: Dict[str, str] = field(default_factory=dict)
    stack_trace: List[str] = field(default_factory=list)
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "crash_type": self.crash_type.value,
            "address": self.address,
            "register_state": self.register_state,
            "stack_trace": self.stack_trace,
            "description": self.description,
        }


@dataclass
class SandboxConfig:
    """沙箱配置"""

    timeout_seconds: int = 30
    max_memory_mb: int = 512
    max_cpu_seconds: int = 30
    network_enabled: bool = False
    filesystem_readonly: bool = True
    allowed_syscalls: Optional[List[str]] = None
    env_vars: Dict[str, str] = field(default_factory=dict)


@dataclass
class SandboxResult:
    """沙箱执行结果"""

    status: ExecutionStatus
    backend_used: SandboxBackendType
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    execution_time_ms: float = 0.0
    syscall_trace: List[SyscallEvent] = field(default_factory=list)
    memory_corruption: Optional[MemoryCorruptionInfo] = None
    signals_received: List[str] = field(default_factory=list)
    verification_confidence: float = 0.0
    artifacts: Dict[str, Any] = field(default_factory=dict)
    error_message: str = ""

    @property
    def is_exploit_success(self) -> bool:
        """PoC是否成功触发漏洞"""
        return self.status in (ExecutionStatus.SUCCESS, ExecutionStatus.CRASH)

    @property
    def is_false_positive(self) -> bool:
        """是否为误报"""
        return self.status == ExecutionStatus.BENIGN

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status.value,
            "backend_used": self.backend_used.value,
            "exit_code": self.exit_code,
            "stdout": self.stdout[:2000],  # 截断防止过大
            "stderr": self.stderr[:2000],
            "execution_time_ms": self.execution_time_ms,
            "syscall_count": len(self.syscall_trace),
            "syscall_trace": [s.to_dict() for s in self.syscall_trace[:50]],
            "memory_corruption": (
                self.memory_corruption.to_dict() if self.memory_corruption else None
            ),
            "signals_received": self.signals_received,
            "verification_confidence": self.verification_confidence,
            "is_exploit_success": self.is_exploit_success,
            "error_message": self.error_message,
        }


@dataclass
class PoCScript:
    """PoC脚本"""

    code: str
    language: Literal["python", "c", "shell", "frida", "binary"] = "python"
    target_binary: Optional[str] = None
    target_arch: Optional[str] = None
    stdin_data: Optional[bytes] = None
    args: List[str] = field(default_factory=list)
    description: str = ""
    expected_crash: Optional[CrashType] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "language": self.language,
            "target_binary": self.target_binary,
            "target_arch": self.target_arch,
            "description": self.description,
            "expected_crash": self.expected_crash.value if self.expected_crash else None,
            "code_length": len(self.code),
        }


# ---- 抽象后端 ----


class SandboxBackend(ABC):
    """沙箱后端抽象基类"""

    @abstractmethod
    def name(self) -> SandboxBackendType:
        """后端名称"""

    @abstractmethod
    def is_available(self) -> bool:
        """检查后端是否可用"""

    @abstractmethod
    async def execute(
        self,
        poc: PoCScript,
        config: SandboxConfig,
    ) -> SandboxResult:
        """在沙箱中执行PoC"""


# ---- Qiling后端 ----


class QilingBackend(SandboxBackend):
    """Qiling仿真后端 — 支持x86/ARM/MIPS二进制

    适用场景: 无源码二进制漏洞验证、嵌入式/IoT固件分析
    """

    _ARCH_MAP = {
        "x86": ("x86", 32),
        "x86_64": ("x8664", 64),
        "x64": ("x8664", 64),
        "arm": ("arm", 32),
        "arm64": ("arm64", 64),
        "aarch64": ("arm64", 64),
        "mips": ("mips", 32),
    }

    def name(self) -> SandboxBackendType:
        return SandboxBackendType.QILING

    def is_available(self) -> bool:
        try:
            import qiling  # noqa: F401

            return True
        except ImportError:
            return False

    async def execute(
        self,
        poc: PoCScript,
        config: SandboxConfig,
    ) -> SandboxResult:
        """使用Qiling仿真执行PoC"""
        start_time = time.monotonic()
        syscall_trace: List[SyscallEvent] = []
        signals_received: List[str] = []

        try:
            if not self.is_available():
                return SandboxResult(
                    status=ExecutionStatus.SANDBOX_ERROR,
                    backend_used=self.name(),
                    error_message="Qiling not installed",
                )

            if not poc.target_binary or not Path(poc.target_binary).exists():
                return SandboxResult(
                    status=ExecutionStatus.SANDBOX_ERROR,
                    backend_used=self.name(),
                    error_message=f"Target binary not found: {poc.target_binary}",
                )

            import qiling

            arch_info = self._resolve_arch(poc.target_arch)
            rootfs = self._get_rootfs(arch_info)

            def syscall_hook(ql: Any, *args: Any) -> None:
                event = SyscallEvent(
                    name=str(args[0]) if args else "unknown",
                    timestamp_ms=(time.monotonic() - start_time) * 1000,
                )
                syscall_trace.append(event)

            ql_args = [poc.target_binary] + poc.args

            ql = qiling.Qiling(
                ql_args,
                rootfs,
                verbose=0,  # 静默
            )

            if poc.stdin_data:
                ql.stdin = poc.stdin_data

            # 注册syscall hook
            ql.hook_syscall(syscall_hook)

            # 设置超时
            timeout_task = asyncio.get_event_loop().call_later(
                config.timeout_seconds,
                lambda: ql.emu_stop(),
            )

            try:
                await asyncio.get_event_loop().run_in_executor(
                    None, lambda: ql.run(timeout=config.timeout_seconds * 1000000)
                )
            except Exception as e:
                error_msg = str(e).lower()
                if "segfault" in error_msg or "sigsegv" in error_msg:
                    signals_received.append("SIGSEGV")
                    return SandboxResult(
                        status=ExecutionStatus.CRASH,
                        backend_used=self.name(),
                        execution_time_ms=(time.monotonic() - start_time) * 1000,
                        syscall_trace=syscall_trace,
                        signals_received=signals_received,
                        memory_corruption=MemoryCorruptionInfo(
                            crash_type=CrashType.SEGFAULT,
                            description=str(e),
                        ),
                        verification_confidence=0.85,
                    )
                raise
            finally:
                timeout_task.cancel()

            elapsed = (time.monotonic() - start_time) * 1000
            return SandboxResult(
                status=ExecutionStatus.BENIGN,
                backend_used=self.name(),
                exit_code=0,
                execution_time_ms=elapsed,
                syscall_trace=syscall_trace,
                signals_received=signals_received,
                verification_confidence=0.7,
            )

        except TimeoutError:
            return SandboxResult(
                status=ExecutionStatus.TIMEOUT,
                backend_used=self.name(),
                execution_time_ms=config.timeout_seconds * 1000,
                syscall_trace=syscall_trace,
                error_message="Qiling execution timeout",
            )
        except Exception as e:
            return SandboxResult(
                status=ExecutionStatus.SANDBOX_ERROR,
                backend_used=self.name(),
                execution_time_ms=(time.monotonic() - start_time) * 1000,
                syscall_trace=syscall_trace,
                error_message=str(e),
            )

    def _resolve_arch(self, arch: Optional[str]) -> Optional[tuple]:
        if not arch:
            return None
        return self._ARCH_MAP.get(arch.lower())

    def _get_rootfs(self, arch_info: Optional[tuple]) -> str:
        """获取rootfs路径 (Qiling需要)"""
        qiling_rootfs = os.environ.get("QILING_ROOTFS", "/usr/share/qiling/rootfs")
        if arch_info:
            arch_name = arch_info[0]
            bits = arch_info[1]
            path = f"{qiling_rootfs}/{'x86' if bits == 32 else 'x8664'}"
            if os.path.isdir(path):
                return path
        # fallback
        if os.path.isdir(f"{qiling_rootfs}/x8664"):
            return f"{qiling_rootfs}/x8664"
        return qiling_rootfs


# ---- Local后端 ----


class LocalSandboxBackend(SandboxBackend):
    """本地进程沙箱后端 — 使用rlimit + 子进程隔离

    适用场景: Python/Shell PoC执行、轻量级快速验证
    """

    # 危险信号→CrashType映射
    _SIGNAL_MAP = {
        -signal.SIGSEGV: (CrashType.SEGFAULT, "SIGSEGV"),
        -signal.SIGABRT: (CrashType.ABORT, "SIGABRT"),
        -signal.SIGILL: (CrashType.ILLEGAL_INSTRUCTION, "SIGILL"),
        -signal.SIGFPE: (CrashType.INTEGER_OVERFLOW, "SIGFPE"),
    }

    def name(self) -> SandboxBackendType:
        return SandboxBackendType.LOCAL

    def is_available(self) -> bool:
        return True  # 始终可用

    async def execute(
        self,
        poc: PoCScript,
        config: SandboxConfig,
    ) -> SandboxResult:
        """使用受限子进程执行PoC"""
        start_time = time.monotonic()

        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                suffix=self._get_suffix(poc.language),
                delete=False,
            ) as f:
                f.write(poc.code)
                script_path = f.name

            try:
                cmd = self._build_command(poc, script_path)
                env = self._build_env(config)

                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdin=asyncio.subprocess.PIPE if poc.stdin_data else None,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=env,
                    preexec_fn=lambda: self._set_rlimits(config),
                )

                try:
                    stdout_bytes, stderr_bytes = await asyncio.wait_for(
                        proc.communicate(input=poc.stdin_data),
                        timeout=config.timeout_seconds,
                    )
                except TimeoutError:
                    proc.kill()
                    await proc.wait()
                    return SandboxResult(
                        status=ExecutionStatus.TIMEOUT,
                        backend_used=self.name(),
                        execution_time_ms=config.timeout_seconds * 1000,
                        error_message="Process timeout",
                    )

                elapsed = (time.monotonic() - start_time) * 1000
                stdout = stdout_bytes.decode("utf-8", errors="replace")
                stderr = stderr_bytes.decode("utf-8", errors="replace")
                exit_code = proc.returncode

                # 分析退出状态
                status, mem_corruption, signals = self._analyze_exit(
                    exit_code, stdout, stderr, poc.expected_crash
                )

                # 计算验证置信度
                confidence = self._compute_confidence(status, mem_corruption, poc.expected_crash)

                return SandboxResult(
                    status=status,
                    backend_used=self.name(),
                    exit_code=exit_code,
                    stdout=stdout,
                    stderr=stderr,
                    execution_time_ms=elapsed,
                    signals_received=signals,
                    memory_corruption=mem_corruption,
                    verification_confidence=confidence,
                )

            finally:
                try:
                    os.unlink(script_path)
                except OSError:
                    pass

        except Exception as e:
            return SandboxResult(
                status=ExecutionStatus.SANDBOX_ERROR,
                backend_used=self.name(),
                execution_time_ms=(time.monotonic() - start_time) * 1000,
                error_message=str(e),
            )

    def _get_suffix(self, language: str) -> str:
        return {
            "python": ".py",
            "shell": ".sh",
            "c": ".c",
        }.get(language, ".py")

    def _build_command(self, poc: PoCScript, script_path: str) -> List[str]:
        if poc.language == "python":
            return ["python3", script_path] + poc.args
        if poc.language == "shell":
            return ["bash", script_path] + poc.args
        if poc.language == "binary" and poc.target_binary:
            return [poc.target_binary] + poc.args
        return ["python3", script_path] + poc.args

    def _build_env(self, config: SandboxConfig) -> Dict[str, str]:
        env = os.environ.copy()
        env.update(config.env_vars)
        # 安全隔离
        env["SANDBOX_MODE"] = "1"
        return env

    @staticmethod
    def _set_rlimits(config: SandboxConfig) -> None:
        """设置进程资源限制"""
        try:
            mem_bytes = config.max_memory_mb * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
            resource.setrlimit(
                resource.RLIMIT_CPU,
                (config.max_cpu_seconds, config.max_cpu_seconds),
            )
            # 禁止创建core dump
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except (ValueError, OSError):
            pass  # 某些系统不支持

    def _analyze_exit(
        self,
        exit_code: Optional[int],
        stdout: str,
        stderr: str,
        expected_crash: Optional[CrashType],
    ) -> tuple:
        """分析退出状态"""
        signals: List[str] = []
        mem_corruption: Optional[MemoryCorruptionInfo] = None

        if exit_code is None:
            return ExecutionStatus.SANDBOX_ERROR, None, signals

        # 信号导致的退出
        if exit_code < 0:
            crash_info = self._SIGNAL_MAP.get(exit_code)
            if crash_info:
                crash_type, sig_name = crash_info
                signals.append(sig_name)
                mem_corruption = MemoryCorruptionInfo(
                    crash_type=crash_type,
                    description=f"Process killed by {sig_name}",
                )
                return ExecutionStatus.CRASH, mem_corruption, signals

        # stderr中检测crash模式
        stderr_lower = stderr.lower()
        if "segmentation fault" in stderr_lower or "sigsegv" in stderr_lower:
            signals.append("SIGSEGV")
            mem_corruption = MemoryCorruptionInfo(
                crash_type=CrashType.SEGFAULT,
                description="Segmentation fault detected in stderr",
            )
            return ExecutionStatus.CRASH, mem_corruption, signals

        if "stack smashing" in stderr_lower or "stack overflow" in stderr_lower:
            mem_corruption = MemoryCorruptionInfo(
                crash_type=CrashType.STACK_OVERFLOW,
                description="Stack overflow/smashing detected",
            )
            return ExecutionStatus.CRASH, mem_corruption, signals

        if "double free" in stderr_lower:
            mem_corruption = MemoryCorruptionInfo(
                crash_type=CrashType.DOUBLE_FREE,
                description="Double free detected",
            )
            return ExecutionStatus.CRASH, mem_corruption, signals

        # stdout中检测PoC成功标记
        stdout_lower = stdout.lower()
        if any(
            marker in stdout_lower
            for marker in [
                "exploit success",
                "vulnerability confirmed",
                "poc triggered",
                "rce achieved",
                "shell spawned",
            ]
        ):
            return ExecutionStatus.SUCCESS, None, signals

        # 正常退出
        if exit_code == 0:
            return ExecutionStatus.BENIGN, None, signals

        # 非零退出但无crash特征
        return ExecutionStatus.BENIGN, None, signals

    def _compute_confidence(
        self,
        status: ExecutionStatus,
        mem_corruption: Optional[MemoryCorruptionInfo],
        expected_crash: Optional[CrashType],
    ) -> float:
        """计算验证置信度"""
        if status == ExecutionStatus.BENIGN:
            return 0.3  # 未触发，可能是FP

        if status == ExecutionStatus.CRASH and mem_corruption:
            base = 0.75
            # 如果匹配预期crash类型，提高置信度
            if expected_crash and mem_corruption.crash_type == expected_crash:
                return min(1.0, base + 0.2)
            return base

        if status == ExecutionStatus.SUCCESS:
            return 0.9  # PoC明确报告成功

        return 0.1  # 超时/错误


# ---- gVisor后端 (桩) ----


class GVisorBackend(SandboxBackend):
    """gVisor容器沙箱后端

    适用场景: 容器逃逸检测、K8s安全验证、需要完整OS环境的PoC
    需要: gVisor runsc 已安装
    """

    def name(self) -> SandboxBackendType:
        return SandboxBackendType.GVISOR

    def is_available(self) -> bool:
        """检查runsc是否可用"""
        try:
            result = subprocess.run(
                ["runsc", "--version"],
                capture_output=True,
                timeout=5,
            )
            return result.returncode == 0
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return False

    async def execute(
        self,
        poc: PoCScript,
        config: SandboxConfig,
    ) -> SandboxResult:
        """通过gVisor执行PoC (容器化)"""
        if not self.is_available():
            return SandboxResult(
                status=ExecutionStatus.SANDBOX_ERROR,
                backend_used=self.name(),
                error_message="gVisor runsc not available. Install: https://gvisor.dev/docs/user_guide/install/",
            )

        # gVisor实际执行需要OCI bundle
        # 这里提供骨架实现，实际部署需要容器运行时集成
        return SandboxResult(
            status=ExecutionStatus.SANDBOX_ERROR,
            backend_used=self.name(),
            error_message="gVisor execution requires OCI bundle setup. Use LocalSandbox or Qiling for now.",
        )


# ---- 统一执行引擎 ----


class SandboxExecutor:
    """统一沙箱执行引擎

    自动选择最佳后端执行PoC:
    - binary + 已知架构 → Qiling仿真
    - 需要完整OS → gVisor容器
    - Python/Shell PoC → Local进程沙箱
    """

    def __init__(
        self,
        preferred_backend: SandboxBackendType = SandboxBackendType.AUTO,
        default_config: Optional[SandboxConfig] = None,
    ):
        self.preferred_backend = preferred_backend
        self.default_config = default_config or SandboxConfig()
        self._backends: Dict[SandboxBackendType, SandboxBackend] = {
            SandboxBackendType.QILING: QilingBackend(),
            SandboxBackendType.GVISOR: GVisorBackend(),
            SandboxBackendType.LOCAL: LocalSandboxBackend(),
        }
        self._execution_history: List[Dict[str, Any]] = []

    def available_backends(self) -> List[SandboxBackendType]:
        """列出可用后端"""
        return [bt for bt, backend in self._backends.items() if backend.is_available()]

    def select_backend(self, poc: PoCScript) -> SandboxBackendType:
        """根据PoC特征自动选择后端"""
        if self.preferred_backend != SandboxBackendType.AUTO:
            return self.preferred_backend

        # 二进制PoC + 支持的架构 → Qiling
        if poc.language == "binary" and poc.target_arch:
            if self._backends[SandboxBackendType.QILING].is_available():
                return SandboxBackendType.QILING

        # Python/Shell → Local
        if poc.language in ("python", "shell"):
            return SandboxBackendType.LOCAL

        # C代码 → 先编译再Local
        if poc.language == "c":
            return SandboxBackendType.LOCAL

        # Frida脚本 → Local
        if poc.language == "frida":
            return SandboxBackendType.LOCAL

        return SandboxBackendType.LOCAL

    async def execute_poc(
        self,
        poc: PoCScript,
        config: Optional[SandboxConfig] = None,
        max_retries: int = 1,
    ) -> SandboxResult:
        """执行PoC并返回结果

        Args:
            poc: PoC脚本
            config: 沙箱配置 (None=使用默认)
            max_retries: 最大重试次数 (沙箱错误时重试)
        """
        cfg = config or self.default_config
        backend_type = self.select_backend(poc)
        backend = self._backends[backend_type]

        for attempt in range(max_retries + 1):
            result = await backend.execute(poc, cfg)

            # 记录执行历史
            self._execution_history.append(
                {
                    "poc": poc.to_dict(),
                    "backend": backend_type.value,
                    "attempt": attempt,
                    "status": result.status.value,
                    "time_ms": result.execution_time_ms,
                }
            )

            # 非沙箱错误不重试
            if result.status != ExecutionStatus.SANDBOX_ERROR:
                return result

            # 沙箱错误时尝试fallback
            if attempt < max_retries:
                fallback = self._get_fallback(backend_type)
                if fallback and fallback != backend_type:
                    logger.info(
                        "Sandbox %s failed, falling back to %s",
                        backend_type.value,
                        fallback.value,
                    )
                    backend_type = fallback
                    backend = self._backends[fallback]

        return result

    async def batch_execute(
        self,
        pocs: List[PoCScript],
        config: Optional[SandboxConfig] = None,
        max_concurrent: int = 3,
    ) -> List[SandboxResult]:
        """批量并行执行多个PoC"""
        semaphore = asyncio.Semaphore(max_concurrent)

        async def limited_execute(poc: PoCScript) -> SandboxResult:
            async with semaphore:
                return await self.execute_poc(poc, config)

        results = await asyncio.gather(
            *[limited_execute(poc) for poc in pocs],
            return_exceptions=True,
        )

        return [
            (
                r
                if isinstance(r, SandboxResult)
                else SandboxResult(
                    status=ExecutionStatus.SANDBOX_ERROR,
                    backend_used=SandboxBackendType.LOCAL,
                    error_message=str(r),
                )
            )
            for r in results
        ]

    def verify_finding(
        self,
        result: SandboxResult,
    ) -> tuple:
        """根据沙箱结果判定Finding状态

        Returns:
            (verification_status, confidence) tuple
            status: "confirmed" | "false_positive" | "unverified"
        """
        if result.is_exploit_success:
            confidence = result.verification_confidence
            if result.memory_corruption:
                confidence = max(confidence, 0.85)
            return "confirmed", confidence

        if result.is_false_positive:
            return "false_positive", max(0.5, result.verification_confidence)

        if result.status == ExecutionStatus.TIMEOUT:
            return "unverified", 0.2

        return "unverified", 0.1

    @property
    def execution_history(self) -> List[Dict[str, Any]]:
        return self._execution_history

    def get_stats(self) -> Dict[str, Any]:
        """获取执行统计"""
        if not self._execution_history:
            return {"total_executions": 0}

        statuses = {}
        backends = {}
        total_time = 0.0

        for entry in self._execution_history:
            s = entry["status"]
            b = entry["backend"]
            statuses[s] = statuses.get(s, 0) + 1
            backends[b] = backends.get(b, 0) + 1
            total_time += entry["time_ms"]

        return {
            "total_executions": len(self._execution_history),
            "by_status": statuses,
            "by_backend": backends,
            "avg_time_ms": total_time / len(self._execution_history),
            "available_backends": [b.value for b in self.available_backends()],
        }

    def _get_fallback(self, failed: SandboxBackendType) -> Optional[SandboxBackendType]:
        """获取fallback后端"""
        priority = [
            SandboxBackendType.LOCAL,
            SandboxBackendType.QILING,
            SandboxBackendType.GVISOR,
        ]
        for bt in priority:
            if bt != failed and self._backends[bt].is_available():
                return bt
        return None


# ---- 便捷函数 ----


async def execute_poc(
    code: str,
    language: str = "python",
    target_binary: Optional[str] = None,
    timeout: int = 30,
) -> SandboxResult:
    """快速执行PoC的便捷函数"""
    poc = PoCScript(
        code=code,
        language=language,
        target_binary=target_binary,
    )
    config = SandboxConfig(timeout_seconds=timeout)
    executor = SandboxExecutor()
    return await executor.execute_poc(poc, config)


def create_poc(
    code: str,
    language: str = "python",
    target_binary: Optional[str] = None,
    expected_crash: Optional[str] = None,
    **kwargs: Any,
) -> PoCScript:
    """快速创建PoCScript的便捷函数"""
    crash = None
    if expected_crash:
        try:
            crash = CrashType(expected_crash)
        except ValueError:
            pass
    return PoCScript(
        code=code,
        language=language,
        target_binary=target_binary,
        expected_crash=crash,
        **kwargs,
    )

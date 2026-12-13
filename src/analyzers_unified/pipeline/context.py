"""
PipelineContext - 跨阶段共享分析上下文
======================================

所有 Pipeline Stage 共享的数据容器。每个 Stage 读取前序结果，
写入自身分析结果，供后续 Stage 使用。

设计原则:
- 组合 UIR（不继承），保持松耦合
- 每个字段有明确的生产者 Stage
- 支持序列化（JSON/Dict）用于断点恢复
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, StrEnum
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional, Set


logger = logging.getLogger(__name__)


class StageStatus(StrEnum):
    """Stage 执行状态。"""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class AnalysisMode(StrEnum):
    """分析模式。"""

    QUICK = "quick"  # 仅静态分析 + 报告
    STANDARD = "standard"  # 静态 + JNI/SO + 报告
    DEEP = "deep"  # 全 7 阶段
    SECURITY = "security"  # 安全审计模式（重点漏洞+交叉验证）


class TargetType(StrEnum):
    """分析目标类型。"""

    APK = "apk"
    ELF = "elf"
    PE = "pe"
    MACHO = "macho"
    SO = "so"
    BINARY = "binary"


@dataclass
class FunctionInfo:
    """从静态分析中提取的函数信息。"""

    name: str
    address: int
    size: int = 0
    calling_convention: str = ""
    params: List[str] = field(default_factory=list)
    is_imported: bool = False
    is_exported: bool = False
    tags: Set[str] = field(default_factory=set)  # "crypto", "network", "jni", etc.

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "address": f"0x{self.address:x}",
            "size": self.size,
            "calling_convention": self.calling_convention,
            "params": self.params,
            "is_imported": self.is_imported,
            "is_exported": self.is_exported,
            "tags": list(self.tags),
        }


# ── backend_status tri-state (P2-3, G3 anti-deception) ──────────────────────────
# Every finding declares HOW it was produced. The report layer counts only "real"
# findings; "simulated" (mock/fake backend) is REJECTED (anti-deception: a simulated
# backend must never masquerade as a real finding); "skipped" = a check that could not
# run (no device/unavailable) — informational, not a finding.
_BACKEND_STATUS_NORMALIZE = {
    "real": "real",
    "static": "real",  # a static detection IS a real finding
    "dynamic": "real",
    "verified": "real",
    "simulated": "simulated",
    "simulated_api": "simulated",
    "mock": "simulated",
    "fake": "simulated",
    "stub": "simulated",
    "unavailable": "skipped",
    "skipped": "skipped",
    "error": "skipped",
    "static-empty": "skipped",
}


def normalize_backend_status(raw: Any) -> str:
    """Map any backend_status spelling to the tri-state {real, simulated, skipped}.
    An absent/unknown value is treated as 'real' (the finding came from a real stage);
    only an EXPLICIT simulated marker is rejected downstream."""
    if not raw:
        return "real"
    return _BACKEND_STATUS_NORMALIZE.get(str(raw).strip().lower(), "real")


@dataclass
class VulnerabilityInfo:
    """发现的漏洞信息。"""

    vuln_id: str
    title: str
    severity: str  # CRITICAL/HIGH/MEDIUM/LOW/INFO
    cvss_score: float = 0.0
    description: str = ""
    location: str = ""
    evidence: str = ""
    stage_source: str = ""  # 哪个 Stage 发现的
    confidence: float = 0.0
    cwe_id: str = ""
    verified: bool = False
    backend_status: str = "real"  # real | simulated | skipped (G3 anti-deception)
    suppression_reason: str = (
        ""  # P4-3: why this landed in the 'suppressed' column (FP rule / G3 / skip)
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vuln_id": self.vuln_id,
            "title": self.title,
            "severity": self.severity,
            "cvss_score": self.cvss_score,
            "description": self.description,
            "location": self.location,
            "evidence": self.evidence,
            "stage_source": self.stage_source,
            "confidence": self.confidence,
            "cwe_id": self.cwe_id,
            "verified": self.verified,
            "backend_status": self.backend_status,
            "suppression_reason": self.suppression_reason,
        }


@dataclass
class HookResult:
    """Frida Hook 结果。"""

    function_name: str
    hook_type: str  # "intercept", "replace", "stalker"
    captured_data: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "function_name": self.function_name,
            "hook_type": self.hook_type,
            "captured_count": len(self.captured_data),
            "error": self.error,
        }


@dataclass
class ProtocolInfo:
    """协议分析结果。"""

    protocol_name: str = ""
    message_format: str = ""  # "TLV", "protobuf", "JSON", "custom"
    encryption: str = ""
    fields: List[Dict[str, Any]] = field(default_factory=list)
    raw_evidence: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "protocol_name": self.protocol_name,
            "message_format": self.message_format,
            "encryption": self.encryption,
            "fields_count": len(self.fields),
        }


@dataclass
class StageRecord:
    """单个 Stage 的执行记录。"""

    name: str
    status: StageStatus = StageStatus.PENDING
    start_time: Optional[float] = None
    end_time: Optional[float] = None
    error_message: Optional[str] = None
    result_summary: str = ""

    @property
    def duration_seconds(self) -> float:
        if self.start_time and self.end_time:
            return self.end_time - self.start_time
        return 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status.value,
            "duration_seconds": round(self.duration_seconds, 2),
            "error_message": self.error_message,
            "result_summary": self.result_summary,
        }


# Profiles that imply web3/wallet analysis: web3-relevant stages run even without a
# device, and conditional MITM CA injection is enabled (Layer 1.5).
WEB3_PROFILES = ("wallet", "defi", "web3")
VALID_PROFILES = ("generic",) + WEB3_PROFILES


@dataclass
class PipelineConfig:
    """Pipeline 配置。"""

    mode: AnalysisMode = AnalysisMode.STANDARD
    output_dir: str = ""
    max_stage_timeout: int = 600  # 单阶段超时（秒）
    enable_dynamic: bool = False  # 默认不启用动态分析（需设备）
    llm_models_count: int = 3  # 交叉验证使用的 LLM 数量
    consensus_threshold: float = 0.67  # 共识阈值
    # target_profile drives profile-aware stage routing (P2-2). 'generic' = current
    # behavior; web3/wallet/defi enable secret_scan + the web3 probe (+ conditional CA).
    target_profile: Literal["generic", "wallet", "defi", "web3"] = "generic"
    skip_stages: List[str] = field(default_factory=list)
    extra_options: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.target_profile not in VALID_PROFILES:
            raise ValueError(
                f"invalid target_profile {self.target_profile!r}; expected one of {VALID_PROFILES}"
            )

    def stages_for_mode(self) -> List[str]:
        """根据模式返回要执行的 Stage 列表。"""
        all_stages = [
            "unpack",
            "static_analysis",
            "jni_analysis",
            "dynamic_hook",
            "secret_scan",
            "protocol_analysis",
            "cross_validation",
            "compliance",
            "report",
        ]

        if self.mode == AnalysisMode.QUICK:
            stages = ["unpack", "static_analysis", "report"]
        elif self.mode == AnalysisMode.STANDARD:
            stages = ["unpack", "static_analysis", "jni_analysis", "secret_scan", "report"]
        elif self.mode == AnalysisMode.SECURITY:
            stages = [
                "unpack",
                "static_analysis",
                "jni_analysis",
                "secret_scan",
                "protocol_analysis",
                "cross_validation",
                "compliance",
                "report",
            ]
        else:  # DEEP
            stages = list(all_stages)
            if not self.enable_dynamic:
                stages.remove("dynamic_hook")

        # P2-2: web3/wallet/defi profiles always enable the web3-relevant stages
        # (secret_scan + the dynamic_hook-hosted web3 probe), even without a device —
        # dynamic_hook's should_skip lets it run static-only for these profiles.
        if self.target_profile in WEB3_PROFILES:
            enabled = set(stages) | {"secret_scan", "dynamic_hook"}
            stages = [s for s in all_stages if s in enabled]
        return stages

    def to_dict(self) -> Dict[str, Any]:
        return {
            "mode": self.mode.value,
            "output_dir": self.output_dir,
            "max_stage_timeout": self.max_stage_timeout,
            "enable_dynamic": self.enable_dynamic,
            "llm_models_count": self.llm_models_count,
            "consensus_threshold": self.consensus_threshold,
            "target_profile": self.target_profile,
            "skip_stages": self.skip_stages,
        }


@dataclass
class PipelineContext:
    """端到端分析管道的共享上下文。

    所有 Stage 通过这个对象传递数据。
    """

    # ---- 输入 ----
    target_path: str = ""
    target_type: TargetType = TargetType.BINARY
    config: PipelineConfig = field(default_factory=PipelineConfig)

    # ---- Stage 1: Unpack 结果 ----
    unpacked_dir: str = ""
    binary_files: List[str] = field(default_factory=list)  # .so/.elf/.exe 列表
    manifest_info: Dict[str, Any] = field(default_factory=dict)
    package_name: str = ""
    target_sdk: int = 0

    # ---- Stage 2: Static Analysis 结果 ----
    functions: List[FunctionInfo] = field(default_factory=list)
    strings: List[str] = field(default_factory=list)
    imports: List[str] = field(default_factory=list)
    exports: List[str] = field(default_factory=list)
    sections: List[Dict[str, Any]] = field(default_factory=list)
    security_features: Dict[str, bool] = field(default_factory=dict)

    # ---- Stage 3: JNI/SO Analysis 结果 ----
    jni_methods: List[Dict[str, Any]] = field(default_factory=list)
    native_libraries: List[Dict[str, Any]] = field(default_factory=list)
    crypto_findings: List[Dict[str, Any]] = field(default_factory=list)

    # ---- Stage 4: Dynamic Hook 结果 ----
    hook_results: List[HookResult] = field(default_factory=list)
    runtime_data: Dict[str, Any] = field(default_factory=dict)

    # ---- Stage 5: Protocol Analysis 结果 ----
    protocols: List[ProtocolInfo] = field(default_factory=list)

    # ---- Stage 6: Cross Validation 结果 ----
    validation_results: Dict[str, Any] = field(default_factory=dict)

    # ---- Stage 7: Compliance 结果 (ComplianceStage, P4 MASVS integration) ----
    masvs_results: Dict[str, Any] = field(default_factory=dict)  # per-category scores
    compliance_matrix: Dict[str, Any] = field(default_factory=dict)  # 6-framework mapping

    # ---- 累积：漏洞列表 (P2-3 G3: vulnerabilities 仅含 backend_status=real 的真实发现) ----
    vulnerabilities: List[VulnerabilityInfo] = field(default_factory=list)
    # quarantine: simulated/mock findings are rejected at the source (add_vulnerability)
    # so NO consumer (CLI / log / cross_validation / report) ever counts them as real.
    rejected_findings: List[VulnerabilityInfo] = field(default_factory=list)  # simulated
    skipped_findings: List[VulnerabilityInfo] = field(default_factory=list)  # could not run
    suppressed_findings: List[VulnerabilityInfo] = field(
        default_factory=list
    )  # FP-suppressed (P4-3)

    # ---- 资源追踪 ----
    temp_dirs: List[str] = field(default_factory=list)  # 统一追踪临时目录

    # ---- 执行元数据 ----
    pipeline_id: str = ""
    start_time: Optional[float] = None
    end_time: Optional[float] = None
    stage_records: List[StageRecord] = field(default_factory=list)

    # ---- 并发锁 (延迟初始化，避免 dataclass 序列化问题) ----
    _lock: Optional[asyncio.Lock] = field(default=None, repr=False, compare=False)

    @property
    def lock(self) -> asyncio.Lock:
        """延迟初始化的并发锁，保护共享集合的并发修改。"""
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    def get_high_value_targets(self) -> List[FunctionInfo]:
        """从静态分析结果中提取高价值 hook 目标。"""
        high_value_tags = {"crypto", "network", "jni", "protocol", "auth", "payment"}
        targets = []
        for func in self.functions:
            if func.tags & high_value_tags:
                targets.append(func)
        if not targets:
            crypto_keywords = [
                "encrypt",
                "decrypt",
                "sign",
                "verify",
                "pack",
                "unpack",
                "seal",
                "unseal",
                "cipher",
                "hash",
                "hmac",
                "aes",
                "rsa",
                "ssl",
                "tls",
                "handshake",
                "key",
            ]
            for func in self.functions:
                name_lower = func.name.lower()
                if any(kw in name_lower for kw in crypto_keywords):
                    func.tags.add("crypto")
                    targets.append(func)
        return targets

    def add_vulnerability(self, vuln: VulnerabilityInfo) -> None:
        """添加漏洞，自动去重 + P2-3 源头路由 (G3 根治).

        backend_status 三态决定去向, 这是 simulated 拒绝的**单一强制点**:
        - real    → self.vulnerabilities  (唯一被任何消费者计数的列表)
        - simulated → self.rejected_findings  (隔离, 永不计入 — 报告审计块透明披露)
        - skipped  → self.skipped_findings   (非结果, 检查未运行)
        因所有 stage 都经此方法, CLI/日志/cross_validation/report 自动只见 real。
        """
        status = normalize_backend_status(getattr(vuln, "backend_status", "real"))
        if status == "simulated":
            target = self.rejected_findings
        elif status == "skipped":
            target = self.skipped_findings
        else:
            target = self.vulnerabilities
        if vuln.vuln_id not in {v.vuln_id for v in target}:
            target.append(vuln)

    def partition_findings(self) -> Dict[str, List[VulnerabilityInfo]]:
        """Return the tri-state buckets (P2-3, G3). Routing already happened at
        add_vulnerability, so this just exposes the three quarantine lists."""
        return {
            "real": list(self.vulnerabilities),
            "simulated": list(self.rejected_findings),
            "skipped": list(self.skipped_findings),
        }

    def add_suppressed(self, vuln: VulnerabilityInfo) -> None:
        """Record an FP-suppressed finding (kept out of `vulnerabilities`) so the report's
        'suppressed' column can transparently show what was filtered and why (P4-3)."""
        if vuln.vuln_id not in {v.vuln_id for v in self.suppressed_findings}:
            self.suppressed_findings.append(vuln)

    async def add_suppressed_safe(self, vuln: VulnerabilityInfo) -> None:
        """线程安全添加被抑制发现，用于并行 Stage 场景 (mirrors add_vulnerability_safe)."""
        async with self.lock:
            self.add_suppressed(vuln)

    def triage(self) -> Dict[str, List[VulnerabilityInfo]]:
        """P4-3 three-column triage for the report:
        - confirmed: real findings with dynamic proof (verified=True)
        - requires_verification: real findings still needing runtime confirmation (static)
        - suppressed: FP-suppressed + simulated(G3-rejected) + skipped (not real findings)

        The suppressed column is deduped by vuln_id across all three source lists so a
        finding that is both FP-suppressed and G3-rejected is counted/rendered once."""
        seen: set[str] = set()
        suppressed: List[VulnerabilityInfo] = []
        for v in self.suppressed_findings + self.rejected_findings + self.skipped_findings:
            if v.vuln_id not in seen:
                seen.add(v.vuln_id)
                suppressed.append(v)
        return {
            "confirmed": [v for v in self.vulnerabilities if v.verified],
            "requires_verification": [v for v in self.vulnerabilities if not v.verified],
            "suppressed": suppressed,
        }

    async def add_vulnerability_safe(self, vuln: VulnerabilityInfo) -> None:
        """线程安全添加漏洞，用于并行 Stage 场景。"""
        async with self.lock:
            self.add_vulnerability(vuln)

    async def add_function_safe(self, func: FunctionInfo) -> None:
        """线程安全添加函数信息。"""
        async with self.lock:
            self.functions.append(func)

    def register_temp_dir(self, path: str) -> None:
        """注册临时目录，供统一清理。"""
        if path and path not in self.temp_dirs:
            self.temp_dirs.append(path)

    async def cleanup(self) -> None:
        """清理所有注册的临时目录。Pipeline 顶层 finally 调用。"""
        for path in self.temp_dirs:
            try:
                if os.path.isdir(path):
                    shutil.rmtree(path, ignore_errors=True)
                    logger.debug(f"Cleaned up temp dir: {path}")
                elif os.path.isfile(path):
                    os.remove(path)
            except Exception as e:
                logger.warning(f"Failed to cleanup {path}: {e}")
        self.temp_dirs.clear()

    def get_stage_record(self, stage_name: str) -> Optional[StageRecord]:
        """获取指定 Stage 的执行记录。"""
        for record in self.stage_records:
            if record.name == stage_name:
                return record
        return None

    @property
    def duration_seconds(self) -> float:
        # `is not None` (not truthiness): a start_time of 0.0 is a valid timestamp, not "unset".
        if self.start_time is not None and self.end_time is not None:
            return self.end_time - self.start_time
        return 0.0

    def summary(self) -> Dict[str, Any]:
        """生成上下文摘要。"""
        return {
            "target": self.target_path,
            "target_type": self.target_type.value,
            "mode": self.config.mode.value,
            "duration_seconds": round(self.duration_seconds, 2),
            "binary_files_count": len(self.binary_files),
            "functions_count": len(self.functions),
            "jni_methods_count": len(self.jni_methods),
            "vulnerabilities_count": len(self.vulnerabilities),
            "high_value_targets": len(self.get_high_value_targets()),
            "stages": [r.to_dict() for r in self.stage_records],
        }

    def to_checkpoint(self) -> Dict[str, Any]:
        """序列化为断点恢复格式。"""
        return {
            "pipeline_id": self.pipeline_id,
            "target_path": self.target_path,
            "target_type": self.target_type.value,
            "config": self.config.to_dict(),
            "start_time": self.start_time,
            "stages_completed": [
                r.name for r in self.stage_records if r.status == StageStatus.COMPLETED
            ],
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "functions_count": len(self.functions),
            "timestamp": time.time(),
        }

    @classmethod
    def from_checkpoint(cls, data: Dict[str, Any]) -> PipelineContext:
        """从断点恢复。"""
        ctx = cls()
        ctx.pipeline_id = data.get("pipeline_id", "")
        ctx.target_path = data.get("target_path", "")
        ctx.target_type = TargetType(data.get("target_type", "binary"))
        ctx.start_time = data.get("start_time")
        # restore ALL serialized config fields so a resumed run behaves identically to
        # the original — dropping enable_dynamic/skip_stages here silently changes which
        # stages execute on resume. (extra_options is intentionally NOT checkpointed: it
        # holds runtime-only values like device serials / CA paths that must not persist.)
        config_data = data.get("config", {})
        defaults = PipelineConfig()
        ctx.config = PipelineConfig(
            mode=AnalysisMode(config_data.get("mode", "standard")),
            output_dir=config_data.get("output_dir", ""),
            target_profile=config_data.get("target_profile", "generic"),
            enable_dynamic=config_data.get("enable_dynamic", defaults.enable_dynamic),
            max_stage_timeout=config_data.get("max_stage_timeout", defaults.max_stage_timeout),
            llm_models_count=config_data.get("llm_models_count", defaults.llm_models_count),
            consensus_threshold=config_data.get(
                "consensus_threshold", defaults.consensus_threshold
            ),
            skip_stages=list(config_data.get("skip_stages", [])),
        )
        return ctx

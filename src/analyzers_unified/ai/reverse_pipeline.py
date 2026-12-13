"""
Multi-LLM Reverse Analysis Pipeline
=====================================

7阶段APK逆向分析流水线，每阶段集成TripleCheck多LLM交叉验证。

基于实战经验设计:
- TokenPocket v2.15.1: iJiami + SQLCipher三层加密
- 91视频 RAT: AES-128 C2 + MQTT + 字符串全量加密
- 德信竞技 DXB361: NIS Shell + Flutter + Unity IL2CPP
- 鸿博体育: 200 API端点取证

阶段:
1. unpack → 2. packer_detect → 3. static_analysis →
4. deobfuscation → 5. dynamic_hook → 6. crypto_extract → 7. report
"""

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums & Data Models
# ---------------------------------------------------------------------------


class PipelineStage(Enum):
    """分析流水线7阶段"""

    UNPACK = "unpack"
    PACKER_DETECT = "packer_detect"
    STATIC_ANALYSIS = "static_analysis"
    DEOBFUSCATION = "deobfuscation"
    DYNAMIC_HOOK = "dynamic_hook"
    CRYPTO_EXTRACT = "crypto_extract"
    REPORT = "report"


class AppCategory(Enum):
    """APK应用类别 - 影响分析策略"""

    WALLET = "wallet"  # 加密钱包 (TokenPocket等)
    MALWARE = "malware"  # 恶意软件/RAT (91视频等)
    GAMBLING = "gambling"  # 博彩/棋牌 (德信竞技等)
    FINANCIAL = "financial"  # 金融类
    GENERIC = "generic"  # 通用


class ProtectionType(Enum):
    """APK保护/加壳类型"""

    IJIAMI = "ijiami"  # 爱加密 (Java方法体清空→native执行)
    NIS_SHELL = "nis_shell"  # 网易易盾 (classes.dex仅含壳代码)
    QIHOO_360 = "qihoo360"  # 360加固
    TENCENT_LEGU = "tencent_legu"  # 腾讯乐固
    BANGBANG = "bangbang"  # 梆梆安全
    NONE = "none"  # 无保护
    UNKNOWN = "unknown"


class FrameworkType(Enum):
    """应用框架类型"""

    NATIVE_JAVA = "native_java"  # 原生Java/Kotlin
    FLUTTER = "flutter"  # Flutter (Dart AOT)
    UNITY_IL2CPP = "unity_il2cpp"  # Unity IL2CPP
    FLUTTER_UNITY = "flutter_unity"  # Flutter + Unity混合
    REACT_NATIVE = "react_native"  # React Native
    XAMARIN = "xamarin"  # Xamarin


@dataclass
class StageResult:
    """单个阶段的分析结果"""

    stage: PipelineStage
    status: str = "pending"  # pending, running, completed, failed, skipped
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    findings: List[Dict[str, Any]] = field(default_factory=list)
    artifacts: Dict[str, Any] = field(default_factory=dict)
    llm_consensus: Optional[Dict[str, Any]] = None
    models_used: List[str] = field(default_factory=list)
    agreement_rate: float = 0.0
    error: Optional[str] = None

    @property
    def elapsed_ms(self) -> float:
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at) * 1000
        return 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage": self.stage.value,
            "status": self.status,
            "elapsed_ms": self.elapsed_ms,
            "findings_count": len(self.findings),
            "models_used": self.models_used,
            "agreement_rate": self.agreement_rate,
            "error": self.error,
            "findings": self.findings,
            "artifacts": {k: v for k, v in self.artifacts.items() if not isinstance(v, bytes)},
        }


@dataclass
class PipelineContext:
    """流水线上下文 - 跨阶段累积结果"""

    apk_path: str
    package_name: str = ""
    version: str = ""
    app_category: AppCategory = AppCategory.GENERIC
    protection_type: ProtectionType = ProtectionType.UNKNOWN
    framework_type: FrameworkType = FrameworkType.NATIVE_JAVA

    # 累积结果
    stage_results: Dict[str, StageResult] = field(default_factory=dict)
    extracted_keys: List[Dict[str, Any]] = field(default_factory=list)
    permissions: List[str] = field(default_factory=list)
    network_endpoints: List[str] = field(default_factory=list)
    suspicious_apis: List[str] = field(default_factory=list)
    obfuscation_indicators: List[str] = field(default_factory=list)

    # 元数据
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    total_findings: int = 0
    risk_score: float = 0.0

    # 检查点
    checkpoint_path: Optional[str] = None
    last_completed_stage: Optional[PipelineStage] = None

    def get_stage_result(self, stage: PipelineStage) -> Optional[StageResult]:
        return self.stage_results.get(stage.value)

    def set_stage_result(self, stage: PipelineStage, result: StageResult) -> None:
        self.stage_results[stage.value] = result
        self.total_findings += len(result.findings)
        if result.status == "completed":
            self.last_completed_stage = stage

    def to_dict(self) -> Dict[str, Any]:
        return {
            "apk_path": self.apk_path,
            "package_name": self.package_name,
            "version": self.version,
            "app_category": self.app_category.value,
            "protection_type": self.protection_type.value,
            "framework_type": self.framework_type.value,
            "total_findings": self.total_findings,
            "risk_score": self.risk_score,
            "permissions": self.permissions,
            "network_endpoints": self.network_endpoints[:20],
            "extracted_keys_count": len(self.extracted_keys),
            "stages": {k: v.to_dict() for k, v in self.stage_results.items()},
        }

    def save_checkpoint(self, path: str) -> None:
        """保存检查点"""
        data = self.to_dict()
        data["last_completed_stage"] = (
            self.last_completed_stage.value if self.last_completed_stage else None
        )
        Path(path).write_text(json.dumps(data, indent=2, default=str))
        self.checkpoint_path = path

    @classmethod
    def load_checkpoint(cls, path: str) -> "PipelineContext":
        """从检查点恢复"""
        data = json.loads(Path(path).read_text())
        ctx = cls(apk_path=data["apk_path"])
        ctx.package_name = data.get("package_name", "")
        ctx.version = data.get("version", "")
        ctx.app_category = AppCategory(data.get("app_category", "generic"))
        ctx.protection_type = ProtectionType(data.get("protection_type", "unknown"))
        ctx.framework_type = FrameworkType(data.get("framework_type", "native_java"))
        ctx.permissions = data.get("permissions", [])
        ctx.network_endpoints = data.get("network_endpoints", [])
        ctx.total_findings = data.get("total_findings", 0)
        ctx.risk_score = data.get("risk_score", 0.0)
        last = data.get("last_completed_stage")
        if last:
            ctx.last_completed_stage = PipelineStage(last)
        return ctx


# ---------------------------------------------------------------------------
# Stage Analyzers
# ---------------------------------------------------------------------------

# 各阶段的多LLM分析提示模板
STAGE_PROMPTS = {
    PipelineStage.UNPACK: (
        "Analyze the unpacked APK structure. Identify:\n"
        "1. DEX files count and sizes\n"
        "2. Native libraries (.so) and their purposes\n"
        "3. Assets and resource structure\n"
        "4. AndroidManifest components (activities, services, receivers)\n"
        "5. Signing certificate details\n"
        "Output as JSON with: {findings, key_facts, summary}"
    ),
    PipelineStage.PACKER_DETECT: (
        "Analyze these indicators to identify the packer/protector:\n"
        "1. Check for known packer signatures (iJiami libexec.so, "
        "NIS Shell libnesec.so, 360 libjiagu.so, Tencent libshella.so)\n"
        "2. Identify protection techniques (method body clearing, "
        "native trampolines, anti-debug, integrity checks)\n"
        "3. Assess unpacking difficulty (1-10)\n"
        "4. Recommend bypass strategies\n"
        "Output as JSON with: {packer_type, confidence, techniques, "
        "bypass_strategies, findings, key_facts, summary}"
    ),
    PipelineStage.STATIC_ANALYSIS: (
        "Perform static analysis on the decompiled code:\n"
        "1. Dangerous permissions and their usage context\n"
        "2. Network endpoints (URLs, domains, IPs)\n"
        "3. Cryptographic API usage (javax.crypto, SQLCipher, BouncyCastle)\n"
        "4. Data exfiltration indicators (SMS, contacts, camera, location)\n"
        "5. Obfuscation level assessment\n"
        "6. Third-party SDK identification\n"
        "Output as JSON with: {findings, key_facts, summary}"
    ),
    PipelineStage.DEOBFUSCATION: (
        "Analyze the obfuscation techniques and assess deobfuscation feasibility:\n"
        "1. String encryption methods (identify decryption functions)\n"
        "2. Control flow obfuscation patterns\n"
        "3. Class/method name randomization patterns\n"
        "4. Native code protection (if applicable)\n"
        "5. Recommend deobfuscation tools and techniques\n"
        "Output as JSON with: {findings, key_facts, summary}"
    ),
    PipelineStage.DYNAMIC_HOOK: (
        "Analyze the dynamic hook results:\n"
        "1. Captured cryptographic operations (keys, IVs, algorithms)\n"
        "2. Network traffic patterns (C2, API calls, data exfiltration)\n"
        "3. Runtime behavior (file access, process spawning, permissions)\n"
        "4. Anti-analysis detection mechanisms encountered\n"
        "5. Database operations (SQLCipher key usage, queries)\n"
        "Output as JSON with: {findings, key_facts, summary}"
    ),
    PipelineStage.CRYPTO_EXTRACT: (
        "Analyze the extracted cryptographic materials:\n"
        "1. Validate key correctness (entropy, bit patterns, known formats)\n"
        "2. Identify key derivation chain (password→KDF→key→encryption)\n"
        "3. Assess encryption strength (algorithm, key length, iterations)\n"
        "4. Identify vulnerabilities in key management\n"
        "5. Verify extracted keys against known samples\n"
        "Output as JSON with: {findings, key_facts, summary}"
    ),
    PipelineStage.REPORT: (
        "Generate a comprehensive security analysis report:\n"
        "1. Executive summary with risk score (1-10)\n"
        "2. All findings organized by severity (critical/high/medium/low)\n"
        "3. Attack vectors and exploitation feasibility\n"
        "4. Remediation recommendations\n"
        "5. Evidence chain for each finding\n"
        "Output as JSON with: {risk_score, findings, recommendations, summary}"
    ),
}

# 应用类别检测关键词
APP_CATEGORY_KEYWORDS = {
    AppCategory.WALLET: [
        "wallet",
        "mnemonic",
        "bip39",
        "bip44",
        "keypair",
        "privatekey",
        "sqlcipher",
        "tokenpocket",
        "metamask",
        "trustwallet",
        "kethereum",
        "web3",
        "blockchain",
    ],
    AppCategory.MALWARE: [
        "c2",
        "rat",
        "backdoor",
        "spyware",
        "keylogger",
        "screenshot",
        "sms_theft",
        "accessibility",
        "mqtt",
        "beacon",
        "exfiltrate",
        "screen_capture",
        "autoclick",
    ],
    AppCategory.GAMBLING: [
        "casino",
        "poker",
        "slot",
        "lottery",
        "sport",
        "bet",
        "odds",
        "dealer",
        "chip",
        "dexin",
        "棋牌",
        "彩票",
        "体育",
        "百家乐",
        "proxy",
        "agent",
        "washcode",
        "洗码",
        "打码",
    ],
    AppCategory.FINANCIAL: [
        "banking",
        "payment",
        "transfer",
        "account",
        "finance",
        "kyc",
        "aml",
    ],
}

# 按保护类型推荐的hook策略
HOOK_STRATEGIES = {
    ProtectionType.IJIAMI: {
        "bypass_methods": [
            "thread_rename",  # 重命名gmain/gdbus/gum线程
            "maps_filter",  # 过滤/proc/maps中的frida痕迹
            "timing_jitter",  # 注入时间抖动绕过心跳检测
            "stnel_toolkit",  # 使用stnel替代frida (全重命名版)
        ],
        "detection_vectors": [
            "/proc/self/maps",
            "/proc/self/task",
            "ptrace",
            "pthread_create scan",
            "direct syscall",
        ],
        "recommended_tool": "certus-runtime",
    },
    ProtectionType.NIS_SHELL: {
        "bypass_methods": [
            "nesec_preload",  # libnesec.so预加载干预
            "ssl_pinning_bypass",  # SSL Pinning绕过
            "rootbeer_defeat",  # RootBeer检测绕过
            "zygisk_hide",  # Zygisk模块隐藏
        ],
        "detection_vectors": [
            "ro.debuggable",
            "su binary",
            "magisk",
            "frida-server process",
            "xposed framework",
        ],
        "recommended_tool": "frida-gadget",
    },
    ProtectionType.NONE: {
        "bypass_methods": [],
        "detection_vectors": [],
        "recommended_tool": "frida-server",
    },
}

# 按框架类型的分析策略
FRAMEWORK_STRATEGIES = {
    FrameworkType.NATIVE_JAVA: {
        "static_tools": ["jadx", "apktool", "baksmali"],
        "analysis_focus": ["DEX classes", "Java methods", "smali code"],
    },
    FrameworkType.FLUTTER: {
        "static_tools": ["reFlutter", "flutter_snapshot_parser"],
        "analysis_focus": [
            "libapp.so (Dart AOT)",
            "snapshot_blob.bin",
            "Dart VM symbols",
        ],
    },
    FrameworkType.UNITY_IL2CPP: {
        "static_tools": ["Il2CppDumper", "Il2CppInspector", "UnityPy"],
        "analysis_focus": [
            "libil2cpp.so",
            "global-metadata.dat",
            "dump.cs method stubs",
        ],
    },
    FrameworkType.FLUTTER_UNITY: {
        "static_tools": [
            "reFlutter",
            "Il2CppDumper",
            "UnityPy",
            "jadx",
        ],
        "analysis_focus": [
            "libapp.so (Flutter UI)",
            "libil2cpp.so (Unity logic)",
            "Flutter-Unity bridge protocol",
        ],
    },
}


# ---------------------------------------------------------------------------
# ReverseAnalysisPipeline
# ---------------------------------------------------------------------------


class ReverseAnalysisPipeline:
    """
    7阶段多LLM逆向分析流水线。

    每阶段使用TripleCheck协议进行≥3 LLM交叉验证，
    防止单模型幻觉，确保分析结果准确性。

    用法::

        pipeline = ReverseAnalysisPipeline(orchestrator=orchestrator)
        context = await pipeline.analyze("/path/to/app.apk")
        report = context.to_dict()
    """

    STAGES_ORDER = [
        PipelineStage.UNPACK,
        PipelineStage.PACKER_DETECT,
        PipelineStage.STATIC_ANALYSIS,
        PipelineStage.DEOBFUSCATION,
        PipelineStage.DYNAMIC_HOOK,
        PipelineStage.CRYPTO_EXTRACT,
        PipelineStage.REPORT,
    ]

    def __init__(
        self,
        orchestrator: Optional[Any] = None,
        config: Optional[Dict[str, Any]] = None,
        checkpoint_dir: Optional[str] = None,
    ):
        self.orchestrator = orchestrator
        self.config = config or {}
        self.checkpoint_dir = checkpoint_dir
        self._stage_handlers = {
            PipelineStage.UNPACK: self._stage_unpack,
            PipelineStage.PACKER_DETECT: self._stage_packer_detect,
            PipelineStage.STATIC_ANALYSIS: self._stage_static_analysis,
            PipelineStage.DEOBFUSCATION: self._stage_deobfuscation,
            PipelineStage.DYNAMIC_HOOK: self._stage_dynamic_hook,
            PipelineStage.CRYPTO_EXTRACT: self._stage_crypto_extract,
            PipelineStage.REPORT: self._stage_report,
        }

    async def analyze(
        self,
        apk_path: str,
        resume_from: Optional[str] = None,
        skip_stages: Optional[List[PipelineStage]] = None,
    ) -> PipelineContext:
        """
        执行完整的逆向分析流水线。

        Args:
            apk_path: APK文件路径
            resume_from: 检查点文件路径（断点续传）
            skip_stages: 跳过的阶段列表

        Returns:
            PipelineContext 包含所有阶段结果
        """
        skip = set(skip_stages or [])

        if resume_from:
            ctx = PipelineContext.load_checkpoint(resume_from)
            logger.info(
                "从检查点恢复: last_stage=%s",
                ctx.last_completed_stage,
            )
        else:
            ctx = PipelineContext(apk_path=apk_path)

        ctx.started_at = time.time()
        resume_active = resume_from is not None

        for stage in self.STAGES_ORDER:
            # 断点续传: 跳过已完成的阶段
            if resume_active and ctx.last_completed_stage:
                if stage.value <= ctx.last_completed_stage.value:
                    continue
                resume_active = False

            if stage in skip:
                result = StageResult(stage=stage, status="skipped")
                ctx.set_stage_result(stage, result)
                continue

            logger.info("开始阶段: %s", stage.value)
            result = StageResult(stage=stage, status="running")
            result.started_at = time.time()

            try:
                handler = self._stage_handlers[stage]
                result = await handler(ctx, result)
                result.status = "completed"
            except Exception as e:
                logger.error("阶段 %s 失败: %s", stage.value, e)
                result.status = "failed"
                result.error = str(e)

            result.completed_at = time.time()
            ctx.set_stage_result(stage, result)

            # 保存检查点
            if self.checkpoint_dir:
                cp_path = str(
                    Path(self.checkpoint_dir) / f"{ctx.package_name or 'unknown'}_checkpoint.json"
                )
                ctx.save_checkpoint(cp_path)

        ctx.completed_at = time.time()
        ctx.risk_score = self._calculate_risk_score(ctx)
        return ctx

    # ----- Stage Handlers -----

    async def _stage_unpack(self, ctx: PipelineContext, result: StageResult) -> StageResult:
        """阶段1: APK解压与基础信息提取"""
        apk_path = Path(ctx.apk_path)

        # 基础文件信息
        artifacts = {
            "file_size": apk_path.stat().st_size if apk_path.exists() else 0,
            "file_name": apk_path.name,
        }

        # 检测框架类型
        ctx.framework_type = self._detect_framework(apk_path)
        artifacts["framework"] = ctx.framework_type.value
        artifacts["analysis_strategy"] = FRAMEWORK_STRATEGIES.get(ctx.framework_type, {})

        # 多LLM分析
        if self.orchestrator:
            content = (
                f"APK: {apk_path.name}\n"
                f"Size: {artifacts['file_size']} bytes\n"
                f"Framework: {ctx.framework_type.value}\n"
            )
            triplecheck = await self.orchestrator.triplecheck(
                prompt=content,
                content=content,
                task_type="code_analysis",
            )
            result.findings = triplecheck.consensus_findings
            result.models_used = [r.model_name for r in triplecheck.individual_results]
            result.agreement_rate = (
                triplecheck.cross_validation.agreement_rate if triplecheck.cross_validation else 0.0
            )
            result.llm_consensus = triplecheck.to_dict()

        result.artifacts = artifacts
        return result

    async def _stage_packer_detect(self, ctx: PipelineContext, result: StageResult) -> StageResult:
        """阶段2: 加壳/保护检测"""
        apk_path = Path(ctx.apk_path)

        # 使用本地PackerDetector (如果可用)
        detection_data = {}
        try:
            from src.analyzers_unified.deobfuscation.packer_detector import PackerDetector

            detector = PackerDetector()
            packer_result = detector.detect(str(apk_path))
            detection_data = {
                "local_detection": (
                    packer_result.__dict__
                    if hasattr(packer_result, "__dict__")
                    else str(packer_result)
                ),
            }
        except Exception as e:
            detection_data["local_detection_error"] = str(e)

        # 分层保护口径（capability_map 声明的权威）：本地 PackerDetector 对三层加固包会报「无已知壳」，
        # 若把那个结论直接喂给 LLM 交叉验证，模型会沿着错误前提往下走。
        try:
            from src.analyzers_unified.formats.apk.protection_stack import (
                analyze as _analyze_layers,
            )
            from src.analyzers_unified.formats.apk.protection_stack import (
                sample_from_apk as _sample_apk,
            )

            _layered = _analyze_layers(_sample_apk(str(apk_path), read_dex=False))
            detection_data["protection_layers"] = {
                "authority": "analyze_protection_stack",
                "is_protected": _layered["is_protected"],
                "layers": _layered["layers"],
                "findings": [
                    {
                        "vendor": f["vendor"],
                        "layer": f["layer"],
                        "score": f["score"],
                        "next_step": f["next_step"],
                    }
                    for f in _layered["findings"]
                ],
            }
        except (ImportError, OSError, ValueError, KeyError) as exc:
            detection_data["protection_layers_error"] = str(exc)

        # 多LLM交叉验证加壳类型
        if self.orchestrator:
            content = (
                f"APK: {apk_path.name}\n"
                f"Local detection: {json.dumps(detection_data, default=str)}\n"
                f"Framework: {ctx.framework_type.value}\n"
            )
            triplecheck = await self.orchestrator.triplecheck(
                prompt=content,
                content=content,
                task_type="malware_analysis",
            )
            result.findings = triplecheck.consensus_findings
            result.models_used = [r.model_name for r in triplecheck.individual_results]
            result.agreement_rate = (
                triplecheck.cross_validation.agreement_rate if triplecheck.cross_validation else 0.0
            )
            result.llm_consensus = triplecheck.to_dict()

        # 映射保护类型
        ctx.protection_type = self._map_protection_type(result.findings, detection_data)
        result.artifacts = {
            "protection_type": ctx.protection_type.value,
            "hook_strategy": HOOK_STRATEGIES.get(
                ctx.protection_type, HOOK_STRATEGIES[ProtectionType.NONE]
            ),
            **detection_data,
        }
        return result

    async def _stage_static_analysis(
        self, ctx: PipelineContext, result: StageResult
    ) -> StageResult:
        """阶段3: 静态分析"""
        content_parts = [
            f"Package: {ctx.package_name}",
            f"Protection: {ctx.protection_type.value}",
            f"Framework: {ctx.framework_type.value}",
        ]
        if ctx.permissions:
            content_parts.append(f"Permissions: {', '.join(ctx.permissions[:20])}")

        # 检测应用类别
        all_text = " ".join(content_parts).lower()
        ctx.app_category = self._detect_app_category(all_text)
        content_parts.append(f"Category: {ctx.app_category.value}")

        if self.orchestrator:
            triplecheck = await self.orchestrator.triplecheck(
                prompt="\n".join(content_parts),
                content="\n".join(content_parts),
                task_type="code_analysis",
            )
            result.findings = triplecheck.consensus_findings
            result.models_used = [r.model_name for r in triplecheck.individual_results]
            result.agreement_rate = (
                triplecheck.cross_validation.agreement_rate if triplecheck.cross_validation else 0.0
            )
            result.llm_consensus = triplecheck.to_dict()

        result.artifacts = {
            "app_category": ctx.app_category.value,
            "framework_strategy": FRAMEWORK_STRATEGIES.get(ctx.framework_type, {}),
        }
        return result

    async def _stage_deobfuscation(self, ctx: PipelineContext, result: StageResult) -> StageResult:
        """阶段4: 反混淆分析"""
        content = (
            f"Protection: {ctx.protection_type.value}\n"
            f"Framework: {ctx.framework_type.value}\n"
            f"Obfuscation indicators: "
            f"{', '.join(ctx.obfuscation_indicators[:10])}\n"
        )

        if self.orchestrator:
            triplecheck = await self.orchestrator.triplecheck(
                prompt=content,
                content=content,
                task_type="obfuscation_restore",
            )
            result.findings = triplecheck.consensus_findings
            result.models_used = [r.model_name for r in triplecheck.individual_results]
            result.agreement_rate = (
                triplecheck.cross_validation.agreement_rate if triplecheck.cross_validation else 0.0
            )
            result.llm_consensus = triplecheck.to_dict()

        return result

    async def _stage_dynamic_hook(self, ctx: PipelineContext, result: StageResult) -> StageResult:
        """阶段5: 动态Hook分析"""
        hook_strategy = HOOK_STRATEGIES.get(
            ctx.protection_type, HOOK_STRATEGIES[ProtectionType.NONE]
        )

        content = (
            f"Package: {ctx.package_name}\n"
            f"Protection: {ctx.protection_type.value}\n"
            f"Category: {ctx.app_category.value}\n"
            f"Bypass methods: {', '.join(hook_strategy['bypass_methods'])}\n"
            f"Recommended tool: {hook_strategy['recommended_tool']}\n"
        )

        if self.orchestrator:
            triplecheck = await self.orchestrator.triplecheck(
                prompt=content,
                content=content,
                task_type="malware_analysis",
            )
            result.findings = triplecheck.consensus_findings
            result.models_used = [r.model_name for r in triplecheck.individual_results]
            result.agreement_rate = (
                triplecheck.cross_validation.agreement_rate if triplecheck.cross_validation else 0.0
            )
            result.llm_consensus = triplecheck.to_dict()

        result.artifacts = {"hook_strategy": hook_strategy}
        return result

    async def _stage_crypto_extract(self, ctx: PipelineContext, result: StageResult) -> StageResult:
        """阶段6: 加密提取分析"""
        crypto_context = []
        if ctx.app_category == AppCategory.WALLET:
            crypto_context.append("Wallet crypto: SQLCipher, BIP-39/44, PBKDF2, AES")
        elif ctx.app_category == AppCategory.MALWARE:
            crypto_context.append(
                "Malware crypto: C2 encryption, string obfuscation, data exfiltration encoding"
            )
        elif ctx.app_category == AppCategory.GAMBLING:
            crypto_context.append(
                "Gambling crypto: API auth, WebSocket encryption, payment security"
            )

        content = (
            f"Package: {ctx.package_name}\n"
            f"Category: {ctx.app_category.value}\n"
            f"Crypto context: {'; '.join(crypto_context)}\n"
            f"Extracted keys so far: {len(ctx.extracted_keys)}\n"
        )

        if self.orchestrator:
            triplecheck = await self.orchestrator.triplecheck(
                prompt=content,
                content=content,
                task_type="vulnerability_scan",
            )
            result.findings = triplecheck.consensus_findings
            result.models_used = [r.model_name for r in triplecheck.individual_results]
            result.agreement_rate = (
                triplecheck.cross_validation.agreement_rate if triplecheck.cross_validation else 0.0
            )
            result.llm_consensus = triplecheck.to_dict()

        return result

    async def _stage_report(self, ctx: PipelineContext, result: StageResult) -> StageResult:
        """阶段7: 多LLM共识报告生成"""
        # 汇总所有阶段的发现
        all_findings = []
        for stage_name, stage_result in ctx.stage_results.items():
            for finding in stage_result.findings:
                finding["source_stage"] = stage_name
                all_findings.append(finding)

        content = (
            f"Package: {ctx.package_name} v{ctx.version}\n"
            f"Category: {ctx.app_category.value}\n"
            f"Protection: {ctx.protection_type.value}\n"
            f"Framework: {ctx.framework_type.value}\n"
            f"Total findings: {len(all_findings)}\n"
            f"Findings summary: {json.dumps(all_findings[:10], default=str)}\n"
        )

        if self.orchestrator:
            triplecheck = await self.orchestrator.triplecheck(
                prompt=content,
                content=content,
                task_type="security_report",
            )
            result.findings = triplecheck.consensus_findings
            result.models_used = [r.model_name for r in triplecheck.individual_results]
            result.agreement_rate = (
                triplecheck.cross_validation.agreement_rate if triplecheck.cross_validation else 0.0
            )
            result.llm_consensus = triplecheck.to_dict()

        result.artifacts = {
            "total_stages_completed": sum(
                1 for r in ctx.stage_results.values() if r.status == "completed"
            ),
            "total_findings": len(all_findings),
            "category": ctx.app_category.value,
        }
        return result

    # ----- Helper Methods -----

    @staticmethod
    def _detect_framework(apk_path: Path) -> FrameworkType:
        """检测应用框架类型"""
        name = apk_path.name.lower()

        has_flutter = False
        has_unity = False

        # 基于文件名的快速判断
        if "flutter" in name:
            has_flutter = True
        if "unity" in name or "il2cpp" in name:
            has_unity = True

        # 尝试检查APK内部结构
        try:
            import zipfile

            if apk_path.exists() and zipfile.is_zipfile(str(apk_path)):
                with zipfile.ZipFile(str(apk_path), "r") as zf:
                    entries = {e.filename for e in zf.infolist()}
                    so_files = {e for e in entries if e.endswith(".so") and "lib/" in e}
                    so_names = {Path(s).name for s in so_files}

                    if "libflutter.so" in so_names or "libapp.so" in so_names:
                        has_flutter = True
                    if "libil2cpp.so" in so_names or "libunity.so" in so_names:
                        has_unity = True
        except Exception:
            pass

        if has_flutter and has_unity:
            return FrameworkType.FLUTTER_UNITY
        if has_flutter:
            return FrameworkType.FLUTTER
        if has_unity:
            return FrameworkType.UNITY_IL2CPP
        return FrameworkType.NATIVE_JAVA

    @staticmethod
    def _detect_app_category(text: str) -> AppCategory:
        """基于文本内容检测应用类别"""
        scores = {}
        for category, keywords in APP_CATEGORY_KEYWORDS.items():
            score = sum(1 for kw in keywords if kw in text)
            scores[category] = score

        if not scores:
            return AppCategory.GENERIC

        best = max(scores, key=scores.get)
        if scores[best] >= 2:
            return best
        return AppCategory.GENERIC

    @staticmethod
    def _map_protection_type(findings: List[Dict], detection_data: Dict) -> ProtectionType:
        """将检测结果映射到保护类型"""
        text = json.dumps(findings, default=str, ensure_ascii=False).lower()
        text += json.dumps(detection_data, default=str, ensure_ascii=False).lower()

        if "ijiami" in text or "libexec.so" in text or "爱加密" in text:
            return ProtectionType.IJIAMI
        if "nis" in text or "libnesec" in text or "netease" in text or "易盾" in text:
            return ProtectionType.NIS_SHELL
        if "qihoo" in text or "360" in text or "libjiagu" in text:
            return ProtectionType.QIHOO_360
        if "tencent" in text or "legu" in text or "libshella" in text:
            return ProtectionType.TENCENT_LEGU
        if "bangbang" in text or "梆梆" in text:
            return ProtectionType.BANGBANG

        return ProtectionType.UNKNOWN

    @staticmethod
    def _calculate_risk_score(ctx: PipelineContext) -> float:
        """计算综合风险评分 (0-10)"""
        score = 0.0

        # 基于发现数量
        if ctx.total_findings > 20:
            score += 2.0
        elif ctx.total_findings > 10:
            score += 1.5
        elif ctx.total_findings > 5:
            score += 1.0

        # 基于应用类别
        category_risk = {
            AppCategory.MALWARE: 3.0,
            AppCategory.GAMBLING: 2.0,
            AppCategory.WALLET: 1.5,
            AppCategory.FINANCIAL: 1.0,
            AppCategory.GENERIC: 0.5,
        }
        score += category_risk.get(ctx.app_category, 0.5)

        # 基于提取的密钥
        if ctx.extracted_keys:
            score += min(2.0, len(ctx.extracted_keys) * 0.5)

        # 基于危险权限
        dangerous_perms = {
            "READ_SMS",
            "CAMERA",
            "RECORD_AUDIO",
            "READ_CONTACTS",
            "ACCESS_FINE_LOCATION",
            "SYSTEM_ALERT_WINDOW",
        }
        perm_count = sum(1 for p in ctx.permissions if any(d in p for d in dangerous_perms))
        score += min(2.0, perm_count * 0.4)

        # 基于网络端点数量
        if len(ctx.network_endpoints) > 50:
            score += 1.0
        elif len(ctx.network_endpoints) > 10:
            score += 0.5

        return min(10.0, round(score, 1))

    def get_stats(self) -> Dict[str, Any]:
        """获取流水线统计信息"""
        return {
            "total_stages": len(self.STAGES_ORDER),
            "stage_names": [s.value for s in self.STAGES_ORDER],
            "has_orchestrator": self.orchestrator is not None,
            "supported_protections": [p.value for p in ProtectionType],
            "supported_frameworks": [f.value for f in FrameworkType],
            "supported_categories": [c.value for c in AppCategory],
        }

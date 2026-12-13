#!/usr/bin/env python3

"""
APK Automated Analysis Pipeline - APK自动化分析管道
================================================

整合所有APK分析模块，形成完整的自动化分析流程。

管道阶段:
1. 基础信息提取 (APK结构, 包名, 版本)
2. 商业壳检测 (Commercial Packer Detection)
3. 静态加密分析 (Encryption Analysis)
4. 账户安全分析 (Account Security Analysis)
5. 风控分析 (Risk Control Analysis)
6. API端点分析 (API Analysis)
7. 解密协议分析 (Decryption Analysis)
8. 知识库查询 (Knowledge Base Lookup)
9. 综合报告生成 (Report Generation)

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .account_security_analyzer import APKAccountSecurityAnalyzer, analyze_apk_account_security
from .ai_enhanced_decryption import AIEnhancedDecryption, generate_decryption_plan
from .api_endpoint_discovery import APIEndpointDiscovery, discover_api_endpoints
from .apk_knowledge_base import APKKnowledgeBase, get_attack_recommendations

# 导入分析模块
from .commercial_packer_detector import (
    CommercialPackerDetector,
    PackerType,
    ProtectionLevel,
    detect_commercial_packer,
)
from .decryption_protocol_analyzer import APKDecryptionAnalyzer, analyze_apk_decryption


logger = logging.getLogger("sentinel.apk_pipeline")


class PipelineStage(Enum):
    """管道阶段"""

    INIT = "init"
    PACKER_DETECTION = "packer_detection"
    ENCRYPTION_ANALYSIS = "encryption_analysis"
    ACCOUNT_SECURITY = "account_security"
    RISK_CONTROL = "risk_control"
    API_ANALYSIS = "api_analysis"
    DECRYPTION_ANALYSIS = "decryption_analysis"
    KNOWLEDGE_LOOKUP = "knowledge_lookup"
    REPORT_GENERATION = "report_generation"
    COMPLETE = "complete"


@dataclass
class StageResult:
    """阶段结果"""

    stage: PipelineStage
    success: bool
    data: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    duration: float = 0.0


@dataclass
class AnalysisContext:
    """分析上下文 - 在各阶段间共享"""

    # 基础信息
    file_path: str = ""
    package_name: str = ""
    version: str = ""
    md5: str = ""

    # 分析数据
    strings: List[str] = field(default_factory=list)
    smali_code: Dict[str, str] = field(default_factory=dict)
    classes: List[str] = field(default_factory=list)
    so_files: List[Dict] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)

    # 阶段结果
    stage_results: List[StageResult] = field(default_factory=list)

    # 分析选项
    enable_frida: bool = False
    enable_deep_analysis: bool = True
    bypass_packer: bool = False


@dataclass
class PipelineConfig:
    """管道配置"""

    # 分析深度
    deep_analysis: bool = True

    # 启用模块
    enable_packer_detection: bool = True
    enable_encryption_analysis: bool = True
    enable_account_security: bool = True
    enable_risk_control: bool = True
    enable_api_analysis: bool = True
    enable_decryption_analysis: bool = True
    enable_knowledge_lookup: bool = True

    # Frida配置
    frida_enabled: bool = False
    frida_port: int = 38042

    # 知识库
    knowledge_base_enabled: bool = True

    # 报告格式
    report_format: str = "json"  # json/markdown/html


class APKAnalysisPipeline:
    """
    APK自动化分析管道

    Usage:
        pipeline = APKAnalysisPipeline()
        result = pipeline.run("target.apk", options={})
    """

    def __init__(self, config: Optional[PipelineConfig] = None) -> None:
        self.config = config or PipelineConfig()
        self.context: Optional[AnalysisContext] = None

        # 初始化分析器
        self._init_analyzers()

    def _init_analyzers(self) -> None:
        """初始化分析器"""
        self.packer_detector = CommercialPackerDetector()
        self.account_analyzer = APKAccountSecurityAnalyzer()
        self.decryption_analyzer = APKDecryptionAnalyzer()
        self.knowledge_base = APKKnowledgeBase() if self.config.knowledge_base_enabled else None

        logger.info("APK Analysis Pipeline initialized")

    def run(
        self,
        file_path: str,
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        运行完整分析管道

        Args:
            file_path: APK文件路径
            options: 分析选项

        Returns:
            完整分析结果
        """
        options = options or {}
        start_time = datetime.now()

        # 初始化上下文
        self.context = AnalysisContext(
            file_path=file_path,
            enable_frida=options.get("enable_frida", self.config.frida_enabled),
            enable_deep_analysis=options.get("deep_analysis", self.config.deep_analysis),
        )

        logger.info(f"Starting APK analysis pipeline: {file_path}")

        try:
            # 阶段1: 初始化和数据提取
            self._stage_init()

            # 阶段2: 商业壳检测
            if self.config.enable_packer_detection:
                self._stage_packer_detection()

            # 阶段3: 加密分析
            if self.config.enable_encryption_analysis:
                self._stage_encryption_analysis()

            # 阶段4: 账户安全分析
            if self.config.enable_account_security:
                self._stage_account_security()

            # 阶段5: 风控分析
            if self.config.enable_risk_control:
                self._stage_risk_control()

            # 阶段6: API分析
            if self.config.enable_api_analysis:
                self._stage_api_analysis()

            # 阶段7: 解密协议分析
            if self.config.enable_decryption_analysis:
                self._stage_decryption_analysis()

            # 阶段8: 知识库查询
            if self.config.enable_knowledge_lookup and self.knowledge_base:
                self._stage_knowledge_lookup()

            # 阶段9: 报告生成
            self._stage_report_generation()

        except Exception as e:
            logger.error(f"Pipeline error: {e}")
            self.context.stage_results.append(
                StageResult(
                    stage=PipelineStage.COMPLETE,
                    success=False,
                    error=str(e),
                )
            )

        # 计算总耗时
        duration = (datetime.now() - start_time).total_seconds()

        # 生成最终报告
        return self._generate_final_report(duration)

    def _stage_init(self) -> None:
        """阶段1: 初始化和数据提取"""
        stage = PipelineStage.INIT
        logger.info(f"Stage: {stage.value}")

        # M-fix (止血→真实提取): 原硬编码 com.example.app/示例 strings 已止血为空; 本 M-fix 从
        # APK 真实提取: ① androguard 解 AXML manifest → 真实 package_name/version (string-table
        # 无法做); ② DEX string-table → strings/classes/urls。喂下游 packer/account 真实输入。
        # androguard 缺失/失败 → graceful fallback (package 空), 不破。
        pkg, ver = self._extract_apk_identity(self.context.file_path)
        self.context.package_name = pkg
        self.context.version = ver
        # M-fix #5 androguard 升级 (精度, 复用 #16 双模式): classes/strings/urls 优先 androguard
        # dx 真实枚举 (get_classes+is_external 取 *已定义* app 类, 排除 external/framework/字面量
        # 噪声; get_strings 取真实 DEX 字符串常量池) → graceful fallback DEX string-table。
        meta = self._extract_apk_metadata_androguard(self.context.file_path)
        if meta is not None:
            strings, classes, urls = meta
            extraction = "androguard_dx"
        else:
            strings, classes, urls = self._extract_apk_metadata(self.context.file_path)
            extraction = "dex_string_table"
        self.context.strings = strings
        self.context.classes = classes
        self.context.urls = urls

        self.context.stage_results.append(
            StageResult(
                stage=stage,
                success=True,
                data={
                    "package": self.context.package_name
                    or None,  # androguard AXML; 失败 → 空 (诚实)
                    "version": self.context.version or None,
                    "strings_count": len(strings),
                    "classes_count": len(classes),
                    "urls_count": len(urls),
                    "backend_status": "real",
                    "extraction_method": extraction,
                    "note": f"strings/classes/urls via {extraction} "
                    "(androguard_dx=defined-class + string-pool enumeration/精确; "
                    "dex_string_table=binary-scan regex/fallback); "
                    "package_name/version via androguard AXML manifest decode",
                },
            )
        )

    def _extract_apk_identity(self, apk_path: str) -> Any:
        """androguard 解 AXML manifest → 真实 (package_name, version)。

        androguard 解码二进制 AndroidManifest.xml (string-table/regex 无法)。缺失/失败 →
        graceful fallback ("", "") 诚实留空, 不伪造、不破。
        """
        import zipfile

        if not apk_path or not zipfile.is_zipfile(apk_path):
            return "", ""
        try:
            try:  # androguard 4.x 用 loguru, 抑制其 DEBUG 噪声
                from loguru import logger as _loguru

                _loguru.disable("androguard")
            except Exception:
                pass
            from androguard.core.apk import APK

            apk = APK(apk_path)
            return apk.get_package() or "", apk.get_androidversion_name() or ""
        except Exception as e:
            logger.warning(f"androguard identity extraction failed (fallback empty): {e}")
            return "", ""

    def _extract_apk_metadata(self, apk_path: str) -> Any:
        """从 APK 的 DEX 真实提取 (strings, classes, urls)。无 androguard 依赖。"""
        import re
        import zipfile

        from src.utils.binary_strings import extract_strings_from_bytes

        if not apk_path or not zipfile.is_zipfile(apk_path):
            return [], [], []
        all_strings: List[str] = []
        classes: set = set()
        urls: set = set()
        try:
            with zipfile.ZipFile(apk_path) as zf:
                for name in zf.namelist():
                    if not name.endswith(".dex"):
                        continue
                    dex_strings = extract_strings_from_bytes(zf.read(name), min_length=4)
                    all_strings.extend(dex_strings)
                    joined = "\n".join(dex_strings)
                    for desc in re.findall(r"L[A-Za-z0-9_$/]+;", joined):
                        classes.add(desc[1:-1].replace("/", "."))
                    for url in re.findall(r"https?://[^\s\"'<>]+", joined):
                        urls.add(url)
        except Exception as e:
            logger.warning(f"APK metadata extraction failed: {e}")
            return [], [], []
        # 去重 + cap 防大 APK 内存膨胀
        dedup_strings = list(dict.fromkeys(all_strings))[:5000]
        return dedup_strings, sorted(classes)[:2000], sorted(urls)

    # androguard dx 枚举的 DEX 体积上限: sync 上下文无 asyncio 超时 (#16 是 async 用
    # wait_for), 改用 DEX 体积 guard 兜底 AnalyzeAPK 成本。实测 ~0.45s/MB DEX → 50MB ≈ 22s
    # 上限; 超限/无 DEX → string-table fallback (honest degradation, 不 hang 管线)。
    _ANDROGUARD_MAX_DEX_BYTES = 50 * 1024 * 1024

    def _extract_apk_metadata_androguard(self, apk_path: str) -> None:
        """androguard dx 真实枚举 (strings, classes, urls) — 精度优先于 string-table regex。

        get_classes()+is_external() 取 *已定义* app 类 (排除 external 引用/framework/字面量噪声,
        优于 regex 把所有被引用描述符混入分母); get_strings() 取真实 DEX 字符串常量池。androguard
        缺失/失败/非 zip/DEX 过大 → 返回 None (触发 _extract_apk_metadata string-table fallback)。
        诚实边界: packed APK 仅见 shell DEX 类 (加密 DEX 不可见, 与 string-table 同限)。
        """
        import re
        import zipfile

        if not apk_path or not zipfile.is_zipfile(apk_path):
            return None
        # DEX 体积 guard (sync 无超时 → 防大 APK hang)
        try:
            with zipfile.ZipFile(apk_path) as zf:
                dex_bytes = sum(
                    zf.getinfo(n).file_size for n in zf.namelist() if n.endswith(".dex")
                )
        except Exception:
            return None
        if dex_bytes == 0 or dex_bytes > self._ANDROGUARD_MAX_DEX_BYTES:
            if dex_bytes > self._ANDROGUARD_MAX_DEX_BYTES:
                logger.info(
                    f"DEX {dex_bytes / 1024 / 1024:.0f}MB > guard "
                    f"{self._ANDROGUARD_MAX_DEX_BYTES / 1024 / 1024:.0f}MB → string-table fallback"
                )
            return None
        try:
            try:  # androguard 4.x 用 loguru, 抑制其 DEBUG 噪声
                from loguru import logger as _loguru

                _loguru.disable("androguard")
            except Exception:
                pass
            from androguard.misc import AnalyzeAPK
        except Exception:
            return None  # androguard 不可用 → fallback string-table
        try:
            _a, _d, dx = AnalyzeAPK(apk_path)
        except Exception as e:
            logger.warning(f"androguard AnalyzeAPK (metadata) failed (fallback string-table): {e}")
            return None
        classes: set = set()
        for c in dx.get_classes():
            try:
                if c.is_external():
                    continue
            except Exception:
                continue
            name = str(c.name)
            if name.startswith("L") and name.endswith(";"):
                classes.add(name[1:-1].replace("/", "."))
        all_strings: List[str] = []
        urls: set = set()
        for s in dx.get_strings():
            try:
                v = str(s.get_value())
            except Exception:
                continue
            if not v:
                continue
            all_strings.append(v)
            for url in re.findall(r"https?://[^\s\"'<>]+", v):
                urls.add(url)
        # 去重 + cap (与 string-table fallback 一致, 防下游内存膨胀)
        dedup_strings = list(dict.fromkeys(all_strings))[:5000]
        return dedup_strings, sorted(classes)[:2000], sorted(urls)

    def _stage_packer_detection(self) -> None:
        """阶段2: 商业壳检测"""
        stage = PipelineStage.PACKER_DETECTION
        logger.info(f"Stage: {stage.value}")

        try:
            result = self.packer_detector.analyze(
                file_path=self.context.file_path,
                strings=self.context.strings,
                classes=self.context.classes,
                so_files=self.context.so_files,
            )

            self.context.stage_results.append(
                StageResult(
                    stage=stage,
                    success=True,
                    data={
                        "detected_packers": [
                            {
                                "type": p.packer_type.value,
                                "name": p.name,
                                "confidence": p.confidence,
                            }
                            for p in result.detected_packers
                        ],
                        "protection_level": result.protection_level.value,
                        "difficulty": result.difficulty,
                    },
                )
            )

        except Exception as e:
            logger.error(f"Packer detection error: {e}")
            self.context.stage_results.append(
                StageResult(
                    stage=stage,
                    success=False,
                    error=str(e),
                )
            )

    def _stage_encryption_analysis(self) -> None:
        """阶段3: 加密分析"""
        stage = PipelineStage.ENCRYPTION_ANALYSIS
        logger.info(f"Stage: {stage.value}")

        # 反欺骗止血: 原硬编码 encryption_methods=["AES","RSA"]/key_management="hardcoded"
        # 不论输入 APK 永远相同 = 伪造 (注释"简化处理")。真实加密分析需扫描真实代码/常量。
        # 实现前诚实返回空 + unavailable, 不伪造。
        self.context.stage_results.append(
            StageResult(
                stage=stage,
                success=True,
                data={
                    "encryption_methods": [],
                    "key_management": None,
                    "backend_status": "unavailable",
                    "note": "encryption analysis unimplemented (stub); withheld (anti-deception)",
                },
            )
        )

    def _stage_account_security(self) -> None:
        """阶段4: 账户安全分析"""
        stage = PipelineStage.ACCOUNT_SECURITY
        logger.info(f"Stage: {stage.value}")

        try:
            result = self.account_analyzer.analyze(
                file_path=self.context.file_path,
                smali_code=self.context.smali_code,
                urls=self.context.urls,
                strings=self.context.strings,
            )

            self.context.stage_results.append(
                StageResult(
                    stage=stage,
                    success=True,
                    data={
                        "account_mechanisms": [m.value for m in result.account_mechanisms],
                        "risk_score": result.risk_score,
                        "risk_level": result.risk_level,
                        "vulnerabilities": result.vulnerabilities,
                    },
                )
            )

        except Exception as e:
            logger.error(f"Account security analysis error: {e}")
            self.context.stage_results.append(
                StageResult(
                    stage=stage,
                    success=False,
                    error=str(e),
                )
            )

    def _stage_risk_control(self) -> None:
        """阶段5: 风控分析"""
        stage = PipelineStage.RISK_CONTROL
        logger.info(f"Stage: {stage.value}")

        # 反欺骗止血: 原硬编码 risk_controls=["device_fingerprint","behavior_analysis"]/
        # bypass_difficulty="medium" 不论输入 APK 永远相同 = 伪造。真实风控分析需检测真实风控
        # SDK/逻辑。实现前诚实返回空 + unavailable, 不伪造。
        self.context.stage_results.append(
            StageResult(
                stage=stage,
                success=True,
                data={
                    "risk_controls": [],
                    "bypass_difficulty": None,
                    "backend_status": "unavailable",
                    "note": "risk-control analysis unimplemented (stub); withheld (anti-deception)",
                },
            )
        )

    def _stage_api_analysis(self) -> None:
        """阶段6: API分析"""
        stage = PipelineStage.API_ANALYSIS
        logger.info(f"Stage: {stage.value}")

        try:
            # 使用API端点发现器
            discoverer = APIEndpointDiscovery()
            result = discoverer.analyze(
                file_path=self.context.file_path,
                strings=self.context.strings,
            )

            self.context.stage_results.append(
                StageResult(
                    stage=stage,
                    success=True,
                    data={
                        "total_endpoints": result.total_endpoints,
                        "unique_hosts": list(result.unique_hosts),
                        "by_category": dict(result.by_category),
                        "by_method": dict(result.by_method),
                        "by_risk": dict(result.by_risk),
                        "auth_required_count": result.auth_required_count,
                        "sensitive_endpoint_count": result.sensitive_endpoint_count,
                        "endpoints": result.endpoints,
                        "http_clients": result.http_clients,
                        "auth_mechanisms": result.auth_mechanisms,
                    },
                )
            )

        except Exception as e:
            logger.error(f"API analysis error: {e}")
            self.context.stage_results.append(
                StageResult(
                    stage=stage,
                    success=False,
                    error=str(e),
                )
            )

    def _stage_decryption_analysis(self) -> None:
        """阶段7: 解密协议分析 + AI增强"""
        stage = PipelineStage.DECRYPTION_ANALYSIS
        logger.info(f"Stage: {stage.value}")

        try:
            # 基础解密分析
            result = self.decryption_analyzer.analyze(
                file_path=self.context.file_path,
                strings=self.context.strings,
                smali_code=self.context.smali_code,
            )

            # AI增强：生成解密脚本
            ai_scripts = []
            for impl in result.implementations:
                try:
                    # 获取AI解密方案
                    decryption_plan = generate_decryption_plan(
                        encryption_type=impl.encryption_type.value,
                        encryption_mode=impl.mode.value if impl.mode else "CBC",
                        key_source="hardcoded",  # 从分析结果获取
                    )

                    if "script" in decryption_plan:
                        ai_scripts.append(
                            {
                                "type": impl.encryption_type.value,
                                "script_name": decryption_plan["script"]["name"],
                                "language": decryption_plan["script"]["language"],
                                "confidence": decryption_plan["script"]["confidence"],
                                "required_inputs": decryption_plan["required_inputs"],
                                "warnings": decryption_plan["warnings"],
                                "code_preview": decryption_plan["script"]["code"][:200],
                            }
                        )
                except Exception as e:
                    logger.warning(f"AI script generation failed for {impl.encryption_type}: {e}")

            self.context.stage_results.append(
                StageResult(
                    stage=stage,
                    success=True,
                    data={
                        "implementations": [
                            {
                                "type": impl.encryption_type.value,
                                "algorithm": impl.algorithm,
                                "mode": impl.mode.value if impl.mode else "unknown",
                            }
                            for impl in result.implementations
                        ],
                        "risk_level": result.risk_level,
                        "recommendations": result.recommendations,
                        "ai_generated_scripts": ai_scripts,
                    },
                )
            )

        except Exception as e:
            logger.error(f"Decryption analysis error: {e}")
            self.context.stage_results.append(
                StageResult(
                    stage=stage,
                    success=False,
                    error=str(e),
                )
            )

    def _stage_knowledge_lookup(self) -> None:
        """阶段8: 知识库查询"""
        stage = PipelineStage.KNOWLEDGE_LOOKUP
        logger.info(f"Stage: {stage.value}")

        if not self.knowledge_base:
            return

        try:
            # 获取packer类型
            packer_type = "unknown"
            for result in self.context.stage_results:
                if result.stage == PipelineStage.PACKER_DETECTION:
                    if result.data.get("detected_packers"):
                        packer_type = result.data["detected_packers"][0].get("type", "unknown")

            # 查询知识库
            recommendations = get_attack_recommendations(
                package_name=self.context.package_name,
                version=self.context.version,
                packer_type=packer_type,
                category="unknown",
            )

            self.context.stage_results.append(
                StageResult(
                    stage=stage,
                    success=True,
                    data={
                        "recommendations": recommendations,
                    },
                )
            )

        except Exception as e:
            logger.error(f"Knowledge lookup error: {e}")

    def _stage_report_generation(self) -> None:
        """阶段9: 报告生成"""
        stage = PipelineStage.REPORT_GENERATION
        logger.info(f"Stage: {stage.value}")

        self.context.stage_results.append(
            StageResult(
                stage=stage,
                success=True,
                data={"generated": True},
            )
        )

    def _generate_final_report(self, duration: float) -> Dict[str, Any]:
        """生成最终报告"""
        # 汇总所有阶段结果
        summary = {
            "file_path": self.context.file_path if self.context else "",
            "analysis_time": datetime.now().isoformat(),
            "duration_seconds": duration,
            "stages": [],
            "summary": {},
            "recommendations": [],
            "risk_level": "unknown",
        }

        if not self.context:
            return summary

        # 收集所有数据
        all_data = {}
        for result in self.context.stage_results:
            all_data[result.stage.value] = result.data
            if result.error:
                all_data[f"{result.stage.value}_error"] = result.error

        summary["stages"] = all_data

        # 生成摘要
        packer_info = all_data.get("packer_detection", {})
        account_info = all_data.get("account_security", {})
        decrypt_info = all_data.get("decryption_analysis", {})
        knowledge_info = all_data.get("knowledge_lookup", {})

        summary["summary"] = {
            "package": self.context.package_name,
            "version": self.context.version,
            "protection_level": packer_info.get("protection_level", "unknown"),
            "account_risk": account_info.get("risk_level", "unknown"),
            "encryption_risk": decrypt_info.get("risk_level", "unknown"),
            "knowledge_type": knowledge_info.get("type", "new_app"),
        }

        # 收集所有建议
        all_recommendations = []
        if decrypt_info.get("recommendations"):
            all_recommendations.extend(decrypt_info["recommendations"])
        if knowledge_info.get("suggestions"):
            all_recommendations.extend(knowledge_info["suggestions"])

        summary["recommendations"] = all_recommendations

        # 风险等级
        risk_levels = [
            packer_info.get("difficulty", 0) * 10,
            account_info.get("risk_score", 0),
        ]
        avg_risk = sum(risk_levels) / len(risk_levels) if risk_levels else 0
        summary["risk_level"] = (
            "critical"
            if avg_risk > 70
            else "high"
            if avg_risk > 50
            else "medium"
            if avg_risk > 30
            else "low"
        )

        return summary


# ==================== 便捷函数 ====================


def analyze_apk_full(
    file_path: str,
    deep: bool = True,
    enable_frida: bool = False,
) -> Dict[str, Any]:
    """
    便捷函数：完整APK分析

    Args:
        file_path: APK路径
        deep: 深度分析
        enable_frida: 启用Frida

    Returns:
        完整分析报告
    """
    config = PipelineConfig(
        deep_analysis=deep,
        frida_enabled=enable_frida,
        enable_packer_detection=True,
        enable_account_security=True,
        enable_decryption_analysis=True,
        enable_knowledge_lookup=True,
    )

    pipeline = APKAnalysisPipeline(config)
    return pipeline.run(file_path)


def quick_scan(file_path: str) -> Dict[str, Any]:
    """快速扫描 - 仅基础分析"""
    config = PipelineConfig(
        deep_analysis=False,
        enable_packer_detection=True,
        enable_account_security=False,
        enable_decryption_analysis=False,
        enable_knowledge_lookup=False,
    )

    pipeline = APKAnalysisPipeline(config)
    return pipeline.run(file_path)


if __name__ == "__main__":
    # 示例使用
    import sys

    if len(sys.argv) > 1:
        apk_path = sys.argv[1]
    else:
        apk_path = "sample.apk"

    print(f"Analyzing: {apk_path}")
    result = analyze_apk_full(apk_path)

    print("\n" + "=" * 60)
    print("APK Analysis Report")
    print("=" * 60)
    print(json.dumps(result, indent=2, ensure_ascii=False))

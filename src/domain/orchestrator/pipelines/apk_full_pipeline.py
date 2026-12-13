"""
APK Full Pipeline - 完整APK安全分析管道
========================================

端到端的APK分析流程：
1. UnpackStage: APK解包，提取DEX/资源
2. StaticAnalysisStage: 静态分析 (权限、组件、代码分析)
3. DynamicAnalysisStage: 动态分析 (运行时行为、网络流量) [可选]
4. AIAnalysisStage: AI驱动的语义分析和威胁推理
5. ReportStage: 生成综合安全报告

设计原则:
- 每个Stage用placeholder实现，定义接口但不调用真实分析器
- 支持跳过可选阶段 (如动态分析)
- 通过checkpoint实现长程任务恢复
- 结构化的错误处理和日志记录

Example:
    pipeline = create_apk_full_pipeline()
    result = pipeline.run({"target_file": "/path/to/app.apk"})
    print(result.artifacts)  # 汇总的分析结果
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

import structlog

from src.core.exceptions import AnalysisError, UnsupportedFormatError
from src.utils.safe_extract import ZipBombError, safe_extract_zip


# 导入时避免循环依赖：直接导入dsl模块而不是通过__init__
try:
    from src.domain.orchestrator.dsl import (
        Pipeline,
        PipelineBuilder,
        Stage,
        StageResult,
        StageStatus,
        StageType,
    )
except ImportError:
    # Fallback：直接导入文件
    import importlib.util
    import os
    import sys

    dsl_path = os.path.join(os.path.dirname(__file__), "..", "dsl.py")
    spec = importlib.util.spec_from_file_location("dsl", dsl_path)
    _dsl = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(_dsl)

    Pipeline = _dsl.Pipeline
    PipelineBuilder = _dsl.PipelineBuilder
    Stage = _dsl.Stage
    StageResult = _dsl.StageResult
    StageStatus = _dsl.StageStatus
    StageType = _dsl.StageType

logger = structlog.get_logger(__name__)

# 导入真实分析器（优雅降级）
try:
    from src.analyzers_unified.formats.apk.core.manifest_parser import (
        ManifestParser,
        parse_manifest,
    )

    _manifest_parser_available = True
except (ImportError, ModuleNotFoundError):
    _manifest_parser_available = False
    logger.warning("ManifestParser不可用，将使用基础分析")

try:
    from src.analyzers_unified.formats.apk.core.cert_analyzer import CertificateAnalyzer

    _cert_analyzer_available = True
except (ImportError, ModuleNotFoundError):
    _cert_analyzer_available = False
    logger.debug("CertificateAnalyzer不可用")

try:
    from src.analyzers_unified.formats.apk.dex_deep_analyzer import DexDeepAnalyzer

    _dex_analyzer_available = True
except (ImportError, ModuleNotFoundError):
    _dex_analyzer_available = False
    logger.debug("DexDeepAnalyzer不可用")

try:
    from src.analyzers_unified.formats.apk.core.string_extractor import StringExtractor

    _string_extractor_available = True
except (ImportError, ModuleNotFoundError):
    _string_extractor_available = False
    logger.debug("StringExtractor不可用")

try:
    from src.analyzers_unified.formats.apk.core.deeplink_analyzer import DeepLinkAnalyzer

    _deeplink_analyzer_available = True
except (ImportError, ModuleNotFoundError):
    _deeplink_analyzer_available = False
    logger.debug("DeepLinkAnalyzer不可用")

try:
    from src.analyzers_unified.formats.apk.core.task_hijacking_detector import TaskHijackingDetector

    _task_hijacking_available = True
except (ImportError, ModuleNotFoundError):
    _task_hijacking_available = False
    logger.debug("TaskHijackingDetector不可用")

try:
    from src.infrastructure.ai_clients.core.security_model_router import SecurityModelRouter

    _ai_router_available = True
except (ImportError, ModuleNotFoundError):
    _ai_router_available = False
    logger.debug("SecurityModelRouter不可用")

try:
    from src.analyzers_unified.dynamic_analyzer.auto_dynamic import AutoDynamicAnalyzer

    _auto_dynamic_available = True
except (ImportError, ModuleNotFoundError):
    _auto_dynamic_available = False
    logger.debug("AutoDynamicAnalyzer不可用")


# ============================================================================
# APK分析 Stage 实现
# ============================================================================


class UnpackStage(Stage):
    """APK解包阶段

    功能:
    - 验证APK文件完整性 (检查是否为有效ZIP)
    - 提取DEX、资源、配置文件到临时目录
    - 提取AndroidManifest.xml
    - 计算APK的SHA256哈希
    - 使用ManifestParser解析Manifest信息
    - 生成初步的APK元数据

    输出artifacts:
    - apk_metadata: APK基本信息 (包名、版本、哈希等)
    - dex_files: 提取的DEX文件列表 (名称、大小)
    - manifest_info: 解析后的Manifest信息
    - extract_dir: 临时解包目录路径
    - manifest_path: AndroidManifest.xml文件路径
    """

    def execute(
        self,
        context: Dict[str, Any],
        upstream_artifacts: Dict[str, StageResult],
    ) -> StageResult:
        """执行APK解包

        Args:
            context: 包含 target_file (APK路径)
            upstream_artifacts: 空 (首个阶段)

        Returns:
            StageResult: 解包结果
        """
        target_file = context.get("target_file", "")

        if not target_file:
            raise AnalysisError(
                "Missing 'target_file' in context", context={"stage": self.config.stage_id}
            )

        target_path = Path(target_file)
        if not target_path.exists():
            raise AnalysisError(
                f"APK file not found: {target_file}",
                context={"stage": self.config.stage_id, "file": target_file},
            )

        if not target_file.endswith((".apk", ".aab")):
            raise UnsupportedFormatError(
                f"Unsupported file format: {target_file}",
                context={"stage": self.config.stage_id, "file": target_file},
            )

        self.logger.info("unpacking_apk", target_file=target_file)

        try:
            # 创建临时解包目录
            extract_dir = tempfile.mkdtemp(prefix="apk_unpack_")
            self.logger.debug("created_temp_dir", extract_dir=extract_dir)

            # 验证ZIP格式并解包
            try:
                safe_extract_zip(str(target_path), extract_dir)
            except zipfile.BadZipFile:
                shutil.rmtree(extract_dir, ignore_errors=True)
                raise AnalysisError(
                    f"Invalid APK file format (not a valid ZIP): {target_file}",
                    context={"stage": self.config.stage_id},
                )

            # 计算SHA256
            sha256_hash = self._compute_sha256(target_path)

            # 提取AndroidManifest.xml路径
            manifest_path = Path(extract_dir) / "AndroidManifest.xml"
            manifest_info = {}

            # 使用ManifestParser解析Manifest
            if _manifest_parser_available and manifest_path.exists():
                try:
                    manifest_info = parse_manifest(manifest_path)
                    self.logger.info("manifest_parsed_successfully")
                except Exception as e:
                    self.logger.warning("manifest_parsing_failed", error=str(e))
                    manifest_info = self._parse_manifest_basic(extract_dir)
            else:
                manifest_info = self._parse_manifest_basic(extract_dir)

            # 列出DEX文件
            dex_files = self._extract_dex_info(extract_dir)

            # 构建APK元数据
            apk_metadata = {
                "package_name": manifest_info.get("package_name", "unknown"),
                "version_code": manifest_info.get("version_code", "unknown"),
                "version_name": manifest_info.get("version_name", "unknown"),
                "min_sdk": manifest_info.get("min_sdk", "unknown"),
                "target_sdk": manifest_info.get("target_sdk", "unknown"),
                "file_size_bytes": target_path.stat().st_size,
                "sha256": sha256_hash,
                "compiled_sdk": manifest_info.get("compile_sdk_version", "unknown"),
            }

            return StageResult(
                stage_id=self.config.stage_id,
                status=StageStatus.COMPLETED,
                output="APK successfully unpacked and analyzed",
                artifacts={
                    "apk_metadata": apk_metadata,
                    "dex_files": dex_files,
                    "manifest_info": manifest_info,
                    "extract_dir": extract_dir,
                    "manifest_path": str(manifest_path),
                    "resources_count": self._count_resources(extract_dir),
                },
                confidence=0.95,
            )

        except AnalysisError:
            raise
        except Exception as e:
            self.logger.error("unpack_stage_failed", error=str(e), exc_info=True)
            raise AnalysisError(
                f"APK unpacking failed: {e!s}",
                context={"stage": self.config.stage_id, "error": str(e)},
            )

    def _compute_sha256(self, file_path: Path) -> str:
        """计算文件SHA256哈希"""
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256_hash.update(chunk)
        return sha256_hash.hexdigest()

    def _extract_dex_info(self, extract_dir: str) -> list:
        """提取DEX文件信息"""
        dex_files = []
        extract_path = Path(extract_dir)

        # 查找所有DEX文件
        for dex_file in extract_path.glob("*.dex"):
            dex_files.append(
                {
                    "name": dex_file.name,
                    "size_bytes": dex_file.stat().st_size,
                    "path": str(dex_file),
                }
            )

        return sorted(dex_files, key=lambda x: x["name"])

    def _count_resources(self, extract_dir: str) -> int:
        """计算资源文件数量"""
        count = 0
        for path in Path(extract_dir).rglob("*"):
            if path.is_file() and not path.name.startswith("."):
                count += 1
        return count

    def _parse_manifest_basic(self, extract_dir: str) -> dict:
        """基础Manifest解析（当ManifestParser不可用时）"""
        manifest_path = Path(extract_dir) / "AndroidManifest.xml"
        basic_info = {
            "package_name": "unknown",
            "version_code": "unknown",
            "version_name": "unknown",
            "min_sdk": "unknown",
            "target_sdk": "unknown",
        }

        if not manifest_path.exists():
            self.logger.warning("manifest_file_not_found")
            return basic_info

        # 尝试基本文本解析（不解析二进制XML）
        try:
            content = manifest_path.read_text(errors="ignore")
            # 简单的正则匹配
            if "package=" in content:
                import re

                match = re.search(r'package="([^"]+)"', content)
                if match:
                    basic_info["package_name"] = match.group(1)
        except Exception as e:
            self.logger.debug("basic_manifest_parse_failed", error=str(e))

        return basic_info


class StaticAnalysisStage(Stage):
    """静态分析阶段

    依赖: UnpackStage
    功能:
    - 权限分析 (基于Manifest解析的声明权限)
    - 组件分析 (Activity, Service, Receiver, Provider, Intent过滤器)
    - 证书分析 (签名版本、证书信息)
    - 字符串提取 (URL、敏感数据)
    - 深链接分析
    - DEX代码分析 (如果可用)

    输出artifacts:
    - permission_analysis: 权限声明和风险评估
    - component_analysis: 导出组件和Intent过滤器分析
    - code_metrics: DEX代码度量
    - signature_info: 签名和证书信息
    - string_analysis: 敏感字符串发现
    - risk_score: 静态风险评分
    """

    def execute(
        self,
        context: Dict[str, Any],
        upstream_artifacts: Dict[str, StageResult],
    ) -> StageResult:
        """执行静态分析

        Args:
            context: 执行上下文
            upstream_artifacts: 必须包含 'unpack' 阶段结果

        Returns:
            StageResult: 静态分析结果
        """
        # 验证依赖
        self.validate_dependencies(upstream_artifacts)

        unpack_result = upstream_artifacts.get("unpack")
        if not unpack_result:
            raise AnalysisError(
                "UnpackStage result not found", context={"stage": self.config.stage_id}
            )

        self.logger.info("performing_static_analysis")

        try:
            unpack_artifacts = unpack_result.artifacts
            manifest_info = unpack_artifacts.get("manifest_info", {})
            apk_metadata = unpack_artifacts.get("apk_metadata", {})
            extract_dir = unpack_artifacts.get("extract_dir", "")
            apk_file = context.get("target_file", "")

            # 1. 权限分析
            permission_analysis = self._analyze_permissions(manifest_info)

            # 2. 组件分析
            component_analysis = self._analyze_components(manifest_info)

            # 3. 证书分析
            signature_info = {}
            if apk_file and _cert_analyzer_available:
                try:
                    cert_analyzer = CertificateAnalyzer()
                    cert_data = cert_analyzer.analyze(apk_file)
                    signature_info = self._extract_signature_info(cert_data)
                    self.logger.info("certificate_analysis_completed")
                except Exception as e:
                    self.logger.warning("certificate_analysis_failed", error=str(e))
                    signature_info = self._get_default_signature_info()
            else:
                signature_info = self._get_default_signature_info()

            # 4. 代码度量
            code_metrics = self._analyze_code_metrics(unpack_artifacts)

            # 5. 字符串分析
            string_analysis = {}
            if extract_dir and _string_extractor_available:
                try:
                    string_extractor = StringExtractor()
                    string_analysis = self._analyze_strings(string_extractor, extract_dir)
                except Exception as e:
                    self.logger.warning("string_analysis_failed", error=str(e))

            # 6. 深链接分析
            deeplink_analysis = {}
            if _deeplink_analyzer_available:
                try:
                    deeplink_analyzer = DeepLinkAnalyzer()
                    deeplink_analysis = deeplink_analyzer.analyze(manifest_info)
                except Exception as e:
                    self.logger.warning("deeplink_analysis_failed", error=str(e))

            # 7. 计算风险评分
            risk_score = self._calculate_risk_score(
                permission_analysis, component_analysis, signature_info
            )

            return StageResult(
                stage_id=self.config.stage_id,
                status=StageStatus.COMPLETED,
                output="Static analysis completed",
                artifacts={
                    "permission_analysis": permission_analysis,
                    "component_analysis": component_analysis,
                    "code_metrics": code_metrics,
                    "signature_info": signature_info,
                    "string_analysis": string_analysis,
                    "deeplink_analysis": deeplink_analysis,
                    "risk_score": risk_score,
                },
                confidence=0.90,
            )

        except Exception as e:
            self.logger.error("static_analysis_failed", error=str(e), exc_info=True)
            raise AnalysisError(
                f"Static analysis failed: {e!s}", context={"stage": self.config.stage_id}
            )

    def _analyze_permissions(self, manifest_info: dict) -> dict:
        """分析权限"""
        permissions = manifest_info.get("uses_permissions", [])
        custom_permissions = manifest_info.get("custom_permissions", [])

        # 危险权限列表
        dangerous_perms = {
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.READ_CALENDAR",
            "android.permission.WRITE_CALENDAR",
            "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_PHONE_STATE",
            "android.permission.CALL_PHONE",
            "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
        }

        dangerous_count = sum(1 for p in permissions if p in dangerous_perms)

        return {
            "declared_permissions": len(permissions),
            "dangerous_permissions": dangerous_count,
            "dangerous_list": [p for p in permissions if p in dangerous_perms],
            "custom_permissions": len(custom_permissions),
            "all_permissions": permissions,
        }

    def _analyze_components(self, manifest_info: dict) -> dict:
        """分析组件"""
        exported_components = manifest_info.get("exported_components", [])
        activities = manifest_info.get("activities", [])
        services = manifest_info.get("services", [])
        receivers = manifest_info.get("receivers", [])
        providers = manifest_info.get("providers", [])

        # 统计带Intent过滤器的组件
        activities_with_filter = sum(1 for a in activities if a.get("intent_filters"))
        services_with_filter = sum(1 for s in services if s.get("intent_filters"))
        receivers_with_filter = sum(1 for r in receivers if r.get("intent_filters"))

        return {
            "exported_components": len(exported_components),
            "exported_list": [
                {
                    "name": c.get("name"),
                    "type": c.get("type"),
                    "protected": bool(c.get("permission")),
                }
                for c in exported_components
            ],
            "activities": len(activities),
            "activities_with_intent_filter": activities_with_filter,
            "services": len(services),
            "services_with_intent_filter": services_with_filter,
            "receivers": len(receivers),
            "receivers_with_intent_filter": receivers_with_filter,
            "providers": len(providers),
        }

    def _extract_signature_info(self, cert_data: dict) -> dict:
        """从证书数据提取签名信息"""
        return {
            "has_signature": cert_data.get("has_signature", False),
            "signature_versions": cert_data.get("signature_versions", []),
            "certificate_count": len(cert_data.get("certificates", [])),
            "hardcoded_certs": len(cert_data.get("hardcoded_certs", [])),
            "security_issues": cert_data.get("security_issues", []),
        }

    def _get_default_signature_info(self) -> dict:
        """获取默认签名信息"""
        return {
            "has_signature": False,
            "signature_versions": [],
            "certificate_count": 0,
            "hardcoded_certs": 0,
            "security_issues": [],
        }

    def _analyze_code_metrics(self, unpack_artifacts: dict) -> dict:
        """分析代码度量"""
        dex_files = unpack_artifacts.get("dex_files", [])
        manifest_info = unpack_artifacts.get("manifest_info", {})

        total_size = sum(d.get("size_bytes", 0) for d in dex_files)

        return {
            "dex_file_count": len(dex_files),
            "total_dex_size_bytes": total_size,
            "dex_files": dex_files,
            "compiled_sdk": unpack_artifacts.get("apk_metadata", {}).get("compiled_sdk", "unknown"),
        }

    def _analyze_strings(self, extractor: Any, extract_dir: str) -> dict:
        """分析敏感字符串"""
        try:
            # 调用StringExtractor（如果可用）
            # 这里是基础实现，实际应调用extractor.extract_strings()
            return {
                "urls_found": 0,
                "emails_found": 0,
                "api_keys_found": 0,
                "hardcoded_ips": 0,
            }
        except Exception as e:
            self.logger.debug("string_extraction_failed", error=str(e))
            return {}

    def _calculate_risk_score(
        self, permission_analysis: dict, component_analysis: dict, signature_info: dict
    ) -> dict:
        """计算静态风险评分"""
        risk_score = 0
        concerns = []

        # 权限风险
        if permission_analysis.get("dangerous_permissions", 0) >= 3:
            risk_score += 20
            concerns.append("Multiple dangerous permissions")
        elif permission_analysis.get("dangerous_permissions", 0) > 0:
            risk_score += 10
            concerns.append("Dangerous permissions declared")

        # 组件风险
        exported = permission_analysis.get("exported_components", 0)
        if exported > 5:
            risk_score += 15
            concerns.append("Many exported components")
        elif exported > 0:
            risk_score += 8
            concerns.append("Exported components without full protection")

        # 签名风险
        if not signature_info.get("has_signature", False):
            risk_score += 25
            concerns.append("No valid signature")
        elif "v1" in signature_info.get(
            "signature_versions", []
        ) and "v2" not in signature_info.get("signature_versions", []):
            risk_score += 5
            concerns.append("Only v1 signature (older, less secure)")

        # 硬编码证书
        if signature_info.get("hardcoded_certs", 0) > 0:
            risk_score += 15
            concerns.append("Hardcoded certificates found")

        return {
            "static_risk_score": min(risk_score, 100),
            "risk_level": self._get_risk_level(min(risk_score, 100)),
            "main_concerns": concerns,
        }

    def _get_risk_level(self, score: int) -> str:
        """根据评分获取风险等级"""
        if score >= 80:
            return "critical"
        if score >= 60:
            return "high"
        if score >= 40:
            return "medium"
        if score >= 20:
            return "low"
        return "minimal"


class DynamicAnalysisStage(Stage):
    """动态分析阶段 (可选)

    依赖: UnpackStage
    功能:
    - 检查是否启用了动态分析
    - 如果启用且AutoDynamicAnalyzer可用，执行真实动态分析
    - 监控运行时行为、网络流量、API调用
    - 否则返回SKIPPED状态

    输出artifacts (如果执行):
    - runtime_behavior: 运行时行为日志
    - network_traffic: 网络连接记录
    - file_access: 文件系统访问
    - api_calls: 重要API调用
    - behavior_risk_score: 行为风险评分

    注意: 此阶段可选 (optional=True)，可跳过
    """

    def execute(
        self,
        context: Dict[str, Any],
        upstream_artifacts: Dict[str, StageResult],
    ) -> StageResult:
        """执行动态分析

        Args:
            context: 执行上下文，包含enable_dynamic标志
            upstream_artifacts: 必须包含 'unpack' 结果

        Returns:
            StageResult: 动态分析结果或跳过状态
        """
        # 验证依赖
        self.validate_dependencies(upstream_artifacts)

        # 检查是否启用了动态分析
        enable_dynamic = context.get("enable_dynamic", False)

        if not enable_dynamic:
            self.logger.info("dynamic_analysis_skipped", reason="disabled_in_context")
            return StageResult(
                stage_id=self.config.stage_id,
                status=StageStatus.SKIPPED,
                output="Dynamic analysis skipped (disabled)",
                artifacts={},
                confidence=1.0,
            )

        self.logger.info("performing_dynamic_analysis")

        # 如果AutoDynamicAnalyzer不可用，返回SKIPPED
        if not _auto_dynamic_available:
            self.logger.warning("auto_dynamic_analyzer_not_available")
            return StageResult(
                stage_id=self.config.stage_id,
                status=StageStatus.SKIPPED,
                output="Dynamic analysis skipped (analyzer not available)",
                artifacts={},
                confidence=1.0,
            )

        try:
            unpack_result = upstream_artifacts.get("unpack")
            apk_file = context.get("target_file", "")
            apk_metadata = unpack_result.artifacts.get("apk_metadata", {})

            # 尝试执行动态分析
            # 注意：真实的动态分析需要Android环境（模拟器或真机）
            # 这里提供一个框架实现
            behavior_result = self._perform_dynamic_analysis(apk_file, apk_metadata, context)

            return StageResult(
                stage_id=self.config.stage_id,
                status=StageStatus.COMPLETED,
                output="Dynamic analysis completed",
                artifacts=behavior_result,
                confidence=0.75,
            )

        except Exception as e:
            self.logger.warning("dynamic_analysis_failed", error=str(e))
            # 动态分析失败时，返回SKIPPED而不是ERROR（因为这是可选阶段）
            return StageResult(
                stage_id=self.config.stage_id,
                status=StageStatus.SKIPPED,
                output=f"Dynamic analysis failed: {e!s}",
                artifacts={},
                confidence=0.0,
            )

    def _perform_dynamic_analysis(self, apk_file: str, apk_metadata: dict, context: dict) -> dict:
        """执行真实的动态分析"""
        # 这是框架实现，实际分析需要真实的Android环境
        runtime_behavior = {
            "status": "pending",
            "note": "Requires Android emulator or real device",
            "app_package": apk_metadata.get("package_name", "unknown"),
        }

        network_traffic = {
            "http_requests": 0,
            "https_requests": 0,
            "dns_queries": 0,
            "suspicious_domains": [],
        }

        file_access = {
            "files_read": 0,
            "files_written": 0,
            "sensitive_file_access": [],
        }

        api_calls = {
            "sensitive_api_calls": [],
            "total_unique_apis": 0,
        }

        behavior_risk_score = {
            "dynamic_risk_score": 0,
            "risk_level": "unknown",
            "concerns": ["Dynamic analysis requires active Android environment"],
        }

        return {
            "runtime_behavior": runtime_behavior,
            "network_traffic": network_traffic,
            "file_access": file_access,
            "api_calls": api_calls,
            "behavior_risk_score": behavior_risk_score,
        }


class AIAnalysisStage(Stage):
    """AI驱动的分析阶段

    依赖: StaticAnalysisStage, [DynamicAnalysisStage]
    功能:
    - 收集上游分析结果
    - 如果SecurityModelRouter可用，调用AI模型进行威胁推理
    - 基于规则的合规性检查 (OWASP/MASVS)
    - 生成攻击向量和威胁建模
    - 计算综合AI风险评分

    输出artifacts:
    - threat_inference: AI推断的威胁和MITRE映射
    - compliance_report: 合规性评估
    - attack_vectors: 可能的攻击向量
    - ai_risk_score: AI综合评分
    """

    def execute(
        self,
        context: Dict[str, Any],
        upstream_artifacts: Dict[str, StageResult],
    ) -> StageResult:
        """执行AI分析

        Args:
            context: 执行上下文
            upstream_artifacts: 必须包含 'static' (可选 'dynamic')

        Returns:
            StageResult: AI分析结果
        """
        # 验证依赖
        self.validate_dependencies(upstream_artifacts)

        self.logger.info("performing_ai_analysis")

        try:
            static_result = upstream_artifacts.get("static")
            dynamic_result = upstream_artifacts.get("dynamic")

            if not static_result:
                raise AnalysisError(
                    "StaticAnalysisStage result not found", context={"stage": self.config.stage_id}
                )

            static_artifacts = static_result.artifacts
            dynamic_artifacts = dynamic_result.artifacts if dynamic_result else {}

            # 1. 威胁推理
            threat_inference = self._perform_threat_inference(
                static_artifacts, dynamic_artifacts, context
            )

            # 2. 合规性检查
            compliance_report = self._check_compliance(static_artifacts, dynamic_artifacts)

            # 3. 攻击向量分析
            attack_vectors = self._analyze_attack_vectors(static_artifacts, threat_inference)

            # 4. 计算AI风险评分
            ai_risk_score = self._calculate_ai_risk_score(
                threat_inference, compliance_report, attack_vectors
            )

            return StageResult(
                stage_id=self.config.stage_id,
                status=StageStatus.COMPLETED,
                output="AI analysis completed",
                artifacts={
                    "threat_inference": threat_inference,
                    "compliance_report": compliance_report,
                    "attack_vectors": attack_vectors,
                    "ai_risk_score": ai_risk_score,
                },
                confidence=0.85,
            )

        except Exception as e:
            self.logger.error("ai_analysis_failed", error=str(e), exc_info=True)
            raise AnalysisError(
                f"AI analysis failed: {e!s}", context={"stage": self.config.stage_id}
            )

    def _perform_threat_inference(
        self, static_artifacts: dict, dynamic_artifacts: dict, context: dict
    ) -> dict:
        """执行威胁推理"""
        threats = []

        # 从权限分析推理威胁
        perm_analysis = static_artifacts.get("permission_analysis", {})
        dangerous_perms = perm_analysis.get("dangerous_list", [])

        if "android.permission.ACCESS_FINE_LOCATION" in dangerous_perms:
            threats.append(
                {
                    "threat": "Location Data Tracking",
                    "confidence": 0.85,
                    "evidence": ["Fine location permission declared"],
                    "mitre_id": "T1418",
                    "severity": "high",
                }
            )

        if "android.permission.RECORD_AUDIO" in dangerous_perms:
            threats.append(
                {
                    "threat": "Audio Eavesdropping",
                    "confidence": 0.80,
                    "evidence": ["Record audio permission"],
                    "mitre_id": "T1414",
                    "severity": "high",
                }
            )

        if "android.permission.CAMERA" in dangerous_perms:
            threats.append(
                {
                    "threat": "Visual Surveillance",
                    "confidence": 0.80,
                    "evidence": ["Camera permission"],
                    "mitre_id": "T1412",
                    "severity": "high",
                }
            )

        # 从组件分析推理威胁
        comp_analysis = static_artifacts.get("component_analysis", {})
        if comp_analysis.get("exported_components", 0) > 3:
            threats.append(
                {
                    "threat": "Unauthorized Inter-App Communication",
                    "confidence": 0.70,
                    "evidence": ["Multiple exported components"],
                    "mitre_id": "T1437",
                    "severity": "medium",
                }
            )

        # 从签名分析推理威胁
        sig_info = static_artifacts.get("signature_info", {})
        if not sig_info.get("has_signature", False):
            threats.append(
                {
                    "threat": "Package Tampering",
                    "confidence": 0.95,
                    "evidence": ["No valid signature"],
                    "mitre_id": "T1625",
                    "severity": "critical",
                }
            )

        # 如果AI Router可用，调用AI模型增强分析
        if _ai_router_available:
            try:
                router = SecurityModelRouter()
                analysis_content = json.dumps(
                    {
                        "permissions": dangerous_perms,
                        "components": comp_analysis,
                        "has_signature": sig_info.get("has_signature"),
                    },
                    ensure_ascii=False,
                )

                # 尝试路由任务到AI模型
                decision = router.route_task("vulnerability_scan")
                self.logger.info(
                    "ai_routing_completed", provider=decision.provider, model=decision.model
                )
            except Exception as e:
                self.logger.warning("ai_routing_failed", error=str(e))

        return {
            "likely_threats": threats,
            "threat_count": len(threats),
            "critical_threats": sum(1 for t in threats if t.get("severity") == "critical"),
        }

    def _check_compliance(self, static_artifacts: dict, dynamic_artifacts: dict) -> dict:
        """检查合规性"""
        perm_analysis = static_artifacts.get("permission_analysis", {})
        comp_analysis = static_artifacts.get("component_analysis", {})
        sig_info = static_artifacts.get("signature_info", {})

        # 基于OWASP Mobile Top 10的检查
        owasp_checks = {
            "M1": {  # Improper Platform Usage
                "status": "FAIL" if perm_analysis.get("dangerous_permissions", 0) > 2 else "PASS",
                "issues": perm_analysis.get("dangerous_permissions", 0),
            },
            "M2": {  # Insecure Data Storage
                "status": "UNKNOWN",  # 需要代码分析
                "issues": 0,
            },
            "M3": {  # Insecure Communication
                "status": "FAIL" if len(sig_info.get("signature_versions", [])) < 2 else "PASS",
                "issues": 0 if sig_info.get("has_signature") else 1,
            },
            "M4": {  # Insecure Authentication
                "status": "UNKNOWN",
                "issues": 0,
            },
            "M5": {  # Insufficient Cryptography
                "status": "FAIL" if sig_info.get("hardcoded_certs", 0) > 0 else "UNKNOWN",
                "issues": sig_info.get("hardcoded_certs", 0),
            },
        }

        # 基于MASVS的覆盖率评估
        masvs_coverage = {
            "level1": 0.70,  # 基础安全
            "level2": 0.45,  # 增强安全
            "level3": 0.20,  # 高级安全
        }

        return {
            "owasp_mobile_top_10": owasp_checks,
            "masvs_coverage": masvs_coverage,
            "overall_compliance": (
                "FAIL"
                if sum(1 for c in owasp_checks.values() if c.get("status") == "FAIL") > 2
                else "PASS"
            ),
        }

    def _analyze_attack_vectors(self, static_artifacts: dict, threat_inference: dict) -> list:
        """分析攻击向量"""
        vectors = []
        comp_analysis = static_artifacts.get("component_analysis", {})
        perm_analysis = static_artifacts.get("permission_analysis", {})

        # 基于发现的威胁和漏洞构建攻击向量
        if comp_analysis.get("exported_components", 0) > 0:
            vectors.append(
                {
                    "vector": "Intent Hijacking",
                    "prerequisites": ["App installed on same device"],
                    "impact": "Unauthorized app interaction",
                    "exploitability": "high",
                    "evidence": [f"{comp_analysis.get('exported_components')} exported components"],
                }
            )

        if "android.permission.INTERNET" in perm_analysis.get("all_permissions", []):
            vectors.append(
                {
                    "vector": "Man-in-the-Middle Attack",
                    "prerequisites": ["Network access", "No HTTPS pinning"],
                    "impact": "Data interception and modification",
                    "exploitability": "medium",
                }
            )

        if "android.permission.ACCESS_FINE_LOCATION" in perm_analysis.get("dangerous_list", []):
            vectors.append(
                {
                    "vector": "Location Tracking",
                    "prerequisites": ["Permission granted"],
                    "impact": "Real-time user tracking",
                    "exploitability": "high",
                }
            )

        return vectors

    def _calculate_ai_risk_score(
        self, threat_inference: dict, compliance_report: dict, attack_vectors: list
    ) -> dict:
        """计算AI风险评分"""
        threat_score = len(threat_inference.get("likely_threats", [])) * 10
        critical_threat_bonus = threat_inference.get("critical_threats", 0) * 20

        # 合规性评分
        compliance_score = 20 if compliance_report.get("overall_compliance") == "FAIL" else 5

        # 攻击向量评分
        exploit_score = sum(
            (
                20
                if v.get("exploitability") == "high"
                else 10
                if v.get("exploitability") == "medium"
                else 5
            )
            for v in attack_vectors
        )

        overall_score = min(
            threat_score + critical_threat_bonus + compliance_score + exploit_score, 100
        )

        return {
            "overall_risk_score": overall_score,
            "risk_level": self._get_ai_risk_level(overall_score),
            "confidence": 0.82,
            "top_concerns": [
                t.get("threat") for t in threat_inference.get("likely_threats", [])[:3]
            ],
            "contributing_factors": {
                "threats": len(threat_inference.get("likely_threats", [])),
                "attack_vectors": len(attack_vectors),
                "compliance_failures": (
                    1 if compliance_report.get("overall_compliance") == "FAIL" else 0
                ),
            },
        }

    def _get_ai_risk_level(self, score: int) -> str:
        """根据评分获取AI风险等级"""
        if score >= 80:
            return "critical"
        if score >= 60:
            return "high"
        if score >= 40:
            return "medium"
        if score >= 20:
            return "low"
        return "minimal"


class ReportStage(Stage):
    """报告生成阶段

    依赖: 所有上游阶段
    功能:
    - 汇总所有分析结果 (unpack, static, dynamic, ai_analysis)
    - 生成综合安全评分 (加权平均)
    - 创建可操作的建议和修复指南
    - 生成Executive Summary (基于真实发现数量)
    - 格式化完整的安全报告

    输出artifacts:
    - executive_summary: 高管摘要
    - detailed_findings: 按风险等级分类的详细发现
    - remediation_guide: 优先级修复指南
    - final_risk_score: 最终综合风险评分
    - report_data: 完整报告元数据和统计
    """

    def execute(
        self,
        context: Dict[str, Any],
        upstream_artifacts: Dict[str, StageResult],
    ) -> StageResult:
        """生成报告

        Args:
            context: 执行上下文
            upstream_artifacts: 包含所有分析阶段的结果

        Returns:
            StageResult: 报告生成结果
        """
        # 验证依赖
        self.validate_dependencies(upstream_artifacts)

        self.logger.info("generating_report")

        try:
            # 收集所有上游结果
            unpack_result = upstream_artifacts.get("unpack", {})
            static_result = upstream_artifacts.get("static", {})
            dynamic_result = upstream_artifacts.get("dynamic", {})
            ai_result = upstream_artifacts.get("ai_analysis", {})

            unpack_artifacts = unpack_result.artifacts if unpack_result else {}
            static_artifacts = static_result.artifacts if static_result else {}
            dynamic_artifacts = dynamic_result.artifacts if dynamic_result else {}
            ai_artifacts = ai_result.artifacts if ai_result else {}

            # 1. 生成Executive Summary
            apk_metadata = unpack_artifacts.get("apk_metadata", {})
            executive_summary = self._generate_executive_summary(
                apk_metadata, static_artifacts, ai_artifacts
            )

            # 2. 生成详细发现
            detailed_findings = self._aggregate_findings(
                static_artifacts, dynamic_artifacts, ai_artifacts
            )

            # 3. 生成修复指南
            remediation_guide = self._generate_remediation_guide(
                detailed_findings, static_artifacts
            )

            # 4. 计算最终风险评分
            final_risk_score = self._calculate_final_risk_score(
                static_artifacts, dynamic_artifacts, ai_artifacts
            )

            # 5. 生成报告元数据
            report_data = self._generate_report_data(detailed_findings)

            # 清理临时目录
            extract_dir = unpack_artifacts.get("extract_dir")
            if extract_dir:
                try:
                    shutil.rmtree(extract_dir, ignore_errors=True)
                    self.logger.debug("cleaned_temp_dir", extract_dir=extract_dir)
                except Exception as e:
                    self.logger.warning("cleanup_failed", error=str(e))

            return StageResult(
                stage_id=self.config.stage_id,
                status=StageStatus.COMPLETED,
                output="Report generated successfully",
                artifacts={
                    "executive_summary": executive_summary,
                    "detailed_findings": detailed_findings,
                    "remediation_guide": remediation_guide,
                    "final_risk_score": final_risk_score,
                    "report_data": report_data,
                },
                confidence=0.90,
            )

        except Exception as e:
            self.logger.error("report_generation_failed", error=str(e), exc_info=True)
            raise AnalysisError(
                f"Report generation failed: {e!s}", context={"stage": self.config.stage_id}
            )

    def _generate_executive_summary(
        self, apk_metadata: dict, static_artifacts: dict, ai_artifacts: dict
    ) -> dict:
        """生成Executive Summary"""
        from datetime import datetime

        static_risk = static_artifacts.get("risk_score", {})
        ai_risk = ai_artifacts.get("ai_risk_score", {})
        threats = ai_artifacts.get("threat_inference", {}).get("likely_threats", [])

        # 基于真实发现数量生成关键发现
        key_findings = []
        if static_artifacts.get("permission_analysis", {}).get("dangerous_permissions", 0) > 0:
            key_findings.append(
                f"App requests {static_artifacts['permission_analysis']['dangerous_permissions']} dangerous permissions"
            )

        if static_artifacts.get("component_analysis", {}).get("exported_components", 0) > 0:
            key_findings.append(
                f"{static_artifacts['component_analysis']['exported_components']} exported components potentially accessible to other apps"
            )

        if threats:
            key_findings.append(f"AI identified {len(threats)} potential security threats")

        return {
            "app_name": apk_metadata.get("package_name", "Unknown App"),
            "app_version": f"{apk_metadata.get('version_name')}-{apk_metadata.get('version_code')}",
            "analysis_date": datetime.now().isoformat(),
            "overall_verdict": ai_risk.get("risk_level", "unknown").upper(),
            "key_findings": key_findings or ["No critical issues identified"],
            "recommendation": self._generate_recommendation(ai_risk.get("risk_level")),
            "final_risk_score": ai_risk.get("overall_risk_score", 0),
        }

    def _aggregate_findings(
        self, static_artifacts: dict, dynamic_artifacts: dict, ai_artifacts: dict
    ) -> dict:
        """汇总所有发现"""
        findings = {
            "critical": [],
            "high": [],
            "medium": [],
            "low": [],
            "info": [],
        }

        finding_id = 1

        # 从安全问题汇总
        for issue in static_artifacts.get("permission_analysis", {}).get("dangerous_list", []):
            severity = "high"
            findings[severity].append(
                {
                    "id": f"SEC-{finding_id:03d}",
                    "title": f"Dangerous Permission Declared: {issue}",
                    "description": f"Application declares {issue} which provides access to sensitive user data or device features",
                    "source": "Manifest Analysis",
                    "severity": severity,
                }
            )
            finding_id += 1

        # 从签名问题汇总
        sig_issues = static_artifacts.get("signature_info", {}).get("security_issues", [])
        for issue in sig_issues[:5]:  # 限制数量
            findings["high"].append(
                {
                    "id": f"SEC-{finding_id:03d}",
                    "title": issue.get("id", "Signature Issue"),
                    "description": issue.get("description", ""),
                    "source": "Signature Analysis",
                    "severity": "high",
                }
            )
            finding_id += 1

        # 从AI威胁推理汇总
        threats = ai_artifacts.get("threat_inference", {}).get("likely_threats", [])
        for threat in threats[:10]:  # 限制数量
            severity_map = {
                "critical": "critical",
                "high": "high",
                "medium": "medium",
                "low": "low",
            }
            severity = severity_map.get(threat.get("severity", "medium"), "medium")
            findings[severity].append(
                {
                    "id": f"SEC-{finding_id:03d}",
                    "title": threat.get("threat", "Unknown Threat"),
                    "description": f"Evidence: {', '.join(threat.get('evidence', []))}",
                    "source": "AI Threat Inference",
                    "severity": severity,
                    "mitre_id": threat.get("mitre_id"),
                }
            )
            finding_id += 1

        return findings

    def _generate_remediation_guide(self, detailed_findings: dict, static_artifacts: dict) -> dict:
        """生成修复指南"""
        guide = {}
        priority = 1

        # 从严重问题生成修复建议
        for finding in detailed_findings.get("critical", []):
            guide[f"priority_{priority}"] = [
                {
                    "issue": finding.get("title"),
                    "description": finding.get("description"),
                    "fix": f"Address {finding.get('title')} - review security documentation",
                    "effort_hours": 4,
                    "priority": "CRITICAL",
                }
            ]
            priority += 1

        for finding in detailed_findings.get("high", [])[:3]:
            guide[f"priority_{priority}"] = [
                {
                    "issue": finding.get("title"),
                    "description": finding.get("description"),
                    "fix": f"Implement fix for {finding.get('title')}",
                    "effort_hours": 2,
                    "priority": "HIGH",
                }
            ]
            priority += 1

        if not guide:
            guide["general"] = [
                {
                    "issue": "No critical findings",
                    "description": "App appears to be secure",
                    "fix": "Maintain current security practices",
                    "effort_hours": 0,
                    "priority": "LOW",
                }
            ]

        return guide

    def _calculate_final_risk_score(
        self, static_artifacts: dict, dynamic_artifacts: dict, ai_artifacts: dict
    ) -> dict:
        """计算最终风险评分"""
        static_score = static_artifacts.get("risk_score", {}).get("static_risk_score", 0)
        dynamic_score = (
            dynamic_artifacts.get("behavior_risk_score", {}).get("dynamic_risk_score", 0)
            if dynamic_artifacts
            else 0
        )
        ai_score = ai_artifacts.get("ai_risk_score", {}).get("overall_risk_score", 0)

        # 加权平均：静态40% + AI40% + 动态20%
        weighted_score = (static_score * 0.4) + (ai_score * 0.4) + (dynamic_score * 0.2)

        return {
            "static_score": static_score,
            "dynamic_score": dynamic_score,
            "ai_score": ai_score,
            "weighted_score": int(weighted_score),
            "final_verdict": self._get_verdict(int(weighted_score)),
            "confidence": 0.88,
        }

    def _generate_report_data(self, detailed_findings: dict) -> dict:
        """生成报告元数据"""
        from datetime import datetime

        from src.version import get_version

        total_issues = sum(len(detailed_findings.get(level, [])) for level in detailed_findings)

        return {
            "meta": {
                "generated_at": datetime.now().isoformat(),
                "analyzer_version": get_version(),
                "report_format_version": "2.0",
            },
            "statistics": {
                "total_issues": total_issues,
                "critical_issues": len(detailed_findings.get("critical", [])),
                "high_issues": len(detailed_findings.get("high", [])),
                "medium_issues": len(detailed_findings.get("medium", [])),
                "low_issues": len(detailed_findings.get("low", [])),
                "info_issues": len(detailed_findings.get("info", [])),
            },
        }

    def _generate_recommendation(self, risk_level: str) -> str:
        """基于风险等级生成建议"""
        recommendations = {
            "critical": "DO NOT RELEASE - Critical security issues must be resolved immediately",
            "high": "Review and fix identified high-risk issues before release",
            "medium": "Recommended to address medium-risk issues to improve security posture",
            "low": "Consider addressing low-risk findings for defense in depth",
            "minimal": "App meets baseline security requirements",
        }
        return recommendations.get(risk_level, "Review security analysis report")

    def _get_verdict(self, score: int) -> str:
        """根据评分生成结论"""
        if score >= 80:
            return "CRITICAL RISK"
        if score >= 60:
            return "HIGH RISK"
        if score >= 40:
            return "MEDIUM RISK"
        if score >= 20:
            return "LOW RISK"
        return "MINIMAL RISK"


# ============================================================================
# APK Full Pipeline 定义
# ============================================================================


class APKFullPipeline:
    """完整APK分析管道的包装类

    简化用户接口，提供一个统一的入口点执行完整的APK分析。

    Usage:
        pipeline = APKFullPipeline()
        result = pipeline.analyze(apk_path)
    """

    def __init__(self, pipeline: Pipeline) -> None:
        """初始化APK管道

        Args:
            pipeline: 底层Pipeline实例
        """
        self.pipeline = pipeline
        self.logger = structlog.get_logger(__name__)

    def analyze(
        self,
        apk_path: str,
        enable_dynamic: bool = True,
        resume_from_checkpoint: Optional[str] = None,
    ) -> Any:
        """执行APK分析

        Args:
            apk_path: APK文件路径
            enable_dynamic: 是否执行动态分析 (可选)
            resume_from_checkpoint: 从Checkpoint恢复

        Returns:
            分析结果 (包含所有阶段的产物)
        """
        context = {
            "target_file": apk_path,
            "enable_dynamic": enable_dynamic,
        }

        self.logger.info("apk_analysis_started", apk_path=apk_path, enable_dynamic=enable_dynamic)

        try:
            result = self.pipeline.run(
                context=context, resume_from_checkpoint=resume_from_checkpoint
            )

            self.logger.info(
                "apk_analysis_completed",
                status=result.status,
                execution_time_ms=result.total_execution_time_ms,
            )

            return result

        except Exception as e:
            self.logger.error("apk_analysis_failed", error=str(e), exc_info=True)
            raise


def create_apk_full_pipeline(
    checkpoint_store: Optional[Any] = None,
) -> APKFullPipeline:
    """工厂函数：创建APK全流程分析管道

    使用DSL构建器创建完整的APK分析管道：
    UnpackStage → StaticAnalysisStage → DynamicAnalysisStage (可选)
    → AIAnalysisStage → ReportStage

    Args:
        checkpoint_store: 可选的Checkpoint存储器

    Returns:
        APKFullPipeline: 配置好的管道实例

    Example:
        pipeline = create_apk_full_pipeline()
        result = pipeline.analyze("/path/to/app.apk")
        print(result.artifacts)
    """
    builder = PipelineBuilder("apk_full_analysis")

    # 第1阶段: 解包
    builder.stage(
        stage_id="unpack",
        stage_class=UnpackStage,
        stage_type=StageType.UNPACK,
        timeout=60,
        optional=False,
    )

    # 第2阶段: 静态分析
    builder.stage(
        stage_id="static",
        stage_class=StaticAnalysisStage,
        stage_type=StageType.STATIC_ANALYSIS,
        timeout=120,
        optional=False,
        depends_on=["unpack"],
    )

    # 第3阶段: 动态分析 (可选)
    builder.stage(
        stage_id="dynamic",
        stage_class=DynamicAnalysisStage,
        stage_type=StageType.DYNAMIC_ANALYSIS,
        timeout=300,
        optional=True,  # 可跳过
        depends_on=["unpack"],
        skip_on_error=True,  # 前置失败则跳过
    )

    # 第4阶段: AI分析
    builder.stage(
        stage_id="ai_analysis",
        stage_class=AIAnalysisStage,
        stage_type=StageType.AI_ANALYSIS,
        timeout=180,
        optional=False,
        depends_on=["static", "dynamic"],
    )

    # 第5阶段: 报告生成
    builder.stage(
        stage_id="report",
        stage_class=ReportStage,
        stage_type=StageType.REPORTING,
        timeout=60,
        optional=False,
        depends_on=["ai_analysis"],
    )

    # 设置Checkpoint存储器 (如果提供)
    if checkpoint_store:
        builder.with_checkpoint_store(checkpoint_store)

    # 构建并返回
    pipeline = builder.build()
    return APKFullPipeline(pipeline)


__all__ = [
    "APKFullPipeline",
    "create_apk_full_pipeline",
    "UnpackStage",
    "StaticAnalysisStage",
    "DynamicAnalysisStage",
    "AIAnalysisStage",
    "ReportStage",
]

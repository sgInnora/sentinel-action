"""
JNIAnalysisStage - JNI/SO 库分析
==================================

Stage 3: 复用 JNIAnalyzer + SOLibraryAnalyzer + CryptoLibDetector。
"""

from __future__ import annotations

import os
from typing import Any, Dict, List

from ..context import PipelineContext, TargetType, VulnerabilityInfo
from .base import BasePipelineStage


# 可选依赖：复用现有模块
try:
    from ...binary.android.jni_analysis.jni_analyzer import JNIAnalyzer

    HAS_JNI_ANALYZER = True
except ImportError:
    JNIAnalyzer = None
    HAS_JNI_ANALYZER = False

try:
    from ...binary.android.so_analysis.so_library_analyzer import SOLibraryAnalyzer

    HAS_SO_ANALYZER = True
except ImportError:
    SOLibraryAnalyzer = None
    HAS_SO_ANALYZER = False

try:
    from ...binary.android.so_analysis.crypto_lib_detector import CryptoLibDetector

    HAS_CRYPTO_DETECTOR = True
except ImportError:
    CryptoLibDetector = None
    HAS_CRYPTO_DETECTOR = False


class JNIAnalysisStage(BasePipelineStage):
    name = "jni_analysis"
    description = "JNI method extraction, SO library analysis, crypto detection"

    async def execute(self, context: PipelineContext) -> PipelineContext:
        # JNI 分析（仅 APK）
        if context.target_type == TargetType.APK and HAS_JNI_ANALYZER:
            await self._run_jni_analysis(context)

        # SO 库分析
        if HAS_SO_ANALYZER:
            await self._run_so_analysis(context)

        # 加密库检测
        if HAS_CRYPTO_DETECTOR:
            await self._run_crypto_detection(context)

        if not any([HAS_JNI_ANALYZER, HAS_SO_ANALYZER, HAS_CRYPTO_DETECTOR]):
            self.logger.warning("No JNI/SO analyzers available, running fallback")
            await self._fallback_analysis(context)

        return context

    async def _run_jni_analysis(self, context: PipelineContext) -> None:
        """运行 JNI 分析。"""
        try:
            analyzer = JNIAnalyzer()
            result = analyzer.analyze(context.target_path)
            if isinstance(result, dict):
                context.jni_methods = result.get("native_methods", [])
                context.package_name = result.get("package_name", context.package_name)

                issues = result.get("issues", [])
                for issue in issues:
                    context.add_vulnerability(
                        VulnerabilityInfo(
                            vuln_id=f"JNI-{issue.get('type', 'UNKNOWN')}-{len(context.vulnerabilities):03d}",
                            title=issue.get("title", "JNI Issue"),
                            severity=issue.get("severity", "MEDIUM"),
                            description=issue.get("description", ""),
                            location=issue.get("location", ""),
                            stage_source="jni_analysis",
                            confidence=0.7,
                        )
                    )
            self.logger.info(f"JNI analysis found {len(context.jni_methods)} native methods")
        except Exception as e:
            self.logger.error(f"JNI analysis failed: {e}")

    async def _run_so_analysis(self, context: PipelineContext) -> None:
        """运行 SO 库分析。"""
        so_files = [f for f in context.binary_files if f.endswith(".so")]
        if not so_files:
            return

        try:
            analyzer = SOLibraryAnalyzer()
            for so_path in so_files:
                result = analyzer.analyze(so_path)
                if isinstance(result, dict):
                    lib_info = {
                        "path": so_path,
                        "name": os.path.basename(so_path),
                        "arch": result.get("architecture", ""),
                        "security_features": result.get("security_features", {}),
                        "jni_functions": result.get("jni_functions", []),
                        "vulnerabilities_count": len(result.get("vulnerabilities", [])),
                    }
                    context.native_libraries.append(lib_info)

                    for vuln in result.get("vulnerabilities", []):
                        context.add_vulnerability(
                            VulnerabilityInfo(
                                vuln_id=f"SO-{vuln.get('type', 'UNK')}-{len(context.vulnerabilities):03d}",
                                title=vuln.get("title", "SO Vulnerability"),
                                severity=vuln.get("severity", "MEDIUM"),
                                description=vuln.get("description", ""),
                                location=so_path,
                                stage_source="jni_analysis",
                                confidence=vuln.get("confidence", 0.5),
                                cwe_id=vuln.get("cwe_id", ""),
                            )
                        )
            self.logger.info(f"SO analysis completed for {len(so_files)} libraries")
        except Exception as e:
            self.logger.error(f"SO analysis failed: {e}")

    async def _run_crypto_detection(self, context: PipelineContext) -> None:
        """运行加密库检测。"""
        try:
            detector = CryptoLibDetector()
            for binary_path in context.binary_files:
                findings = detector.detect(binary_path)
                if isinstance(findings, (list, dict)):
                    items = findings if isinstance(findings, list) else [findings]
                    for finding in items:
                        if isinstance(finding, dict):
                            context.crypto_findings.append(finding)
                            if finding.get("vulnerable", False):
                                context.add_vulnerability(
                                    VulnerabilityInfo(
                                        vuln_id=f"CRYPTO-{finding.get('library', 'UNK')}-{len(context.vulnerabilities):03d}",
                                        title=f"Vulnerable crypto library: {finding.get('library', '')}",
                                        severity=finding.get("severity", "HIGH"),
                                        description=finding.get("description", ""),
                                        location=binary_path,
                                        stage_source="jni_analysis",
                                        confidence=0.8,
                                        cwe_id=finding.get("cwe_id", "CWE-327"),
                                    )
                                )
            self.logger.info(f"Crypto detection found {len(context.crypto_findings)} findings")
        except Exception as e:
            self.logger.error(f"Crypto detection failed: {e}")

    async def _fallback_analysis(self, context: PipelineContext) -> None:
        """降级：直接基于字符串和导入进行简单分析。"""
        for func in context.functions:
            if "jni" in func.tags:
                context.jni_methods.append(
                    {
                        "name": func.name,
                        "address": f"0x{func.address:x}",
                        "source": "static_analysis_tags",
                    }
                )

    def _get_result_summary(self, context: PipelineContext) -> str:
        return (
            f"JNI methods: {len(context.jni_methods)}, "
            f"Native libs: {len(context.native_libraries)}, "
            f"Crypto findings: {len(context.crypto_findings)}"
        )

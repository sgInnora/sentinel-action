#!/usr/bin/env python3
"""
AI增强APK分析器

集成AI能力的APK分析器，提供智能安全分析。
"""

import logging
from typing import Any, ClassVar, Dict, List, Optional

from ...core.ai_enhanced_analyzer import AIEnhancedAnalyzer
from ...models.base_models import AnalysisConfig, AnalysisResult
from .apk_analyzer import APKAnalyzer


# AI模块导入
try:
    from ....ai.core.ai_engine_integrator import AnalysisType

    AI_AVAILABLE = True
except ImportError:
    AI_AVAILABLE = False
    AnalysisType = None

logger = logging.getLogger(__name__)


class AIEnhancedAPKAnalyzer(AIEnhancedAnalyzer):
    """AI增强APK分析器"""

    # 类变量
    analyzer_id: ClassVar[str] = "ai_apk_analyzer"
    analyzer_name: ClassVar[str] = "AI Enhanced APK Analyzer"
    analyzer_version: ClassVar[str] = "1.0.0"
    supported_file_types: ClassVar[List[str]] = [".apk", ".jar"]
    description: ClassVar[str] = "AI增强的Android应用包(APK)分析器"
    author: ClassVar[str] = "Innora-Sentinel"

    def __init__(self, config: Optional[AnalysisConfig] = None, enable_ai: bool = True) -> None:
        """初始化AI增强APK分析器

        Args:
            config: 分析配置
            enable_ai: 是否启用AI功能
        """
        super().__init__(config, enable_ai)

        # 创建基础APK分析器
        self.base_apk_analyzer = APKAnalyzer(config)

        # APK特定的AI配置
        self.apk_ai_config = {
            "use_mobile_security_template": True,
            "enable_permission_analysis": True,
            "enable_code_pattern_detection": True,
            "enable_malware_detection": True,
        }

    def _do_base_analysis(
        self, file_path: str, options: Dict[str, Any], result: AnalysisResult
    ) -> AnalysisResult:
        """执行基础APK分析

        Args:
            file_path: APK文件路径
            options: 分析选项
            result: 当前结果对象

        Returns:
            AnalysisResult: 更新后的分析结果
        """
        try:
            # 使用基础APK分析器进行分析
            base_result = self.base_apk_analyzer.analyze(file_path, options)

            # 合并基础分析结果
            result.findings.extend(base_result.findings)
            result.metadata.update(base_result.metadata)

            logger.info(f"基础APK分析完成，发现{len(base_result.findings)}个问题")

        except Exception as e:
            logger.error(f"基础APK分析失败: {e}")
            result.error = str(e)

        return result

    def _get_analysis_type(self) -> str:
        """获取分析类型"""
        if AI_AVAILABLE and AnalysisType:
            return AnalysisType.APK
        return "apk"

    def _prepare_ai_context(self, file_path: str, result: AnalysisResult) -> Any:
        """准备APK特定的AI分析上下文

        Args:
            file_path: APK文件路径
            result: 基础分析结果

        Returns:
            AI分析上下文
        """
        if not AI_AVAILABLE:
            return None

        # 提取APK特定信息
        apk_info = {
            "file_path": file_path,
            "package_name": result.metadata.get("package_name", ""),
            "version": result.metadata.get("version", ""),
            "permissions": result.metadata.get("permissions", []),
            "activities": result.metadata.get("activities", []),
            "services": result.metadata.get("services", []),
            "receivers": result.metadata.get("receivers", []),
            "basic_findings": [
                {
                    "title": finding.title,
                    "description": finding.description,
                    "severity": finding.severity.value,
                    "category": finding.category,
                    "evidence": finding.evidence,
                }
                for finding in result.findings
            ],
        }

        # 创建分析上下文
        try:
            from ....ai.core.ai_engine_integrator import AnalysisContext

            context = AnalysisContext(
                context_type=self._get_analysis_type(),
                content=apk_info,
                metadata={
                    "analyzer": self.analyzer_name,
                    "file_type": "apk",
                    "analysis_focus": ["security", "privacy", "malware"],
                },
            )
            return context
        except ImportError:
            return super()._prepare_ai_context(file_path, result)

    def _run_ai_analysis(self, context: Any, options: Dict[str, Any]) -> List:
        """运行APK特定的AI分析

        Args:
            context: 分析上下文
            options: 分析选项

        Returns:
            List[Finding]: AI分析发现
        """
        if not self.enable_ai or not AI_AVAILABLE:
            return []

        ai_findings = []

        try:
            # APK特定的AI分析选项
            ai_options = {
                **options,
                **self.apk_ai_config,
                "analysis_depth": options.get("ai_depth", "standard"),
                "focus_areas": [
                    "permission_analysis",
                    "code_pattern_detection",
                    "malware_detection",
                    "privacy_analysis",
                ],
            }

            # 执行AI分析
            if self.ai_integrator:
                ai_response = self.ai_integrator.analyze(
                    context, analysis_type=self._get_analysis_type(), options=ai_options
                )

                # 解析AI响应
                ai_findings = self._parse_ai_response(ai_response)

                # APK特定的后处理
                ai_findings = self._post_process_apk_findings(ai_findings)

        except Exception as e:
            logger.error(f"APK AI分析失败: {e}")

        return ai_findings

    def _post_process_apk_findings(self, ai_findings: List) -> List:
        """后处理APK AI分析发现

        Args:
            ai_findings: AI分析发现

        Returns:
            List[Finding]: 后处理后的发现
        """
        processed_findings = []

        for finding in ai_findings:
            # APK特定的置信度调整
            if finding.category in ["permission_analysis", "privacy_analysis"]:
                # 权限和隐私分析通常更准确
                if "confidence" in finding.metadata:
                    finding.metadata["confidence"] = min(1.0, finding.metadata["confidence"] * 1.2)

            elif finding.category == "malware_detection":
                # 恶意软件检测需要更高的置信度阈值
                confidence = finding.metadata.get("confidence", 0.5)
                if confidence < 0.7:
                    finding.metadata["needs_manual_review"] = True

            # 添加APK特定的建议
            finding.metadata["apk_specific"] = True

            processed_findings.append(finding)

        return processed_findings

    def analyze_with_ai_focus(
        self, file_path: str, focus_areas: List[str], options: Optional[Dict[str, Any]] = None
    ) -> AnalysisResult:
        """使用特定焦点区域进行AI分析

        Args:
            file_path: APK文件路径
            focus_areas: 分析焦点区域
            options: 分析选项

        Returns:
            AnalysisResult: 分析结果
        """
        options = options or {}
        options["ai_focus_areas"] = focus_areas
        options["enable_ai"] = True

        return self.analyze(file_path, options)

    def get_security_recommendations(self, result: AnalysisResult) -> List[str]:
        """基于分析结果生成安全建议

        Args:
            result: 分析结果

        Returns:
            List[str]: 安全建议
        """
        recommendations = []

        # 基于发现生成建议
        for finding in result.findings:
            if finding.severity.value in ["critical", "high"]:
                if "permission" in finding.category.lower():
                    recommendations.append("审查并最小化应用权限")
                elif "malware" in finding.category.lower():
                    recommendations.append("进行深度恶意软件扫描")
                elif "privacy" in finding.category.lower():
                    recommendations.append("加强隐私保护措施")

        return list(set(recommendations))  # 去重

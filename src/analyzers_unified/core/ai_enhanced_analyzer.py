#!/usr/bin/env python3
"""
AI增强分析器

扩展基础分析器，集成AI分析能力。
"""

import asyncio
import logging
from datetime import datetime
from typing import Any, ClassVar, Dict, List, Optional, Union

from ..models.base_models import (
    AnalysisConfig,
    AnalysisResult,
    AnalysisType,
    Finding,
    SeverityLevel,
)
from .base_analyzer import BaseAnalyzer


# AI模块导入
try:
    # 修正导入路径
    import sys
    from pathlib import Path

    project_root = Path(__file__).parent.parent.parent
    if str(project_root) not in sys.path:
        sys.path.insert(0, str(project_root))

    from src.infrastructure.ai_clients.core.ai_engine_integrator import (
        AIEngineIntegrator,
        AnalysisContext,
    )
    from src.infrastructure.ai_clients.prompts.template_processor import TemplateProcessor
    from src.infrastructure.ai_clients.services.factory import create_ai_service

    AI_AVAILABLE = True
except ImportError as e:
    AI_AVAILABLE = False
    logging.warning(f"AI模块不可用: {e}")

    # 定义占位符类
    class AnalysisContext:
        pass


logger = logging.getLogger(__name__)


class AIEnhancedAnalyzer(BaseAnalyzer):
    """AI增强分析器基类"""

    # 类变量
    analyzer_id: ClassVar[str] = "ai_enhanced_analyzer"
    analyzer_name: ClassVar[str] = "AI Enhanced Analyzer"
    analyzer_version: ClassVar[str] = "1.0.0"
    supported_file_types: ClassVar[List[str]] = []
    supported_analysis_types: ClassVar[List[AnalysisType]] = [AnalysisType.STATIC]
    description: ClassVar[str] = "AI-enhanced base analyzer"
    author: ClassVar[str] = "Innora-Sentinel"

    def __init__(self, config: Optional[AnalysisConfig] = None, enable_ai: bool = True) -> None:
        """初始化AI增强分析器

        Args:
            config: 分析配置
            enable_ai: 是否启用AI功能
        """
        super().__init__(config)
        self.enable_ai = enable_ai and AI_AVAILABLE

        # AI组件
        self.ai_integrator: Optional[AIEngineIntegrator] = None
        self.template_processor: Optional[TemplateProcessor] = None

        # 初始化AI组件
        if self.enable_ai:
            self._initialize_ai_components()

    def _initialize_ai_components(self) -> None:
        """初始化AI组件"""
        try:
            self.ai_integrator = AIEngineIntegrator()
            self.template_processor = TemplateProcessor()
            logger.info("AI组件初始化成功")
        except Exception as e:
            logger.error(f"AI组件初始化失败: {e}")
            self.enable_ai = False

    def _do_analyze(
        self, file_path: str, options: Dict[str, Any], result: AnalysisResult
    ) -> AnalysisResult:
        """执行分析，包含AI增强

        Args:
            file_path: 文件路径
            options: 分析选项
            result: 当前结果对象

        Returns:
            AnalysisResult: 更新后的分析结果
        """
        # 执行基础分析
        result = self._do_base_analysis(file_path, options, result)

        # 执行AI增强分析
        if self.enable_ai and options.get("enable_ai", True):
            result = self._do_ai_analysis(file_path, options, result)

        return result

    def _do_base_analysis(
        self, file_path: str, options: Dict[str, Any], result: AnalysisResult
    ) -> AnalysisResult:
        """执行基础分析（由子类实现）

        Args:
            file_path: 文件路径
            options: 分析选项
            result: 当前结果对象

        Returns:
            AnalysisResult: 更新后的分析结果
        """
        # 这个方法由具体的分析器子类实现
        raise NotImplementedError("子类必须实现_do_base_analysis方法")

    def _do_ai_analysis(
        self, file_path: str, options: Dict[str, Any], result: AnalysisResult
    ) -> AnalysisResult:
        """执行AI增强分析

        Args:
            file_path: 文件路径
            options: 分析选项
            result: 当前结果对象

        Returns:
            AnalysisResult: 更新后的分析结果
        """
        if not self.enable_ai or not self.ai_integrator:
            logger.warning("AI功能未启用，跳过AI分析")
            return result

        try:
            logger.info("开始AI增强分析")

            # 准备AI分析上下文
            context = self._prepare_ai_context(file_path, result)

            # 执行AI分析
            ai_findings = self._run_ai_analysis(context, options)

            # 融合AI分析结果
            result = self._merge_ai_findings(result, ai_findings)

            logger.info(f"AI分析完成，新增{len(ai_findings)}个发现")

        except Exception as e:
            logger.error(f"AI分析失败: {e}")
            # AI分析失败不影响基础分析结果

        return result

    def _prepare_ai_context(self, file_path: str, result: AnalysisResult) -> AnalysisContext:
        """准备AI分析上下文

        Args:
            file_path: 文件路径
            result: 基础分析结果

        Returns:
            AnalysisContext: AI分析上下文
        """
        # 基础上下文信息
        context_data = {
            "file_path": file_path,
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
            "metadata": result.metadata,
        }

        # 创建分析上下文
        context = AnalysisContext(
            context_type=self._get_analysis_type(),
            content=context_data,
            metadata={"analyzer": self.analyzer_name},
        )

        return context

    def _get_analysis_type(self) -> str:
        """获取分析类型（由子类重写）"""
        return AnalysisType.GENERAL

    def _run_ai_analysis(self, context: AnalysisContext, options: Dict[str, Any]) -> List[Finding]:
        """运行AI分析

        Args:
            context: 分析上下文
            options: 分析选项

        Returns:
            List[Finding]: AI分析发现
        """
        ai_findings = []

        try:
            # 使用AI集成器进行分析
            ai_response = self.ai_integrator.analyze(
                context, analysis_type=self._get_analysis_type(), options=options
            )

            # 解析AI响应为Finding对象
            ai_findings = self._parse_ai_response(ai_response)

        except Exception as e:
            logger.error(f"AI分析执行失败: {e}")

        return ai_findings

    def _parse_ai_response(self, ai_response: Dict[str, Any]) -> List[Finding]:
        """解析AI响应为Finding对象

        Args:
            ai_response: AI分析响应

        Returns:
            List[Finding]: 解析后的发现
        """
        findings = []

        try:
            # 假设AI响应包含findings字段
            ai_findings = ai_response.get("findings", [])

            for ai_finding in ai_findings:
                finding = Finding(
                    id=f"ai_{ai_finding.get('id', 'unknown')}",
                    title=ai_finding.get("title", "AI发现"),
                    description=ai_finding.get("description", ""),
                    severity=SeverityLevel(ai_finding.get("severity", "info")),
                    category=ai_finding.get("category", "ai_analysis"),
                    evidence=ai_finding.get("evidence", {}),
                    metadata={
                        "source": "ai_analysis",
                        "confidence": ai_finding.get("confidence", 0.5),
                        "model": ai_response.get("model", "unknown"),
                    },
                )
                findings.append(finding)

        except Exception as e:
            logger.error(f"解析AI响应失败: {e}")

        return findings

    def _merge_ai_findings(
        self, result: AnalysisResult, ai_findings: List[Finding]
    ) -> AnalysisResult:
        """融合AI分析发现到结果中

        Args:
            result: 基础分析结果
            ai_findings: AI分析发现

        Returns:
            AnalysisResult: 融合后的结果
        """
        # 添加AI发现
        result.findings.extend(ai_findings)

        # 更新元数据
        result.metadata["ai_enhanced"] = True
        result.metadata["ai_findings_count"] = len(ai_findings)
        result.metadata["total_findings"] = len(result.findings)

        return result

    @property
    def supports_ai(self) -> bool:
        """是否支持AI分析"""
        return self.enable_ai and AI_AVAILABLE

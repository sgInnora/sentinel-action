#!/usr/bin/env python3

"""
Innora_Revealer AI增强分析集成器
===================================

将Innora_Revealer的AI分析能力与Innora-Sentinel的多模型AI系统深度融合，
提供统一的AI驱动安全分析能力。
"""

import asyncio
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Union

from ..core.revealer_models import EnhancedAddress, EnhancedBinary, EnhancedFunction


logger = logging.getLogger(__name__)


class AnalysisMode(Enum):
    """分析模式枚举"""

    BASIC = "basic"
    STANDARD = "standard"
    COMPREHENSIVE = "comprehensive"
    SECURITY_FOCUSED = "security_focused"
    VULNERABILITY_HUNTING = "vulnerability_hunting"


class AnalysisConfidence(Enum):
    """分析置信度枚举"""

    VERY_LOW = "very_low"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    VERY_HIGH = "very_high"


@dataclass
class AnalysisRequest:
    """分析请求"""

    target: Union[EnhancedFunction, EnhancedBinary, str]
    mode: AnalysisMode = AnalysisMode.STANDARD
    context: Optional[Dict[str, Any]] = None
    require_decompilation: bool = True
    require_vulnerability_scan: bool = True
    require_crypto_analysis: bool = False
    timeout_seconds: int = 300
    max_ai_calls: int = 10

    def __post_init__(self) -> None:
        """初始化后处理"""
        if self.context is None:
            self.context = {}


@dataclass
class AnalysisResult:
    """分析结果"""

    request_id: str
    target_info: Dict[str, Any]
    analysis_mode: AnalysisMode

    # Innora原生分析
    innora_analysis: Optional[Dict[str, Any]] = None

    # Innora-Sentinel AI分析
    multi_model_analysis: Optional[Dict[str, Any]] = None
    rag_analysis: Optional[Dict[str, Any]] = None
    enhanced_analysis: Optional[Dict[str, Any]] = None

    # 综合结果
    consolidated_findings: List[Dict[str, Any]] = field(default_factory=list)
    security_assessment: Optional[Dict[str, Any]] = None
    vulnerability_report: Optional[Dict[str, Any]] = None
    recommendations: List[str] = field(default_factory=list)

    # 元数据
    analysis_timestamp: datetime = field(default_factory=datetime.now)
    processing_time_seconds: float = 0.0
    confidence_score: float = 0.0
    ai_calls_made: int = 0
    error_messages: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            "request_id": self.request_id,
            "target_info": self.target_info,
            "analysis_mode": self.analysis_mode.value,
            "innora_analysis": self.innora_analysis,
            "multi_model_analysis": self.multi_model_analysis,
            "rag_analysis": self.rag_analysis,
            "enhanced_analysis": self.enhanced_analysis,
            "consolidated_findings": self.consolidated_findings,
            "security_assessment": self.security_assessment,
            "vulnerability_report": self.vulnerability_report,
            "recommendations": self.recommendations,
            "analysis_timestamp": self.analysis_timestamp.isoformat(),
            "processing_time_seconds": self.processing_time_seconds,
            "confidence_score": self.confidence_score,
            "ai_calls_made": self.ai_calls_made,
            "error_messages": self.error_messages,
        }


class RevealerAIIntegration:
    """Innora_Revealer AI分析集成器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化AI集成器

        Args:
            config: 配置字典
        """
        self.config = config or {}

        # AI组件初始化标志
        self._multi_model_analyzer = None
        self._rag_engine = None
        self._ai_enhancer = None
        self._innora_analyzer = None

        # 配置参数
        self.enable_multi_model = self.config.get("enable_multi_model", True)
        self.enable_rag = self.config.get("enable_rag", True)
        self.enable_ai_enhancer = self.config.get("enable_ai_enhancer", True)
        self.enable_innora_native = self.config.get("enable_innora_native", True)

        # 性能配置
        self.default_timeout = self.config.get("default_timeout", 300)
        self.max_concurrent_analyses = self.config.get("max_concurrent_analyses", 3)
        self.enable_caching = self.config.get("enable_caching", True)

        # 初始化组件
        self._initialize_components()

        logger.info("RevealerAI集成器初始化完成")

    def _initialize_components(self) -> None:
        """初始化AI组件"""
        try:
            # 初始化多模型分析器
            if self.enable_multi_model:
                try:
                    from src.infrastructure.ai_clients.core.multi_model_analyzer import (
                        MultiModelAnalyzer,
                    )

                    self._multi_model_analyzer = MultiModelAnalyzer(
                        self.config.get("multi_model_config", {})
                    )
                    logger.info("多模型分析器初始化成功")
                except ImportError as e:
                    logger.warning(f"多模型分析器导入失败: {e}")
                    self.enable_multi_model = False

            # 初始化RAG引擎
            if self.enable_rag:
                try:
                    from src.infrastructure.ai_clients.rag.rag_engine import RAGEngine

                    self._rag_engine = RAGEngine(self.config.get("rag_config", {}))
                    logger.info("RAG引擎初始化成功")
                except ImportError as e:
                    logger.warning(f"RAG引擎导入失败: {e}")
                    self.enable_rag = False

            # 初始化AI能力增强器
            if self.enable_ai_enhancer:
                try:
                    from src.infrastructure.ai_clients.enhanced.ai_capability_enhancer import (
                        AICapabilityEnhancer,
                    )

                    self._ai_enhancer = AICapabilityEnhancer(
                        self.config.get("ai_enhancer_config", {})
                    )
                    logger.info("AI能力增强器初始化成功")
                except ImportError as e:
                    logger.warning(f"AI能力增强器导入失败: {e}")
                    self.enable_ai_enhancer = False

            # 初始化Innora原生分析器
            if self.enable_innora_native:
                try:
                    from unireplatform.ai.innora_analysis import InnoraCodeAnalyzer

                    self._innora_analyzer = InnoraCodeAnalyzer()
                    logger.info("Innora代码分析器初始化成功")
                except ImportError as e:
                    logger.warning(f"Innora代码分析器导入失败: {e}")
                    self.enable_innora_native = False

        except Exception as e:
            logger.error(f"初始化AI组件时出错: {e}")

    async def analyze_function(
        self, function: EnhancedFunction, request: Optional[AnalysisRequest] = None
    ) -> AnalysisResult:
        """分析单个函数

        Args:
            function: 要分析的函数
            request: 分析请求配置

        Returns:
            分析结果
        """
        if request is None:
            request = AnalysisRequest(target=function)

        start_time = datetime.now()
        request_id = f"func_analysis_{int(start_time.timestamp())}"

        result = AnalysisResult(
            request_id=request_id,
            target_info={
                "type": "function",
                "name": function.name,
                "address": str(function.address),
                "size": function.size if hasattr(function, "size") else 0,
            },
            analysis_mode=request.mode,
        )

        try:
            logger.info(f"开始分析函数: {function.name} at {function.address}")

            # 1. Innora原生分析
            if self.enable_innora_native and self._innora_analyzer and function.decompiled_code:
                try:
                    innora_result = await self._run_innora_analysis(function, request_id)
                    result.innora_analysis = innora_result
                    result.ai_calls_made += 1
                    logger.debug(f"Innora原生分析完成: {function.name}")
                except Exception as e:
                    error_msg = f"Innora原生分析失败: {e}"
                    logger.error(error_msg)
                    result.error_messages.append(error_msg)

            # 2. 多模型协同分析
            if self.enable_multi_model and self._multi_model_analyzer:
                try:
                    multi_model_result = await self._run_multi_model_analysis(
                        function, request, request_id
                    )
                    result.multi_model_analysis = multi_model_result
                    result.ai_calls_made += multi_model_result.get("ai_calls", 1)
                    logger.debug(f"多模型分析完成: {function.name}")
                except Exception as e:
                    error_msg = f"多模型分析失败: {e}"
                    logger.error(error_msg)
                    result.error_messages.append(error_msg)

            # 3. RAG增强分析
            if self.enable_rag and self._rag_engine:
                try:
                    rag_result = await self._run_rag_analysis(function, request, request_id)
                    result.rag_analysis = rag_result
                    result.ai_calls_made += 1
                    logger.debug(f"RAG分析完成: {function.name}")
                except Exception as e:
                    error_msg = f"RAG分析失败: {e}"
                    logger.error(error_msg)
                    result.error_messages.append(error_msg)

            # 4. AI能力增强分析
            if self.enable_ai_enhancer and self._ai_enhancer:
                try:
                    enhanced_result = await self._run_enhanced_analysis(
                        function, request, request_id
                    )
                    result.enhanced_analysis = enhanced_result
                    result.ai_calls_made += enhanced_result.get("ai_calls", 1)
                    logger.debug(f"AI增强分析完成: {function.name}")
                except Exception as e:
                    error_msg = f"AI增强分析失败: {e}"
                    logger.error(error_msg)
                    result.error_messages.append(error_msg)

            # 5. 综合分析结果
            result.consolidated_findings = self._consolidate_findings(result)
            result.security_assessment = self._generate_security_assessment(result)
            result.vulnerability_report = self._generate_vulnerability_report(result)
            result.recommendations = self._generate_recommendations(result)
            result.confidence_score = self._calculate_confidence_score(result)

            # 计算处理时间
            end_time = datetime.now()
            result.processing_time_seconds = (end_time - start_time).total_seconds()

            logger.info(
                f"函数分析完成: {function.name}, 耗时: {result.processing_time_seconds:.2f}s"
            )
            return result

        except Exception as e:
            error_msg = f"函数分析过程中出现错误: {e}"
            logger.error(error_msg)
            result.error_messages.append(error_msg)

            # 计算处理时间
            end_time = datetime.now()
            result.processing_time_seconds = (end_time - start_time).total_seconds()

            return result

    async def _run_innora_analysis(
        self, function: EnhancedFunction, request_id: str
    ) -> Dict[str, Any]:
        """运行Innora原生分析

        Args:
            function: 要分析的函数
            request_id: 请求ID

        Returns:
            Innora分析结果
        """
        if not function.decompiled_code:
            return {"error": "No decompiled code available"}

        try:
            # 调用Innora原生分析器
            result = self._innora_analyzer.analyze_decompiled_function(
                function.decompiled_code, function.name, str(function.address)
            )

            # 增强结果格式
            enhanced_result = {
                "analyzer": "innora_native",
                "request_id": request_id,
                "timestamp": datetime.now().isoformat(),
                "raw_result": result,
                "structured_analysis": self._structure_innora_result(result),
            }

            return enhanced_result

        except Exception as e:
            logger.error(f"Innora原生分析出错: {e}")
            return {"error": str(e), "analyzer": "innora_native"}

    async def _run_multi_model_analysis(
        self, function: EnhancedFunction, request: AnalysisRequest, request_id: str
    ) -> Dict[str, Any]:
        """运行多模型协同分析

        Args:
            function: 要分析的函数
            request: 分析请求
            request_id: 请求ID

        Returns:
            多模型分析结果
        """
        try:
            # 构建分析提示
            prompt = self._build_multi_model_prompt(function, request)

            # 准备上下文
            context = {
                "function_name": function.name,
                "function_address": str(function.address),
                "analysis_mode": request.mode.value,
                **request.context,
            }

            # 执行多模型分析
            from src.infrastructure.ai_clients.core.multi_model_analyzer import AnalysisStrategy

            result = await self._multi_model_analyzer.analyze(
                prompt=prompt,
                context=context,
                strategy=AnalysisStrategy.CONSENSUS,  # 使用共识策略
            )

            # 增强结果格式
            enhanced_result = {
                "analyzer": "multi_model",
                "request_id": request_id,
                "timestamp": datetime.now().isoformat(),
                "prompt_used": prompt,
                "raw_result": result,
                "ai_calls": result.get("models_used", 1),
                "consensus_score": result.get("consensus_score", 0.0),
            }

            return enhanced_result

        except Exception as e:
            logger.error(f"多模型分析出错: {e}")
            return {"error": str(e), "analyzer": "multi_model"}

    async def _run_rag_analysis(
        self, function: EnhancedFunction, request: AnalysisRequest, request_id: str
    ) -> Dict[str, Any]:
        """运行RAG增强分析

        Args:
            function: 要分析的函数
            request: 分析请求
            request_id: 请求ID

        Returns:
            RAG分析结果
        """
        try:
            # 构建RAG查询
            query = self._build_rag_query(function, request)

            # 执行RAG查询
            from src.infrastructure.ai_clients.rag.rag_engine import RAGRequest, RetrievalStrategy

            rag_request = RAGRequest(
                query=query,
                strategy=RetrievalStrategy.HYBRID,
                max_results=5,
                knowledge_types=["vulnerability", "security", "binary_analysis"],
            )

            result = await self._rag_engine.retrieve_and_generate(rag_request)

            # 增强结果格式
            enhanced_result = {
                "analyzer": "rag_engine",
                "request_id": request_id,
                "timestamp": datetime.now().isoformat(),
                "query_used": query,
                "raw_result": result,
                "retrieved_documents": result.get("retrieved_documents", []),
                "knowledge_score": result.get("knowledge_score", 0.0),
            }

            return enhanced_result

        except Exception as e:
            logger.error(f"RAG分析出错: {e}")
            return {"error": str(e), "analyzer": "rag_engine"}

    async def _run_enhanced_analysis(
        self, function: EnhancedFunction, request: AnalysisRequest, request_id: str
    ) -> Dict[str, Any]:
        """运行AI能力增强分析

        Args:
            function: 要分析的函数
            request: 分析请求
            request_id: 请求ID

        Returns:
            AI增强分析结果
        """
        try:
            # 构建增强分析请求
            from src.infrastructure.ai_clients.enhanced.ai_capability_enhancer import (
                AnalysisMode as EnhancerMode,
            )
            from src.infrastructure.ai_clients.enhanced.ai_capability_enhancer import (
                AnalysisRequest as EnhancerRequest,
            )

            enhancer_request = EnhancerRequest(
                query=f"深度安全分析函数 {function.name}",
                context={
                    "function_code": function.decompiled_code or "",
                    "function_name": function.name,
                    "function_address": str(function.address),
                    "analysis_mode": request.mode.value,
                    "require_vulnerability_scan": request.require_vulnerability_scan,
                    "require_crypto_analysis": request.require_crypto_analysis,
                    **request.context,
                },
                mode=EnhancerMode.COMPREHENSIVE,
                require_knowledge=True,
                require_multi_model=True,
            )

            result = await self._ai_enhancer.enhance_analysis(enhancer_request)

            # 增强结果格式
            enhanced_result = {
                "analyzer": "ai_enhancer",
                "request_id": request_id,
                "timestamp": datetime.now().isoformat(),
                "enhancer_request": enhancer_request.__dict__,
                "raw_result": result,
                "ai_calls": result.get("ai_calls", 1),
                "enhancement_score": result.get("enhancement_score", 0.0),
            }

            return enhanced_result

        except Exception as e:
            logger.error(f"AI增强分析出错: {e}")
            return {"error": str(e), "analyzer": "ai_enhancer"}

    def _build_multi_model_prompt(
        self, function: EnhancedFunction, request: AnalysisRequest
    ) -> str:
        """构建多模型分析提示

        Args:
            function: 要分析的函数
            request: 分析请求

        Returns:
            分析提示字符串
        """
        prompt_parts = [
            "请对以下反编译函数进行深度安全分析：",
            "",
            f"函数名称: {function.name}",
            f"函数地址: {function.address}",
            f"分析模式: {request.mode.value}",
        ]

        if function.decompiled_code:
            prompt_parts.extend(["", "反编译代码:", "```c", function.decompiled_code, "```"])

        prompt_parts.extend(["", "请从以下角度进行分析："])

        if request.mode == AnalysisMode.SECURITY_FOCUSED:
            prompt_parts.extend(
                [
                    "1. 安全漏洞识别和分类",
                    "2. 攻击向量分析",
                    "3. 风险评估和影响分析",
                    "4. 安全修复建议",
                ]
            )
        elif request.mode == AnalysisMode.VULNERABILITY_HUNTING:
            prompt_parts.extend(
                [
                    "1. 潜在漏洞挖掘",
                    "2. 常见漏洞模式匹配",
                    "3. 输入验证问题",
                    "4. 内存安全问题",
                    "5. 逻辑漏洞识别",
                ]
            )
        else:
            prompt_parts.extend(
                [
                    "1. 函数功能和目的分析",
                    "2. 潜在安全问题识别",
                    "3. 代码质量评估",
                    "4. 性能和优化建议",
                    "5. 安全加固建议",
                ]
            )

        if request.require_crypto_analysis:
            prompt_parts.append("6. 加密算法和密钥管理分析")

        if request.context:
            prompt_parts.extend(
                ["", "额外上下文信息:", json.dumps(request.context, indent=2, ensure_ascii=False)]
            )

        return "\n".join(prompt_parts)

    def _build_rag_query(self, function: EnhancedFunction, request: AnalysisRequest) -> str:
        """构建RAG查询

        Args:
            function: 要分析的函数
            request: 分析请求

        Returns:
            RAG查询字符串
        """
        query_parts = [
            f"函数安全分析: {function.name}",
        ]

        if function.decompiled_code:
            # 提取关键词
            code_snippet = (
                function.decompiled_code[:500] + "..."
                if len(function.decompiled_code) > 500
                else function.decompiled_code
            )
            query_parts.append(f"代码特征: {code_snippet}")

        if request.mode == AnalysisMode.VULNERABILITY_HUNTING:
            query_parts.append("漏洞挖掘 安全分析 代码审计")
        elif request.mode == AnalysisMode.SECURITY_FOCUSED:
            query_parts.append("安全漏洞 风险评估 威胁分析")

        return " ".join(query_parts)

    def _structure_innora_result(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """结构化Innora分析结果

        Args:
            result: 原始Innora分析结果

        Returns:
            结构化的分析结果
        """
        structured = {
            "vulnerabilities": [],
            "security_findings": [],
            "code_quality": {},
            "recommendations": [],
        }

        try:
            # 提取漏洞信息
            if "vulnerabilities" in result:
                structured["vulnerabilities"] = result["vulnerabilities"]

            # 提取安全发现
            if "security_analysis" in result:
                structured["security_findings"] = result["security_analysis"]

            # 提取代码质量信息
            if "code_quality" in result:
                structured["code_quality"] = result["code_quality"]

            # 提取建议
            if "recommendations" in result:
                structured["recommendations"] = result["recommendations"]
            elif "remediation" in result:
                structured["recommendations"] = [result["remediation"]]

        except Exception as e:
            logger.warning(f"结构化Innora结果时出错: {e}")
            structured["error"] = str(e)

        return structured

    def _consolidate_findings(self, result: AnalysisResult) -> List[Dict[str, Any]]:
        """整合分析发现

        Args:
            result: 分析结果

        Returns:
            整合后的发现列表
        """
        consolidated = []

        # 从各个分析器中提取发现
        findings_sources = [
            ("innora", result.innora_analysis),
            ("multi_model", result.multi_model_analysis),
            ("rag", result.rag_analysis),
            ("enhanced", result.enhanced_analysis),
        ]

        for source_name, analysis_data in findings_sources:
            if not analysis_data or "error" in analysis_data:
                continue

            try:
                # 提取漏洞和安全发现
                vulnerabilities = self._extract_vulnerabilities(analysis_data, source_name)
                consolidated.extend(vulnerabilities)

            except Exception as e:
                logger.warning(f"从{source_name}提取发现时出错: {e}")

        # 去重和排序
        consolidated = self._deduplicate_findings(consolidated)
        consolidated.sort(key=lambda x: x.get("severity_score", 0), reverse=True)

        return consolidated

    def _extract_vulnerabilities(
        self, analysis_data: Dict[str, Any], source: str
    ) -> List[Dict[str, Any]]:
        """从分析数据中提取漏洞信息

        Args:
            analysis_data: 分析数据
            source: 数据源

        Returns:
            漏洞信息列表
        """
        vulnerabilities = []

        try:
            # 根据不同来源提取漏洞
            if source == "innora":
                structured = analysis_data.get("structured_analysis", {})
                vulns = structured.get("vulnerabilities", [])
                for vuln in vulns:
                    vulnerabilities.append(
                        {
                            "source": source,
                            "type": vuln.get("type", "unknown"),
                            "description": vuln.get("description", ""),
                            "severity": vuln.get("severity", "medium"),
                            "confidence": vuln.get("confidence", 0.5),
                            "location": vuln.get("location", ""),
                            "recommendation": vuln.get("fix", ""),
                        }
                    )

            elif source == "multi_model":
                raw_result = analysis_data.get("raw_result", {})
                if "vulnerabilities" in raw_result:
                    for vuln in raw_result["vulnerabilities"]:
                        vulnerabilities.append(
                            {
                                "source": source,
                                "type": vuln.get("type", "unknown"),
                                "description": vuln.get("description", ""),
                                "severity": vuln.get("severity", "medium"),
                                "confidence": analysis_data.get("consensus_score", 0.5),
                                "models_agreement": vuln.get("models_agreement", 1),
                            }
                        )

            # 添加更多来源的处理...

        except Exception as e:
            logger.warning(f"从{source}提取漏洞时出错: {e}")

        return vulnerabilities

    def _deduplicate_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """去重分析发现

        Args:
            findings: 发现列表

        Returns:
            去重后的发现列表
        """
        seen = set()
        deduplicated = []

        for finding in findings:
            # 创建唯一标识符
            identifier = f"{finding.get('type', '')}_{finding.get('description', '')[:100]}"

            if identifier not in seen:
                seen.add(identifier)
                # 计算严重程度分数
                severity_map = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
                finding["severity_score"] = severity_map.get(finding.get("severity", "medium"), 2)
                deduplicated.append(finding)

        return deduplicated

    def _generate_security_assessment(self, result: AnalysisResult) -> Dict[str, Any]:
        """生成安全评估

        Args:
            result: 分析结果

        Returns:
            安全评估报告
        """
        assessment = {
            "overall_risk": "medium",
            "risk_score": 50,  # 0-100
            "vulnerability_count": len(result.consolidated_findings),
            "severity_distribution": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "security_metrics": {},
            "compliance_status": {},
        }

        # 统计严重程度分布
        for finding in result.consolidated_findings:
            severity = finding.get("severity", "medium")
            assessment["severity_distribution"][severity] += 1

        # 计算风险分数
        severity_weights = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 1}
        risk_score = 0
        for severity, count in assessment["severity_distribution"].items():
            risk_score += count * severity_weights.get(severity, 0)

        assessment["risk_score"] = min(risk_score, 100)

        # 确定整体风险等级
        if risk_score >= 80:
            assessment["overall_risk"] = "critical"
        elif risk_score >= 60:
            assessment["overall_risk"] = "high"
        elif risk_score >= 30:
            assessment["overall_risk"] = "medium"
        elif risk_score >= 10:
            assessment["overall_risk"] = "low"
        else:
            assessment["overall_risk"] = "minimal"

        return assessment

    def _generate_vulnerability_report(self, result: AnalysisResult) -> Dict[str, Any]:
        """生成漏洞报告

        Args:
            result: 分析结果

        Returns:
            漏洞报告
        """
        report = {
            "executive_summary": "",
            "technical_details": result.consolidated_findings,
            "impact_assessment": {},
            "remediation_plan": [],
            "references": [],
        }

        # 生成执行摘要
        vuln_count = len(result.consolidated_findings)
        critical_count = len(
            [f for f in result.consolidated_findings if f.get("severity") == "critical"]
        )
        high_count = len([f for f in result.consolidated_findings if f.get("severity") == "high"])

        if vuln_count == 0:
            report["executive_summary"] = "未发现明显的安全漏洞，代码整体安全性较好。"
        else:
            summary_parts = [f"发现 {vuln_count} 个潜在安全问题"]
            if critical_count > 0:
                summary_parts.append(f"其中 {critical_count} 个严重漏洞")
            if high_count > 0:
                summary_parts.append(f"{high_count} 个高危漏洞")

            report["executive_summary"] = "，".join(summary_parts) + "，建议立即进行安全加固。"

        return report

    def _generate_recommendations(self, result: AnalysisResult) -> List[str]:
        """生成建议

        Args:
            result: 分析结果

        Returns:
            建议列表
        """
        recommendations = []

        # 从各分析结果中提取建议
        for finding in result.consolidated_findings:
            if finding.get("recommendation"):
                recommendations.append(finding["recommendation"])

        # 添加通用安全建议
        if result.consolidated_findings:
            recommendations.extend(
                [
                    "定期进行代码安全审计",
                    "实施安全开发生命周期(SDLC)",
                    "加强输入验证和输出编码",
                    "使用静态和动态分析工具进行持续监控",
                ]
            )

        # 去重
        return list(set(recommendations))

    def _calculate_confidence_score(self, result: AnalysisResult) -> float:
        """计算置信度分数

        Args:
            result: 分析结果

        Returns:
            置信度分数 (0.0-1.0)
        """
        confidence_scores = []

        # 收集各分析器的置信度
        if result.innora_analysis and "error" not in result.innora_analysis:
            confidence_scores.append(0.8)  # Innora原生分析置信度

        if result.multi_model_analysis and "error" not in result.multi_model_analysis:
            consensus_score = result.multi_model_analysis.get("consensus_score", 0.5)
            confidence_scores.append(consensus_score)

        if result.rag_analysis and "error" not in result.rag_analysis:
            knowledge_score = result.rag_analysis.get("knowledge_score", 0.5)
            confidence_scores.append(knowledge_score)

        if result.enhanced_analysis and "error" not in result.enhanced_analysis:
            enhancement_score = result.enhanced_analysis.get("enhancement_score", 0.5)
            confidence_scores.append(enhancement_score)

        # 计算平均置信度
        if confidence_scores:
            return sum(confidence_scores) / len(confidence_scores)
        return 0.0

    async def batch_analyze_functions(
        self, functions: List[EnhancedFunction], request_template: Optional[AnalysisRequest] = None
    ) -> Dict[str, AnalysisResult]:
        """批量分析函数

        Args:
            functions: 要分析的函数列表
            request_template: 分析请求模板

        Returns:
            分析结果字典
        """
        if request_template is None:
            request_template = AnalysisRequest(target="batch")

        results = {}

        # 创建并发任务
        semaphore = asyncio.Semaphore(self.max_concurrent_analyses)

        async def analyze_single_function(func: EnhancedFunction) -> Any:
            async with semaphore:
                request = AnalysisRequest(
                    target=func,
                    mode=request_template.mode,
                    context=request_template.context,
                    require_decompilation=request_template.require_decompilation,
                    require_vulnerability_scan=request_template.require_vulnerability_scan,
                    require_crypto_analysis=request_template.require_crypto_analysis,
                    timeout_seconds=request_template.timeout_seconds,
                    max_ai_calls=request_template.max_ai_calls,
                )
                return await self.analyze_function(func, request)

        # 执行批量分析
        tasks = [analyze_single_function(func) for func in functions]
        analysis_results = await asyncio.gather(*tasks, return_exceptions=True)

        # 处理结果
        for func, result in zip(functions, analysis_results):
            if isinstance(result, Exception):
                logger.error(f"分析函数 {func.name} 时出错: {result}")
                results[str(func.address)] = AnalysisResult(
                    request_id=f"batch_error_{int(datetime.now().timestamp())}",
                    target_info={
                        "type": "function",
                        "name": func.name,
                        "address": str(func.address),
                    },
                    analysis_mode=request_template.mode,
                    error_messages=[str(result)],
                )
            else:
                results[str(func.address)] = result

        logger.info(f"批量分析完成: {len(functions)} 个函数")
        return results


# 工厂函数
def create_revealer_ai_integration(
    config: Optional[Dict[str, Any]] = None,
) -> RevealerAIIntegration:
    """创建RevealerAI集成器实例

    Args:
        config: 配置字典

    Returns:
        RevealerAI集成器实例
    """
    return RevealerAIIntegration(config)


# 使用示例
if __name__ == "__main__":
    # 设置日志
    logging.basicConfig(level=logging.INFO)

    # 创建集成器
    ai_integration = create_revealer_ai_integration()

    print("RevealerAI集成器创建成功")
    print(f"- 多模型分析: {'✅' if ai_integration.enable_multi_model else '❌'}")
    print(f"- RAG引擎: {'✅' if ai_integration.enable_rag else '❌'}")
    print(f"- AI增强器: {'✅' if ai_integration.enable_ai_enhancer else '❌'}")
    print(f"- Innora原生: {'✅' if ai_integration.enable_innora_native else '❌'}")

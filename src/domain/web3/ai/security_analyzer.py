#!/usr/bin/env python3
"""
智能合约安全AI分析器

提供基于AI的智能合约代码审计和安全分析功能。
结合传统静态分析和AI大模型能力，实现更全面的安全审计。

作者: Claude
日期: 2025-04-12
"""

import json
import logging
import os
import re
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple, Union


try:
    from ...ai_service.ai_client import AIClient
    from ...ai_service.template_manager import TemplateManager

    _HAS_AI_SERVICE = True
except ImportError:
    AIClient = None
    TemplateManager = None
    _HAS_AI_SERVICE = False
from ..models import (
    AnalysisResult,
    CodeLocation,
    ContractModel,
    FindingConfidence,
    FindingSeverity,
    SecurityFinding,
)


logger = logging.getLogger(__name__)


class SecurityAnalyzerError(Exception):
    """安全分析器错误类"""

    pass


class AISecurityAnalyzer:
    """AI驱动的智能合约安全分析器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化分析器

        Args:
            config: 配置字典
        """
        self.config = config or {}
        self.ai_client = AIClient(
            provider=self.config.get("ai_provider", "openai"),
            model=self.config.get("model_name", "gpt-4"),
            api_key=self.config.get("api_key"),
            base_url=self.config.get("base_url"),
        )
        self.template_manager = TemplateManager()
        self.initialized = False

        # 初始化默认模板路径
        template_dir = self.config.get(
            "template_dir", os.path.join(os.path.dirname(__file__), "templates")
        )

        # 设置提示词模板
        self.templates = {
            "vulnerability_detection": "web3_security/vulnerability_detection.j2",
            "code_audit": "web3_security/code_audit.j2",
            "security_assessment": "web3_security/security_assessment.j2",
        }

    async def initialize(self) -> bool:
        """
        初始化分析器

        Returns:
            初始化是否成功
        """
        if self.initialized:
            return True

        # 初始化AI客户端
        try:
            await self.ai_client.initialize()
            self.initialized = True
            logger.info("AI安全分析器初始化成功")
            return True
        except Exception as e:
            logger.error(f"AI安全分析器初始化失败: {e}")
            return False

    async def _ensure_initialized(self) -> None:
        """
        确保分析器已初始化

        Raises:
            SecurityAnalyzerError: 初始化失败时抛出
        """
        if not self.initialized:
            success = await self.initialize()
            if not success:
                raise SecurityAnalyzerError("AI安全分析器初始化失败")

    async def analyze_vulnerabilities(
        self, contract_model: ContractModel, options: Optional[Dict[str, Any]] = None
    ) -> List[SecurityFinding]:
        """
        检测智能合约漏洞

        Args:
            contract_model: 合约模型
            options: 分析选项

        Returns:
            安全发现列表

        Raises:
            SecurityAnalyzerError: 分析过程中出错
        """
        await self._ensure_initialized()
        options = options or {}

        # 提取合约代码
        contract_code = self._prepare_contract_code(contract_model)
        if not contract_code.strip():
            raise SecurityAnalyzerError("合约代码为空")

        # 准备提示词
        try:
            vulnerability_prompt = self.template_manager.render_template(
                self.templates["vulnerability_detection"],
                {
                    "contract_name": contract_model.name,
                    "contract_code": contract_code,
                    "contract_language": contract_model.language.value,
                    "contract_type": contract_model.contract_type or "Unknown",
                    "analysis_depth": options.get("analysis_depth", "high"),
                    "focus_areas": options.get("focus_areas", []),
                },
            )
        except Exception as e:
            logger.error(f"生成漏洞检测提示词失败: {e}")
            raise SecurityAnalyzerError(f"生成漏洞检测提示词失败: {e}")

        # 调用AI分析
        try:
            response = await self.ai_client.generate(
                prompt=vulnerability_prompt,
                temperature=0.1,  # 低温度以获得确定性结果
                max_tokens=4000,
            )
        except Exception as e:
            logger.error(f"AI漏洞检测调用失败: {e}")
            raise SecurityAnalyzerError(f"AI漏洞检测调用失败: {e}")

        # 解析AI响应
        try:
            security_findings = self._parse_vulnerability_response(response, contract_model)
            return security_findings
        except Exception as e:
            logger.error(f"解析AI漏洞检测响应失败: {e}")
            raise SecurityAnalyzerError(f"解析AI漏洞检测响应失败: {e}")

    async def conduct_code_audit(
        self, contract_model: ContractModel, options: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        进行智能合约代码审计

        Args:
            contract_model: 合约模型
            options: 审计选项

        Returns:
            审计结果字典

        Raises:
            SecurityAnalyzerError: 审计过程中出错
        """
        await self._ensure_initialized()
        options = options or {}

        # 提取合约代码
        contract_code = self._prepare_contract_code(contract_model)
        if not contract_code.strip():
            raise SecurityAnalyzerError("合约代码为空")

        # 准备提示词
        try:
            audit_prompt = self.template_manager.render_template(
                self.templates["code_audit"],
                {
                    "contract_name": contract_model.name,
                    "contract_code": contract_code,
                    "contract_language": contract_model.language.value,
                    "contract_type": contract_model.contract_type or "Unknown",
                    "focus_aspects": options.get(
                        "focus_aspects", ["security", "gas_optimization", "code_quality"]
                    ),
                    "audit_depth": options.get("audit_depth", "comprehensive"),
                },
            )
        except Exception as e:
            logger.error(f"生成代码审计提示词失败: {e}")
            raise SecurityAnalyzerError(f"生成代码审计提示词失败: {e}")

        # 调用AI分析
        try:
            response = await self.ai_client.generate(
                prompt=audit_prompt, temperature=0.2, max_tokens=4000
            )
        except Exception as e:
            logger.error(f"AI代码审计调用失败: {e}")
            raise SecurityAnalyzerError(f"AI代码审计调用失败: {e}")

        # 解析AI响应
        try:
            audit_result = self._parse_code_audit_response(response)
            return audit_result
        except Exception as e:
            logger.error(f"解析AI代码审计响应失败: {e}")
            raise SecurityAnalyzerError(f"解析AI代码审计响应失败: {e}")

    async def perform_security_assessment(
        self,
        contract_model: ContractModel,
        static_findings: List[SecurityFinding],
        options: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        执行智能合约安全评估

        Args:
            contract_model: 合约模型
            static_findings: 静态分析发现的安全问题
            options: 评估选项

        Returns:
            安全评估结果字典

        Raises:
            SecurityAnalyzerError: 评估过程中出错
        """
        await self._ensure_initialized()
        options = options or {}

        # 提取合约代码
        contract_code = self._prepare_contract_code(contract_model)
        if not contract_code.strip():
            raise SecurityAnalyzerError("合约代码为空")

        # 准备静态分析发现的摘要
        static_findings_summary = self._prepare_findings_summary(static_findings)

        # 准备提示词
        try:
            assessment_prompt = self.template_manager.render_template(
                self.templates["security_assessment"],
                {
                    "contract_name": contract_model.name,
                    "contract_code": contract_code,
                    "contract_language": contract_model.language.value,
                    "contract_type": contract_model.contract_type or "Unknown",
                    "static_findings": static_findings_summary,
                    "assessment_type": options.get("assessment_type", "comprehensive"),
                    "include_recommendations": options.get("include_recommendations", True),
                },
            )
        except Exception as e:
            logger.error(f"生成安全评估提示词失败: {e}")
            raise SecurityAnalyzerError(f"生成安全评估提示词失败: {e}")

        # 调用AI分析
        try:
            response = await self.ai_client.generate(
                prompt=assessment_prompt, temperature=0.3, max_tokens=4000
            )
        except Exception as e:
            logger.error(f"AI安全评估调用失败: {e}")
            raise SecurityAnalyzerError(f"AI安全评估调用失败: {e}")

        # 解析AI响应
        try:
            assessment_result = self._parse_security_assessment_response(response)
            return assessment_result
        except Exception as e:
            logger.error(f"解析AI安全评估响应失败: {e}")
            raise SecurityAnalyzerError(f"解析AI安全评估响应失败: {e}")

    def _prepare_contract_code(self, contract_model: ContractModel) -> str:
        """
        准备合约代码用于分析

        Args:
            contract_model: 合约模型

        Returns:
            合并后的合约代码
        """
        # 如果只有一个文件，直接返回
        if len(contract_model.source_code) == 1:
            return next(iter(contract_model.source_code.values()))

        # 多个文件，进行合并，添加文件名注释
        combined_code = ""
        for file_path, code in contract_model.source_code.items():
            file_name = os.path.basename(file_path)
            combined_code += f"\n\n// File: {file_name}\n{code}"

        return combined_code.strip()

    def _prepare_findings_summary(self, findings: List[SecurityFinding]) -> str:
        """
        准备安全发现的摘要

        Args:
            findings: 安全发现列表

        Returns:
            格式化的安全发现摘要
        """
        if not findings:
            return "未发现任何安全问题。"

        # 按严重性分组
        findings_by_severity = {}
        for finding in findings:
            severity = finding.severity.value
            if severity not in findings_by_severity:
                findings_by_severity[severity] = []
            findings_by_severity[severity].append(finding)

        # 构建摘要
        summary = "静态分析发现的安全问题摘要：\n\n"

        # 按严重性降序排列
        severity_order = ["critical", "high", "medium", "low", "info"]
        for severity in severity_order:
            if severity in findings_by_severity:
                severity_findings = findings_by_severity[severity]
                summary += f"{severity.upper()} 级别问题 ({len(severity_findings)}):\n"

                for i, finding in enumerate(severity_findings, 1):
                    summary += f"{i}. {finding.title}\n"
                    # 添加简短描述
                    description = finding.description.split("\n")[0][:100]
                    if len(finding.description) > 100:
                        description += "..."
                    summary += f"   {description}\n"

                summary += "\n"

        return summary

    def _parse_vulnerability_response(
        self, response: str, contract_model: ContractModel
    ) -> List[SecurityFinding]:
        """
        解析AI漏洞检测响应

        Args:
            response: AI响应文本
            contract_model: 合约模型

        Returns:
            安全发现列表
        """
        findings = []

        # 尝试解析JSON格式响应
        json_match = re.search(r"```json\s*(.*?)\s*```", response, re.DOTALL)
        if json_match:
            try:
                json_data = json.loads(json_match.group(1))
                if isinstance(json_data, list):
                    # 处理JSON数组
                    for item in json_data:
                        finding = self._create_finding_from_json(item, contract_model)
                        if finding:
                            findings.append(finding)
                elif isinstance(json_data, dict) and "findings" in json_data:
                    # 处理包含findings字段的JSON对象
                    for item in json_data["findings"]:
                        finding = self._create_finding_from_json(item, contract_model)
                        if finding:
                            findings.append(finding)
                return findings
            except json.JSONDecodeError:
                logger.warning("AI响应中的JSON无效，尝试使用文本解析")

        # 如果没有有效的JSON，尝试使用文本解析
        # 查找漏洞模式: "## 漏洞: XXX" 或 "### 1. XXX"
        vulnerability_patterns = [
            r"#{2,3}\s*(?:漏洞|问题|Vulnerability|Issue)[:\s]*([^\n]+)",
            r"#{2,3}\s*\d+\.\s*([^\n]+)",
        ]

        for pattern in vulnerability_patterns:
            matches = re.finditer(pattern, response)
            for match in matches:
                title = match.group(1).strip()
                # 提取描述(当前标题到下一个标题之间的文本)
                start_pos = match.end()
                end_pos = len(response)

                # 查找下一个标题
                next_heading = re.search(r"#{2,3}\s", response[start_pos:])
                if next_heading:
                    end_pos = start_pos + next_heading.start()

                description = response[start_pos:end_pos].strip()

                # 尝试提取严重性
                severity_match = re.search(r"(?:严重性|Severity)[:\s]*([^\n]+)", description)
                severity = FindingSeverity.MEDIUM
                if severity_match:
                    severity_text = severity_match.group(1).lower().strip()
                    if "critical" in severity_text or "严重" in severity_text:
                        severity = FindingSeverity.CRITICAL
                    elif "high" in severity_text or "高" in severity_text:
                        severity = FindingSeverity.HIGH
                    elif "medium" in severity_text or "中" in severity_text:
                        severity = FindingSeverity.MEDIUM
                    elif "low" in severity_text or "低" in severity_text:
                        severity = FindingSeverity.LOW
                    elif "info" in severity_text or "信息" in severity_text:
                        severity = FindingSeverity.INFO

                # 创建安全发现
                finding = SecurityFinding(
                    id=str(uuid.uuid4()),
                    title=title,
                    description=description,
                    severity=severity,
                    confidence=FindingConfidence.MEDIUM,
                    category="ai_detected",
                    location=CodeLocation(
                        file_path=next(iter(contract_model.source_code.keys()), "unknown"),
                        start_line=0,
                        end_line=0,
                    ),
                    detector="ai_security_analyzer",
                    impact="可能导致安全漏洞",
                    likelihood="中等",
                    created_at=datetime.now().isoformat(),
                )
                findings.append(finding)

        return findings

    def _create_finding_from_json(
        self, item: Dict[str, Any], contract_model: ContractModel
    ) -> Optional[SecurityFinding]:
        """
        从JSON对象创建安全发现

        Args:
            item: JSON对象
            contract_model: 合约模型

        Returns:
            安全发现对象或None
        """
        if not isinstance(item, dict):
            return None

        # 提取必要字段
        title = item.get("title", "")
        if not title:
            return None

        description = item.get("description", "")

        # 映射严重性
        severity_mapping = {
            "critical": FindingSeverity.CRITICAL,
            "high": FindingSeverity.HIGH,
            "medium": FindingSeverity.MEDIUM,
            "low": FindingSeverity.LOW,
            "info": FindingSeverity.INFO,
            "informational": FindingSeverity.INFO,
        }
        severity_text = item.get("severity", "medium").lower()
        severity = severity_mapping.get(severity_text, FindingSeverity.MEDIUM)

        # 映射置信度
        confidence_mapping = {
            "high": FindingConfidence.HIGH,
            "medium": FindingConfidence.MEDIUM,
            "low": FindingConfidence.LOW,
        }
        confidence_text = item.get("confidence", "medium").lower()
        confidence = confidence_mapping.get(confidence_text, FindingConfidence.MEDIUM)

        # 提取代码位置
        location_data = item.get("location", {})
        if not isinstance(location_data, dict):
            location_data = {}

        file_path = location_data.get(
            "file_path", next(iter(contract_model.source_code.keys()), "unknown")
        )
        start_line = location_data.get("start_line", 0)
        end_line = location_data.get("end_line", 0)

        # 创建安全发现
        finding = SecurityFinding(
            id=str(uuid.uuid4()),
            title=title,
            description=description,
            severity=severity,
            confidence=confidence,
            category=item.get("category", "ai_detected"),
            location=CodeLocation(
                file_path=file_path,
                start_line=start_line,
                end_line=end_line,
                function_name=location_data.get("function_name"),
                contract_name=location_data.get("contract_name"),
            ),
            detector="ai_security_analyzer",
            impact=item.get("impact", ""),
            likelihood=item.get("likelihood", ""),
            remediation=item.get("remediation", ""),
            cwe_id=item.get("cwe_id"),
            references=item.get("references", []),
            code_snippet=item.get("code_snippet"),
            proof_of_concept=item.get("proof_of_concept"),
            created_at=datetime.now().isoformat(),
        )

        return finding

    def _parse_code_audit_response(self, response: str) -> Dict[str, Any]:
        """
        解析AI代码审计响应

        Args:
            response: AI响应文本

        Returns:
            审计结果字典
        """
        audit_result = {
            "security_issues": [],
            "gas_optimizations": [],
            "code_quality_issues": [],
            "summary": "",
            "recommendations": [],
        }

        # 尝试解析JSON格式响应
        json_match = re.search(r"```json\s*(.*?)\s*```", response, re.DOTALL)
        if json_match:
            try:
                json_data = json.loads(json_match.group(1))
                return json_data
            except json.JSONDecodeError:
                logger.warning("AI响应中的JSON无效，尝试使用文本解析")

        # 提取摘要
        summary_match = re.search(
            r"#{1,2}\s*摘要|#{1,2}\s*Summary(.*?)(?=#{1,2}|\Z)", response, re.DOTALL
        )
        if summary_match:
            audit_result["summary"] = summary_match.group(1).strip()

        # 提取安全问题
        security_section = self._extract_section(response, ["安全问题", "Security Issues"])
        if security_section:
            issues = self._extract_list_items(security_section)
            audit_result["security_issues"] = issues

        # 提取Gas优化
        gas_section = self._extract_section(response, ["Gas优化", "Gas Optimizations"])
        if gas_section:
            optimizations = self._extract_list_items(gas_section)
            audit_result["gas_optimizations"] = optimizations

        # 提取代码质量问题
        quality_section = self._extract_section(response, ["代码质量", "Code Quality"])
        if quality_section:
            quality_issues = self._extract_list_items(quality_section)
            audit_result["code_quality_issues"] = quality_issues

        # 提取建议
        recommendations_section = self._extract_section(response, ["建议", "Recommendations"])
        if recommendations_section:
            recommendations = self._extract_list_items(recommendations_section)
            audit_result["recommendations"] = recommendations

        return audit_result

    def _parse_security_assessment_response(self, response: str) -> Dict[str, Any]:
        """
        解析AI安全评估响应

        Args:
            response: AI响应文本

        Returns:
            安全评估结果字典
        """
        assessment_result = {
            "overall_rating": "",
            "risk_score": 0,
            "strengths": [],
            "weaknesses": [],
            "attack_vectors": [],
            "recommendations": [],
            "detailed_analysis": {},
        }

        # 尝试解析JSON格式响应
        json_match = re.search(r"```json\s*(.*?)\s*```", response, re.DOTALL)
        if json_match:
            try:
                json_data = json.loads(json_match.group(1))
                return json_data
            except json.JSONDecodeError:
                logger.warning("AI响应中的JSON无效，尝试使用文本解析")

        # 提取总体评级
        rating_match = re.search(r"(?:总体评级|Overall Rating)[:\s]*([^\n]+)", response)
        if rating_match:
            assessment_result["overall_rating"] = rating_match.group(1).strip()

        # 提取风险评分
        score_match = re.search(r"(?:风险评分|Risk Score)[:\s]*(\d+(?:\.\d+)?)", response)
        if score_match:
            try:
                assessment_result["risk_score"] = float(score_match.group(1))
            except ValueError:
                pass

        # 提取优势
        strengths_section = self._extract_section(response, ["优势", "Strengths"])
        if strengths_section:
            strengths = self._extract_list_items(strengths_section)
            assessment_result["strengths"] = strengths

        # 提取弱点
        weaknesses_section = self._extract_section(response, ["弱点", "Weaknesses"])
        if weaknesses_section:
            weaknesses = self._extract_list_items(weaknesses_section)
            assessment_result["weaknesses"] = weaknesses

        # 提取攻击向量
        attack_vectors_section = self._extract_section(response, ["攻击向量", "Attack Vectors"])
        if attack_vectors_section:
            attack_vectors = self._extract_list_items(attack_vectors_section)
            assessment_result["attack_vectors"] = attack_vectors

        # 提取建议
        recommendations_section = self._extract_section(response, ["建议", "Recommendations"])
        if recommendations_section:
            recommendations = self._extract_list_items(recommendations_section)
            assessment_result["recommendations"] = recommendations

        # 提取详细分析
        detailed_analysis = {}
        detailed_section = self._extract_section(response, ["详细分析", "Detailed Analysis"])
        if detailed_section:
            # 进一步解析详细分析的各个子部分
            subsections = re.finditer(
                r"#{3}\s*([^\n]+)(.*?)(?=#{3}|\Z)", detailed_section, re.DOTALL
            )
            for subsection in subsections:
                title = subsection.group(1).strip()
                content = subsection.group(2).strip()
                detailed_analysis[title] = content

        assessment_result["detailed_analysis"] = detailed_analysis

        return assessment_result

    def _extract_section(self, text: str, section_names: List[str]) -> str:
        """
        从文本中提取特定部分

        Args:
            text: 文本内容
            section_names: 部分名称列表

        Returns:
            提取的部分内容
        """
        for name in section_names:
            pattern = rf"#{1, 3}\s*{name}(.*?)(?=#{1, 3}|\Z)"
            match = re.search(pattern, text, re.DOTALL)
            if match:
                return match.group(1).strip()
        return ""

    def _extract_list_items(self, text: str) -> List[str]:
        """
        从文本中提取列表项

        Args:
            text: 文本内容

        Returns:
            列表项列表
        """
        items = []
        # 匹配Markdown列表项（有序或无序）
        list_pattern = r"(?:^|\n)(?:\d+\.|\*|\-)\s*([^\n]+)"
        matches = re.finditer(list_pattern, text)
        for match in matches:
            items.append(match.group(1).strip())

        # 如果没有找到列表项，则尝试按行分割
        if not items and text.strip():
            lines = [line.strip() for line in text.split("\n") if line.strip()]
            items = [line for line in lines if not line.startswith("#")]

        return items

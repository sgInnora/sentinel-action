#!/usr/bin/env python3
"""
APK分析专家Agent
--------------

基于Qwen-Agent框架的专业APK安全分析智能体，集成现有APK分析能力并提供智能化分析。

作者: Claude
日期: 2025-05-29
"""

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Union


try:
    from qwen_agent import Agent
    from qwen_agent.tools import BaseTool

    QWEN_AGENT_AVAILABLE = True
except ImportError:
    QWEN_AGENT_AVAILABLE = False
    BaseTool = object  # 占位符

from ..config import QwenAgentConfig, QwenAgentType, QwenModelConfig
from ..manager import AnalysisTask, TaskResult


# 配置日志
logger = logging.getLogger(__name__)


class APKAnalyzerTool(BaseTool):
    """APK分析工具"""

    name = "apk_analyzer"
    description = "对APK文件进行深度安全分析，包括Manifest分析、权限检查、代码扫描、证书验证等"

    def __init__(self) -> None:
        super().__init__()
        self.analysis_count = 0

    def call(self, apk_path: str, analysis_level: str = "comprehensive") -> Dict[str, Any]:
        """qwen-agent框架要求的call方法"""
        return self.run(apk_path, analysis_level)

    def run(self, apk_path: str, analysis_level: str = "comprehensive") -> Dict[str, Any]:
        """
        执行APK分析

        Args:
            apk_path: APK文件路径
            analysis_level: 分析级别 (basic, standard, deep, comprehensive)

        Returns:
            分析结果字典
        """
        self.analysis_count += 1

        try:
            # 集成现有的APK分析功能
            try:
                from src.analyzers_unified.formats.apk.ai_apk_analyzer import AIEnhancedAPKAnalyzer

                ai_analyzer = AIEnhancedAPKAnalyzer()
            except ImportError as e:
                logger.warning(f"AI增强APK分析器不可用: {e}")
                ai_analyzer = None

            try:
                from src.analyzers_unified.formats.apk.mobsf_analyzer import MobSFAnalyzer

                mobsf_analyzer = MobSFAnalyzer()
            except ImportError as e:
                logger.warning(f"MobSF分析器不可用: {e}")
                mobsf_analyzer = None

            # 执行多层次分析
            results = {
                "basic_info": self._get_basic_info(apk_path),
                "manifest_analysis": {},
                "permission_analysis": {},
                "certificate_analysis": {},
                "code_analysis": {},
                "security_assessment": {},
                "ai_insights": {},
                "mobsf_results": {},
            }

            # 基础信息分析
            if analysis_level in ["basic", "standard", "deep", "comprehensive"]:
                results["basic_info"] = self._analyze_basic_info(apk_path)

            # Manifest分析
            if analysis_level in ["standard", "deep", "comprehensive"]:
                results["manifest_analysis"] = self._analyze_manifest(apk_path)
                results["permission_analysis"] = self._analyze_permissions(apk_path)

            # 证书分析
            if analysis_level in ["deep", "comprehensive"]:
                results["certificate_analysis"] = self._analyze_certificate(apk_path)

            # 代码分析和AI增强
            if analysis_level == "comprehensive":
                results["code_analysis"] = self._analyze_code(apk_path)
                results["ai_insights"] = self._get_ai_insights(apk_path, results)
                results["mobsf_results"] = self._run_mobsf_analysis(apk_path)

            # 安全评估汇总
            results["security_assessment"] = self._generate_security_assessment(results)

            return results

        except Exception as e:
            logger.error(f"APK分析失败: {e}")
            return {
                "error": str(e),
                "error_type": type(e).__name__,
                "analysis_level": analysis_level,
                "apk_path": apk_path,
            }

    def _get_basic_info(self, apk_path: str) -> Dict[str, Any]:
        """获取APK基础信息"""
        try:
            import os

            from src.analyzers_unified.core.native_aapt import NativeAAPT

            # 文件基础信息
            stat = os.stat(apk_path)
            basic_info = {
                "file_path": apk_path,
                "file_size": stat.st_size,
                "file_size_mb": round(stat.st_size / (1024 * 1024), 2),
                "modification_time": stat.st_mtime,
                "permissions": oct(stat.st_mode)[-3:],
            }

            # AAPT信息提取
            try:
                aapt = NativeAAPT(apk_path)
                aapt_info = aapt.dump_badging()
                basic_info.update(
                    {
                        "package_name": aapt_info.get("package_name"),
                        "version_name": aapt_info.get("version_name"),
                        "version_code": aapt_info.get("version_code"),
                        "target_sdk": aapt_info.get("target_sdk"),
                        "min_sdk": aapt_info.get("min_sdk"),
                    }
                )
            except Exception as e:
                logger.warning(f"AAPT信息提取失败: {e}")
                basic_info["aapt_error"] = str(e)

            return basic_info

        except Exception as e:
            return {"error": f"基础信息分析失败: {e}"}

    def _analyze_basic_info(self, apk_path: str) -> Dict[str, Any]:
        """分析基础信息"""
        return self._get_basic_info(apk_path)

    def _analyze_manifest(self, apk_path: str) -> Dict[str, Any]:
        """分析AndroidManifest.xml"""
        try:
            from src.analyzers_unified.formats.apk.core.manifest_parser import ManifestParser

            parser = ManifestParser()
            manifest_data = parser.parse(apk_path)

            return {
                "package_info": manifest_data.get("package_info", {}),
                "components": manifest_data.get("components", {}),
                "security_issues": manifest_data.get("security_issues", []),
                "permissions": manifest_data.get("permissions", []),
                "intent_filters": manifest_data.get("intent_filters", []),
                "exported_components": manifest_data.get("exported_components", []),
            }

        except Exception as e:
            return {"error": f"Manifest分析失败: {e}"}

    def _analyze_permissions(self, apk_path: str) -> Dict[str, Any]:
        """分析权限"""
        try:
            from src.analyzers_unified.core.native_aapt import NativeAAPT

            aapt = NativeAAPT(apk_path)
            permissions = aapt.dump_permissions()

            # 权限风险评估
            dangerous_permissions = [
                "android.permission.READ_CONTACTS",
                "android.permission.READ_SMS",
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.CAMERA",
                "android.permission.RECORD_AUDIO",
                "android.permission.READ_PHONE_STATE",
                "android.permission.CALL_PHONE",
                "android.permission.WRITE_EXTERNAL_STORAGE",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.WRITE_SETTINGS",
            ]

            analysis = {
                "total_permissions": len(permissions),
                "dangerous_permissions": [p for p in permissions if p in dangerous_permissions],
                "risk_score": len([p for p in permissions if p in dangerous_permissions]) * 10,
                "all_permissions": permissions,
            }

            # 权限组合风险评估
            if "android.permission.INTERNET" in permissions:
                analysis["network_access"] = True
                if any(
                    p in permissions
                    for p in ["android.permission.READ_CONTACTS", "android.permission.READ_SMS"]
                ):
                    analysis["privacy_risk"] = "高 - 可能泄露敏感数据"

            return analysis

        except Exception as e:
            return {"error": f"权限分析失败: {e}"}

    def _analyze_certificate(self, apk_path: str) -> Dict[str, Any]:
        """分析证书"""
        try:
            from src.analyzers_unified.formats.apk.core.cert_analyzer import CertificateAnalyzer

            analyzer = CertificateAnalyzer()
            cert_data = analyzer.analyze(apk_path)

            return {
                "signature_versions": cert_data.get("signature_versions", []),
                "certificates": cert_data.get("certificates", []),
                "hardcoded_certificates": cert_data.get("hardcoded_certificates", []),
                "security_assessment": cert_data.get("security_assessment", {}),
                "fingerprints": cert_data.get("fingerprints", {}),
            }

        except Exception as e:
            return {"error": f"证书分析失败: {e}"}

    def _analyze_code(self, apk_path: str) -> Dict[str, Any]:
        """分析代码"""
        try:
            from src.analyzers_unified.core.security_rules import SecurityRulesEngine
            from src.analyzers_unified.formats.apk.core.string_extractor import StringExtractor

            # 字符串提取
            extractor = StringExtractor()
            strings_data = extractor.extract(apk_path)

            # 安全规则扫描
            rules_engine = SecurityRulesEngine()
            security_issues = rules_engine.scan_strings(strings_data.get("strings", []))

            return {
                "strings_analysis": strings_data,
                "security_issues": security_issues,
                "code_complexity": self._assess_code_complexity(strings_data),
                "obfuscation_detection": self._detect_obfuscation(strings_data),
            }

        except Exception as e:
            return {"error": f"代码分析失败: {e}"}

    def _get_ai_insights(self, apk_path: str, analysis_results: Dict[str, Any]) -> Dict[str, Any]:
        """获取AI增强分析见解"""
        try:
            from src.analyzers_unified.formats.apk.ai_apk_analyzer import AIEnhancedAPKAnalyzer

            ai_analyzer = AIEnhancedAPKAnalyzer()

            # 构建分析上下文
            context = {
                "apk_path": apk_path,
                "basic_info": analysis_results.get("basic_info", {}),
                "manifest_analysis": analysis_results.get("manifest_analysis", {}),
                "permission_analysis": analysis_results.get("permission_analysis", {}),
                "code_analysis": analysis_results.get("code_analysis", {}),
            }

            # AI分析
            ai_results = ai_analyzer.analyze(apk_path, context)

            return {
                "threat_assessment": ai_results.get("threat_assessment", {}),
                "behavior_analysis": ai_results.get("behavior_analysis", {}),
                "recommendations": ai_results.get("recommendations", []),
                "confidence_score": ai_results.get("confidence_score", 0.0),
            }

        except Exception as e:
            return {"error": f"AI分析失败: {e}"}

    def _run_mobsf_analysis(self, apk_path: str) -> Dict[str, Any]:
        """运行MobSF分析"""
        try:
            from src.analyzers_unified.formats.apk.mobsf_analyzer import MobSFAnalyzer

            analyzer = MobSFAnalyzer()
            results = analyzer.analyze(apk_path)

            return {
                "security_score": results.get("security_score", 0),
                "security_level": results.get("security_level", "unknown"),
                "findings": results.get("findings", []),
                "compliance": results.get("compliance", {}),
            }

        except Exception as e:
            return {"error": f"MobSF分析失败: {e}"}

    def _generate_security_assessment(self, results: Dict[str, Any]) -> Dict[str, Any]:
        """生成安全评估汇总"""
        assessment = {
            "overall_risk": "低",
            "risk_score": 0,
            "critical_issues": [],
            "recommendations": [],
            "compliance_status": {},
        }

        try:
            # 汇总风险评分
            risk_factors = []

            # 权限风险
            perm_analysis = results.get("permission_analysis", {})
            if perm_analysis and not perm_analysis.get("error"):
                risk_factors.append(perm_analysis.get("risk_score", 0))

            # Manifest安全问题
            manifest_analysis = results.get("manifest_analysis", {})
            if manifest_analysis and not manifest_analysis.get("error"):
                security_issues = manifest_analysis.get("security_issues", [])
                risk_factors.append(len(security_issues) * 15)

            # 代码安全问题
            code_analysis = results.get("code_analysis", {})
            if code_analysis and not code_analysis.get("error"):
                security_issues = code_analysis.get("security_issues", [])
                risk_factors.append(len(security_issues) * 10)

            # 证书问题
            cert_analysis = results.get("certificate_analysis", {})
            if cert_analysis and not cert_analysis.get("error"):
                hardcoded_certs = cert_analysis.get("hardcoded_certificates", [])
                risk_factors.append(len(hardcoded_certs) * 20)

            # 计算总风险评分
            total_risk = sum(risk_factors)
            assessment["risk_score"] = min(total_risk, 100)

            # 风险等级
            if total_risk >= 70:
                assessment["overall_risk"] = "高"
            elif total_risk >= 40:
                assessment["overall_risk"] = "中"
            else:
                assessment["overall_risk"] = "低"

            # 收集关键问题
            critical_issues = []

            if perm_analysis.get("dangerous_permissions"):
                critical_issues.append(
                    {
                        "type": "危险权限",
                        "details": f"发现 {len(perm_analysis['dangerous_permissions'])} 个危险权限",
                    }
                )

            if manifest_analysis.get("security_issues"):
                critical_issues.append(
                    {
                        "type": "Manifest安全问题",
                        "details": f"发现 {len(manifest_analysis['security_issues'])} 个安全问题",
                    }
                )

            if cert_analysis.get("hardcoded_certificates"):
                critical_issues.append(
                    {
                        "type": "硬编码证书",
                        "details": f"发现 {len(cert_analysis['hardcoded_certificates'])} 个硬编码证书",
                    }
                )

            assessment["critical_issues"] = critical_issues

            # 生成建议
            recommendations = []
            if total_risk >= 40:
                recommendations.append("建议进行详细的安全审查")
            if perm_analysis.get("dangerous_permissions"):
                recommendations.append("审查危险权限的使用必要性")
            if manifest_analysis.get("exported_components"):
                recommendations.append("检查导出组件的安全性")

            assessment["recommendations"] = recommendations

        except Exception as e:
            assessment["error"] = f"安全评估生成失败: {e}"

        return assessment

    def _assess_code_complexity(self, strings_data: Dict[str, Any]) -> Dict[str, Any]:
        """评估代码复杂度"""
        strings = strings_data.get("strings", [])

        complexity = {
            "string_count": len(strings),
            "unique_strings": len(set(strings)),
            "avg_string_length": sum(len(s) for s in strings) / max(len(strings), 1),
            "complexity_level": "低",
        }

        # 基于字符串数量和唯一性评估复杂度
        if len(strings) > 10000 or complexity["unique_strings"] / max(len(strings), 1) < 0.5:
            complexity["complexity_level"] = "高"
        elif len(strings) > 5000:
            complexity["complexity_level"] = "中"

        return complexity

    def _detect_obfuscation(self, strings_data: Dict[str, Any]) -> Dict[str, Any]:
        """检测代码混淆"""
        strings = strings_data.get("strings", [])

        # 简单的混淆检测
        short_strings = [s for s in strings if len(s) <= 3]
        random_like = [s for s in strings if len(s) > 10 and not any(c.isalpha() for c in s)]

        obfuscation = {"likely_obfuscated": False, "obfuscation_indicators": [], "confidence": 0.0}

        # 检测混淆指标
        if len(short_strings) / max(len(strings), 1) > 0.3:
            obfuscation["obfuscation_indicators"].append("大量短字符串")

        if len(random_like) / max(len(strings), 1) > 0.1:
            obfuscation["obfuscation_indicators"].append("疑似随机字符串")

        # 检测常见混淆器特征
        obfuscator_patterns = ["DexGuard", "ProGuard", "Allatori", "Zelix"]
        for pattern in obfuscator_patterns:
            if any(pattern.lower() in s.lower() for s in strings):
                obfuscation["obfuscation_indicators"].append(f"检测到{pattern}特征")

        if obfuscation["obfuscation_indicators"]:
            obfuscation["likely_obfuscated"] = True
            obfuscation["confidence"] = min(len(obfuscation["obfuscation_indicators"]) * 0.3, 1.0)

        return obfuscation


class PermissionAnalyzerTool(BaseTool):
    """权限分析工具"""

    name = "permission_analyzer"
    description = "专门分析APK权限配置和风险评估"

    def call(self, permissions: List[str]) -> Dict[str, Any]:
        """qwen-agent框架要求的call方法"""
        return self.run(permissions)

    def run(self, permissions: List[str]) -> Dict[str, Any]:
        """分析权限配置"""
        # 权限分类
        permission_categories = {
            "network": ["android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"],
            "location": [
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.ACCESS_COARSE_LOCATION",
            ],
            "storage": [
                "android.permission.READ_EXTERNAL_STORAGE",
                "android.permission.WRITE_EXTERNAL_STORAGE",
            ],
            "phone": ["android.permission.READ_PHONE_STATE", "android.permission.CALL_PHONE"],
            "contacts": ["android.permission.READ_CONTACTS", "android.permission.WRITE_CONTACTS"],
            "sms": ["android.permission.READ_SMS", "android.permission.SEND_SMS"],
            "camera": ["android.permission.CAMERA"],
            "microphone": ["android.permission.RECORD_AUDIO"],
            "system": [
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.WRITE_SETTINGS",
            ],
        }

        # 分析结果
        analysis = {
            "categories": {},
            "risk_assessment": {},
            "privacy_implications": [],
            "security_recommendations": [],
        }

        # 按类别分组
        for category, category_perms in permission_categories.items():
            found_perms = [p for p in permissions if p in category_perms]
            if found_perms:
                analysis["categories"][category] = found_perms

        # 风险评估
        high_risk_perms = [
            "android.permission.READ_CONTACTS",
            "android.permission.READ_SMS",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.RECORD_AUDIO",
            "android.permission.CAMERA",
        ]

        risk_score = len([p for p in permissions if p in high_risk_perms])
        analysis["risk_assessment"] = {
            "risk_score": risk_score,
            "high_risk_permissions": [p for p in permissions if p in high_risk_perms],
            "risk_level": "高" if risk_score >= 3 else "中" if risk_score >= 1 else "低",
        }

        return analysis


class SecurityScannerTool(BaseTool):
    """安全扫描工具"""

    name = "security_scanner"
    description = "使用安全规则引擎扫描APK中的安全问题"

    def call(self, apk_path: str) -> Dict[str, Any]:
        """qwen-agent框架要求的call方法"""
        return self.run(apk_path)

    def run(self, apk_path: str) -> Dict[str, Any]:
        """执行安全扫描"""
        try:
            from src.analyzers_unified.core.security_rules import SecurityRulesEngine

            engine = SecurityRulesEngine()
            results = engine.scan_apk(apk_path)

            return {
                "total_issues": len(results.get("issues", [])),
                "issues_by_severity": self._group_by_severity(results.get("issues", [])),
                "detailed_results": results,
            }

        except Exception as e:
            return {"error": f"安全扫描失败: {e}"}

    def _group_by_severity(self, issues: List[Dict]) -> Dict[str, int]:
        """按严重程度分组"""
        severity_count = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        for issue in issues:
            severity = issue.get("severity", "info").lower()
            if severity in severity_count:
                severity_count[severity] += 1

        return severity_count


@dataclass
class APKAnalysisResult:
    """APK分析结果"""

    success: bool
    apk_path: str
    analysis_level: str
    results: Dict[str, Any]
    execution_time: float
    agent_name: str = "APK分析专家"


class APKAnalyzerAgent:
    """APK分析专家Agent"""

    def __init__(self, config: Optional[QwenAgentConfig] = None) -> None:
        """
        初始化APK分析Agent

        Args:
            config: Agent配置
        """
        self.config = config or self._get_default_config()
        self.tools = self._initialize_tools()
        self.agent = None

        # 统计信息
        self.stats = {
            "total_analyses": 0,
            "successful_analyses": 0,
            "failed_analyses": 0,
            "avg_execution_time": 0.0,
        }

        # 初始化Agent
        # 暂时禁用qwen-agent直接创建，使用自实现
        # if QWEN_AGENT_AVAILABLE:
        #     self._initialize_qwen_agent()

    def _get_default_config(self) -> QwenAgentConfig:
        """获取默认配置"""
        return QwenAgentConfig(
            agent_name="APK分析专家",
            agent_type=QwenAgentType.APK_ANALYZER,
            model=QwenModelConfig.QWEN_PLUS,
            temperature=0.3,
            max_tokens=6000,
            system_prompt="""你是一位专业的APK安全分析专家。你的任务是对Android应用程序包进行全面的安全分析。

你具备以下专业能力：
1. APK结构分析：包括Manifest文件、资源文件、DEX字节码等
2. 权限分析：识别危险权限和权限滥用
3. 组件安全：分析Activity、Service、BroadcastReceiver、ContentProvider的安全性
4. 代码安全：检测恶意代码、后门、隐私泄露等
5. 证书验证：分析APK签名和证书安全
6. 合规检查：基于OWASP MASVS等标准进行评估

分析时请：
- 提供详细的技术分析
- 给出具体的安全风险评估
- 提供可执行的修复建议
- 使用标准的安全评分体系

请始终保持专业、准确、客观的分析态度。""",
            tools=["apk_analyzer", "permission_analyzer", "security_scanner"],
            capabilities=[
                "apk_analysis",
                "permission_analysis",
                "security_assessment",
                "vulnerability_detection",
            ],
        )

    def _initialize_tools(self) -> Dict[str, BaseTool]:
        """初始化工具"""
        return {
            "apk_analyzer": APKAnalyzerTool(),
            "permission_analyzer": PermissionAnalyzerTool(),
            "security_scanner": SecurityScannerTool(),
        }

    def _initialize_qwen_agent(self) -> None:
        """初始化Qwen Agent"""
        try:
            from qwen_agent import Agent
            from qwen_agent.llm import get_chat_model

            # 模型配置
            model_config = {
                "model": self.config.model.value,
                "api_key": self.config.api_key,
                "base_url": self.config.api_base,
                "model_kwargs": {
                    "temperature": self.config.temperature,
                    "max_tokens": self.config.max_tokens,
                },
            }

            # 创建LLM
            llm = get_chat_model(model_config)

            # 创建Agent
            self.agent = Agent(
                llm=llm,
                name=self.config.agent_name,
                description=self.config.system_prompt,
                tools=list(self.tools.values()),
            )

            logger.info("APK分析Agent初始化成功")

        except Exception as e:
            logger.error(f"APK分析Agent初始化失败: {e}")

    async def analyze_apk(
        self, apk_path: str, analysis_level: str = "comprehensive", use_ai: bool = True
    ) -> APKAnalysisResult:
        """
        分析APK文件

        Args:
            apk_path: APK文件路径
            analysis_level: 分析级别 (basic, standard, deep, comprehensive)
            use_ai: 是否使用AI增强分析

        Returns:
            APK分析结果
        """
        start_time = time.time()
        self.stats["total_analyses"] += 1

        try:
            # 验证APK文件
            if not os.path.exists(apk_path):
                raise FileNotFoundError(f"APK文件不存在: {apk_path}")

            # 使用APK分析工具
            apk_tool = self.tools["apk_analyzer"]
            analysis_results = apk_tool.run(apk_path, analysis_level)

            # 如果启用AI且Agent可用，进行AI增强分析
            if use_ai and self.agent:
                ai_prompt = self._build_ai_analysis_prompt(apk_path, analysis_results)
                ai_response = await self.agent.run(ai_prompt)
                analysis_results["ai_enhanced_analysis"] = ai_response

            execution_time = time.time() - start_time
            self.stats["successful_analyses"] += 1
            self._update_avg_execution_time(execution_time)

            return APKAnalysisResult(
                success=True,
                apk_path=apk_path,
                analysis_level=analysis_level,
                results=analysis_results,
                execution_time=execution_time,
                agent_name=self.config.agent_name,
            )

        except Exception as e:
            execution_time = time.time() - start_time
            self.stats["failed_analyses"] += 1
            self._update_avg_execution_time(execution_time)

            logger.error(f"APK分析失败: {e}")

            return APKAnalysisResult(
                success=False,
                apk_path=apk_path,
                analysis_level=analysis_level,
                results={"error": str(e)},
                execution_time=execution_time,
                agent_name=self.config.agent_name,
            )

    def _build_ai_analysis_prompt(self, apk_path: str, analysis_results: Dict[str, Any]) -> str:
        """构建AI分析提示"""
        prompt = f"""
请对以下APK分析结果进行专业的安全评估和解读：

APK文件: {apk_path}

分析结果：
{json.dumps(analysis_results, indent=2, ensure_ascii=False)}

请提供：
1. 安全风险综合评估
2. 关键安全问题详细分析
3. 威胁场景分析
4. 具体的修复建议
5. 合规性评估（基于OWASP MASVS）
6. 总体安全等级评定

请保持分析的专业性和准确性，重点关注实际的安全威胁。
"""
        return prompt

    def _update_avg_execution_time(self, execution_time: float) -> None:
        """更新平均执行时间"""
        if self.stats["total_analyses"] == 1:
            self.stats["avg_execution_time"] = execution_time
        else:
            alpha = 0.1
            self.stats["avg_execution_time"] = (1 - alpha) * self.stats[
                "avg_execution_time"
            ] + alpha * execution_time

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            "agent_name": self.config.agent_name,
            "agent_type": self.config.agent_type.value,
            "statistics": self.stats,
            "success_rate": (
                self.stats["successful_analyses"] / max(self.stats["total_analyses"], 1)
            ),
            "tools": list(self.tools.keys()),
        }


# 创建全局APK分析Agent实例
apk_analyzer_agent = APKAnalyzerAgent()

#!/usr/bin/env python3

"""
增强安全规则引擎
=================

整合现有51条安全规则与OWASP MASVS 2.0要求
提供完整的安全分析和合规检查功能
"""

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .masvs_rules import MASVSCategory, MASVSLevel, MASVSRequirement, MASVSRulesEngine
from .security_rules import SecurityRule, SecurityRulesEngine


logger = logging.getLogger(__name__)


@dataclass
class ComplianceResult:
    """合规检查结果"""

    requirement_id: str
    title: str
    category: str
    level: List[str]
    status: str  # passed, failed, partial, not_applicable
    score: float  # 0.0-1.0
    findings: List[Dict[str, Any]] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    evidence: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SecurityAnalysisReport:
    """安全分析报告"""

    scan_id: str
    timestamp: datetime
    target: str

    # 基础安全扫描结果
    security_findings: List[Dict[str, Any]] = field(default_factory=list)
    security_score: float = 0.0
    severity_distribution: Dict[str, int] = field(default_factory=dict)

    # MASVS合规结果
    masvs_compliance: Dict[str, Any] = field(default_factory=dict)
    compliance_scores: Dict[str, float] = field(default_factory=dict)
    compliance_results: List[ComplianceResult] = field(default_factory=list)

    # 教育和修复内容
    educational_content: Dict[str, Any] = field(default_factory=dict)
    remediation_plan: Dict[str, Any] = field(default_factory=dict)

    # 元数据
    scan_duration: float = 0.0
    rules_applied: int = 0
    masvs_requirements_checked: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)


class EnhancedSecurityEngine:
    """增强安全引擎"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """初始化增强安全引擎"""
        self.config = config or {}

        # 初始化子引擎
        self.security_engine = SecurityRulesEngine(enable_education=True)
        self.masvs_engine = MASVSRulesEngine()

        # 规则映射：MASVS要求到安全规则的映射
        self.rule_mapping = self._build_rule_mapping()

        # 分析统计
        self.stats = {
            "total_scans": 0,
            "total_findings": 0,
            "masvs_compliance_checks": 0,
            "average_scan_time": 0.0,
        }

        logger.debug(
            f"增强安全引擎初始化完成，集成了 {len(self.security_engine.rules)} 条安全规则和 {len(self.masvs_engine.requirements)} 个MASVS要求"
        )

    def _build_rule_mapping(self) -> Dict[str, List[str]]:
        """构建MASVS要求到安全规则的映射"""
        mapping = {}

        # 遍历所有MASVS要求
        for req_id, requirement in self.masvs_engine.requirements.items():
            mapped_rules = []

            # 获取直接映射的规则
            for rule_id in requirement.verification_rules:
                # 检查规则是否存在于安全规则引擎中
                if self.security_engine.get_rule_by_id(rule_id):
                    mapped_rules.append(rule_id)

            # 基于类别和内容进行智能映射
            additional_rules = self._find_related_rules(requirement)
            mapped_rules.extend(additional_rules)

            # 去重
            mapping[req_id] = list(set(mapped_rules))

        logger.info(f"构建了 {len(mapping)} 个MASVS要求的规则映射")
        return mapping

    def _find_related_rules(self, requirement: MASVSRequirement) -> List[str]:
        """基于MASVS要求查找相关的安全规则"""
        related_rules = []

        # 基于MASVS类别映射相关规则
        category_mappings = {
            MASVSCategory.STORAGE: [
                "android_world_readable",
                "android_world_writable",
                "android_read_write_external",
                "android_logging",
                "android_hardcoded",
                "android_temp_file",
                "android_clipboard_copy",
            ],
            MASVSCategory.CRYPTO: [
                "android_aes_ecb",
                "android_aws_ecb_default",
                "android_weak_hash",
                "android_weak_ciphers",
                "android_md5",
                "android_sha1",
                "android_weak_iv",
                "android_rsa_no_oaep",
                "cbc_padding_oracle",
                "android_insecure_random",
            ],
            MASVSCategory.NETWORK: [
                "android_insecure_ssl",
                "android_webview_ignore_ssl",
                "android_ssl_pinning",
                "android_certificate_transparency",
            ],
            MASVSCategory.PLATFORM: [
                "android_webview",
                "android_webview_external",
                "android_webview_allow_file_from_url",
                "android_sql_raw_query",
                "android_jackson_deserialize",
                "android_tapjacking",
                "android_clipboard_listen",
            ],
            MASVSCategory.CODE: [
                "android_aar_jar_debug_enabled",
                "android_webview_debug",
                "android_logging",
            ],
            MASVSCategory.RESILIENCE: [
                "android_detect_root",
                "android_dexguard_root_detection",
                "android_debuggable",
                "android_debugger_detect",
                "android_tamper_detect",
                "android_certificate_tamper",
                "android_package_tamper",
                "android_detect_frida",
                "android_emulator_detect",
                "android_safetynet",
                "android_su_detect",
            ],
        }

        # 获取该类别的相关规则
        category_rules = category_mappings.get(requirement.category, [])

        # 验证规则是否存在
        for rule_id in category_rules:
            if self.security_engine.get_rule_by_id(rule_id):
                related_rules.append(rule_id)

        return related_rules

    def analyze_security(
        self,
        target: str,
        content: str = None,
        file_paths: List[str] = None,
        masvs_levels: List[MASVSLevel] = None,
    ) -> SecurityAnalysisReport:
        """
        执行完整的安全分析

        Args:
            target: 分析目标（文件路径或应用名称）
            content: 直接分析的代码内容
            file_paths: 要分析的文件路径列表
            masvs_levels: 要检查的MASVS级别（默认L1+L2）

        Returns:
            完整的安全分析报告
        """
        start_time = time.time()
        scan_id = self._generate_scan_id(target)

        # 默认检查L1和L2级别
        if masvs_levels is None:
            masvs_levels = [MASVSLevel.L1, MASVSLevel.L2]

        logger.info(
            f"开始安全分析: {scan_id}, 目标: {target}, MASVS级别: {[level.value for level in masvs_levels]}"
        )

        try:
            # 1. 基础安全规则扫描
            security_findings = self._run_security_scan(content, file_paths, target)

            # 2. MASVS合规检查
            compliance_results = self._run_masvs_compliance_check(security_findings, masvs_levels)

            # 3. 生成教育内容
            educational_content = self._generate_educational_content(security_findings)

            # 4. 生成修复计划
            remediation_plan = self._generate_remediation_plan(
                security_findings, compliance_results
            )

            # 5. 计算分数
            security_score = self._calculate_security_score(security_findings)
            compliance_scores = self._calculate_compliance_scores(compliance_results, masvs_levels)

            # 6. 构建报告
            report = SecurityAnalysisReport(
                scan_id=scan_id,
                timestamp=datetime.now(),
                target=target,
                security_findings=security_findings,
                security_score=security_score,
                severity_distribution=self._calculate_severity_distribution(security_findings),
                masvs_compliance=self._build_masvs_summary(compliance_results, masvs_levels),
                compliance_scores=compliance_scores,
                compliance_results=compliance_results,
                educational_content=educational_content,
                remediation_plan=remediation_plan,
                scan_duration=time.time() - start_time,
                rules_applied=len(self.security_engine.rules),
                masvs_requirements_checked=len(compliance_results),
                metadata={
                    "engine_version": "2.0",
                    "masvs_version": "2.0",
                    "scan_type": "comprehensive",
                },
            )

            # 更新统计
            self._update_stats(report)

            logger.info(
                f"安全分析完成: {scan_id}, 耗时: {report.scan_duration:.2f}s, "
                f"发现: {len(security_findings)}个问题, "
                f"合规分数: L1={compliance_scores.get('L1', 0):.1f}%, L2={compliance_scores.get('L2', 0):.1f}%"
            )

            return report

        except Exception as e:
            logger.error(f"安全分析失败: {scan_id}, 错误: {e}")
            raise

    def _run_security_scan(
        self, content: str, file_paths: List[str], target: str
    ) -> List[Dict[str, Any]]:
        """执行基础安全规则扫描"""
        all_findings = []

        if content:
            # 直接扫描内容
            findings = self.security_engine.scan_code(content, target)
            all_findings.extend(findings)

        if file_paths:
            # 扫描文件列表
            findings_by_file = self.security_engine.scan_files(file_paths)
            for file_path, findings in findings_by_file.items():
                all_findings.extend(findings)

        # 为每个发现添加唯一ID和时间戳
        for i, finding in enumerate(all_findings):
            finding["finding_id"] = f"{self._generate_scan_id(target)}-{i:04d}"
            finding["timestamp"] = datetime.now().isoformat()
            finding["scan_target"] = target

        return all_findings

    def _run_masvs_compliance_check(
        self, security_findings: List[Dict[str, Any]], masvs_levels: List[MASVSLevel]
    ) -> List[ComplianceResult]:
        """执行MASVS合规检查"""
        compliance_results = []

        # 获取要检查的MASVS要求
        requirements_to_check = []
        for level in masvs_levels:
            requirements_to_check.extend(self.masvs_engine.get_requirements_by_level(level))

        # 去重
        unique_requirements = {req.id: req for req in requirements_to_check}

        # 创建违规规则索引
        violated_rules = {}
        for finding in security_findings:
            rule_id = finding.get("rule_id")
            if rule_id:
                if rule_id not in violated_rules:
                    violated_rules[rule_id] = []
                violated_rules[rule_id].append(finding)

        # 检查每个MASVS要求
        for req_id, requirement in unique_requirements.items():
            result = self._check_single_requirement(requirement, violated_rules)
            compliance_results.append(result)

        return compliance_results

    def _check_single_requirement(
        self, requirement: MASVSRequirement, violated_rules: Dict[str, List[Dict[str, Any]]]
    ) -> ComplianceResult:
        """检查单个MASVS要求的合规情况"""
        mapped_rules = self.rule_mapping.get(requirement.id, [])

        if not mapped_rules:
            # 没有对应的规则，标记为不适用
            return ComplianceResult(
                requirement_id=requirement.id,
                title=requirement.title,
                category=requirement.category.value,
                level=[level.value for level in requirement.level],
                status="not_applicable",
                score=1.0,  # 不适用视为通过
                recommendations=["此要求当前没有对应的自动化检查规则，需要手动验证"],
            )

        # 检查相关规则的违规情况
        failed_rules = []
        relevant_findings = []

        for rule_id in mapped_rules:
            if rule_id in violated_rules:
                failed_rules.append(rule_id)
                relevant_findings.extend(violated_rules[rule_id])

        # 计算合规状态和分数
        if not failed_rules:
            status = "passed"
            score = 1.0
            recommendations = []
        elif len(failed_rules) == len(mapped_rules):
            status = "failed"
            score = 0.0
            recommendations = self._generate_requirement_recommendations(requirement, failed_rules)
        else:
            status = "partial"
            score = 1.0 - (len(failed_rules) / len(mapped_rules))
            recommendations = self._generate_requirement_recommendations(requirement, failed_rules)

        return ComplianceResult(
            requirement_id=requirement.id,
            title=requirement.title,
            category=requirement.category.value,
            level=[level.value for level in requirement.level],
            status=status,
            score=score,
            findings=relevant_findings,
            recommendations=recommendations,
            evidence={
                "total_rules": len(mapped_rules),
                "failed_rules": failed_rules,
                "mapped_rules": mapped_rules,
            },
        )

    def _generate_requirement_recommendations(
        self, requirement: MASVSRequirement, failed_rules: List[str]
    ) -> List[str]:
        """生成MASVS要求的修复建议"""
        recommendations = []

        # 基于失败的规则生成具体建议
        rule_recommendations = {
            "android_insecure_ssl": "实施正确的SSL/TLS证书验证，避免信任所有证书",
            "android_webview_ignore_ssl": "修复WebView SSL错误处理，不要调用proceed()方法",
            "android_world_readable": "避免使用MODE_WORLD_READABLE，改用MODE_PRIVATE",
            "android_world_writable": "避免使用MODE_WORLD_WRITABLE，改用MODE_PRIVATE",
            "android_hardcoded": "移除硬编码的敏感信息，使用安全的密钥管理",
            "android_logging": "移除生产环境的敏感日志输出",
            "android_weak_hash": "使用SHA-256或更强的哈希算法替代MD4",
            "android_aes_ecb": "使用AES-GCM或AES-CBC模式替代ECB模式",
            "android_insecure_random": "使用SecureRandom替代Random类",
        }

        for rule_id in failed_rules:
            if rule_id in rule_recommendations:
                recommendations.append(rule_recommendations[rule_id])

        # 添加MASVS特定的实施建议
        if requirement.implementation_notes:
            recommendations.append(
                f"参考MASVS实施指南: {requirement.implementation_notes[:200]}..."
            )

        return recommendations

    def _generate_educational_content(
        self, security_findings: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """生成教育内容"""
        if not security_findings:
            return {"message": "未发现安全问题", "resources": []}

        # 使用现有的教育系统生成内容
        educational_report = self.security_engine.generate_educational_report(
            security_findings, include_poc=True, output_dir=None
        )

        return educational_report

    def _generate_remediation_plan(
        self, security_findings: List[Dict[str, Any]], compliance_results: List[ComplianceResult]
    ) -> Dict[str, Any]:
        """生成修复计划"""
        plan = {
            "priority_items": [],
            "quick_fixes": [],
            "long_term_improvements": [],
            "compliance_actions": [],
            "estimated_effort": "medium",
        }

        # 分析高优先级安全问题
        high_severity_findings = [f for f in security_findings if f.get("severity") == "high"]
        if high_severity_findings:
            plan["priority_items"].extend(
                [
                    f"修复 {len(high_severity_findings)} 个高危安全问题",
                    "重点关注SSL/TLS和数据存储安全",
                ]
            )

        # 分析合规问题
        failed_compliance = [c for c in compliance_results if c.status == "failed"]
        if failed_compliance:
            plan["compliance_actions"].extend(
                [f"解决 {len(failed_compliance)} 个MASVS合规问题", "优先修复L1级别的基础安全要求"]
            )

        # 快速修复建议
        quick_fix_rules = [
            "android_logging",
            "android_aar_jar_debug_enabled",
            "android_webview_debug",
        ]
        quick_fixes = [f for f in security_findings if f.get("rule_id") in quick_fix_rules]
        if quick_fixes:
            plan["quick_fixes"].append(f"移除调试代码和日志输出 ({len(quick_fixes)} 处)")

        # 长期改进建议
        plan["long_term_improvements"].extend(
            [
                "建立安全开发生命周期(SDLC)",
                "实施自动化安全测试",
                "定期进行安全代码审查",
                "建立威胁建模流程",
            ]
        )

        # 估算工作量
        total_issues = len(security_findings) + len(failed_compliance)
        if total_issues > 20:
            plan["estimated_effort"] = "high"
        elif total_issues > 10:
            plan["estimated_effort"] = "medium"
        else:
            plan["estimated_effort"] = "low"

        return plan

    def _calculate_security_score(self, security_findings: List[Dict[str, Any]]) -> float:
        """计算安全分数（0-100）"""
        if not security_findings:
            return 100.0

        # 基于严重程度的权重
        severity_weights = {"critical": -25, "high": -15, "warning": -8, "info": -2, "good": +5}

        total_score = 100.0

        for finding in security_findings:
            severity = finding.get("severity", "info")
            weight = severity_weights.get(severity, -5)
            total_score += weight

        return max(0.0, min(100.0, total_score))

    def _calculate_compliance_scores(
        self, compliance_results: List[ComplianceResult], masvs_levels: List[MASVSLevel]
    ) -> Dict[str, float]:
        """计算各MASVS级别的合规分数"""
        scores = {}

        for level in masvs_levels:
            level_results = [r for r in compliance_results if level.value in r.level]

            if not level_results:
                scores[level.value] = 100.0
                continue

            total_score = sum(result.score for result in level_results)
            max_score = len(level_results)

            scores[level.value] = (total_score / max_score) * 100.0 if max_score > 0 else 100.0

        return scores

    def _build_masvs_summary(
        self, compliance_results: List[ComplianceResult], masvs_levels: List[MASVSLevel]
    ) -> Dict[str, Any]:
        """构建MASVS合规摘要

        "compliant" is only claimable when requirements were actually assessed and passed. Zero
        requirements, or requirements that are all not_applicable, mean "nothing was checked" — which
        is a different statement and must not share the same word.
        """
        summary = {
            "overall_status": "not_assessed",
            "level_status": {},
            "category_breakdown": {},
            "total_requirements": len(compliance_results),
            "passed": 0,
            "failed": 0,
            "partial": 0,
            "not_applicable": 0,
        }

        # 统计状态 (未知状态计入 not_applicable, 不静默吞掉也不冒 KeyError)
        for result in compliance_results:
            if result.status in summary:
                summary[result.status] += 1
            else:
                summary["not_applicable"] += 1

        # 判断整体状态
        assessed = summary["passed"] + summary["failed"] + summary["partial"]
        if summary["failed"] > 0:
            summary["overall_status"] = "non_compliant"
        elif summary["partial"] > 0:
            summary["overall_status"] = "partially_compliant"
        elif assessed == 0:
            summary["overall_status"] = "not_assessed"
        else:
            summary["overall_status"] = "compliant"

        # 各级别状态
        for level in masvs_levels:
            level_results = [r for r in compliance_results if level.value in r.level]
            failed_count = len([r for r in level_results if r.status == "failed"])
            level_assessed = len([r for r in level_results if r.status in ("passed", "partial")])

            if failed_count > 0:
                summary["level_status"][level.value] = "non_compliant"
            elif level_assessed == 0:
                # No requirement at this level was assessed: nothing to claim.
                summary["level_status"][level.value] = "not_assessed"
            else:
                summary["level_status"][level.value] = "compliant"

        # 类别分解
        for category in MASVSCategory:
            category_results = [r for r in compliance_results if r.category == category.value]
            if category_results:
                passed = len([r for r in category_results if r.status == "passed"])
                total = len(category_results)
                summary["category_breakdown"][category.value] = {
                    "passed": passed,
                    "total": total,
                    "compliance_rate": (passed / total) * 100.0 if total > 0 else 100.0,
                }

        return summary

    def _calculate_severity_distribution(
        self, security_findings: List[Dict[str, Any]]
    ) -> Dict[str, int]:
        """计算严重程度分布"""
        distribution = {}
        for finding in security_findings:
            severity = finding.get("severity", "unknown")
            distribution[severity] = distribution.get(severity, 0) + 1
        return distribution

    def _generate_scan_id(self, target: str) -> str:
        """生成扫描ID"""
        import hashlib

        timestamp = str(time.time())
        content = f"{target}{timestamp}"
        return hashlib.md5(content.encode()).hexdigest()[:16]  # nosec B324

    def _update_stats(self, report: SecurityAnalysisReport) -> None:
        """更新统计信息"""
        self.stats["total_scans"] += 1
        self.stats["total_findings"] += len(report.security_findings)
        self.stats["masvs_compliance_checks"] += report.masvs_requirements_checked

        # 更新平均扫描时间
        total_scans = self.stats["total_scans"]
        current_avg = self.stats["average_scan_time"]
        new_avg = (current_avg * (total_scans - 1) + report.scan_duration) / total_scans
        self.stats["average_scan_time"] = new_avg

    def export_report(
        self, report: SecurityAnalysisReport, format: str = "json", output_path: str = None
    ) -> str:
        """导出分析报告"""
        if format == "json":
            return self._export_json_report(report, output_path)
        if format == "html":
            return self._export_html_report(report, output_path)
        if format == "markdown":
            return self._export_markdown_report(report, output_path)
        raise ValueError(f"不支持的导出格式: {format}")

    def _export_json_report(self, report: SecurityAnalysisReport, output_path: str = None) -> str:
        """导出JSON格式报告"""
        report_data = {
            "scan_id": report.scan_id,
            "timestamp": report.timestamp.isoformat(),
            "target": report.target,
            "summary": {
                "security_score": report.security_score,
                "total_findings": len(report.security_findings),
                "severity_distribution": report.severity_distribution,
                "compliance_scores": report.compliance_scores,
                "scan_duration": report.scan_duration,
            },
            "security_findings": report.security_findings,
            "masvs_compliance": report.masvs_compliance,
            "compliance_results": [
                {
                    "requirement_id": r.requirement_id,
                    "title": r.title,
                    "category": r.category,
                    "level": r.level,
                    "status": r.status,
                    "score": r.score,
                    "findings_count": len(r.findings),
                    "recommendations": r.recommendations,
                }
                for r in report.compliance_results
            ],
            "remediation_plan": report.remediation_plan,
            "metadata": report.metadata,
        }

        if not output_path:
            output_path = f"security_report_{report.scan_id}.json"

        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False)

        logger.info(f"JSON报告已导出到: {output_path}")
        return output_path

    def _export_html_report(self, report: SecurityAnalysisReport, output_path: str = None) -> str:
        """导出HTML格式报告"""
        # 简化的HTML报告模板
        html_content = f"""
<!DOCTYPE html>
<html>
<head>
    <title>安全分析报告 - {report.scan_id}</title>
    <meta charset="utf-8">
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .header {{ background: #f8f9fa; padding: 20px; border-radius: 5px; }}
        .summary {{ display: flex; justify-content: space-around; margin: 20px 0; }}
        .summary div {{ text-align: center; }}
        .findings {{ margin: 20px 0; }}
        .finding {{ background: #fff; border: 1px solid #ddd; margin: 10px 0; padding: 15px; border-radius: 5px; }}
        .high {{ border-left: 5px solid #dc3545; }}
        .warning {{ border-left: 5px solid #ffc107; }}
        .info {{ border-left: 5px solid #17a2b8; }}
        .good {{ border-left: 5px solid #28a745; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>安全分析报告</h1>
        <p><strong>扫描ID:</strong> {report.scan_id}</p>
        <p><strong>目标:</strong> {report.target}</p>
        <p><strong>时间:</strong> {report.timestamp.strftime("%Y-%m-%d %H:%M:%S")}</p>
    </div>

    <div class="summary">
        <div>
            <h3>安全分数</h3>
            <h2 style="color: {
            "#28a745"
            if report.security_score >= 80
            else "#ffc107"
            if report.security_score >= 60
            else "#dc3545"
        }">{report.security_score:.1f}</h2>
        </div>
        <div>
            <h3>发现问题</h3>
            <h2>{len(report.security_findings)}</h2>
        </div>
        <div>
            <h3>L1合规</h3>
            <h2>{report.compliance_scores.get("L1", 0):.1f}%</h2>
        </div>
        <div>
            <h3>L2合规</h3>
            <h2>{report.compliance_scores.get("L2", 0):.1f}%</h2>
        </div>
    </div>

    <h2>安全发现</h2>
    <div class="findings">
        {
            "".join(
                [
                    f'''
        <div class="finding {finding.get("severity", "info")}">
            <h4>{finding.get("rule_id", "Unknown")}: {finding.get("message", "No message")}</h4>
            <p><strong>严重程度:</strong> {finding.get("severity", "Unknown")}</p>
            <p><strong>文件:</strong> {finding.get("file_path", "N/A")}</p>
        </div>
        '''
                    for finding in report.security_findings[:20]
                ]
            )
        }
    </div>

    <h2>修复建议</h2>
    <ul>
        {
            "".join(
                [f"<li>{item}</li>" for item in report.remediation_plan.get("priority_items", [])]
            )
        }
    </ul>
</body>
</html>
        """

        if not output_path:
            output_path = f"security_report_{report.scan_id}.html"

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html_content)

        logger.info(f"HTML报告已导出到: {output_path}")
        return output_path

    def _export_markdown_report(
        self, report: SecurityAnalysisReport, output_path: str = None
    ) -> str:
        """导出Markdown格式报告"""
        md_content = f"""# 安全分析报告

## 基本信息
- **扫描ID**: {report.scan_id}
- **目标**: {report.target}
- **时间**: {report.timestamp.strftime("%Y-%m-%d %H:%M:%S")}
- **扫描时长**: {report.scan_duration:.2f}秒

## 摘要
- **安全分数**: {report.security_score:.1f}/100
- **总发现**: {len(report.security_findings)}个
- **L1合规**: {report.compliance_scores.get("L1", 0):.1f}%
- **L2合规**: {report.compliance_scores.get("L2", 0):.1f}%

## 严重程度分布
{
            chr(10).join(
                [
                    f"- **{severity}**: {count}个"
                    for severity, count in report.severity_distribution.items()
                ]
            )
        }

## 优先修复项
{chr(10).join([f"1. {item}" for item in report.remediation_plan.get("priority_items", [])])}

## 详细发现
{
            chr(10).join(
                [
                    f'''
### {finding.get("rule_id", "Unknown")}
- **消息**: {finding.get("message", "No message")}
- **严重程度**: {finding.get("severity", "Unknown")}
- **文件**: {finding.get("file_path", "N/A")}
'''
                    for finding in report.security_findings[:10]
                ]
            )
        }

## MASVS合规状态
{
            chr(10).join(
                [
                    f"- **{result.requirement_id}**: {result.status} ({result.score:.1%})"
                    for result in report.compliance_results
                    if result.status != "passed"
                ]
            )
        }
"""

        if not output_path:
            output_path = f"security_report_{report.scan_id}.md"

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(md_content)

        logger.info(f"Markdown报告已导出到: {output_path}")
        return output_path

    def get_statistics(self) -> Dict[str, Any]:
        """获取引擎统计信息"""
        return {
            "engine_stats": self.stats,
            "security_rules_stats": self.security_engine.get_statistics(),
            "masvs_requirements": {
                "total": len(self.masvs_engine.requirements),
                "by_level": {
                    level.value: len(self.masvs_engine.get_requirements_by_level(level))
                    for level in MASVSLevel
                },
                "by_category": {
                    category.value: len(self.masvs_engine.get_requirements_by_category(category))
                    for category in MASVSCategory
                },
            },
            "rule_mappings": len(self.rule_mapping),
        }


# 创建默认增强安全引擎实例
enhanced_security_engine = EnhancedSecurityEngine()

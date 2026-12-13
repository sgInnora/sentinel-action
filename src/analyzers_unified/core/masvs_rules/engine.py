"""MASVS 规则引擎 - 查询、合规检查和报告生成"""

import logging
from typing import Any, Dict, List, Optional

from .models import MASVSCategory, MASVSLevel, MASVSRequirement
from .rulebase import MASVSRulebaseMixin


logger = logging.getLogger(__name__)


class MASVSRulesEngine(MASVSRulebaseMixin):
    """MASVS规则引擎"""

    def __init__(self) -> None:
        """初始化MASVS规则引擎"""
        self.requirements: Dict[str, MASVSRequirement] = {}
        self._initialize_masvs_requirements()
        logger.debug(f"MASVS规则引擎初始化完成，加载了 {len(self.requirements)} 个要求")

    def _initialize_masvs_requirements(self) -> None:
        """初始化MASVS要求"""
        self._add_storage_requirements()
        self._add_crypto_requirements()
        self._add_auth_requirements()
        self._add_network_requirements()
        self._add_platform_requirements()
        self._add_code_requirements()
        self._add_resilience_requirements()

    def get_requirements_by_level(self, level: MASVSLevel) -> List[MASVSRequirement]:
        """获取指定级别的要求"""
        return [req for req in self.requirements.values() if level in req.level]

    def get_requirements_by_category(self, category: MASVSCategory) -> List[MASVSRequirement]:
        """获取指定类别的要求"""
        return [req for req in self.requirements.values() if req.category == category]

    def get_requirement_by_id(self, req_id: str) -> Optional[MASVSRequirement]:
        """根据ID获取要求"""
        return self.requirements.get(req_id)

    def get_applicable_rules(self, requirement_id: str) -> List[str]:
        """获取适用于特定要求的规则ID列表"""
        req = self.requirements.get(requirement_id)
        return req.verification_rules if req else []

    def generate_compliance_report(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """生成MASVS合规报告"""
        report = {
            "summary": {
                "total_requirements": len(self.requirements),
                "levels": {
                    "L1": {"total": 0, "passed": 0, "failed": 0},
                    "L2": {"total": 0, "passed": 0, "failed": 0},
                    "R": {"total": 0, "passed": 0, "failed": 0},
                },
            },
            "category_compliance": {},
            "detailed_results": [],
            "recommendations": [],
        }

        # 统计各级别要求
        for level in MASVSLevel:
            level_reqs = self.get_requirements_by_level(level)
            report["summary"]["levels"][level.value]["total"] = len(level_reqs)

        # 分析findings对应的合规情况
        violated_rules = set()
        for finding in findings:
            rule_id = finding.get("rule_id")
            if rule_id:
                violated_rules.add(rule_id)

        # 检查每个要求的合规情况
        for req_id, requirement in self.requirements.items():
            compliance_status = "passed"
            failed_rules = []

            # 检查该要求的所有验证规则
            for rule_id in requirement.verification_rules:
                if rule_id in violated_rules:
                    compliance_status = "failed"
                    failed_rules.append(rule_id)

            result = {
                "requirement_id": req_id,
                "title": requirement.title,
                "category": requirement.category.value,
                "levels": [level.value for level in requirement.level],
                "status": compliance_status,
                "failed_rules": failed_rules,
            }

            report["detailed_results"].append(result)

            # 更新统计
            for level in requirement.level:
                if compliance_status == "passed":
                    report["summary"]["levels"][level.value]["passed"] += 1
                else:
                    report["summary"]["levels"][level.value]["failed"] += 1

            # 分类统计
            category = requirement.category.value
            if category not in report["category_compliance"]:
                report["category_compliance"][category] = {"passed": 0, "failed": 0}

            if compliance_status == "passed":
                report["category_compliance"][category]["passed"] += 1
            else:
                report["category_compliance"][category]["failed"] += 1

        # 生成合规建议
        report["recommendations"] = self._generate_recommendations(report)

        return report

    def _generate_recommendations(self, report: Dict[str, Any]) -> List[Dict[str, Any]]:
        """生成合规建议"""
        recommendations = []

        # L1级别合规建议
        l1_stats = report["summary"]["levels"]["L1"]
        if l1_stats["failed"] > 0:
            recommendations.append(
                {
                    "priority": "high",
                    "level": "L1",
                    "message": f"L1级别有 {l1_stats['failed']} 个要求未满足，这些是基础安全要求，建议优先修复",
                    "impact": "不满足L1要求会导致应用存在基础安全风险",
                }
            )

        # 分类建议
        for category, stats in report["category_compliance"].items():
            if stats["failed"] > 0:
                recommendations.append(
                    {
                        "priority": "medium",
                        "category": category,
                        "message": f"{category} 类别有 {stats['failed']} 个要求未满足",
                        "impact": self._get_category_impact(category),
                    }
                )

        return recommendations

    def _get_category_impact(self, category: str) -> str:
        """获取类别影响说明"""
        impacts = {
            "storage": "数据存储安全问题可能导致敏感信息泄露",
            "crypto": "密码学实现问题可能导致数据被破解或篡改",
            "auth": "身份验证问题可能导致未授权访问",
            "network": "网络通信问题可能导致中间人攻击",
            "platform": "平台交互问题可能导致权限提升或数据泄露",
            "code": "代码质量问题可能导致应用被逆向或调试",
            "resilience": "抵御能力不足可能导致应用被破解或篡改",
        }
        return impacts.get(category, "可能影响应用的整体安全性")

    def export_requirements_markdown(self, output_path: str) -> None:
        """导出MASVS要求为Markdown格式"""
        content = ["# OWASP MASVS 2.0 完整要求列表\n"]

        for category in MASVSCategory:
            content.append(f"\n## {category.value.upper()} - {self._get_category_name(category)}\n")

            category_reqs = self.get_requirements_by_category(category)
            for req in sorted(category_reqs, key=lambda x: x.id):
                content.append(f"\n### {req.id}: {req.title}\n")
                content.append(f"\n**级别**: {', '.join([level.value for level in req.level])}\n")
                content.append(f"\n**描述**: {req.description}\n")

                if req.verification_rules:
                    content.append(f"\n**验证规则**: {', '.join(req.verification_rules)}\n")

                if req.implementation_notes:
                    content.append(f"\n**实施说明**:\n{req.implementation_notes}\n")

                if req.references:
                    content.append("\n**参考链接**:\n")
                    for ref in req.references:
                        content.append(f"- {ref}\n")

        with open(output_path, "w", encoding="utf-8") as f:
            f.writelines(content)

        logger.info(f"导出MASVS要求到 {output_path}")

    def _get_category_name(self, category: MASVSCategory) -> str:
        """获取类别中文名称"""
        names = {
            MASVSCategory.STORAGE: "数据存储和隐私",
            MASVSCategory.CRYPTO: "密码学",
            MASVSCategory.AUTH: "身份验证和会话管理",
            MASVSCategory.NETWORK: "网络通信",
            MASVSCategory.PLATFORM: "平台交互",
            MASVSCategory.CODE: "代码质量和构建设置",
            MASVSCategory.RESILIENCE: "抵御能力",
        }
        return names.get(category, category.value)

    def check_compliance(self, apk_path: str) -> Dict[str, Any]:
        """
        检查APK的MASVS合规性

        Args:
            apk_path: APK文件路径

        Returns:
            合规性检查结果
        """
        import os
        import tempfile
        import zipfile
        from datetime import datetime
        from pathlib import Path

        self.logger.info(f"开始MASVS合规性检查: {apk_path}")

        compliance_result = {
            "apk_path": apk_path,
            "check_timestamp": datetime.now().isoformat(),
            "masvs_version": "2.0",
            "compliance_summary": {
                "overall_score": 0.0,
                "level_scores": {
                    "L1": {"total": 0, "passed": 0, "score": 0.0},
                    "L2": {"total": 0, "passed": 0, "score": 0.0},
                    "R": {"total": 0, "passed": 0, "score": 0.0},
                },
                "category_scores": {},
            },
            "detailed_findings": [],
            "security_violations": [],
            "recommendations": [],
        }

        try:
            # 1. 执行基础APK分析
            findings = self._analyze_apk_for_masvs(apk_path)

            # 2. 根据发现的问题检查MASVS合规性
            compliance_report = self.generate_compliance_report(findings)

            # 3. 计算合规性分数
            compliance_result["compliance_summary"] = self._calculate_compliance_scores(
                compliance_report
            )

            # 4. 生成详细发现
            compliance_result["detailed_findings"] = self._format_detailed_findings(
                compliance_report
            )

            # 5. 识别安全违规
            compliance_result["security_violations"] = self._identify_security_violations(findings)

            # 6. 生成建议
            compliance_result["recommendations"] = compliance_report.get("recommendations", [])

            # 7. 添加统计信息
            compliance_result["statistics"] = {
                "total_requirements_checked": len(self.requirements),
                "total_security_rules_applied": len(findings),
                "critical_violations": len(
                    [
                        v
                        for v in compliance_result["security_violations"]
                        if v.get("severity") == "critical"
                    ]
                ),
                "high_violations": len(
                    [
                        v
                        for v in compliance_result["security_violations"]
                        if v.get("severity") == "high"
                    ]
                ),
                "analysis_duration": (
                    datetime.now() - datetime.fromisoformat(compliance_result["check_timestamp"])
                ).total_seconds(),
            }

            self.logger.info(
                f"MASVS合规性检查完成，总体分数: {compliance_result['compliance_summary']['overall_score']:.1f}"
            )

        except Exception as e:
            compliance_result["error"] = f"合规性检查失败: {e}"
            self.logger.error(f"MASVS合规性检查失败: {e}")

        return compliance_result

    def _analyze_apk_for_masvs(self, apk_path: str) -> List[Dict[str, Any]]:
        """
        为MASVS检查分析APK
        """
        findings = []

        try:
            # 使用集成的安全规则引擎
            from ..security_rules import SecurityRulesEngine

            security_engine = SecurityRulesEngine()

            # 扫描APK获取安全发现
            scan_results = security_engine.scan_apk(apk_path)
            if "vulnerabilities" in scan_results:
                findings.extend(scan_results["vulnerabilities"])

            # 添加APK特定的检查
            apk_specific_findings = self._perform_apk_specific_checks(apk_path)
            findings.extend(apk_specific_findings)

        except Exception as e:
            self.logger.error(f"APK分析失败: {e}")
            # 如果分析失败，创建一个表示失败的发现
            findings.append(
                {
                    "rule_id": "analysis_error",
                    "message": f"APK分析失败: {e}",
                    "severity": "high",
                    "file_path": apk_path,
                }
            )

        return findings

    def _perform_apk_specific_checks(self, apk_path: str) -> List[Dict[str, Any]]:
        """
        执行APK特定的MASVS检查
        """
        findings = []

        try:
            import zipfile

            # 检查APK结构
            with zipfile.ZipFile(apk_path, "r") as apk:
                file_list = apk.namelist()

                # 检查是否有调试信息
                if any("debug" in f.lower() for f in file_list):
                    findings.append(
                        {
                            "rule_id": "masvs_debug_info",
                            "message": "APK中包含调试信息，违反MASVS code-4要求",
                            "severity": "medium",
                            "file_path": apk_path,
                            "masvs_requirement": "code-4",
                        }
                    )

                # 检查是否有未加密的配置文件
                config_files = [
                    f
                    for f in file_list
                    if f.endswith((".xml", ".properties", ".json", ".yml", ".yaml"))
                ]
                for config_file in config_files[:5]:  # 限制检查数量
                    try:
                        content = apk.read(config_file).decode("utf-8", errors="ignore")
                        # 简单的敏感信息检查
                        if any(
                            keyword in content.lower()
                            for keyword in ["password", "secret", "key", "token"]
                        ):
                            findings.append(
                                {
                                    "rule_id": "masvs_config_exposure",
                                    "message": f"配置文件 {config_file} 可能包含敏感信息",
                                    "severity": "medium",
                                    "file_path": config_file,
                                    "masvs_requirement": "storage-14",
                                }
                            )
                    except Exception:
                        pass  # 忽略读取错误

                # 检查native libraries
                native_libs = [f for f in file_list if f.startswith("lib/") and f.endswith(".so")]
                if native_libs:
                    findings.append(
                        {
                            "rule_id": "masvs_native_libs",
                            "message": f"发现 {len(native_libs)} 个native库，建议检查是否包含调试符号",
                            "severity": "info",
                            "file_path": apk_path,
                            "masvs_requirement": "code-3",
                            "metadata": {"native_libs_count": len(native_libs)},
                        }
                    )

        except Exception as e:
            self.logger.warning(f"APK特定检查失败: {e}")

        return findings

    def _calculate_compliance_scores(self, compliance_report: Dict[str, Any]) -> Dict[str, Any]:
        """
        计算合规性分数
        """
        summary = {
            "overall_score": 0.0,
            "level_scores": {
                "L1": {"total": 0, "passed": 0, "score": 0.0},
                "L2": {"total": 0, "passed": 0, "score": 0.0},
                "R": {"total": 0, "passed": 0, "score": 0.0},
            },
            "category_scores": {},
        }

        # 从compliance_report中获取统计信息
        levels_data = compliance_report.get("summary", {}).get("levels", {})

        total_possible_score = 0
        total_achieved_score = 0

        # 计算各级别分数
        for level, data in levels_data.items():
            total = data.get("total", 0)
            passed = data.get("passed", 0)

            summary["level_scores"][level]["total"] = total
            summary["level_scores"][level]["passed"] = passed

            if total > 0:
                level_score = (passed / total) * 100
                summary["level_scores"][level]["score"] = level_score

                # 加权计算总分 (L1权重40%, L2权重35%, R权重25%)
                weight = {"L1": 0.4, "L2": 0.35, "R": 0.25}.get(level, 0.33)
                total_possible_score += weight * 100
                total_achieved_score += weight * level_score

        # 计算类别分数
        category_data = compliance_report.get("category_compliance", {})
        for category, data in category_data.items():
            total = data.get("passed", 0) + data.get("failed", 0)
            passed = data.get("passed", 0)

            if total > 0:
                category_score = (passed / total) * 100
                summary["category_scores"][category] = {
                    "total": total,
                    "passed": passed,
                    "score": category_score,
                }

        # 计算总体分数
        if total_possible_score > 0:
            summary["overall_score"] = total_achieved_score / total_possible_score * 100

        return summary

    def _format_detailed_findings(self, compliance_report: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        格式化详细发现
        """
        detailed_findings = []

        for result in compliance_report.get("detailed_results", []):
            finding = {
                "requirement_id": result.get("requirement_id"),
                "title": result.get("title"),
                "category": result.get("category"),
                "levels": result.get("levels", []),
                "compliance_status": result.get("status"),
                "failed_rules": result.get("failed_rules", []),
                "description": "",
                "recommendations": [],
            }

            # 获取要求详细信息
            requirement = self.get_requirement_by_id(result.get("requirement_id"))
            if requirement:
                finding["description"] = requirement.description
                finding["implementation_notes"] = requirement.implementation_notes
                finding["references"] = requirement.references

                # 生成具体建议
                if result.get("status") == "failed":
                    finding["recommendations"] = self._generate_specific_recommendations(
                        requirement
                    )

            detailed_findings.append(finding)

        return detailed_findings

    def _identify_security_violations(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """
        识别安全违规
        """
        violations = []

        for finding in findings:
            severity = finding.get("severity", "unknown")
            rule_id = finding.get("rule_id", "")

            # 将发现转换为安全违规
            violation = {
                "violation_id": f"masvs_{rule_id}_{hash(finding.get('message', '')) % 10000}",
                "rule_id": rule_id,
                "severity": severity,
                "title": finding.get("message", "Unknown security violation"),
                "description": finding.get("message", ""),
                "affected_file": finding.get("file_path", ""),
                "masvs_requirement": finding.get("masvs_requirement", ""),
                "cvss_score": self._estimate_cvss_score(severity),
                "remediation_effort": self._estimate_remediation_effort(rule_id),
            }

            violations.append(violation)

        return violations

    def _generate_specific_recommendations(self, requirement: MASVSRequirement) -> List[str]:
        """
        为特定要求生成建议
        """
        recommendations = []

        # 基于要求类别生成建议
        if requirement.category == MASVSCategory.STORAGE:
            recommendations.extend(
                [
                    "使用Android Keystore或iOS Keychain存储敏感数据",
                    "避免在SharedPreferences中明文存储敏感信息",
                    "实施数据加密机制",
                ]
            )
        elif requirement.category == MASVSCategory.CRYPTO:
            recommendations.extend(
                [
                    "使用AES-256-GCM等强加密算法",
                    "避免硬编码密钥，使用密钥派生函数",
                    "定期更新加密密钥",
                ]
            )
        elif requirement.category == MASVSCategory.NETWORK:
            recommendations.extend(
                ["强制使用HTTPS通信", "实施证书固定", "配置Network Security Config"]
            )
        elif requirement.category == MASVSCategory.AUTH:
            recommendations.extend(["实施强密码策略", "支持多因素认证", "使用安全的会话管理"])
        elif requirement.category == MASVSCategory.PLATFORM:
            recommendations.extend(["验证所有输入数据", "安全配置WebView", "防止UI覆盖攻击"])
        elif requirement.category == MASVSCategory.CODE:
            recommendations.extend(["移除调试代码和符号", "使用代码混淆", "实施安全的构建配置"])
        elif requirement.category == MASVSCategory.RESILIENCE:
            recommendations.extend(
                ["实施root/越狱检测", "添加调试器检测", "实施运行时应用自我保护(RASP)"]
            )

        return recommendations[:3]  # 返回前3个建议

    def _estimate_cvss_score(self, severity: str) -> float:
        """
        估算CVSS分数
        """
        severity_scores = {"critical": 9.0, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
        return severity_scores.get(severity.lower(), 3.0)

    def _estimate_remediation_effort(self, rule_id: str) -> str:
        """
        估算修复工作量
        """
        # 基于规则类型估算工作量
        if any(keyword in rule_id.lower() for keyword in ["hardcoded", "logging", "debug"]):
            return "low"
        if any(keyword in rule_id.lower() for keyword in ["ssl", "crypto", "encrypt"]):
            return "medium"
        if any(keyword in rule_id.lower() for keyword in ["root", "tamper", "obfuscat"]):
            return "high"
        return "medium"


# 创建默认MASVS规则引擎实例
masvs_engine = MASVSRulesEngine()
# 创建默认MASVS规则引擎实例
masvs_engine = MASVSRulesEngine()

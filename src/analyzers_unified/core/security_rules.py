#!/usr/bin/env python3

"""
安全规则引擎
从MobSF移植安全检测规则，实现原生集成
"""

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import yaml

from src.utils.safe_extract import ZipBombError, safe_extract_zip

from .education_system import EducationalContent, VulnerabilityEducator
from .poc_generator import EnhancedPoCGenerator, GeneratedPoC


@dataclass
class SecurityRule:
    """安全规则数据结构"""

    id: str
    message: str
    type: str
    pattern: Union[str, List[str], Dict[str, List[str]]]
    severity: str
    input_case: str
    metadata: Dict[str, Any]


class SecurityRulesEngine:
    """安全规则引擎 - 从MobSF移植"""

    def __init__(self, rules_path: Optional[str] = None, enable_education: bool = True) -> None:
        """初始化安全规则引擎"""
        self.logger = logging.getLogger(__name__)
        self.rules: List[SecurityRule] = []

        # 默认规则路径
        if not rules_path:
            rules_path = Path(__file__).parent / "rules" / "android_rules.yaml"

        self.rules_path = Path(rules_path)
        self._load_rules()

        # 初始化教育系统
        self.enable_education = enable_education
        if enable_education:
            try:
                self.educator = VulnerabilityEducator()
                self.poc_generator = EnhancedPoCGenerator()
                self.logger.debug("QARK风格教育系统已启用")
            except Exception as e:
                self.logger.warning(f"教育系统初始化失败: {e}, 将使用基础模式")
                self.enable_education = False

    def _load_rules(self) -> None:
        """加载安全规则"""
        try:
            if self.rules_path.exists():
                self._load_from_file()
            else:
                self.logger.debug(f"Rules file not found: {self.rules_path}, using embedded rules")
                self._load_embedded_rules()

        except Exception as e:
            self.logger.error(f"Failed to load security rules: {e}")
            self._load_embedded_rules()

    def _load_from_file(self) -> None:
        """从文件加载规则"""
        with open(self.rules_path, encoding="utf-8") as f:
            rules_data = yaml.safe_load(f)

        for rule_data in rules_data:
            rule = SecurityRule(
                id=rule_data["id"],
                message=rule_data["message"],
                type=rule_data["type"],
                pattern=rule_data["pattern"],
                severity=rule_data["severity"],
                input_case=rule_data["input_case"],
                metadata=rule_data.get("metadata", {}),
            )
            self.rules.append(rule)

        self.logger.debug(f"Loaded {len(self.rules)} security rules from {self.rules_path}")

    def _load_embedded_rules(self) -> None:
        """加载内嵌的核心安全规则"""
        embedded_rules = [
            {
                "id": "android_insecure_ssl",
                "message": "Insecure Implementation of SSL. Trusting all certificates or accepting self signed certificates is a critical Security Hole.",
                "type": "RegexAnd",
                "pattern": [
                    "javax\\.net\\.ssl",
                    "TrustAllSSLSocket-Factory|AllTrustSSLSocketFactory|NonValidatingSSLSocketFactory|net\\.SSLCertificateSocketFactory|ALLOW_ALL_HOSTNAME_VERIFIER|\\.setDefaultHostnameVerifier\\(|NullHostnameVerifier\\(",
                ],
                "severity": "high",
                "input_case": "exact",
                "metadata": {
                    "cvss": 7.4,
                    "cwe": "cwe-295",
                    "owasp-mobile": "m3",
                    "masvs": "network-3",
                },
            },
            {
                "id": "android_webview_ignore_ssl",
                "message": "Insecure WebView Implementation. WebView ignores SSL Certificate errors and accept any SSL Certificate.",
                "type": "RegexAnd",
                "pattern": ["onReceivedSslError\\(WebView", "\\.proceed\\(\\);"],
                "severity": "high",
                "input_case": "exact",
                "metadata": {
                    "cvss": 7.4,
                    "cwe": "cwe-295",
                    "owasp-mobile": "m3",
                    "masvs": "network-3",
                },
            },
            {
                "id": "android_weak_hash",
                "message": "Weak Hash algorithm used",
                "type": "RegexOr",
                "pattern": ["\\.getInstance\\(.{0,48}md4", "\\.getInstance\\(.{0,48}MD4"],
                "severity": "high",
                "input_case": "exact",
                "metadata": {
                    "cvss": 7.4,
                    "cwe": "cwe-327",
                    "masvs": "crypto-4",
                    "owasp-mobile": "m5",
                },
            },
            {
                "id": "android_world_writable",
                "message": "The file or SharedPreference is World Writable. Any App can write to the file",
                "type": "RegexOr",
                "pattern": [
                    "MODE_WORLD_WRITABLE",
                    "\\.getSharedPreferences\\(.{0,50}?2\\)",
                    'openFileOutput\\(\\s*".{1,48}"\\s*,\\s*2\\s*\\)',
                ],
                "severity": "high",
                "input_case": "exact",
                "metadata": {
                    "cvss": 6,
                    "cwe": "cwe-276",
                    "owasp-mobile": "m2",
                    "masvs": "storage-2",
                },
            },
            {
                "id": "android_logging",
                "message": "The App logs information. Sensitive information should never be logged.",
                "type": "Regex",
                "pattern": "Log\\.(v|d|i|w|e|f|s)|System\\.out\\.print|System\\.err\\.print",
                "severity": "info",
                "input_case": "exact",
                "metadata": {
                    "cvss": 7.5,
                    "cwe": "cwe-532",
                    "owasp-mobile": "",
                    "masvs": "storage-3",
                },
            },
            {
                "id": "android_hardcoded",
                "message": "Files may contain hardcoded sensitive information like usernames, passwords, keys etc.",
                "type": "Regex",
                "pattern": r"(password\s*=\s*[\'|\"].{1,100}[\'|\"]\s{0,5})|(pass\s*=\s*[\'|\"].{1,100}[\'|\"]\s{0,5})|(username\s*=\s*[\'|\"].{1,100}[\'|\"]\s{0,5})|(secret\s*=\s*[\'|\"].{1,100}[\'|\"]\s{0,5})|(key\s*=\s*[\'|\"].{1,100}[\'|\"]\s{0,5})",
                "severity": "warning",
                "input_case": "lower",
                "metadata": {
                    "cvss": 7.4,
                    "cwe": "cwe-312",
                    "masvs": "storage-14",
                    "owasp-mobile": "m9",
                },
            },
        ]

        for rule_data in embedded_rules:
            rule = SecurityRule(
                id=rule_data["id"],
                message=rule_data["message"],
                type=rule_data["type"],
                pattern=rule_data["pattern"],
                severity=rule_data["severity"],
                input_case=rule_data["input_case"],
                metadata=rule_data.get("metadata", {}),
            )
            self.rules.append(rule)

        self.logger.debug(f"Loaded {len(self.rules)} embedded security rules")

    def scan_code(self, code_content: str, file_path: str = "") -> List[Dict[str, Any]]:
        """扫描代码内容"""
        findings = []

        for rule in self.rules:
            matches = self._apply_rule(rule, code_content)
            if matches:
                for match in matches:
                    finding = {
                        "rule_id": rule.id,
                        "message": rule.message,
                        "severity": rule.severity,
                        "file_path": file_path,
                        "match": match,
                        "metadata": rule.metadata,
                    }
                    findings.append(finding)

        return findings

    def scan_files(self, file_paths: List[str]) -> Dict[str, List[Dict[str, Any]]]:
        """扫描多个文件"""
        results = {}

        for file_path in file_paths:
            try:
                with open(file_path, encoding="utf-8", errors="ignore") as f:
                    content = f.read()

                findings = self.scan_code(content, file_path)
                if findings:
                    results[file_path] = findings

            except Exception as e:
                self.logger.error(f"Failed to scan file {file_path}: {e}")

        return results

    def generate_educational_report(
        self,
        findings: List[Dict[str, Any]],
        include_poc: bool = True,
        output_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        生成QARK风格的教育性安全报告

        Args:
            findings: 安全发现列表
            include_poc: 是否包含PoC代码
            output_dir: PoC输出目录

        Returns:
            包含教育内容的完整报告
        """
        if not self.enable_education:
            self.logger.warning("教育系统未启用，返回基础报告")
            return {"findings": findings, "educational_content": None}

        educational_report = {
            "summary": {
                "total_findings": len(findings),
                "severity_distribution": self._calculate_severity_distribution(findings),
                "affected_rules": list(set(f.get("rule_id") for f in findings)),
                "education_enabled": True,
            },
            "enhanced_findings": [],
            "learning_resources": {},
            "poc_generated": 0,
            "remediation_summary": {},
        }

        # 为每个发现生成教育内容
        for finding in findings:
            rule_id = finding.get("rule_id")
            if not rule_id:
                continue

            enhanced_finding = finding.copy()

            # 添加教育内容
            educational_content = self.educator.get_educational_content(rule_id)
            if educational_content:
                enhanced_finding["educational_content"] = {
                    "title": educational_content.title,
                    "description": educational_content.description,
                    "technical_explanation": educational_content.technical_explanation,
                    "attack_vectors": educational_content.attack_vectors,
                    "impact_assessment": educational_content.impact_assessment,
                    "fix_suggestions": educational_content.fix_suggestions,
                    "best_practices": educational_content.best_practices,
                    "authority_references": educational_content.authority_references,
                    "severity_explanation": educational_content.severity_explanation,
                    "compliance_mappings": educational_content.compliance_mappings,
                }

                # 收集学习资源
                if rule_id not in educational_report["learning_resources"]:
                    educational_report["learning_resources"][rule_id] = {
                        "title": educational_content.title,
                        "references": educational_content.authority_references,
                        "severity": finding.get("severity", "unknown"),
                    }

            # 生成PoC（如果启用）
            if include_poc:
                try:
                    poc = self.poc_generator.generate_poc(rule_id, finding)
                    if poc:
                        enhanced_finding["poc_available"] = True
                        enhanced_finding["poc_metadata"] = {
                            "poc_id": poc.metadata.poc_id,
                            "title": poc.metadata.title,
                            "attack_type": poc.metadata.attack_type,
                            "severity": poc.metadata.severity,
                            "code_samples_count": len(poc.code_samples),
                            "test_scenarios_count": len(poc.test_scenarios),
                        }

                        # 导出PoC（如果指定了输出目录）
                        if output_dir:
                            poc_dir = Path(output_dir) / "pocs" / rule_id
                            exported_files = self.poc_generator.export_poc(poc, str(poc_dir))
                            enhanced_finding["poc_files"] = exported_files

                        educational_report["poc_generated"] += 1
                    else:
                        enhanced_finding["poc_available"] = False
                except Exception as e:
                    self.logger.error(f"PoC生成失败 for {rule_id}: {e}")
                    enhanced_finding["poc_available"] = False

            educational_report["enhanced_findings"].append(enhanced_finding)

        # 生成修复摘要
        educational_report["remediation_summary"] = self._generate_remediation_summary(findings)

        self.logger.info(
            f"教育性报告生成完成: {len(findings)} 个发现, {educational_report['poc_generated']} 个PoC"
        )
        return educational_report

    def get_educational_content(self, rule_id: str) -> Optional[EducationalContent]:
        """获取指定规则的教育内容"""
        if not self.enable_education:
            return None
        return self.educator.get_educational_content(rule_id)

    def generate_poc(self, rule_id: str, finding_details: Dict[str, Any]) -> Optional[GeneratedPoC]:
        """为指定规则生成PoC"""
        if not self.enable_education:
            return None
        return self.poc_generator.generate_poc(rule_id, finding_details)

    def export_educational_database(self, output_path: str) -> bool:
        """导出教育数据库"""
        if not self.enable_education:
            self.logger.warning("教育系统未启用")
            return False

        try:
            self.educator.export_education_database(output_path)
            return True
        except Exception as e:
            self.logger.error(f"导出教育数据库失败: {e}")
            return False

    def _calculate_severity_distribution(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        """计算严重级别分布"""
        distribution = {}
        for finding in findings:
            severity = finding.get("severity", "unknown")
            distribution[severity] = distribution.get(severity, 0) + 1
        return distribution

    def _generate_remediation_summary(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """生成修复摘要"""
        summary = {
            "priority_actions": [],
            "recommended_tools": set(),
            "compliance_requirements": set(),
            "estimated_effort": "medium",
        }

        high_severity_count = 0
        critical_rules = []

        for finding in findings:
            rule_id = finding.get("rule_id")
            severity = finding.get("severity", "unknown")

            if severity in ["high", "critical"]:
                high_severity_count += 1
                critical_rules.append(rule_id)

        # 生成优先级行动建议
        if high_severity_count > 0:
            summary["priority_actions"].append(f"立即修复 {high_severity_count} 个高危漏洞")

        if "android_insecure_ssl" in critical_rules:
            summary["priority_actions"].append("修复SSL证书验证绕过漏洞")
            summary["recommended_tools"].add("Network Security Configuration")

        if "android_webview_ignore_ssl" in critical_rules:
            summary["priority_actions"].append("修复WebView SSL错误处理")
            summary["recommended_tools"].add("WebViewClient配置")

        # 估算修复工作量
        if high_severity_count > 5:
            summary["estimated_effort"] = "high"
        elif high_severity_count > 2:
            summary["estimated_effort"] = "medium"
        else:
            summary["estimated_effort"] = "low"

        # 转换set为list以便JSON序列化
        summary["recommended_tools"] = list(summary["recommended_tools"])
        summary["compliance_requirements"] = list(summary["compliance_requirements"])

        return summary

    def _apply_rule(self, rule: SecurityRule, content: str) -> List[str]:
        """应用单个规则"""
        # 根据规则的input_case调整内容
        if rule.input_case == "lower":
            content = content.lower()
        elif rule.input_case == "upper":
            content = content.upper()
        # 'exact' 保持原样

        matches = []

        try:
            if rule.type == "Regex":
                matches = self._apply_regex(rule.pattern, content)
            elif rule.type == "RegexOr":
                matches = self._apply_regex_or(rule.pattern, content)
            elif rule.type == "RegexAnd":
                matches = self._apply_regex_and(rule.pattern, content)
            elif rule.type == "RegexAndOr":
                matches = self._apply_regex_and_or(rule.pattern, content)

        except Exception as e:
            self.logger.error(f"Error applying rule {rule.id}: {e}")

        return matches

    def _apply_regex(self, pattern: str, content: str) -> List[str]:
        """应用单个正则表达式"""
        try:
            matches = re.findall(pattern, content, re.MULTILINE | re.DOTALL)
            # 将匹配结果转换为字符串列表
            result = []
            for match in matches:
                if isinstance(match, tuple):
                    # 如果是元组，取第一个非空的分组
                    for group in match:
                        if group:
                            result.append(group)
                            break
                else:
                    result.append(str(match))
            return result
        except re.error as e:
            self.logger.error(f"Regex error: {e}")
            return []

    def _apply_regex_or(self, patterns: List[str], content: str) -> List[str]:
        """应用OR组合的正则表达式"""
        all_matches = []
        for pattern in patterns:
            matches = self._apply_regex(pattern, content)
            all_matches.extend(matches)
        return all_matches

    def _apply_regex_and(self, patterns: List[str], content: str) -> List[str]:
        """应用AND组合的正则表达式"""
        # 所有模式都必须匹配
        for pattern in patterns:
            if not re.search(pattern, content, re.MULTILINE | re.DOTALL):
                return []

        # 返回第一个模式的匹配结果
        return self._apply_regex(patterns[0], content)

    def _apply_regex_and_or(self, pattern_groups: Dict[str, List[str]], content: str) -> List[str]:
        """应用AND+OR组合的正则表达式"""
        # 这种类型通常有两个组：第一个必须匹配，第二个是OR组合
        if isinstance(pattern_groups, list) and len(pattern_groups) == 2:
            first_patterns = (
                pattern_groups[0] if isinstance(pattern_groups[0], list) else [pattern_groups[0]]
            )
            second_patterns = (
                pattern_groups[1] if isinstance(pattern_groups[1], list) else [pattern_groups[1]]
            )

            # 第一组必须匹配
            first_match = False
            for pattern in first_patterns:
                if re.search(pattern, content, re.MULTILINE | re.DOTALL):
                    first_match = True
                    break

            if not first_match:
                return []

            # 第二组OR匹配
            for pattern in second_patterns:
                matches = self._apply_regex(pattern, content)
                if matches:
                    return matches

        return []

    def get_rules_by_severity(self, severity: str) -> List[SecurityRule]:
        """根据严重程度获取规则"""
        return [rule for rule in self.rules if rule.severity == severity]

    def get_rule_by_id(self, rule_id: str) -> Optional[SecurityRule]:
        """根据ID获取规则"""
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        return None

    def get_statistics(self) -> Dict[str, Any]:
        """获取规则统计信息"""
        severity_counts = {}
        type_counts = {}

        for rule in self.rules:
            severity_counts[rule.severity] = severity_counts.get(rule.severity, 0) + 1
            type_counts[rule.type] = type_counts.get(rule.type, 0) + 1

        return {
            "total_rules": len(self.rules),
            "severity_distribution": severity_counts,
            "type_distribution": type_counts,
        }

    def export_rules(self, output_path: str) -> None:
        """导出规则到文件"""
        rules_data = []
        for rule in self.rules:
            rule_dict = {
                "id": rule.id,
                "message": rule.message,
                "type": rule.type,
                "pattern": rule.pattern,
                "severity": rule.severity,
                "input_case": rule.input_case,
                "metadata": rule.metadata,
            }
            rules_data.append(rule_dict)

        with open(output_path, "w", encoding="utf-8") as f:
            yaml.dump(rules_data, f, default_flow_style=False, allow_unicode=True)

        self.logger.info(f"Exported {len(rules_data)} rules to {output_path}")

    def scan_apk(self, apk_path: str) -> Dict[str, Any]:
        """
        扫描APK文件的安全问题

        Args:
            apk_path: APK文件路径

        Returns:
            安全扫描结果
        """
        import os
        import tempfile
        import zipfile
        from datetime import datetime
        from pathlib import Path

        self.logger.info(f"开始扫描APK: {apk_path}")

        scan_results = {
            "apk_path": apk_path,
            "scan_timestamp": str(datetime.now()),
            "vulnerabilities": [],
            "file_scan_results": {},
            "summary": {
                "total_files_scanned": 0,
                "total_vulnerabilities": 0,
                "severity_distribution": {},
                "affected_files": [],
            },
        }

        try:
            # 创建临时目录解压APK
            with tempfile.TemporaryDirectory() as temp_dir:
                temp_path = Path(temp_dir)

                # 解压APK文件
                # c192: 超大 APK（如 dingtalk 23133 files）——上限提高到
                # 50000（zip bomb 防护保留：总大小 2GB + 压缩比 100:1），
                # 超限时韧性截断而非中止（与 safe_extract 韧性语义一致）
                safe_extract_zip(
                    str(apk_path), str(temp_path), max_file_count=50000, skip_unsafe=True
                )

                # 收集所有可扫描文件
                scannable_files = []
                for ext in [".java", ".kt", ".xml", ".js", ".json", ".properties", ".yml", ".yaml"]:
                    scannable_files.extend(temp_path.rglob(f"*{ext}"))

                # 特别包含AndroidManifest.xml
                manifest_file = temp_path / "AndroidManifest.xml"
                if manifest_file.exists():
                    scannable_files.append(manifest_file)

                # 扫描smali文件
                scannable_files.extend(temp_path.rglob("*.smali"))

                scan_results["summary"]["total_files_scanned"] = len(scannable_files)

                # 扫描每个文件
                for file_path in scannable_files:
                    try:
                        with open(file_path, encoding="utf-8", errors="ignore") as f:
                            content = f.read()

                        # 使用现有的scan_code方法
                        findings = self.scan_code(content, str(file_path.relative_to(temp_path)))

                        if findings:
                            relative_path = str(file_path.relative_to(temp_path))
                            scan_results["file_scan_results"][relative_path] = findings
                            scan_results["vulnerabilities"].extend(findings)
                            scan_results["summary"]["affected_files"].append(relative_path)

                    except Exception as e:
                        self.logger.warning(f"扫描文件 {file_path} 时出错: {e}")

                # 统计严重程度分布
                severity_counts = {}
                for vuln in scan_results["vulnerabilities"]:
                    severity = vuln.get("severity", "unknown")
                    severity_counts[severity] = severity_counts.get(severity, 0) + 1

                scan_results["summary"]["total_vulnerabilities"] = len(
                    scan_results["vulnerabilities"]
                )
                scan_results["summary"]["severity_distribution"] = severity_counts

                # 生成教育性报告（如果启用）
                if self.enable_education and scan_results["vulnerabilities"]:
                    try:
                        educational_report = self.generate_educational_report(
                            scan_results["vulnerabilities"], include_poc=True
                        )
                        scan_results["educational_insights"] = educational_report
                    except Exception as e:
                        self.logger.warning(f"生成教育报告时出错: {e}")

                self.logger.info(
                    f"APK扫描完成: 发现 {len(scan_results['vulnerabilities'])} 个安全问题"
                )

        except Exception as e:
            scan_results["error"] = f"APK扫描失败: {e}"
            self.logger.error(f"APK扫描失败: {e}")

        return scan_results


# 创建默认规则引擎实例
default_rules_engine = SecurityRulesEngine()

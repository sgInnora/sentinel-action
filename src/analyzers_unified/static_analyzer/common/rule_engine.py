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

    def __init__(self, rules_path: Optional[str] = None) -> None:
        """初始化安全规则引擎"""
        self.logger = logging.getLogger(__name__)
        self.rules: List[SecurityRule] = []

        # 默认规则路径
        if not rules_path:
            rules_path = Path(__file__).parent / "rules" / "android_rules.yaml"

        self.rules_path = Path(rules_path)
        self._load_rules()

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


# 创建默认规则引擎实例
default_rules_engine = SecurityRulesEngine()

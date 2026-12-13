#!/usr/bin/env python3

"""
深度链接分析器 - MobSF 2024新特性
分析深度链接安全问题和潜在漏洞
"""

import logging
import re
import zipfile
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse
from xml.etree import ElementTree as ET


logger = logging.getLogger(__name__)


class DeepLinkAnalyzer:
    """深度链接安全分析器"""

    def __init__(self) -> None:
        """初始化分析器"""
        self.manifest_data = None
        self.deeplinks = []
        self.vulnerabilities = []

        # 敏感参数模式
        self.sensitive_params = [
            "password",
            "pwd",
            "pass",
            "token",
            "key",
            "secret",
            "api_key",
            "apikey",
            "access_token",
            "auth_token",
            "session",
            "sid",
            "ssn",
            "credit_card",
            "cc_number",
            "account",
            "user_id",
            "userid",
            "email",
            "phone",
            "otp",
            "verification_code",
            "reset_token",
        ]

        # 危险scheme模式
        self.dangerous_schemes = [
            "file://",
            "content://",
            "android_asset://",
            "data:",
            "javascript:",
            "about:",
            "chrome:",
        ]

        # 可疑host模式
        self.suspicious_hosts = [
            r".*\.bit$",  # Namecoin domains
            r".*\.onion$",  # Tor hidden services
            r"\d+\.\d+\.\d+\.\d+",  # IP addresses
            r"localhost",
            r"127\.0\.0\.1",
            r"0\.0\.0\.0",
        ]

        # 深度链接漏洞类型
        self.vulnerability_patterns = {
            "insecure_data_handling": {
                "description": "Sensitive data passed through deep links",
                "severity": "HIGH",
                "cwe": "CWE-200",
            },
            "url_validation_bypass": {
                "description": "Insufficient URL validation",
                "severity": "MEDIUM",
                "cwe": "CWE-20",
            },
            "path_traversal": {
                "description": "Path traversal vulnerability in deep links",
                "severity": "HIGH",
                "cwe": "CWE-22",
            },
            "open_redirect": {
                "description": "Open redirect vulnerability",
                "severity": "MEDIUM",
                "cwe": "CWE-601",
            },
            "scheme_hijacking": {
                "description": "Custom scheme hijacking vulnerability",
                "severity": "HIGH",
                "cwe": "CWE-346",
            },
        }

    def analyze_deeplink_security(
        self, manifest_xml: str, apk_path: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        分析深度链接安全

        Args:
            manifest_xml: AndroidManifest.xml内容
            apk_path: APK文件路径（可选，用于代码分析）

        Returns:
            深度链接安全分析结果
        """
        results = {
            "deeplinks_found": [],
            "vulnerabilities": [],
            "security_score": 0,
            "risk_assessment": {},
            "recommendations": [],
            "statistics": {},
        }

        try:
            root = ET.fromstring(manifest_xml)
            self.manifest_data = root

            # 提取深度链接配置
            deeplinks = self._extract_deeplinks(root)
            results["deeplinks_found"] = deeplinks

            # 安全分析
            vulnerabilities = []

            # 分析每个深度链接
            for deeplink in deeplinks:
                link_vulns = self._analyze_single_deeplink(deeplink)
                vulnerabilities.extend(link_vulns)

            # 分析全局深度链接配置
            global_vulns = self._analyze_global_deeplink_config(deeplinks)
            vulnerabilities.extend(global_vulns)

            # 如果有APK文件，进行代码分析
            if apk_path:
                code_vulns = self._analyze_deeplink_code(apk_path, deeplinks)
                vulnerabilities.extend(code_vulns)

            results["vulnerabilities"] = vulnerabilities
            results["security_score"] = self._calculate_security_score(deeplinks, vulnerabilities)
            results["risk_assessment"] = self._assess_deeplink_risks(deeplinks, vulnerabilities)
            results["recommendations"] = self._generate_recommendations(vulnerabilities)
            results["statistics"] = self._generate_statistics(deeplinks, vulnerabilities)

        except ET.ParseError as e:
            logger.error(f"解析AndroidManifest.xml失败: {e}")
            results["error"] = str(e)
        except Exception as e:
            logger.error(f"深度链接安全分析失败: {e}")
            results["error"] = str(e)

        return results

    def _extract_deeplinks(self, root: ET.Element) -> List[Dict[str, Any]]:
        """提取深度链接配置"""
        deeplinks = []

        # 查找所有activity
        activities = root.findall(".//activity")

        for activity in activities:
            activity_name = activity.get(
                "{http://schemas.android.com/apk/res/android}name", "Unknown"
            )
            exported = activity.get("{http://schemas.android.com/apk/res/android}exported", "false")

            # 查找intent-filter
            intent_filters = activity.findall("intent-filter")

            for intent_filter in intent_filters:
                # 检查是否有VIEW action（深度链接的标志）
                actions = intent_filter.findall("action")
                has_view_action = any(
                    action.get("{http://schemas.android.com/apk/res/android}name")
                    == "android.intent.action.VIEW"
                    for action in actions
                )

                if has_view_action:
                    # 提取data元素
                    data_elements = intent_filter.findall("data")
                    categories = intent_filter.findall("category")

                    for data in data_elements:
                        deeplink = {
                            "activity": activity_name,
                            "exported": exported,
                            "scheme": data.get(
                                "{http://schemas.android.com/apk/res/android}scheme"
                            ),
                            "host": data.get("{http://schemas.android.com/apk/res/android}host"),
                            "port": data.get("{http://schemas.android.com/apk/res/android}port"),
                            "path": data.get("{http://schemas.android.com/apk/res/android}path"),
                            "pathPrefix": data.get(
                                "{http://schemas.android.com/apk/res/android}pathPrefix"
                            ),
                            "pathPattern": data.get(
                                "{http://schemas.android.com/apk/res/android}pathPattern"
                            ),
                            "mimeType": data.get(
                                "{http://schemas.android.com/apk/res/android}mimeType"
                            ),
                            "categories": [
                                cat.get("{http://schemas.android.com/apk/res/android}name")
                                for cat in categories
                            ],
                            "actions": [
                                action.get("{http://schemas.android.com/apk/res/android}name")
                                for action in actions
                            ],
                        }

                        # 构建完整URL模式
                        deeplink["url_pattern"] = self._construct_url_pattern(deeplink)
                        deeplinks.append(deeplink)

        return deeplinks

    def _construct_url_pattern(self, deeplink: Dict[str, Any]) -> str:
        """构建URL模式字符串"""
        scheme = deeplink.get("scheme") or ""
        host = deeplink.get("host") or ""
        port = deeplink.get("port") or ""
        path = (
            deeplink.get("path", "")
            or deeplink.get("pathPrefix", "")
            or deeplink.get("pathPattern", "")
        )

        url_pattern = f"{scheme}://"
        if host:
            url_pattern += host
        if port:
            url_pattern += f":{port}"
        if path:
            url_pattern += path

        return url_pattern if url_pattern != "://" else "N/A"

    def _analyze_single_deeplink(self, deeplink: Dict[str, Any]) -> List[Dict[str, Any]]:
        """分析单个深度链接的安全问题"""
        vulnerabilities = []

        # 检查危险scheme
        scheme = deeplink.get("scheme") or ""
        if any(dangerous in scheme for dangerous in self.dangerous_schemes):
            vulnerabilities.append(
                {
                    "type": "dangerous_scheme",
                    "severity": "HIGH",
                    "description": f"Dangerous scheme detected: {scheme}",
                    "activity": deeplink["activity"],
                    "url_pattern": deeplink["url_pattern"],
                    "cwe": "CWE-346",
                }
            )

        # 检查可疑host
        host = deeplink.get("host") or ""
        if host:
            for pattern in self.suspicious_hosts:
                if re.match(pattern, host):
                    vulnerabilities.append(
                        {
                            "type": "suspicious_host",
                            "severity": "MEDIUM",
                            "description": f"Suspicious host pattern: {host}",
                            "activity": deeplink["activity"],
                            "url_pattern": deeplink["url_pattern"],
                            "cwe": "CWE-20",
                        }
                    )
                    break

        # 检查路径遍历模式
        path_elements = [
            deeplink.get("path"),
            deeplink.get("pathPrefix"),
            deeplink.get("pathPattern"),
        ]
        for path_element in path_elements:
            if path_element and (".." in path_element or "/./" in path_element):
                vulnerabilities.append(
                    {
                        "type": "path_traversal_pattern",
                        "severity": "HIGH",
                        "description": f"Path traversal pattern detected: {path_element}",
                        "activity": deeplink["activity"],
                        "url_pattern": deeplink["url_pattern"],
                        "cwe": "CWE-22",
                    }
                )

        # 检查过于宽泛的模式
        if self._is_overly_permissive(deeplink):
            vulnerabilities.append(
                {
                    "type": "overly_permissive_pattern",
                    "severity": "MEDIUM",
                    "description": "Overly permissive deep link pattern",
                    "activity": deeplink["activity"],
                    "url_pattern": deeplink["url_pattern"],
                    "cwe": "CWE-20",
                }
            )

        # 检查exported状态
        if deeplink.get("exported") == "true":
            vulnerabilities.append(
                {
                    "type": "exported_deeplink_activity",
                    "severity": "MEDIUM",
                    "description": "Deep link activity is exported",
                    "activity": deeplink["activity"],
                    "url_pattern": deeplink["url_pattern"],
                    "cwe": "CWE-284",
                }
            )

        return vulnerabilities

    def _analyze_global_deeplink_config(
        self, deeplinks: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """分析全局深度链接配置问题"""
        vulnerabilities = []

        if not deeplinks:
            return vulnerabilities

        # 检查重复的scheme
        schemes = [dl.get("scheme") for dl in deeplinks if dl.get("scheme")]
        scheme_counts = {}
        for scheme in schemes:
            scheme_counts[scheme] = scheme_counts.get(scheme, 0) + 1

        for scheme, count in scheme_counts.items():
            if count > 3:  # 过多相同scheme
                vulnerabilities.append(
                    {
                        "type": "scheme_overuse",
                        "severity": "LOW",
                        "description": f'Scheme "{scheme}" is used {count} times',
                        "details": "Multiple activities using same scheme may cause conflicts",
                        "cwe": "CWE-436",
                    }
                )

        # 检查缺少host验证的深度链接
        no_host_links = [dl for dl in deeplinks if not dl.get("host")]
        if len(no_host_links) > len(deeplinks) * 0.5:  # 超过50%没有host
            vulnerabilities.append(
                {
                    "type": "missing_host_validation",
                    "severity": "MEDIUM",
                    "description": "Many deep links lack host validation",
                    "details": f"{len(no_host_links)} out of {len(deeplinks)} deep links have no host specified",
                    "cwe": "CWE-20",
                }
            )

        return vulnerabilities

    def _analyze_deeplink_code(
        self, apk_path: str, deeplinks: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """分析深度链接处理代码"""
        vulnerabilities = []

        try:
            with zipfile.ZipFile(apk_path, "r") as apk:
                # 查找Activity的smali文件
                activities = set(dl["activity"] for dl in deeplinks)

                for activity in activities:
                    activity_smali = self._find_activity_smali(apk, activity)
                    if activity_smali:
                        code_vulns = self._analyze_activity_code(apk, activity_smali, activity)
                        vulnerabilities.extend(code_vulns)

        except Exception as e:
            logger.warning(f"深度链接代码分析失败: {e}")

        return vulnerabilities

    def _find_activity_smali(self, apk: zipfile.ZipFile, activity_name: str) -> Optional[str]:
        """查找Activity对应的smali文件"""
        # 将Activity名称转换为smali文件路径
        if activity_name.startswith("."):
            # 相对路径，需要包名
            return None

        smali_path = activity_name.replace(".", "/") + ".smali"

        # 查找所有可能的smali文件
        smali_files = [name for name in apk.namelist() if name.endswith(smali_path)]

        return smali_files[0] if smali_files else None

    def _analyze_activity_code(
        self, apk: zipfile.ZipFile, smali_file: str, activity_name: str
    ) -> List[Dict[str, Any]]:
        """分析Activity代码中的安全问题"""
        vulnerabilities = []

        try:
            content = apk.read(smali_file).decode("utf-8", errors="ignore")

            # 检查Intent数据处理
            if self._has_unsafe_intent_handling(content):
                vulnerabilities.append(
                    {
                        "type": "unsafe_intent_handling",
                        "severity": "HIGH",
                        "description": "Unsafe intent data handling detected",
                        "activity": activity_name,
                        "file": smali_file,
                        "cwe": "CWE-20",
                    }
                )

            # 检查敏感数据处理
            if self._has_sensitive_data_exposure(content):
                vulnerabilities.append(
                    {
                        "type": "sensitive_data_in_deeplink",
                        "severity": "HIGH",
                        "description": "Sensitive data handling in deep link activity",
                        "activity": activity_name,
                        "file": smali_file,
                        "cwe": "CWE-200",
                    }
                )

            # 检查URL验证
            if not self._has_url_validation(content):
                vulnerabilities.append(
                    {
                        "type": "missing_url_validation",
                        "severity": "MEDIUM",
                        "description": "Missing URL validation in deep link handler",
                        "activity": activity_name,
                        "file": smali_file,
                        "cwe": "CWE-20",
                    }
                )

        except Exception as e:
            logger.debug(f"分析Activity代码失败 {smali_file}: {e}")

        return vulnerabilities

    def _has_unsafe_intent_handling(self, content: str) -> bool:
        """检查是否有不安全的Intent处理"""
        unsafe_patterns = [
            r"getStringExtra.*(?:" + "|".join(self.sensitive_params) + ")",
            r"getData.*toString",
            r"getQueryParameter.*(?:" + "|".join(self.sensitive_params) + ")",
        ]

        for pattern in unsafe_patterns:
            if re.search(pattern, content, re.IGNORECASE):
                return True

        return False

    def _has_sensitive_data_exposure(self, content: str) -> bool:
        """检查是否有敏感数据暴露"""
        sensitive_patterns = [
            r"Log\..*(?:" + "|".join(self.sensitive_params) + ")",
            r"System\.out\.print.*(?:" + "|".join(self.sensitive_params) + ")",
            r"SharedPreferences.*put.*(?:" + "|".join(self.sensitive_params) + ")",
        ]

        for pattern in sensitive_patterns:
            if re.search(pattern, content, re.IGNORECASE):
                return True

        return False

    def _has_url_validation(self, content: str) -> bool:
        """检查是否有URL验证"""
        validation_patterns = [
            r"Uri\.parse",
            r"URL\(",
            r"startsWith.*http",
            r"matches.*http",
            r"Pattern\.compile",
            r"URLUtil\.isValidUrl",
        ]

        for pattern in validation_patterns:
            if re.search(pattern, content, re.IGNORECASE):
                return True

        return False

    def _is_overly_permissive(self, deeplink: Dict[str, Any]) -> bool:
        """检查深度链接是否过于宽松"""
        # 没有host且没有路径限制
        if not deeplink.get("host") and not deeplink.get("path") and not deeplink.get("pathPrefix"):
            return True

        # 使用通配符过多
        pattern = deeplink.get("pathPattern", "")
        if pattern and pattern.count("*") > 2:
            return True

        return False

    def _calculate_security_score(
        self, deeplinks: List[Dict[str, Any]], vulnerabilities: List[Dict[str, Any]]
    ) -> int:
        """计算深度链接安全评分"""
        if not deeplinks:
            return 100  # 没有深度链接，安全评分满分

        base_score = 100
        severity_penalties = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}

        for vuln in vulnerabilities:
            severity = vuln.get("severity", "LOW")
            base_score -= severity_penalties.get(severity, 3)

        return max(base_score, 0)

    def _assess_deeplink_risks(
        self, deeplinks: List[Dict[str, Any]], vulnerabilities: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """评估深度链接风险"""
        risk_assessment = {
            "overall_risk": "LOW",
            "risk_factors": [],
            "critical_issues": 0,
            "high_issues": 0,
            "medium_issues": 0,
            "low_issues": 0,
        }

        # 统计漏洞数量
        for vuln in vulnerabilities:
            severity = vuln.get("severity", "LOW").lower()
            risk_assessment[f"{severity}_issues"] += 1

        # 评估总体风险
        if risk_assessment["critical_issues"] > 0 or risk_assessment["high_issues"] > 3:
            risk_assessment["overall_risk"] = "HIGH"
        elif risk_assessment["high_issues"] > 0 or risk_assessment["medium_issues"] > 5:
            risk_assessment["overall_risk"] = "MEDIUM"

        # 识别风险因素
        if len(deeplinks) > 10:
            risk_assessment["risk_factors"].append("Large number of deep links")

        vuln_types = set(vuln["type"] for vuln in vulnerabilities)
        if "dangerous_scheme" in vuln_types:
            risk_assessment["risk_factors"].append("Dangerous URL schemes detected")
        if "path_traversal_pattern" in vuln_types:
            risk_assessment["risk_factors"].append("Path traversal vulnerabilities")
        if "sensitive_data_in_deeplink" in vuln_types:
            risk_assessment["risk_factors"].append("Sensitive data exposure")

        return risk_assessment

    def _generate_recommendations(self, vulnerabilities: List[Dict[str, Any]]) -> List[str]:
        """生成安全建议"""
        recommendations = []
        vuln_types = set(vuln["type"] for vuln in vulnerabilities)

        if "dangerous_scheme" in vuln_types:
            recommendations.append("避免使用危险的URL scheme，如file://或javascript:")

        if "path_traversal_pattern" in vuln_types:
            recommendations.append("清理深度链接路径参数，防止路径遍历攻击")

        if "sensitive_data_in_deeplink" in vuln_types:
            recommendations.append("避免通过深度链接传递敏感数据")

        if "missing_url_validation" in vuln_types:
            recommendations.append("实施严格的URL验证和白名单机制")

        if "overly_permissive_pattern" in vuln_types:
            recommendations.append("限制深度链接模式的范围，避免过于宽泛的匹配")

        if "exported_deeplink_activity" in vuln_types:
            recommendations.append("谨慎导出深度链接Activity，添加适当的权限检查")

        # 通用建议
        recommendations.extend(
            [
                "实施深度链接的输入验证和清理",
                "使用HTTPS scheme而不是HTTP",
                "添加深度链接的使用监控和日志记录",
                "定期审计深度链接的安全配置",
            ]
        )

        return recommendations

    def _generate_statistics(
        self, deeplinks: List[Dict[str, Any]], vulnerabilities: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """生成统计信息"""
        stats = {
            "total_deeplinks": len(deeplinks),
            "total_vulnerabilities": len(vulnerabilities),
            "schemes_used": len(set(dl.get("scheme") for dl in deeplinks if dl.get("scheme"))),
            "exported_activities": len([dl for dl in deeplinks if dl.get("exported") == "true"]),
            "activities_with_deeplinks": len(set(dl["activity"] for dl in deeplinks)),
            "vulnerability_breakdown": {},
        }

        # 漏洞类型统计
        vuln_types = {}
        for vuln in vulnerabilities:
            vtype = vuln.get("type", "unknown")
            vuln_types[vtype] = vuln_types.get(vtype, 0) + 1

        stats["vulnerability_breakdown"] = vuln_types

        return stats

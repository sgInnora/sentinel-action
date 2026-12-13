"""IPA Analyzer Part 2 — 辅助分析方法(从主分析器拆分)"""

from datetime import datetime
from typing import Any, Dict, List, Optional


SENSITIVE_APIS: Dict[str, List[str]] = {}  # 由主模块填充


class IPAAnalyzerPart2:
    """IPA辅助分析器方法集合"""

    strings_cache: Dict[str, Any] = {}

    def _detect_sensitive_api_usage(self, vulnerabilities: Any) -> None:
        """检测敏感API的使用"""
        if "executable" not in self.strings_cache:
            return

        all_strings = []
        for category, strings in self.strings_cache["executable"].items():
            all_strings.extend(strings)

        all_text = "\n".join(all_strings)

        vulnerable_apis = {}

        # 遍历敏感API
        for category, apis in SENSITIVE_APIS.items():
            for api in apis:
                if api in all_text:
                    if category not in vulnerable_apis:
                        vulnerable_apis[category] = []
                    vulnerable_apis[category].append(api)

                    # 针对特定API添加安全警告
                    if category == "webview" and api == "UIWebView":
                        vulnerabilities.append(
                            {
                                "type": "deprecated_uiwebview",
                                "risk_level": "高",
                                "description": "使用了已弃用的UIWebView，存在安全风险",
                                "recommendation": "使用WKWebView替代UIWebView，UIWebView已被苹果弃用且存在安全漏洞",
                                "evidence": "检测到UIWebView API的使用",
                            }
                        )
                    elif category == "webview" and "javaScriptEnabled" in api:
                        vulnerabilities.append(
                            {
                                "type": "javascript_enabled_webview",
                                "risk_level": "中",
                                "description": "WebView启用了JavaScript，可能导致XSS攻击",
                                "recommendation": "如无必要，禁用WebView的JavaScript功能；如必须使用，确保安全过滤所有输入",
                                "evidence": "检测到WebView启用JavaScript的API调用",
                            }
                        )
                    elif category == "jailbreak_detection" and "/bin/bash" in api:
                        vulnerabilities.append(
                            {
                                "type": "weak_jailbreak_detection",
                                "risk_level": "低",
                                "description": "使用简单方法检测越狱，可能被绕过",
                                "recommendation": "使用多种技术组合检测越狱，包括文件系统检查、动态运行时检查等",
                                "evidence": f"检测到简单越狱检测方法: {api}",
                            }
                        )
                    elif category == "keychain" and "kSecAttrAccessible" in api:
                        vulnerabilities.append(
                            {
                                "type": "keychain_security",
                                "risk_level": "中",
                                "description": "检测到Keychain API使用，请确保正确设置访问控制",
                                "recommendation": "使用kSecAttrAccessibleWhenUnlockedThisDeviceOnly等安全选项，限制Keychain项目访问",
                                "evidence": f"检测到Keychain API: {api}",
                            }
                        )

        # 添加到结果
        self.results["security_analysis"]["vulnerable_apis"] = vulnerable_apis

    def _get_vulnerability_description(self, vuln_type: str) -> str:
        """获取漏洞描述"""
        descriptions = {
            "insecure_storage": "敏感数据在不安全的存储中找到，可能导致数据泄露",
            "weak_crypto": "使用了已知不安全的加密算法或模式",
            "insecure_webview": "WebView配置不安全，可能导致XSS或JavaScript注入",
            "insecure_random": "使用了不适合加密用途的随机数生成方法",
            "information_leakage": "敏感信息可能通过日志泄露",
            "insecure_url_scheme": "不安全的URL Scheme实现可能导致恶意应用利用",
        }
        return descriptions.get(vuln_type, f"未知类型的漏洞: {vuln_type}")

    def _get_vulnerability_recommendation(self, vuln_type: str) -> str:
        """获取漏洞修复建议"""
        recommendations = {
            "insecure_storage": "使用iOS Keychain存储敏感数据，并配置适当的访问控制",
            "weak_crypto": "使用更强的加密算法，如AES-256，并使用安全模式，如GCM或CBC（带HMAC）",
            "insecure_webview": "避免使用UIWebView（已弃用），使用WKWebView且谨慎配置JavaScript功能",
            "insecure_random": "使用SecRandomCopyBytes或Security框架中的其他加密安全随机数生成方法",
            "information_leakage": "避免在生产环境记录敏感信息，实现自定义日志过滤器",
            "insecure_url_scheme": "为URL Scheme添加来源验证，使用Universal Links代替自定义URL方案",
        }
        return recommendations.get(vuln_type, "采取适当的安全措施修复此问题")

    def calculate_risk_score(self) -> Any:
        """计算应用整体风险评分"""
        # 安全特性评分
        security_score = 0
        if "security_features" in self.results["security_analysis"]:
            security_features = self.results["security_analysis"]["security_features"]
            if "security_score" in security_features:
                security_score = security_features["security_score"]

        # 权限评分
        privacy_score = 100
        if self.results["security_analysis"]["permissions"]:
            high_risk_permissions = sum(
                1
                for p in self.results["security_analysis"]["permissions"].values()
                if p.get("risk_level") == "高"
            )
            medium_risk_permissions = sum(
                1
                for p in self.results["security_analysis"]["permissions"].values()
                if p.get("risk_level") == "中"
            )

            # 权限数量越多，分数越低
            total_permissions = len(self.results["security_analysis"]["permissions"])
            permission_penalty = (
                (high_risk_permissions * 10)
                + (medium_risk_permissions * 5)
                + (total_permissions * 2)
            )
            privacy_score = max(0, 100 - min(permission_penalty, 100))

        # 漏洞评分
        vuln_score = 100
        if self.results["security_analysis"]["vulnerabilities"]:
            high_risk_vulns = sum(
                1
                for v in self.results["security_analysis"]["vulnerabilities"]
                if v.get("risk_level") == "高"
            )
            medium_risk_vulns = sum(
                1
                for v in self.results["security_analysis"]["vulnerabilities"]
                if v.get("risk_level") == "中"
            )
            low_risk_vulns = sum(
                1
                for v in self.results["security_analysis"]["vulnerabilities"]
                if v.get("risk_level") == "低"
            )

            # 漏洞越多，分数越低
            vuln_penalty = (high_risk_vulns * 15) + (medium_risk_vulns * 10) + (low_risk_vulns * 5)
            vuln_score = max(0, 100 - min(vuln_penalty, 100))

        # SDK评分
        sdk_score = 100
        if self.results["security_analysis"]["detected_sdks"]:
            high_risk_sdks = sum(
                1
                for sdk, info in self.results["security_analysis"]["detected_sdks"].items()
                if info.get("privacy_risk") == "高"
            )
            medium_risk_sdks = sum(
                1
                for sdk, info in self.results["security_analysis"]["detected_sdks"].items()
                if info.get("privacy_risk") == "中"
            )

            # 高风险SDK越多，分数越低
            sdk_penalty = (high_risk_sdks * 10) + (medium_risk_sdks * 5)
            sdk_score = max(0, 100 - min(sdk_penalty, 100))

        # 代码质量评分（基于变量和参数命名、代码复杂度等）
        code_quality_score = 75  # 默认值

        # 计算综合评分（加权平均）
        overall_score = int(
            (security_score * 0.35)  # 安全特性权重35%
            + (privacy_score * 0.25)  # 隐私权重25%
            + (vuln_score * 0.25)  # 漏洞权重25%
            + (sdk_score * 0.10)  # SDK权重10%
            + (code_quality_score * 0.05)  # 代码质量权重5%
        )

        # 评分解释
        score_level = "低风险"
        if overall_score < 60:
            score_level = "高风险"
        elif overall_score < 80:
            score_level = "中风险"

        self.results["risk_score"] = {
            "overall": overall_score,
            "security": security_score,
            "privacy": privacy_score,
            "vulnerability": vuln_score,
            "sdk": sdk_score,
            "code_quality": code_quality_score,
            "risk_level": score_level,
        }

        logger.info(f"风险评分计算完成: {overall_score} ({score_level})")
        return self.results["risk_score"]

    def _get_risk_rating(self, score: Any) -> str:
        """根据分数获取风险评级"""
        if score >= 80:
            return "低风险"
        if score >= 60:
            return "中风险"
        return "高风险"

    def generate_report(self, report_format: str = "markdown") -> None:
        """生成分析报告"""
        logger.info(f"生成{report_format}格式报告...")

        if report_format == "markdown":
            return self._generate_markdown_report()
        if report_format == "html":
            return self._generate_html_report()
        if report_format == "json":
            return self._generate_json_report()
        logger.warning(f"不支持的报告格式: {report_format}")
        return None

    def _generate_markdown_report(self) -> Any:
        """生成Markdown格式报告"""
        app_info = self.results["app_info"]
        security_analysis = self.results["security_analysis"]

        report = f"""# iOS应用安全分析报告

## 基本信息

- **应用名称**: {app_info.get("bundle_name", "Unknown")}
- **包标识符**: {app_info.get("bundle_id", "Unknown")}
- **版本**: {app_info.get("version", "Unknown")} (构建版本: {app_info.get("build", "Unknown")})
- **最低iOS版本**: {app_info.get("min_ios_version", "Unknown")}
- **分析时间**: {self.results["analysis_timestamp"]}
- **分析ID**: {self.results["analysis_id"]}

## 风险评估

总体风险评分: **{self.results["risk_score"]["overall"]}/100** ({self.results["risk_score"]["risk_level"]})

| 类别 | 评分 | 评级 |
|------|------|------|
| 总体安全性 | {self.results["risk_score"]["overall"]}/100 | {self.results["risk_score"]["risk_level"]} |
| 安全特性 | {self.results["risk_score"]["security"]}/100 | {self._get_risk_rating(self.results["risk_score"]["security"])} |
| 隐私保护 | {self.results["risk_score"]["privacy"]}/100 | {self._get_risk_rating(self.results["risk_score"]["privacy"])} |
| 漏洞 | {self.results["risk_score"].get("vulnerability", 0)}/100 | {self._get_risk_rating(self.results["risk_score"].get("vulnerability", 0))} |
| 第三方SDK | {self.results["risk_score"]["sdk"]}/100 | {self._get_risk_rating(self.results["risk_score"]["sdk"])} |

## 安全特性

"""

        if "security_features" in security_analysis:
            security_features = security_analysis["security_features"]
            for feature, info in security_features.items():
                if feature != "security_score":
                    status_icon = (
                        "✅"
                        if info["status"] in ["enabled", "valid", "not_detected"]
                        else "❌"
                        if info["status"] in ["disabled", "invalid", "detected"]
                        else "❓"
                    )
                    report += f"- **{info['description']}**: {status_icon} {info['status']}\n"

        report += "\n## 权限请求\n\n"

        if "permissions" in security_analysis and security_analysis["permissions"]:
            permissions = security_analysis["permissions"]
            report += "| 权限 | 风险等级 | 用途描述 | 描述质量 |\n"
            report += "|------|---------|----------|----------|\n"

            for perm_name, perm_info in permissions.items():
                report += f"| {perm_name} | {perm_info['risk_level']} | {perm_info['description'][:50]}... | {perm_info.get('quality', {}).get('rating', '未评估')} |\n"
        else:
            report += "未检测到权限请求。\n"

        report += "\n## 安全漏洞\n\n"

        if "vulnerabilities" in security_analysis and security_analysis["vulnerabilities"]:
            vulns = security_analysis["vulnerabilities"]
            report += "| 类型 | 风险等级 | 描述 | 建议 |\n"
            report += "|------|---------|------|------|\n"

            for vuln in vulns:
                report += f"| {vuln['type']} | {vuln['risk_level']} | {vuln['description']} | {vuln['recommendation']} |\n"
        else:
            report += "未检测到明显安全漏洞。\n"

        report += "\n## 检测到的第三方SDK\n\n"

        if "detected_sdks" in security_analysis and security_analysis["detected_sdks"]:
            sdks = security_analysis["detected_sdks"]
            report += "| SDK名称 | 类别 | 隐私风险 |\n"
            report += "|---------|------|----------|\n"

            for sdk_name, sdk_info in sdks.items():
                report += f"| {sdk_name} | {sdk_info.get('category', '未分类')} | {sdk_info.get('privacy_risk', '未评估')} |\n"
        else:
            report += "未检测到第三方SDK。\n"

        report += "\n## URL Schemes\n\n"

        if "url_schemes" in self.results and self.results["url_schemes"]:
            schemes = self.results["url_schemes"]
            report += "| Scheme | 名称 | 风险等级 |\n"
            report += "|--------|------|----------|\n"

            for scheme in schemes:
                report += f"| {scheme['scheme']} | {scheme['name']} | {scheme['risk_level'].get('level', '未评估')} |\n"
        else:
            report += "未检测到URL Schemes。\n"

        report += "\n## 文件分析\n\n"

        if "file_analysis" in self.results:
            file_analysis = self.results["file_analysis"]

            if "frameworks" in file_analysis and file_analysis["frameworks"]:
                report += f"### 框架 ({len(file_analysis['frameworks'])})\n\n"
                for framework in file_analysis["frameworks"][:10]:  # 只显示前10个
                    report += f"- {framework['name']}\n"

                if len(file_analysis["frameworks"]) > 10:
                    report += f"- ... 和 {len(file_analysis['frameworks']) - 10} 个更多框架\n"

            if "embedded_binaries" in file_analysis and file_analysis["embedded_binaries"]:
                report += f"\n### 嵌入式二进制文件 ({len(file_analysis['embedded_binaries'])})\n\n"
                for binary in file_analysis["embedded_binaries"]:
                    report += f"- {binary['name']}\n"

        report += "\n## 敏感字符串分析\n\n"

        if "strings_analysis" in self.results:
            strings_analysis = self.results["strings_analysis"]

            if "urls_count" in strings_analysis:
                report += f"- 发现 {strings_analysis['urls_count']} 个URL\n"
            if "emails_count" in strings_analysis:
                report += f"- 发现 {strings_analysis['emails_count']} 个电子邮件地址\n"
            if "api_keys_count" in strings_analysis:
                report += f"- 发现 {strings_analysis['api_keys_count']} 个潜在的API密钥\n"
            if "sensitive_count" in strings_analysis:
                report += f"- 发现 {strings_analysis['sensitive_count']} 个敏感信息字符串\n"
            if "potential_secrets_count" in strings_analysis:
                report += (
                    f"- 发现 {strings_analysis['potential_secrets_count']} 个潜在的密钥或秘密\n"
                )

        report += "\n## 结论与建议\n\n"

        # 生成结论和建议
        conclusion = "根据分析，该应用"

        if self.results["risk_score"]["overall"] >= 80:
            conclusion += "整体安全状况良好。"
        elif self.results["risk_score"]["overall"] >= 60:
            conclusion += "存在一些安全风险，需要关注。"
        else:
            conclusion += "存在严重的安全隐患，需要优先修复。"

        report += conclusion + "\n\n"

        # 主要建议
        report += "### 主要建议\n\n"

        if "vulnerabilities" in security_analysis and security_analysis["vulnerabilities"]:
            high_vulns = [
                v for v in security_analysis["vulnerabilities"] if v.get("risk_level") == "高"
            ]
            if high_vulns:
                report += "#### 优先修复以下高风险问题:\n\n"
                for vuln in high_vulns[:3]:  # 只显示前3个高风险问题
                    report += f"- {vuln['description']}: {vuln['recommendation']}\n"

        report += "\n### 隐私建议\n\n"

        if self.results["risk_score"]["privacy"] < 70:
            report += "- 审查应用的权限使用，尽量减少敏感权限的请求\n"
            report += "- 提高权限使用说明的质量，清晰说明数据收集的目的和用途\n"

        if "detected_sdks" in security_analysis and any(
            info.get("privacy_risk") == "高" for info in security_analysis["detected_sdks"].values()
        ):
            report += "- 审查高风险第三方SDK的使用，确保遵循最佳隐私实践\n"

        report += (
            "\n---\n\n*此报告由Innora-Sentinel自动生成。报告日期: "
            + datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            + "*"
        )

        # 保存报告
        report_path = os.path.join(self.output_dir, "security_report.md")
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(report)

        logger.info(f"Markdown报告已保存至: {report_path}")
        return report_path

    def _generate_json_report(self) -> Any:
        """生成JSON格式报告"""
        report_path = os.path.join(self.output_dir, "security_report.json")
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(self.results, f, indent=2, ensure_ascii=False)

        logger.info(f"JSON报告已保存至: {report_path}")
        return report_path

    def _generate_html_report(self) -> Any:
        """生成HTML格式报告"""
        # 这里简单实现，实际项目中可能需要更复杂的模板引擎
        app_info = self.results["app_info"]
        security_analysis = self.results["security_analysis"]

        html = (
            """<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>iOS应用安全分析报告</title>
    <style>
        body { font-family: 'Helvetica Neue', Arial, sans-serif; line-height: 1.6; color: #333; max-width: 1200px; margin: 0 auto; padding: 20px; }
        h1, h2, h3 { color: #2c3e50; }
        h1 { border-bottom: 2px solid #3498db; padding-bottom: 10px; }
        h2 { border-bottom: 1px solid #ddd; padding-bottom: 5px; margin-top: 30px; }
        table { border-collapse: collapse; width: 100%; margin: 20px 0; }
        th, td { border: 1px solid #ddd; padding: 8px 12px; text-align: left; }
        th { background-color: #f2f2f2; }
        tr:nth-child(even) { background-color: #f9f9f9; }
        .risk-high { color: #e74c3c; font-weight: bold; }
        .risk-medium { color: #f39c12; font-weight: bold; }
        .risk-low { color: #27ae60; font-weight: bold; }
        .score-container { display: flex; align-items: center; margin: 20px 0; }
        .score-circle { width: 100px; height: 100px; border-radius: 50%; display: flex; align-items: center; justify-content: center; margin-right: 20px; font-size: 24px; font-weight: bold; color: white; }
        .score-high { background-color: #e74c3c; }
        .score-medium { background-color: #f39c12; }
        .score-low { background-color: #27ae60; }
        .status-enabled { color: #27ae60; }
        .status-disabled { color: #e74c3c; }
        .status-unknown { color: #7f8c8d; }
        footer { margin-top: 50px; border-top: 1px solid #ddd; padding-top: 20px; color: #7f8c8d; font-size: 0.9em; }
    </style>
</head>
<body>
    <h1>iOS应用安全分析报告</h1>

    <h2>基本信息</h2>
    <table>
        <tr><th>应用名称</th><td>"""
            + app_info.get("bundle_name", "Unknown")
            + """</td></tr>
        <tr><th>包标识符</th><td>"""
            + app_info.get("bundle_id", "Unknown")
            + """</td></tr>
        <tr><th>版本</th><td>"""
            + app_info.get("version", "Unknown")
            + """ (构建版本: """
            + app_info.get("build", "Unknown")
            + """)</td></tr>
        <tr><th>最低iOS版本</th><td>"""
            + app_info.get("min_ios_version", "Unknown")
            + """</td></tr>
        <tr><th>分析时间</th><td>"""
            + self.results["analysis_timestamp"]
            + """</td></tr>
        <tr><th>分析ID</th><td>"""
            + self.results["analysis_id"]
            + """</td></tr>
    </table>

    <h2>风险评估</h2>
    <div class="score-container">
        <div class="score-circle """
            + (
                "score-high"
                if self.results["risk_score"]["overall"] < 60
                else "score-medium"
                if self.results["risk_score"]["overall"] < 80
                else "score-low"
            )
            + """">
            """
            + str(self.results["risk_score"]["overall"])
            + """
        </div>
        <div>
            <h3>总体风险评分: """
            + str(self.results["risk_score"]["overall"])
            + """/100</h3>
            <p>风险等级: <span class=\""""
            + (
                "risk-high"
                if self.results["risk_score"]["overall"] < 60
                else "risk-medium"
                if self.results["risk_score"]["overall"] < 80
                else "risk-low"
            )
            + """\">"""
            + self.results["risk_score"]["risk_level"]
            + """</span></p>
        </div>
    </div>

    <table>
        <tr><th>类别</th><th>评分</th><th>评级</th></tr>
        <tr><td>总体安全性</td><td>"""
            + str(self.results["risk_score"]["overall"])
            + """/100</td><td class=\""""
            + (
                "risk-high"
                if self.results["risk_score"]["overall"] < 60
                else "risk-medium"
                if self.results["risk_score"]["overall"] < 80
                else "risk-low"
            )
            + """\">"""
            + self.results["risk_score"]["risk_level"]
            + """</td></tr>
        <tr><td>安全特性</td><td>"""
            + str(self.results["risk_score"]["security"])
            + """/100</td><td class=\""""
            + (
                "risk-high"
                if self.results["risk_score"]["security"] < 60
                else "risk-medium"
                if self.results["risk_score"]["security"] < 80
                else "risk-low"
            )
            + """\">"""
            + self._get_risk_rating(self.results["risk_score"]["security"])
            + """</td></tr>
        <tr><td>隐私保护</td><td>"""
            + str(self.results["risk_score"]["privacy"])
            + """/100</td><td class=\""""
            + (
                "risk-high"
                if self.results["risk_score"]["privacy"] < 60
                else "risk-medium"
                if self.results["risk_score"]["privacy"] < 80
                else "risk-low"
            )
            + """\">"""
            + self._get_risk_rating(self.results["risk_score"]["privacy"])
            + """</td></tr>
        <tr><td>漏洞</td><td>"""
            + str(self.results["risk_score"].get("vulnerability", 0))
            + """/100</td><td class=\""""
            + (
                "risk-high"
                if self.results["risk_score"].get("vulnerability", 0) < 60
                else (
                    "risk-medium"
                    if self.results["risk_score"].get("vulnerability", 0) < 80
                    else "risk-low"
                )
            )
            + """\">"""
            + self._get_risk_rating(self.results["risk_score"].get("vulnerability", 0))
            + """</td></tr>
        <tr><td>第三方SDK</td><td>"""
            + str(self.results["risk_score"]["sdk"])
            + """/100</td><td class=\""""
            + (
                "risk-high"
                if self.results["risk_score"]["sdk"] < 60
                else "risk-medium"
                if self.results["risk_score"]["sdk"] < 80
                else "risk-low"
            )
            + """\">"""
            + self._get_risk_rating(self.results["risk_score"]["sdk"])
            + """</td></tr>
    </table>

    <h2>安全特性</h2>
    <table>
        <tr><th>特性</th><th>状态</th><th>重要性</th></tr>
"""
        )

        if "security_features" in security_analysis:
            security_features = security_analysis["security_features"]
            for feature, info in security_features.items():
                if feature != "security_score":
                    status_class = (
                        "status-enabled"
                        if info["status"] in ["enabled", "valid", "not_detected"]
                        else (
                            "status-disabled"
                            if info["status"] in ["disabled", "invalid", "detected"]
                            else "status-unknown"
                        )
                    )
                    html += f'        <tr><td>{info["description"]}</td><td class="{status_class}">{info["status"]}</td><td>{info.get("importance", "中")}</td></tr>\n'

        html += """    </table>

    <h2>权限请求</h2>
"""

        if "permissions" in security_analysis and security_analysis["permissions"]:
            html += """    <table>
        <tr><th>权限</th><th>风险等级</th><th>用途描述</th><th>描述质量</th></tr>
"""

            for perm_name, perm_info in security_analysis["permissions"].items():
                risk_class = (
                    "risk-high"
                    if perm_info["risk_level"] == "高"
                    else "risk-medium"
                    if perm_info["risk_level"] == "中"
                    else "risk-low"
                )
                html += f'        <tr><td>{perm_name}</td><td class="{risk_class}">{perm_info["risk_level"]}</td><td>{perm_info["description"][:50]}...</td><td>{perm_info.get("quality", {}).get("rating", "未评估")}</td></tr>\n'

            html += "    </table>\n"
        else:
            html += "    <p>未检测到权限请求。</p>\n"

        html += """
    <h2>安全漏洞</h2>
"""

        if "vulnerabilities" in security_analysis and security_analysis["vulnerabilities"]:
            html += """    <table>
        <tr><th>类型</th><th>风险等级</th><th>描述</th><th>建议</th></tr>
"""

            for vuln in security_analysis["vulnerabilities"]:
                risk_class = (
                    "risk-high"
                    if vuln["risk_level"] == "高"
                    else "risk-medium"
                    if vuln["risk_level"] == "中"
                    else "risk-low"
                )
                html += f'        <tr><td>{vuln["type"]}</td><td class="{risk_class}">{vuln["risk_level"]}</td><td>{vuln["description"]}</td><td>{vuln["recommendation"]}</td></tr>\n'

            html += "    </table>\n"
        else:
            html += "    <p>未检测到明显安全漏洞。</p>\n"

        html += """
    <h2>检测到的第三方SDK</h2>
"""

        if "detected_sdks" in security_analysis and security_analysis["detected_sdks"]:
            html += """    <table>
        <tr><th>SDK名称</th><th>类别</th><th>隐私风险</th></tr>
"""

            for sdk_name, sdk_info in security_analysis["detected_sdks"].items():
                risk_class = (
                    "risk-high"
                    if sdk_info.get("privacy_risk") == "高"
                    else "risk-medium"
                    if sdk_info.get("privacy_risk") == "中"
                    else "risk-low"
                )
                html += f'        <tr><td>{sdk_name}</td><td>{sdk_info.get("category", "未分类")}</td><td class="{risk_class}">{sdk_info.get("privacy_risk", "未评估")}</td></tr>\n'

            html += "    </table>\n"
        else:
            html += "    <p>未检测到第三方SDK。</p>\n"

        html += """
    <h2>结论与建议</h2>
"""

        # 生成结论和建议
        conclusion = "    <p>根据分析，该应用"

        if self.results["risk_score"]["overall"] >= 80:
            conclusion += "整体安全状况良好。</p>\n"
        elif self.results["risk_score"]["overall"] >= 60:
            conclusion += "存在一些安全风险，需要关注。</p>\n"
        else:
            conclusion += "存在严重的安全隐患，需要优先修复。</p>\n"

        html += conclusion

        # 主要建议
        html += "    <h3>主要建议</h3>\n"

        if "vulnerabilities" in security_analysis and security_analysis["vulnerabilities"]:
            high_vulns = [
                v for v in security_analysis["vulnerabilities"] if v.get("risk_level") == "高"
            ]
            if high_vulns:
                html += "    <h4>优先修复以下高风险问题:</h4>\n    <ul>\n"
                for vuln in high_vulns[:3]:  # 只显示前3个高风险问题
                    html += f"        <li>{vuln['description']}: {vuln['recommendation']}</li>\n"
                html += "    </ul>\n"

        html += """
    <h3>隐私建议</h3>
    <ul>
"""

        if self.results["risk_score"]["privacy"] < 70:
            html += "        <li>审查应用的权限使用，尽量减少敏感权限的请求</li>\n"
            html += "        <li>提高权限使用说明的质量，清晰说明数据收集的目的和用途</li>\n"

        if "detected_sdks" in security_analysis and any(
            info.get("privacy_risk") == "高" for info in security_analysis["detected_sdks"].values()
        ):
            html += "        <li>审查高风险第三方SDK的使用，确保遵循最佳隐私实践</li>\n"

        html += (
            """    </ul>

    <footer>
        <p>此报告由Innora-Sentinel自动生成。报告日期: """
            + datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            + """</p>
    </footer>
</body>
</html>
"""
        )

        # 保存报告
        report_path = os.path.join(self.output_dir, "security_report.html")
        with open(report_path, "w", encoding="utf-8") as f:
            f.write(html)

        logger.info(f"HTML报告已保存至: {report_path}")
        return report_path

    def analyze(self) -> Any:
        """执行完整的IPA分析"""
        logger.info(f"开始分析iOS应用: {self.ipa_path}")

        try:
            # 解包IPA文件
            if not self.unpack_ipa():
                raise Exception("解包IPA文件失败")

            # 解析Info.plist
            if not self.parse_info_plist():
                logger.warning("解析Info.plist失败，部分分析可能无法完成")

            # 记录应用基本信息
            self.results["app_info"] = self.app_info

            # 分析权限
            permissions = self.analyze_permissions()

            # 分析URL Schemes
            url_schemes = self.analyze_url_schemes()

            # 分析安全特性
            security_features = self.analyze_security_features()

            # 提取字符串
            strings = self.extract_strings()

            # 分析框架
            frameworks = self.analyze_frameworks()

            # 检测第三方SDK
            sdks = self.detect_sdks()

            # 扫描漏洞
            vulnerabilities = self.scan_vulnerabilities()

            # 计算风险评分
            risk_score = self.calculate_risk_score()

            # 生成分析报告
            report_path = self.generate_report("markdown")
            html_report_path = self.generate_report("html")
            json_report_path = self.generate_report("json")

            logger.info(f"分析完成，报告已保存至: {report_path}")

            # 返回结果
            return {
                "success": True,
                "output_dir": self.output_dir,
                "reports": {
                    "markdown": report_path,
                    "html": html_report_path,
                    "json": json_report_path,
                },
                "app_info": self.app_info,
                "risk_score": risk_score,
            }

        except Exception as e:
            logger.error(f"分析过程中出错: {e!s}")
            import traceback

            logger.error(traceback.format_exc())

            return {"success": False, "error": str(e), "output_dir": self.output_dir}

        finally:
            # 如果不需要保留解包文件，则清理
            if not self.detailed and self.temp_dir and os.path.exists(self.temp_dir):
                try:
                    shutil.rmtree(self.temp_dir)
                    logger.info(f"已清理临时目录: {self.temp_dir}")
                except Exception as e:
                    logger.warning(f"清理临时目录时出错: {e!s}")

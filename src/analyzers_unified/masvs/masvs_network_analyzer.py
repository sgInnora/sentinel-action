"""
OWASP MASVS 2.1 MASVS-NETWORK类别安全分析器

实现MASVS-NETWORK网络通信安全要求的自动化检测。
支持TLS配置、证书固定、明文流量、代理配置、域名验证等安全检查。

架构设计:
- 基于静态分析和配置文件解析
- 检测AndroidManifest和network_security_config
- 识别常见网络安全漏洞模式
- 生成详细的修复建议

Author: Innora-Sentinel Team
Created: 2026-02-08
Version: 1.0.0
"""

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import UTC
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


class RiskLevel(Enum):
    """风险等级枚举"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class NetworkCategory(Enum):
    """网络安全类别"""

    TLS_CONFIG = "tls_config"
    CERT_PINNING = "certificate_pinning"
    CLEARTEXT = "cleartext_traffic"
    PROXY = "proxy_configuration"
    DOMAIN_VALIDATION = "domain_validation"
    DATA_TRANSIT = "data_in_transit"


@dataclass
class NetworkRequirement:
    """网络安全要求定义"""

    id: str
    title: str
    description: str
    category: NetworkCategory
    risk_level: RiskLevel
    remediation: str
    references: List[str] = field(default_factory=list)


@dataclass
class NetworkFinding:
    """网络安全发现项"""

    requirement_id: str
    title: str
    description: str
    risk_level: RiskLevel
    category: NetworkCategory
    evidence: Dict[str, Any]
    remediation: str
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    code_snippet: Optional[str] = None


class MASVSNetworkAnalyzer:
    """MASVS-NETWORK类别分析器"""

    # MASVS-NETWORK安全要求定义
    REQUIREMENTS = [
        NetworkRequirement(
            id="NETWORK-1",
            title="所有网络通信应使用TLS",
            description="应用应使用TLS 1.2+进行所有网络通信，禁止使用SSLv3/TLS1.0等不安全协议",
            category=NetworkCategory.TLS_CONFIG,
            risk_level=RiskLevel.CRITICAL,
            remediation="配置network_security_config.xml，设置最低TLS版本为1.2",
            references=[
                "https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/",
                "https://developer.android.com/training/articles/security-config",
            ],
        ),
        NetworkRequirement(
            id="NETWORK-2",
            title="应实施证书固定",
            description="应用应实施证书固定(Certificate Pinning)防止中间人攻击",
            category=NetworkCategory.CERT_PINNING,
            risk_level=RiskLevel.HIGH,
            remediation="在network_security_config.xml中配置<pin-set>，固定服务器证书或公钥",
            references=[
                "https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-2/",
                "https://developer.android.com/training/articles/security-config#CertificatePinning",
            ],
        ),
        NetworkRequirement(
            id="NETWORK-3",
            title="不应允许明文HTTP通信",
            description="应用不应允许明文HTTP流量，usesCleartextTraffic应设置为false",
            category=NetworkCategory.CLEARTEXT,
            risk_level=RiskLevel.HIGH,
            remediation='在AndroidManifest.xml的<application>中设置android:usesCleartextTraffic="false"',
            references=[
                "https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/",
                "https://developer.android.com/guide/topics/manifest/application-element#usesCleartextTraffic",
            ],
        ),
        NetworkRequirement(
            id="NETWORK-4",
            title="不应自定义HostnameVerifier绕过验证",
            description="不应使用ALLOW_ALL_HOSTNAME_VERIFIER或空实现绕过主机名验证",
            category=NetworkCategory.DOMAIN_VALIDATION,
            risk_level=RiskLevel.CRITICAL,
            remediation="移除不安全的HostnameVerifier实现，使用默认验证器",
            references=[
                "https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/",
                "https://developer.android.com/reference/javax/net/ssl/HostnameVerifier",
            ],
        ),
        NetworkRequirement(
            id="NETWORK-5",
            title="网络安全配置应正确设置",
            description="应使用network_security_config.xml统一管理网络安全策略",
            category=NetworkCategory.TLS_CONFIG,
            risk_level=RiskLevel.MEDIUM,
            remediation="创建network_security_config.xml并在AndroidManifest中引用",
            references=[
                "https://developer.android.com/training/articles/security-config",
                "https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/",
            ],
        ),
        NetworkRequirement(
            id="NETWORK-6",
            title="WebView不应加载HTTP内容",
            description="WebView不应加载HTTP URL，应启用mixed content阻止",
            category=NetworkCategory.CLEARTEXT,
            risk_level=RiskLevel.HIGH,
            remediation="调用webView.getSettings().setMixedContentMode(MIXED_CONTENT_NEVER_ALLOW)",
            references=[
                "https://developer.android.com/reference/android/webkit/WebSettings#setMixedContentMode(int)",
                "https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-1/",
            ],
        ),
        NetworkRequirement(
            id="NETWORK-7",
            title="不应信任用户安装的CA证书",
            description="生产环境不应信任用户安装的根证书，防止证书劫持",
            category=NetworkCategory.CERT_PINNING,
            risk_level=RiskLevel.MEDIUM,
            remediation="在network_security_config中设置<trust-anchors>仅包含系统证书",
            references=[
                "https://developer.android.com/training/articles/security-config#TrustingAdditionalCAs"
            ],
        ),
        NetworkRequirement(
            id="NETWORK-8",
            title="不应禁用SSL错误处理",
            description="WebViewClient.onReceivedSslError不应调用proceed()忽略SSL错误",
            category=NetworkCategory.TLS_CONFIG,
            risk_level=RiskLevel.CRITICAL,
            remediation="移除onReceivedSslError中的handler.proceed()调用",
            references=[
                "https://developer.android.com/reference/android/webkit/WebViewClient#onReceivedSslError(android.webkit.WebView,%20android.webkit.SslErrorHandler,%20android.net.http.SslError)",
                "https://support.google.com/faqs/answer/7071387",
            ],
        ),
    ]

    # 危险模式定义
    DANGEROUS_PATTERNS = {
        "cleartext_urls": [
            r"http://[a-zA-Z0-9\-\.]+",
            r'"http://',
            r'URL\s*\(\s*"http://',
        ],
        "hostname_verifier": [
            r"ALLOW_ALL_HOSTNAME_VERIFIER",
            r"setHostnameVerifier\s*\(\s*new\s+HostnameVerifier\s*\(\s*\)\s*\{[^}]*return\s+true",
            r"\.setHostnameVerifier\s*\(\s*\([^)]*\)\s*->\s*true",
        ],
        "ssl_error_ignore": [
            r"onReceivedSslError\s*\([^)]*\)\s*\{[^}]*handler\.proceed\s*\(",
            r"SslErrorHandler\s*\.\s*proceed\s*\(",
        ],
        "trust_all_certs": [
            r"TrustManager\[\]\s*\{[^}]*checkClientTrusted[^}]*\{\s*\}",
            r"X509TrustManager\s*\(\s*\)\s*\{[^}]*@Override[^}]*checkServerTrusted[^}]*\{\s*\}",
        ],
        "webview_mixed": [
            r"setMixedContentMode\s*\(\s*MIXED_CONTENT_ALWAYS_ALLOW",
            r"setMixedContentMode\s*\(\s*0\s*\)",  # ALWAYS_ALLOW = 0
        ],
        "insecure_tls": [
            r"SSLv3",
            r"TLSv1\.0",
            r"TLS_RSA_WITH_RC4",
            r'setEnabledProtocols\s*\([^)]*"SSL',
        ],
    }

    def __init__(self, apk_path: Optional[str] = None) -> None:
        """
        初始化MASVS-NETWORK分析器

        Args:
            apk_path: APK文件路径（可选）
        """
        self.apk_path = apk_path
        self.findings: List[NetworkFinding] = []

    def analyze(self, decompiled_dir: str) -> Dict[str, Any]:
        """
        执行完整MASVS-NETWORK分析

        Args:
            decompiled_dir: 反编译代码目录路径

        Returns:
            分析结果字典
        """
        self.findings = []
        decompiled_path = Path(decompiled_dir)

        # 1. 分析AndroidManifest.xml
        manifest_path = decompiled_path / "AndroidManifest.xml"
        if manifest_path.exists():
            self._check_manifest(manifest_path)

        # 2. 分析network_security_config.xml
        nsc_paths = list(decompiled_path.rglob("network_security_config.xml"))
        if nsc_paths:
            for nsc_path in nsc_paths:
                self._check_network_security_config(nsc_path)
        else:
            # 缺少NSC文件
            self.findings.append(
                NetworkFinding(
                    requirement_id="NETWORK-5",
                    title="缺少网络安全配置文件",
                    description="应用未配置network_security_config.xml，无法统一管理网络安全策略",
                    risk_level=RiskLevel.MEDIUM,
                    category=NetworkCategory.TLS_CONFIG,
                    evidence={"type": "missing_nsc"},
                    remediation="创建res/xml/network_security_config.xml并在AndroidManifest中引用",
                )
            )

        # 3. 分析源代码
        source_files = list(decompiled_path.rglob("*.java"))
        source_files.extend(decompiled_path.rglob("*.kt"))

        for source_file in source_files:
            try:
                content = source_file.read_text(encoding="utf-8", errors="ignore")
                self._check_cleartext_traffic(content, str(source_file))
                self._check_hostname_verifier(content, str(source_file))
                self._check_ssl_error_handler(content, str(source_file))
                self._check_trust_manager(content, str(source_file))
                self._check_webview_settings(content, str(source_file))
                self._check_http_urls(content, str(source_file))
            except Exception:
                continue

        return self._generate_report()

    def _check_manifest(self, manifest_path: Path) -> None:
        """检查AndroidManifest.xml配置（NETWORK-3）"""
        try:
            tree = ET.parse(manifest_path)
            root = tree.getroot()

            # 查找application节点
            ns = {"android": "http://schemas.android.com/apk/res/android"}
            app = root.find("application")

            if app is not None:
                # 检查usesCleartextTraffic
                cleartext = app.get(
                    "{http://schemas.android.com/apk/res/android}usesCleartextTraffic"
                )

                if cleartext is None or cleartext.lower() == "true":
                    self.findings.append(
                        NetworkFinding(
                            requirement_id="NETWORK-3",
                            title="允许明文HTTP通信",
                            description="AndroidManifest.xml中usesCleartextTraffic未设置为false，允许明文流量",
                            risk_level=RiskLevel.HIGH,
                            category=NetworkCategory.CLEARTEXT,
                            evidence={
                                "attribute": "usesCleartextTraffic",
                                "value": cleartext or "未设置(默认true)",
                                "type": "manifest_cleartext",
                            },
                            remediation='在<application>标签中添加android:usesCleartextTraffic="false"',
                            file_path=str(manifest_path),
                        )
                    )

                # 检查networkSecurityConfig引用
                nsc_ref = app.get(
                    "{http://schemas.android.com/apk/res/android}networkSecurityConfig"
                )
                if not nsc_ref:
                    self.findings.append(
                        NetworkFinding(
                            requirement_id="NETWORK-5",
                            title="未引用网络安全配置",
                            description="AndroidManifest中未设置networkSecurityConfig属性",
                            risk_level=RiskLevel.MEDIUM,
                            category=NetworkCategory.TLS_CONFIG,
                            evidence={"type": "no_nsc_reference"},
                            remediation='添加android:networkSecurityConfig="@xml/network_security_config"',
                            file_path=str(manifest_path),
                        )
                    )

        except ET.ParseError as e:
            pass  # XML解析失败，跳过

    def _check_network_security_config(self, nsc_path: Path) -> None:
        """检查network_security_config.xml（NETWORK-2, NETWORK-7）"""
        try:
            tree = ET.parse(nsc_path)
            root = tree.getroot()

            # 检查是否有证书固定配置
            pin_sets = root.findall(".//pin-set")
            if not pin_sets:
                self.findings.append(
                    NetworkFinding(
                        requirement_id="NETWORK-2",
                        title="未实施证书固定",
                        description="network_security_config.xml中未配置<pin-set>",
                        risk_level=RiskLevel.HIGH,
                        category=NetworkCategory.CERT_PINNING,
                        evidence={"type": "no_certificate_pinning"},
                        remediation="添加<pin-set>配置，固定服务器证书公钥SHA-256哈希",
                        file_path=str(nsc_path),
                    )
                )

            # 检查是否信任用户证书
            trust_anchors = root.findall(".//trust-anchors")
            for ta in trust_anchors:
                certificates = ta.findall("certificates")
                for cert in certificates:
                    src = cert.get("src")
                    if src == "user":
                        self.findings.append(
                            NetworkFinding(
                                requirement_id="NETWORK-7",
                                title="信任用户安装的CA证书",
                                description='配置中包含<certificates src="user"/>，可能被证书劫持',
                                risk_level=RiskLevel.MEDIUM,
                                category=NetworkCategory.CERT_PINNING,
                                evidence={"src": src, "type": "trust_user_certs"},
                                remediation='生产环境移除用户证书信任，仅保留<certificates src="system"/>',
                                file_path=str(nsc_path),
                            )
                        )

            # 检查cleartext-traffic配置
            domain_configs = root.findall(".//domain-config")
            for dc in domain_configs:
                cleartext = dc.get("cleartextTrafficPermitted")
                if cleartext and cleartext.lower() == "true":
                    domains = [d.text for d in dc.findall("domain")]
                    self.findings.append(
                        NetworkFinding(
                            requirement_id="NETWORK-3",
                            title="域名配置允许明文流量",
                            description=f"域名 {domains} 允许明文HTTP流量",
                            risk_level=RiskLevel.HIGH,
                            category=NetworkCategory.CLEARTEXT,
                            evidence={
                                "domains": domains,
                                "cleartext_permitted": True,
                                "type": "domain_cleartext",
                            },
                            remediation='移除cleartextTrafficPermitted="true"或迁移到HTTPS',
                            file_path=str(nsc_path),
                        )
                    )

        except ET.ParseError:
            pass

    def _check_cleartext_traffic(self, content: str, file_path: str) -> None:
        """检测代码中的明文流量（NETWORK-3）"""
        # 该检查在_check_http_urls中统一处理
        pass

    def _check_hostname_verifier(self, content: str, file_path: str) -> None:
        """检测不安全的HostnameVerifier（NETWORK-4）"""
        lines = content.split("\n")

        for pattern in self.DANGEROUS_PATTERNS["hostname_verifier"]:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line):
                    self.findings.append(
                        NetworkFinding(
                            requirement_id="NETWORK-4",
                            title="绕过主机名验证",
                            description="检测到ALLOW_ALL_HOSTNAME_VERIFIER或自定义验证器直接返回true",
                            risk_level=RiskLevel.CRITICAL,
                            category=NetworkCategory.DOMAIN_VALIDATION,
                            evidence={
                                "pattern": pattern,
                                "matched_line": line.strip(),
                                "type": "hostname_verifier_bypass",
                            },
                            remediation="移除不安全的HostnameVerifier，使用默认验证器",
                            file_path=file_path,
                            line_number=i,
                            code_snippet=self._get_code_context(lines, i),
                        )
                    )

    def _check_ssl_error_handler(self, content: str, file_path: str) -> None:
        """检测SSL错误处理不当（NETWORK-8）"""
        lines = content.split("\n")

        for pattern in self.DANGEROUS_PATTERNS["ssl_error_ignore"]:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line):
                    self.findings.append(
                        NetworkFinding(
                            requirement_id="NETWORK-8",
                            title="忽略SSL证书错误",
                            description="WebViewClient.onReceivedSslError调用handler.proceed()忽略SSL错误",
                            risk_level=RiskLevel.CRITICAL,
                            category=NetworkCategory.TLS_CONFIG,
                            evidence={
                                "pattern": pattern,
                                "matched_line": line.strip(),
                                "type": "ssl_error_ignored",
                            },
                            remediation="移除handler.proceed()，使用默认行为取消导航",
                            file_path=file_path,
                            line_number=i,
                            code_snippet=self._get_code_context(lines, i),
                        )
                    )

    def _check_trust_manager(self, content: str, file_path: str) -> None:
        """检测信任所有证书的TrustManager（NETWORK-1）"""
        lines = content.split("\n")

        for pattern in self.DANGEROUS_PATTERNS["trust_all_certs"]:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line, re.DOTALL):
                    self.findings.append(
                        NetworkFinding(
                            requirement_id="NETWORK-1",
                            title="自定义TrustManager信任所有证书",
                            description="检测到X509TrustManager空实现，不进行证书验证",
                            risk_level=RiskLevel.CRITICAL,
                            category=NetworkCategory.TLS_CONFIG,
                            evidence={
                                "pattern": pattern,
                                "matched_line": line.strip(),
                                "type": "trust_all_certificates",
                            },
                            remediation="移除自定义TrustManager，使用系统默认证书验证",
                            file_path=file_path,
                            line_number=i,
                            code_snippet=self._get_code_context(lines, i),
                        )
                    )

    def _check_webview_settings(self, content: str, file_path: str) -> None:
        """检测WebView混合内容设置（NETWORK-6）"""
        lines = content.split("\n")

        for pattern in self.DANGEROUS_PATTERNS["webview_mixed"]:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line):
                    self.findings.append(
                        NetworkFinding(
                            requirement_id="NETWORK-6",
                            title="WebView允许混合内容",
                            description="WebView设置为MIXED_CONTENT_ALWAYS_ALLOW，允许HTTPS页面加载HTTP资源",
                            risk_level=RiskLevel.HIGH,
                            category=NetworkCategory.CLEARTEXT,
                            evidence={
                                "pattern": pattern,
                                "matched_line": line.strip(),
                                "type": "webview_mixed_content",
                            },
                            remediation="设置setMixedContentMode(MIXED_CONTENT_NEVER_ALLOW)",
                            file_path=file_path,
                            line_number=i,
                            code_snippet=self._get_code_context(lines, i),
                        )
                    )

    def _check_http_urls(self, content: str, file_path: str) -> None:
        """检测硬编码的HTTP URL（NETWORK-3）"""
        lines = content.split("\n")

        # 排除注释和测试文件
        if "test" in file_path.lower() or "mock" in file_path.lower():
            return

        http_urls = set()

        for i, line in enumerate(lines, 1):
            # 跳过注释行
            if re.match(r"^\s*//", line) or re.match(r"^\s*\*", line):
                continue

            for pattern in self.DANGEROUS_PATTERNS["cleartext_urls"]:
                matches = re.finditer(pattern, line)
                for match in matches:
                    url = match.group(0)
                    # 排除常见的非敏感URL
                    if any(
                        x in url.lower()
                        for x in ["localhost", "127.0.0.1", "10.0.2.2", "schemas.android.com"]
                    ):
                        continue

                    http_urls.add((url, i, line.strip()))

        # 批量添加发现项（避免重复）
        for url, line_num, line_content in http_urls:
            self.findings.append(
                NetworkFinding(
                    requirement_id="NETWORK-3",
                    title="硬编码HTTP URL",
                    description=f"代码中发现明文HTTP URL: {url}",
                    risk_level=RiskLevel.HIGH,
                    category=NetworkCategory.CLEARTEXT,
                    evidence={
                        "url": url,
                        "matched_line": line_content,
                        "type": "hardcoded_http_url",
                    },
                    remediation="将HTTP URL替换为HTTPS，或在network_security_config中明确声明例外",
                    file_path=file_path,
                    line_number=line_num,
                    code_snippet=self._get_code_context(lines, line_num),
                )
            )

    def _get_code_context(self, lines: List[str], line_number: int, context_size: int = 3) -> str:
        """获取代码上下文"""
        start = max(0, line_number - context_size - 1)
        end = min(len(lines), line_number + context_size)
        context_lines = []

        for i in range(start, end):
            prefix = ">>> " if i == line_number - 1 else "    "
            context_lines.append(f"{prefix}{i + 1:4d} | {lines[i]}")

        return "\n".join(context_lines)

    def _generate_report(self) -> Dict[str, Any]:
        """生成分析报告"""
        # 按风险等级分组
        findings_by_risk = {
            RiskLevel.CRITICAL: [],
            RiskLevel.HIGH: [],
            RiskLevel.MEDIUM: [],
            RiskLevel.LOW: [],
            RiskLevel.INFO: [],
        }

        for finding in self.findings:
            findings_by_risk[finding.risk_level].append(finding)

        # 按类别分组
        findings_by_category = {}
        for category in NetworkCategory:
            findings_by_category[category.value] = [
                f for f in self.findings if f.category == category
            ]

        # 计算合规评分
        total_requirements = len(self.REQUIREMENTS)
        violated_requirements = len(set(f.requirement_id for f in self.findings))
        compliance_score = ((total_requirements - violated_requirements) / total_requirements) * 100

        # 生成摘要
        summary = {
            "total_findings": len(self.findings),
            "critical": len(findings_by_risk[RiskLevel.CRITICAL]),
            "high": len(findings_by_risk[RiskLevel.HIGH]),
            "medium": len(findings_by_risk[RiskLevel.MEDIUM]),
            "low": len(findings_by_risk[RiskLevel.LOW]),
            "info": len(findings_by_risk[RiskLevel.INFO]),
            "compliance_score": round(compliance_score, 2),
            "violated_requirements": violated_requirements,
            "total_requirements": total_requirements,
        }

        return {
            "analyzer": "MASVS-NETWORK",
            "version": "1.0.0",
            "timestamp": self._get_timestamp(),
            "summary": summary,
            "findings": [self._finding_to_dict(f) for f in self.findings],
            "findings_by_risk": {
                k.value: [self._finding_to_dict(f) for f in v] for k, v in findings_by_risk.items()
            },
            "findings_by_category": {
                k: [self._finding_to_dict(f) for f in v] for k, v in findings_by_category.items()
            },
            "requirements": [self._requirement_to_dict(r) for r in self.REQUIREMENTS],
        }

    def _finding_to_dict(self, finding: NetworkFinding) -> Dict[str, Any]:
        """转换Finding为字典"""
        return {
            "requirement_id": finding.requirement_id,
            "title": finding.title,
            "description": finding.description,
            "risk_level": finding.risk_level.value,
            "category": finding.category.value,
            "evidence": finding.evidence,
            "remediation": finding.remediation,
            "file_path": finding.file_path,
            "line_number": finding.line_number,
            "code_snippet": finding.code_snippet,
        }

    def _requirement_to_dict(self, requirement: NetworkRequirement) -> Dict[str, Any]:
        """转换Requirement为字典"""
        return {
            "id": requirement.id,
            "title": requirement.title,
            "description": requirement.description,
            "category": requirement.category.value,
            "risk_level": requirement.risk_level.value,
            "remediation": requirement.remediation,
            "references": requirement.references,
        }

    @staticmethod
    def _get_timestamp() -> str:
        """获取ISO 8601格式时间戳"""
        from datetime import datetime

        return datetime.now(UTC).isoformat()


# CLI接口
if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python masvs_network_analyzer.py <decompiled_dir> [output_json]")
        sys.exit(1)

    decompiled_dir = sys.argv[1]
    output_file = sys.argv[2] if len(sys.argv) > 2 else None

    analyzer = MASVSNetworkAnalyzer()
    result = analyzer.analyze(decompiled_dir)

    if output_file:
        Path(output_file).write_text(json.dumps(result, indent=2, ensure_ascii=False))
        print(f"分析完成，结果已保存到: {output_file}")
    else:
        print(json.dumps(result, indent=2, ensure_ascii=False))

    # 打印摘要
    summary = result["summary"]
    print("\n=== MASVS-NETWORK 分析摘要 ===")
    print(f"合规评分: {summary['compliance_score']}%")
    print(f"总发现项: {summary['total_findings']}")
    print(f"  严重: {summary['critical']}")
    print(f"  高危: {summary['high']}")
    print(f"  中危: {summary['medium']}")
    print(f"违规要求: {summary['violated_requirements']}/{summary['total_requirements']}")

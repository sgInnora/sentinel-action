"""absorption #46: APKDeepLens 规则集模式吸收 (B 口径)

APKDeepLens (MIT, 直取) — Android APK 漏洞扫描
模式吸收: 正则规则集 + MITRE ATT&CK 映射 + HTML 报告模板
消费方: scan_manifest_rules() 供 APK 快速审计管线消费
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class RegexRule:
    """APKDeepLens 风格正则规则"""

    rule_id: str  # 规则 ID (如 "MT10-CODE-001")
    category: str  # 漏洞类别 (如 "code", "manifest", "network")
    pattern: re.Pattern  # 正则模式
    severity: str  # HIGH | MEDIUM | LOW
    description: str
    mitre_mapping: str = ""  # MITRE ATT&CK 映射 (如 "T1404")
    cwe: str = ""  # CWE 映射 (如 "CWE-798")


# 内置规则集 (MT10 = Mobile Top 10, 映射 OWASP MASVS)
BUILTIN_RULES: List[RegexRule] = [
    # M1: 凭据硬编码
    RegexRule(
        rule_id="MT10-CRED-001",
        category="code",
        pattern=re.compile(
            r'(?:password|passwd|pwd|secret|api_?key|token)\s*[=:]\s*["\'][^"\']{8,}["\']',
            re.IGNORECASE,
        ),
        severity="HIGH",
        description="Hardcoded credential detected",
        mitre_mapping="T1552.001",
        cwe="CWE-798",
    ),
    # M2: 证书验证绕过
    RegexRule(
        rule_id="MT10-CERT-001",
        category="network",
        pattern=re.compile(
            r"(?:checkServerTrusted|onReceivedSslError|setHostnameVerifier).*?(?:return\s+true|PROCEED)",
            re.IGNORECASE | re.DOTALL,
        ),
        severity="HIGH",
        description="SSL certificate validation bypass",
        mitre_mapping="T1557",
        cwe="CWE-295",
    ),
    # M3: 导出组件
    RegexRule(
        rule_id="MT10-MANIFEST-001",
        category="manifest",
        pattern=re.compile(
            r'android:exported\s*=\s*"true"',
        ),
        severity="MEDIUM",
        description="Exported component without permission check",
        mitre_mapping="T1409",
        cwe="CWE-926",
    ),
    # M4: 调试模式
    RegexRule(
        rule_id="MT10-DEBUG-001",
        category="manifest",
        pattern=re.compile(r'android:debuggable\s*=\s*"true"'),
        severity="MEDIUM",
        description="Debug mode enabled in release build",
        mitre_mapping="",
        cwe="CWE-489",
    ),
    # M5: 明文 HTTP
    RegexRule(
        rule_id="MT10-NET-001",
        category="network",
        pattern=re.compile(r'android:usesCleartextTraffic\s*=\s*"true"'),
        severity="MEDIUM",
        description="Cleartext HTTP traffic allowed",
        mitre_mapping="T1040",
        cwe="CWE-319",
    ),
    # M6: 日志泄露
    RegexRule(
        rule_id="MT10-LOG-001",
        category="code",
        pattern=re.compile(
            r"Log\.(?:d|e|i|v|w)\s*\([^)]*(?:password|token|secret|key)[^)]*\)",
            re.IGNORECASE,
        ),
        severity="MEDIUM",
        description="Sensitive data in log output",
        mitre_mapping="",
        cwe="CWE-532",
    ),
    # M7: WebView JS 桥
    RegexRule(
        rule_id="MT10-WEBVIEW-001",
        category="code",
        pattern=re.compile(
            r"addJavascriptInterface\s*\(",
        ),
        severity="HIGH",
        description="JavaScript bridge exposed (potential RCE)",
        mitre_mapping="T1189",
        cwe="CWE-749",
    ),
    # M8: root 检测缺失 (启发式)
    RegexRule(
        rule_id="MT10-ROOT-001",
        category="code",
        pattern=re.compile(
            r'(?:/system/(?:bin|app)/su|/system/xbin/su|"com\.koushikdutta\.superuser")',
        ),
        severity="LOW",
        description="Root detection reference (check if bypassed)",
        mitre_mapping="T1636",
        cwe="",
    ),
    # M9: 内容提供者
    RegexRule(
        rule_id="MT10-PROVIDER-001",
        category="manifest",
        pattern=re.compile(
            r'<provider[^>]*android:exported\s*=\s*"true"[^>]*(?!android:permission)[^>]*>',
        ),
        severity="HIGH",
        description="Exported content provider without permission",
        mitre_mapping="T1409",
        cwe="CWE-926",
    ),
    # M10: 备份允许
    RegexRule(
        rule_id="MT10-BACKUP-001",
        category="manifest",
        pattern=re.compile(r'android:allowBackup\s*=\s*"true"'),
        severity="LOW",
        description="Backup allowed (sensitive data may leak)",
        mitre_mapping="T1005",
        cwe="CWE-530",
    ),
]


def scan_manifest_rules(
    content: str, rules: Optional[List[RegexRule]] = None
) -> List[Dict[str, Any]]:
    """用规则集扫描内容 (AndroidManifest.xml 或代码)。

    Args:
        content: 待扫描文本
        rules: 自定义规则 (默认内置 MT10 规则集)

    Returns:
        匹配结果列表
    """
    if rules is None:
        rules = BUILTIN_RULES

    findings = []
    for rule in rules:
        for match in rule.pattern.finditer(content):
            findings.append(
                {
                    "rule_id": rule.rule_id,
                    "category": rule.category,
                    "severity": rule.severity,
                    "description": rule.description,
                    "mitre": rule.mitre_mapping,
                    "cwe": rule.cwe,
                    "match": match.group(0)[:200],  # 截断长匹配
                    "position": match.start(),
                }
            )
    return findings


def scan_file(file_path: str) -> List[Dict[str, Any]]:
    """扫描文件。"""
    path = Path(file_path)
    if not path.exists():
        return []
    return scan_manifest_rules(path.read_text(errors="ignore"))


def generate_html_report(findings: List[Dict[str, Any]], title: str = "APKDeepLens Report") -> str:
    """生成 HTML 报告 (APKDeepLens 模板模式)。"""
    severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    sorted_findings = sorted(findings, key=lambda f: severity_order.get(f["severity"], 3))

    rows = ""
    for f in sorted_findings:
        color = {"HIGH": "#ff4444", "MEDIUM": "#ffaa00", "LOW": "#888888"}.get(
            f["severity"], "#888"
        )
        rows += f"""
        <tr>
            <td style="color:{color};font-weight:bold">{f["severity"]}</td>
            <td>{f["rule_id"]}</td>
            <td>{f["description"]}</td>
            <td>{f.get("cwe", "")}</td>
            <td>{f.get("mitre", "")}</td>
            <td><code>{f["match"][:80]}</code></td>
        </tr>"""

    return f"""<!DOCTYPE html>
<html>
<head><title>{title}</title>
<style>
body {{ font-family: -apple-system, sans-serif; margin: 2em; background: #1a1a2e; color: #eee; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ padding: 8px 12px; text-align: left; border-bottom: 1px solid #333; }}
th {{ background: #16213e; }}
code {{ color: #0f0; font-size: 0.9em; }}
</style></head>
<body>
<h1>{title}</h1>
<p>Total findings: <strong>{len(findings)}</strong></p>
<table>
<tr><th>Severity</th><th>Rule</th><th>Description</th><th>CWE</th><th>MITRE</th><th>Match</th></tr>
{rows}
</table>
</body></html>"""


__all__ = [
    "RegexRule",
    "BUILTIN_RULES",
    "scan_manifest_rules",
    "scan_file",
    "generate_html_report",
]

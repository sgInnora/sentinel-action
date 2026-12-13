"""
OWASP MASVS 2.1 MASVS-PLATFORM类别安全分析器

检测Android平台层面的安全问题，包括：
- WebView安全配置
- 进程间通信（IPC）安全
- Deep Link验证
- ContentProvider安全
- BroadcastReceiver安全
- Intent安全
"""

import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from src.domain.types import Severity


class PlatformCategory(Enum):
    """平台安全类别"""

    WEBVIEW = "webview"
    IPC = "ipc"
    DEEP_LINK = "deep_link"
    CONTENT_PROVIDER = "content_provider"
    BROADCAST = "broadcast"
    INTENT = "intent"


@dataclass
class PlatformRequirement:
    """MASVS-PLATFORM安全要求"""

    id: str
    category: PlatformCategory
    title: str
    description: str
    severity: Severity
    check_method: str
    remediation: str


@dataclass
class SecurityFinding:
    """安全发现"""

    requirement_id: str
    category: PlatformCategory
    severity: Severity
    title: str
    description: str
    location: str
    evidence: str
    remediation: str
    cwe_id: Optional[str] = None
    owasp_mobile: Optional[str] = None


@dataclass
class PlatformAnalysisResult:
    """平台分析结果"""

    passed: List[str] = field(default_factory=list)
    failed: List[SecurityFinding] = field(default_factory=list)
    warnings: List[SecurityFinding] = field(default_factory=list)
    not_applicable: List[str] = field(default_factory=list)

    @property
    def total_issues(self) -> int:
        return len(self.failed) + len(self.warnings)

    @property
    def compliance_score(self) -> float:
        total = len(self.passed) + len(self.failed) + len(self.warnings)
        if total == 0:
            return 100.0
        return (len(self.passed) / total) * 100.0


# MASVS-PLATFORM要求定义
PLATFORM_REQUIREMENTS = [
    PlatformRequirement(
        id="PLATFORM-1",
        category=PlatformCategory.WEBVIEW,
        title="WebView JavaScript接口安全",
        description="WebView不应启用JavaScript接口（addJavascriptInterface）处理敏感内容",
        severity=Severity.HIGH,
        check_method="_check_webview_javascript",
        remediation="移除addJavascriptInterface或使用@JavascriptInterface注解限制暴露",
    ),
    PlatformRequirement(
        id="PLATFORM-2",
        category=PlatformCategory.DEEP_LINK,
        title="Deep Link输入验证",
        description="Deep Links应验证输入参数以防止注入攻击",
        severity=Severity.HIGH,
        check_method="_check_deep_link_validation",
        remediation="使用Android App Links验证域名，验证所有URI参数",
    ),
    PlatformRequirement(
        id="PLATFORM-3",
        category=PlatformCategory.CONTENT_PROVIDER,
        title="ContentProvider访问控制",
        description="ContentProvider不应对外暴露（exported=false）除非必需",
        severity=Severity.CRITICAL,
        check_method="_check_content_provider_export",
        remediation='设置android:exported="false"或使用权限保护',
    ),
    PlatformRequirement(
        id="PLATFORM-4",
        category=PlatformCategory.BROADCAST,
        title="BroadcastReceiver权限保护",
        description="BroadcastReceiver应使用权限保护防止恶意广播",
        severity=Severity.MEDIUM,
        check_method="_check_broadcast_protection",
        remediation="使用android:permission属性或LocalBroadcastManager",
    ),
    PlatformRequirement(
        id="PLATFORM-5",
        category=PlatformCategory.INTENT,
        title="Intent敏感数据保护",
        description="Intent不应携带敏感数据到外部组件",
        severity=Severity.HIGH,
        check_method="_check_intent_data_leak",
        remediation="使用显式Intent或加密敏感数据",
    ),
    PlatformRequirement(
        id="PLATFORM-6",
        category=PlatformCategory.WEBVIEW,
        title="WebView文件访问限制",
        description="WebView不应允许文件访问（setAllowFileAccess）",
        severity=Severity.MEDIUM,
        check_method="_check_webview_file_access",
        remediation="调用setAllowFileAccess(false)禁用文件访问",
    ),
]


class MASVSPlatformAnalyzer:
    """OWASP MASVS 2.1 MASVS-PLATFORM安全分析器"""

    def __init__(self, apk_path: str) -> None:
        """
        初始化分析器

        Args:
            apk_path: APK文件路径
        """
        self.apk_path = Path(apk_path)
        self.result = PlatformAnalysisResult()
        self.manifest_tree: Optional[ET.Element] = None
        self.smali_files: Dict[str, str] = {}
        self.java_files: Dict[str, str] = {}

    def analyze(self) -> PlatformAnalysisResult:
        """
        执行完整的平台安全分析

        Returns:
            PlatformAnalysisResult: 分析结果
        """
        # 加载APK内容
        self._load_apk_contents()

        # 执行所有检查
        for requirement in PLATFORM_REQUIREMENTS:
            check_method = getattr(self, requirement.check_method, None)
            if check_method:
                try:
                    check_method(requirement)
                except Exception as e:
                    # 检查失败，记录为警告
                    finding = SecurityFinding(
                        requirement_id=requirement.id,
                        category=requirement.category,
                        severity=Severity.INFO,
                        title=f"检查失败: {requirement.title}",
                        description=f"执行检查时发生错误: {e!s}",
                        location="N/A",
                        evidence=str(e),
                        remediation="请手动检查此项",
                    )
                    self.result.warnings.append(finding)

        return self.result

    def _load_apk_contents(self) -> None:
        """加载APK内容（Manifest和代码文件）"""
        try:
            with zipfile.ZipFile(self.apk_path, "r") as apk:
                # 加载AndroidManifest.xml（假设已解码）
                manifest_candidates = [
                    "AndroidManifest.xml",
                    "original/AndroidManifest.xml",
                    "res/AndroidManifest.xml",
                ]

                for candidate in manifest_candidates:
                    try:
                        manifest_data = apk.read(candidate)
                        self.manifest_tree = ET.fromstring(manifest_data)
                        break
                    except (KeyError, ET.ParseError):
                        continue

                # 加载Smali文件（反编译后）
                for file_info in apk.filelist:
                    if file_info.filename.endswith(".smali"):
                        content = apk.read(file_info.filename).decode("utf-8", errors="ignore")
                        self.smali_files[file_info.filename] = content
                    elif file_info.filename.endswith(".java"):
                        content = apk.read(file_info.filename).decode("utf-8", errors="ignore")
                        self.java_files[file_info.filename] = content
        except Exception as e:
            raise RuntimeError(f"加载APK内容失败: {e!s}")

    def _check_webview_javascript(self, requirement: PlatformRequirement) -> None:
        """检测WebView JavaScript接口使用"""
        vulnerable_patterns = [
            r"addJavascriptInterface\s*\(",
            r"\.addJavascriptInterface\s*\(",
        ]

        findings: List[Tuple[str, str, str]] = []

        # 检查Smali代码
        for filename, content in self.smali_files.items():
            for pattern in vulnerable_patterns:
                matches = re.finditer(pattern, content, re.IGNORECASE)
                for match in matches:
                    # 提取上下文
                    start = max(0, match.start() - 100)
                    end = min(len(content), match.end() + 100)
                    context = content[start:end]
                    findings.append((filename, match.group(), context))

        # 检查Java代码
        for filename, content in self.java_files.items():
            for pattern in vulnerable_patterns:
                matches = re.finditer(pattern, content, re.IGNORECASE)
                for match in matches:
                    start = max(0, match.start() - 100)
                    end = min(len(content), match.end() + 100)
                    context = content[start:end]
                    findings.append((filename, match.group(), context))

        if findings:
            for filename, matched_text, context in findings:
                finding = SecurityFinding(
                    requirement_id=requirement.id,
                    category=requirement.category,
                    severity=requirement.severity,
                    title=requirement.title,
                    description=f"{requirement.description}\n发现addJavascriptInterface使用",
                    location=filename,
                    evidence=f"匹配文本: {matched_text}\n上下文:\n{context[:200]}...",
                    remediation=requirement.remediation,
                    cwe_id="CWE-749",
                    owasp_mobile="M1",
                )
                self.result.failed.append(finding)
        else:
            self.result.passed.append(requirement.id)

    def _check_deep_link_validation(self, requirement: PlatformRequirement) -> None:
        """检测Deep Link参数验证"""
        if self.manifest_tree is None:
            self.result.not_applicable.append(requirement.id)
            return

        # 查找所有intent-filter
        ns = {"android": "http://schemas.android.com/apk/res/android"}
        intent_filters = self.manifest_tree.findall(".//intent-filter", ns)

        vulnerable_deep_links: List[Tuple[str, str]] = []

        for intent_filter in intent_filters:
            # 检查是否包含VIEW action和BROWSABLE category（Deep Link标志）
            actions = intent_filter.findall("action", ns)
            categories = intent_filter.findall("category", ns)
            data_elements = intent_filter.findall("data", ns)

            has_view = any(
                a.get("{http://schemas.android.com/apk/res/android}name")
                == "android.intent.action.VIEW"
                for a in actions
            )
            has_browsable = any(
                c.get("{http://schemas.android.com/apk/res/android}name")
                == "android.intent.category.BROWSABLE"
                for c in categories
            )

            if has_view and has_browsable and data_elements:
                # 这是一个Deep Link
                parent_activity = intent_filter.find("..")
                activity_name = parent_activity.get(
                    "{http://schemas.android.com/apk/res/android}name", "Unknown"
                )

                for data in data_elements:
                    scheme = data.get("{http://schemas.android.com/apk/res/android}scheme", "")
                    host = data.get("{http://schemas.android.com/apk/res/android}host", "")

                    # 检查是否有autoVerify（Android App Links验证）
                    auto_verify = intent_filter.get(
                        "{http://schemas.android.com/apk/res/android}autoVerify", "false"
                    )

                    if auto_verify != "true":
                        vulnerable_deep_links.append(
                            (
                                activity_name,
                                f"scheme={scheme}, host={host}, autoVerify={auto_verify}",
                            )
                        )

        if vulnerable_deep_links:
            for activity, link_info in vulnerable_deep_links:
                finding = SecurityFinding(
                    requirement_id=requirement.id,
                    category=requirement.category,
                    severity=requirement.severity,
                    title=requirement.title,
                    description=f"{requirement.description}\nActivity: {activity}缺少autoVerify验证",
                    location=f"AndroidManifest.xml - {activity}",
                    evidence=f"Deep Link配置: {link_info}",
                    remediation=requirement.remediation,
                    cwe_id="CWE-20",
                    owasp_mobile="M1",
                )
                self.result.failed.append(finding)
        else:
            self.result.passed.append(requirement.id)

    def _check_content_provider_export(self, requirement: PlatformRequirement) -> None:
        """检测ContentProvider暴露风险"""
        if self.manifest_tree is None:
            self.result.not_applicable.append(requirement.id)
            return

        ns = {"android": "http://schemas.android.com/apk/res/android"}
        providers = self.manifest_tree.findall(".//provider", ns)

        vulnerable_providers: List[Tuple[str, str]] = []

        for provider in providers:
            name = provider.get("{http://schemas.android.com/apk/res/android}name", "Unknown")
            exported = provider.get(
                "{http://schemas.android.com/apk/res/android}exported", "default"
            )
            permission = provider.get(
                "{http://schemas.android.com/apk/res/android}permission", None
            )

            # Android API 17+默认exported=false（除非有intent-filter）
            # 这里保守检查：exported=true且无权限保护
            if exported == "true" and not permission:
                authorities = provider.get(
                    "{http://schemas.android.com/apk/res/android}authorities", ""
                )
                vulnerable_providers.append((name, authorities))

        if vulnerable_providers:
            for name, authorities in vulnerable_providers:
                finding = SecurityFinding(
                    requirement_id=requirement.id,
                    category=requirement.category,
                    severity=requirement.severity,
                    title=requirement.title,
                    description=f"{requirement.description}\nContentProvider: {name}已暴露且无权限保护",
                    location=f"AndroidManifest.xml - {name}",
                    evidence=f"exported=true, authorities={authorities}, permission=None",
                    remediation=requirement.remediation,
                    cwe_id="CWE-927",
                    owasp_mobile="M2",
                )
                self.result.failed.append(finding)
        else:
            self.result.passed.append(requirement.id)

    def _check_broadcast_protection(self, requirement: PlatformRequirement) -> None:
        """检测BroadcastReceiver权限保护"""
        if self.manifest_tree is None:
            self.result.not_applicable.append(requirement.id)
            return

        ns = {"android": "http://schemas.android.com/apk/res/android"}
        receivers = self.manifest_tree.findall(".//receiver", ns)

        vulnerable_receivers: List[Tuple[str, str]] = []

        for receiver in receivers:
            name = receiver.get("{http://schemas.android.com/apk/res/android}name", "Unknown")
            exported = receiver.get(
                "{http://schemas.android.com/apk/res/android}exported", "default"
            )
            permission = receiver.get(
                "{http://schemas.android.com/apk/res/android}permission", None
            )

            # 检查是否有intent-filter（隐式暴露）
            intent_filters = receiver.findall("intent-filter", ns)
            has_intent_filter = len(intent_filters) > 0

            # 风险条件：exported=true或有intent-filter，且无权限保护
            if (exported == "true" or has_intent_filter) and not permission:
                actions = []
                for intent_filter in intent_filters:
                    action_elements = intent_filter.findall("action", ns)
                    actions.extend(
                        [
                            a.get("{http://schemas.android.com/apk/res/android}name", "")
                            for a in action_elements
                        ]
                    )
                vulnerable_receivers.append((name, ", ".join(actions) if actions else "N/A"))

        if vulnerable_receivers:
            for name, actions in vulnerable_receivers:
                finding = SecurityFinding(
                    requirement_id=requirement.id,
                    category=requirement.category,
                    severity=requirement.severity,
                    title=requirement.title,
                    description=f"{requirement.description}\nBroadcastReceiver: {name}无权限保护",
                    location=f"AndroidManifest.xml - {name}",
                    evidence=f"Actions: {actions}, permission=None",
                    remediation=requirement.remediation,
                    cwe_id="CWE-927",
                    owasp_mobile="M2",
                )
                self.result.failed.append(finding)
        else:
            self.result.passed.append(requirement.id)

    def _check_intent_data_leak(self, requirement: PlatformRequirement) -> None:
        """检测Intent敏感数据泄露"""
        # 搜索隐式Intent + putExtra敏感数据模式
        sensitive_keywords = [
            "password",
            "token",
            "secret",
            "key",
            "auth",
            "credential",
            "pin",
            "credit",
            "card",
            "ssn",
            "account",
        ]

        vulnerable_patterns = [
            r"new\s+Intent\s*\(",  # Java: new Intent()
            r"Intent\s+\w+\s*=\s*new\s+Intent\s*\(",
        ]

        findings: List[Tuple[str, str, str]] = []

        # 检查Java代码
        for filename, content in self.java_files.items():
            for pattern in vulnerable_patterns:
                matches = re.finditer(pattern, content, re.IGNORECASE)
                for match in matches:
                    # 提取Intent创建后200字符（通常包含putExtra调用）
                    start = match.start()
                    end = min(len(content), match.end() + 500)
                    context = content[start:end]

                    # 检查是否是隐式Intent（无setComponent/setClass）
                    is_implicit = "setComponent" not in context and "setClass" not in context

                    # 检查putExtra敏感数据
                    has_sensitive_data = any(
                        re.search(rf"putExtra\s*\([^)]*{keyword}", context, re.IGNORECASE)
                        for keyword in sensitive_keywords
                    )

                    if is_implicit and has_sensitive_data:
                        findings.append((filename, match.group(), context))

        # 检查Smali代码（简化版）
        for filename, content in self.smali_files.items():
            if "Landroid/content/Intent;" in content:
                for keyword in sensitive_keywords:
                    if re.search(rf"const-string.*{keyword}", content, re.IGNORECASE):
                        findings.append((filename, "Intent creation", content[:500]))
                        break

        if findings:
            for filename, matched_text, context in findings[:5]:  # 限制报告数量
                finding = SecurityFinding(
                    requirement_id=requirement.id,
                    category=requirement.category,
                    severity=requirement.severity,
                    title=requirement.title,
                    description=f"{requirement.description}\n隐式Intent可能泄露敏感数据",
                    location=filename,
                    evidence=f"匹配文本: {matched_text}\n上下文:\n{context[:300]}...",
                    remediation=requirement.remediation,
                    cwe_id="CWE-927",
                    owasp_mobile="M2",
                )
                self.result.failed.append(finding)
        else:
            self.result.passed.append(requirement.id)

    def _check_webview_file_access(self, requirement: PlatformRequirement) -> None:
        """检测WebView文件访问配置"""
        vulnerable_patterns = [
            r"setAllowFileAccess\s*\(\s*true\s*\)",
            r"setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)",
            r"setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)",
        ]

        findings: List[Tuple[str, str, str]] = []

        # 检查Java代码
        for filename, content in self.java_files.items():
            if "WebView" in content or "WebSettings" in content:
                for pattern in vulnerable_patterns:
                    matches = re.finditer(pattern, content, re.IGNORECASE)
                    for match in matches:
                        start = max(0, match.start() - 100)
                        end = min(len(content), match.end() + 100)
                        context = content[start:end]
                        findings.append((filename, match.group(), context))

        # 检查Smali代码
        for filename, content in self.smali_files.items():
            if "Landroid/webkit/WebSettings;" in content:
                for pattern in [r"setAllowFileAccess.*const/4 v\d+, 0x1"]:
                    matches = re.finditer(pattern, content, re.IGNORECASE)
                    for match in matches:
                        start = max(0, match.start() - 100)
                        end = min(len(content), match.end() + 100)
                        context = content[start:end]
                        findings.append((filename, match.group(), context))

        if findings:
            for filename, matched_text, context in findings:
                finding = SecurityFinding(
                    requirement_id=requirement.id,
                    category=requirement.category,
                    severity=requirement.severity,
                    title=requirement.title,
                    description=f"{requirement.description}\nWebView启用了文件访问",
                    location=filename,
                    evidence=f"匹配文本: {matched_text}\n上下文:\n{context[:200]}...",
                    remediation=requirement.remediation,
                    cwe_id="CWE-922",
                    owasp_mobile="M1",
                )
                self.result.failed.append(finding)
        else:
            self.result.passed.append(requirement.id)


def analyze_platform_security(apk_path: str) -> Dict:
    """
    执行MASVS-PLATFORM安全分析

    Args:
        apk_path: APK文件路径

    Returns:
        Dict: 分析结果字典
    """
    analyzer = MASVSPlatformAnalyzer(apk_path)
    result = analyzer.analyze()

    return {
        "category": "MASVS-PLATFORM",
        "compliance_score": result.compliance_score,
        "total_checks": len(PLATFORM_REQUIREMENTS),
        "passed": len(result.passed),
        "failed": len(result.failed),
        "warnings": len(result.warnings),
        "not_applicable": len(result.not_applicable),
        "findings": [
            {
                "requirement_id": f.requirement_id,
                "category": f.category.value,
                "severity": f.severity.value,
                "title": f.title,
                "description": f.description,
                "location": f.location,
                "evidence": f.evidence,
                "remediation": f.remediation,
                "cwe_id": f.cwe_id,
                "owasp_mobile": f.owasp_mobile,
            }
            for f in result.failed + result.warnings
        ],
    }

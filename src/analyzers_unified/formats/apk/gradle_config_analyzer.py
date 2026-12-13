#!/usr/bin/env python3
"""
Gradle 配置安全分析器 (A9)
===========================

分析 APK 中的 build.gradle 配置，检测安全问题。

分析能力:
- minSdkVersion 过低检测 (<21有安全风险)
- 不安全的依赖版本检测
- debuggable=true 检测
- 缺少 ProGuard/R8 配置
- 不安全的签名配置
- 自定义 Lint 规则检查
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


# ─── 枚举类型 ─────────────────────────────────────────────────────


class GradleIssueSeverity(Enum):
    """问题严重性"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class GradleIssueType(Enum):
    """问题类型"""

    LOW_MIN_SDK = "low_min_sdk"
    LOW_TARGET_SDK = "low_target_sdk"
    DEBUGGABLE_TRUE = "debuggable_true"
    MISSING_PROGUARD = "missing_proguard"
    INSECURE_DEPENDENCY = "insecure_dependency"
    UNSAFE_SIGNING = "unsafe_signing"
    MISSING_LINT_CHECK = "missing_lint_check"
    CLEARTEXT_TRAFFIC = "cleartext_traffic"
    WEAK_CRYPTO = "weak_crypto"
    INSECURE_WEBVIEW = "insecure_webview"


# ─── 数据类 ────────────────────────────────────────────────────────


@dataclass
class BuildConfig:
    """构建配置信息"""

    compile_sdk: Optional[int] = None
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    debuggable: Optional[bool] = None
    proguard_enabled: bool = False
    r8_enabled: bool = False
    cleartext_allowed: bool = False
    has_network_security_config: bool = False


@dataclass
class Dependency:
    """依赖信息"""

    group: str
    artifact: str
    version: str
    is_insecure: bool = False
    reason: str = ""

    @property
    def full_name(self) -> str:
        return f"{self.group}:{self.artifact}:{self.version}"


@dataclass
class GradleFinding:
    """Gradle 发现"""

    issue_type: GradleIssueType
    severity: GradleIssueSeverity
    description: str
    evidence: str
    cwe: Optional[str] = None
    recommendation: str = ""


@dataclass
class GradleAnalysisResult:
    """分析结果"""

    findings: List[GradleFinding] = field(default_factory=list)
    config: Optional[BuildConfig] = None
    dependencies: List[Dependency] = field(default_factory=list)
    raw_content: str = ""

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        severity_counts = {sev.value: 0 for sev in GradleIssueSeverity}
        for finding in self.findings:
            severity_counts[finding.severity.value] += 1

        return {
            "total_findings": len(self.findings),
            "severity_counts": severity_counts,
            "config": {
                "min_sdk": self.config.min_sdk if self.config else None,
                "target_sdk": self.config.target_sdk if self.config else None,
                "debuggable": self.config.debuggable if self.config else None,
                "proguard_enabled": self.config.proguard_enabled if self.config else False,
            },
            "dependency_count": len(self.dependencies),
            "insecure_dependencies": len([d for d in self.dependencies if d.is_insecure]),
        }


# ─── 已知不安全依赖库 ──────────────────────────────────────────────────

INSECURE_DEPENDENCIES = {
    "org.apache.commons:commons-fileupload": {
        "unsafe_versions": ["<1.3.3"],
        "reason": "CVE-2016-3087 and CVE-2016-1000031",
        "cwe": "CWE-434",
    },
    "org.apache.struts:struts-core": {
        "unsafe_versions": ["<2.3.20"],
        "reason": "Multiple RCE vulnerabilities",
        "cwe": "CWE-95",
    },
    "junit:junit": {
        "unsafe_versions": ["<4.11"],
        "reason": "Vulnerable version included in debuggable APK",
        "cwe": "CWE-1104",
    },
    "com.google.code.gson:gson": {
        "unsafe_versions": ["<2.8.5"],
        "reason": "Deserialization vulnerability",
        "cwe": "CWE-502",
    },
    "org.json:json": {
        "unsafe_versions": ["<20190729"],
        "reason": "DoS vulnerability in parsing",
        "cwe": "CWE-400",
    },
}

# MinSDK安全基准
MIN_SDK_BASELINE = 21  # Android 5.0 (API 21) 是开始有现代安全特性
TARGET_SDK_BASELINE = 33  # 应至少针对 Android 13 开发


# ─── 分析器 ───────────────────────────────────────────────────────


class GradleConfigAnalyzer:
    """Gradle 配置分析器"""

    def __init__(self) -> None:
        self.result = GradleAnalysisResult()

    def analyze(self, gradle_content: str) -> GradleAnalysisResult:
        """分析 build.gradle 内容

        Args:
            gradle_content: build.gradle 文件内容（字符串）

        Returns:
            分析结果
        """
        self.result = GradleAnalysisResult(raw_content=gradle_content)
        self.result.config = BuildConfig()

        # 提取配置
        self._extract_sdk_versions()
        self._extract_debuggable()
        self._extract_proguard_config()
        self._extract_dependencies()
        self._extract_network_security()

        # 检查问题
        self._check_low_sdk_versions()
        self._check_debuggable()
        self._check_missing_proguard()
        self._check_insecure_dependencies()
        self._check_signing_config()
        self._check_network_security()

        return self.result

    def analyze_bytes(self, data: bytes) -> GradleAnalysisResult:
        """分析 bytes 形式的内容"""
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            content = data.decode("latin-1")
        return self.analyze(content)

    def _extract_sdk_versions(self) -> None:
        """提取 SDK 版本"""
        content = self.result.raw_content

        # minSdkVersion
        min_match = re.search(r"minSdkVersion\s*=?\s*(\d+)", content)
        if min_match:
            self.result.config.min_sdk = int(min_match.group(1))

        # targetSdkVersion
        target_match = re.search(r"targetSdkVersion\s*=?\s*(\d+)", content)
        if target_match:
            self.result.config.target_sdk = int(target_match.group(1))

        # compileSdkVersion
        compile_match = re.search(r"compileSdkVersion\s*=?\s*(\d+)", content)
        if compile_match:
            self.result.config.compile_sdk = int(compile_match.group(1))

    def _extract_debuggable(self) -> None:
        """提取 debuggable 配置"""
        content = self.result.raw_content

        # 查找 debuggable = true/false 或 debuggable true/false
        debug_match = re.search(r"debuggable\s*(?:=\s*)?(true|false)", content, re.IGNORECASE)
        if debug_match:
            self.result.config.debuggable = debug_match.group(1).lower() == "true"

    def _extract_proguard_config(self) -> None:
        """提取 ProGuard/R8 配置"""
        content = self.result.raw_content

        # 检查 minifyEnabled 和 shrinkResources (支持 = 或没有 =)
        if re.search(r"minifyEnabled\s*(?:=\s*)?true", content, re.IGNORECASE):
            self.result.config.proguard_enabled = True

        if re.search(r"shrinkResources\s*(?:=\s*)?true", content, re.IGNORECASE):
            self.result.config.r8_enabled = True

    def _extract_dependencies(self) -> None:
        """提取依赖"""
        content = self.result.raw_content

        # 匹配 implementation/api 依赖: 'group:artifact:version' 或 "group:artifact:version"
        dep_patterns = [
            r"(?:implementation|api|testImplementation)\s*['\"]([^'\"]+)['\"]",
            r"(?:implementation|api|testImplementation)\(.*?\s*['\"]([^'\"]+)['\"]",
        ]

        seen = set()
        for pattern in dep_patterns:
            for match in re.finditer(pattern, content):
                dep_str = match.group(1)
                if ":" in dep_str and dep_str not in seen:
                    seen.add(dep_str)
                    parts = dep_str.split(":")
                    if len(parts) >= 3:
                        group = parts[0]
                        artifact = parts[1]
                        version = parts[2]
                        dep = Dependency(group=group, artifact=artifact, version=version)
                        self.result.dependencies.append(dep)

    def _extract_network_security(self) -> None:
        """提取网络安全配置"""
        content = self.result.raw_content

        if "networkSecurityConfig" in content:
            self.result.config.has_network_security_config = True

        if "cleartextTrafficPermitted" in content or "cleartext" in content.lower():
            self.result.config.cleartext_allowed = True

    def _check_low_sdk_versions(self) -> None:
        """检查 SDK 版本过低"""
        if not self.result.config:
            return

        # 检查 minSdkVersion
        if self.result.config.min_sdk and self.result.config.min_sdk < MIN_SDK_BASELINE:
            finding = GradleFinding(
                issue_type=GradleIssueType.LOW_MIN_SDK,
                severity=GradleIssueSeverity.HIGH,
                description=f"minSdkVersion set to {self.result.config.min_sdk}, which is below security baseline (API {MIN_SDK_BASELINE})",
                evidence=f"minSdkVersion = {self.result.config.min_sdk}",
                cwe="CWE-1104",
                recommendation=f"升级 minSdkVersion 至少到 {MIN_SDK_BASELINE} (Android 5.0) 以获得现代安全特性",
            )
            self.result.findings.append(finding)

        # 检查 targetSdkVersion
        if self.result.config.target_sdk and self.result.config.target_sdk < TARGET_SDK_BASELINE:
            finding = GradleFinding(
                issue_type=GradleIssueType.LOW_TARGET_SDK,
                severity=GradleIssueSeverity.MEDIUM,
                description=f"targetSdkVersion set to {self.result.config.target_sdk}, which is outdated",
                evidence=f"targetSdkVersion = {self.result.config.target_sdk}",
                cwe="CWE-1104",
                recommendation=f"升级 targetSdkVersion 至少到 {TARGET_SDK_BASELINE} (Android 13)",
            )
            self.result.findings.append(finding)

    def _check_debuggable(self) -> None:
        """检查 debuggable 配置"""
        if not self.result.config:
            return

        if self.result.config.debuggable is True:
            finding = GradleFinding(
                issue_type=GradleIssueType.DEBUGGABLE_TRUE,
                severity=GradleIssueSeverity.CRITICAL,
                description="应用设置为 debuggable=true，允许任何人调试",
                evidence="debuggable = true",
                cwe="CWE-489",
                recommendation="生产应用必须设置 debuggable=false",
            )
            self.result.findings.append(finding)

    def _check_missing_proguard(self) -> None:
        """检查缺失 ProGuard/R8"""
        if not self.result.config:
            return

        # 如果既没有 minifyEnabled 也没有设置 ProGuard，标记为问题
        if not self.result.config.proguard_enabled and not self.result.config.r8_enabled:
            # 只在 release 构建中检查
            if "release" in self.result.raw_content:
                finding = GradleFinding(
                    issue_type=GradleIssueType.MISSING_PROGUARD,
                    severity=GradleIssueSeverity.MEDIUM,
                    description="ProGuard/R8 混淆未启用，可能导致代码容易逆向",
                    evidence="minifyEnabled not set to true in release build",
                    cwe="CWE-656",
                    recommendation="启用 ProGuard (minifyEnabled=true) 或使用 R8 混淆代码",
                )
                self.result.findings.append(finding)

    def _check_insecure_dependencies(self) -> None:
        """检查不安全的依赖"""
        for dep in self.result.dependencies:
            full_key = f"{dep.group}:{dep.artifact}"

            if full_key in INSECURE_DEPENDENCIES:
                vuln_info = INSECURE_DEPENDENCIES[full_key]

                # 检查版本是否在不安全列表中
                for unsafe_ver in vuln_info.get("unsafe_versions", []):
                    if self._version_matches(dep.version, unsafe_ver):
                        dep.is_insecure = True
                        dep.reason = vuln_info.get("reason", "Known vulnerability")

                        finding = GradleFinding(
                            issue_type=GradleIssueType.INSECURE_DEPENDENCY,
                            severity=GradleIssueSeverity.HIGH,
                            description=f"不安全的依赖: {full_key}:{dep.version}",
                            evidence=f"{dep.full_name} - {vuln_info.get('reason', 'Vulnerable version')}",
                            cwe=vuln_info.get("cwe"),
                            recommendation=f"升级 {full_key} 到最新安全版本",
                        )
                        self.result.findings.append(finding)
                        break

    def _check_signing_config(self) -> None:
        """检查签名配置"""
        content = self.result.raw_content

        # 检查是否有硬编码的密码
        if re.search(r'(?:storePassword|keyPassword)\s*(?:=\s*)?["\'][^"\']+["\']', content):
            finding = GradleFinding(
                issue_type=GradleIssueType.UNSAFE_SIGNING,
                severity=GradleIssueSeverity.HIGH,
                description="签名配置中可能包含硬编码的密码",
                evidence="storePassword 或 keyPassword 在 gradle 文件中找到",
                cwe="CWE-798",
                recommendation="不要在 gradle 文件中硬编码密钥密码，使用环境变量或密钥库",
            )
            self.result.findings.append(finding)

    def _check_network_security(self) -> None:
        """检查网络安全配置"""
        content = self.result.raw_content

        # 检查明确允许明文流量
        if self.result.config and self.result.config.cleartext_allowed:
            finding = GradleFinding(
                issue_type=GradleIssueType.CLEARTEXT_TRAFFIC,
                severity=GradleIssueSeverity.HIGH,
                description="允许明文 HTTP 流量",
                evidence="cleartext 配置在 gradle 中找到",
                cwe="CWE-319",
                recommendation="禁用明文流量，仅使用 HTTPS/TLS",
            )
            self.result.findings.append(finding)

        # 检查 WebView 不安全配置
        if "setJavaScriptEnabled" in content and "true" in content:
            finding = GradleFinding(
                issue_type=GradleIssueType.INSECURE_WEBVIEW,
                severity=GradleIssueSeverity.MEDIUM,
                description="WebView JavaScript 可能被启用",
                evidence="setJavaScriptEnabled(true) 配置",
                cwe="CWE-95",
                recommendation="仅在必要时启用 JavaScript，且需要实现适当的内容验证",
            )
            self.result.findings.append(finding)

    def _version_matches(self, actual: str, pattern: str) -> bool:
        """检查版本是否匹配模式

        支持的模式:
        - "1.2.3" - 精确版本
        - "<1.2.3" - 小于版本
        - "<=1.2.3" - 小于等于版本
        - ">=1.2.3" - 大于等于版本
        """
        if pattern.startswith("<="):
            threshold = pattern[2:].strip()
            return self._compare_versions(actual, threshold) <= 0
        elif pattern.startswith(">="):
            threshold = pattern[2:].strip()
            return self._compare_versions(actual, threshold) >= 0
        elif pattern.startswith("<"):
            threshold = pattern[1:].strip()
            return self._compare_versions(actual, threshold) < 0
        else:
            return actual == pattern

    @staticmethod
    def _compare_versions(v1: str, v2: str) -> int:
        """比较版本号: v1 < v2 返回 -1, == 返回 0, > 返回 1"""
        parts1 = [int(x) for x in v1.split(".")[:3]]
        parts2 = [int(x) for x in v2.split(".")[:3]]

        # 补齐到3位
        while len(parts1) < 3:
            parts1.append(0)
        while len(parts2) < 3:
            parts2.append(0)

        if parts1 < parts2:
            return -1
        elif parts1 > parts2:
            return 1
        else:
            return 0

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        return self.result.get_summary()

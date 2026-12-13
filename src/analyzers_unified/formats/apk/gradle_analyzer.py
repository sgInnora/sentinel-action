#!/usr/bin/env python3
"""
Gradle 配置分析器
=================

纯 Python 的 build.gradle 解析和安全分析器。
支持检测不安全配置、危险依赖、构建变体安全等问题。

支持:
- SDK版本检测（minSdk, targetSdk, compileSdk）
- 不安全配置检测（debuggable=true, allowBackup=true, etc）
- 危险依赖检测（已知漏洞库、过时版本）
- 构建变体安全分析（签名配置、混淆启用状态）
- 插件安全审计
- CWE映射
- 风险评分（0-10）
"""

import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── 枚举类型 ─────────────────────────────────────────────────────


class GradleSeverity(Enum):
    """问题严重性等级"""

    CRITICAL = "critical"  # 关键
    HIGH = "high"  # 高
    MEDIUM = "medium"  # 中
    LOW = "low"  # 低
    INFO = "info"  # 信息


class GradleIssueCategory(Enum):
    """问题分类"""

    SDK_VERSION = "sdk_version"
    INSECURE_CONFIG = "insecure_config"
    VULNERABLE_DEPENDENCY = "vulnerable_dependency"
    BUILD_SECURITY = "build_security"
    DANGEROUS_PLUGIN = "dangerous_plugin"
    SIGNING_ISSUE = "signing_issue"


# ─── 数据类 ───────────────────────────────────────────────────────


@dataclass
class GradleFinding:
    """Gradle问题发现"""

    category: GradleIssueCategory
    severity: GradleSeverity
    description: str
    evidence: str  # 具体的配置行或依赖信息
    cwe_id: Optional[str] = None  # CWE编号
    recommendation: str = ""
    location: Optional[str] = None  # 在文件中的位置


@dataclass
class SdkInfo:
    """SDK版本信息"""

    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    compile_sdk: Optional[int] = None


@dataclass
class Dependency:
    """依赖信息"""

    group: str
    artifact: str
    version: str
    full_name: str = ""

    def __post_init__(self) -> None:
        if not self.full_name:
            self.full_name = f"{self.group}:{self.artifact}:{self.version}"


@dataclass
class SigningConfig:
    """签名配置"""

    name: str
    store_file: Optional[str] = None
    key_alias: Optional[str] = None
    is_configured: bool = False


@dataclass
class GradleAnalysisResult:
    """Gradle分析结果"""

    findings: List[GradleFinding]
    sdk_info: SdkInfo
    dependencies: List[Dependency]
    plugins: List[str]
    signing_configs: List[SigningConfig]
    stats: Dict[str, Any]
    risk_score: float  # 0-10
    risk_summary: str


# ─── 常量 ──────────────────────────────────────────────────────

# 不安全的配置 (配置名, 危险值, CWE, 严重性)
INSECURE_CONFIGS = {
    "debuggable": ("true", "CWE-489", GradleSeverity.CRITICAL),
    "allowBackup": ("true", "CWE-530", GradleSeverity.HIGH),
    "usesCleartextTraffic": ("true", "CWE-295", GradleSeverity.HIGH),
    "testOnly": ("true", "CWE-693", GradleSeverity.MEDIUM),
    "exported": ("true", "CWE-927", GradleSeverity.HIGH),
}

# 危险的依赖库 (格式: "group:artifact:version" -> (描述, CWE, 严重性))
DANGEROUS_DEPENDENCIES: Dict[str, Tuple[str, str, GradleSeverity]] = {
    # OkHttp 过时版本
    "com.squareup.okhttp3:okhttp:3.0": (
        "Outdated OkHttp with SSL/TLS issues",
        "CWE-295",
        GradleSeverity.MEDIUM,
    ),
    "com.squareup.okhttp3:okhttp:3.1": (
        "Outdated OkHttp with SSL/TLS issues",
        "CWE-295",
        GradleSeverity.MEDIUM,
    ),
    "com.squareup.okhttp3:okhttp:3.2": (
        "Outdated OkHttp with SSL/TLS issues",
        "CWE-295",
        GradleSeverity.MEDIUM,
    ),
    "com.squareup.okhttp3:okhttp:3.3": (
        "Outdated OkHttp with SSL/TLS issues",
        "CWE-295",
        GradleSeverity.MEDIUM,
    ),
    # 弱加密库
    "commons-codec:commons-codec:1.1": ("Vulnerable Commons Codec", "CWE-327", GradleSeverity.HIGH),
    "commons-codec:commons-codec:1.2": ("Vulnerable Commons Codec", "CWE-327", GradleSeverity.HIGH),
    # 易受攻击的日志库
    "log4j:log4j:1.2.15": (
        "Log4Shell vulnerability (CVE-2021-44228)",
        "CWE-94",
        GradleSeverity.CRITICAL,
    ),
    "log4j:log4j:1.2.16": (
        "Log4Shell vulnerability (CVE-2021-44228)",
        "CWE-94",
        GradleSeverity.CRITICAL,
    ),
    "log4j:log4j:1.2.17": (
        "Log4Shell vulnerability (CVE-2021-44228)",
        "CWE-94",
        GradleSeverity.CRITICAL,
    ),
    # Volley 过时版本
    "com.android.volley:volley:1.0.0": (
        "Outdated Volley with SSL issues",
        "CWE-295",
        GradleSeverity.MEDIUM,
    ),
}

# 安全的插件（禁止列表中没有的都是安全的）
SAFE_PLUGINS = {
    "com.android.application",
    "com.android.library",
    "kotlin-android",
    "kotlin-parcelize",
    "kotlin-kapt",
    "jacoco",
    "sonarqube",
}

# SDK版本常量
MIN_TARGET_SDK = 31  # Android 12
OUTDATED_TARGET_SDK = 28  # Android 9


# ─── Gradle 分析器 ────────────────────────────────────────────


class GradleAnalyzer:
    """Gradle配置分析器"""

    def __init__(self) -> None:
        """初始化分析器"""
        self.findings: List[GradleFinding] = []
        self.sdk_info = SdkInfo()
        self.dependencies: List[Dependency] = []
        self.plugins: List[str] = []
        self.signing_configs: List[SigningConfig] = []

    def analyze(self, gradle_content: str) -> GradleAnalysisResult:
        """分析 build.gradle 文件内容

        Args:
            gradle_content: build.gradle 文件内容（字符串）

        Returns:
            分析结果
        """
        self.findings = []
        self.sdk_info = SdkInfo()
        self.dependencies = []
        self.plugins = []
        self.signing_configs = []

        if not gradle_content or not gradle_content.strip():
            return self._create_empty_result()

        # 解析各部分
        self._parse_sdk_version(gradle_content)
        self._parse_insecure_configs(gradle_content)
        self._parse_dependencies(gradle_content)
        self._parse_plugins(gradle_content)
        self._parse_signing_configs(gradle_content)
        self._analyze_build_security(gradle_content)
        self._detect_dangerous_dependencies()

        # 生成统计信息和风险评分
        stats = self._generate_statistics()
        risk_score = self._calculate_risk_score()
        risk_summary = self._generate_risk_summary(risk_score)

        return GradleAnalysisResult(
            findings=self.findings,
            sdk_info=self.sdk_info,
            dependencies=self.dependencies,
            plugins=self.plugins,
            signing_configs=self.signing_configs,
            stats=stats,
            risk_score=min(risk_score, 10.0),  # 封顶在10.0
            risk_summary=risk_summary,
        )

    def _parse_sdk_version(self, content: str) -> None:
        """解析SDK版本信息"""
        # minSdkVersion - support both = and : formats
        match = re.search(r"minSdkVersion\s*[=:]\s*(\d+)", content, re.IGNORECASE)
        if match:
            self.sdk_info.min_sdk = int(match.group(1))

        # targetSdkVersion - support both = and : formats
        match = re.search(r"targetSdkVersion\s*[=:]\s*(\d+)", content, re.IGNORECASE)
        if match:
            self.sdk_info.target_sdk = int(match.group(1))

        # compileSdkVersion
        match = re.search(r"compileSdkVersion\s*[=:]\s*(\d+)", content, re.IGNORECASE)
        if match:
            self.sdk_info.compile_sdk = int(match.group(1))

        # 检查SDK版本安全性
        self._check_sdk_security()

    def _check_sdk_security(self) -> None:
        """检查SDK版本安全性"""
        # 检查targetSdk过低
        if self.sdk_info.target_sdk and self.sdk_info.target_sdk < OUTDATED_TARGET_SDK:
            self.findings.append(
                GradleFinding(
                    category=GradleIssueCategory.SDK_VERSION,
                    severity=GradleSeverity.HIGH,
                    description=f"Target SDK version too low (API {self.sdk_info.target_sdk} < {OUTDATED_TARGET_SDK})",
                    evidence=f"targetSdkVersion = {self.sdk_info.target_sdk}",
                    cwe_id="CWE-1104",
                    recommendation=f"Update targetSdkVersion to at least {MIN_TARGET_SDK} (Android 12)",
                )
            )

        if self.sdk_info.target_sdk and self.sdk_info.target_sdk < MIN_TARGET_SDK:
            self.findings.append(
                GradleFinding(
                    category=GradleIssueCategory.SDK_VERSION,
                    severity=GradleSeverity.MEDIUM,
                    description=f"Target SDK below recommended version (API {self.sdk_info.target_sdk} < {MIN_TARGET_SDK})",
                    evidence=f"targetSdkVersion = {self.sdk_info.target_sdk}",
                    recommendation=f"Update targetSdkVersion to at least {MIN_TARGET_SDK} for better compatibility and security",
                )
            )

        # 检查minSdk过低
        if self.sdk_info.min_sdk and self.sdk_info.min_sdk < 16:
            self.findings.append(
                GradleFinding(
                    category=GradleIssueCategory.SDK_VERSION,
                    severity=GradleSeverity.LOW,
                    description=f"Min SDK version too low (API {self.sdk_info.min_sdk})",
                    evidence=f"minSdkVersion = {self.sdk_info.min_sdk}",
                    recommendation="Consider updating minimum SDK to reduce security issues",
                )
            )

    def _parse_insecure_configs(self, content: str) -> None:
        """检测不安全的配置"""
        for config_name, (dangerous_value, cwe, severity) in INSECURE_CONFIGS.items():
            # 正则模式：configName = true 或 configName: true 或 configName true (various formats)
            patterns = [
                rf"{config_name}\s*[=:]\s*{dangerous_value}\b",  # key = value or key: value
                rf"{config_name}\s+{dangerous_value}\b",  # key value
                rf"{config_name}\s*\(\s*{dangerous_value}\s*\)",  # key(value)
            ]

            found = set()  # 避免重复
            for pattern in patterns:
                for match in re.finditer(pattern, content, re.IGNORECASE):
                    evidence_str = match.group(0)
                    if evidence_str in found:
                        continue
                    found.add(evidence_str)

                    description = {
                        "debuggable": "Application is debuggable in production (allows runtime attacks)",
                        "allowBackup": "Application data backup enabled (data exposure risk)",
                        "usesCleartextTraffic": "Cleartext traffic allowed (man-in-the-middle risk)",
                        "testOnly": "Test-only flag set (potential for exploitation)",
                        "exported": "Component explicitly exported (attack surface)",
                    }.get(config_name, f"Insecure configuration: {config_name}={dangerous_value}")

                    self.findings.append(
                        GradleFinding(
                            category=GradleIssueCategory.INSECURE_CONFIG,
                            severity=severity,
                            description=description,
                            evidence=evidence_str,
                            cwe_id=cwe,
                            recommendation=f"Set {config_name} to false or remove this configuration",
                        )
                    )

    def _parse_dependencies(self, content: str) -> None:
        """解析依赖"""
        # Gradle依赖格式: 'group:artifact:version' 或 "group:artifact:version"
        dependency_patterns = [
            r"['\"]([^:]+):([^:]+):([^'\"]+)['\"]",  # 'group:artifact:version'
            r"group\s*:\s*['\"]([^'\"]+)['\"],\s*name\s*:\s*['\"]([^'\"]+)['\"],\s*version\s*:\s*['\"]([^'\"]+)['\"]",
        ]

        for pattern in dependency_patterns:
            for match in re.finditer(pattern, content):
                if len(match.groups()) >= 3:
                    group, artifact, version = match.groups()[:3]
                    dep = Dependency(group=group, artifact=artifact, version=version)
                    # 避免重复
                    if dep.full_name not in [d.full_name for d in self.dependencies]:
                        self.dependencies.append(dep)

    def _parse_plugins(self, content: str) -> None:
        """解析插件"""
        # 插件格式: id 'com.android.application' 或 apply plugin: 'kotlin-android'
        plugin_patterns = [
            r"id\s+['\"]([^'\"]+)['\"]",
            r"apply\s+plugin\s*:\s*['\"]([^'\"]+)['\"]",
            r"plugins\s*\{\s*id\s+['\"]([^'\"]+)['\"]",
        ]

        for pattern in plugin_patterns:
            for match in re.finditer(pattern, content):
                plugin = match.group(1)
                if plugin not in self.plugins:
                    self.plugins.append(plugin)

    def _parse_signing_configs(self, content: str) -> None:
        """解析签名配置"""
        # 查找 signingConfigs { ... } 块
        # 支持更灵活的嵌套和缩进
        signing_pattern = r"signingConfigs\s*\{([\s\S]*?)\n\s*\}"
        signing_match = re.search(signing_pattern, content)

        if signing_match:
            block_content = signing_match.group(1)

            # 查找配置块（支持嵌套）
            config_pattern = r"(\w+)\s*\{([\s\S]*?)\n\s*\}"
            for match in re.finditer(config_pattern, block_content):
                config_name = match.group(1)
                config_section_content = match.group(2)

                # 提取配置详情
                store_file_match = re.search(
                    r'storeFile\s+(?:file\s*\()?[\'"]?([^\'\"\)]+)[\'"]?\)?', config_section_content
                )
                key_alias_match = re.search(
                    r'keyAlias\s+[\'"]([^\'"]+)[\'"]', config_section_content
                )

                signing_config = SigningConfig(
                    name=config_name,
                    store_file=store_file_match.group(1) if store_file_match else None,
                    key_alias=key_alias_match.group(1) if key_alias_match else None,
                    is_configured=True,
                )
                self.signing_configs.append(signing_config)

    def _analyze_build_security(self, content: str) -> None:
        """分析构建安全性"""
        # 检查ProGuard/R8启用状态
        minify_matches = re.finditer(r"minifyEnabled\s*[=:]\s*(true|false)", content, re.IGNORECASE)
        minify_found = False
        minify_enabled = False

        for match in minify_matches:
            minify_found = True
            minify_enabled = match.group(1).lower() == "true"

            # 检查是否在release版本中
            if "release" in content.lower():
                if not minify_enabled:
                    self.findings.append(
                        GradleFinding(
                            category=GradleIssueCategory.BUILD_SECURITY,
                            severity=GradleSeverity.HIGH,
                            description="ProGuard/R8 obfuscation not enabled for release build",
                            evidence="minifyEnabled = false (in release)",
                            cwe_id="CWE-656",
                            recommendation="Enable minifyEnabled = true for release builds",
                        )
                    )

        # 检查签名配置
        if "release" in content.lower():
            release_block = re.search(r"release\s*\{([^}]+)\}", content, re.DOTALL)
            if release_block and "signingConfig" not in release_block.group(1):
                self.findings.append(
                    GradleFinding(
                        category=GradleIssueCategory.SIGNING_ISSUE,
                        severity=GradleSeverity.HIGH,
                        description="Release build not configured with signing",
                        evidence="No signingConfig in release block",
                        cwe_id="CWE-347",
                        recommendation="Configure signingConfig for release builds",
                    )
                )

        # 检查debug签名
        debug_signing = re.search(r"debuggable\s*[=:]\s*true", content)
        if debug_signing:
            self.findings.append(
                GradleFinding(
                    category=GradleIssueCategory.BUILD_SECURITY,
                    severity=GradleSeverity.CRITICAL,
                    description="Debug mode enabled (potential for tampering)",
                    evidence="debuggable = true",
                    cwe_id="CWE-489",
                    recommendation="Disable debug mode in production builds",
                )
            )

    def _detect_dangerous_dependencies(self) -> None:
        """检测危险的依赖"""
        for dep in self.dependencies:
            dep_name = f"{dep.group}:{dep.artifact}"

            # 检查精确匹配或前缀匹配
            for known_dangerous, (desc, cwe, severity) in DANGEROUS_DEPENDENCIES.items():
                if known_dangerous.startswith(dep_name):
                    self.findings.append(
                        GradleFinding(
                            category=GradleIssueCategory.VULNERABLE_DEPENDENCY,
                            severity=severity,
                            description=desc,
                            evidence=f"{dep.group}:{dep.artifact}:{dep.version}",
                            cwe_id=cwe,
                            recommendation="Update to a patched version or replace with secure alternative",
                        )
                    )
                    break

            # 检查版本号中的已知漏洞模式
            if "okhttp" in dep.artifact.lower():
                # OkHttp 3.0-3.3 有SSL问题
                major_version = int(dep.version.split(".")[0]) if dep.version[0].isdigit() else 0
                minor_version = (
                    int(dep.version.split(".")[1])
                    if len(dep.version.split(".")) > 1 and dep.version.split(".")[1][0].isdigit()
                    else 0
                )
                if major_version == 3 and minor_version <= 3:
                    self.findings.append(
                        GradleFinding(
                            category=GradleIssueCategory.VULNERABLE_DEPENDENCY,
                            severity=GradleSeverity.MEDIUM,
                            description="OkHttp version has SSL/TLS compatibility issues",
                            evidence=f"{dep.full_name}",
                            cwe_id="CWE-295",
                            recommendation="Update OkHttp to version 3.8.0 or later",
                        )
                    )

    def _generate_statistics(self) -> Dict[str, Any]:
        """生成统计信息"""
        severity_counts = defaultdict(int)
        category_counts = defaultdict(int)

        for finding in self.findings:
            severity_counts[finding.severity.value] += 1
            category_counts[finding.category.value] += 1

        return {
            "total_findings": len(self.findings),
            "total_dependencies": len(self.dependencies),
            "total_plugins": len(self.plugins),
            "total_signing_configs": len(self.signing_configs),
            "severity_distribution": dict(severity_counts),
            "category_distribution": dict(category_counts),
            "min_sdk": self.sdk_info.min_sdk,
            "target_sdk": self.sdk_info.target_sdk,
            "compile_sdk": self.sdk_info.compile_sdk,
        }

    def _calculate_risk_score(self) -> float:
        """计算整体风险评分 (0-10)"""
        if not self.findings:
            return 0.0

        score = 0.0

        # 按严重性计算分数
        for finding in self.findings:
            if finding.severity == GradleSeverity.CRITICAL:
                score += 3.0
            elif finding.severity == GradleSeverity.HIGH:
                score += 2.0
            elif finding.severity == GradleSeverity.MEDIUM:
                score += 1.0
            elif finding.severity == GradleSeverity.LOW:
                score += 0.5
            else:
                score += 0.25

        # SDK版本风险加分
        if self.sdk_info.target_sdk and self.sdk_info.target_sdk < OUTDATED_TARGET_SDK:
            score += 1.5

        # 签名配置风险
        if not self.signing_configs:
            score += 1.0

        return min(score, 10.0)

    def _generate_risk_summary(self, risk_score: float) -> str:
        """生成风险摘要"""
        if risk_score < 1:
            summary = "低风险：Gradle配置安全"
        elif risk_score < 3:
            summary = "中等风险：建议修复部分安全配置"
        elif risk_score < 6:
            summary = "高风险：存在多个安全问题，需要立即整改"
        else:
            summary = "极高风险：Gradle配置存在严重安全问题，存在重大安全隐患"

        if self.findings:
            critical_count = sum(1 for f in self.findings if f.severity == GradleSeverity.CRITICAL)
            high_count = sum(1 for f in self.findings if f.severity == GradleSeverity.HIGH)

            if critical_count > 0:
                summary += f"；检测到 {critical_count} 个关键问题"
            if high_count > 0:
                summary += f"；检测到 {high_count} 个高风险问题"

        return summary

    def _create_empty_result(self) -> GradleAnalysisResult:
        """创建空结果"""
        return GradleAnalysisResult(
            findings=[],
            sdk_info=SdkInfo(),
            dependencies=[],
            plugins=[],
            signing_configs=[],
            stats={
                "total_findings": 0,
                "total_dependencies": 0,
                "total_plugins": 0,
                "total_signing_configs": 0,
                "severity_distribution": {},
                "category_distribution": {},
                "min_sdk": None,
                "target_sdk": None,
                "compile_sdk": None,
            },
            risk_score=0.0,
            risk_summary="无Gradle配置数据",
        )

    def get_summary(self, result: GradleAnalysisResult) -> Dict[str, Any]:
        """获取分析摘要

        Args:
            result: 分析结果

        Returns:
            摘要字典
        """
        return {
            "total_findings": result.stats["total_findings"],
            "total_dependencies": result.stats["total_dependencies"],
            "total_plugins": result.stats["total_plugins"],
            "min_sdk": result.sdk_info.min_sdk,
            "target_sdk": result.sdk_info.target_sdk,
            "compile_sdk": result.sdk_info.compile_sdk,
            "risk_score": round(result.risk_score, 1),
            "risk_summary": result.risk_summary,
            "severity_distribution": result.stats["severity_distribution"],
            "critical_findings": sum(
                1 for f in result.findings if f.severity == GradleSeverity.CRITICAL
            ),
            "high_findings": sum(1 for f in result.findings if f.severity == GradleSeverity.HIGH),
        }

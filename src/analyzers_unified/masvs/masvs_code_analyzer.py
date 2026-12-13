"""
OWASP MASVS 2.1 MASVS-CODE类别安全分析器

检测Android代码质量和安全问题，包括：
- 调试信息泄露
- 应用完整性验证
- 代码混淆
- 异常处理安全
- 内存安全
- 第三方库安全
"""

import json
import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from src.domain.types import Severity


class CodeCategory(Enum):
    """代码安全类别"""

    DEBUGGING = "debugging"
    INTEGRITY = "integrity"
    OBFUSCATION = "obfuscation"
    EXCEPTION = "exception"
    MEMORY = "memory"
    THIRD_PARTY = "third_party"


@dataclass
class CodeRequirement:
    """MASVS-CODE安全要求"""

    id: str
    category: CodeCategory
    title: str
    description: str
    severity: Severity
    check_method: str
    remediation: str


@dataclass
class SecurityFinding:
    """安全发现"""

    requirement_id: str
    category: CodeCategory
    severity: Severity
    title: str
    description: str
    location: str
    evidence: str
    remediation: str
    cwe_id: Optional[str] = None
    owasp_mobile: Optional[str] = None


@dataclass
class CodeAnalysisResult:
    """代码分析结果"""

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


# MASVS-CODE要求定义
CODE_REQUIREMENTS = [
    CodeRequirement(
        id="CODE-1",
        category=CodeCategory.DEBUGGING,
        title="发布版调试标志检测",
        description="发布版不应包含调试标志（debuggable=true）",
        severity=Severity.CRITICAL,
        check_method="_check_debug_flag",
        remediation='在AndroidManifest.xml中移除或设置android:debuggable="false"',
    ),
    CodeRequirement(
        id="CODE-2",
        category=CodeCategory.OBFUSCATION,
        title="代码混淆检测",
        description="应用应进行代码混淆（检测ProGuard/R8配置）",
        severity=Severity.HIGH,
        check_method="_check_obfuscation",
        remediation="在build.gradle中启用minifyEnabled true并配置proguard-rules.pro",
    ),
    CodeRequirement(
        id="CODE-3",
        category=CodeCategory.INTEGRITY,
        title="Target SDK版本检测",
        description="不应使用过时的targetSdkVersion（应>=30）",
        severity=Severity.MEDIUM,
        check_method="_check_target_sdk",
        remediation="更新targetSdkVersion至最新稳定版本（Android 11+）",
    ),
    CodeRequirement(
        id="CODE-4",
        category=CodeCategory.EXCEPTION,
        title="异常处理安全",
        description="异常不应泄露栈信息到用户或日志",
        severity=Severity.MEDIUM,
        check_method="_check_exception_handling",
        remediation="移除printStackTrace()调用，使用日志系统且仅在DEBUG模式输出",
    ),
    CodeRequirement(
        id="CODE-5",
        category=CodeCategory.MEMORY,
        title="不安全WebView配置",
        description="不应使用不安全的WebView配置组合",
        severity=Severity.HIGH,
        check_method="_check_webview_settings",
        remediation="禁用JavaScript、文件访问、混合内容模式",
    ),
    CodeRequirement(
        id="CODE-6",
        category=CodeCategory.THIRD_PARTY,
        title="第三方库漏洞检测",
        description="第三方SDK版本不应有已知CVE",
        severity=Severity.HIGH,
        check_method="_check_third_party_libs",
        remediation="更新所有第三方库至最新安全版本",
    ),
]


# 已知不安全的第三方库版本
VULNERABLE_LIBRARIES = {
    "okhttp": {
        "versions": [
            "3.12.0",
            "3.12.1",
            "3.12.2",
            "3.12.3",
            "3.12.4",
            "3.12.5",
            "3.12.6",
            "3.12.7",
            "3.12.8",
        ],
        "cve": "CVE-2021-0341",
        "description": "HTTP/2连接耗尽攻击",
        "min_safe_version": "4.9.3",
    },
    "retrofit": {
        "versions": ["2.0.0", "2.0.1", "2.0.2", "2.1.0", "2.2.0", "2.3.0"],
        "cve": "CVE-2018-1000850",
        "description": "XML外部实体注入",
        "min_safe_version": "2.5.0",
    },
    "glide": {
        "versions": ["4.11.0", "4.12.0"],
        "cve": "CVE-2022-25647",
        "description": "Glide GIF解码器拒绝服务",
        "min_safe_version": "4.13.0",
    },
    "gson": {
        "versions": [
            "2.8.0",
            "2.8.1",
            "2.8.2",
            "2.8.3",
            "2.8.4",
            "2.8.5",
            "2.8.6",
            "2.8.7",
            "2.8.8",
        ],
        "cve": "CVE-2022-25647",
        "description": "Gson反序列化漏洞",
        "min_safe_version": "2.8.9",
    },
    "fastjson": {
        "versions": ["1.2.0", "1.2.24", "1.2.47", "1.2.60", "1.2.68"],
        "cve": "CVE-2020-14060",
        "description": "Fastjson远程代码执行",
        "min_safe_version": "1.2.83",
    },
}


class MASVSCodeAnalyzer:
    """OWASP MASVS 2.1 MASVS-CODE安全分析器"""

    def __init__(self, apk_path: str) -> None:
        """
        初始化分析器

        Args:
            apk_path: APK文件路径
        """
        self.apk_path = Path(apk_path)
        self.result = CodeAnalysisResult()
        self.manifest_tree: Optional[ET.Element] = None
        self.smali_files: Dict[str, str] = {}
        self.java_files: Dict[str, str] = {}
        self.proguard_files: Dict[str, str] = {}
        self.gradle_files: Dict[str, str] = {}

    def analyze(self) -> CodeAnalysisResult:
        """
        执行完整的代码安全分析

        Returns:
            CodeAnalysisResult: 分析结果
        """
        # 加载APK内容
        self._load_apk_contents()

        # 执行所有检查
        for requirement in CODE_REQUIREMENTS:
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
        """加载APK内容（Manifest、代码文件、配置文件）"""
        try:
            with zipfile.ZipFile(self.apk_path, "r") as apk:
                # 加载AndroidManifest.xml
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

                # 加载代码文件
                for file_info in apk.filelist:
                    filename = file_info.filename
                    if filename.endswith(".smali"):
                        content = apk.read(filename).decode("utf-8", errors="ignore")
                        self.smali_files[filename] = content
                    elif filename.endswith(".java"):
                        content = apk.read(filename).decode("utf-8", errors="ignore")
                        self.java_files[filename] = content
                    elif "proguard" in filename.lower() and filename.endswith((".pro", ".txt")):
                        content = apk.read(filename).decode("utf-8", errors="ignore")
                        self.proguard_files[filename] = content
                    elif filename.endswith(".gradle"):
                        content = apk.read(filename).decode("utf-8", errors="ignore")
                        self.gradle_files[filename] = content
        except Exception as e:
            raise RuntimeError(f"加载APK内容失败: {e!s}")

    def _check_debug_flag(self, requirement: CodeRequirement) -> None:
        """检测调试标志"""
        if self.manifest_tree is None:
            self.result.not_applicable.append(requirement.id)
            return

        # 查找application标签的debuggable属性
        ns = {"android": "http://schemas.android.com/apk/res/android"}
        application = self.manifest_tree.find("application", ns)

        if application is not None:
            debuggable = application.get(
                "{http://schemas.android.com/apk/res/android}debuggable", "false"
            )

            if debuggable.lower() == "true":
                finding = SecurityFinding(
                    requirement_id=requirement.id,
                    category=requirement.category,
                    severity=requirement.severity,
                    title=requirement.title,
                    description=f"{requirement.description}\n应用设置了debuggable=true",
                    location="AndroidManifest.xml - <application>",
                    evidence=f'android:debuggable="{debuggable}"',
                    remediation=requirement.remediation,
                    cwe_id="CWE-489",
                    owasp_mobile="M7",
                )
                self.result.failed.append(finding)
                return

        self.result.passed.append(requirement.id)

    def _check_obfuscation(self, requirement: CodeRequirement) -> None:
        """检测代码混淆"""
        # 检查1: ProGuard/R8配置文件存在性
        has_proguard_config = len(self.proguard_files) > 0

        # 检查2: Smali代码混淆特征
        obfuscation_indicators = [
            r"class\s+[a-z]{1,3};",  # 单字母类名
            r"method.*\s+[a-z]\(",  # 单字母方法名
            r"field.*\s+[a-z]:",  # 单字母字段名
        ]

        obfuscated_files = 0
        total_sampled = 0

        for filename, content in list(self.smali_files.items())[:100]:  # 采样100个文件
            total_sampled += 1
            if any(re.search(pattern, content) for pattern in obfuscation_indicators):
                obfuscated_files += 1

        obfuscation_ratio = obfuscated_files / total_sampled if total_sampled > 0 else 0

        # 判断标准：有配置文件或混淆率>30%
        is_obfuscated = has_proguard_config or obfuscation_ratio > 0.3

        if not is_obfuscated:
            finding = SecurityFinding(
                requirement_id=requirement.id,
                category=requirement.category,
                severity=requirement.severity,
                title=requirement.title,
                description=f"{requirement.description}\n未检测到代码混淆",
                location="APK root",
                evidence=f"ProGuard配置: {has_proguard_config}, 混淆率: {obfuscation_ratio:.2%}",
                remediation=requirement.remediation,
                cwe_id="CWE-656",
                owasp_mobile="M7",
            )
            self.result.failed.append(finding)
        else:
            # 检查ProGuard配置质量
            if has_proguard_config:
                self._check_proguard_quality(requirement)
            else:
                self.result.passed.append(requirement.id)

    def _check_proguard_quality(self, requirement: CodeRequirement) -> None:
        """检查ProGuard配置质量"""
        weak_rules = []

        for filename, content in self.proguard_files.items():
            # 检测过度保留规则（弱混淆）
            if re.search(r"-keep\s+class\s+\*\*", content):
                weak_rules.append((filename, "过度保留所有类"))
            if re.search(r"-keepnames\s+class\s+\*\*", content):
                weak_rules.append((filename, "保留所有类名"))
            if re.search(r"-dontobfuscate", content):
                weak_rules.append((filename, "完全禁用混淆"))

        if weak_rules:
            evidence = "\n".join([f"{f}: {r}" for f, r in weak_rules])
            finding = SecurityFinding(
                requirement_id=requirement.id,
                category=requirement.category,
                severity=Severity.MEDIUM,
                title="ProGuard配置弱混淆",
                description="ProGuard配置包含弱混淆规则",
                location=", ".join([f for f, _ in weak_rules]),
                evidence=evidence,
                remediation="移除过度保留规则，仅保留必需的类和方法",
                cwe_id="CWE-656",
                owasp_mobile="M7",
            )
            self.result.warnings.append(finding)
        else:
            self.result.passed.append(requirement.id)

    def _check_target_sdk(self, requirement: CodeRequirement) -> None:
        """检测Target SDK版本"""
        if self.manifest_tree is None:
            self.result.not_applicable.append(requirement.id)
            return

        ns = {"android": "http://schemas.android.com/apk/res/android"}
        uses_sdk = self.manifest_tree.find("uses-sdk", ns)

        if uses_sdk is not None:
            target_sdk = uses_sdk.get(
                "{http://schemas.android.com/apk/res/android}targetSdkVersion", "0"
            )
            min_sdk = uses_sdk.get("{http://schemas.android.com/apk/res/android}minSdkVersion", "0")

            try:
                target_sdk_int = int(target_sdk)
            except ValueError:
                # 可能是字符串形式（如"R"）
                target_sdk_int = 0

            # Android 11 (API 30)作为最低推荐版本
            if target_sdk_int < 30:
                finding = SecurityFinding(
                    requirement_id=requirement.id,
                    category=requirement.category,
                    severity=requirement.severity,
                    title=requirement.title,
                    description=f"{requirement.description}\n当前targetSdkVersion={target_sdk}",
                    location="AndroidManifest.xml - <uses-sdk>",
                    evidence=f"targetSdkVersion={target_sdk}, minSdkVersion={min_sdk}",
                    remediation=requirement.remediation,
                    cwe_id="CWE-1104",
                    owasp_mobile="M7",
                )
                self.result.failed.append(finding)
                return

        self.result.passed.append(requirement.id)

    def _check_exception_handling(self, requirement: CodeRequirement) -> None:
        """检测异常处理安全"""
        vulnerable_patterns = [
            r"printStackTrace\s*\(",
            r"\.printStackTrace\s*\(",
            r"Log\.[edwiv]\s*\([^)]*Exception",  # 日志输出异常
        ]

        findings: List[Tuple[str, str, str]] = []

        # 检查Java代码
        for filename, content in self.java_files.items():
            for pattern in vulnerable_patterns:
                matches = re.finditer(pattern, content, re.IGNORECASE)
                for match in matches:
                    start = max(0, match.start() - 100)
                    end = min(len(content), match.end() + 100)
                    context = content[start:end]
                    findings.append((filename, match.group(), context))

        # 检查Smali代码
        for filename, content in self.smali_files.items():
            if "printStackTrace" in content:
                # Smali中printStackTrace调用
                matches = re.finditer(r"invoke-virtual.*printStackTrace", content, re.IGNORECASE)
                for match in matches:
                    start = max(0, match.start() - 100)
                    end = min(len(content), match.end() + 100)
                    context = content[start:end]
                    findings.append((filename, match.group(), context))

        if findings:
            # 仅报告前5个发现
            for filename, matched_text, context in findings[:5]:
                finding = SecurityFinding(
                    requirement_id=requirement.id,
                    category=requirement.category,
                    severity=requirement.severity,
                    title=requirement.title,
                    description=f"{requirement.description}\n发现printStackTrace或日志输出异常",
                    location=filename,
                    evidence=f"匹配文本: {matched_text}\n上下文:\n{context[:200]}...",
                    remediation=requirement.remediation,
                    cwe_id="CWE-209",
                    owasp_mobile="M7",
                )
                self.result.failed.append(finding)
        else:
            self.result.passed.append(requirement.id)

    def _check_webview_settings(self, requirement: CodeRequirement) -> None:
        """检测不安全WebView配置"""
        # 不安全配置组合：JavaScript启用 + 文件访问 + 混合内容模式
        webview_issues: List[Tuple[str, List[str]]] = []

        for filename, content in self.java_files.items():
            if "WebView" not in content and "WebSettings" not in content:
                continue

            issues = []

            # JavaScript启用
            if re.search(r"setJavaScriptEnabled\s*\(\s*true\s*\)", content):
                issues.append("JavaScript启用")

            # 文件访问
            if re.search(r"setAllowFileAccess\s*\(\s*true\s*\)", content):
                issues.append("文件访问启用")

            # 混合内容模式
            if re.search(r"setMixedContentMode\s*\(\s*MIXED_CONTENT_ALWAYS_ALLOW\s*\)", content):
                issues.append("混合内容模式（允许所有）")

            # 通用访问
            if re.search(r"setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)", content):
                issues.append("通用文件URL访问启用")

            # 风险组合：至少2个不安全配置
            if len(issues) >= 2:
                webview_issues.append((filename, issues))

        if webview_issues:
            for filename, issues in webview_issues:
                finding = SecurityFinding(
                    requirement_id=requirement.id,
                    category=requirement.category,
                    severity=requirement.severity,
                    title=requirement.title,
                    description=f"{requirement.description}\n检测到不安全WebView配置组合",
                    location=filename,
                    evidence=f"不安全配置: {', '.join(issues)}",
                    remediation=requirement.remediation,
                    cwe_id="CWE-16",
                    owasp_mobile="M1",
                )
                self.result.failed.append(finding)
        else:
            self.result.passed.append(requirement.id)

    def _check_third_party_libs(self, requirement: CodeRequirement) -> None:
        """检测第三方库漏洞"""
        detected_libraries: List[Tuple[str, str, str, str]] = []

        # 扫描所有代码文件，查找库导入
        all_content = "\n".join(self.smali_files.values()) + "\n".join(self.java_files.values())

        for lib_name, vuln_info in VULNERABLE_LIBRARIES.items():
            # 搜索库的包名
            package_patterns = {
                "okhttp": r"okhttp3?(?:/|\.)",
                "retrofit": r"retrofit2?(?:/|\.)",
                "glide": r"com/bumptech/glide(?:/|\.)",
                "gson": r"com/google/gson(?:/|\.)",
                "fastjson": r"com/alibaba/fastjson(?:/|\.)",
            }

            pattern = package_patterns.get(lib_name, lib_name)

            if re.search(pattern, all_content, re.IGNORECASE):
                # 检测版本（从Gradle或Manifest）
                detected_version = "unknown"

                # 尝试从Gradle文件提取版本
                for gradle_content in self.gradle_files.values():
                    version_match = re.search(
                        rf'{lib_name}[\'"]?\s*:\s*[\'"]?(\d+\.\d+\.\d+)',
                        gradle_content,
                        re.IGNORECASE,
                    )
                    if version_match:
                        detected_version = version_match.group(1)
                        break

                # 检查是否为不安全版本
                if detected_version in vuln_info["versions"] or detected_version == "unknown":
                    detected_libraries.append(
                        (lib_name, detected_version, vuln_info["cve"], vuln_info["description"])
                    )

        if detected_libraries:
            for lib_name, version, cve, description in detected_libraries:
                finding = SecurityFinding(
                    requirement_id=requirement.id,
                    category=requirement.category,
                    severity=requirement.severity,
                    title=f"第三方库漏洞: {lib_name}",
                    description=f"{requirement.description}\n库: {lib_name}, 版本: {version}",
                    location=f"依赖: {lib_name}",
                    evidence=f"CVE: {cve}\n描述: {description}\n当前版本: {version}",
                    remediation=f"{requirement.remediation}\n推荐升级至: {VULNERABLE_LIBRARIES[lib_name]['min_safe_version']}",
                    cwe_id="CWE-1104",
                    owasp_mobile="M7",
                )
                self.result.failed.append(finding)
        else:
            self.result.passed.append(requirement.id)


def analyze_code_security(apk_path: str) -> Dict:
    """
    执行MASVS-CODE安全分析

    Args:
        apk_path: APK文件路径

    Returns:
        Dict: 分析结果字典
    """
    analyzer = MASVSCodeAnalyzer(apk_path)
    result = analyzer.analyze()

    return {
        "category": "MASVS-CODE",
        "compliance_score": result.compliance_score,
        "total_checks": len(CODE_REQUIREMENTS),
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

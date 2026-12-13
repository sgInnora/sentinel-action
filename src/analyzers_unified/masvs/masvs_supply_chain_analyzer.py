"""
MASVS 供应链安全分析器
P0-T2.3 - OWASP MASVS 2.1 供应链安全检测

功能:
- 第三方库依赖分析
- 已知漏洞库检测 (CVE/GHSA)
- 恶意依赖检测
- 许可证合规检查
- 依赖版本过时检测
- 供应链攻击指标检测

参考:
- https://mas.owasp.org/MASVS/
- https://owasp.org/www-project-software-component-verification-standard/
- https://slsa.dev/
- CycloneDX SBOM标准
"""

import asyncio
import hashlib
import json
import logging
import re
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from xml.etree import ElementTree as ET


logger = logging.getLogger(__name__)


class SupplyChainRiskLevel(Enum):
    """供应链风险等级"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class SupplyChainCategory(Enum):
    """供应链安全类别"""

    DEPENDENCY = "dependency"
    VULNERABILITY = "vulnerability"
    LICENSE = "license"
    MALICIOUS = "malicious"
    OUTDATED = "outdated"
    INTEGRITY = "integrity"
    PROVENANCE = "provenance"
    TYPOSQUATTING = "typosquatting"


class LicenseRisk(Enum):
    """许可证风险等级"""

    PERMISSIVE = "permissive"  # MIT, Apache, BSD
    COPYLEFT = "copyleft"  # GPL, LGPL
    RESTRICTIVE = "restrictive"  # AGPL
    UNKNOWN = "unknown"
    PROPRIETARY = "proprietary"


@dataclass
class SupplyChainRequirement:
    """供应链安全要求定义"""

    id: str
    category: SupplyChainCategory
    title: str
    description: str
    risk_level: SupplyChainRiskLevel
    verification_method: str = ""
    slsa_level: int = 0  # SLSA级别 0-4


@dataclass
class DependencyInfo:
    """依赖信息"""

    name: str
    version: str
    group_id: str = ""
    artifact_id: str = ""
    package_type: str = "maven"  # maven, npm, pypi, gradle
    license: str = ""
    license_risk: LicenseRisk = LicenseRisk.UNKNOWN
    source_url: str = ""
    checksum: str = ""
    is_direct: bool = True
    transitive_depth: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "group_id": self.group_id,
            "artifact_id": self.artifact_id,
            "package_type": self.package_type,
            "license": self.license,
            "license_risk": self.license_risk.value,
            "source_url": self.source_url,
            "checksum": self.checksum,
            "is_direct": self.is_direct,
            "transitive_depth": self.transitive_depth,
        }


@dataclass
class SupplyChainFinding:
    """供应链安全发现"""

    requirement_id: str
    category: SupplyChainCategory
    risk_level: SupplyChainRiskLevel
    title: str
    description: str
    affected_dependencies: List[str] = field(default_factory=list)
    cve_ids: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    confidence: float = 0.9
    remediation_effort: str = "medium"  # low, medium, high

    def to_dict(self) -> Dict[str, Any]:
        return {
            "requirement_id": self.requirement_id,
            "category": self.category.value,
            "risk_level": self.risk_level.value,
            "title": self.title,
            "description": self.description,
            "affected_dependencies": self.affected_dependencies,
            "cve_ids": self.cve_ids,
            "recommendations": self.recommendations,
            "evidence": self.evidence,
            "confidence": self.confidence,
            "remediation_effort": self.remediation_effort,
        }


class MASVSSupplyChainAnalyzer:
    """
    MASVS供应链安全分析器

    基于OWASP MASVS 2.1标准和SLSA框架，分析移动应用的供应链安全风险。
    """

    # 供应链安全要求定义
    REQUIREMENTS = {
        "SUPPLY-1": SupplyChainRequirement(
            id="SUPPLY-1",
            category=SupplyChainCategory.DEPENDENCY,
            title="依赖清单完整性",
            description="应用必须维护完整的第三方依赖清单（SBOM）",
            risk_level=SupplyChainRiskLevel.MEDIUM,
            verification_method="检查依赖声明文件完整性",
            slsa_level=1,
        ),
        "SUPPLY-2": SupplyChainRequirement(
            id="SUPPLY-2",
            category=SupplyChainCategory.VULNERABILITY,
            title="已知漏洞检测",
            description="第三方依赖不应包含已知严重漏洞",
            risk_level=SupplyChainRiskLevel.CRITICAL,
            verification_method="CVE/GHSA数据库比对",
            slsa_level=2,
        ),
        "SUPPLY-3": SupplyChainRequirement(
            id="SUPPLY-3",
            category=SupplyChainCategory.LICENSE,
            title="许可证合规",
            description="所有依赖的许可证必须与应用分发模式兼容",
            risk_level=SupplyChainRiskLevel.MEDIUM,
            verification_method="许可证分析和合规检查",
            slsa_level=1,
        ),
        "SUPPLY-4": SupplyChainRequirement(
            id="SUPPLY-4",
            category=SupplyChainCategory.MALICIOUS,
            title="恶意依赖检测",
            description="检测可能的恶意或被劫持的依赖",
            risk_level=SupplyChainRiskLevel.CRITICAL,
            verification_method="恶意模式匹配和行为分析",
            slsa_level=3,
        ),
        "SUPPLY-5": SupplyChainRequirement(
            id="SUPPLY-5",
            category=SupplyChainCategory.OUTDATED,
            title="版本过时检测",
            description="依赖版本不应严重过时",
            risk_level=SupplyChainRiskLevel.LOW,
            verification_method="版本比较和发布日期检查",
            slsa_level=1,
        ),
        "SUPPLY-6": SupplyChainRequirement(
            id="SUPPLY-6",
            category=SupplyChainCategory.INTEGRITY,
            title="依赖完整性",
            description="依赖必须通过完整性验证（签名/校验和）",
            risk_level=SupplyChainRiskLevel.HIGH,
            verification_method="签名验证和校验和比对",
            slsa_level=2,
        ),
        "SUPPLY-7": SupplyChainRequirement(
            id="SUPPLY-7",
            category=SupplyChainCategory.PROVENANCE,
            title="来源可追溯",
            description="依赖应具有可验证的来源信息",
            risk_level=SupplyChainRiskLevel.MEDIUM,
            verification_method="来源证明验证",
            slsa_level=3,
        ),
        "SUPPLY-8": SupplyChainRequirement(
            id="SUPPLY-8",
            category=SupplyChainCategory.TYPOSQUATTING,
            title="仿冒包检测",
            description="检测可能的typosquatting攻击（包名仿冒）",
            risk_level=SupplyChainRiskLevel.HIGH,
            verification_method="包名相似度分析",
            slsa_level=2,
        ),
    }

    # 已知恶意库模式
    KNOWN_MALICIOUS_PATTERNS = [
        {
            "name": "malicious_ad_sdk",
            "patterns": [
                r"com\.malicious\.ad",
                r"com\.evil\.sdk",
            ],
            "description": "已知恶意广告SDK",
            "risk_level": SupplyChainRiskLevel.CRITICAL,
        },
        {
            "name": "data_exfiltration",
            "patterns": [
                r"com\.stealer\.",
                r"com\.grabber\.",
            ],
            "description": "数据窃取相关库",
            "risk_level": SupplyChainRiskLevel.CRITICAL,
        },
        {
            "name": "cryptominer",
            "patterns": [
                r"com\.coinhive\.",
                r"com\.cryptominer\.",
                r"com\.webminer\.",
            ],
            "description": "加密货币挖矿库",
            "risk_level": SupplyChainRiskLevel.HIGH,
        },
    ]

    # 已知有漏洞的库版本
    KNOWN_VULNERABLE_LIBS = {
        "com.squareup.okhttp3:okhttp": [
            {"version_range": "<3.12.0", "cve": "CVE-2018-20200", "severity": "high"},
            {"version_range": "<4.9.0", "cve": "CVE-2021-0341", "severity": "medium"},
        ],
        "com.google.code.gson:gson": [
            {"version_range": "<2.8.9", "cve": "CVE-2022-25647", "severity": "high"},
        ],
        "org.apache.httpcomponents:httpclient": [
            {"version_range": "<4.5.13", "cve": "CVE-2020-13956", "severity": "medium"},
        ],
        "com.fasterxml.jackson.core:jackson-databind": [
            {"version_range": "<2.9.10.8", "cve": "CVE-2020-36518", "severity": "high"},
            {"version_range": "<2.12.6.1", "cve": "CVE-2022-42003", "severity": "high"},
        ],
        "org.apache.commons:commons-text": [
            {"version_range": "<1.10.0", "cve": "CVE-2022-42889", "severity": "critical"},
        ],
        "log4j:log4j": [
            {"version_range": "<2.17.0", "cve": "CVE-2021-44228", "severity": "critical"},
        ],
        "ch.qos.logback:logback-core": [
            {"version_range": "<1.2.9", "cve": "CVE-2021-42550", "severity": "medium"},
        ],
        "com.squareup.retrofit2:retrofit": [
            {"version_range": "<2.5.0", "cve": "CVE-2018-1000850", "severity": "medium"},
        ],
        "org.bouncycastle:bcprov-jdk15on": [
            {"version_range": "<1.69", "cve": "CVE-2020-28052", "severity": "high"},
        ],
        "com.google.android.gms:play-services": [
            {"version_range": "<17.0.0", "cve": "CVE-2019-9465", "severity": "medium"},
        ],
    }

    # 许可证分类
    LICENSE_CLASSIFICATION = {
        # Permissive
        "MIT": LicenseRisk.PERMISSIVE,
        "Apache-2.0": LicenseRisk.PERMISSIVE,
        "Apache 2.0": LicenseRisk.PERMISSIVE,
        "BSD-2-Clause": LicenseRisk.PERMISSIVE,
        "BSD-3-Clause": LicenseRisk.PERMISSIVE,
        "ISC": LicenseRisk.PERMISSIVE,
        "Unlicense": LicenseRisk.PERMISSIVE,
        # Copyleft
        "GPL-2.0": LicenseRisk.COPYLEFT,
        "GPL-3.0": LicenseRisk.COPYLEFT,
        "LGPL-2.1": LicenseRisk.COPYLEFT,
        "LGPL-3.0": LicenseRisk.COPYLEFT,
        "MPL-2.0": LicenseRisk.COPYLEFT,
        # Restrictive
        "AGPL-3.0": LicenseRisk.RESTRICTIVE,
        # Proprietary
        "Commercial": LicenseRisk.PROPRIETARY,
        "Proprietary": LicenseRisk.PROPRIETARY,
    }

    # 流行库名称（用于typosquatting检测）
    POPULAR_LIBRARIES = [
        "okhttp",
        "retrofit",
        "gson",
        "picasso",
        "glide",
        "rxjava",
        "dagger",
        "butterknife",
        "eventbus",
        "leakcanary",
        "firebase",
        "facebook",
        "google",
        "twitter",
        "crashlytics",
        "realm",
        "greendao",
        "room",
        "sqldelight",
        "moshi",
    ]

    def __init__(self, enable_cache: bool = True) -> None:
        """初始化分析器"""
        self.enable_cache = enable_cache
        self.requirements = self.REQUIREMENTS
        self._cache: Dict[str, Any] = {}
        self._stats = {
            "total_analyses": 0,
            "dependencies_scanned": 0,
            "vulnerabilities_found": 0,
            "findings_count": 0,
        }
        logger.info("MASVSSupplyChainAnalyzer initialized")

    async def analyze_apk(
        self,
        apk_path: str,
        deep_scan: bool = True,
        check_online: bool = False,
    ) -> Dict[str, Any]:
        """
        分析APK的供应链安全

        Args:
            apk_path: APK文件路径
            deep_scan: 是否深度扫描
            check_online: 是否在线检查漏洞数据库

        Returns:
            分析结果字典
        """
        start_time = datetime.now()
        findings: List[SupplyChainFinding] = []
        dependencies: List[DependencyInfo] = []

        try:
            # 解析APK
            apk = await self._parse_apk(apk_path)
            if not apk:
                return {
                    "status": "error",
                    "error": "无法解析APK文件",
                    "apk_path": apk_path,
                }

            # 1. 提取依赖信息
            dependencies = await self._extract_dependencies(apk)
            self._stats["dependencies_scanned"] += len(dependencies)

            # 2. 检测已知漏洞
            vuln_findings = await self._detect_vulnerabilities(dependencies)
            findings.extend(vuln_findings)

            # 3. 检测恶意依赖
            malicious_findings = await self._detect_malicious_dependencies(apk, dependencies)
            findings.extend(malicious_findings)

            # 4. 许可证合规检查
            license_findings = await self._check_license_compliance(dependencies)
            findings.extend(license_findings)

            # 5. 版本过时检测
            outdated_findings = await self._detect_outdated_versions(dependencies)
            findings.extend(outdated_findings)

            # 6. Typosquatting检测
            typo_findings = await self._detect_typosquatting(dependencies)
            findings.extend(typo_findings)

            # 7. 完整性检查
            if deep_scan:
                integrity_findings = await self._check_integrity(apk, dependencies)
                findings.extend(integrity_findings)

            # 统计更新
            self._stats["total_analyses"] += 1
            self._stats["findings_count"] += len(findings)
            self._stats["vulnerabilities_found"] += len(
                [f for f in findings if f.category == SupplyChainCategory.VULNERABILITY]
            )

            # 计算整体风险评分
            risk_score = self._calculate_risk_score(findings)

            # 生成SBOM摘要
            sbom_summary = self._generate_sbom_summary(dependencies)

            return {
                "status": "completed",
                "apk_path": apk_path,
                "analysis_time": (datetime.now() - start_time).total_seconds(),
                "dependencies_count": len(dependencies),
                "dependencies": [d.to_dict() for d in dependencies],
                "findings_count": len(findings),
                "findings": [f.to_dict() for f in findings],
                "risk_score": risk_score,
                "sbom_summary": sbom_summary,
                "summary": {
                    "critical": len(
                        [f for f in findings if f.risk_level == SupplyChainRiskLevel.CRITICAL]
                    ),
                    "high": len([f for f in findings if f.risk_level == SupplyChainRiskLevel.HIGH]),
                    "medium": len(
                        [f for f in findings if f.risk_level == SupplyChainRiskLevel.MEDIUM]
                    ),
                    "low": len([f for f in findings if f.risk_level == SupplyChainRiskLevel.LOW]),
                    "info": len([f for f in findings if f.risk_level == SupplyChainRiskLevel.INFO]),
                },
            }

        except Exception as e:
            logger.error(f"供应链分析失败: {e}")
            return {
                "status": "error",
                "error": str(e),
                "apk_path": apk_path,
            }

    async def _parse_apk(self, apk_path: str) -> Optional[Any]:
        """解析APK文件"""
        try:
            from androguard.core.apk import APK

            return APK(apk_path)
        except ImportError:
            logger.warning("androguard不可用，使用ZIP解析")
            return await self._parse_apk_as_zip(apk_path)
        except Exception as e:
            logger.error(f"APK解析失败: {e}")
            return None

    async def _parse_apk_as_zip(self, apk_path: str) -> Optional[Dict]:
        """作为ZIP文件解析APK"""
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                return {
                    "files": zf.namelist(),
                    "path": apk_path,
                }
        except Exception as e:
            logger.error(f"ZIP解析失败: {e}")
            return None

    async def _extract_dependencies(self, apk: Any) -> List[DependencyInfo]:
        """提取依赖信息"""
        dependencies: List[DependencyInfo] = []

        try:
            # 1. 从classes.dex提取包名
            class_packages = await self._extract_class_packages(apk)

            # 2. 解析build.gradle（如果存在）
            gradle_deps = await self._parse_gradle_dependencies(apk)
            dependencies.extend(gradle_deps)

            # 3. 解析AndroidManifest.xml中的库引用
            manifest_deps = await self._parse_manifest_dependencies(apk)
            dependencies.extend(manifest_deps)

            # 4. 分析lib/目录中的SO库
            so_deps = await self._analyze_native_libraries(apk)
            dependencies.extend(so_deps)

            # 5. 从类名推断第三方库
            inferred_deps = self._infer_dependencies_from_classes(class_packages)

            # 合并去重
            seen = set()
            unique_deps = []
            for dep in dependencies + inferred_deps:
                key = f"{dep.group_id}:{dep.artifact_id}:{dep.version}"
                if key not in seen:
                    seen.add(key)
                    unique_deps.append(dep)

            return unique_deps

        except Exception as e:
            logger.error(f"依赖提取失败: {e}")
            return dependencies

    async def _extract_class_packages(self, apk: Any) -> Set[str]:
        """提取类包名"""
        packages = set()

        try:
            if hasattr(apk, "get_all_dex"):
                for dex in apk.get_all_dex():
                    for cls in dex.get_classes():
                        class_name = cls.get_name()
                        if class_name.startswith("L") and class_name.endswith(";"):
                            # Lcom/example/Class; -> com.example
                            parts = class_name[1:-1].rsplit("/", 1)
                            if len(parts) > 0:
                                package = parts[0].replace("/", ".")
                                # 只保留前三层
                                pkg_parts = package.split(".")[:3]
                                packages.add(".".join(pkg_parts))
            elif isinstance(apk, dict):
                # ZIP解析模式
                for filename in apk.get("files", []):
                    if filename.endswith(".dex"):
                        # 简单处理，无法深度分析
                        pass
        except Exception as e:
            logger.debug(f"类包名提取异常: {e}")

        return packages

    async def _parse_gradle_dependencies(self, apk: Any) -> List[DependencyInfo]:
        """解析Gradle依赖"""
        dependencies = []

        # Gradle依赖通常编译后不在APK中，但某些调试APK可能包含
        # 这里模拟解析

        return dependencies

    async def _parse_manifest_dependencies(self, apk: Any) -> List[DependencyInfo]:
        """从AndroidManifest解析依赖"""
        dependencies = []

        try:
            if hasattr(apk, "get_android_manifest_xml"):
                # 分析uses-library
                pass
        except Exception as e:
            logger.debug(f"Manifest解析异常: {e}")

        return dependencies

    async def _analyze_native_libraries(self, apk: Any) -> List[DependencyInfo]:
        """分析原生库"""
        dependencies = []

        try:
            if hasattr(apk, "get_files"):
                for filename in apk.get_files():
                    if "/lib/" in filename and filename.endswith(".so"):
                        lib_name = Path(filename).stem
                        if lib_name.startswith("lib"):
                            lib_name = lib_name[3:]

                        dependencies.append(
                            DependencyInfo(
                                name=lib_name,
                                version="unknown",
                                group_id="native",
                                artifact_id=lib_name,
                                package_type="native",
                            )
                        )
            elif isinstance(apk, dict):
                for filename in apk.get("files", []):
                    if "/lib/" in filename and filename.endswith(".so"):
                        lib_name = Path(filename).stem
                        if lib_name.startswith("lib"):
                            lib_name = lib_name[3:]

                        dependencies.append(
                            DependencyInfo(
                                name=lib_name,
                                version="unknown",
                                group_id="native",
                                artifact_id=lib_name,
                                package_type="native",
                            )
                        )
        except Exception as e:
            logger.debug(f"原生库分析异常: {e}")

        return dependencies

    def _infer_dependencies_from_classes(self, packages: Set[str]) -> List[DependencyInfo]:
        """从类名推断依赖"""
        dependencies = []

        # 已知库的包名映射
        KNOWN_LIBRARIES = {
            "com.squareup.okhttp3": DependencyInfo(
                name="okhttp3",
                version="unknown",
                group_id="com.squareup.okhttp3",
                artifact_id="okhttp",
            ),
            "com.google.gson": DependencyInfo(
                name="gson",
                version="unknown",
                group_id="com.google.code.gson",
                artifact_id="gson",
            ),
            "com.squareup.retrofit2": DependencyInfo(
                name="retrofit2",
                version="unknown",
                group_id="com.squareup.retrofit2",
                artifact_id="retrofit",
            ),
            "com.google.firebase": DependencyInfo(
                name="firebase",
                version="unknown",
                group_id="com.google.firebase",
                artifact_id="firebase-core",
            ),
            "com.facebook.android": DependencyInfo(
                name="facebook-sdk",
                version="unknown",
                group_id="com.facebook.android",
                artifact_id="facebook-android-sdk",
            ),
            "io.reactivex.rxjava3": DependencyInfo(
                name="rxjava3",
                version="unknown",
                group_id="io.reactivex.rxjava3",
                artifact_id="rxjava",
            ),
            "com.github.bumptech.glide": DependencyInfo(
                name="glide",
                version="unknown",
                group_id="com.github.bumptech.glide",
                artifact_id="glide",
            ),
            "com.squareup.picasso": DependencyInfo(
                name="picasso",
                version="unknown",
                group_id="com.squareup.picasso",
                artifact_id="picasso",
            ),
            "dagger.hilt": DependencyInfo(
                name="hilt",
                version="unknown",
                group_id="com.google.dagger",
                artifact_id="hilt-android",
            ),
            "org.jetbrains.kotlinx": DependencyInfo(
                name="kotlinx-coroutines",
                version="unknown",
                group_id="org.jetbrains.kotlinx",
                artifact_id="kotlinx-coroutines-core",
            ),
        }

        for pkg in packages:
            for known_pkg, dep_info in KNOWN_LIBRARIES.items():
                if pkg.startswith(known_pkg):
                    dependencies.append(dep_info)
                    break

        return dependencies

    async def _detect_vulnerabilities(
        self, dependencies: List[DependencyInfo]
    ) -> List[SupplyChainFinding]:
        """检测已知漏洞"""
        findings = []

        for dep in dependencies:
            lib_key = f"{dep.group_id}:{dep.artifact_id}"

            if lib_key in self.KNOWN_VULNERABLE_LIBS:
                vulns = self.KNOWN_VULNERABLE_LIBS[lib_key]

                for vuln in vulns:
                    # 简化版本比较（实际应使用semver）
                    if self._is_version_vulnerable(dep.version, vuln["version_range"]):
                        severity = vuln["severity"]
                        risk_level = {
                            "critical": SupplyChainRiskLevel.CRITICAL,
                            "high": SupplyChainRiskLevel.HIGH,
                            "medium": SupplyChainRiskLevel.MEDIUM,
                            "low": SupplyChainRiskLevel.LOW,
                        }.get(severity, SupplyChainRiskLevel.MEDIUM)

                        findings.append(
                            SupplyChainFinding(
                                requirement_id="SUPPLY-2",
                                category=SupplyChainCategory.VULNERABILITY,
                                risk_level=risk_level,
                                title=f"已知漏洞: {vuln['cve']}",
                                description=f"依赖 {lib_key}:{dep.version} 存在已知漏洞 {vuln['cve']}",
                                affected_dependencies=[f"{lib_key}:{dep.version}"],
                                cve_ids=[vuln["cve"]],
                                recommendations=[
                                    f"升级 {dep.artifact_id} 到最新版本",
                                    f"检查 {vuln['cve']} 的详细影响",
                                ],
                                evidence=[
                                    f"版本 {dep.version} 在受影响范围 {vuln['version_range']}"
                                ],
                            )
                        )

        return findings

    def _is_version_vulnerable(self, version: str, version_range: str) -> bool:
        """检查版本是否在漏洞范围内"""
        if version == "unknown":
            return True  # 未知版本保守认为有漏洞

        try:
            # 解析版本范围，如 "<3.12.0"
            if version_range.startswith("<"):
                max_version = version_range[1:]
                return self._compare_versions(version, max_version) < 0
            if version_range.startswith("<="):
                max_version = version_range[2:]
                return self._compare_versions(version, max_version) <= 0
        except Exception:
            pass

        return False

    def _compare_versions(self, v1: str, v2: str) -> int:
        """比较版本号"""
        try:
            parts1 = [int(x) for x in re.split(r"[.\-]", v1) if x.isdigit()]
            parts2 = [int(x) for x in re.split(r"[.\-]", v2) if x.isdigit()]

            for i in range(max(len(parts1), len(parts2))):
                p1 = parts1[i] if i < len(parts1) else 0
                p2 = parts2[i] if i < len(parts2) else 0
                if p1 < p2:
                    return -1
                if p1 > p2:
                    return 1
            return 0
        except Exception:
            return 0

    async def _detect_malicious_dependencies(
        self, apk: Any, dependencies: List[DependencyInfo]
    ) -> List[SupplyChainFinding]:
        """检测恶意依赖"""
        findings = []

        try:
            # 获取所有类名
            class_names = []
            if hasattr(apk, "get_all_dex"):
                for dex in apk.get_all_dex():
                    for cls in dex.get_classes():
                        class_names.append(cls.get_name())

            # 检测恶意模式
            for pattern_group in self.KNOWN_MALICIOUS_PATTERNS:
                for pattern in pattern_group["patterns"]:
                    regex = re.compile(pattern)
                    matches = [cn for cn in class_names if regex.search(cn)]

                    if matches:
                        findings.append(
                            SupplyChainFinding(
                                requirement_id="SUPPLY-4",
                                category=SupplyChainCategory.MALICIOUS,
                                risk_level=pattern_group["risk_level"],
                                title=f"检测到可疑依赖: {pattern_group['name']}",
                                description=pattern_group["description"],
                                affected_dependencies=matches[:5],  # 最多显示5个
                                recommendations=[
                                    "立即移除该依赖",
                                    "检查应用其他安全问题",
                                    "审计应用数据流向",
                                ],
                                evidence=[f"匹配模式: {pattern}"],
                            )
                        )
        except Exception as e:
            logger.debug(f"恶意依赖检测异常: {e}")

        return findings

    async def _check_license_compliance(
        self, dependencies: List[DependencyInfo]
    ) -> List[SupplyChainFinding]:
        """检查许可证合规"""
        findings = []

        restrictive_deps = []
        copyleft_deps = []
        unknown_deps = []

        for dep in dependencies:
            license_name = dep.license

            if license_name in self.LICENSE_CLASSIFICATION:
                risk = self.LICENSE_CLASSIFICATION[license_name]
                dep.license_risk = risk

                if risk == LicenseRisk.RESTRICTIVE:
                    restrictive_deps.append(dep)
                elif risk == LicenseRisk.COPYLEFT:
                    copyleft_deps.append(dep)
            else:
                unknown_deps.append(dep)

        if restrictive_deps:
            findings.append(
                SupplyChainFinding(
                    requirement_id="SUPPLY-3",
                    category=SupplyChainCategory.LICENSE,
                    risk_level=SupplyChainRiskLevel.HIGH,
                    title="检测到限制性许可证依赖",
                    description="应用使用了AGPL等限制性许可证的依赖，可能需要开源应用代码",
                    affected_dependencies=[d.name for d in restrictive_deps],
                    recommendations=[
                        "评估许可证对商业分发的影响",
                        "考虑替换为宽松许可证的库",
                        "咨询法务团队",
                    ],
                )
            )

        if copyleft_deps:
            findings.append(
                SupplyChainFinding(
                    requirement_id="SUPPLY-3",
                    category=SupplyChainCategory.LICENSE,
                    risk_level=SupplyChainRiskLevel.MEDIUM,
                    title="检测到Copyleft许可证依赖",
                    description="应用使用了GPL/LGPL等Copyleft许可证的依赖",
                    affected_dependencies=[d.name for d in copyleft_deps],
                    recommendations=[
                        "确保符合Copyleft许可证要求",
                        "检查是否需要提供源代码",
                    ],
                )
            )

        if unknown_deps and len(unknown_deps) > len(dependencies) * 0.3:
            findings.append(
                SupplyChainFinding(
                    requirement_id="SUPPLY-3",
                    category=SupplyChainCategory.LICENSE,
                    risk_level=SupplyChainRiskLevel.LOW,
                    title="大量依赖许可证未知",
                    description=f"{len(unknown_deps)}个依赖的许可证无法识别",
                    affected_dependencies=[d.name for d in unknown_deps[:10]],
                    recommendations=[
                        "手动审核依赖许可证",
                        "建立许可证清单",
                    ],
                )
            )

        return findings

    async def _detect_outdated_versions(
        self, dependencies: List[DependencyInfo]
    ) -> List[SupplyChainFinding]:
        """检测过时版本"""
        findings = []

        # 简化实现：检查未知版本
        unknown_version_deps = [d for d in dependencies if d.version == "unknown"]

        if unknown_version_deps:
            findings.append(
                SupplyChainFinding(
                    requirement_id="SUPPLY-5",
                    category=SupplyChainCategory.OUTDATED,
                    risk_level=SupplyChainRiskLevel.LOW,
                    title="依赖版本无法确定",
                    description=f"{len(unknown_version_deps)}个依赖的版本无法确定，可能存在过时风险",
                    affected_dependencies=[d.name for d in unknown_version_deps[:10]],
                    recommendations=[
                        "使用SBOM工具生成完整依赖清单",
                        "定期更新依赖版本",
                    ],
                )
            )

        return findings

    async def _detect_typosquatting(
        self, dependencies: List[DependencyInfo]
    ) -> List[SupplyChainFinding]:
        """检测Typosquatting攻击"""
        findings = []

        for dep in dependencies:
            dep_name_lower = dep.name.lower()

            for popular in self.POPULAR_LIBRARIES:
                # 检测相似但不同的名称
                if dep_name_lower != popular and self._is_typosquat(dep_name_lower, popular):
                    findings.append(
                        SupplyChainFinding(
                            requirement_id="SUPPLY-8",
                            category=SupplyChainCategory.TYPOSQUATTING,
                            risk_level=SupplyChainRiskLevel.HIGH,
                            title=f"可能的Typosquatting: {dep.name}",
                            description=f"依赖 {dep.name} 与流行库 {popular} 名称相似，可能是仿冒包",
                            affected_dependencies=[dep.name],
                            recommendations=[
                                f"验证是否应该使用 {popular}",
                                "检查依赖来源",
                                "审计依赖代码",
                            ],
                        )
                    )

        return findings

    def _is_typosquat(self, name: str, target: str) -> bool:
        """检测是否为typosquat"""
        # 编辑距离检测
        if len(name) == len(target):
            diff = sum(1 for a, b in zip(name, target) if a != b)
            if diff == 1:
                return True

        # 字符调换检测
        if len(name) == len(target):
            for i in range(len(name) - 1):
                swapped = name[:i] + name[i + 1] + name[i] + name[i + 2 :]
                if swapped == target:
                    return True

        # 缺少/多余字符
        if abs(len(name) - len(target)) == 1:
            shorter, longer = (name, target) if len(name) < len(target) else (target, name)
            for i in range(len(longer)):
                if longer[:i] + longer[i + 1 :] == shorter:
                    return True

        return False

    async def _check_integrity(
        self, apk: Any, dependencies: List[DependencyInfo]
    ) -> List[SupplyChainFinding]:
        """检查完整性"""
        findings = []

        # 检查是否有签名验证
        # 简化实现

        return findings

    def _calculate_risk_score(self, findings: List[SupplyChainFinding]) -> float:
        """计算风险评分"""
        if not findings:
            return 0.0

        score = 0.0
        weights = {
            SupplyChainRiskLevel.CRITICAL: 10.0,
            SupplyChainRiskLevel.HIGH: 7.0,
            SupplyChainRiskLevel.MEDIUM: 4.0,
            SupplyChainRiskLevel.LOW: 2.0,
            SupplyChainRiskLevel.INFO: 0.5,
        }

        for finding in findings:
            score += weights.get(finding.risk_level, 1.0)

        # 归一化到0-100
        max_score = len(findings) * 10.0
        normalized = min(100.0, (score / max_score) * 100) if max_score > 0 else 0.0

        return round(normalized, 2)

    def _generate_sbom_summary(self, dependencies: List[DependencyInfo]) -> Dict[str, Any]:
        """生成SBOM摘要"""
        return {
            "format": "CycloneDX",
            "version": "1.4",
            "components_count": len(dependencies),
            "by_type": {
                "maven": len([d for d in dependencies if d.package_type == "maven"]),
                "native": len([d for d in dependencies if d.package_type == "native"]),
                "npm": len([d for d in dependencies if d.package_type == "npm"]),
                "other": len(
                    [d for d in dependencies if d.package_type not in ["maven", "native", "npm"]]
                ),
            },
            "by_license_risk": {
                "permissive": len(
                    [d for d in dependencies if d.license_risk == LicenseRisk.PERMISSIVE]
                ),
                "copyleft": len(
                    [d for d in dependencies if d.license_risk == LicenseRisk.COPYLEFT]
                ),
                "restrictive": len(
                    [d for d in dependencies if d.license_risk == LicenseRisk.RESTRICTIVE]
                ),
                "unknown": len([d for d in dependencies if d.license_risk == LicenseRisk.UNKNOWN]),
            },
        }

    # ========== P0-T5 SBOM生成功能 ==========

    def generate_cyclonedx_sbom(
        self,
        dependencies: List[DependencyInfo],
        app_name: str = "unknown",
        app_version: str = "1.0.0",
        output_format: str = "json",
    ) -> Dict[str, Any]:
        """
        生成完整的CycloneDX SBOM (Software Bill of Materials)

        P0-T5.1: CycloneDX生成器
        遵循CycloneDX 1.4标准，支持JSON和XML输出格式

        Args:
            dependencies: 依赖信息列表
            app_name: 应用名称
            app_version: 应用版本
            output_format: 输出格式 (json/xml)

        Returns:
            完整的CycloneDX SBOM文档
        """
        import uuid

        # 生成SBOM元数据
        sbom_uuid = str(uuid.uuid4())
        timestamp = datetime.now(UTC).isoformat() + "Z"

        # 构建CycloneDX 1.4格式
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "serialNumber": f"urn:uuid:{sbom_uuid}",
            "version": 1,
            "metadata": {
                "timestamp": timestamp,
                "tools": [{"vendor": "Innora", "name": "Innora-Sentinel", "version": "0.3.4"}],
                "component": {
                    "type": "application",
                    "name": app_name,
                    "version": app_version,
                    "bom-ref": f"pkg:generic/{app_name}@{app_version}",
                },
            },
            "components": [],
            "dependencies": [],
        }

        # 添加组件
        for dep in dependencies:
            component = self._dependency_to_cyclonedx_component(dep)
            sbom["components"].append(component)

            # 添加依赖关系
            dep_ref = {
                "ref": component["bom-ref"],
                "dependsOn": [],  # 可扩展为传递依赖
            }
            sbom["dependencies"].append(dep_ref)

        # 添加主应用的依赖关系
        main_dep = {
            "ref": f"pkg:generic/{app_name}@{app_version}",
            "dependsOn": [c["bom-ref"] for c in sbom["components"] if c.get("scope") == "required"],
        }
        sbom["dependencies"].insert(0, main_dep)

        # 统计信息
        sbom["_metadata"] = {
            "generator": "Innora-Sentinel SBOM Generator",
            "generated_at": timestamp,
            "total_components": len(sbom["components"]),
            "by_type": self._count_by_type(dependencies),
            "by_license_risk": self._count_by_license_risk(dependencies),
        }

        if output_format == "xml":
            return self._sbom_to_xml(sbom)

        return sbom

    def _dependency_to_cyclonedx_component(self, dep: DependencyInfo) -> Dict[str, Any]:
        """将DependencyInfo转换为CycloneDX组件格式"""

        # 确定组件类型
        component_type = "library"
        if dep.package_type == "native":
            component_type = "library"
        elif dep.package_type == "framework":
            component_type = "framework"

        # 构建purl (Package URL)
        purl = self._build_purl(dep)

        component = {
            "type": component_type,
            "bom-ref": purl,
            "name": dep.name,
            "version": dep.version,
            "purl": purl,
            "scope": "required" if dep.is_direct else "optional",
        }

        # 添加组ID（Maven格式）
        if dep.group_id:
            component["group"] = dep.group_id

        # 添加许可证信息
        if dep.license:
            component["licenses"] = [
                {
                    "license": {
                        "id": dep.license if self._is_spdx_id(dep.license) else None,
                        "name": dep.license,
                    }
                }
            ]

        # 添加哈希值
        if dep.checksum:
            component["hashes"] = [{"alg": "SHA-256", "content": dep.checksum}]

        # 添加外部引用
        if dep.source_url:
            component["externalReferences"] = [{"type": "website", "url": dep.source_url}]

        return component

    def _build_purl(self, dep: DependencyInfo) -> str:
        """构建Package URL (purl) 标识符"""
        purl_type_map = {
            "maven": "maven",
            "npm": "npm",
            "pypi": "pypi",
            "gradle": "maven",
            "native": "generic",
            "cocoapods": "cocoapods",
            "carthage": "carthage",
            "swift": "swift",
        }

        purl_type = purl_type_map.get(dep.package_type, "generic")

        if purl_type == "maven" and dep.group_id:
            return f"pkg:{purl_type}/{dep.group_id}/{dep.name}@{dep.version}"
        return f"pkg:{purl_type}/{dep.name}@{dep.version}"

    def _is_spdx_id(self, license_str: str) -> bool:
        """检查是否为有效的SPDX许可证ID"""
        spdx_ids = {
            "MIT",
            "Apache-2.0",
            "BSD-2-Clause",
            "BSD-3-Clause",
            "GPL-2.0",
            "GPL-3.0",
            "LGPL-2.1",
            "LGPL-3.0",
            "MPL-2.0",
            "CDDL-1.0",
            "EPL-1.0",
            "EPL-2.0",
            "ISC",
            "Unlicense",
            "WTFPL",
            "Zlib",
        }
        return license_str in spdx_ids

    def _count_by_type(self, dependencies: List[DependencyInfo]) -> Dict[str, int]:
        """按类型统计依赖数量"""
        counts: Dict[str, int] = {}
        for dep in dependencies:
            pkg_type = dep.package_type
            counts[pkg_type] = counts.get(pkg_type, 0) + 1
        return counts

    def _count_by_license_risk(self, dependencies: List[DependencyInfo]) -> Dict[str, int]:
        """按许可证风险统计"""
        counts: Dict[str, int] = {}
        for dep in dependencies:
            risk = dep.license_risk.value
            counts[risk] = counts.get(risk, 0) + 1
        return counts

    def _sbom_to_xml(self, sbom: Dict[str, Any]) -> Dict[str, Any]:
        """将SBOM转换为XML格式"""
        # 构建XML
        root = ET.Element("bom")
        root.set("xmlns", "http://cyclonedx.org/schema/bom/1.4")
        root.set("version", str(sbom.get("version", 1)))
        root.set("serialNumber", sbom.get("serialNumber", ""))

        # 元数据
        metadata = ET.SubElement(root, "metadata")
        timestamp_el = ET.SubElement(metadata, "timestamp")
        timestamp_el.text = sbom["metadata"]["timestamp"]

        # 工具
        tools = ET.SubElement(metadata, "tools")
        for tool in sbom["metadata"]["tools"]:
            tool_el = ET.SubElement(tools, "tool")
            ET.SubElement(tool_el, "vendor").text = tool["vendor"]
            ET.SubElement(tool_el, "name").text = tool["name"]
            ET.SubElement(tool_el, "version").text = tool["version"]

        # 组件
        components = ET.SubElement(root, "components")
        for comp in sbom["components"]:
            comp_el = ET.SubElement(components, "component")
            comp_el.set("type", comp["type"])
            comp_el.set("bom-ref", comp["bom-ref"])
            ET.SubElement(comp_el, "name").text = comp["name"]
            ET.SubElement(comp_el, "version").text = comp["version"]
            if "purl" in comp:
                ET.SubElement(comp_el, "purl").text = comp["purl"]

        xml_str = ET.tostring(root, encoding="unicode")
        return {"format": "xml", "content": xml_str, "_metadata": sbom.get("_metadata", {})}

    def export_sbom_to_file(
        self,
        dependencies: List[DependencyInfo],
        output_path: str,
        app_name: str = "unknown",
        app_version: str = "1.0.0",
        output_format: str = "json",
    ) -> str:
        """
        导出SBOM到文件

        Args:
            dependencies: 依赖列表
            output_path: 输出文件路径
            app_name: 应用名称
            app_version: 应用版本
            output_format: 输出格式 (json/xml)

        Returns:
            输出文件路径
        """
        sbom = self.generate_cyclonedx_sbom(
            dependencies=dependencies,
            app_name=app_name,
            app_version=app_version,
            output_format=output_format,
        )

        output_file = Path(output_path)

        if output_format == "xml":
            with open(output_file, "w", encoding="utf-8") as f:
                f.write(sbom["content"])
        else:
            with open(output_file, "w", encoding="utf-8") as f:
                json.dump(sbom, f, indent=2, ensure_ascii=False)

        logger.info(f"SBOM exported to: {output_file}")
        return str(output_file)

    # ========== P0-T5.2 漏洞扫描集成 ==========

    async def scan_vulnerabilities(
        self, sbom: Dict[str, Any], scan_sources: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        扫描SBOM中的漏洞

        P0-T5.2: 漏洞扫描集成
        集成多个漏洞数据源进行扫描

        Args:
            sbom: CycloneDX SBOM文档
            scan_sources: 扫描源列表 (osv, nvd, ghsa)

        Returns:
            漏洞扫描结果
        """
        if scan_sources is None:
            scan_sources = ["osv", "ghsa"]

        results = {
            "scan_timestamp": datetime.now(UTC).isoformat() + "Z",
            "sbom_serial": sbom.get("serialNumber", ""),
            "components_scanned": len(sbom.get("components", [])),
            "vulnerabilities": [],
            "summary": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
            "sources_used": scan_sources,
        }

        # 扫描每个组件
        for component in sbom.get("components", []):
            purl = component.get("purl", "")
            name = component.get("name", "")
            version = component.get("version", "")

            # OSV.dev扫描
            if "osv" in scan_sources:
                osv_vulns = await self._scan_osv(name, version, purl)
                for vuln in osv_vulns:
                    vuln["component"] = name
                    vuln["component_version"] = version
                    vuln["source"] = "osv"
                    results["vulnerabilities"].append(vuln)

            # GitHub Advisory扫描
            if "ghsa" in scan_sources:
                ghsa_vulns = await self._scan_ghsa(name, version)
                for vuln in ghsa_vulns:
                    vuln["component"] = name
                    vuln["component_version"] = version
                    vuln["source"] = "ghsa"
                    results["vulnerabilities"].append(vuln)

        # 更新统计
        for vuln in results["vulnerabilities"]:
            severity = vuln.get("severity", "unknown").lower()
            results["summary"]["total"] += 1
            if severity in results["summary"]:
                results["summary"][severity] += 1

        return results

    async def _scan_osv(self, package_name: str, version: str, purl: str) -> List[Dict[str, Any]]:
        """使用OSV.dev API扫描漏洞"""
        vulnerabilities = []

        try:
            import aiohttp

            # OSV.dev API
            url = "https://api.osv.dev/v1/query"
            payload = {"package": {"name": package_name}, "version": version}

            # 如果有purl，使用purl查询
            if purl:
                payload = {"package": {"purl": purl}}

            async with aiohttp.ClientSession() as session:
                async with session.post(url, json=payload, timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for vuln in data.get("vulns", []):
                            vulnerabilities.append(
                                {
                                    "id": vuln.get("id", ""),
                                    "aliases": vuln.get("aliases", []),
                                    "summary": vuln.get("summary", ""),
                                    "severity": self._osv_severity(vuln),
                                    "references": [
                                        ref.get("url") for ref in vuln.get("references", [])
                                    ],
                                    "fixed_versions": self._extract_fixed_versions(vuln),
                                }
                            )

        except ImportError:
            logger.warning("aiohttp not installed, skipping OSV scan")
        except Exception as e:
            logger.error(f"OSV scan error for {package_name}: {e}")

        return vulnerabilities

    async def _scan_ghsa(self, package_name: str, version: str) -> List[Dict[str, Any]]:
        """使用GitHub Advisory Database扫描漏洞"""
        vulnerabilities = []

        try:
            import aiohttp

            # GitHub Advisory API (公开端点)
            url = "https://api.github.com/advisories"
            params = {"affects": package_name, "per_page": 10}

            headers = {
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            }

            async with aiohttp.ClientSession() as session:
                async with session.get(url, params=params, headers=headers, timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        for advisory in data:
                            # 检查版本是否受影响
                            if self._is_version_affected(advisory, version):
                                vulnerabilities.append(
                                    {
                                        "id": advisory.get("ghsa_id", ""),
                                        "cve": advisory.get("cve_id", ""),
                                        "summary": advisory.get("summary", ""),
                                        "severity": advisory.get("severity", "unknown"),
                                        "references": [advisory.get("html_url", "")],
                                        "fixed_versions": [],
                                    }
                                )

        except ImportError:
            logger.warning("aiohttp not installed, skipping GHSA scan")
        except Exception as e:
            logger.error(f"GHSA scan error for {package_name}: {e}")

        return vulnerabilities

    def _osv_severity(self, vuln: Dict[str, Any]) -> str:
        """从OSV漏洞数据提取严重程度"""
        severity_data = vuln.get("severity", [])
        if severity_data:
            for sev in severity_data:
                if sev.get("type") == "CVSS_V3":
                    score = float(sev.get("score", "0").split("/")[0])
                    if score >= 9.0:
                        return "critical"
                    if score >= 7.0:
                        return "high"
                    if score >= 4.0:
                        return "medium"
                    return "low"
        return "unknown"

    def _extract_fixed_versions(self, vuln: Dict[str, Any]) -> List[str]:
        """提取修复版本"""
        fixed = []
        for affected in vuln.get("affected", []):
            for rng in affected.get("ranges", []):
                for event in rng.get("events", []):
                    if "fixed" in event:
                        fixed.append(event["fixed"])
        return fixed

    def _is_version_affected(self, advisory: Dict[str, Any], version: str) -> bool:
        """检查版本是否受漏洞影响"""
        # 简化实现：检查vulnerable_versions字段
        vulnerable = advisory.get("vulnerabilities", [])
        for vuln in vulnerable:
            vuln_range = vuln.get("vulnerable_version_range", "")
            if vuln_range and version in vuln_range:
                return True
        return True  # 默认返回True以保守处理

    def generate_vex_document(
        self, sbom: Dict[str, Any], vulnerabilities: Dict[str, Any], app_name: str = "unknown"
    ) -> Dict[str, Any]:
        """
        生成VEX (Vulnerability Exploitability eXchange) 文档

        Args:
            sbom: SBOM文档
            vulnerabilities: 漏洞扫描结果
            app_name: 应用名称

        Returns:
            VEX文档
        """
        vex = {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": f"urn:uuid:{__import__('uuid').uuid4()!s}",
            "author": "Innora-Sentinel",
            "timestamp": datetime.now(UTC).isoformat() + "Z",
            "version": 1,
            "product": {
                "@id": sbom.get("metadata", {}).get("component", {}).get("bom-ref", ""),
                "name": app_name,
            },
            "statements": [],
        }

        # 为每个漏洞生成声明
        for vuln in vulnerabilities.get("vulnerabilities", []):
            statement = {
                "vulnerability": {
                    "@id": vuln.get("id", ""),
                    "name": vuln.get("id", ""),
                    "description": vuln.get("summary", ""),
                },
                "products": [
                    {
                        "@id": f"pkg:generic/{vuln.get('component')}@{vuln.get('component_version')}",
                        "subcomponents": [],
                    }
                ],
                "status": "affected",  # affected, not_affected, fixed, under_investigation
                "justification": "",
                "action_statement": f"Upgrade to fixed version: {', '.join(vuln.get('fixed_versions', ['N/A']))}",
            }
            vex["statements"].append(statement)

        return vex

    def get_stats(self) -> Dict[str, Any]:
        """获取统计信息"""
        return {
            **self._stats,
            "requirements_defined": len(self.requirements),
            "known_vulnerable_libs": len(self.KNOWN_VULNERABLE_LIBS),
            "malicious_patterns": len(self.KNOWN_MALICIOUS_PATTERNS),
            "popular_libraries": len(self.POPULAR_LIBRARIES),
        }


# 导出
__all__ = [
    "MASVSSupplyChainAnalyzer",
    "SupplyChainFinding",
    "SupplyChainRequirement",
    "SupplyChainRiskLevel",
    "SupplyChainCategory",
    "DependencyInfo",
    "LicenseRisk",
    # P0-T5 SBOM生成功能
    # - generate_cyclonedx_sbom(): 生成CycloneDX 1.4 SBOM
    # - export_sbom_to_file(): 导出SBOM到文件
    # - scan_vulnerabilities(): 漏洞扫描(OSV/GHSA)
    # - generate_vex_document(): 生成VEX文档
]

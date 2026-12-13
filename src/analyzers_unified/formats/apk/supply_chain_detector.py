#!/usr/bin/env python3
"""
APK供应链攻击检测器 (A90)
========================

检测APK依赖链中的供应链攻击风险。

分析能力:
- 已知恶意SDK识别 (Goldoson/SpinOk/Joker等)
- typosquatting包名检测
- 过时依赖识别
- 权限过度请求SDK检测
- 依赖关系链分析
- 供应链风险评分
"""

import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── 枚举类型 ─────────────────────────────────────────────────────


class RiskLevel(Enum):
    """风险等级"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class RiskType(Enum):
    """风险类型"""

    KNOWN_MALICIOUS = "known_malicious"
    TYPOSQUATTING = "typosquatting"
    OUTDATED = "outdated"
    EXCESSIVE_PERMISSIONS = "excessive_permissions"
    SUSPICIOUS_BEHAVIOR = "suspicious_behavior"


# ─── 数据类 ────────────────────────────────────────────────────────


@dataclass
class DependencyRisk:
    """依赖风险"""

    library_name: str
    version: Optional[str] = None
    risk_type: RiskType = RiskType.OUTDATED
    severity: RiskLevel = RiskLevel.LOW
    cve_id: Optional[str] = None
    description: str = ""
    evidence: List[str] = field(default_factory=list)
    permissions_requested: List[str] = field(default_factory=list)


@dataclass
class SupplyChainResult:
    """供应链分析结果"""

    dependencies: List[str] = field(default_factory=list)
    risky_dependencies: List[DependencyRisk] = field(default_factory=list)
    typosquatting_risks: List[DependencyRisk] = field(default_factory=list)
    known_malicious: List[DependencyRisk] = field(default_factory=list)
    total_risk_score: float = 0.0
    raw_dex_strings: str = ""
    raw_gradle_deps: str = ""

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        critical_count = sum(1 for r in self.risky_dependencies if r.severity == RiskLevel.CRITICAL)
        high_count = sum(1 for r in self.risky_dependencies if r.severity == RiskLevel.HIGH)

        return {
            "total_dependencies": len(self.dependencies),
            "risky_count": len(self.risky_dependencies),
            "critical_risks": critical_count,
            "high_risks": high_count,
            "typosquatting_risks": len(self.typosquatting_risks),
            "known_malicious_count": len(self.known_malicious),
            "total_risk_score": self.total_risk_score,
        }


# ─── 已知恶意SDK数据库 ───────────────────────────────────────────────

KNOWN_MALICIOUS_SDKS = {
    "goldoson": {
        "name": "Goldoson",
        "packages": ["com.goldoson", "com.android.goldoson"],
        "severity": RiskLevel.CRITICAL,
        "description": "Goldoson是一个臭名昭著的恶意广告库，会显示侵入式广告",
        "cve": "N/A",
        "indicators": ["Goldoson", "goldoson"],
    },
    "spinok": {
        "name": "SpinOk",
        "packages": ["com.spinok", "com.android.spinok"],
        "severity": RiskLevel.CRITICAL,
        "description": "SpinOk恶意SDK用于点击欺诈和恶意广告",
        "cve": "N/A",
        "indicators": ["SpinOk", "spinok", "spin.ok"],
    },
    "joker": {
        "name": "Joker",
        "packages": ["com.joker", "com.android.joker"],
        "severity": RiskLevel.CRITICAL,
        "description": "Joker恶意软件订阅用户付费服务而不经许可",
        "cve": "CVE-2017-0804",
        "indicators": ["Joker", "joker"],
    },
    "hiddad": {
        "name": "HiddenAd",
        "packages": ["com.hiddad", "com.android.hiddenads"],
        "severity": RiskLevel.CRITICAL,
        "description": "HiddenAd是一个恶意广告库，隐藏其活动",
        "cve": "N/A",
        "indicators": ["HiddenAd", "hiddenads", "hiddad"],
    },
    "baidu_union": {
        "name": "Baidu Union Malicious Variant",
        "packages": ["com.baidu.union.fake", "com.baidu.mobsad.fake"],
        "severity": RiskLevel.HIGH,
        "description": "已知的伪造百度联盟SDK，可能用于恶意目的",
        "cve": "N/A",
        "indicators": ["baidu.union.fake", "baidu.mobsad.fake"],
    },
}

# Typosquatting候选（常见的拼写错误或混淆）
TYPOSQUATTING_CANDIDATES = {
    "com.google": ["com.gogle", "com.gooqle", "com.goog1e", "com.google.goog"],
    "com.facebook": ["com.facebok", "com.facebook.fake", "com.fb.app"],
    "com.twitter": ["com.twiter", "com.twitter.fake", "com.twitter.app"],
    "androidx": ["android.x", "androidxs", "android.xs"],
}

# 权限过度请求的SDK签名
EXCESSIVE_PERMISSION_SDKS = {
    "CALENDAR": ["com.calendar", "com.organizer"],
    "CAMERA": ["com.photo.editor", "com.video.editor"],
    "CONTACTS": ["com.contact.sync", "com.contact.backup"],
    "LOCATION": ["com.location.tracker", "com.gps.tracker"],
    "MICROPHONE": ["com.voice.record", "com.audio.record"],
    "SMS": ["com.sms.monitor", "com.sms.app"],
}

# 已知的安全过时的库
OUTDATED_LIBRARIES = {
    "com.google.android.support": {
        "min_safe_version": "26.0.0",
        "description": "Android Support Library已弃用，应使用AndroidX",
    },
    "com.android.support": {
        "min_safe_version": "28.0.0",
        "description": "Android Support Library已弃用，应使用AndroidX",
    },
    "commons-httpclient": {
        "min_safe_version": "4.0.0",
        "description": "HttpClient已弃用，应使用OkHttp或Retrofit",
    },
    "javax.mail": {"min_safe_version": "1.6.0", "description": "老版本JavaMail有安全问题"},
}


# ─── 分析器 ───────────────────────────────────────────────────────


class SupplyChainDetector:
    """APK供应链攻击检测器"""

    def __init__(self) -> None:
        self.result = SupplyChainResult()

    def analyze(self, dex_strings: List[str], gradle_deps: List[str] = None) -> SupplyChainResult:
        """分析供应链风险

        Args:
            dex_strings: DEX文件中提取的字符串列表
            gradle_deps: gradle依赖列表（可选）

        Returns:
            分析结果
        """
        self.result = SupplyChainResult(
            raw_dex_strings="\n".join(dex_strings),
            raw_gradle_deps="\n".join(gradle_deps) if gradle_deps else "",
        )

        combined_content = "\n".join(dex_strings)
        if gradle_deps:
            combined_content += "\n" + "\n".join(gradle_deps)

        # 提取依赖
        self._extract_dependencies(dex_strings, gradle_deps or [])

        # 检测已知恶意SDK
        self._detect_known_malicious(combined_content)

        # 检测typosquatting
        self._detect_typosquatting(self.result.dependencies)

        # 检测过时依赖
        self._detect_outdated(self.result.dependencies)

        # 检测权限过度请求
        self._detect_excessive_permissions(combined_content)

        # 计算风险评分
        self._calculate_risk_score()

        return self.result

    def analyze_bytes(self, data: bytes) -> SupplyChainResult:
        """分析bytes形式的内容"""
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            content = data.decode("latin-1")

        strings = content.split("\n")
        return self.analyze(strings)

    def _extract_dependencies(self, dex_strings: List[str], gradle_deps: List[str]) -> None:
        """提取依赖"""
        # 从gradle依赖中提取
        for dep in gradle_deps:
            # 格式: group:artifact:version 或 "group:artifact:version"
            dep_clean = dep.strip().strip("\"'")
            if ":" in dep_clean and dep_clean not in self.result.dependencies:
                self.result.dependencies.append(dep_clean)

        # 从DEX字符串中提取包名
        package_pattern = r"[a-z]+(?:\.[a-z0-9]+){2,}"
        for dex_str in dex_strings:
            matches = re.findall(package_pattern, dex_str)
            for match in matches:
                if match not in self.result.dependencies:
                    self.result.dependencies.append(match)

    def _detect_known_malicious(self, content: str) -> None:
        """检测已知恶意SDK"""
        for sdk_key, sdk_info in KNOWN_MALICIOUS_SDKS.items():
            for indicator in sdk_info.get("indicators", []):
                if indicator.lower() in content.lower():
                    for package in sdk_info.get("packages", []):
                        if package.lower() in content.lower():
                            risk = DependencyRisk(
                                library_name=sdk_info["name"],
                                risk_type=RiskType.KNOWN_MALICIOUS,
                                severity=sdk_info["severity"],
                                cve_id=sdk_info.get("cve"),
                                description=sdk_info["description"],
                                evidence=[package, indicator],
                            )
                            self.result.known_malicious.append(risk)
                            break

    def _detect_typosquatting(self, dependencies: List[str]) -> None:
        """检测typosquatting风险"""
        for dep in dependencies:
            # 提取包名部分
            parts = dep.split(":")
            package_name = parts[0] if parts else dep

            # 检查是否是typosquatting候选
            for legitimate, typo_variants in TYPOSQUATTING_CANDIDATES.items():
                if package_name.lower() in [v.lower() for v in typo_variants]:
                    risk = DependencyRisk(
                        library_name=package_name,
                        version=parts[2] if len(parts) > 2 else None,
                        risk_type=RiskType.TYPOSQUATTING,
                        severity=RiskLevel.CRITICAL,
                        description=f"可能是对 {legitimate} 的typosquatting，包名拼写可疑",
                        evidence=[package_name, f"Legitimate: {legitimate}"],
                    )
                    self.result.typosquatting_risks.append(risk)

            # 检查编辑距离（简单的相似度检查）
            for legitimate in TYPOSQUATTING_CANDIDATES.keys():
                if self._levenshtein_distance(package_name, legitimate) <= 2:
                    if package_name != legitimate:
                        risk = DependencyRisk(
                            library_name=package_name,
                            version=parts[2] if len(parts) > 2 else None,
                            risk_type=RiskType.TYPOSQUATTING,
                            severity=RiskLevel.HIGH,
                            description=f"包名与合法包 {legitimate} 相似，可能是typosquatting",
                            evidence=[package_name, f"Similar to: {legitimate}"],
                        )
                        self.result.typosquatting_risks.append(risk)

    def _detect_outdated(self, dependencies: List[str]) -> None:
        """检测过时依赖"""
        for dep in dependencies:
            parts = dep.split(":")
            if len(parts) < 3:
                continue

            package_name = parts[0]
            version = parts[2] if len(parts) > 2 else None

            for outdated_lib, lib_info in OUTDATED_LIBRARIES.items():
                if outdated_lib.lower() in package_name.lower():
                    risk = DependencyRisk(
                        library_name=package_name,
                        version=version,
                        risk_type=RiskType.OUTDATED,
                        severity=RiskLevel.MEDIUM,
                        description=lib_info["description"],
                        evidence=[f"{package_name}:{version}"],
                    )
                    self.result.risky_dependencies.append(risk)
                    break

    def _detect_excessive_permissions(self, content: str) -> None:
        """检测权限过度请求"""
        permission_patterns = {
            "CAMERA": r'android\.permission\.CAMERA|"camera"',
            "LOCATION": r'android\.permission\.ACCESS_FINE_LOCATION|"location"',
            "CONTACTS": r'android\.permission\.READ_CONTACTS|"contacts"',
            "MICROPHONE": r'android\.permission\.RECORD_AUDIO|"microphone"',
            "SMS": r'android\.permission\.SEND_SMS|"sms"',
            "CALENDAR": r'android\.permission\.READ_CALENDAR|"calendar"',
        }

        detected_permissions = []
        for perm, pattern in permission_patterns.items():
            if re.search(pattern, content, re.IGNORECASE):
                detected_permissions.append(perm)

        # 检查是否是可疑的权限组合
        if len(detected_permissions) >= 3:
            risk = DependencyRisk(
                library_name="Excessive Permissions",
                risk_type=RiskType.EXCESSIVE_PERMISSIONS,
                severity=RiskLevel.HIGH,
                description=f"应用请求过多权限: {', '.join(detected_permissions)}",
                evidence=detected_permissions,
                permissions_requested=detected_permissions,
            )
            self.result.risky_dependencies.append(risk)

    def _calculate_risk_score(self) -> None:
        """计算总体风险评分"""
        score = 0.0

        # 已知恶意SDK贡献重大风险
        score += len(self.result.known_malicious) * 50

        # Typosquatting风险
        score += len(self.result.typosquatting_risks) * 30

        # 危险依赖
        for risk in self.result.risky_dependencies:
            if risk.severity == RiskLevel.CRITICAL:
                score += 25
            elif risk.severity == RiskLevel.HIGH:
                score += 15
            elif risk.severity == RiskLevel.MEDIUM:
                score += 5

        self.result.total_risk_score = min(score, 100.0)  # 最多100分

    @staticmethod
    def _levenshtein_distance(s1: str, s2: str) -> int:
        """计算编辑距离"""
        if len(s1) < len(s2):
            return SupplyChainDetector._levenshtein_distance(s2, s1)

        if len(s2) == 0:
            return len(s1)

        previous_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row

        return previous_row[-1]

    def get_summary(self) -> Dict[str, Any]:
        """获取分析摘要"""
        return self.result.get_summary()
